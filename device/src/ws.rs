use alloc::vec::Vec;

use base64::{Engine, engine::general_purpose::STANDARD};
use embedded_io::ErrorType;
use embedded_io_async::{Read, Write};

use crate::commands::SharedDeviceCommands;

type Shared = SharedDeviceCommands<crate::layout::Board>;

const GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
/// Whoever connects and says nothing does not keep a place.
const GREETING: embassy_time::Duration = embassy_time::Duration::from_secs(8);
const HEADER_CAP: usize = 2048;
const MESSAGE_CAP: u64 = 20_480;

fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x6745_2301, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476, 0xC3D2_E1F0];
    let mut message = Vec::with_capacity(data.len() + 72);
    message.extend_from_slice(data);
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&((data.len() as u64) * 8).to_be_bytes());
    for block in message.chunks(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([block[i * 4], block[i * 4 + 1], block[i * 4 + 2], block[i * 4 + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, word) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5A82_7999),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let t = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(*word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

struct Replay<'a, R> {
    head: [u8; 8],
    pos: usize,
    len: usize,
    inner: &'a mut R,
}

impl<R: Read> ErrorType for Replay<'_, R> {
    type Error = R::Error;
}

impl<R: Read> Read for Replay<'_, R> {
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
        if self.pos < self.len {
            let count = (self.len - self.pos).min(buf.len());
            buf[..count].copy_from_slice(&self.head[self.pos..self.pos + count]);
            self.pos += count;
            return Ok(count);
        }
        self.inner.read(buf).await
    }
}

struct WsRead<R> {
    inner: R,
    buf: [u8; 128],
    pos: usize,
    len: usize,
    remaining: u64,
    mask: [u8; 4],
    mask_index: usize,
    fin: bool,
    skip: bool,
    newline: bool,
}

impl<R: Read> WsRead<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            buf: [0; 128],
            pos: 0,
            len: 0,
            remaining: 0,
            mask: [0; 4],
            mask_index: 0,
            fin: false,
            skip: false,
            newline: false,
        }
    }

    async fn byte(&mut self) -> Result<Option<u8>, R::Error> {
        if self.pos == self.len {
            let count = self.inner.read(&mut self.buf).await?;
            if count == 0 {
                return Ok(None);
            }
            self.pos = 0;
            self.len = count;
        }
        let value = self.buf[self.pos];
        self.pos += 1;
        Ok(Some(value))
    }

    async fn bytes<const N: usize>(&mut self) -> Result<Option<[u8; N]>, R::Error> {
        let mut out = [0u8; N];
        for slot in out.iter_mut() {
            match self.byte().await? {
                Some(value) => *slot = value,
                None => return Ok(None),
            }
        }
        Ok(Some(out))
    }
}

impl<R: Read> ErrorType for WsRead<R> {
    type Error = R::Error;
}

impl<R: Read> Read for WsRead<R> {
    async fn read(&mut self, out: &mut [u8]) -> Result<usize, Self::Error> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            if self.newline {
                self.newline = false;
                out[0] = b'\n';
                return Ok(1);
            }
            if self.remaining == 0 {
                let Some([first, second]) = self.bytes::<2>().await? else {
                    return Ok(0);
                };
                let opcode = first & 0x0f;
                let mut length = u64::from(second & 0x7f);
                if length == 126 {
                    let Some(extra) = self.bytes::<2>().await? else {
                        return Ok(0);
                    };
                    length = u64::from(u16::from_be_bytes(extra));
                } else if length == 127 {
                    let Some(extra) = self.bytes::<8>().await? else {
                        return Ok(0);
                    };
                    length = u64::from_be_bytes(extra);
                }
                if second & 0x80 == 0 {
                    return Ok(0);
                }
                let Some(mask) = self.bytes::<4>().await? else {
                    return Ok(0);
                };
                if opcode == 0x8 || length > MESSAGE_CAP {
                    return Ok(0);
                }
                self.mask = mask;
                self.mask_index = 0;
                self.fin = first & 0x80 != 0;
                self.skip = opcode >= 0x8;
                self.remaining = length;
                if length == 0 {
                    self.newline = self.fin && !self.skip;
                    continue;
                }
            }
            let mut count = 0;
            while count < out.len() && self.remaining > 0 {
                let Some(raw) = self.byte().await? else {
                    return Ok(0);
                };
                let value = raw ^ self.mask[self.mask_index & 3];
                self.mask_index += 1;
                self.remaining -= 1;
                if !self.skip {
                    out[count] = value;
                    count += 1;
                }
            }
            if self.remaining == 0 && self.fin && !self.skip {
                self.newline = true;
            }
            if count > 0 {
                return Ok(count);
            }
        }
    }
}

struct WsWrite<'a, W> {
    inner: &'a mut W,
}

impl<W: Write> ErrorType for WsWrite<'_, W> {
    type Error = W::Error;
}

impl<W: Write> Write for WsWrite<'_, W> {
    async fn write(&mut self, buf: &[u8]) -> Result<usize, Self::Error> {
        let payload = buf.strip_suffix(b"\n").unwrap_or(buf);
        let mut header = [0u8; 10];
        header[0] = 0x81;
        let used = if payload.len() < 126 {
            header[1] = payload.len() as u8;
            2
        } else {
            header[1] = 126;
            header[2..4].copy_from_slice(&(payload.len() as u16).to_be_bytes());
            4
        };
        self.inner.write_all(&header[..used]).await?;
        self.inner.write_all(payload).await?;
        Ok(buf.len())
    }

    async fn flush(&mut self) -> Result<(), Self::Error> {
        self.inner.flush().await
    }
}

fn header_value<'a>(headers: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    for line in headers.split(|byte| *byte == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.len() > name.len() + 1 && line[..name.len()].eq_ignore_ascii_case(name) && line[name.len()] == b':' {
            return Some(line[name.len() + 1..].trim_ascii());
        }
    }
    None
}

pub async fn serve<R: Read, W: Write>(
    shared: &'static Shared,
    reader: &mut R,
    writer: &mut W,
    idle: Option<embassy_time::Duration>,
) {
    let mut head = [0u8; 8];
    let first = match embassy_time::with_timeout(GREETING, reader.read(&mut head[..4])).await {
        Ok(Ok(count)) if count > 0 => count,
        _ => return,
    };
    let mut replay = Replay { head, pos: 0, len: first, inner: reader };
    if head[0] != b'G' {
        crate::remote::serve(shared, &mut replay, writer, idle).await;
        return;
    }
    let mut request: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 128];
    while !request.windows(4).any(|window| window == b"\r\n\r\n") {
        if request.len() > HEADER_CAP {
            return;
        }
        match embassy_time::with_timeout(GREETING, replay.read(&mut chunk)).await {
            Ok(Ok(count)) if count > 0 => request.extend_from_slice(&chunk[..count]),
            _ => return,
        }
    }
    let origin = header_value(&request, b"origin").unwrap_or(b"");
    let key = header_value(&request, b"sec-websocket-key").unwrap_or(b"");
    let upgrade = header_value(&request, b"upgrade").unwrap_or(b"");
    let allowed = origin.starts_with(b"chrome-extension://") || origin.starts_with(b"moz-extension://");
    if !allowed || key.is_empty() || key.len() > 64 || !upgrade.eq_ignore_ascii_case(b"websocket") {
        let _ = writer
            .write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
            .await;
        let _ = writer.flush().await;
        return;
    }
    let mut material = Vec::with_capacity(key.len() + GUID.len());
    material.extend_from_slice(key);
    material.extend_from_slice(GUID);
    let accept = STANDARD.encode(sha1(&material));
    let mut response = Vec::new();
    response.extend_from_slice(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ");
    response.extend_from_slice(accept.as_bytes());
    response.extend_from_slice(b"\r\n\r\n");
    if writer.write_all(&response).await.is_err() || writer.flush().await.is_err() {
        return;
    }
    let mut ws_reader = WsRead::new(replay);
    let mut ws_writer = WsWrite { inner: writer };
    crate::remote::serve(shared, &mut ws_reader, &mut ws_writer, idle).await;
}
