//! A small SSH client that only signs in with a key and opens connections from
//! the server to other machines, as `ssh -L` does. One way for everything:
//! X25519, Ed25519 and AES-256-GCM, which every OpenSSH since 6.5 has and this
//! firmware uses already.

use alloc::{collections::VecDeque, rc::Rc, vec::Vec};
use core::cell::{Cell, RefCell};

use aes_gcm::{
    Aes256Gcm, Nonce, Tag,
    aead::{AeadInPlace, KeyInit},
};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use embassy_sync::{blocking_mutex::raw::NoopRawMutex, mutex::Mutex, signal::Signal};
use embedded_io_async::{ErrorKind, ErrorType, Read, Write};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

const NAME: &[u8] = b"SSH-2.0-espcrypt";
/// What the other side may send on one connection before it hears that it was
/// read, and how much of that at once.
const WINDOW: usize = 2048;
const PIECE: usize = 1024;
/// The longest that comes in is the list of what the server can do.
const LONGEST: usize = 8192;
/// What stays of the memory for packets.
const USUAL: usize = PIECE + 64;

const KEX: &[u8] = b"curve25519-sha256";
const HOST: &[u8] = b"ssh-ed25519";
const CIPHER: &[u8] = b"aes256-gcm@openssh.com";

/// Why there is no tunnel.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fail {
    /// The server did not answer, or stopped doing so.
    Gone,
    /// What answers is no SSH server that this board can talk to.
    Strange,
    /// Another server answers than the one that was set up.
    Other,
    /// The server does not know the key of this board.
    Key,
    Memory,
}

impl<E: embedded_io_async::Error> From<E> for Fail {
    fn from(_: E) -> Fail {
        Fail::Gone
    }
}

/// Why a machine behind the server was not reached.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refused {
    /// It is there, but nothing listens.
    Port,
    /// The server may not go there for this board.
    Forbidden,
    Silent,
    Tunnel,
}

struct Seal {
    key: Aes256Gcm,
    nonce: [u8; 12],
}

impl Seal {
    fn next(&mut self) -> [u8; 12] {
        let now = self.nonce;
        let count = u64::from_be_bytes(self.nonce[4..].try_into().unwrap()).wrapping_add(1);
        self.nonce[4..].copy_from_slice(&count.to_be_bytes());
        now
    }
}

fn number(out: &mut Vec<u8>, n: u32) {
    out.extend_from_slice(&n.to_be_bytes());
}

fn string(out: &mut Vec<u8>, text: &[u8]) {
    number(out, text.len() as u32);
    out.extend_from_slice(text);
}

fn hashed(hash: &mut Sha256, text: &[u8]) {
    hash.update((text.len() as u32).to_be_bytes());
    hash.update(text);
}

/// Takes a packet apart.
struct Parts<'a>(&'a [u8]);

impl<'a> Parts<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8], Fail> {
        let (now, rest) = self.0.split_at_checked(count).ok_or(Fail::Strange)?;
        self.0 = rest;
        Ok(now)
    }

    fn byte(&mut self) -> Result<u8, Fail> {
        Ok(self.take(1)?[0])
    }

    fn number(&mut self) -> Result<u32, Fail> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn string(&mut self) -> Result<&'a [u8], Fail> {
        let count = self.number()? as usize;
        self.take(count)
    }
}

struct Out<W> {
    inner: W,
    seal: Option<Seal>,
    packet: Vec<u8>,
    /// Somebody stopped waiting halfway a packet: nothing fits after that.
    broken: bool,
}

impl<W: Write> Out<W> {
    async fn send(&mut self, write: impl FnOnce(&mut Vec<u8>)) -> Result<(), Fail> {
        if core::mem::replace(&mut self.broken, true) {
            return Err(Fail::Gone);
        }
        let packet = &mut self.packet;
        packet.clear();
        packet.extend_from_slice(&[0; 5]);
        write(packet);
        // With AES-GCM the length itself does not count for the padding.
        let (block, outside) = if self.seal.is_some() { (16, 4) } else { (8, 0) };
        let over = (packet.len() - outside) % block;
        let padding = block - over + if block - over < 4 { block } else { 0 };
        packet.resize(packet.len() + padding, 0);
        let length = (packet.len() as u32 - 4).to_be_bytes();
        packet[..4].copy_from_slice(&length);
        packet[4] = padding as u8;
        if let Some(seal) = &mut self.seal {
            let nonce = seal.next();
            let tag = seal.key.encrypt_in_place_detached(Nonce::from_slice(&nonce), &length, &mut packet[4..]);
            packet.extend_from_slice(&tag.map_err(|_| Fail::Strange)?);
        }
        self.inner.write_all(packet).await?;
        packet.shrink_to(USUAL);
        self.broken = false;
        Ok(())
    }
}

pub struct In<R> {
    inner: R,
    open: Option<Seal>,
    packet: Vec<u8>,
}

impl<R: Read> In<R> {
    async fn exact(&mut self, from: usize) -> Result<(), Fail> {
        self.inner.read_exact(&mut self.packet[from..]).await.map_err(|_| Fail::Gone)
    }

    /// The next packet, without what says nothing to this side.
    async fn next(&mut self) -> Result<&[u8], Fail> {
        loop {
            let mut head = [0; 4];
            self.inner.read_exact(&mut head).await.map_err(|_| Fail::Gone)?;
            let length = u32::from_be_bytes(head) as usize;
            if !(2..=LONGEST).contains(&length) {
                return Err(Fail::Strange);
            }
            let whole = length + if self.open.is_some() { 16 } else { 0 };
            self.packet.clear();
            self.packet.shrink_to(USUAL);
            self.packet.try_reserve_exact(whole).map_err(|_| Fail::Memory)?;
            self.packet.resize(whole, 0);
            self.exact(0).await?;
            if let Some(open) = &mut self.open {
                let nonce = open.next();
                let (text, tag) = self.packet.split_at_mut(length);
                let tag = Tag::clone_from_slice(tag);
                open.key.decrypt_in_place_detached(Nonce::from_slice(&nonce), &head, text, &tag).map_err(|_| Fail::Strange)?;
            }
            let end = length.checked_sub(usize::from(self.packet[0])).filter(|end| *end > 1).ok_or(Fail::Strange)?;
            match self.packet[1] {
                1 => return Err(Fail::Gone),
                // Ignore, unimplemented, debug, what the server can do, and
                // its words of welcome.
                2..=4 | 7 | 53 => {}
                _ => return Ok(&self.packet[1..end]),
            }
        }
    }
}

fn offers(list: &[u8], one: &[u8]) -> bool {
    list.split(|sign| *sign == b',').any(|name| name == one)
}

/// The name of the server; it may say something before that.
async fn greeting<R: Read>(inner: &mut R) -> Result<Vec<u8>, Fail> {
    for _ in 0..32 {
        let mut line = Vec::new();
        loop {
            let mut sign = [0];
            inner.read_exact(&mut sign).await.map_err(|_| Fail::Gone)?;
            match sign[0] {
                b'\n' => break,
                _ if line.len() >= 255 => return Err(Fail::Strange),
                sign => line.push(sign),
            }
        }
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        if line.starts_with(b"SSH-") {
            return if line.starts_with(b"SSH-2.0-") || line.starts_with(b"SSH-1.99-") { Ok(line) } else { Err(Fail::Strange) };
        }
    }
    Err(Fail::Strange)
}

/// Signs in. `random` is new for every time.
pub async fn sign_in<R: Read, W: Write>(
    reader: R,
    writer: W,
    user: &str,
    host: &[u8; 32],
    key: &SigningKey,
    random: &mut [u8; 48],
) -> Result<(Ssh<W>, In<R>), Fail> {
    let mut out = Out { inner: writer, seal: None, packet: Vec::new(), broken: false };
    let mut input = In { inner: reader, open: None, packet: Vec::new() };
    let (secret, cookie) = random.split_first_chunk::<32>().unwrap();
    let secret = StaticSecret::from(*secret);
    out.inner.write_all(NAME).await?;
    out.inner.write_all(b"\r\n").await?;
    let theirs = greeting(&mut input.inner).await?;

    // What both can do, and all of that in the hash that the server signs.
    let mut hash = Sha256::new();
    hashed(&mut hash, NAME);
    hashed(&mut hash, &theirs);
    let mut mine = Vec::with_capacity(256);
    mine.push(20);
    mine.extend_from_slice(cookie);
    for list in [KEX, HOST, CIPHER, CIPHER, b"hmac-sha2-256", b"hmac-sha2-256", b"none", b"none", b"", b""] {
        string(&mut mine, list);
    }
    mine.extend_from_slice(&[0; 5]);
    out.send(|packet| packet.extend_from_slice(&mine)).await?;
    hashed(&mut hash, &mine);
    drop(mine);
    let lists = input.next().await?;
    hashed(&mut hash, lists);
    let mut parts = Parts(lists);
    if parts.byte()? != 20 {
        return Err(Fail::Strange);
    }
    parts.take(16)?;
    for needs in [KEX, HOST, CIPHER, CIPHER] {
        if !offers(parts.string()?, needs) {
            return Err(Fail::Strange);
        }
    }

    let public = PublicKey::from(&secret);
    out.send(|packet| {
        packet.push(30);
        string(packet, public.as_bytes());
    })
    .await?;
    let mut parts = Parts(input.next().await?);
    if parts.byte()? != 31 {
        return Err(Fail::Strange);
    }
    let (blob, point, signed) = (parts.string()?, parts.string()?, parts.string()?);
    let mut about = Parts(blob);
    if about.string()? != HOST || about.string()? != host {
        return Err(Fail::Other);
    }
    let point: [u8; 32] = point.try_into().map_err(|_| Fail::Strange)?;
    let shared = secret.diffie_hellman(&PublicKey::from(point));
    if !shared.was_contributory() {
        return Err(Fail::Strange);
    }
    // As a number: without zeros in front, and never one that looks negative.
    let mut agreed = Vec::with_capacity(37);
    let plain = shared.as_bytes();
    let from = plain.iter().position(|byte| *byte != 0).unwrap_or(31);
    let sign = usize::from(plain[from] & 0x80 != 0);
    number(&mut agreed, (32 - from + sign) as u32);
    agreed.resize(4 + sign, 0);
    agreed.extend_from_slice(&plain[from..]);
    hashed(&mut hash, blob);
    hashed(&mut hash, public.as_bytes());
    hashed(&mut hash, &point);
    hash.update(&agreed);
    let session: [u8; 32] = hash.finalize().into();
    let mut signed = Parts(signed);
    let good = signed.string()? == HOST && {
        let signature = Signature::from_slice(signed.string()?).map_err(|_| Fail::Other)?;
        VerifyingKey::from_bytes(host).is_ok_and(|host| host.verify(&session, &signature).is_ok())
    };
    if !good {
        return Err(Fail::Other);
    }
    let made = |letter: u8| -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(&agreed);
        hash.update(session);
        hash.update([letter]);
        hash.update(session);
        hash.finalize().into()
    };
    let seal = |nonce: u8, key: u8| {
        let mut key = made(key);
        let seal = Seal { key: Aes256Gcm::new_from_slice(&key).unwrap(), nonce: made(nonce)[..12].try_into().unwrap() };
        key.zeroize();
        seal
    };
    let (sends, opens) = (seal(b'A', b'C'), seal(b'B', b'D'));
    agreed.zeroize();
    out.send(|packet| packet.push(21)).await?;
    out.seal = Some(sends);
    if input.next().await? != [21] {
        return Err(Fail::Strange);
    }
    input.open = Some(opens);

    // Who this is.
    out.send(|packet| {
        packet.push(5);
        string(packet, b"ssh-userauth");
    })
    .await?;
    if input.next().await?[0] != 6 {
        return Err(Fail::Strange);
    }
    let mut asks = Vec::with_capacity(256);
    string(&mut asks, &session);
    let start = asks.len();
    asks.push(50);
    for part in [user.as_bytes(), b"ssh-connection", b"publickey"] {
        string(&mut asks, part);
    }
    asks.push(1);
    string(&mut asks, HOST);
    let mut blob = Vec::with_capacity(51);
    string(&mut blob, HOST);
    string(&mut blob, key.verifying_key().as_bytes());
    string(&mut asks, &blob);
    let signature = key.sign(&asks);
    blob.clear();
    string(&mut blob, HOST);
    string(&mut blob, &signature.to_bytes());
    string(&mut asks, &blob);
    out.send(|packet| packet.extend_from_slice(&asks[start..])).await?;
    match input.next().await?[0] {
        52 => {}
        51 => return Err(Fail::Key),
        _ => return Err(Fail::Strange),
    }
    let ssh = Ssh { out: Mutex::new(out), lines: RefCell::new(Vec::new()), last: Cell::new(0), answered: Signal::new() };
    Ok((ssh, input))
}

#[derive(Default)]
struct State {
    /// The number that the server has for it, once it is open.
    theirs: Option<u32>,
    refused: Option<Refused>,
    /// What may still be sent, and how much at once.
    room: usize,
    most: usize,
    came: VecDeque<u8>,
    /// Nothing comes any more.
    over: bool,
}

struct Line {
    number: u32,
    state: RefCell<State>,
    /// Something changed. Only one waits at a time.
    told: Signal<NoopRawMutex, ()>,
}

/// A server somebody is signed in to.
pub struct Ssh<W> {
    out: Mutex<NoopRawMutex, Out<W>>,
    lines: RefCell<Vec<Rc<Line>>>,
    last: Cell<u32>,
    answered: Signal<NoopRawMutex, ()>,
}

impl<W: Write> Ssh<W> {
    async fn send(&self, write: impl FnOnce(&mut Vec<u8>)) -> Result<(), Fail> {
        self.out.lock().await.send(write).await
    }

    fn line(&self, number: u32) -> Option<Rc<Line>> {
        self.lines.borrow().iter().find(|line| line.number == number).cloned()
    }

    /// Takes in what the server sends, for as long as there is a tunnel. This
    /// is never stopped halfway.
    pub async fn listen<R: Read>(&self, mut input: In<R>) -> Fail {
        loop {
            if let Err(fail) = self.heard(&mut input).await {
                for line in self.lines.borrow().iter() {
                    line.state.borrow_mut().over = true;
                    line.told.signal(());
                }
                return fail;
            }
        }
    }

    async fn heard<R: Read>(&self, input: &mut In<R>) -> Result<(), Fail> {
        let mut parts = Parts(input.next().await?);
        let kind = parts.byte()?;
        match kind {
            // Something about the whole tunnel, such as whether this is here.
            80 => {
                parts.string()?;
                if parts.byte()? != 0 {
                    self.send(|packet| packet.push(82)).await?;
                }
            }
            81 | 82 => self.answered.signal(()),
            // The server wants a connection to here.
            90 => {
                parts.string()?;
                let theirs = parts.number()?;
                self.send(|packet| {
                    packet.push(92);
                    number(packet, theirs);
                    number(packet, 1);
                    string(packet, b"");
                    string(packet, b"");
                })
                .await?;
            }
            91..=98 => {
                let mine = parts.number()?;
                let Some(line) = self.line(mine) else {
                    // Nobody waits for it any more.
                    if kind == 91 {
                        let theirs = parts.number()?;
                        self.send(|packet| close(packet, theirs)).await?;
                    }
                    return Ok(());
                };
                let mut asked = None;
                {
                    let mut state = line.state.borrow_mut();
                    match kind {
                        91 => {
                            state.theirs = Some(parts.number()?);
                            state.room = parts.number()? as usize;
                            state.most = parts.number()? as usize;
                        }
                        92 => {
                            let why = parts.number()?;
                            let words = parts.string()?;
                            state.refused = Some(match why {
                                1 => Refused::Forbidden,
                                _ if words.windows(7).any(|part| part == b"refused") => Refused::Port,
                                _ => Refused::Silent,
                            });
                        }
                        93 => state.room = state.room.saturating_add(parts.number()? as usize),
                        94 => {
                            let data = parts.string()?;
                            if state.came.len() + data.len() > WINDOW {
                                return Err(Fail::Strange);
                            }
                            state.came.extend(data);
                        }
                        96 | 97 => state.over = true,
                        98 => {
                            parts.string()?;
                            asked = state.theirs.filter(|_| parts.byte().is_ok_and(|wants| wants != 0));
                        }
                        _ => {}
                    }
                }
                line.told.signal(());
                if let Some(theirs) = asked {
                    self.send(|packet| {
                        packet.push(100);
                        number(packet, theirs);
                    })
                    .await?;
                }
            }
            // New keys, which OpenSSH wants after 64 GB: a new tunnel has them.
            20 => return Err(Fail::Gone),
            _ => {}
        }
        Ok(())
    }

    /// There and back to the server, for how long that takes.
    pub async fn ping(&self) -> Result<(), Fail> {
        self.answered.reset();
        self.send(|packet| {
            packet.push(80);
            string(packet, b"keepalive@openssh.com");
            packet.push(1);
        })
        .await?;
        self.answered.wait().await;
        Ok(())
    }

    /// A connection from the server to another machine.
    pub async fn open(&self, host: &str, port: u16) -> Result<Stream<'_, W>, Refused> {
        let last = self.last.get().wrapping_add(1);
        self.last.set(last);
        let mut state = State::default();
        state.came.try_reserve_exact(WINDOW).map_err(|_| Refused::Tunnel)?;
        let line = Rc::new(Line { number: last, state: RefCell::new(state), told: Signal::new() });
        self.lines.borrow_mut().push(line.clone());
        // Gone from the list again when nobody waits for it any more.
        let stream = Stream { ssh: self, line, read: 0 };
        let asked = self.send(|packet| {
            packet.push(90);
            string(packet, b"direct-tcpip");
            for n in [last, WINDOW as u32, PIECE as u32] {
                number(packet, n);
            }
            string(packet, host.as_bytes());
            number(packet, port.into());
            string(packet, b"127.0.0.1");
            number(packet, 0);
        });
        asked.await.map_err(|_| Refused::Tunnel)?;
        loop {
            stream.line.told.wait().await;
            let state = stream.line.state.borrow();
            match *state {
                State { theirs: Some(_), .. } => break,
                State { refused: Some(why), .. } => return Err(why),
                State { over: true, .. } => return Err(Refused::Tunnel),
                _ => {}
            }
        }
        Ok(stream)
    }
}

fn close(packet: &mut Vec<u8>, theirs: u32) {
    packet.push(97);
    number(packet, theirs);
}

/// A connection through the tunnel.
pub struct Stream<'a, W> {
    ssh: &'a Ssh<W>,
    line: Rc<Line>,
    /// What was read that the server does not know of yet.
    read: usize,
}

impl<W> Drop for Stream<'_, W> {
    fn drop(&mut self) {
        self.ssh.lines.borrow_mut().retain(|line| !Rc::ptr_eq(line, &self.line));
    }
}

impl<W: Write> Stream<'_, W> {
    pub async fn close(self) {
        let theirs = self.line.state.borrow().theirs;
        if let Some(theirs) = theirs {
            let _ = self.ssh.send(|packet| close(packet, theirs)).await;
        }
    }

    /// For reading and writing at different places.
    pub fn halves(&mut self) -> (Reader<'_, W>, Writer<'_, W>) {
        (Reader { ssh: self.ssh, line: &self.line, read: &mut self.read }, Writer { ssh: self.ssh, line: &self.line })
    }
}

pub struct Reader<'a, W> {
    ssh: &'a Ssh<W>,
    line: &'a Line,
    read: &'a mut usize,
}

pub struct Writer<'a, W> {
    ssh: &'a Ssh<W>,
    line: &'a Line,
}

impl<W> Reader<'_, W> {
    /// Waits for the first word of the other side; false when it hung up
    /// without one.
    pub async fn answered(&self) -> bool {
        loop {
            {
                let state = self.line.state.borrow();
                if state.over || !state.came.is_empty() {
                    return !state.came.is_empty();
                }
            }
            self.line.told.wait().await;
        }
    }
}

impl<W> ErrorType for Reader<'_, W> {
    type Error = ErrorKind;
}

impl<W> ErrorType for Writer<'_, W> {
    type Error = ErrorKind;
}

impl<W: Write> Read for Reader<'_, W> {
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, ErrorKind> {
        let (count, theirs) = loop {
            {
                let mut state = self.line.state.borrow_mut();
                let first = state.came.as_slices().0;
                let count = first.len().min(buf.len());
                buf[..count].copy_from_slice(&first[..count]);
                state.came.drain(..count);
                if count > 0 || state.over || buf.is_empty() {
                    break (count, state.theirs);
                }
            }
            self.line.told.wait().await;
        };
        *self.read += count;
        if *self.read >= WINDOW / 2
            && let Some(theirs) = theirs
        {
            let more = core::mem::take(self.read) as u32;
            let told = self.ssh.send(|packet| {
                packet.push(93);
                number(packet, theirs);
                number(packet, more);
            });
            told.await.map_err(|_| ErrorKind::ConnectionReset)?;
        }
        Ok(count)
    }
}

impl<W: Write> Write for Writer<'_, W> {
    async fn write(&mut self, buf: &[u8]) -> Result<usize, ErrorKind> {
        let (count, theirs) = loop {
            {
                let mut state = self.line.state.borrow_mut();
                let Some(theirs) = state.theirs.filter(|_| !state.over) else {
                    return Err(ErrorKind::ConnectionReset);
                };
                let count = buf.len().min(PIECE).min(state.room).min(state.most);
                if count > 0 || buf.is_empty() {
                    state.room -= count;
                    break (count, theirs);
                }
            }
            self.line.told.wait().await;
        };
        let sent = self.ssh.send(|packet| {
            packet.push(94);
            number(packet, theirs);
            string(packet, &buf[..count]);
        });
        sent.await.map_err(|_| ErrorKind::ConnectionReset)?;
        Ok(count)
    }
}
