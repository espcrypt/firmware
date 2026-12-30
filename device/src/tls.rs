//! A line to a website that only speaks TLS 1.3, and no more of that than it
//! takes. There is one cipher, AES-256-GCM with SHA-384 and P-256, because the
//! firmware has those already. A record can be 16 KB, which does not fit in
//! memory, so it is opened in pieces as it comes in.
//!
//! Nobody looks at the certificate of the other side, and that is on purpose:
//! what comes in is firmware that has a signature of its own, and nothing
//! secret goes out. Somebody in between can only keep an update away or give
//! an old one, which the board does not take. Never use this for more.

use alloc::vec::Vec;

use embassy_futures::yield_now;
use embedded_io_async::{Read, Write};
use espcrypt_vault_core::{Stream, TAG_BYTES, same};
use hmac::{Hmac, Mac};
use p256::{
    ProjectivePoint, PublicKey,
    elliptic_curve::{Group, sec1::ToEncodedPoint},
};
use sha2::{Digest, Sha384};

/// The other side is gone, or says something that this does not know.
#[derive(Debug)]
pub struct Lost;

type Result<T> = core::result::Result<T, Lost>;
type Hash = [u8; 48];

/// What a record or a message is.
const CHANGE: u8 = 20;
const ALERT: u8 = 21;
const HANDSHAKE: u8 = 22;
const DATA: u8 = 23;
const FINISHED: u8 = 20;
const HEAD: usize = 5;
/// The first of the other side, with room for more than it ever says.
const HELLO: usize = 512;

fn mac(key: &[u8], text: &[u8]) -> Hash {
    // Every length of a key is good.
    let Ok(mac) = <Hmac<Sha384> as Mac>::new_from_slice(key) else { return [0; 48] };
    mac.chain_update(text).finalize().into_bytes().into()
}

/// HKDF-Expand-Label, for no more than one hash.
fn expand<const N: usize>(secret: &Hash, label: &[u8], about: &[u8]) -> [u8; N] {
    let mut info = Vec::with_capacity(80);
    info.extend_from_slice(&[0, N as u8, 6 + label.len() as u8]);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(about.len() as u8);
    info.extend_from_slice(about);
    info.push(1);
    let whole = mac(secret, &info);
    core::array::from_fn(|at| whole[at])
}

/// One way of the line: its key, and how many records went over it.
struct Way {
    key: [u8; 32],
    start: [u8; 12],
    count: u64,
}

impl Way {
    fn new(secret: &Hash) -> Self {
        Self { key: expand(secret, b"key", &[]), start: expand(secret, b"iv", &[]), count: 0 }
    }

    /// For the next record, which begins with this head.
    fn next(&mut self, head: &[u8; HEAD]) -> Stream {
        let mut nonce = self.start;
        for (byte, count) in nonce[4..].iter_mut().zip(self.count.to_be_bytes()) {
            *byte ^= count;
        }
        self.count += 1;
        let mut stream = Stream::new(&self.key, &nonce);
        stream.beside(head);
        stream
    }
}

/// A point so many times. It takes a while, so the screen and the network get
/// their turn in between.
async fn times(point: ProjectivePoint, count: &[u8; 32]) -> [u8; 64] {
    let mut sum = ProjectivePoint::IDENTITY;
    for byte in count {
        for bit in (0..8).rev() {
            sum = sum.double();
            if byte >> bit & 1 == 1 {
                sum += point;
            }
        }
        yield_now().await;
    }
    let sum = sum.to_affine().to_encoded_point(false);
    // Only shorter for nothing at all, which no count of these gives.
    sum.as_bytes().get(1..).and_then(|bytes| bytes.try_into().ok()).unwrap_or([0; 64])
}

/// The key of the board for a while, so that it is not made for every line.
pub struct Own {
    private: [u8; 32],
    public: [u8; 64],
}

impl Own {
    pub async fn new() -> Own {
        let mut private = [0; 32];
        crate::entropy::random(&mut private);
        Own { public: times(ProjectivePoint::GENERATOR, &private).await, private }
    }

    /// What only the two sides know.
    async fn shared(&self, theirs: &[u8]) -> Option<[u8; 32]> {
        let theirs = PublicKey::from_sec1_bytes(theirs).ok()?;
        times(theirs.to_projective(), &self.private).await.first_chunk().copied()
    }

    fn hello(&self, host: &str) -> Vec<u8> {
        let mut random = [0; 64];
        crate::entropy::random(&mut random);
        let mut out = Vec::with_capacity(300);
        out.extend_from_slice(&[1, 0, 0, 0, 3, 3]);
        out.extend_from_slice(&random[..32]);
        // An old session that never was: some networks want to see one.
        out.push(32);
        out.extend_from_slice(&random[32..]);
        out.extend_from_slice(&[0, 2, 0x13, 0x02, 1, 0]);
        let more = out.len();
        out.extend_from_slice(&[0, 0]);
        let mut add = |sort: u8, parts: &[&[u8]]| {
            let length = parts.iter().map(|part| part.len()).sum::<usize>() as u8;
            out.extend_from_slice(&[0, sort, 0, length]);
            parts.iter().for_each(|part| out.extend_from_slice(part));
        };
        let name = host.len() as u8;
        add(0, &[&[0, name + 3, 0, 0, name], host.as_bytes()]);
        // P-256, the signatures that a certificate may have, and TLS 1.3.
        add(10, &[&[0, 2, 0, 23]]);
        add(13, &[&[0, 14, 4, 3, 5, 3, 8, 4, 8, 5, 8, 6, 4, 1, 5, 1]]);
        add(43, &[&[2, 3, 4]]);
        add(51, &[&[0, 69, 0, 23, 0, 65, 4], &self.public]);
        let length = (out.len() - more - 2) as u16;
        out[more..more + 2].copy_from_slice(&length.to_be_bytes());
        let length = (out.len() - 4) as u16;
        out[2..4].copy_from_slice(&length.to_be_bytes());
        out
    }
}

/// The key of the other side, out of the first that it says.
fn answered(hello: &[u8]) -> Option<&[u8]> {
    let (head, rest) = hello.split_at_checked(39)?;
    let (chosen, mut rest) = rest.get(usize::from(head[38])..)?.split_at_checked(5)?;
    if head[0] != 2 || chosen[..2] != [0x13, 0x02] {
        return None;
    }
    while let Some((head, more)) = rest.split_first_chunk::<4>() {
        let (part, more) = more.split_at_checked(usize::from(u16::from_be_bytes([head[2], head[3]])))?;
        if head[1] == 51 {
            return part.strip_prefix(&[0, 23, 0, 65]);
        }
        rest = more;
    }
    None
}

/// Goes through the messages of the other side until the last one, whatever
/// is in them.
#[derive(Default)]
struct Messages {
    head: [u8; 4],
    known: usize,
    left: usize,
}

impl Messages {
    /// Whether that was the last one.
    fn pass(&mut self, mut bytes: &[u8]) -> bool {
        while !bytes.is_empty() {
            if self.known < 4 {
                (self.head[self.known], bytes) = (bytes[0], &bytes[1..]);
                self.known += 1;
                self.left = u32::from_be_bytes([0, self.head[1], self.head[2], self.head[3]]) as usize;
            } else {
                let count = self.left.min(bytes.len());
                (self.left, bytes) = (self.left - count, &bytes[count..]);
            }
            if self.known == 4 && self.left == 0 {
                if self.head[0] == FINISHED {
                    return true;
                }
                self.known = 0;
            }
        }
        false
    }
}

async fn fill(socket: &mut impl Read, out: &mut [u8]) -> Result<()> {
    socket.read_exact(out).await.map_err(|_| Lost)
}

pub struct Line<S> {
    socket: S,
    /// What comes in, and what goes out.
    from: Way,
    to: Way,
    /// The record that is being opened, and how much of it is left.
    record: Option<(Stream, usize)>,
}

impl<S: Read + Write> Line<S> {
    pub async fn new(mut socket: S, host: &str, own: &Own) -> Result<Self> {
        let mut said = Sha384::new();
        let hello = own.hello(host);
        said.update(&hello);
        let mut first = Vec::with_capacity(HEAD + hello.len());
        first.extend_from_slice(&[HANDSHAKE, 3, 1]);
        first.extend_from_slice(&(hello.len() as u16).to_be_bytes());
        first.extend_from_slice(&hello);
        socket.write_all(&first).await.map_err(|_| Lost)?;
        socket.flush().await.map_err(|_| Lost)?;
        drop((hello, first));

        let mut head = [0; HEAD];
        fill(&mut socket, &mut head).await?;
        let length = usize::from(u16::from_be_bytes([head[3], head[4]]));
        if head[0] != HANDSHAKE || length > HELLO {
            return Err(Lost);
        }
        let mut hello = alloc::vec![0; length];
        fill(&mut socket, &mut hello).await?;
        said.update(&hello);
        let shared = own.shared(answered(&hello).ok_or(Lost)?).await.ok_or(Lost)?;
        drop(hello);
        let nothing: Hash = Sha384::digest([]).into();
        let early = mac(&[], &[0; 48]);
        let shaken = mac(&expand::<48>(&early, b"derived", &nothing), &shared);
        let sofar: Hash = said.clone().finalize().into();
        let ours: Hash = expand(&shaken, b"c hs traffic", &sofar);
        let theirs: Hash = expand(&shaken, b"s hs traffic", &sofar);
        let mut line = Line { socket, from: Way::new(&theirs), to: Way::new(&ours), record: None };

        // Their certificate and what proves it go by. That the keys are right
        // shows in the tag of every record.
        let (mut messages, mut last) = (Messages::default(), false);
        let mut piece = [0; 256];
        while !last || line.record.is_some() {
            let (count, sort) = line.piece(&mut piece).await?;
            if sort.is_some_and(|sort| sort != HANDSHAKE) {
                return Err(Lost);
            }
            said.update(&piece[..count]);
            last |= messages.pass(&piece[..count]);
        }
        let all: Hash = said.finalize().into();
        let mut done = [0; 52];
        done[..4].copy_from_slice(&[FINISHED, 0, 0, 48]);
        done[4..].copy_from_slice(&mac(&expand::<48>(&ours, b"finished", &[]), &all));
        line.socket.write_all(&[CHANGE, 3, 3, 0, 1, 1]).await.map_err(|_| Lost)?;
        line.send(HANDSHAKE, &done).await?;
        let main = mac(&expand::<48>(&shaken, b"derived", &nothing), &[0; 48]);
        line.from = Way::new(&expand(&main, b"s ap traffic", &all));
        line.to = Way::new(&expand(&main, b"c ap traffic", &all));
        Ok(line)
    }

    /// The next of a record. Fills `out`, or gives what the record was when
    /// that is the end of it.
    async fn piece(&mut self, out: &mut [u8]) -> Result<(usize, Option<u8>)> {
        while self.record.is_none() {
            let mut head = [0; HEAD];
            fill(&mut self.socket, &mut head).await?;
            let length = usize::from(u16::from_be_bytes([head[3], head[4]]));
            match head[0] {
                DATA if length > TAG_BYTES => self.record = Some((self.from.next(&head), length - TAG_BYTES)),
                // It means nothing any more.
                CHANGE if length == 1 => fill(&mut self.socket, &mut [0]).await?,
                _ => return Err(Lost),
            }
        }
        let Some((stream, left)) = &mut self.record else { return Err(Lost) };
        let mut filled = 0;
        while filled < out.len() && *left > 0 {
            let most = out.len().min(filled + *left);
            let count = self.socket.read(&mut out[filled..most]).await.map_err(|_| Lost)?;
            if count == 0 {
                return Err(Lost);
            }
            let part = &mut out[filled..filled + count];
            stream.check(part);
            stream.open(part);
            (filled, *left) = (filled + count, *left - count);
        }
        if *left > 0 {
            return Ok((filled, None));
        }
        let mut tag = [0; TAG_BYTES];
        fill(&mut self.socket, &mut tag).await?;
        let good = same(&stream.tag(), &tag);
        self.record = None;
        // Behind the text is what it is, and there may be zeros after that.
        let end = out[..filled].iter().rposition(|byte| *byte > 0).filter(|_| good).ok_or(Lost)?;
        Ok((end, Some(out[end])))
    }

    async fn send(&mut self, sort: u8, text: &[u8]) -> Result<()> {
        let length = (text.len() + 1 + TAG_BYTES) as u16;
        let [high, low] = length.to_be_bytes();
        let head = [DATA, 3, 3, high, low];
        let mut record = Vec::with_capacity(HEAD + usize::from(length));
        record.extend_from_slice(&head);
        record.extend_from_slice(text);
        record.push(sort);
        let mut stream = self.to.next(&head);
        stream.seal(&mut record[HEAD..]);
        record.extend_from_slice(&stream.tag());
        self.socket.write_all(&record).await.map_err(|_| Lost)?;
        self.socket.flush().await.map_err(|_| Lost)
    }

    pub async fn write(&mut self, text: &[u8]) -> Result<()> {
        self.send(DATA, text).await
    }

    /// Fills `out` or gives the rest of a record: a small one is only given
    /// once all of it is good. 0 when the other side is done.
    pub async fn read(&mut self, out: &mut [u8]) -> Result<usize> {
        loop {
            match self.piece(out).await? {
                (_, Some(ALERT)) => return Ok(0),
                (count, None | Some(DATA)) if count > 0 => return Ok(count),
                // Such as something to go on with later.
                _ => {}
            }
        }
    }
}
