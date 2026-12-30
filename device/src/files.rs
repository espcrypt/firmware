//! Loose files as the app encrypts them (*.ef32): "espfile1", the id of the
//! key, a salt, the length of the sealed description, that description, and
//! the contents in pieces of 64 KiB with a tag behind each. The app opens what
//! a board makes and the other way round. There is no room for such a piece in
//! memory, so all of it goes by in parts of any size.

use alloc::vec::Vec;

use espcrypt_vault_core::{NONCE_BYTES, Stream, TAG_BYTES, same};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"espfile1";
const SALT: usize = 32;
const HEAD: usize = MAGIC.len() + 8 + SALT + 4;
const PIECE: u64 = 64 << 10;
const TAG: u64 = TAG_BYTES as u64;
/// The app allows more, but nobody has such a long name.
const MOST_ABOUT: usize = 4096;

type Secret = Zeroizing<[u8; 32]>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileError<E> {
    /// Not a file that was encrypted for an espvault itself.
    Unknown,
    /// It was made with another key.
    OtherKey,
    Damaged,
    /// Of the place it is on.
    Place(E),
}

fn derived(raw: &[u8], salt: &[u8], purpose: &[&[u8]]) -> Secret {
    let mut out = Zeroizing::new([0; 32]);
    let mut info: Vec<&[u8]> = Vec::from([&b"espcrypt file v1|"[..]]);
    info.extend_from_slice(purpose);
    // Never too long for this.
    let _ = Hkdf::<Sha256>::new(Some(salt), raw).expand_multi_info(&info, &mut *out);
    out
}

/// The id of the key with these bytes, as it is in a file.
pub fn key_id(raw: &[u8]) -> [u8; 8] {
    let id = derived(raw, &[], &[b"id"]);
    core::array::from_fn(|at| id[at])
}

fn stream(key: &Secret, number: u64, last: bool, head: &[u8; HEAD]) -> Stream {
    let mut nonce = [0; NONCE_BYTES];
    nonce[3..11].copy_from_slice(&number.to_be_bytes());
    nonce[11] = last.into();
    let mut stream = Stream::new(key, &nonce);
    stream.beside(head);
    stream
}

/// The contents that are left, and the piece that is busy.
struct Contents {
    key: Secret,
    head: [u8; HEAD],
    /// Of the text, without the tags.
    left: u64,
    /// Of the text of this piece.
    piece: u64,
    number: u64,
    stream: Stream,
}

impl Contents {
    fn new(raw: &[u8], head: [u8; HEAD], size: u64) -> Self {
        let key = derived(raw, &head[16..16 + SALT], &[b"contents"]);
        let stream = stream(&key, 0, size <= PIECE, &head);
        Contents { key, head, left: size, piece: size.min(PIECE), number: 0, stream }
    }

    /// The piece is complete: the next one, when there is one.
    fn next(&mut self) -> bool {
        if self.left == 0 {
            return false;
        }
        self.number += 1;
        self.piece = self.left.min(PIECE);
        self.stream = stream(&self.key, self.number, self.left <= PIECE, &self.head);
        true
    }

    fn take(&mut self, count: usize) {
        self.left -= count as u64;
        self.piece -= count as u64;
    }
}

/// Reads such a file. What it gives is only sure to be good at the end of a
/// piece; without an error at the end all of it was.
pub struct OpenFile<R> {
    read: R,
    contents: Contents,
    /// The last piece was checked.
    done: bool,
}

impl<E, R: FnMut(&mut [u8]) -> Result<(), E>> OpenFile<R> {
    /// `read` fills what it gets, `size` is that of the file, and `key` gives
    /// the bytes of the key with this id. Also gives what the file says about
    /// itself, as JSON.
    pub fn new(
        mut read: R,
        size: u64,
        key: impl FnOnce(&[u8; 8]) -> Option<Zeroizing<Vec<u8>>>,
    ) -> Result<(Self, Zeroizing<Vec<u8>>), FileError<E>> {
        let mut head = [0; HEAD];
        if size < HEAD as u64 {
            return Err(FileError::Unknown);
        }
        read(&mut head).map_err(FileError::Place)?;
        if head[..8] != MAGIC[..] {
            return Err(FileError::Unknown);
        }
        let about = u32::from_be_bytes(core::array::from_fn(|at| head[HEAD - 4 + at])) as usize;
        if !(TAG_BYTES..=MOST_ABOUT).contains(&about) {
            return Err(FileError::Damaged);
        }
        let rest = size.checked_sub((HEAD + about) as u64).filter(|rest| *rest >= TAG).ok_or(FileError::Damaged)?;
        let id = core::array::from_fn(|at| head[8 + at]);
        let raw = key(&id).ok_or(FileError::OtherKey)?;
        let mut text = Zeroizing::new(alloc::vec![0; about]);
        read(&mut text).map_err(FileError::Place)?;
        let mut stream = stream(&derived(&raw, &head[16..16 + SALT], &[b"about"]), 0, true, &head);
        let tag = text.split_off(about - TAG_BYTES);
        stream.check(&text);
        if !same(&tag, &stream.tag()) {
            return Err(FileError::Damaged);
        }
        stream.open(&mut text);
        // Every piece has a tag, also when there is nothing in it.
        let pieces = rest.div_ceil(PIECE + TAG);
        let contents = Contents::new(&raw, head, rest - pieces * TAG);
        Ok((OpenFile { read, contents, done: false }, text))
    }

    /// Up to so many bytes of the contents; none at the end.
    pub fn read(&mut self, out: &mut [u8]) -> Result<usize, FileError<E>> {
        loop {
            if self.done || out.is_empty() {
                return Ok(0);
            }
            let count = self.contents.piece.min(out.len() as u64) as usize;
            if count > 0 {
                let out = &mut out[..count];
                (self.read)(out).map_err(FileError::Place)?;
                self.contents.stream.check(out);
                self.contents.stream.open(out);
                self.contents.take(count);
            }
            // The tag of a piece is looked at together with its last bytes.
            if self.contents.piece == 0 {
                let mut tag = [0; TAG_BYTES];
                (self.read)(&mut tag).map_err(FileError::Place)?;
                if !same(&tag, &self.contents.stream.tag()) {
                    out[..count].fill(0);
                    return Err(FileError::Damaged);
                }
                self.done = !self.contents.next();
            }
            if count > 0 {
                return Ok(count);
            }
        }
    }

    /// How much is still to come.
    pub fn left(&self) -> u64 {
        self.contents.left
    }
}

/// Makes such a file.
pub struct SealFile<W> {
    write: W,
    contents: Contents,
}

impl<E, W: FnMut(&[u8]) -> Result<(), E>> SealFile<W> {
    /// `about` is what the file says about itself, and exactly `size` bytes
    /// of contents follow.
    pub fn new(mut write: W, raw: &[u8], salt: &[u8; SALT], mut about: Zeroizing<Vec<u8>>, size: u64) -> Result<Self, E> {
        let mut head = [0; HEAD];
        head[..8].copy_from_slice(MAGIC);
        head[8..16].copy_from_slice(&key_id(raw));
        head[16..16 + SALT].copy_from_slice(salt);
        head[HEAD - 4..].copy_from_slice(&((about.len() + TAG_BYTES) as u32).to_be_bytes());
        write(&head)?;
        let mut stream = stream(&derived(raw, salt, &[b"about"]), 0, true, &head);
        stream.seal(&mut about);
        write(&about)?;
        write(&stream.tag())?;
        let mut file = SealFile { write, contents: Contents::new(raw, head, size) };
        if size == 0 {
            file.end()?;
        }
        Ok(file)
    }

    fn end(&mut self) -> Result<(), E> {
        (self.write)(&self.contents.stream.tag())
    }

    /// The next bytes, that are encrypted where they are.
    pub fn write(&mut self, mut text: &mut [u8]) -> Result<(), E> {
        while !text.is_empty() && self.contents.left > 0 {
            let count = self.contents.piece.min(text.len() as u64) as usize;
            let (now, rest) = text.split_at_mut(count);
            self.contents.stream.seal(now);
            (self.write)(now)?;
            self.contents.take(count);
            if self.contents.piece == 0 {
                self.end()?;
                self.contents.next();
            }
            text = rest;
        }
        Ok(())
    }

    /// Whether all of the contents came by.
    pub fn done(&self) -> bool {
        self.contents.left == 0
    }
}
