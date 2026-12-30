//! A container: everything in one sealed block. Backups, a mirror and older
//! firmware use it. It is made and opened in pieces, never whole in memory:
//! salt, nonce, length of the text, text (AES-256-GCM), tag.

use aes::{
    Aes256, Block,
    cipher::{BlockEncrypt, KeyInit, KeyIvInit, StreamCipher, StreamCipherSeek},
};
use ctr::Ctr32BE;
use ghash::{GHash, universal_hash::UniversalHash};
use zeroize::Zeroize;

/// The largest container a board with the usual storage takes.
pub const MAX_CONTAINER_BYTES: usize = 768 * 1024;
pub const SALT_BYTES: usize = 16;
pub const NONCE_BYTES: usize = 12;
pub const HEADER_BYTES: usize = SALT_BYTES + NONCE_BYTES + 4;
pub const TAG_BYTES: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContainerError {
    TooShort,
    TooLarge,
    InvalidLength,
    Authentication,
    Crypto,
}

pub fn header(salt: &[u8; SALT_BYTES], nonce: &[u8; NONCE_BYTES], text_len: usize) -> [u8; HEADER_BYTES] {
    let mut out = [0u8; HEADER_BYTES];
    out[..SALT_BYTES].copy_from_slice(salt);
    out[SALT_BYTES..SALT_BYTES + NONCE_BYTES].copy_from_slice(nonce);
    out[SALT_BYTES + NONCE_BYTES..].copy_from_slice(&(text_len as u32).to_le_bytes());
    out
}

/// AES-256-GCM over text that comes in pieces, in order.
pub struct Stream {
    stream: Ctr32BE<Aes256>,
    hash: GHash,
    mask: [u8; 16],
    partial: [u8; 16],
    done: usize,
    /// What is not sealed but has to be the same.
    beside: usize,
}

impl Stream {
    pub fn new(key: &[u8; 32], nonce: &[u8; NONCE_BYTES]) -> Self {
        let cipher = Aes256::new(key.into());
        let mut hash_key = Block::default();
        cipher.encrypt_block(&mut hash_key);
        let mut first = [0u8; 16];
        first[..NONCE_BYTES].copy_from_slice(nonce);
        first[15] = 1;
        let mut mask = Block::from(first);
        cipher.encrypt_block(&mut mask);
        let mut stream = Ctr32BE::<Aes256>::new(key.into(), &first.into());
        // The first block makes the tag.
        stream.seek(16u32);
        let hash = GHash::new(&hash_key);
        hash_key.zeroize();
        Self { stream, hash, mask: mask.into(), partial: [0; 16], done: 0, beside: 0 }
    }

    pub fn done(&self) -> usize {
        self.done
    }

    /// Before anything else: what is not sealed, but is in the tag as well.
    pub fn beside(&mut self, bytes: &[u8]) {
        self.hash.update_padded(bytes);
        self.beside = bytes.len();
    }

    /// Adds sealed text to the tag.
    pub fn check(&mut self, sealed: &[u8]) {
        let mut rest = sealed;
        if self.done % 16 == 0 {
            // Whole blocks at once, which is most of it.
            let (blocks, end) = rest.split_at(rest.len() / 16 * 16);
            for block in blocks.chunks_exact(16) {
                self.hash.update(core::slice::from_ref(Block::from_slice(block)));
            }
            (self.done, rest) = (self.done + blocks.len(), end);
        }
        for &byte in rest {
            let at = self.done % 16;
            self.partial[at] = byte;
            self.done += 1;
            if at == 15 {
                self.hash.update(&[self.partial.into()]);
            }
        }
    }

    pub fn seal(&mut self, text: &mut [u8]) {
        self.stream.apply_keystream(text);
        self.check(text);
    }

    /// Opens a piece whose tag was checked before; does not follow the tag.
    pub fn open(&mut self, sealed: &mut [u8]) {
        self.stream.apply_keystream(sealed);
    }

    /// The tag over everything up to now.
    pub fn tag(&self) -> [u8; TAG_BYTES] {
        let mut hash = self.hash.clone();
        let rest = self.done % 16;
        if rest > 0 {
            let mut last = [0u8; 16];
            last[..rest].copy_from_slice(&self.partial[..rest]);
            hash.update(&[last.into()]);
        }
        let mut lengths = [0u8; 16];
        lengths[..8].copy_from_slice(&(self.beside as u64 * 8).to_be_bytes());
        lengths[8..].copy_from_slice(&(self.done as u64 * 8).to_be_bytes());
        hash.update(&[lengths.into()]);
        let mut tag: [u8; 16] = hash.finalize().into();
        for (byte, mask) in tag.iter_mut().zip(self.mask) {
            *byte ^= mask;
        }
        tag
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        self.mask.zeroize();
        self.partial.zeroize();
    }
}

pub fn same(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len() && left.iter().zip(right).fold(0, |all, (a, b)| all | (a ^ b)) == 0
}
