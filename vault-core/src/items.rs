//! How the vault is kept in flash. Every item is sealed on its own, under a
//! random key. The list of items (this file) is sealed with the key from the
//! passphrase; it holds that random key and the tag of every item, so an item
//! cannot be replaced, put back or left out without the list telling so.
//!
//! The list is kept where older firmware kept its container. Such firmware
//! does not open it and leaves it alone.

use alloc::vec::Vec;

use aes_gcm::{
    Aes256Gcm, Nonce, Tag,
    aead::{AeadInPlace, KeyInit},
};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::container::{HEADER_BYTES, NONCE_BYTES, SALT_BYTES, TAG_BYTES};

/// A container that comes in is kept in parts of this size.
pub const PART_BYTES: usize = 6144;

const LIST_MARK: u32 = 0xffff_ff01;
const PARTS_MARK: u32 = 0xffff_ff02;
/// Salt, nonce, mark, container size, container hash, side, zeros.
const CLEAR_BYTES: usize = 48;
/// An item in the list, in flash and in memory.
pub const ENTRY_BYTES: usize = 28;
/// The most items a storage holds on any chip.
pub const MAX_ITEMS: usize = 1000;
const FIXED_BYTES: usize = NONCE_BYTES + 32 + 1 + 32 + 2;
/// Items in flash have a number below this: more than there can be items, as
/// a changed item is written next to the old one.
const SLOTS: usize = 2048;
/// Room at the end of a sealed list, for the storage to seal it once more in
/// the memory it is in.
pub const SPARE_BYTES: usize = 32;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Edit {
    Append,
    Replace(usize),
    Remove(usize),
}

#[derive(Clone, Copy)]
pub struct Entry {
    pub id: u32,
    pub slot: u16,
    pub len: u32,
    pub kind: u8,
    /// Still sealed with the key from before the passphrase changed.
    pub old: bool,
    pub tag: [u8; TAG_BYTES],
}

/// The items, in blocks of a fixed size. In one piece the list needed a large
/// block of memory, and a second one whenever it grew: with many items there
/// was none left. They are full up to the last one in use.
pub struct Entries {
    blocks: Vec<Vec<Entry>>,
}

const BLOCK: usize = 16;

impl Entries {
    pub const fn new() -> Self {
        Self { blocks: Vec::new() }
    }

    pub fn len(&self) -> usize {
        self.blocks.iter().map(Vec::len).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn get(&self, at: usize) -> Option<&Entry> {
        self.blocks.get(at / BLOCK)?.get(at % BLOCK)
    }

    pub fn iter(&self) -> impl Iterator<Item = &Entry> {
        self.blocks.iter().flatten()
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut Entry> {
        self.blocks.iter_mut().flatten()
    }

    /// Makes room for one more item, so that `push` and `insert` need no
    /// memory.
    pub fn reserve(&mut self) -> Option<()> {
        if self.len() == self.blocks.len() * BLOCK {
            let mut block = Vec::new();
            block.try_reserve_exact(BLOCK).ok()?;
            self.blocks.try_reserve(1).ok()?;
            self.blocks.push(block);
        }
        Some(())
    }

    /// Into the room that `reserve` made.
    pub fn push(&mut self, entry: Entry) {
        let full = self.blocks.iter().take_while(|block| block.len() == BLOCK).count();
        if let Some(block) = self.blocks.get_mut(full) {
            block.push(entry);
        }
    }

    pub fn pop(&mut self) -> Option<Entry> {
        let at = self.len().checked_sub(1)?;
        Some(self.remove(at))
    }

    /// Takes an item out. The block that gets empty stays until `trim`.
    pub fn remove(&mut self, at: usize) -> Entry {
        let first = at / BLOCK;
        let gone = self.blocks[first].remove(at % BLOCK);
        for next in first + 1..self.blocks.len() {
            if self.blocks[next].is_empty() {
                break;
            }
            let moved = self.blocks[next].remove(0);
            self.blocks[next - 1].push(moved);
        }
        gone
    }

    /// Puts an item back that was just taken out.
    pub fn insert(&mut self, at: usize, entry: Entry) {
        let mut carry = entry;
        let mut place = at % BLOCK;
        for block in &mut self.blocks[at / BLOCK..] {
            let last = if block.len() == BLOCK { block.pop() } else { None };
            block.insert(place, carry);
            match last {
                Some(last) => carry = last,
                None => return,
            }
            place = 0;
        }
    }

    pub fn trim(&mut self) {
        while self.blocks.last().is_some_and(Vec::is_empty) {
            self.blocks.pop();
        }
    }
}

impl core::ops::Index<usize> for Entries {
    type Output = Entry;

    fn index(&self, at: usize) -> &Entry {
        &self.blocks[at / BLOCK][at % BLOCK]
    }
}

impl core::ops::IndexMut<usize> for Entries {
    fn index_mut(&mut self, at: usize) -> &mut Entry {
        &mut self.blocks[at / BLOCK][at % BLOCK]
    }
}

/// What is in flash under the name of the container.
pub enum Sealed {
    /// The list of items.
    List,
    /// A container that came in, in parts; items once it is opened.
    Parts { side: u8, size: usize },
    /// The container of older firmware.
    Whole,
}

/// Size and hash of the container this is, or stands for.
pub struct About {
    pub sealed: Sealed,
    pub size: usize,
    pub hash: [u8; 8],
}

fn word(blob: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([blob[at], blob[at + 1], blob[at + 2], blob[at + 3]])
}

pub fn hash_start(hash: Sha256) -> [u8; 8] {
    let digest = hash.finalize();
    let mut out = [0u8; 8];
    out.copy_from_slice(&digest[..8]);
    out
}

pub fn describe(blob: &[u8]) -> Option<About> {
    if blob.len() < HEADER_BYTES + TAG_BYTES {
        return None;
    }
    let mark = word(blob, 28);
    if mark == LIST_MARK || mark == PARTS_MARK {
        let size = word(blob, 32) as usize;
        let mut hash = [0u8; 8];
        hash.copy_from_slice(&blob[36..44]);
        let sealed = if mark == LIST_MARK { Sealed::List } else { Sealed::Parts { side: blob[44] & 1, size } };
        return Some(About { sealed, size, hash });
    }
    let text = mark as usize;
    (text > 0 && text == blob.len() - HEADER_BYTES - TAG_BYTES).then(|| About {
        sealed: Sealed::Whole,
        size: blob.len(),
        hash: hash_start(Sha256::new_with_prefix(blob)),
    })
}

fn clear(salt: &[u8; SALT_BYTES], nonce: &[u8; NONCE_BYTES], mark: u32, size: usize, hash: &[u8; 8], side: u8) -> [u8; CLEAR_BYTES] {
    let mut out = [0u8; CLEAR_BYTES];
    out[..SALT_BYTES].copy_from_slice(salt);
    out[SALT_BYTES..28].copy_from_slice(nonce);
    out[28..32].copy_from_slice(&mark.to_le_bytes());
    out[32..36].copy_from_slice(&(size as u32).to_le_bytes());
    out[36..44].copy_from_slice(hash);
    out[44] = side;
    out
}

/// Stands for a container in parts; `start` is how the container begins.
pub fn parts_note(start: &[u8], size: usize, hash: &[u8; 8], side: u8) -> [u8; CLEAR_BYTES] {
    let mut salt = [0u8; SALT_BYTES];
    let mut nonce = [0u8; NONCE_BYTES];
    salt.copy_from_slice(&start[..SALT_BYTES]);
    nonce.copy_from_slice(&start[SALT_BYTES..28]);
    clear(&salt, &nonce, PARTS_MARK, size, hash, side)
}

/// The list of items, open. With many items it takes a good part of the
/// memory, so it is changed where it is and never copied.
pub struct List {
    pub entries: Entries,
    /// The nonce of the container made of these items. It changes with every
    /// change, so the same items always give the same container.
    pub nonce: [u8; NONCE_BYTES],
    pub key: [u8; 32],
    pub old_key: Option<[u8; 32]>,
    pub size: usize,
    pub hash: [u8; 8],
}

impl List {
    pub const fn empty() -> Self {
        Self {
            entries: Entries::new(),
            nonce: [0; NONCE_BYTES],
            key: [0; 32],
            old_key: None,
            size: 0,
            hash: [0; 8],
        }
    }

    /// Length of the text `[item,item]`.
    pub fn text_len(&self) -> usize {
        let rows: usize = self.entries.iter().map(|entry| entry.len as usize).sum();
        2 + rows + self.entries.len().saturating_sub(1)
    }

    pub fn free_slot(&self, except: &[(usize, Entry)]) -> Option<u16> {
        let mut taken = [0u32; SLOTS / 32];
        for entry in self.entries.iter().chain(except.iter().map(|(_, entry)| entry)) {
            if let Some(bits) = taken.get_mut(usize::from(entry.slot) / 32) {
                *bits |= 1 << (entry.slot % 32);
            }
        }
        let word = taken.iter().position(|bits| *bits != u32::MAX)?;
        Some((word * 32) as u16 + taken[word].trailing_ones() as u16)
    }

    pub fn seal(&self, key: &[u8; 32], salt: &[u8; SALT_BYTES], nonce: &[u8; NONCE_BYTES]) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        out.try_reserve_exact(CLEAR_BYTES + FIXED_BYTES + self.entries.len() * ENTRY_BYTES + TAG_BYTES + SPARE_BYTES).ok()?;
        out.extend_from_slice(&clear(salt, nonce, LIST_MARK, self.size, &self.hash, 0));
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.key);
        out.push(self.old_key.is_some() as u8);
        out.extend_from_slice(self.old_key.as_ref().unwrap_or(&[0; 32]));
        out.extend_from_slice(&(self.entries.len() as u16).to_le_bytes());
        for entry in self.entries.iter() {
            out.extend_from_slice(&entry.id.to_le_bytes());
            out.extend_from_slice(&entry.slot.to_le_bytes());
            out.extend_from_slice(&entry.len.to_le_bytes());
            out.push(entry.kind);
            out.push(entry.old as u8);
            out.extend_from_slice(&entry.tag);
        }
        let (start, body) = out.split_at_mut(CLEAR_BYTES);
        let tag = Aes256Gcm::new(key.into())
            .encrypt_in_place_detached(Nonce::from_slice(nonce), start, body)
            .ok();
        let Some(tag) = tag else {
            out.zeroize();
            return None;
        };
        out.extend_from_slice(&tag);
        Some(out)
    }

    /// None when there is too little memory. `Some(None)` when the key is
    /// wrong or the list was changed; `blob` is then as it was, and otherwise
    /// empty. It is opened in the memory it is in.
    pub fn open(blob: &mut Vec<u8>, key: &[u8; 32]) -> Option<Option<Self>> {
        let Some(body) = blob.len().checked_sub(CLEAR_BYTES + TAG_BYTES).filter(|len| *len >= FIXED_BYTES) else {
            return Some(None);
        };
        let (start, rest) = blob.split_at_mut(CLEAR_BYTES);
        let (text, tag) = rest.split_at_mut(body);
        // The tag is checked before anything is written.
        let opened = Aes256Gcm::new(key.into())
            .decrypt_in_place_detached(Nonce::from_slice(&start[16..28]), start, text, Tag::from_slice(tag));
        if opened.is_err() {
            return Some(None);
        }
        let list = Self::read(start, text);
        blob.zeroize();
        *blob = Vec::new();
        list
    }

    fn read(start: &[u8], text: &[u8]) -> Option<Option<Self>> {
        let mut list = Self::empty();
        list.size = word(start, 32) as usize;
        list.hash.copy_from_slice(&start[36..44]);
        list.nonce.copy_from_slice(&text[..12]);
        list.key.copy_from_slice(&text[12..44]);
        if text[44] == 1 {
            let mut old = [0u8; 32];
            old.copy_from_slice(&text[45..77]);
            list.old_key = Some(old);
        }
        let count = u16::from_le_bytes([text[77], text[78]]) as usize;
        let rows = &text[FIXED_BYTES..];
        if rows.len() != count * ENTRY_BYTES {
            return Some(None);
        }
        for row in rows.chunks_exact(ENTRY_BYTES) {
            let mut tag = [0u8; TAG_BYTES];
            tag.copy_from_slice(&row[12..28]);
            list.entries.reserve()?;
            list.entries.push(Entry {
                id: word(row, 0),
                slot: u16::from_le_bytes([row[4], row[5]]),
                len: word(row, 6),
                kind: row[10],
                old: row[11] == 1,
                tag,
            });
        }
        Some(Some(list))
    }
}

impl Drop for List {
    fn drop(&mut self) {
        self.key.zeroize();
        self.old_key.zeroize();
    }
}

fn item_aad(slot: u16) -> [u8; 6] {
    let slot = slot.to_le_bytes();
    [b'E', b'V', b'I', b'1', slot[0], slot[1]]
}

/// Seals an item in the memory it is in: nonce, text, tag.
pub fn seal_item(key: &[u8; 32], slot: u16, nonce: &[u8; NONCE_BYTES], row: &[u8]) -> Option<(Vec<u8>, [u8; TAG_BYTES])> {
    let mut out = Vec::new();
    out.try_reserve_exact(NONCE_BYTES + row.len() + TAG_BYTES).ok()?;
    out.extend_from_slice(nonce);
    out.extend_from_slice(row);
    let tag = Aes256Gcm::new(key.into()).encrypt_in_place_detached(
        Nonce::from_slice(nonce),
        &item_aad(slot),
        &mut out[NONCE_BYTES..],
    );
    let Ok(tag) = tag else {
        out.zeroize();
        return None;
    };
    out.extend_from_slice(&tag);
    Some((out, tag.into()))
}

/// The text of an item, if it is the very one the list names.
pub fn open_item(key: &Aes256Gcm, entry: &Entry, mut blob: Vec<u8>) -> Option<Vec<u8>> {
    let len = entry.len as usize;
    if blob.len() != NONCE_BYTES + len + TAG_BYTES || !crate::container::same(&blob[NONCE_BYTES + len..], &entry.tag) {
        return None;
    }
    let mut nonce = [0u8; NONCE_BYTES];
    nonce.copy_from_slice(&blob[..NONCE_BYTES]);
    blob.truncate(NONCE_BYTES + len);
    blob.drain(..NONCE_BYTES);
    key.decrypt_in_place_detached(Nonce::from_slice(&nonce), &item_aad(entry.slot), &mut blob, Tag::from_slice(&entry.tag))
        .ok()?;
    Some(blob)
}
