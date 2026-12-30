use alloc::vec::Vec;

use aes_gcm::{
    Aes256Gcm, Nonce, Tag,
    aead::{AeadInPlace, KeyInit},
};
use espcrypt_vault_core::{RandomSource, Vault};
use esp_nvs::Key;
use zeroize::{Zeroize, Zeroizing};

use crate::storage::{PW_NAMESPACE, PersistentStore};

pub const CHUNK: usize = 6144;
pub const MAX_CHUNKS: usize = 28;

pub fn max_bytes() -> usize {
    let free = crate::storage::nvs_size().saturating_sub(96 * 1024) / 2;
    free.min(160 * 1024) / CHUNK * CHUNK
}
const TRAILER: usize = 28;

fn chunk_key(parity: u8, index: usize) -> Key {
    let name = [
        b'p',
        b'0' + parity,
        b'0' + (index / 100 % 10) as u8,
        b'0' + (index / 10 % 10) as u8,
        b'0' + (index % 10) as u8,
    ];
    Key::from_slice(&name)
}

fn aad(index: usize) -> [u8; 6] {
    let index = (index as u16).to_be_bytes();
    [b'P', b'W', b'D', b'2', index[0], index[1]]
}

fn key_gen() -> Key {
    Key::from_str("gen")
}

fn read_u32<T: esp_nvs::platform::Platform>(store: &mut PersistentStore<T>, name: &str) -> u32 {
    store
        .read_u32(&PW_NAMESPACE, &Key::from_str(name))
        .ok()
        .flatten()
        .unwrap_or(0)
}

fn write_u32<T: esp_nvs::platform::Platform>(store: &mut PersistentStore<T>, name: &str, value: u32) -> Result<(), &'static str> {
    store
        .write_u32(&PW_NAMESPACE, &Key::from_str(name), value)
        .map_err(|_| "encrypted storage is full")
}

pub fn parity<T: esp_nvs::platform::Platform>(store: &mut PersistentStore<T>) -> u8 {
    store
        .read_u8(&PW_NAMESPACE, &key_gen())
        .ok()
        .flatten()
        .unwrap_or(0)
        & 1
}

/// How much there is on a side, and of which revision that is.
fn size_key(side: u8) -> Key {
    Key::from_slice(&[b's', b'0' + side])
}

/// The side changes in one write, and its size is another one. So every side
/// has a size of its own, that is written before the change. A program that
/// does not know of it only writes `tot`, with a later revision.
pub fn total<T: esp_nvs::platform::Platform>(store: &mut PersistentStore<T>) -> usize {
    let side = parity(store);
    let own = store.read_blob(&PW_NAMESPACE, &size_key(side)).ok().flatten();
    let own = own.as_deref().and_then(|own| own.split_first_chunk::<4>());
    if let Some((total, of)) = own
        && let Some(of) = of.first_chunk::<4>()
    {
        let (total, of, now) = (u32::from_le_bytes(*total), u32::from_le_bytes(*of), revision(store));
        if of == now || of == now.wrapping_add(1) {
            return total as usize;
        }
    }
    read_u32(store, "tot") as usize
}

pub fn revision<T: esp_nvs::platform::Platform>(store: &mut PersistentStore<T>) -> u32 {
    read_u32(store, "rev")
}

pub fn unwrap_key<T: esp_nvs::platform::Platform>(store: &mut PersistentStore<T>, vault: &Vault) -> Option<[u8; 32]> {
    let mut wrapped = store.read_blob(&PW_NAMESPACE, &Key::from_str("dk")).ok().flatten()?;
    let opened = vault.open_session_payload(b"PWK1", &wrapped);
    wrapped.zeroize();
    let mut plain = opened.ok()?;
    let mut out = [0u8; 32];
    let ok = plain.len() == 32;
    if ok {
        out.copy_from_slice(&plain);
    }
    plain.zeroize();
    ok.then_some(out)
}

pub fn wrap_key<T: esp_nvs::platform::Platform, R: RandomSource>(
    store: &mut PersistentStore<T>,
    vault: &Vault,
    rng: &mut R,
    key: &[u8; 32],
) -> Result<(), &'static str> {
    let mut wrapped = vault
        .seal_session_payload(rng, b"PWK1", key)
        .map_err(|_| "could not seal the password key")?;
    let result = store
        .write_blob(&PW_NAMESPACE, &Key::from_str("dk"), &wrapped)
        .map_err(|_| "encrypted storage is full");
    wrapped.zeroize();
    result
}

fn data_key<T: esp_nvs::platform::Platform, R: RandomSource>(
    store: &mut PersistentStore<T>,
    vault: &Vault,
    rng: &mut R,
    create: bool,
) -> Result<[u8; 32], &'static str> {
    if let Some(key) = unwrap_key(store, vault) {
        return Ok(key);
    }
    if store.read_blob(&PW_NAMESPACE, &Key::from_str("dk")).ok().flatten().is_some() {
        return Err("the password store cannot be opened with this passphrase");
    }
    if !create {
        return Err("no password store");
    }
    let mut key = [0u8; 32];
    rng.fill_random(&mut key);
    wrap_key(store, vault, rng, &key)?;
    Ok(key)
}

pub fn read_chunk<T: esp_nvs::platform::Platform, R: RandomSource>(
    store: &mut PersistentStore<T>,
    vault: &Vault,
    rng: &mut R,
    index: usize,
) -> Result<Vec<u8>, &'static str> {
    let side = parity(store);
    let mut key = data_key(store, vault, rng, false)?;
    let Some(mut blob) = store.read_blob(&PW_NAMESPACE, &chunk_key(side, index)).ok().flatten() else {
        key.zeroize();
        return Err("the password store is damaged");
    };
    let length = blob.len();
    if length < TRAILER {
        key.zeroize();
        blob.zeroize();
        return Err("the password store is damaged");
    }
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&blob[length - 12..]);
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&blob[length - 28..length - 12]);
    blob.truncate(length - TRAILER);
    let result = Aes256Gcm::new_from_slice(&key).map_err(|_| ()).and_then(|cipher| {
        cipher
            .decrypt_in_place_detached(Nonce::from_slice(&nonce), &aad(index), blob.as_mut_slice(), Tag::from_slice(&tag))
            .map_err(|_| ())
    });
    key.zeroize();
    match result {
        Ok(()) => Ok(blob),
        Err(()) => {
            blob.zeroize();
            Err("the password store is damaged")
        }
    }
}

pub fn begin<T: esp_nvs::platform::Platform>(store: &mut PersistentStore<T>, target: u8) {
    for index in 0..MAX_CHUNKS {
        let _ = store.delete(&PW_NAMESPACE, &chunk_key(target, index));
    }
}

pub fn write_chunk<T: esp_nvs::platform::Platform, R: RandomSource>(
    store: &mut PersistentStore<T>,
    vault: &Vault,
    rng: &mut R,
    target: u8,
    index: usize,
    plain: &mut Vec<u8>,
) -> Result<(), &'static str> {
    let mut key = data_key(store, vault, rng, true)?;
    let mut nonce = [0u8; 12];
    rng.fill_random(&mut nonce);
    plain.reserve(TRAILER);
    let sealed = Aes256Gcm::new_from_slice(&key)
        .map_err(|_| "could not seal the password store")
        .and_then(|cipher| {
            cipher
                .encrypt_in_place_detached(Nonce::from_slice(&nonce), &aad(index), plain.as_mut_slice())
                .map_err(|_| "could not seal the password store")
        });
    key.zeroize();
    let tag = sealed?;
    plain.extend_from_slice(&tag);
    plain.extend_from_slice(&nonce);
    store
        .write_blob(&PW_NAMESPACE, &chunk_key(target, index), plain)
        .map_err(|_| "encrypted storage is full")
}

pub fn commit<T: esp_nvs::platform::Platform>(store: &mut PersistentStore<T>, target: u8, count: usize, total: usize) -> Result<u32, &'static str> {
    let old = parity(store);
    let old_count = read_u32(store, "cnt") as usize;
    let next = revision(store).wrapping_add(1);
    let mut size = [0; 8];
    size[..4].copy_from_slice(&(total as u32).to_le_bytes());
    size[4..].copy_from_slice(&next.to_le_bytes());
    store.write_blob(&PW_NAMESPACE, &size_key(target), &size).map_err(|_| "encrypted storage is full")?;
    store
        .write_u8(&PW_NAMESPACE, &key_gen(), target)
        .map_err(|_| "encrypted storage is full")?;
    write_u32(store, "cnt", count as u32)?;
    write_u32(store, "tot", total as u32)?;
    if old != target {
        for index in 0..old_count.max(MAX_CHUNKS) {
            let _ = store.delete(&PW_NAMESPACE, &chunk_key(old, index));
        }
    }
    write_u32(store, "rev", next)?;
    bump_slots(store);
    Ok(next)
}

pub fn clear<T: esp_nvs::platform::Platform>(store: &mut PersistentStore<T>) -> u32 {
    let _ = write_u32(store, "tot", 0);
    for side in 0..2 {
        let _ = store.delete(&PW_NAMESPACE, &size_key(side));
        for index in 0..MAX_CHUNKS {
            let _ = store.delete(&PW_NAMESPACE, &chunk_key(side, index));
        }
    }
    let _ = store.delete(&PW_NAMESPACE, &Key::from_str("dk"));
    let _ = write_u32(store, "cnt", 0);
    let revision = revision(store).wrapping_add(1);
    let _ = write_u32(store, "rev", revision);
    bump_slots(store);
    revision
}

fn bump_slots<T: esp_nvs::platform::Platform>(store: &mut PersistentStore<T>) {
    let key = Key::from_str("rev");
    let next = store
        .read_u32(&crate::storage::SLOT_NAMESPACE, &key)
        .ok()
        .flatten()
        .unwrap_or(0)
        .wrapping_add(1);
    let _ = store.write_u32(&crate::storage::SLOT_NAMESPACE, &key, next);
}

/// What is there, and the other side to write to.
#[cfg(feature = "chip-esp32")]
pub struct Sides<'a, T: esp_nvs::platform::Platform, R> {
    pub store: &'a mut PersistentStore<T>,
    pub vault: &'a Vault,
    pub rng: &'a mut R,
}

#[cfg(feature = "chip-esp32")]
impl<T: esp_nvs::platform::Platform, R: RandomSource> espcrypt_vault_core::logins::Pieces for Sides<'_, T, R> {
    fn size(&self) -> usize {
        CHUNK
    }

    fn total(&mut self) -> usize {
        total(self.store)
    }

    fn read(&mut self, index: usize) -> Result<Zeroizing<Vec<u8>>, &'static str> {
        read_chunk(self.store, self.vault, self.rng, index).map(Zeroizing::new)
    }

    fn write(&mut self, index: usize, mut piece: Zeroizing<Vec<u8>>) -> Result<(), &'static str> {
        let target = 1 - parity(self.store);
        write_chunk(self.store, self.vault, self.rng, target, index, &mut piece)
    }
}
