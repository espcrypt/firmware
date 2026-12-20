use alloc::vec::Vec;

use aes_gcm::{
    Aes256Gcm, Nonce, Tag,
    aead::{AeadInPlace, KeyInit},
};
use espcrypt_vault_core::{RandomSource, Vault};
use esp_nvs::Key;
use zeroize::Zeroize;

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

pub fn total<T: esp_nvs::platform::Platform>(store: &mut PersistentStore<T>) -> usize {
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
    write_u32(store, "cnt", count as u32)?;
    write_u32(store, "tot", total as u32)?;
    store
        .write_u8(&PW_NAMESPACE, &key_gen(), target)
        .map_err(|_| "encrypted storage is full")?;
    if old != target {
        for index in 0..old_count.max(MAX_CHUNKS) {
            let _ = store.delete(&PW_NAMESPACE, &chunk_key(old, index));
        }
    }
    let revision = revision(store).wrapping_add(1);
    write_u32(store, "rev", revision)?;
    bump_slots(store);
    Ok(revision)
}

pub fn clear<T: esp_nvs::platform::Platform>(store: &mut PersistentStore<T>) -> u32 {
    for side in 0..2 {
        for index in 0..MAX_CHUNKS {
            let _ = store.delete(&PW_NAMESPACE, &chunk_key(side, index));
        }
    }
    let _ = store.delete(&PW_NAMESPACE, &Key::from_str("dk"));
    let _ = write_u32(store, "cnt", 0);
    let _ = write_u32(store, "tot", 0);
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
