use alloc::vec::Vec;

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, AeadInPlace, KeyInit},
};

pub const MAX_CONTAINER_BYTES: usize = 96 * 1024;
const SALT_BYTES: usize = 16;
const NONCE_BYTES: usize = 12;
const LENGTH_BYTES: usize = 4;
const HEADER_BYTES: usize = SALT_BYTES + NONCE_BYTES + LENGTH_BYTES;
const TAG_BYTES: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContainerError {
    TooShort,
    TooLarge,
    InvalidLength,
    Authentication,
    Crypto,
}

pub fn open_container(blob: &[u8], key: &[u8; 32]) -> Result<Vec<u8>, ContainerError> {
    if blob.len() < HEADER_BYTES + TAG_BYTES {
        return Err(ContainerError::TooShort);
    }
    if blob.len() > MAX_CONTAINER_BYTES {
        return Err(ContainerError::TooLarge);
    }
    let plaintext_len = u32::from_le_bytes(
        blob[28..32]
            .try_into()
            .map_err(|_| ContainerError::InvalidLength)?,
    ) as usize;
    if plaintext_len == 0 || HEADER_BYTES + plaintext_len + TAG_BYTES != blob.len() {
        return Err(ContainerError::InvalidLength);
    }
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| ContainerError::Crypto)?;
    cipher
        .decrypt(
            Nonce::from_slice(&blob[SALT_BYTES..SALT_BYTES + NONCE_BYTES]),
            &blob[HEADER_BYTES..],
        )
        .map_err(|_| ContainerError::Authentication)
}

pub fn seal_container(
    salt: &[u8; SALT_BYTES],
    nonce: &[u8; NONCE_BYTES],
    plaintext: &[u8],
    key: &[u8; 32],
) -> Result<Vec<u8>, ContainerError> {
    seal_inner(salt, nonce, plaintext, key)
}

pub fn reseal_container(
    salt: &[u8; SALT_BYTES],
    nonce: &[u8; NONCE_BYTES],
    plaintext: &[u8],
    key: &[u8; 32],
) -> Result<Vec<u8>, ContainerError> {
    seal_inner(salt, nonce, plaintext, key)
}

fn seal_inner(
    salt: &[u8; SALT_BYTES],
    nonce: &[u8; NONCE_BYTES],
    plaintext: &[u8],
    key: &[u8; 32],
) -> Result<Vec<u8>, ContainerError> {
    if plaintext.is_empty() || plaintext.len() > u32::MAX as usize {
        return Err(ContainerError::InvalidLength);
    }
    let total = HEADER_BYTES
        .checked_add(plaintext.len())
        .and_then(|n| n.checked_add(TAG_BYTES))
        .ok_or(ContainerError::TooLarge)?;
    if total > MAX_CONTAINER_BYTES {
        return Err(ContainerError::TooLarge);
    }
    let mut blob = Vec::with_capacity(total);
    blob.extend_from_slice(salt);
    blob.extend_from_slice(nonce);
    blob.extend_from_slice(&(plaintext.len() as u32).to_le_bytes());
    let start = blob.len();
    blob.extend_from_slice(plaintext);
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| ContainerError::Crypto)?;
    let tag = cipher
        .encrypt_in_place_detached(Nonce::from_slice(nonce), &[], &mut blob[start..])
        .map_err(|_| ContainerError::Crypto)?;
    blob.extend_from_slice(&tag);
    Ok(blob)
}
