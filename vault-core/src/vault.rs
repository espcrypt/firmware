use alloc::vec::Vec;

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use zeroize::Zeroize;

use crate::{
    ContainerError, MAX_CONTAINER_BYTES, derive_key_async, open_container, reseal_container,
    seal_container,
};

const SALT_BYTES: usize = 16;
const NONCE_BYTES: usize = 12;
const HEADER_BYTES: usize = SALT_BYTES + NONCE_BYTES + 4;
const TAG_BYTES: usize = 16;
const PIN_MIN: usize = 4;
const PIN_MAX: usize = 64;

pub trait VaultStorage {
    fn sealed(&mut self) -> Result<Option<Vec<u8>>, StoreError>;
    fn write_sealed_and_revision(&mut self, blob: &[u8], revision: u32) -> Result<(), StoreError>;
    fn revision(&mut self) -> Result<u32, StoreError>;
    fn pin_failures(&mut self) -> Result<u8, StoreError>;
    fn set_pin_failures(&mut self, failures: u8) -> Result<(), StoreError>;
    fn import_backup(&mut self, blob: &[u8], revision: u32) -> Result<(), StoreError>;
    fn accelerated_key(
        &mut self,
        _pin: &[u8],
        _salt: &[u8; 16],
    ) -> impl core::future::Future<Output = Option<[u8; 32]>> {
        core::future::ready(None)
    }
}

pub trait RandomSource {
    fn fill_random(&mut self, out: &mut [u8]);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreError {
    Flash,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultError {
    InvalidPin,
    AlreadyInitialized,
    NotInitialized,
    NotUnlocked,
    InvalidContainer,
    InvalidObjects,
    Storage(StoreError),
    Container(ContainerError),
}

impl From<StoreError> for VaultError {
    fn from(value: StoreError) -> Self {
        Self::Storage(value)
    }
}

impl From<ContainerError> for VaultError {
    fn from(value: ContainerError) -> Self {
        Self::Container(value)
    }
}

/// The key for data that is written now. There is nothing to check it against
/// yet, and a wrong key would lose the data: the accelerator has to give the
/// same key twice, otherwise software makes it.
async fn new_key<S: VaultStorage>(store: &mut S, pin: &[u8], salt: &[u8; SALT_BYTES]) -> [u8; 32] {
    let mut first = store.accelerated_key(pin, salt).await;
    let mut second = if first.is_some() { store.accelerated_key(pin, salt).await } else { None };
    let key = if first == second { first } else { None };
    first.zeroize();
    second.zeroize();
    match key {
        Some(key) => key,
        None => derive_key_async(pin, salt).await,
    }
}

async fn unlock_key<S: VaultStorage>(
    store: &mut S,
    blob: &[u8],
    pin: &[u8],
    salt: &[u8; SALT_BYTES],
) -> [u8; 32] {
    let Some(mut first) = store.accelerated_key(pin, salt).await else {
        return derive_key_async(pin, salt).await;
    };
    if let Ok(mut plaintext) = open_container(blob, &first) {
        plaintext.zeroize();
        return first;
    }
    let mut second = store.accelerated_key(pin, salt).await;
    let repeated = second == Some(first);
    second.zeroize();
    if repeated {
        return first;
    }
    first.zeroize();
    derive_key_async(pin, salt).await
}

pub struct Vault {
    key: [u8; 32],
    salt: [u8; SALT_BYTES],
    plaintext: Vec<u8>,
    revision: u32,
    unlocked: bool,
}

impl Vault {
    pub const fn new() -> Self {
        Self {
            key: [0; 32],
            salt: [0; SALT_BYTES],
            plaintext: Vec::new(),
            revision: 0,
            unlocked: false,
        }
    }

    pub const fn is_unlocked(&self) -> bool {
        self.unlocked
    }

    pub const fn revision(&self) -> u32 {
        self.revision
    }

    pub fn objects_json(&self) -> Result<&[u8], VaultError> {
        if !self.unlocked {
            return Err(VaultError::NotUnlocked);
        }
        Ok(&self.plaintext)
    }

    pub fn seal_session_payload<R: RandomSource>(
        &self,
        rng: &mut R,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, VaultError> {
        if !self.unlocked {
            return Err(VaultError::NotUnlocked);
        }
        let mut nonce = [0u8; NONCE_BYTES];
        rng.fill_random(&mut nonce);
        let cipher = Aes256Gcm::new_from_slice(&self.key)
            .map_err(|_| VaultError::Container(ContainerError::Crypto))?;
        let mut encrypted = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| VaultError::Container(ContainerError::Crypto))?;
        let mut output = Vec::with_capacity(NONCE_BYTES + encrypted.len());
        output.extend_from_slice(&nonce);
        output.extend_from_slice(&encrypted);
        encrypted.zeroize();
        nonce.zeroize();
        Ok(output)
    }

    pub fn open_session_payload(&self, aad: &[u8], wrapped: &[u8]) -> Result<Vec<u8>, VaultError> {
        if !self.unlocked {
            return Err(VaultError::NotUnlocked);
        }
        if wrapped.len() < NONCE_BYTES + TAG_BYTES {
            return Err(VaultError::InvalidContainer);
        }
        let cipher = Aes256Gcm::new_from_slice(&self.key)
            .map_err(|_| VaultError::Container(ContainerError::Crypto))?;
        cipher
            .decrypt(
                Nonce::from_slice(&wrapped[..NONCE_BYTES]),
                Payload {
                    msg: &wrapped[NONCE_BYTES..],
                    aad,
                },
            )
            .map_err(|_| VaultError::Container(ContainerError::Authentication))
    }

    pub async fn setup<S: VaultStorage, R: RandomSource>(
        &mut self,
        store: &mut S,
        rng: &mut R,
        pin: &[u8],
    ) -> Result<(), VaultError> {
        validate_pin(pin)?;
        if store.sealed()?.is_some() {
            return Err(VaultError::AlreadyInitialized);
        }
        self.write_with_new_pin(store, rng, pin, b"[]").await
    }

    pub async fn unlock<S: VaultStorage>(
        &mut self,
        store: &mut S,
        pin: &[u8],
    ) -> Result<(), VaultError> {
        validate_pin(pin)?;
        let mut blob = store.sealed()?.ok_or(VaultError::NotInitialized)?;
        if blob.len() < HEADER_BYTES + TAG_BYTES || blob.len() > MAX_CONTAINER_BYTES {
            blob.zeroize();
            return Err(VaultError::InvalidContainer);
        }
        let mut salt = [0u8; SALT_BYTES];
        salt.copy_from_slice(&blob[..SALT_BYTES]);
        let mut key = unlock_key(store, &blob, pin, &salt).await;
        let opened = open_container(&blob, &key);
        let plaintext = match opened {
            Ok(value) => value,
            Err(error) => {
                key.zeroize();
                salt.zeroize();
                blob.zeroize();
                let failures = store.pin_failures()?.saturating_add(1);
                store.set_pin_failures(failures)?;
                return Err(VaultError::Container(error));
            }
        };
        if !is_object_array(&plaintext) {
            let mut plaintext = plaintext;
            plaintext.zeroize();
            key.zeroize();
            salt.zeroize();
            blob.zeroize();
            let failures = store.pin_failures()?.saturating_add(1);
            store.set_pin_failures(failures)?;
            return Err(VaultError::InvalidObjects);
        }

        let revision = match store.revision() {
            Ok(revision) => revision,
            Err(error) => {
                key.zeroize();
                salt.zeroize();
                blob.zeroize();
                return Err(VaultError::Storage(error));
            }
        };
        blob.zeroize();
        self.lock();
        self.key.copy_from_slice(&key);
        self.salt.copy_from_slice(&salt);
        key.zeroize();
        salt.zeroize();
        self.plaintext = plaintext;
        self.revision = revision;
        self.unlocked = true;
        let _ = store.set_pin_failures(0);
        Ok(())
    }

    pub async fn replace_objects<S: VaultStorage, R: RandomSource>(
        &mut self,
        store: &mut S,
        rng: &mut R,
        objects_json: &[u8],
    ) -> Result<(), VaultError> {
        self.replace_objects_owned(store, rng, objects_json.to_vec()).await
    }

    pub async fn replace_objects_owned<S: VaultStorage, R: RandomSource>(
        &mut self,
        store: &mut S,
        rng: &mut R,
        mut objects_json: Vec<u8>,
    ) -> Result<(), VaultError> {
        let result = self.replace_objects_inner(store, rng, &objects_json).await;
        if result.is_ok() {
            self.plaintext.zeroize();
            self.plaintext = objects_json;
        } else {
            objects_json.zeroize();
        }
        result
    }

    async fn replace_objects_inner<S: VaultStorage, R: RandomSource>(
        &mut self,
        store: &mut S,
        rng: &mut R,
        objects_json: &[u8],
    ) -> Result<(), VaultError> {
        if !self.unlocked {
            return Err(VaultError::NotUnlocked);
        }
        if !is_object_array(objects_json) {
            return Err(VaultError::InvalidObjects);
        }
        if objects_json.len() + HEADER_BYTES + TAG_BYTES > MAX_CONTAINER_BYTES {
            return Err(VaultError::Container(ContainerError::TooLarge));
        }

        let mut nonce = [0u8; NONCE_BYTES];
        rng.fill_random(&mut nonce);
        let blob = reseal_container(&self.salt, &nonce, objects_json, &self.key)?;
        let revision = self.revision.wrapping_add(1);
        store.write_sealed_and_revision(&blob, revision)?;
        self.revision = revision;
        nonce.zeroize();
        Ok(())
    }

    pub async fn change_pin<S: VaultStorage, R: RandomSource>(
        &mut self,
        store: &mut S,
        rng: &mut R,
        new_pin: &[u8],
    ) -> Result<(), VaultError> {
        if !self.unlocked {
            return Err(VaultError::NotUnlocked);
        }
        validate_pin(new_pin)?;
        let mut plaintext = self.plaintext.clone();
        let result = self
            .write_with_new_pin(store, rng, new_pin, &plaintext)
            .await;
        plaintext.zeroize();
        result
    }

    pub fn import_backup<S: VaultStorage>(
        &mut self,
        store: &mut S,
        blob: &[u8],
        revision: u32,
    ) -> Result<bool, VaultError> {
        if blob.len() < HEADER_BYTES + TAG_BYTES || blob.len() > MAX_CONTAINER_BYTES {
            return Err(VaultError::InvalidContainer);
        }
        let plaintext_len = u32::from_le_bytes(
            blob[28..32]
                .try_into()
                .map_err(|_| VaultError::InvalidContainer)?,
        ) as usize;
        if plaintext_len == 0 || HEADER_BYTES + plaintext_len + TAG_BYTES != blob.len() {
            return Err(VaultError::InvalidContainer);
        }

        store.import_backup(blob, revision)?;
        let mut reloaded = false;
        if self.unlocked && blob[..SALT_BYTES] == self.salt {
            if let Ok(mut plaintext) = open_container(blob, &self.key) {
                if is_object_array(&plaintext) {
                    self.plaintext.zeroize();
                    self.plaintext = plaintext;
                    self.revision = revision;
                    reloaded = true;
                } else {
                    plaintext.zeroize();
                }
            }
        }
        if !reloaded {
            self.lock();
            self.revision = revision;
        }
        Ok(reloaded)
    }

    pub fn lock(&mut self) {
        self.key.zeroize();
        self.salt.zeroize();
        self.plaintext.zeroize();
        self.plaintext.clear();
        self.unlocked = false;
    }

    async fn write_with_new_pin<S: VaultStorage, R: RandomSource>(
        &mut self,
        store: &mut S,
        rng: &mut R,
        pin: &[u8],
        plaintext: &[u8],
    ) -> Result<(), VaultError> {
        if !is_object_array(plaintext) {
            return Err(VaultError::InvalidObjects);
        }
        let mut salt = [0u8; SALT_BYTES];
        let mut nonce = [0u8; NONCE_BYTES];
        rng.fill_random(&mut salt);
        rng.fill_random(&mut nonce);
        let mut key = new_key(store, pin, &salt).await;
        let blob = match seal_container(&salt, &nonce, plaintext, &key) {
            Ok(blob) => blob,
            Err(error) => {
                key.zeroize();
                salt.zeroize();
                nonce.zeroize();
                return Err(VaultError::Container(error));
            }
        };
        let revision = match store.revision() {
            Ok(revision) => revision.wrapping_add(1),
            Err(error) => {
                key.zeroize();
                salt.zeroize();
                nonce.zeroize();
                return Err(VaultError::Storage(error));
            }
        };
        if let Err(error) = store.write_sealed_and_revision(&blob, revision) {
            key.zeroize();
            salt.zeroize();
            nonce.zeroize();
            return Err(VaultError::Storage(error));
        }

        self.lock();
        self.key.copy_from_slice(&key);
        self.salt.copy_from_slice(&salt);
        self.plaintext.extend_from_slice(plaintext);
        self.revision = revision;
        self.unlocked = true;
        key.zeroize();
        salt.zeroize();
        nonce.zeroize();
        let _ = store.set_pin_failures(0);
        Ok(())
    }
}

impl Default for Vault {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for Vault {
    fn drop(&mut self) {
        self.lock();
    }
}

fn validate_pin(pin: &[u8]) -> Result<(), VaultError> {
    if (PIN_MIN..=PIN_MAX).contains(&pin.len()) {
        Ok(())
    } else {
        Err(VaultError::InvalidPin)
    }
}

// Checks the shape without building it: a JSON tree of a large container
// takes more memory than an ESP32-C3 has next to Wi-Fi.
fn is_object_array(data: &[u8]) -> bool {
    serde_json::from_slice::<Vec<serde::de::IgnoredAny>>(data).is_ok()
}

/// Number of entries in a container, counted without building them.
pub fn count_objects(data: &[u8]) -> usize {
    serde_json::from_slice::<Vec<serde::de::IgnoredAny>>(data)
        .map(|rows| rows.len())
        .unwrap_or(0)
}
