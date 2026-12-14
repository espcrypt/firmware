
use esp_nvs::{Key, Nvs, error::Error, platform::Platform};
use espcrypt_vault_core::{StoreError, VaultStorage};

pub const NVS_PARTITION_OFFSET: usize = 0x9000;
pub const NVS_PARTITION_SIZE: usize = 0x30000;

static NVS_SIZE: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(NVS_PARTITION_SIZE);

pub fn nvs_size() -> usize {
    NVS_SIZE.load(core::sync::atomic::Ordering::Relaxed)
}

pub fn nvs_region(flash: &mut esp_storage::FlashStorage) -> (usize, usize) {
    use esp_bootloader_esp_idf::partitions::{
        DataPartitionSubType, PARTITION_TABLE_MAX_LEN, PartitionType, read_partition_table,
    };
    let mut buffer = [0u8; PARTITION_TABLE_MAX_LEN];
    let region = read_partition_table(flash, &mut buffer)
        .ok()
        .and_then(|table| {
            table
                .find_partition(PartitionType::Data(DataPartitionSubType::Nvs))
                .ok()
                .flatten()
        })
        .map(|entry| (entry.offset() as usize, entry.len() as usize))
        .filter(|(offset, size)| *offset == NVS_PARTITION_OFFSET && *size >= NVS_PARTITION_SIZE && size % 0x1000 == 0)
        .unwrap_or((NVS_PARTITION_OFFSET, NVS_PARTITION_SIZE));
    NVS_SIZE.store(region.1, core::sync::atomic::Ordering::Relaxed);
    region
}

pub const VAULT_NAMESPACE: Key = Key::from_str("vault");
pub const RADIO_NAMESPACE: Key = Key::from_str("radio");
pub const PASSKEY_NAMESPACE: Key = Key::from_str("passkey");
/// Slots (TOTP secrets and passwords typed with BOOT). They are kept outside the
/// passphrase vault so espvault types them right after plugging in, without the app.
pub const LED_NAMESPACE: Key = Key::from_str("led");
pub const SLOT_NAMESPACE: Key = Key::from_str("slots");
pub const SLOT_KEY: Key = Key::from_str("list");
const SEALED_KEY: Key = Key::from_str("sealed");
const REVISION_KEY: Key = Key::from_str("rev");
const PIN_FAILURES_KEY: Key = Key::from_str("pin_fail");

pub struct PersistentStore<T: Platform> {
    nvs: Nvs<T>,
    resident_sequence: u32,
}

impl<T: Platform> VaultStorage for PersistentStore<T> {
    #[cfg(any(feature = "chip-s3", feature = "chip-c3"))]
    async fn accelerated_key(&mut self, pin: &[u8], salt: &[u8; 16]) -> Option<[u8; 32]> {
        const TRIAL_ROUNDS: u32 = 200;
        let trial = crate::sha_hw::derive_key(pin, salt, TRIAL_ROUNDS).await?;
        if trial != espcrypt_vault_core::derive_key_rounds_async(pin, salt, TRIAL_ROUNDS).await {
            return None;
        }
        crate::sha_hw::derive_key(pin, salt, espcrypt_vault_core::PBKDF2_ROUNDS).await
    }

    fn sealed(&mut self) -> Result<Option<alloc::vec::Vec<u8>>, StoreError> {
        self.read_blob(&VAULT_NAMESPACE, &SEALED_KEY)
            .map_err(|_| StoreError::Flash)
    }

    fn write_sealed_and_revision(&mut self, blob: &[u8], revision: u32) -> Result<(), StoreError> {
        self.write_blob(&VAULT_NAMESPACE, &SEALED_KEY, blob)
            .and_then(|()| self.write_u32(&VAULT_NAMESPACE, &REVISION_KEY, revision))
            .map_err(|_| StoreError::Flash)
    }

    fn revision(&mut self) -> Result<u32, StoreError> {
        self.read_u32(&VAULT_NAMESPACE, &REVISION_KEY)
            .map(|revision| revision.unwrap_or(0))
            .map_err(|_| StoreError::Flash)
    }

    fn pin_failures(&mut self) -> Result<u8, StoreError> {
        self.read_u8(&VAULT_NAMESPACE, &PIN_FAILURES_KEY)
            .map(|failures| failures.unwrap_or(0))
            .map_err(|_| StoreError::Flash)
    }

    fn set_pin_failures(&mut self, failures: u8) -> Result<(), StoreError> {
        self.write_u8(&VAULT_NAMESPACE, &PIN_FAILURES_KEY, failures)
            .map_err(|_| StoreError::Flash)
    }

    fn import_backup(&mut self, blob: &[u8], revision: u32) -> Result<(), StoreError> {
        self.write_blob(&VAULT_NAMESPACE, &SEALED_KEY, blob)
            .and_then(|()| self.write_u32(&VAULT_NAMESPACE, &REVISION_KEY, revision))
            .and_then(|()| self.write_u8(&VAULT_NAMESPACE, &PIN_FAILURES_KEY, 0))
            .map_err(|_| StoreError::Flash)
    }
}

impl<T: Platform> PersistentStore<T> {
    pub fn open(flash: T, offset: usize, size: usize) -> Result<Self, Error> {
        let mut nvs = Nvs::new(offset, size, flash)?;
        let mut resident_sequence = 0;
        for slot in 0..50 {
            let key = resident_key(slot);
            if let Ok(blob) = nvs.get::<alloc::vec::Vec<u8>>(&PASSKEY_NAMESPACE, &key)
                && blob.len() == 396
            {
                resident_sequence = resident_sequence.max(u32::from_le_bytes([
                    blob[392], blob[393], blob[394], blob[395],
                ]));
            }
        }
        Ok(Self {
            nvs,
            resident_sequence,
        })
    }

    pub fn next_resident_sequence(&mut self) -> u32 {
        self.resident_sequence = self.resident_sequence.wrapping_add(1);
        self.resident_sequence
    }

    pub fn set_resident_sequence(&mut self, value: u32) {
        self.resident_sequence = value;
    }

    pub fn read_blob(
        &mut self,
        namespace: &Key,
        key: &Key,
    ) -> Result<Option<alloc::vec::Vec<u8>>, Error> {
        match self.nvs.get(namespace, key) {
            Ok(value) => Ok(Some(value)),
            Err(Error::KeyNotFound | Error::NamespaceNotFound) => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub fn write_blob(&mut self, namespace: &Key, key: &Key, value: &[u8]) -> Result<(), Error> {
        self.nvs.set(namespace, key, value)
    }

    pub fn read_u8(&mut self, namespace: &Key, key: &Key) -> Result<Option<u8>, Error> {
        match self.nvs.get(namespace, key) {
            Ok(value) => Ok(Some(value)),
            Err(Error::KeyNotFound | Error::NamespaceNotFound) => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub fn write_u8(&mut self, namespace: &Key, key: &Key, value: u8) -> Result<(), Error> {
        self.nvs.set(namespace, key, value)
    }

    pub fn read_u32(&mut self, namespace: &Key, key: &Key) -> Result<Option<u32>, Error> {
        match self.nvs.get(namespace, key) {
            Ok(value) => Ok(Some(value)),
            Err(Error::KeyNotFound | Error::NamespaceNotFound) => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub fn write_u32(&mut self, namespace: &Key, key: &Key, value: u32) -> Result<(), Error> {
        self.nvs.set(namespace, key, value)
    }

    pub fn read_string(
        &mut self,
        namespace: &Key,
        key: &Key,
    ) -> Result<Option<alloc::string::String>, Error> {
        match self.nvs.get(namespace, key) {
            Ok(value) => Ok(Some(value)),
            Err(Error::KeyNotFound | Error::NamespaceNotFound) => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub fn write_string(&mut self, namespace: &Key, key: &Key, value: &str) -> Result<(), Error> {
        self.nvs.set(namespace, key, value)
    }

    pub fn delete(&mut self, namespace: &Key, key: &Key) -> Result<(), Error> {
        self.nvs.delete(namespace, key)
    }

    pub fn erase_namespace(&mut self, namespace: &Key) -> Result<(), Error> {
        let keys: alloc::vec::Vec<Key> = self
            .nvs
            .keys()
            .filter_map(|entry| match entry {
                Ok((found_namespace, key)) if &found_namespace == namespace => Some(key),
                _ => None,
            })
            .collect();
        for key in keys {
            self.nvs.delete(namespace, &key)?;
        }
        Ok(())
    }

    pub fn entry_counts(&mut self) -> Option<(u32, u32, u32)> {
        let stats = self.nvs.statistics().ok()?.entries_overall;
        let used = stats.written;
        let free = stats.empty;
        Some((used, free, used + free))
    }
}

fn resident_key(slot: usize) -> Key {
    Key::from_slice(&[
        b'r',
        b'k',
        b'0' + (slot / 10) as u8,
        b'0' + (slot % 10) as u8,
    ])
}
