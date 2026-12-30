use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{AeadInPlace, KeyInit},
};
use alloc::vec::Vec;
use esp_nvs::{Key, Nvs, error::Error, platform::Platform};
use espcrypt_vault_core::{StoreError, VaultStorage};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroize;

use crate::devkey::DeviceKey;

pub const NVS_PARTITION_OFFSET: usize = 0x9000;
pub const NVS_PARTITION_SIZE: usize = 0x30000;

static NVS_SIZE: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(NVS_PARTITION_SIZE);

pub fn nvs_size() -> usize {
    NVS_SIZE.load(core::sync::atomic::Ordering::Relaxed)
}

/// How much storage this board has. `Spread` puts it where it is in flash.
pub fn nvs_region(flash: &mut esp_storage::FlashStorage) -> usize {
    let mut chip = crate::settle::Chip(esp_storage::FlashStorage::new());
    if let Some(size) = crate::settle::run(&mut chip) {
        NVS_SIZE.store(size, core::sync::atomic::Ordering::Relaxed);
        return size;
    }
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
    let size = region.1.min(crate::layout::SMALL);
    NVS_SIZE.store(size, core::sync::atomic::Ordering::Relaxed);
    size
}

pub const VAULT_NAMESPACE: Key = Key::from_str("vault");
pub const RADIO_NAMESPACE: Key = Key::from_str("radio");
/// The way to computers that are not on this network, with the key for it.
pub const TAILNET_KEY: Key = Key::from_str("tail");
pub const PASSKEY_NAMESPACE: Key = Key::from_str("passkey");
/// Slots (TOTP secrets and passwords typed with BOOT). They are kept outside the
/// passphrase vault so espvault types them right after plugging in, without the app.
pub const LED_NAMESPACE: Key = Key::from_str("led");
pub const SLOT_NAMESPACE: Key = Key::from_str("slots");
pub const SLOT_KEY: Key = Key::from_str("list");
pub const PW_NAMESPACE: Key = Key::from_str("pw");
pub const PW_KEY: Key = Key::from_str("db");
const SEALED_KEY: Key = Key::from_str("sealed");
/// The items of the vault, each sealed on its own (vault-core/src/items.rs).
/// Their key is in the list, and the list is sealed with the chip key too.
const ITEM_NAMESPACE: Key = Key::from_str("items");
/// A container that came in from a backup or a mirror, until it is opened.
const PART_NAMESPACE: Key = Key::from_str("parts");
const MAX_PARTS: usize = espcrypt_vault_core::MAX_CONTAINER_BYTES.div_ceil(espcrypt_vault_core::PART_BYTES);
const REVISION_KEY: Key = Key::from_str("rev");
const PIN_FAILURES_KEY: Key = Key::from_str("pin_fail");
const WIPE_CODE_KEY: Key = Key::from_str("wipe");
/// Where the check value of the chip key is kept.
const CHIP_KEY_NAMESPACE: Key = Key::from_str("chipkey");
const CHIP_KEY_CHECK: Key = Key::from_str("check");

/// Entries sealed with the chip key once the chip has one: they are kept
/// under the same name with `~` in front. Everything else stays as it is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Blob,
    Text,
}

fn secret_entries() -> Vec<(Key, Key, Kind)> {
    let mut entries = alloc::vec![
        (VAULT_NAMESPACE, SEALED_KEY, Kind::Blob),
        (VAULT_NAMESPACE, WIPE_CODE_KEY, Kind::Blob),
        (PASSKEY_NAMESPACE, Key::from_str("master"), Kind::Blob),
        (PASSKEY_NAMESPACE, Key::from_str("pin"), Kind::Blob),
        (SLOT_NAMESPACE, SLOT_KEY, Kind::Blob),
        (RADIO_NAMESPACE, Key::from_str("wpass"), Kind::Text),
        (RADIO_NAMESPACE, Key::from_str("wpass2"), Kind::Text),
        (RADIO_NAMESPACE, TAILNET_KEY, Kind::Blob),
    ];
    for slot in 0..50 {
        entries.push((PASSKEY_NAMESPACE, resident_key(slot), Kind::Blob));
    }
    for index in 0..MAX_PARTS {
        entries.push((PART_NAMESPACE, part_key(0, index), Kind::Blob));
        entries.push((PART_NAMESPACE, part_key(1, index), Kind::Blob));
    }
    for slot in 0..8u8 {
        entries.push((RADIO_NAMESPACE, Key::from_slice(&[b'c', b'0' + slot]), Kind::Blob));
    }
    entries
}

fn item_key(slot: u16) -> Key {
    Key::from_slice(alloc::format!("i{slot}").as_bytes())
}

fn part_key(side: u8, index: usize) -> Key {
    Key::from_slice(alloc::format!("b{side}{index}").as_bytes())
}

/// How many items this board takes. The list of them is in memory while the
/// storage is open, and once more while it is saved.
pub fn item_limit() -> usize {
    match crate::layout::spread() {
        true if cfg!(feature = "chip-c3") => 500,
        true => espcrypt_vault_core::MAX_ITEMS,
        false => 250,
    }
}

fn store_error(error: Error) -> StoreError {
    match error {
        Error::FlashFull => StoreError::Full,
        Error::OutOfMemory => StoreError::Memory,
        _ => StoreError::Flash,
    }
}

/// The largest container this board takes: the items in it are kept next to
/// passwords, passkeys and settings.
pub fn container_limit() -> usize {
    match nvs_size() {
        0x20_0000.. => espcrypt_vault_core::MAX_CONTAINER_BYTES,
        // A board with a screen: 1 MB.
        0x10_0000.. => 448 * 1024,
        0x60000.. => 128 * 1024,
        _ => 64 * 1024,
    }
}

fn key_len(key: &Key) -> usize {
    key.as_bytes().iter().position(|byte| *byte == 0).unwrap_or(15)
}

fn is_secret(namespace: &Key, key: &Key) -> bool {
    let name = &key.as_bytes()[..key_len(key)];
    if *namespace == VAULT_NAMESPACE {
        name == b"sealed" || name == b"wipe"
    } else if *namespace == PASSKEY_NAMESPACE {
        name == b"master"
            || name == b"pin"
            || (name.len() == 4
                && name.starts_with(b"rk")
                && name[2].is_ascii_digit()
                && name[3].is_ascii_digit()
                && (name[2] - b'0') * 10 + (name[3] - b'0') < 50)
    } else if *namespace == PART_NAMESPACE {
        name.starts_with(b"b")
    } else if *namespace == SLOT_NAMESPACE {
        name == b"list"
    } else if *namespace == RADIO_NAMESPACE {
        name == b"wpass" || name == b"wpass2" || name == b"tail" || (name.len() == 2 && name[0] == b'c' && (b'0'..b'8').contains(&name[1]))
    } else {
        false
    }
}

fn sealed_name(key: &Key) -> Key {
    let len = key_len(key).min(14);
    let mut name = [0u8; 15];
    name[0] = b'~';
    name[1..=len].copy_from_slice(&key.as_bytes()[..len]);
    Key::from_slice(&name[..=len])
}

const SEAL_VERSION: u8 = 1;
const SEAL_HEADER: usize = 1 + 12;
const SEAL_TAG: usize = 16;

fn derive(key: &[u8; 32], label: &[u8]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC takes any key length");
    mac.update(label);
    mac.finalize().into_bytes().into()
}

/// How the entries of `secret_entries` are kept.
enum Guard {
    /// The chip has no key: everything is kept as before.
    Off,
    /// Sealed with keys made from the chip key.
    On { seal: [u8; 32], nonce: [u8; 32] },
    /// The chip key cannot be used, or does not match what is stored:
    /// sealed entries are not read and secret entries are not written, so
    /// nothing is lost or replaced.
    Fault,
}

/// What the app is told about the chip key.
pub struct ChipKeyStatus {
    pub state: &'static str,
    pub note: Option<&'static str>,
    /// Secret entries still kept without the chip key.
    pub plain: u32,
}

pub struct PersistentStore<T: Platform> {
    nvs: Nvs<T>,
    resident_sequence: u32,
    guard: Guard,
    note: Option<&'static str>,
    plain: u32,
}

impl<T: Platform> VaultStorage for PersistentStore<T> {
    #[cfg(any(feature = "chip-s3", feature = "chip-c3"))]
    async fn accelerated_key(&mut self, pin: &[u8], salt: &[u8; 16]) -> Option<[u8; 32]> {
        use crate::sha_hw::{Blocks, KDF_MODE, derive_key};
        use core::sync::atomic::Ordering;
        use zeroize::Zeroize;
        const TRIAL_ROUNDS: u32 = 200;
        let mut expected = espcrypt_vault_core::derive_key_rounds_async(pin, salt, TRIAL_ROUNDS).await;
        let mut found = None;
        for (blocks, mode) in [(Blocks::Tail, 1), (Blocks::Full, 2)] {
            let mut trial = derive_key(pin, salt, TRIAL_ROUNDS, blocks).await;
            let same = trial == Some(expected);
            trial.zeroize();
            if same {
                found = Some((blocks, mode));
                break;
            }
        }
        expected.zeroize();
        KDF_MODE.store(found.map_or(3, |(_, mode)| mode), Ordering::Relaxed);
        let (blocks, _) = found?;
        derive_key(pin, salt, espcrypt_vault_core::PBKDF2_ROUNDS, blocks).await
    }

    #[cfg(feature = "chip-esp32")]
    async fn accelerated_key(&mut self, pin: &[u8], salt: &[u8; 16]) -> Option<[u8; 32]> {
        use crate::sha_hw::{KDF_MODE, derive_key};
        use core::sync::atomic::Ordering;
        use zeroize::Zeroize;
        const TRIAL_ROUNDS: u32 = 200;
        let mut expected = espcrypt_vault_core::derive_key_rounds_async(pin, salt, TRIAL_ROUNDS).await;
        let mut trial = derive_key(pin, salt, TRIAL_ROUNDS).await;
        let same = trial == Some(expected);
        expected.zeroize();
        trial.zeroize();
        KDF_MODE.store(if same { 1 } else { 3 }, Ordering::Relaxed);
        if !same {
            return None;
        }
        derive_key(pin, salt, espcrypt_vault_core::PBKDF2_ROUNDS).await
    }

    fn sealed(&mut self) -> Result<Option<alloc::vec::Vec<u8>>, StoreError> {
        self.try_read_blob(&VAULT_NAMESPACE, &SEALED_KEY).map_err(store_error)
    }

    fn write_sealed_and_revision(&mut self, blob: Vec<u8>, revision: u32) -> Result<(), StoreError> {
        self.write_owned(&VAULT_NAMESPACE, &SEALED_KEY, blob)
            .and_then(|()| self.write_u32(&VAULT_NAMESPACE, &REVISION_KEY, revision))
            .map_err(store_error)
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

    fn wipe_code(&mut self) -> Option<Vec<u8>> {
        self.read_blob(&VAULT_NAMESPACE, &WIPE_CODE_KEY).ok().flatten()
    }

    fn keep_wipe_code(&mut self, kept: Option<&[u8]>) -> Result<(), StoreError> {
        match kept {
            Some(kept) => self.write_blob(&VAULT_NAMESPACE, &WIPE_CODE_KEY, kept).map_err(store_error),
            None if self.wipe_code().is_none() => Ok(()),
            None => self.delete(&VAULT_NAMESPACE, &WIPE_CODE_KEY).map_err(store_error),
        }
    }

    fn container_limit(&self) -> usize {
        container_limit()
    }

    fn item_limit(&self) -> usize {
        item_limit()
    }

    fn room(&mut self) -> usize {
        self.room_bytes()
    }

    fn item(&mut self, slot: u16) -> Result<Option<Vec<u8>>, StoreError> {
        self.try_read_blob(&ITEM_NAMESPACE, &item_key(slot)).map_err(store_error)
    }

    fn write_item(&mut self, slot: u16, blob: &[u8]) -> Result<(), StoreError> {
        if matches!(self.guard, Guard::Fault) {
            return Err(StoreError::Flash);
        }
        self.nvs.set(&ITEM_NAMESPACE, &item_key(slot), blob).map_err(store_error)
    }

    fn delete_item(&mut self, slot: u16) -> Result<(), StoreError> {
        self.nvs.delete(&ITEM_NAMESPACE, &item_key(slot)).map_err(store_error)
    }

    fn sweep_items(&mut self, keep: &dyn Fn(u16) -> bool) {
        // A few at a time: the names of all items together took a large block
        // of memory, at the moment there is the least.
        const AT_A_TIME: usize = 64;
        loop {
            let mut gone = [0u16; AT_A_TIME];
            let mut count = 0;
            for (namespace, key) in self.nvs.keys().flatten() {
                if namespace != ITEM_NAMESPACE {
                    continue;
                }
                let slot = core::str::from_utf8(&key.as_bytes()[..key_len(&key)])
                    .ok()
                    .and_then(|name| name.strip_prefix('i'))
                    .and_then(|name| name.parse::<u16>().ok());
                if let Some(slot) = slot.filter(|slot| !keep(*slot)) {
                    gone[count] = slot;
                    count += 1;
                    if count == AT_A_TIME {
                        break;
                    }
                }
            }
            let mut deleted = 0;
            for slot in &gone[..count] {
                deleted += usize::from(self.nvs.delete(&ITEM_NAMESPACE, &item_key(*slot)).is_ok());
            }
            if count < AT_A_TIME || deleted == 0 {
                break;
            }
        }
    }

    fn part(&mut self, side: u8, index: usize) -> Result<Option<Vec<u8>>, StoreError> {
        self.try_read_blob(&PART_NAMESPACE, &part_key(side, index)).map_err(store_error)
    }

    fn write_part(&mut self, side: u8, index: usize, blob: &[u8]) -> Result<(), StoreError> {
        self.write_blob(&PART_NAMESPACE, &part_key(side, index), blob).map_err(store_error)
    }

    fn delete_parts(&mut self, side: u8) {
        for index in 0..MAX_PARTS {
            let _ = self.delete(&PART_NAMESPACE, &part_key(side, index));
        }
    }
}

impl<T: Platform> PersistentStore<T> {
    pub fn open(flash: T, offset: usize, size: usize, chip_key: DeviceKey) -> Result<Self, Error> {
        let nvs = Nvs::new(offset, size, flash)?;
        let mut store = Self {
            nvs,
            resident_sequence: 0,
            guard: Guard::Off,
            note: None,
            plain: 0,
        };
        store.start_guard(chip_key);
        if matches!(store.guard, Guard::On { .. }) {
            // A delete only marks an entry; without this its bytes stay in
            // flash until the page is reused. Zero them, as ESP-IDF's purge
            // mode does: old plain copies must not be readable from the chip.
            store.nvs.set_purge_mode(true);
            store.migrate();
            store.purge_secrets();
            store.plain = store.count_plain();
        }
        let mut resident_sequence = 0;
        for slot in 0..50 {
            let key = resident_key(slot);
            if let Ok(Some(mut blob)) = store.read_blob(&PASSKEY_NAMESPACE, &key) {
                if blob.len() == 396 {
                    resident_sequence = resident_sequence.max(u32::from_le_bytes([
                        blob[392], blob[393], blob[394], blob[395],
                    ]));
                }
                blob.zeroize();
            }
        }
        store.resident_sequence = resident_sequence;
        Ok(store)
    }

    /// Whether what is kept here is sealed with the chip key: then the
    /// passphrase container only leaves this board while it is unlocked.
    pub fn chip_protected(&self) -> bool {
        !matches!(self.guard, Guard::Off)
    }

    pub fn chip_key_status(&self) -> ChipKeyStatus {
        ChipKeyStatus {
            state: match self.guard {
                Guard::Off => "absent",
                Guard::On { .. } if self.plain == 0 => "on",
                Guard::On { .. } => "partial",
                Guard::Fault => "fault",
            },
            note: self.note,
            plain: self.plain,
        }
    }

    fn any_sealed_entry(&mut self) -> Result<bool, Error> {
        for entry in self.nvs.keys() {
            let (_, key) = entry?;
            if key.as_bytes()[0] == b'~' {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn start_guard(&mut self, chip_key: DeviceKey) {
        let sealed = self.any_sealed_entry();
        self.guard = match chip_key {
            DeviceKey::Absent => match sealed {
                Ok(false) => Guard::Off,
                Ok(true) => {
                    self.note = Some("data here is sealed with a chip key that this chip does not offer");
                    Guard::Fault
                }
                Err(_) => {
                    self.note = Some("storage could not be checked");
                    Guard::Fault
                }
            },
            DeviceKey::Fault(reason) => {
                self.note = Some(reason);
                if matches!(sealed, Ok(false)) { Guard::Off } else { Guard::Fault }
            }
            DeviceKey::Ready(mut chip) => {
                let mut seal = derive(&chip, b"espcrypt seal v1");
                let mut nonce = derive(&chip, b"espcrypt nonce v1");
                let mut check_full = derive(&chip, b"espcrypt check v1");
                chip.zeroize();
                let mut check = [0u8; 16];
                check.copy_from_slice(&check_full[..16]);
                check_full.zeroize();
                let stored: Result<Vec<u8>, Error> = self.nvs.get(&CHIP_KEY_NAMESPACE, &CHIP_KEY_CHECK);
                let guard = match (stored, sealed) {
                    (Ok(value), _) if value.as_slice() == check.as_slice() => Guard::On { seal, nonce },
                    (Ok(_), _) => {
                        self.note = Some("the chip key does not match the data on this board");
                        Guard::Fault
                    }
                    (Err(Error::KeyNotFound | Error::NamespaceNotFound), Ok(false)) => {
                        let written = self
                            .nvs
                            .set(&CHIP_KEY_NAMESPACE, &CHIP_KEY_CHECK, check.as_slice())
                            .and_then(|()| self.nvs.get::<Vec<u8>>(&CHIP_KEY_NAMESPACE, &CHIP_KEY_CHECK));
                        match written {
                            Ok(value) if value.as_slice() == check.as_slice() => Guard::On { seal, nonce },
                            _ => {
                                self.note = Some("could not start using the chip key");
                                let _ = self.nvs.delete(&CHIP_KEY_NAMESPACE, &CHIP_KEY_CHECK);
                                Guard::Off
                            }
                        }
                    }
                    (Err(Error::KeyNotFound | Error::NamespaceNotFound), _) => {
                        self.note = Some("data here is sealed, but its chip key check is missing");
                        Guard::Fault
                    }
                    (Err(_), _) => {
                        self.note = Some("storage could not be checked");
                        Guard::Fault
                    }
                };
                // The guard holds its own copy.
                seal.zeroize();
                nonce.zeroize();
                guard
            }
        };
    }

    fn aad(namespace: &Key, key: &Key) -> [u8; 40] {
        let mut aad = [0u8; 40];
        aad[..8].copy_from_slice(b"espcrypt");
        aad[8..24].copy_from_slice(namespace.as_bytes());
        aad[24..].copy_from_slice(key.as_bytes());
        aad
    }

    fn digest(&self, namespace: &Key, key: &Key, plain: &[u8]) -> Result<[u8; 32], Error> {
        let Guard::On { nonce, .. } = &self.guard else {
            return Err(Error::CorruptedData);
        };
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(nonce).map_err(|_| Error::CorruptedData)?;
        mac.update(namespace.as_bytes());
        mac.update(key.as_bytes());
        mac.update(plain);
        Ok(mac.finalize().into_bytes().into())
    }

    /// Seals `plain` for entry `key`. The nonce is made from the content,
    /// so it never repeats for different data, whatever the random source.
    fn seal(&self, namespace: &Key, key: &Key, plain: &[u8]) -> Result<Vec<u8>, Error> {
        let mut out = Vec::with_capacity(SEAL_HEADER + plain.len() + SEAL_TAG);
        out.extend_from_slice(plain);
        self.seal_owned(namespace, key, out)
    }

    /// The same in the memory the data is in, when that has room for it.
    fn seal_owned(&self, namespace: &Key, key: &Key, mut out: Vec<u8>) -> Result<Vec<u8>, Error> {
        let mut digest = self.digest(namespace, key, &out)?;
        let Guard::On { seal, .. } = &self.guard else {
            return Err(Error::CorruptedData);
        };
        let len = out.len();
        out.reserve_exact(SEAL_HEADER + SEAL_TAG);
        out.resize(len + SEAL_HEADER, 0);
        out.copy_within(..len, SEAL_HEADER);
        out[0] = SEAL_VERSION;
        out[1..SEAL_HEADER].copy_from_slice(&digest[..12]);
        digest.zeroize();
        let cipher = Aes256Gcm::new_from_slice(seal).map_err(|_| Error::CorruptedData)?;
        let (header, body) = out.split_at_mut(SEAL_HEADER);
        let tag = cipher
            .encrypt_in_place_detached(Nonce::from_slice(&header[1..]), &Self::aad(namespace, key), body)
            .map_err(|_| {
                body.zeroize();
                Error::CorruptedData
            })?;
        out.extend_from_slice(&tag);
        Ok(out)
    }

    fn open_sealed(&self, namespace: &Key, key: &Key, mut blob: Vec<u8>) -> Result<Vec<u8>, Error> {
        let Guard::On { seal, .. } = &self.guard else {
            blob.zeroize();
            return Err(Error::CorruptedData);
        };
        if blob.len() < SEAL_HEADER + SEAL_TAG || blob[0] != SEAL_VERSION {
            blob.zeroize();
            return Err(Error::CorruptedData);
        }
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&blob[1..SEAL_HEADER]);
        blob.drain(..SEAL_HEADER);
        let cipher = Aes256Gcm::new_from_slice(seal).map_err(|_| Error::CorruptedData)?;
        match cipher.decrypt_in_place(Nonce::from_slice(&nonce), &Self::aad(namespace, key), &mut blob) {
            Ok(()) => Ok(blob),
            Err(_) => {
                blob.zeroize();
                Err(Error::CorruptedData)
            }
        }
    }

    fn read_plain(&mut self, namespace: &Key, key: &Key, kind: Kind) -> Result<Option<Vec<u8>>, Error> {
        let found = match kind {
            Kind::Blob => self.nvs.get::<Vec<u8>>(namespace, key),
            Kind::Text => self
                .nvs
                .get::<alloc::string::String>(namespace, key)
                .map(alloc::string::String::into_bytes),
        };
        match found {
            Ok(value) => Ok(Some(value)),
            Err(Error::KeyNotFound | Error::NamespaceNotFound) => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn read_raw_blob(&mut self, namespace: &Key, key: &Key) -> Result<Option<Vec<u8>>, Error> {
        match self.nvs.get::<Vec<u8>>(namespace, key) {
            Ok(value) => Ok(Some(value)),
            Err(Error::KeyNotFound | Error::NamespaceNotFound) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// The content of a secret entry, whichever way it is kept. A sealed
    /// copy wins over a plain one: the plain one is what a sync cut short or
    /// older firmware left.
    fn read_secret(&mut self, namespace: &Key, key: &Key, kind: Kind) -> Result<Option<Vec<u8>>, Error> {
        match self.guard {
            Guard::Off => self.read_plain(namespace, key, kind),
            Guard::Fault => {
                if self.read_raw_blob(namespace, &sealed_name(key))?.is_some() {
                    return Err(Error::CorruptedData);
                }
                self.read_plain(namespace, key, kind)
            }
            Guard::On { .. } => match self.read_raw_blob(namespace, &sealed_name(key))? {
                Some(blob) => self.open_sealed(namespace, key, blob).map(Some),
                None => self.read_plain(namespace, key, kind),
            },
        }
    }

    fn write_secret(&mut self, namespace: &Key, key: &Key, kind: Kind, value: &[u8]) -> Result<(), Error> {
        match self.guard {
            Guard::Off => match kind {
                Kind::Blob => self.nvs.set(namespace, key, value),
                Kind::Text => {
                    let text = core::str::from_utf8(value).map_err(|_| Error::CorruptedData)?;
                    self.nvs.set(namespace, key, text)
                }
            },
            Guard::Fault => Err(Error::CorruptedData),
            Guard::On { .. } => {
                let mut plain = Vec::with_capacity(SEAL_HEADER + value.len() + SEAL_TAG);
                plain.extend_from_slice(value);
                self.write_owned(namespace, key, plain)
            }
        }
    }

    /// Writes a blob in the memory it is in, sealed where that is done.
    fn write_owned(&mut self, namespace: &Key, key: &Key, mut value: Vec<u8>) -> Result<(), Error> {
        if !matches!(self.guard, Guard::On { .. }) {
            let written = self.write_secret(namespace, key, Kind::Blob, &value);
            value.zeroize();
            return written;
        }
        let mut digest = self.digest(namespace, key, &value)?;
        let mut sealed = self.seal_owned(namespace, key, value)?;
        let name = sealed_name(key);
        // Read it back before the plain copy goes, in small pieces: there may
        // be no memory for a second copy.
        let written = self
            .nvs
            .set(namespace, &name, sealed.as_slice())
            .and_then(|()| self.nvs.blob_is(namespace, &name, &sealed));
        if !matches!(written, Ok(true)) {
            sealed.zeroize();
            return Err(written.err().unwrap_or(Error::CorruptedData));
        }
        let mut opened = self.open_sealed(namespace, key, sealed)?;
        let mut again = self.digest(namespace, key, &opened)?;
        opened.zeroize();
        let same = again == digest;
        digest.zeroize();
        again.zeroize();
        if !same {
            return Err(Error::CorruptedData);
        }
        self.nvs.delete(namespace, key)
    }

    /// Seals what is still kept plain. Each entry is written sealed, read
    /// back and compared before its plain copy is deleted, so a cut in the
    /// power or a full storage leaves it plain, never lost.
    fn migrate(&mut self) {
        for (namespace, key, kind) in secret_entries() {
            if self.migrate_one(&namespace, &key, kind).is_err() {
                self.note = Some("some data could not be sealed with the chip key yet; it stays as it was");
            }
        }
    }

    fn migrate_one(&mut self, namespace: &Key, key: &Key, kind: Kind) -> Result<(), Error> {
        let Some(mut plain) = self.read_plain(namespace, key, kind)? else {
            return Ok(());
        };
        let name = sealed_name(key);
        if let Some(existing) = self.read_raw_blob(namespace, &name)? {
            if let Ok(mut opened) = self.open_sealed(namespace, key, existing) {
                // Already sealed; the plain copy is left over.
                opened.zeroize();
                plain.zeroize();
                return self.nvs.delete(namespace, key);
            }
        }
        let result = self.seal(namespace, key, &plain).and_then(|mut sealed| {
            let written = self.nvs.set(namespace, &name, sealed.as_slice());
            sealed.zeroize();
            written
        });
        if let Err(error) = result {
            plain.zeroize();
            return Err(error);
        }
        let back = self.read_raw_blob(namespace, &name);
        let same = match back {
            Ok(Some(blob)) => match self.open_sealed(namespace, key, blob) {
                Ok(mut opened) => {
                    let same = opened == plain;
                    opened.zeroize();
                    same
                }
                Err(_) => false,
            },
            _ => false,
        };
        plain.zeroize();
        if !same {
            let _ = self.nvs.delete(namespace, &name);
            return Err(Error::CorruptedData);
        }
        self.nvs.delete(namespace, key)
    }

    /// Zeroes what is left in flash of deleted or replaced values in the
    /// namespaces that hold secrets.
    fn purge_secrets(&mut self) {
        for namespace in [VAULT_NAMESPACE, PART_NAMESPACE, PASSKEY_NAMESPACE, SLOT_NAMESPACE, RADIO_NAMESPACE] {
            if self.nvs.purge_all(&namespace).is_err() {
                self.note = Some("old copies of some data could not be wiped from flash");
            }
        }
    }

    fn count_plain(&mut self) -> u32 {
        let mut count = 0;
        for (namespace, key, kind) in secret_entries() {
            if let Ok(Some(mut value)) = self.read_plain(&namespace, &key, kind) {
                value.zeroize();
                count += 1;
            }
        }
        count
    }

    pub fn next_resident_sequence(&mut self) -> u32 {
        self.resident_sequence = self.resident_sequence.wrapping_add(1);
        self.resident_sequence
    }

    pub fn set_resident_sequence(&mut self, value: u32) {
        self.resident_sequence = value;
    }

    /// As `read_blob`, for what can be large: `Error::OutOfMemory` when there
    /// is no memory for it. That is no reason to think there is nothing, so
    /// callers that write when something is missing use `read_blob`.
    pub fn try_read_blob(&mut self, namespace: &Key, key: &Key) -> Result<Option<Vec<u8>>, Error> {
        fn found(result: Result<Vec<u8>, Error>) -> Result<Option<Vec<u8>>, Error> {
            match result {
                Ok(value) => Ok(Some(value)),
                Err(Error::KeyNotFound | Error::NamespaceNotFound) => Ok(None),
                Err(error) => Err(error),
            }
        }
        if is_secret(namespace, key) && !matches!(self.guard, Guard::Off) {
            if let Some(blob) = found(self.nvs.try_get_blob(namespace, &sealed_name(key)))? {
                return self.open_sealed(namespace, key, blob).map(Some);
            }
        }
        found(self.nvs.try_get_blob(namespace, key))
    }

    /// Whether the vault has been set up, without reading what is in it.
    pub fn vault_present(&mut self) -> bool {
        const LEAST: usize = 48;
        match self.nvs.blob_len(&VAULT_NAMESPACE, &sealed_name(&SEALED_KEY)) {
            Ok(len) if !matches!(self.guard, Guard::Off) => {
                matches!(self.guard, Guard::On { .. }) && len >= LEAST + SEAL_HEADER + SEAL_TAG
            }
            _ => self.nvs.blob_len(&VAULT_NAMESPACE, &SEALED_KEY).is_ok_and(|len| len >= LEAST),
        }
    }

    pub fn read_blob(
        &mut self,
        namespace: &Key,
        key: &Key,
    ) -> Result<Option<alloc::vec::Vec<u8>>, Error> {
        if is_secret(namespace, key) {
            return self.read_secret(namespace, key, Kind::Blob);
        }
        self.read_raw_blob(namespace, key)
    }

    pub fn write_blob(&mut self, namespace: &Key, key: &Key, value: &[u8]) -> Result<(), Error> {
        if is_secret(namespace, key) {
            return self.write_secret(namespace, key, Kind::Blob, value);
        }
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
        if is_secret(namespace, key) {
            return match self.read_secret(namespace, key, Kind::Text)? {
                Some(bytes) => alloc::string::String::from_utf8(bytes)
                    .map(Some)
                    .map_err(|error| {
                        let mut bytes = error.into_bytes();
                        bytes.zeroize();
                        Error::CorruptedData
                    }),
                None => Ok(None),
            };
        }
        match self.nvs.get(namespace, key) {
            Ok(value) => Ok(Some(value)),
            Err(Error::KeyNotFound | Error::NamespaceNotFound) => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub fn write_string(&mut self, namespace: &Key, key: &Key, value: &str) -> Result<(), Error> {
        if is_secret(namespace, key) {
            return self.write_secret(namespace, key, Kind::Text, value.as_bytes());
        }
        self.nvs.set(namespace, key, value)
    }

    pub fn delete(&mut self, namespace: &Key, key: &Key) -> Result<(), Error> {
        if is_secret(namespace, key) {
            if matches!(self.guard, Guard::Fault) {
                return Err(Error::CorruptedData);
            }
            self.nvs.delete(namespace, &sealed_name(key))?;
        }
        self.nvs.delete(namespace, key)
    }

    fn names(&mut self, namespace: &Key) -> Vec<Key> {
        self.nvs
            .keys()
            .filter_map(|entry| match entry {
                Ok((found_namespace, key)) if &found_namespace == namespace => Some(key),
                _ => None,
            })
            .collect()
    }

    pub fn erase_namespace(&mut self, namespace: &Key) -> Result<(), Error> {
        for key in self.names(namespace) {
            self.nvs.delete(namespace, &key)?;
        }
        Ok(())
    }

    /// Pages taken into use since the partition was formatted (see
    /// `Nvs::pages_used`): about the erases of each sector times the pages.
    pub fn pages_used(&self) -> u32 {
        self.nvs.pages_used()
    }

    /// Bytes that can be filled. A page stays free for cleaning up, and four
    /// for the list of items, settings and what is lost at the end of pages.
    #[inline(never)]
    /// Whole pages that nothing is kept on.
    #[cfg(feature = "chip-esp32")]
    pub fn free_pages(&self) -> usize {
        self.nvs.free_page_count()
    }

    /// Keeps something in a free page that is no part of the storage. Gives
    /// its place, for `give_back`.
    #[cfg(feature = "chip-esp32")]
    pub fn keep_page(&mut self, page: &[u8], spare: usize) -> Option<u32> {
        let place = self.nvs.lend_page(spare).ok()?;
        if self.nvs.write_lent(place, page).is_err() {
            self.nvs.take_back(place);
            return None;
        }
        Some(place as u32)
    }

    #[cfg(feature = "chip-esp32")]
    pub fn give_back(&mut self, places: &[u32]) {
        for place in places {
            self.nvs.take_back(*place as usize);
        }
    }

    pub fn room_bytes(&mut self) -> usize {
        const KEPT_ENTRIES: u32 = 640;
        let free = self.entry_counts().map_or(0, |(_, free, _)| free);
        free.saturating_sub(KEPT_ENTRIES) as usize * 32
    }

    pub fn entry_counts(&mut self) -> Option<(u32, u32, u32)> {
        // Erased entries are old values that the next cleanup gives back, so
        // they count as free; leaving them out made the storage look fuller
        // with every write, even when nothing new was kept.
        let (used, free) = self.nvs.entry_counts();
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
