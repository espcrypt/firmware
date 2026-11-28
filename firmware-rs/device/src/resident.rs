
use alloc::string::String;

use esp_nvs::{Key, platform::Platform};
use zeroize::Zeroize;

use crate::storage::{PASSKEY_NAMESPACE, PersistentStore};

pub const RECORD_BYTES: usize = 396;
pub const RECORDS_MAX: usize = 50;
pub const RP_ID_MAX: usize = 128;
pub const USER_ID_MAX: usize = 64;

const MASTER: Key = Key::from_str("master");
const REVISION: Key = Key::from_str("rev");
const COUNTER: Key = Key::from_str("counter");

#[derive(Clone)]
pub struct Resident(pub [u8; RECORD_BYTES]);

impl Resident {
    pub fn new() -> Self {
        Self([0; RECORD_BYTES])
    }

    pub fn credential_id(&self) -> &[u8] {
        &self.0[..33]
    }

    pub fn rp_id_hash(&self) -> &[u8] {
        &self.0[33..65]
    }

    pub fn rp_id(&self) -> String {
        c_string(&self.0[65..194])
    }

    pub fn user_id(&self) -> &[u8] {
        &self.0[194..194 + self.0[258] as usize]
    }

    pub fn user_name(&self) -> String {
        c_string(&self.0[259..324])
    }

    pub fn display_name(&self) -> String {
        c_string(&self.0[324..389])
    }

    pub fn created(&self) -> u32 {
        u32::from_le_bytes(self.0[392..396].try_into().unwrap_or([0; 4]))
    }

    pub fn set_rp_id(&mut self, value: &str) -> bool {
        self.set_rp_id_bytes(value.as_bytes())
    }

    pub fn set_rp_id_bytes(&mut self, value: &[u8]) -> bool {
        if value.len() >= 129 {
            return false;
        }
        self.0[65..194].fill(0);
        self.0[65..65 + value.len()].copy_from_slice(value);
        true
    }

    pub fn set_user_id(&mut self, value: &[u8]) -> bool {
        if value.len() > USER_ID_MAX {
            return false;
        }
        self.0[194..258].fill(0);
        self.0[194..194 + value.len()].copy_from_slice(value);
        self.0[258] = value.len() as u8;
        true
    }

    pub fn set_user_name(&mut self, value: &str) -> bool {
        set_c_string(&mut self.0[259..324], value)
    }

    pub fn set_display_name(&mut self, value: &str) -> bool {
        set_c_string(&mut self.0[324..389], value)
    }
}

pub fn get<T: Platform>(store: &mut PersistentStore<T>, slot: usize) -> Option<Resident> {
    if slot >= RECORDS_MAX {
        return None;
    }
    let mut raw = store
        .read_blob(&PASSKEY_NAMESPACE, &resident_key(slot))
        .ok()??;
    if raw.len() != RECORD_BYTES || raw[258] as usize > USER_ID_MAX {
        raw.zeroize();
        return None;
    }
    let record = Resident(raw.as_slice().try_into().ok()?);
    raw.zeroize();
    Some(record)
}

pub fn count<T: Platform>(store: &mut PersistentStore<T>) -> usize {
    (0..RECORDS_MAX)
        .filter(|slot| get(store, *slot).is_some())
        .count()
}

pub fn find<T: Platform>(
    store: &mut PersistentStore<T>,
    credential_id: &[u8],
) -> Option<(usize, Resident)> {
    for slot in 0..RECORDS_MAX {
        let Some(record) = get(store, slot) else {
            continue;
        };
        if record.credential_id() == credential_id {
            return Some((slot, record));
        }
    }
    None
}

pub fn put<T: Platform>(store: &mut PersistentStore<T>, record: &mut Resident) -> bool {
    let mut first_free = None;
    let mut replacement = None;
    for slot in 0..RECORDS_MAX {
        if let Some(old) = get(store, slot) {
            if replacement.is_none()
                && old.rp_id_hash() == record.rp_id_hash()
                && old.user_id() == record.user_id()
            {
                replacement = Some(slot);
            }
        } else {
            first_free.get_or_insert(slot);
        }
    }
    let Some(slot) = replacement.or(first_free) else {
        return false;
    };
    record.0[392..396].copy_from_slice(&store.next_resident_sequence().to_le_bytes());
    if store
        .write_blob(&PASSKEY_NAMESPACE, &resident_key(slot), &record.0)
        .is_err()
    {
        return false;
    }
    bump_revision(store);
    true
}

pub fn delete<T: Platform>(store: &mut PersistentStore<T>, slot: usize) -> bool {
    if slot >= RECORDS_MAX
        || store
            .delete(&PASSKEY_NAMESPACE, &resident_key(slot))
            .is_err()
    {
        return false;
    }
    bump_revision(store);
    true
}

pub fn master_key<T: Platform>(store: &mut PersistentStore<T>) -> Option<[u8; 32]> {
    let mut raw = store.read_blob(&PASSKEY_NAMESPACE, &MASTER).ok()??;
    let result = raw.as_slice().try_into().ok();
    raw.zeroize();
    result
}

pub fn next_counter<T: Platform>(store: &mut PersistentStore<T>) -> u32 {
    let value = store
        .read_u32(&PASSKEY_NAMESPACE, &COUNTER)
        .ok()
        .flatten()
        .unwrap_or(0)
        .wrapping_add(1);
    let _ = store.write_u32(&PASSKEY_NAMESPACE, &COUNTER, value);
    value
}

fn bump_revision<T: Platform>(store: &mut PersistentStore<T>) {
    let revision = store
        .read_u32(&PASSKEY_NAMESPACE, &REVISION)
        .ok()
        .flatten()
        .unwrap_or(0)
        .wrapping_add(1);
    let _ = store.write_u32(&PASSKEY_NAMESPACE, &REVISION, revision);
}

fn resident_key(slot: usize) -> Key {
    Key::from_slice(&[
        b'r',
        b'k',
        b'0' + (slot / 10) as u8,
        b'0' + (slot % 10) as u8,
    ])
}

fn c_string(bytes: &[u8]) -> String {
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn set_c_string(bytes: &mut [u8], value: &str) -> bool {
    if value.len() >= bytes.len() {
        return false;
    }
    bytes.fill(0);
    bytes[..value.len()].copy_from_slice(value.as_bytes());
    true
}
