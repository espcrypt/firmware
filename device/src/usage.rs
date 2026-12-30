//! Usage log: per key, keyfile, SSH key and passkey how often it was used,
//! when last (once the computer has told the board the time) and over which
//! connection. Kept outside the encrypted vault, as numbers only.
//!
//! To spare the flash, a use is written at once only when the item was not
//! written in the last minute (or came over another connection); otherwise
//! it waits in memory and is written a minute later.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use embassy_time::{Duration, Instant};
use esp_nvs::{Key, platform::Platform};
use serde_json::Value;

use crate::storage::PersistentStore;

/// Keys, keyfiles and SSH keys, by object id.
pub const OBJECTS: Key = Key::from_str("usage");
/// Passkeys, by credential ID.
pub const PASSKEYS: Key = Key::from_str("usagepk");

pub const VIA_USB: u8 = 1;
pub const VIA_WIFI: u8 = 2;
pub const VIA_BLUETOOTH: u8 = 3;
#[cfg(feature = "chip-esp32")]
pub const VIA_SCREEN: u8 = 4;
#[cfg(feature = "chip-esp32")]
pub const VIA_TAILNET: u8 = 5;

const RECORD: usize = 16;
const WRITE_GAP: Duration = Duration::from_secs(60);
const CACHE_MAX: usize = 96;

static CLOCK_BASE: AtomicU32 = AtomicU32::new(0);
static CLOCK_SET: AtomicBool = AtomicBool::new(false);
/// When a computer or somebody at the screen last said what time it is, in
/// seconds since the start; 0 for never.
static TOLD: AtomicU32 = AtomicU32::new(0);
/// After this long it is good to hear it again.
const SURE: u32 = 60 * 60;

/// The computer tells the board the time; kept as an offset from uptime.
pub fn set_time(unix: u64) {
    guess_time(unix);
    TOLD.store((Instant::now().as_secs() as u32).max(1), Ordering::Relaxed);
}

/// The time as far as the board can tell itself: good to use until a computer
/// says better.
pub fn guess_time(unix: u64) {
    CLOCK_BASE.store(unix.saturating_sub(Instant::now().as_secs()) as u32, Ordering::Relaxed);
    CLOCK_SET.store(true, Ordering::Relaxed);
}

pub fn is_sure() -> bool {
    let told = TOLD.load(Ordering::Relaxed);
    told != 0 && (Instant::now().as_secs() as u32).wrapping_sub(told) < SURE
}

pub fn now() -> Option<u64> {
    CLOCK_SET
        .load(Ordering::Relaxed)
        .then(|| u64::from(CLOCK_BASE.load(Ordering::Relaxed)) + Instant::now().as_secs())
}

pub fn via_name(via: u8) -> &'static str {
    match via {
        VIA_WIFI => "wifi",
        VIA_BLUETOOTH => "ble",
        #[cfg(feature = "chip-esp32")]
        VIA_SCREEN => "screen",
        #[cfg(feature = "chip-esp32")]
        VIA_TAILNET => "tailnet",
        _ => "usb",
    }
}

pub fn object_key(id: i64) -> Key {
    let text = alloc::format!("o{}", id.clamp(0, 99_999_999));
    Key::from_slice(text.as_bytes())
}

pub fn passkey_key(credential_id: &[u8]) -> Key {
    let mut name = [0u8; 15];
    name[0] = b'p';
    const HEX: &[u8; 16] = b"0123456789abcdef";
    // Bytes 1..8 are the start of the random nonce, unique enough here.
    for (index, byte) in credential_id.iter().skip(1).take(7).enumerate() {
        name[1 + index * 2] = HEX[(byte >> 4) as usize];
        name[2 + index * 2] = HEX[(byte & 15) as usize];
    }
    Key::from_slice(&name)
}

#[derive(Clone, Copy, Default)]
pub struct Record {
    pub count: u32,
    pub last: u64,
    pub via: u8,
}

impl Record {
    fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() != RECORD {
            return None;
        }
        Some(Self {
            count: u32::from_le_bytes(raw[0..4].try_into().ok()?),
            last: u64::from_le_bytes(raw[4..12].try_into().ok()?),
            via: raw[12],
        })
    }

    fn encode(&self) -> [u8; RECORD] {
        let mut raw = [0u8; RECORD];
        raw[0..4].copy_from_slice(&self.count.to_le_bytes());
        raw[4..12].copy_from_slice(&self.last.to_le_bytes());
        raw[12] = self.via;
        raw
    }

    pub fn json(&self) -> Value {
        serde_json::json!({
            "uses": self.count,
            "lastUsed": if self.last > 0 { Value::from(self.last) } else { Value::Null },
            "lastVia": if self.count > 0 { Value::from(via_name(self.via)) } else { Value::Null },
        })
    }
}

struct Entry {
    namespace: Key,
    key: Key,
    record: Record,
    written: Option<Instant>,
    dirty: bool,
}

pub struct Usage {
    entries: Vec<Entry>,
}

impl Usage {
    pub const fn new() -> Self {
        Self { entries: Vec::new() }
    }

    fn load<T: Platform>(store: &mut PersistentStore<T>, namespace: &Key, key: &Key) -> Record {
        store
            .read_blob(namespace, key)
            .ok()
            .flatten()
            .and_then(|raw| Record::decode(&raw))
            .unwrap_or_default()
    }

    pub fn get<T: Platform>(&self, store: &mut PersistentStore<T>, namespace: Key, key: Key) -> Record {
        self.entries
            .iter()
            .find(|entry| entry.namespace == namespace && entry.key == key)
            .map(|entry| entry.record)
            .unwrap_or_else(|| Self::load(store, &namespace, &key))
    }

    pub fn record<T: Platform>(&mut self, store: &mut PersistentStore<T>, namespace: Key, key: Key, via: u8) {
        let index = match self
            .entries
            .iter()
            .position(|entry| entry.namespace == namespace && entry.key == key)
        {
            Some(index) => index,
            None => {
                if self.entries.len() >= CACHE_MAX {
                    // Write out and drop the oldest one.
                    self.flush(store, true);
                    self.entries.remove(0);
                }
                let record = Self::load(store, &namespace, &key);
                self.entries.push(Entry { namespace, key, record, written: None, dirty: false });
                self.entries.len() - 1
            }
        };
        let entry = &mut self.entries[index];
        let via_changed = entry.record.via != via;
        entry.record.count = entry.record.count.saturating_add(1);
        if let Some(now) = now() {
            entry.record.last = now;
        }
        entry.record.via = via;
        let due = via_changed || entry.written.is_none_or(|at| at.elapsed() >= WRITE_GAP);
        if due {
            let _ = store.write_blob(&entry.namespace, &entry.key, &entry.record.encode());
            entry.written = Some(Instant::now());
            entry.dirty = false;
        } else {
            entry.dirty = true;
        }
    }

    /// Writes uses that waited a minute (or all, when `all`).
    pub fn flush<T: Platform>(&mut self, store: &mut PersistentStore<T>, all: bool) {
        for entry in self.entries.iter_mut().filter(|entry| entry.dirty) {
            if all || entry.written.is_none_or(|at| at.elapsed() >= WRITE_GAP) {
                let _ = store.write_blob(&entry.namespace, &entry.key, &entry.record.encode());
                entry.written = Some(Instant::now());
                entry.dirty = false;
            }
        }
    }

    pub fn forget<T: Platform>(&mut self, store: &mut PersistentStore<T>, namespace: Key, key: Key) {
        self.entries.retain(|entry| !(entry.namespace == namespace && entry.key == key));
        let _ = store.delete(&namespace, &key);
    }

    pub fn forget_all<T: Platform>(&mut self, store: &mut PersistentStore<T>, namespace: Key) {
        self.entries.retain(|entry| entry.namespace != namespace);
        let _ = store.erase_namespace(&namespace);
    }
}
