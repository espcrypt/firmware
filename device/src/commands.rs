use alloc::{string::String, vec::Vec};
use core::{convert::Infallible, fmt::Write as _};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use embassy_time::Timer;
use embassy_sync::{blocking_mutex::raw::CriticalSectionRawMutex, mutex::{Mutex, MutexGuard}};
#[cfg(not(feature = "chip-esp32"))]
use embedded_storage::{ReadStorage, Storage as FlashWrite};
#[cfg(not(feature = "chip-esp32"))]
use esp_bootloader_esp_idf::{ota_updater::OtaUpdater, partitions::PARTITION_TABLE_MAX_LEN};
use esp_hal::rng::Rng;
use espcrypt_protocol::{AsyncLineHandler, Command, Request, VaultReply};
use espcrypt_vault_core::{ContainerError, Edit, KIND_FILE, KIND_KEY, KIND_SSH, KIND_TOTP, PART_BYTES, RandomSource, StoreError, wipe_value, Vault, VaultError, VaultStorage};
use heapless::Vec as FixedVec;
use p256::ecdsa::{SigningKey, signature::hazmat::PrehashSigner};
use rsa::RsaPublicKey;
use serde_json::Value;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::{claim::Boot, storage::PersistentStore};

const RADIO_WIFI_MIRROR: u32 = 1 << 1;
const RADIO_BLE: u32 = 1 << 2;
const RADIO_FLAGS: u32 = RADIO_WIFI_MIRROR | RADIO_BLE;
const WIFI_SAFE_MODE_BOOTS: u8 = 3;

fn device_identifier() -> String {
    let mac = esp_hal::efuse::Efuse::mac_address();
    alloc::format!(
        "{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        mac[0],
        mac[1],
        mac[2],
        mac[3],
        mac[4],
        mac[5]
    )
}
#[cfg(not(feature = "chip-esp32"))]
const OTA_SIGNATURE_SECTOR: usize = 4096;
/// In every firmware that keeps data sealed with the chip key. A board whose
/// data is sealed takes no update without it: older firmware could not read
/// that data and would start over beside it. The ESP32-C3 has its own marker:
/// its firmware before 0.1.68 carries the first one, but cannot use the key.
#[cfg(feature = "chip-c3")]
static CHIP_KEY_MARKER: [u8; 24] = *b"espcrypt:chip-key-c3:ok!";
#[cfg(not(any(feature = "chip-c3", feature = "chip-esp32")))]
static CHIP_KEY_MARKER: [u8; 24] = *b"espcrypt:chip-key-v1:ok!";

/// In every firmware that keeps items one by one. The app does not put
/// firmware without it on a board that has them: it could not open them.
static ITEM_STORE_MARKER: [u8; 24] = *b"espcrypt:item-store:ok!!";

#[cfg(not(feature = "chip-esp32"))]
fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|window| window == needle)
}

pub struct DeviceRng(#[cfg_attr(feature = "chip-esp32", allow(dead_code))] Rng);

impl DeviceRng {
    fn new(rng: Rng) -> Self {
        Self(rng)
    }
    pub(crate) fn fill_random(&mut self, out: &mut [u8]) {
        #[cfg(feature = "chip-esp32")]
        crate::entropy::random(out);
        #[cfg(not(feature = "chip-esp32"))]
        for chunk in out.chunks_mut(4) {
            let bytes = self.0.random().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
    }
}

impl RandomSource for DeviceRng {
    fn fill_random(&mut self, out: &mut [u8]) {
        DeviceRng::fill_random(self, out);
    }
}

#[cfg(not(feature = "chip-esp32"))]
fn radio_log() -> Value {
    crate::crash::last_log().into()
}

/// With how long the screen took, for somebody who looks why it is slow.
#[cfg(feature = "chip-esp32")]
fn radio_log() -> Value {
    let [picture, work] = crate::screen::times();
    alloc::format!("{}\npicture {picture:?} ms, work {work:?} ms", crate::crash::last_log()).into()
}

#[cfg(feature = "chip-esp32")]
mod card;
#[cfg(feature = "chip-esp32")]
mod files;
#[cfg(feature = "chip-esp32")]
mod firmware;
#[cfg(feature = "chip-esp32")]
mod screen;
#[cfg(feature = "chip-esp32")]
mod update;
#[cfg(feature = "chip-esp32")]
pub use screen::{do_job, plain};

pub struct DeviceCommands<T: esp_nvs::platform::Platform> {
    store: Option<PersistentStore<T>>,
    vault: Vault,
    rng: DeviceRng,
    /// A container that comes in: its size, where its parts go, and the
    /// bytes that do not fill a part yet.
    import: Option<(usize, u8, Vec<u8>)>,
    import_received: usize,
    pw_active: bool,
    pw_target: u8,
    pw_received: usize,
    pw_size: usize,
    import_revision: u32,
    // Size and hash of the sealed container for status, so a status poll does
    // not read the whole container from flash every time. Cleared by every
    // other command (any of them may change the container).
    status_container: Option<(usize, String)>,
    restart_after_response: bool,
    ota_expected: usize,
    ota_received: usize,
    ota_active: bool,
    ota_first_byte: Option<u8>,
    #[cfg(feature = "chip-esp32")]
    coming: Option<update::Coming>,
    boot_image: Option<Vec<u8>>,
    boot_expected: usize,
    boot_button: Boot,
    passkey_button: Option<Boot>,
    pin_failures_since_boot: u8,
    #[cfg(all(
        feature = "passkey-store",
        any(feature = "chip-s2", feature = "chip-s3", feature = "chip-esp32")
    ))]
    passkey_ready: bool,
    #[cfg(all(
        feature = "passkey-store",
        any(feature = "chip-s2", feature = "chip-s3", feature = "chip-esp32")
    ))]
    ctap: crate::ctap::Ctap,
    usage: crate::usage::Usage,
    /// The connection of the request being handled (crate::usage::VIA_*).
    via: u8,
    /// The computer it comes from.
    who: [u8; 8],
    presence: crate::presence::Presence,
    #[cfg(feature = "chip-esp32")]
    kept: screen::Kept,
}

pub type SharedDeviceCommands<T> = Mutex<CriticalSectionRawMutex, DeviceCommands<T>>;

const LOCK_RETRY_MILLIS: u64 = 5;
/// The passphrase of a board that is used without one: fixed and known, so
/// backups of such a board open anywhere. The data is then protected by the
/// chip key (where it is on) and by having the board, not by a secret.
const NO_PASSPHRASE: &[u8] = b"espvault:no-passphrase:v1";
const NO_PASSPHRASE_FLAG: &str = "nopass";
/// The label of an unlock with what somebody typed for this board just now.
const TYPED: &str = "typed";
const NOT_OPEN: &str = "incorrect passphrase or damaged encrypted storage";
const TOO_ALIKE: &str = "the passphrase and the wipe code are too much alike";
const SKIP_CONFIRM_FLAG: &str = "noconfirm";
/// Memory that has to stay free next to the list of items.
const FREE_MEMORY: usize = 16 * 1024;
/// A list longer than this goes in parts: a reply is 12 KB at most.
const LIST_BYTES: usize = 11_000;
const ALL: &[u8] = &[KIND_FILE, KIND_SSH, KIND_KEY, KIND_TOTP];
/// The kinds that count as a keyfile.
const FILES: &[u8] = &[KIND_FILE, KIND_TOTP];
/// The item with the secret for files that others send to this board.
const SEND_APP: &str = "SEND";
const PLACES_FULL: &str = "all storage places are in use; delete an item first";
const LOCKED: (bool, Option<&str>, Value) = (false, Some("locked"), Value::Null);
#[cfg(not(feature = "chip-esp32"))]
const NOT_CONFIRMED: &str = "not confirmed: press BOOT, then hold BOOT for 2 seconds";
#[cfg(not(feature = "chip-esp32"))]
const NOT_HELD: &str = "not confirmed: press BOOT, then hold BOOT for 5 seconds";
#[cfg(not(feature = "chip-esp32"))]
const NOT_PRESSED: &str = "not confirmed: press BOOT within 30 seconds";
#[cfg(not(feature = "chip-esp32"))]
const RESET_NOT_PRESSED: &str = "press the BOOT button on the board to confirm the reset";
#[cfg(feature = "chip-esp32")]
const NOT_CONFIRMED: &str = "not confirmed: nobody said yes on the screen of the espvault";
#[cfg(feature = "chip-esp32")]
use NOT_CONFIRMED as NOT_HELD;
#[cfg(feature = "chip-esp32")]
use NOT_CONFIRMED as NOT_PRESSED;
#[cfg(feature = "chip-esp32")]
use NOT_CONFIRMED as RESET_NOT_PRESSED;
const PW_CHUNK: usize = crate::pwstore::CHUNK;

pub async fn lock_shared<T: esp_nvs::platform::Platform>(
    shared: &SharedDeviceCommands<T>,
) -> MutexGuard<'_, CriticalSectionRawMutex, DeviceCommands<T>> {
    loop {
        if let Ok(guard) = shared.try_lock() {
            return guard;
        }
        Timer::after_millis(LOCK_RETRY_MILLIS).await;
    }
}

pub struct SharedDeviceHandler<'a, T: esp_nvs::platform::Platform> {
    shared: &'a SharedDeviceCommands<T>,
    via: u8,
    who: [u8; 8],
    #[cfg_attr(not(feature = "passkey-store"), allow(dead_code))]
    passkey_ready: bool,
}

impl<'a, T: esp_nvs::platform::Platform> SharedDeviceHandler<'a, T> {
    pub fn new(shared: &'a SharedDeviceCommands<T>, passkey_ready: bool) -> Self {
        Self { shared, passkey_ready, via: crate::usage::VIA_USB, who: crate::presence::CABLE }
    }

    /// The connection this handler serves, for the usage log and status.
    pub fn over(mut self, via: u8) -> Self {
        self.via = via;
        self
    }

    /// The computer on the other side, once it is known.
    pub fn from(&mut self, who: [u8; 8]) {
        self.who = who;
    }
}

impl<T: esp_nvs::platform::Platform> DeviceCommands<T> {
    pub fn new(
        rng: Rng,
        store: Option<PersistentStore<T>>,
        boot_button: Boot,
        passkey_button: Option<Boot>,
    ) -> Self {
        #[cfg(all(
            feature = "passkey-store",
            any(feature = "chip-s2", feature = "chip-s3", feature = "chip-esp32")
        ))]
        let mut rng = DeviceRng::new(rng);
        #[cfg(not(all(
            feature = "passkey-store",
            any(feature = "chip-s2", feature = "chip-s3", feature = "chip-esp32")
        )))]
        let rng = DeviceRng::new(rng);
        #[cfg(all(
            feature = "passkey-store",
            any(feature = "chip-s2", feature = "chip-s3", feature = "chip-esp32")
        ))]
        let ctap = crate::ctap::Ctap::new(&mut rng);
        Self {
            store,
            vault: Vault::new(),
            rng,
            import: None,
            import_received: 0,
            pw_active: false,
            pw_target: 0,
            pw_received: 0,
            pw_size: 0,
            import_revision: 0,
            status_container: None,
            restart_after_response: false,
            ota_expected: 0,
            ota_received: 0,
            ota_active: false,
            ota_first_byte: None,
            #[cfg(feature = "chip-esp32")]
            coming: None,
            boot_image: None,
            boot_expected: 0,
            boot_button,
            passkey_button,
            pin_failures_since_boot: 0,
            #[cfg(all(
                feature = "passkey-store",
                any(feature = "chip-s2", feature = "chip-s3", feature = "chip-esp32")
            ))]
            passkey_ready: false,
            #[cfg(all(
                feature = "passkey-store",
                any(feature = "chip-s2", feature = "chip-s3", feature = "chip-esp32")
            ))]
            ctap,
            usage: crate::usage::Usage::new(),
            via: crate::usage::VIA_USB,
            who: crate::presence::CABLE,
            presence: crate::presence::Presence::new(),
            #[cfg(feature = "chip-esp32")]
            kept: screen::Kept::default(),
        }
    }

    /// Notes a use of an item in the usage log, and keeps the log right
    /// when items are deleted or replaced.
    fn note_usage(&mut self, command: Command, object_id: Option<i64>, passkey: Option<[u8; 33]>) {
        use crate::usage::{OBJECTS, PASSKEYS, object_key, passkey_key};
        let Some(store) = self.store.as_mut() else {
            return;
        };
        match command {
            Command::Read | Command::RsaSign | Command::RsaExport | Command::SshSign => {
                if let Some(id) = object_id {
                    self.usage.record(store, OBJECTS, object_key(id), self.via);
                }
            }
            Command::Delete => {
                if let Some(id) = object_id {
                    self.usage.forget(store, OBJECTS, object_key(id));
                }
            }
            Command::BackupImportEnd => self.usage.forget_all(store, OBJECTS),
            Command::PasskeyDelete => {
                if let Some(id) = passkey {
                    self.usage.forget(store, PASSKEYS, passkey_key(&id));
                }
            }
            Command::PasskeyReset => self.usage.forget_all(store, PASSKEYS),
            _ => {}
        }
    }

    /// Adds uses, last use and connection to a list row.
    fn add_usage(&mut self, row: &mut Value, namespace: esp_nvs::Key, key: esp_nvs::Key) {
        let Some(store) = self.store.as_mut() else {
            return;
        };
        let record = self.usage.get(store, namespace, key).json();
        if let (Some(row), Some(record)) = (row.as_object_mut(), record.as_object()) {
            for (name, value) in record {
                row.insert(name.clone(), value.clone());
            }
        }
    }

    fn add_object_usage(&mut self, rows: &mut [Value]) {
        for row in rows {
            let id = row.get("id").and_then(Value::as_i64).unwrap_or(0);
            self.add_usage(row, crate::usage::OBJECTS, crate::usage::object_key(id));
        }
    }

    pub(crate) fn set_led_from_storage(&mut self) {
        let state = if self.vault.is_unlocked() {
            crate::led::UNLOCKED
        } else {
            let initialized = self.store.as_mut().map(|store| store.vault_present());
            if initialized == Some(true) {
                crate::led::LOCKED
            } else {
                crate::led::NO_PASSPHRASE
            }
        };
        crate::led::set_state(state);
        #[cfg(feature = "chip-esp32")]
        {
            use espcrypt_touch::board::Lock;
            if state != crate::led::UNLOCKED {
                if crate::screen::is_open() {
                    crate::screen::set_why(self.who_locked());
                }
                self.forget_open();
            }
            crate::screen::set_wipes(self.vault.wipes());
            crate::screen::set_lock(match state {
                crate::led::UNLOCKED => Lock::Open,
                crate::led::LOCKED => Lock::Closed,
                _ => Lock::New,
            });
        }
    }

    pub(crate) fn session_material(
        &mut self,
        kid: &[u8; 8],
    ) -> Option<([u8; 32], String, [u8; 32], [u8; 16])> {
        let store = self.store.as_mut()?;
        let mut key = None;
        for index in 0..8 {
            let Some(mut raw) = store
                .read_blob(&crate::storage::RADIO_NAMESPACE, &radio_client_key(index))
                .ok()
                .flatten()
            else {
                continue;
            };
            if raw.len() == 72 && raw[..8] == kid[..] {
                let mut found = [0u8; 32];
                found.copy_from_slice(&raw[8..40]);
                key = Some(found);
            }
            raw.zeroize();
            if key.is_some() {
                break;
            }
        }
        let key = key?;
        let mut secret = [0u8; 32];
        let mut nonce = [0u8; 16];
        self.rng.fill_random(&mut secret);
        self.rng.fill_random(&mut nonce);
        Some((key, device_identifier(), secret, nonce))
    }

    /// What the radio does: Wi-Fi, Bluetooth or nothing.
    pub(crate) fn radio_mode(&mut self) -> Option<crate::RadioMode> {
        let name = self
            .radio_status()
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("espcrypt")
            .into();
        let store = self.store.as_mut()?;
        let flags = store
            .read_u32(&crate::storage::RADIO_NAMESPACE, &esp_nvs::Key::from_str("flags"))
            .ok()
            .flatten()
            .unwrap_or(0);
        let device_id = device_identifier();
        if flags & RADIO_WIFI_MIRROR == 0 {
            return (flags & RADIO_BLE != 0).then_some(crate::RadioMode::Bluetooth { name, device_id });
        }
        let ssid = store
            .read_string(&crate::storage::RADIO_NAMESPACE, &esp_nvs::Key::from_str("ssid"))
            .ok()
            .flatten()
            .unwrap_or_default();
        if ssid.is_empty() {
            return None;
        }
        let password = store
            .read_string(&crate::storage::RADIO_NAMESPACE, &esp_nvs::Key::from_str("wpass"))
            .ok()
            .flatten()
            .unwrap_or_default();
        let network = crate::wifi::Network { ssid, password };
        let spare = self.spare_network();
        Some(crate::RadioMode::Wifi(crate::wifi::Settings { network, spare, name, device_id }))
    }

    /// The network for when the first one is not there.
    fn spare_network(&mut self) -> Option<crate::wifi::Network> {
        let store = self.store.as_mut()?;
        let mut read = |name| {
            let found = store.read_string(&crate::storage::RADIO_NAMESPACE, &esp_nvs::Key::from_str(name));
            found.ok().flatten().unwrap_or_default()
        };
        let ssid = Some(read("ssid2")).filter(|ssid| !ssid.is_empty())?;
        Some(crate::wifi::Network { ssid, password: read("wpass2") })
    }

    /// Saves another one, or none. It is there for the radio at once.
    fn set_spare(&mut self, spare: Option<crate::wifi::Network>) -> Result<(), &'static str> {
        if spare.as_ref().is_some_and(|spare| spare.ssid.len() > 32 || spare.password.len() > 64) {
            return Err("Wi-Fi name or password is too long");
        }
        let store = self.store.as_mut().ok_or("storage is not ready")?;
        let (ssid, password) = spare.as_ref().map_or(("", ""), |spare| (spare.ssid.as_str(), spare.password.as_str()));
        // First without a name, so that a password is never with another one.
        for (name, text) in [("ssid2", ""), ("wpass2", password), ("ssid2", ssid)] {
            store
                .write_string(&crate::storage::RADIO_NAMESPACE, &esp_nvs::Key::from_str(name), text)
                .map_err(|_| "could not save the radio settings")?;
        }
        crate::wifi::set_spare(spare);
        Ok(())
    }

    /// Wi-Fi, Bluetooth, off and round again, for a press on BOOT while the
    /// board is on a charger. Wi-Fi only when it knows a network. The board
    /// restarts with it, like after a change in the app.
    #[cfg(all(
        feature = "passkey-store",
        any(feature = "chip-s2", feature = "chip-s3")
    ))]
    pub(crate) async fn next_radio(&mut self) {
        // Not in the middle of new firmware or a backup.
        if self.ota_active || self.import.is_some() || self.boot_image.is_some() {
            return;
        }
        let now = match self.radio_mode() {
            Some(crate::RadioMode::Wifi(_)) => crate::led::RADIO_WIFI,
            Some(crate::RadioMode::Bluetooth { .. }) => crate::led::RADIO_BLUETOOTH,
            None => crate::led::RADIO_OFF,
        };
        let Some(store) = self.store.as_mut() else {
            return;
        };
        let network = store
            .read_string(&crate::storage::RADIO_NAMESPACE, &esp_nvs::Key::from_str("ssid"))
            .ok()
            .flatten()
            .is_some_and(|ssid| !ssid.is_empty());
        let (next, flags) = match now {
            crate::led::RADIO_WIFI => (crate::led::RADIO_BLUETOOTH, RADIO_BLE),
            crate::led::RADIO_BLUETOOTH => (crate::led::RADIO_OFF, 0),
            _ if network => (crate::led::RADIO_WIFI, RADIO_WIFI_MIRROR),
            _ => (crate::led::RADIO_BLUETOOTH, RADIO_BLE),
        };
        let saved = store
            .write_u32(&crate::storage::RADIO_NAMESPACE, &esp_nvs::Key::from_str("flags"), flags)
            .and_then(|()| store.write_u8(&crate::storage::RADIO_NAMESPACE, &esp_nvs::Key::from_str("boots"), 0));
        if saved.is_err() {
            return;
        }
        crate::led::set_radio(next);
        Timer::after_millis(300).await;
        esp_hal::system::software_reset();
    }

    pub(crate) fn radio_permitted(&mut self) -> bool {
        let Some(store) = self.store.as_mut() else {
            return true;
        };
        let boots_key = esp_nvs::Key::from_str("boots");
        let boots = store
            .read_u8(&crate::storage::RADIO_NAMESPACE, &boots_key)
            .ok()
            .flatten()
            .unwrap_or(0);
        // Only a start after a crash, a watchdog reset or a brown-out counts
        // against the radio. Unplugging, a restart after an update or new
        // settings, or the computer resetting the USB port are normal: they
        // clear the count, so safe mode only follows real radio trouble.
        let reason = crate::crash::reset_reason();
        let troubled = !crate::crash::last().is_empty() || reason.contains("Brown");
        if !troubled {
            if boots != 0 {
                let _ = store.write_u8(&crate::storage::RADIO_NAMESPACE, &boots_key, 0);
            }
            return true;
        }
        if boots >= WIFI_SAFE_MODE_BOOTS {
            return false;
        }
        let _ = store.write_u8(&crate::storage::RADIO_NAMESPACE, &boots_key, boots + 1);
        true
    }

    pub(crate) fn reset_wifi_boots(&mut self) {
        if let Some(store) = self.store.as_mut() {
            let _ = store.write_u8(
                &crate::storage::RADIO_NAMESPACE,
                &esp_nvs::Key::from_str("boots"),
                0,
            );
        }
    }

    fn wifi_safe_mode(&mut self) -> bool {
        self.store.as_mut().is_some_and(|store| {
            store
                .read_u8(&crate::storage::RADIO_NAMESPACE, &esp_nvs::Key::from_str("boots"))
                .ok()
                .flatten()
                .unwrap_or(0)
                >= WIFI_SAFE_MODE_BOOTS
        })
    }

#[cfg(all(
    feature = "passkey-store",
    any(feature = "chip-s2", feature = "chip-s3")
))]
    pub(crate) fn totp_for_trigger(
        &mut self,
        presses: u8,
        hold_ms: u32,
        unix: Option<u64>,
    ) -> Result<crate::totp::Code, u8> {
        use crate::totp::{TRIGGER_INVALID, TRIGGER_LOCKED, TRIGGER_NO_CLOCK, TRIGGER_NO_SLOT};
        // Slots live outside the passphrase vault, so they type while locked
        // and without the app. Slots that an older app put in the vault still
        // work while the vault is unlocked.
        let mut items = self.read_slots();
        let stored = !items.is_empty();
        let unlocked = self.vault.is_unlocked();
        if unlocked {
            for (index, _) in self.places(&[KIND_TOTP]) {
                items.extend(self.item(index));
            }
        }
        let mut best: Option<(u64, Value)> = None;
        for mut item in items {
            let mut raw = Vec::new();
            let decoded = item
                .get("data")
                .and_then(Value::as_str)
                .is_some_and(|encoded| STANDARD.decode_vec(encoded, &mut raw).is_ok());
            wipe_value(&mut item);
            let record: Option<Value> = if decoded { serde_json::from_slice(&raw).ok() } else { None };
            raw.zeroize();
            let Some(mut record) = record else {
                continue;
            };
            let slot_presses = record.get("bootPresses").and_then(Value::as_u64).unwrap_or(0);
            let slot_hold = record.get("bootHoldMs").and_then(Value::as_u64).unwrap_or(0);
            let better = best.as_ref().map_or(true, |(hold, _)| slot_hold > *hold);
            if slot_presses == u64::from(presses) && u64::from(hold_ms) >= slot_hold && better {
                if let Some((_, mut previous)) = best.take() {
                    wipe_value(&mut previous);
                }
                best = Some((slot_hold, record));
            } else {
                wipe_value(&mut record);
            }
        }
        let (_, mut record) = best.ok_or(if stored || unlocked { TRIGGER_NO_SLOT } else { TRIGGER_LOCKED })?;
        if record.get("kind").and_then(Value::as_str) == Some("password") {
            let mut out = crate::totp::Code::new();
            let typed = record
                .get("password")
                .and_then(Value::as_str)
                .is_some_and(|password| {
                    !password.is_empty()
                        && password.len() <= 64
                        && password.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
                        && out.extend_from_slice(password.as_bytes()).is_ok()
                });
            let enter = record.get("enter").and_then(Value::as_bool) == Some(true);
            wipe_value(&mut record);
            if !typed || (enter && out.push(b'\n').is_err()) {
                out.as_mut_slice().zeroize();
                return Err(TRIGGER_INVALID);
            }
            return Ok(out);
        }
        let Some(unix) = unix else {
            wipe_value(&mut record);
            return Err(TRIGGER_NO_CLOCK);
        };
        let secret = record
            .get("secret")
            .and_then(Value::as_str)
            .and_then(crate::totp::base32_decode);
        let algorithm = record.get("algorithm").and_then(Value::as_str).unwrap_or("SHA1");
        let digits = record.get("digits").and_then(Value::as_u64).unwrap_or(6) as u32;
        let period = record.get("period").and_then(Value::as_u64).unwrap_or(30);
        let code = secret
            .as_deref()
            .and_then(|secret| crate::totp::code(secret, algorithm, digits, period, unix));
        if let Some(mut secret) = secret {
            secret.zeroize();
        }
        wipe_value(&mut record);
        code.ok_or(TRIGGER_INVALID)
    }

    pub(crate) fn passkey_ready(&self) -> bool {
        #[cfg(all(
            feature = "passkey-store",
            any(feature = "chip-s2", feature = "chip-s3", feature = "chip-esp32")
        ))]
        {
            self.passkey_ready
        }
        #[cfg(not(all(
            feature = "passkey-store",
            any(feature = "chip-s2", feature = "chip-s3", feature = "chip-esp32")
        )))]
        {
            false
        }
    }

    /// Whether the vault has been set up (a passphrase, or "no passphrase").
    fn vault_initialized(&mut self) -> bool {
        self.store.as_mut().is_some_and(|store| store.vault_present())
    }

    fn board_flag(&mut self, name: &str) -> bool {
        self.store.as_mut().is_some_and(|store| {
            store
                .read_u8(&crate::storage::VAULT_NAMESPACE, &esp_nvs::Key::from_str(name))
                .ok()
                .flatten()
                == Some(1)
        })
    }

    fn set_board_flag(&mut self, name: &str, on: bool) -> Result<(), ()> {
        let Some(store) = self.store.as_mut() else {
            return Err(());
        };
        let key = esp_nvs::Key::from_str(name);
        if on {
            store.write_u8(&crate::storage::VAULT_NAMESPACE, &key, 1).map_err(|_| ())
        } else {
            match store.delete(&crate::storage::VAULT_NAMESPACE, &key) {
                Ok(()) => Ok(()),
                Err(_) if !self.board_flag(name) => Ok(()),
                Err(_) => Err(()),
            }
        }
    }

    /// The board is used without a passphrase: its vault is opened with a
    /// fixed one, so it is protected by the chip key (where on) and the
    /// board itself, not by something only the owner knows.
    fn no_passphrase(&mut self) -> bool {
        self.board_flag(NO_PASSPHRASE_FLAG)
    }

    /// The owner turned the BOOT confirmation for dangerous steps off.
    fn skip_confirm(&mut self) -> bool {
        self.board_flag(SKIP_CONFIRM_FLAG)
    }

    async fn auto_unlock(&mut self) {
        if self.vault.is_unlocked() || !self.no_passphrase() {
            return;
        }
        let Some(store) = self.store.as_mut() else {
            return;
        };
        let failures = store.pin_failures().unwrap_or(0);
        if self.vault.unlock(store, &mut self.rng, NO_PASSPHRASE).await.is_err() {
            // Not a guess by someone: keep the count as it was.
            let _ = store.set_pin_failures(failures);
        }
    }

    /// Changes the vault passphrase from `old` to `new`, password store
    /// key included.
    async fn rekey(&mut self, old: &[u8], new: &[u8]) -> Result<(), &'static str> {
        let Some(store) = self.store.as_mut() else {
            return Err("Vault storage is not initialized");
        };
        if self.vault.unlock(store, &mut self.rng, old).await.is_err() {
            return Err("incorrect passphrase");
        }
        let mut password_key = crate::pwstore::unwrap_key(store, &self.vault);
        let changed = self.vault.change_pin(store, &mut self.rng, new).await;
        let mut rewrapped = Ok(());
        if let (Ok(()), Some(key)) = (&changed, password_key.as_ref()) {
            rewrapped = crate::pwstore::wrap_key(store, &self.vault, &mut self.rng, key);
        }
        if let Some(key) = password_key.as_mut() {
            key.zeroize();
        }
        match (changed, rewrapped) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(VaultError::TooAlike), _) => Err(TOO_ALIKE),
            _ => Err("could not save encrypted storage"),
        }
    }

    /// How many keys it takes to change the passphrase: the old one, the new
    /// one twice, to compare, and then the same for the wipe code.
    #[cfg(feature = "chip-esp32")]
    fn keys_to_change(&self) -> u32 {
        if self.vault.wipes() { 5 } else { 3 }
    }

    /// Every wrong passphrase makes the next try wait longer.
    async fn after_tries(&mut self, pin: &[u8]) {
        let failures = self.store.as_mut().and_then(|store| store.pin_failures().ok()).unwrap_or(0);
        if failures == 0 || !(4..=64).contains(&pin.len()) {
            return;
        }
        let seconds = if failures >= 7 { 60 } else { 1u64 << (failures - 1) };
        #[cfg(feature = "chip-esp32")]
        crate::screen::waits(seconds);
        Timer::after_secs(seconds).await;
    }

    /// label "on": who types `code` to unlock has the board erase itself from
    /// now on. label "off": there is no such code any more. Both need the
    /// passphrase `pin`, that is always tried first when somebody unlocks.
    async fn wipe_code(&mut self, mode: Option<&str>, pin: &[u8], code: &[u8]) -> Result<(), &'static str> {
        let on = match mode {
            Some("on") => true,
            Some("off") => false,
            _ => return Err("expected on or off"),
        };
        if self.no_passphrase() {
            return Err("the board has no passphrase");
        }
        if on {
            if !(4..=64).contains(&code.len()) || code == NO_PASSPHRASE {
                return Err("the wipe code must be 4 to 64 bytes");
            }
            crate::settle::can_wipe()?;
        }
        self.after_tries(pin).await;
        let store = self.store.as_mut().ok_or("Vault storage is not initialized")?;
        if self.vault.unlock(store, &mut self.rng, pin).await.is_err() {
            return Err("incorrect passphrase");
        }
        if !on {
            return self.vault.drop_wipe_code(store).map_err(|_| "could not save the setting");
        }
        if espcrypt_vault_core::too_alike(pin, code) {
            return Err(TOO_ALIKE);
        }
        if !self.confirm_danger(30).await {
            return Err(NOT_CONFIRMED);
        }
        let store = self.store.as_mut().ok_or("Vault storage is not initialized")?;
        self.vault.set_wipe_code(store, &mut self.rng, pin, code).await.map_err(|error| match error {
            VaultError::TooAlike => TOO_ALIKE,
            _ => "could not save the setting",
        })
    }

    /// label "off": use the board without a passphrase (pin: the current
    /// one, if it has one). label "on": set a passphrase again (new_pin).
    /// Both need BOOT pressed and then held, whatever the confirm setting.
    async fn passphrase_mode(&mut self, mode: Option<&str>, pin: &[u8], new_pin: &[u8]) -> (bool, Option<&'static str>, Value) {
        if self.store.is_none() {
            return (false, Some("Vault storage is not initialized"), Value::Null);
        }
        let initialized = self.vault_initialized();
        let off = self.no_passphrase();
        match mode {
            Some("off") => {
                if off {
                    return (true, None, Value::Null);
                }
                if initialized && !(4..=64).contains(&pin.len()) {
                    return (false, Some("give the current passphrase"), Value::Null);
                }
                if !self.confirm_danger_always(30).await {
                    return (false, Some(NOT_CONFIRMED), Value::Null);
                }
                let done = if initialized {
                    self.rekey(pin, NO_PASSPHRASE).await
                } else {
                    let store = self.store.as_mut().expect("checked");
                    self.vault
                        .setup(store, &mut self.rng, NO_PASSPHRASE)
                        .await
                        .map_err(|_| "could not initialize encrypted storage")
                };
                if let Err(error) = done {
                    return (false, Some(error), Value::Null);
                }
                // Nobody types anything to open it, so there is no code either.
                if let Some(store) = self.store.as_mut() {
                    let _ = self.vault.drop_wipe_code(store);
                }
                if self.set_board_flag(NO_PASSPHRASE_FLAG, true).is_err() {
                    return (false, Some("could not save the setting"), Value::Null);
                }
                self.auto_unlock().await;
                (true, None, Value::Null)
            }
            Some("on") => {
                if !off {
                    return (false, Some("the board already has a passphrase"), Value::Null);
                }
                if !(4..=64).contains(&new_pin.len()) || new_pin == NO_PASSPHRASE {
                    return (false, Some("new Vault PIN or passphrase must be 4 to 64 bytes"), Value::Null);
                }
                if !self.confirm_danger_always(30).await {
                    return (false, Some(NOT_CONFIRMED), Value::Null);
                }
                if let Err(error) = self.rekey(NO_PASSPHRASE, new_pin).await {
                    return (false, Some(error), Value::Null);
                }
                if self.set_board_flag(NO_PASSPHRASE_FLAG, false).is_err() {
                    return (false, Some("could not save the setting"), Value::Null);
                }
                (true, None, Value::Null)
            }
            _ => (false, Some("expected on or off"), Value::Null),
        }
    }

    /// label "off": dangerous steps no longer ask for BOOT (needs one last
    /// BOOT press and hold). label "on": they ask again.
    async fn confirm_mode(&mut self, mode: Option<&str>) -> (bool, Option<&'static str>, Value) {
        match mode {
            Some("on") => match self.set_board_flag(SKIP_CONFIRM_FLAG, false) {
                Ok(()) => (true, None, Value::Null),
                Err(()) => (false, Some("could not save the setting"), Value::Null),
            },
            Some("off") => {
                if self.skip_confirm() {
                    return (true, None, Value::Null);
                }
                if !self.confirm_danger_always(30).await {
                    return (false, Some(NOT_CONFIRMED), Value::Null);
                }
                match self.set_board_flag(SKIP_CONFIRM_FLAG, true) {
                    Ok(()) => (true, None, Value::Null),
                    Err(()) => (false, Some("could not save the setting"), Value::Null),
                }
            }
            _ => (false, Some("expected on or off"), Value::Null),
        }
    }

    #[cfg(not(feature = "chip-esp32"))]
    async fn confirm_boot(&mut self, seconds: u64) -> bool {
        // Every build (espcrypt and espcrypt lite) asks for a physical BOOT press;
        // the LED blinks white while it waits.
        let _claim = crate::claim::BootClaim::new();
        crate::led::set_state(crate::led::BOOT_CONFIRM);
        let mut released = !self.boot_button.is_low();
        let mut elapsed_ms = 0;
        while elapsed_ms < seconds * 1000 {
            let down = self.boot_button.is_low();
            if !down {
                released = true;
            } else if released {
                return true;
            }
            Timer::after_millis(10).await;
            elapsed_ms += 10;
        }
        false
    }

    #[cfg(not(feature = "chip-esp32"))]
    /// For dangerous actions: press BOOT once, then hold BOOT for two
    /// seconds, all within `seconds`. The LED blinks white for the press,
    /// then faster while it waits for the hold.
    async fn confirm_danger(&mut self, seconds: u64) -> bool {
        if self.skip_confirm() {
            return true;
        }
        self.confirm_danger_always(seconds).await
    }

    #[cfg(not(feature = "chip-esp32"))]
    /// Like confirm_danger, also when the owner turned confirmation off:
    /// for eFuse burns and for the board's own security settings.
    async fn confirm_danger_always(&mut self, seconds: u64) -> bool {
        self.confirm_hold(seconds, 2000).await
    }

    #[cfg(not(feature = "chip-esp32"))]
    async fn confirm_hold(&mut self, seconds: u64, hold_ms: u64) -> bool {
        let _claim = crate::claim::BootClaim::new();
        if !self.confirm_boot(seconds).await {
            return false;
        }
        crate::led::set_state(crate::led::BOOT_HOLD);
        let mut elapsed_ms = 0u64;
        // Released after the first press...
        while self.boot_button.is_low() {
            if elapsed_ms >= seconds * 1000 {
                return false;
            }
            Timer::after_millis(10).await;
            elapsed_ms += 10;
        }
        // ...then held down in one go.
        let mut held_ms = 0u64;
        while elapsed_ms < seconds * 1000 {
            if self.boot_button.is_low() {
                held_ms += 10;
                if held_ms >= hold_ms {
                    return true;
                }
            } else {
                held_ms = 0;
            }
            Timer::after_millis(10).await;
            elapsed_ms += 10;
        }
        false
    }

    #[cfg(not(feature = "chip-esp32"))]
    async fn confirm_passkey_presence(&mut self) -> bool {
        let auto = self
            .store
            .as_mut()
            .and_then(|store| {
                store
                    .read_u32(
                        &crate::storage::PASSKEY_NAMESPACE,
                        &esp_nvs::Key::from_str("touch"),
                    )
                    .ok()
                    .flatten()
            })
            .unwrap_or(0)
            == 1;
        if auto {
            return true;
        }
        let _claim = crate::claim::BootClaim::new();
        crate::led::set_state(crate::led::BOOT_CONFIRM);
        let button = self.passkey_button.as_ref().unwrap_or(&self.boot_button);
        let mut released = !button.is_low();
        let mut elapsed_ms = 0;
        while elapsed_ms < 30_000 {
            let down = button.is_low();
            if !down {
                released = true;
            } else if released {
                return true;
            }
            Timer::after_millis(10).await;
            elapsed_ms += 10;
        }
        false
    }

    #[cfg(feature = "passkey-store")]
    pub fn initialize_passkeys(&mut self) -> Result<(), ()> {
        let master_key = esp_nvs::Key::from_str("master");
        let mut stored_master = self
            .store
            .as_mut()
            .ok_or(())?
            .read_blob(&crate::storage::PASSKEY_NAMESPACE, &master_key)
            .ok()
            .flatten();
        let valid = stored_master.as_ref().is_some_and(|key| key.len() == 32);
        if let Some(master) = stored_master.as_mut() {
            master.zeroize();
        }
        if valid {
            #[cfg(all(
                feature = "passkey-store",
                any(feature = "chip-s2", feature = "chip-s3", feature = "chip-esp32")
            ))]
            {
                self.passkey_ready = true;
            }
            return Ok(());
        }
        let mut master = [0u8; 32];
        self.rng.fill_random(&mut master);
        let Some(store) = self.store.as_mut() else {
            master.zeroize();
            return Err(());
        };
        let result = store.write_blob(&crate::storage::PASSKEY_NAMESPACE, &master_key, &master);
        master.zeroize();
        #[cfg(all(
            feature = "passkey-store",
            any(feature = "chip-s2", feature = "chip-s3", feature = "chip-esp32")
        ))]
        {
            self.passkey_ready = result.is_ok();
        }
        result.map_err(|_| ())
    }

    async fn dispatch(&mut self, request: Request<'_>) -> (bool, Option<&'static str>, Value) {
        let Some(command) = request.command() else {
            return (false, Some("unknown command"), Value::Null);
        };
        if command != Command::Status {
            self.status_container = None;
        }
        if !cfg!(feature = "passkey-store")
            && matches!(
                command,
                Command::PasskeyStatus
                    | Command::PasskeyList
                    | Command::PasskeyDelete
                    | Command::PasskeySetTouch
                    | Command::PasskeySetPin
                    | Command::PasskeyChangePin
                    | Command::PasskeyReset
                    | Command::PasskeyWink
                    | Command::PasskeyExport
                    | Command::PasskeyImport
                    | Command::PasskeyRename
                    | Command::PasskeyUse
            )
        {
            return (false, Some("unknown command"), Value::Null);
        }
        if self.via != crate::usage::VIA_USB
            && !(cfg!(feature = "chip-esp32") && command != Command::Recovery)
            && matches!(
                command,
                Command::OtaBegin | Command::OtaWrite | Command::OtaAbort | Command::OtaEnd | Command::Recovery
            )
        {
            return (false, Some("firmware updates only go over USB: connect the board with a cable"), Value::Null);
        }
        if !matches!(
            command,
            Command::Status
                | Command::Recovery
                | Command::FactoryReset
                | Command::InitStorage
                | Command::SetTime
                | Command::OtaBegin
                | Command::OtaWrite
                | Command::OtaAbort
                | Command::OtaEnd
        ) && self.store.is_none()
        {
            return (false, Some("Vault storage is not initialized"), Value::Null);
        }
        #[cfg(feature = "chip-esp32")]
        if let Some(answer) = alloc::boxed::Box::pin(self.before(command, &request)).await {
            return answer;
        }
        match command {
            // A board with a screen has answered these.
            Command::Ask | Command::RemoteState | Command::Card | Command::Tailnet => (false, Some("unknown command"), Value::Null),
            Command::Status => (true, None, self.status_result(request.log == Some(true))),
            Command::InitStorage => {
                if self.store.is_some() {
                    (true, None, Value::Null)
                } else {
                    (
                        false,
                        Some("NVS initialization failed; existing data was not erased"),
                        Value::Null,
                    )
                }
            }
            Command::SetupPin => {
                let Some(store) = self.store.as_mut() else {
                    return (false, Some("Vault storage is not initialized"), Value::Null);
                };
                match self
                    .vault
                    .setup(
                        store,
                        &mut self.rng,
                        request.pin.as_deref().unwrap_or("").as_bytes(),
                    )
                    .await
                {
                    Ok(()) => (true, None, Value::Null),
                    Err(VaultError::InvalidPin) => (
                        false,
                        Some("Vault PIN or passphrase must be 4 to 64 bytes"),
                        Value::Null,
                    ),
                    Err(VaultError::AlreadyInitialized) => {
                        (false, Some("Vault passphrase is already set"), Value::Null)
                    }
                    Err(_) => (
                        false,
                        Some("could not initialize encrypted storage"),
                        Value::Null,
                    ),
                }
            }
            Command::Unlock => {
                let pin = request.pin.as_deref().unwrap_or("").as_bytes();
                self.after_tries(pin).await;
                let Some(store) = self.store.as_mut() else {
                    return (false, Some("Vault storage is not initialized"), Value::Null);
                };
                match self.vault.unlock(store, &mut self.rng, pin).await {
                    Ok(()) => (true, None, Value::Null),
                    // An app also tries passphrases by itself, of another board
                    // or of before a change. Those never erase anything.
                    Err(VaultError::WipeCode) if request.label.as_deref() == Some(TYPED) => {
                        self.pw_clear();
                        self.vault.lock();
                        crate::settle::must_wipe();
                        self.restart_after_response = true;
                        (false, Some(NOT_OPEN), Value::Null)
                    }
                    Err(VaultError::InvalidPin) => (
                        false,
                        Some("Vault PIN or passphrase must be 4 to 64 bytes"),
                        Value::Null,
                    ),
                    // Data of older firmware, or a backup, that is not split into
                    // items yet: it stays as it is.
                    Err(VaultError::Storage(StoreError::Full)) => (
                        false,
                        Some("not enough free storage to open the data on this espvault; nothing was changed"),
                        Value::Null,
                    ),
                    Err(VaultError::Memory) => (false, Some("not enough free memory; restart the espvault and try again"), Value::Null),
                    Err(VaultError::DamagedItem) => (false, Some("the encrypted storage is damaged"), Value::Null),
                    Err(_) => (false, Some(NOT_OPEN), Value::Null),
                }
            }
            Command::Lock => {
                self.pw_clear();
                self.vault.lock();
                (true, None, Value::Null)
            }
            Command::Leave => {
                if !self.presence.others(self.who, embassy_time::Instant::now().as_secs()) {
                    self.pw_clear();
                    self.vault.lock();
                }
                (true, None, serde_json::json!({ "locked": !self.vault.is_unlocked() }))
            }
            Command::ChangePin => {
                let new_pin = request.new_pin.as_deref().unwrap_or("").as_bytes();
                if !(4..=64).contains(&new_pin.len()) {
                    return (
                        false,
                        Some("new Vault PIN or passphrase must be 4 to 64 bytes"),
                        Value::Null,
                    );
                }
                let pin = request.pin.as_deref().unwrap_or("").as_bytes();
                self.after_tries(pin).await;
                match self.rekey(pin, new_pin).await {
                    Ok(()) => (true, None, Value::Null),
                    Err(why) => (false, Some(why), Value::Null),
                }
            }
            Command::WipeCode => {
                let pin = request.pin.as_deref().unwrap_or("").as_bytes();
                let code = request.new_pin.as_deref().unwrap_or("").as_bytes();
                match self.wipe_code(request.label.as_deref(), pin, code).await {
                    Ok(()) => (true, None, Value::Null),
                    Err(why) => (false, Some(why), Value::Null),
                }
            }
            Command::List => self.list_keyfiles(request.offset),
            Command::Random => self.random_bytes(request.size),
            // Read-only: a test message, fingerprints of the results only.
            Command::ChipKeyTest => {
                #[cfg(any(feature = "chip-s3", feature = "chip-c3"))]
                let sha = Some(crate::devkey::sha_check().await);
                #[cfg(not(any(feature = "chip-s3", feature = "chip-c3")))]
                let sha: Option<bool> = None;
                (
                    true,
                    None,
                    serde_json::json!({ "runs": crate::devkey::self_test(), "shaHardwareMatches": sha }),
                )
            }
            Command::Create => {
                self.create_keyfile(
                    request.label.as_deref(),
                    request.app.as_deref(),
                    request.data.as_deref(),
                )
                .await
            }
            Command::Read => self.read_keyfile(request.object_id),
            Command::SendKey => self.send_key(request.data.as_deref()).await,
            Command::Delete => self.delete_object(request.object_id).await,
            Command::Rename => {
                self.rename_object(request.object_id, request.label.as_deref())
                    .await
            }
            Command::PwRead => self.pw_read(request.offset, request.label.as_deref() == Some("wrap")),
            Command::PwWriteBegin => self.pw_write_begin(request.size, request.rev),
            Command::PwWrite => self.pw_write(request.offset, request.data.as_deref(), request.label.as_deref() == Some("wrap")),
            Command::PwWriteEnd => self.pw_write_end(),
            Command::BackupExport => self.backup_export(request.offset),
            Command::BackupImportBegin => self.backup_import_begin(request.size, request.rev),
            Command::BackupImportWrite => {
                self.backup_import_write(request.offset, request.data.as_deref())
            }
            Command::BackupImportEnd => self.backup_import_end().await,
            Command::RsaList => self.rsa_list(request.offset),
            Command::RsaImport => self.rsa_import(request.label.as_deref(), request.data.as_deref()).await,
            Command::RsaGenerate => self.rsa_generate(request.label.as_deref(), request.size, request.app.as_deref()).await,
            Command::PassphraseMode => {
                let pin = request.pin.as_deref().unwrap_or("").as_bytes();
                let new_pin = request.new_pin.as_deref().unwrap_or("").as_bytes();
                self.passphrase_mode(request.label.as_deref(), pin, new_pin).await
            }
            Command::ConfirmMode => self.confirm_mode(request.label.as_deref()).await,
            Command::DangerConfirm => {
                if self.confirm_danger(30).await {
                    (true, None, Value::Null)
                } else {
                    (false, Some(NOT_CONFIRMED), Value::Null)
                }
            }
            Command::KeySetCert => self.key_set_cert(request.object_id, request.data.as_deref()).await,
            Command::KeySetSsh => self.key_set_ssh(request.object_id, request.label.as_deref()).await,
            Command::RsaSign => self.rsa_sign(request.object_id, request.data.as_deref(), request.app.as_deref() == Some("pss")),
            Command::RsaExport => self.rsa_export(request.object_id).await,
            Command::HardenCheck => (true, None, self.harden_status()),
            Command::ChipKeyBurn => self.chip_key_burn().await,
            Command::SecureBootBegin => self.secure_boot_begin(request.size),
            Command::SecureBootWrite => self.secure_boot_write(request.data.as_deref()),
            Command::SecureBootEnd => self.secure_boot_end().await,
            Command::SecureBootAbort => {
                self.boot_image = None;
                self.boot_expected = 0;
                (true, None, Value::Null)
            }
            Command::FactoryReset => self.factory_reset().await,
            Command::SshList if cfg!(feature = "ssh") => self.list_ssh_keys(request.offset),
            Command::SshGenerate if cfg!(feature = "ssh") => {
                self.generate_ssh_key(request.label.as_deref()).await
            }
            Command::SshSign if cfg!(feature = "ssh") => {
                self.sign_ssh(request.object_id, request.data.as_deref())
            }
            Command::SshList | Command::SshGenerate | Command::SshSign => {
                (false, Some("SSH is not enabled in this firmware"), Value::Null)
            }
            Command::PasskeyStatus => (true, None, self.passkey_status()),
            Command::PasskeyList => self.passkey_list(),
            Command::PasskeyDelete => self.passkey_delete(request.data.as_deref()),
            Command::PasskeySetTouch => self.passkey_set_touch(request.label.as_deref()),
            Command::PasskeySetPin => self.passkey_set_pin(request.pin.as_deref()),
            Command::PasskeyChangePin => {
                self.passkey_change_pin(request.pin.as_deref(), request.new_pin.as_deref())
            }
            Command::PasskeyReset => self.passkey_reset().await,
            Command::PasskeyWink => {
                crate::led::wink();
                (true, None, Value::Null)
            }
            Command::PasskeyExport => self.passkey_export(),
            Command::PasskeyImport => self.passkey_import(request.data.as_deref()),
            Command::PasskeyRename => self.passkey_rename(request.data.as_deref(), request.label.as_deref()),
            Command::PasskeyUse => self.passkey_use(request.data.as_deref()).await,
            Command::RadioGet => (true, None, self.radio_status()),
            Command::RadioSet => self.set_radio(request.data.as_deref()).await,
            Command::RadioPair => {
                // One computer cannot let another in while nobody is at the
                // board. A board with a screen has asked it there.
                if cfg!(not(feature = "chip-esp32")) && self.via != crate::usage::VIA_USB && !self.confirm_boot(30).await {
                    (false, Some(NOT_PRESSED), Value::Null)
                } else {
                    self.pair_radio(request.label.as_deref()).await
                }
            }
            Command::RadioUnpair => self.unpair_radio(request.label.as_deref()),
            Command::RadioDevConfirm => {
                if self.confirm_boot(30).await {
                    (true, None, Value::Null)
                } else {
                    (false, Some(NOT_PRESSED), Value::Null)
                }
            }
            Command::RadioLoop => (
                false,
                Some("Wi-Fi networking is not available in this firmware build"),
                Value::Null,
            ),
            Command::LedGet => (true, None, led_status()),
            Command::LedSet => self.set_led_levels(request.data.as_deref()),
            // There never was a layout without the recovery for this chip.
            #[cfg(feature = "chip-esp32")]
            Command::OtaBegin => alloc::boxed::Box::pin(self.update_begin(request.size, request.whole)).await,
            #[cfg(feature = "chip-esp32")]
            Command::OtaWrite => self.update_write(request.data.as_deref()),
            #[cfg(feature = "chip-esp32")]
            Command::OtaEnd => alloc::boxed::Box::pin(self.update_end(false)).await,
            #[cfg(feature = "chip-esp32")]
            Command::OtaAbort => {
                self.update_stop();
                (true, None, Value::Null)
            }
            #[cfg(not(feature = "chip-esp32"))]
            Command::OtaBegin => self.ota_begin(request.size),
            #[cfg(not(feature = "chip-esp32"))]
            Command::OtaWrite => self.ota_write(request.data.as_deref()),
            #[cfg(not(feature = "chip-esp32"))]
            Command::OtaAbort => self.ota_abort(),
            #[cfg(not(feature = "chip-esp32"))]
            Command::OtaEnd => self.ota_end(),
            Command::Recovery => self.recovery(),
            Command::SetTime => match request.time {
                Some(unix) if unix > 1_600_000_000 => {
                    crate::usage::set_time(unix);
                    #[cfg(all(
                        feature = "passkey-store",
                        any(feature = "chip-s2", feature = "chip-s3", feature = "chip-esp32")
                    ))]
                    crate::totp::set_time(unix);
                    (true, None, Value::Null)
                }
                _ => (false, Some("invalid time"), Value::Null),
            },
            Command::SlotList
            | Command::SlotWrite
            | Command::SlotDelete
            | Command::SlotExport
            | Command::SlotImport
                if !cfg!(all(
                    feature = "passkey-store",
                    any(feature = "chip-s2", feature = "chip-s3", feature = "chip-esp32")
                )) =>
            {
                (false, Some("unknown command"), Value::Null)
            }
            Command::SlotList => self.slot_list(),
            Command::SlotWrite => self.slot_write(
                request.object_id,
                request.label.as_deref(),
                request.data.as_deref(),
            ),
            Command::SlotDelete => self.slot_delete(request.object_id),
            Command::SlotExport => self.slot_export(),
            Command::SlotImport => self.slot_import(request.data.as_deref()),
            Command::Download | Command::Restart => {
                self.restart_after_response = true;
                (true, None, Value::Null)
            }
        }
    }

    #[cfg(not(feature = "chip-esp32"))]
    fn ota_updater<'a>(
        flash: &'a mut esp_storage::FlashStorage,
        partition_table: &'a mut [u8; PARTITION_TABLE_MAX_LEN],
    ) -> Result<OtaUpdater<'a, esp_storage::FlashStorage>, ()> {
        OtaUpdater::new(flash, partition_table).map_err(|_| ())
    }

    #[cfg(not(feature = "chip-esp32"))]
    fn ota_signature_check(image_size: usize, need_marker: bool) -> Result<(), &'static str> {
        if image_size < OTA_SIGNATURE_SECTOR * 2 {
            return Err("firmware image is too small to contain a signed app");
        }

        let mut flash = esp_storage::FlashStorage::new();
        let mut partition_table = [0u8; PARTITION_TABLE_MAX_LEN];
        let Ok(mut updater) = Self::ota_updater(&mut flash, &mut partition_table) else {
            return Err("could not read OTA partition table");
        };
        let Ok((mut partition, _)) = updater.next_partition() else {
            return Err("could not find next OTA partition");
        };

        let body_size = image_size - OTA_SIGNATURE_SECTOR;
        let mut hasher = Sha256::new();
        let mut chunk = [0u8; 1024];
        let mut offset = 0usize;
        let marker: &[u8] = core::hint::black_box(&CHIP_KEY_MARKER[..]);
        let mut found_marker = !need_marker;
        let mut tail = [0u8; 24];
        let mut tail_len = 0usize;
        while offset < body_size {
            let count = (body_size - offset).min(chunk.len());
            if partition.read(offset as u32, &mut chunk[..count]).is_err() {
                return Err("could not read firmware image from flash");
            }
            hasher.update(&chunk[..count]);
            if !found_marker {
                // Across the edge with the chunk before, then in this one.
                let head = count.min(marker.len() - 1);
                let mut joint = [0u8; 48];
                joint[..tail_len].copy_from_slice(&tail[..tail_len]);
                joint[tail_len..tail_len + head].copy_from_slice(&chunk[..head]);
                found_marker = contains(&joint[..tail_len + head], marker)
                    || contains(&chunk[..count], marker);
                tail_len = count.min(marker.len() - 1);
                tail[..tail_len].copy_from_slice(&chunk[count - tail_len..count]);
            }
            offset += count;
        }
        if !found_marker {
            return Err("this firmware is too old for this espvault: its data is sealed with its chip");
        }
        let image_digest: [u8; 32] = hasher.finalize().into();
        let mut sector = [0u8; OTA_SIGNATURE_SECTOR];
        if partition.read(body_size as u32, &mut sector).is_err() {
            return Err("could not read firmware signature block from flash");
        }

        espcrypt_slots::signature::check(&sector, &image_digest)
    }

    /// Starts the recovery, which takes the update over USB.
    fn recovery(&mut self) -> (bool, Option<&'static str>, Value) {
        if !crate::layout::spread() {
            return (false, Some("this board has no recovery yet"), Value::Null);
        }
        let mut chip = crate::settle::Chip(esp_storage::FlashStorage::new());
        if espcrypt_slots::request_update(&mut chip).is_err() {
            return (false, Some("could not start the recovery"), Value::Null);
        }
        self.vault.lock();
        self.restart_after_response = true;
        #[cfg(feature = "chip-esp32")]
        crate::screen::leaves(espcrypt_touch::board::Going::Update);
        (true, None, Value::Null)
    }

    #[cfg(not(feature = "chip-esp32"))]
    fn ota_begin(&mut self, size: Option<f64>) -> (bool, Option<&'static str>, Value) {
        // The second slot is storage now: only the recovery writes firmware.
        if crate::layout::spread() {
            return (false, Some("updates go through the recovery: update the app"), Value::Null);
        }
        if self.ota_active {
            return (
                false,
                Some("firmware update is already running"),
                Value::Null,
            );
        }
        let Some(size) = size.filter(|n| {
            n.is_finite() && *n >= (OTA_SIGNATURE_SECTOR * 2) as f64 && *n <= 0x1e0000 as f64
        }) else {
            return (
                false,
                Some("firmware image is empty or invalid"),
                Value::Null,
            );
        };
        let expected = size as usize;
        let mut flash = esp_storage::FlashStorage::new();
        let mut partition_table = [0u8; PARTITION_TABLE_MAX_LEN];
        let Ok(mut updater) = Self::ota_updater(&mut flash, &mut partition_table) else {
            return (
                false,
                Some("could not start signed firmware update"),
                Value::Null,
            );
        };
        let Ok((partition, _)) = updater.next_partition() else {
            return (
                false,
                Some("could not start signed firmware update"),
                Value::Null,
            );
        };
        if expected > partition.capacity() {
            return (
                false,
                Some("firmware image does not fit the OTA slot"),
                Value::Null,
            );
        }
        self.ota_expected = expected;
        self.ota_received = 0;
        self.ota_first_byte = None;
        self.ota_active = true;
        (true, None, Value::Null)
    }

    #[cfg(not(feature = "chip-esp32"))]
    fn ota_write(&mut self, encoded: Option<&str>) -> (bool, Option<&'static str>, Value) {
        if !self.ota_active {
            return (false, Some("no firmware update is running"), Value::Null);
        }
        let Some(encoded) = encoded else {
            self.ota_abort();
            return (false, Some("invalid firmware chunk"), Value::Null);
        };
        let mut decoded = Vec::new();
        if STANDARD.decode_vec(encoded, &mut decoded).is_err()
            || decoded.is_empty()
            || self.ota_received.saturating_add(decoded.len()) > self.ota_expected
        {
            decoded.zeroize();
            self.ota_abort();
            return (false, Some("invalid firmware chunk"), Value::Null);
        }
        if self.ota_first_byte.is_none() {
            self.ota_first_byte = decoded.first().copied();
        }
        let decoded_len = decoded.len();
        let mut flash = esp_storage::FlashStorage::new();
        let mut partition_table = [0u8; PARTITION_TABLE_MAX_LEN];
        let written =
            Self::ota_updater(&mut flash, &mut partition_table).and_then(|mut updater| {
                let (mut partition, _) = updater.next_partition().map_err(|_| ())?;
                partition
                    .write(self.ota_received as u32, &decoded)
                    .map_err(|_| ())
            });
        decoded.zeroize();
        if written.is_err() {
            self.ota_abort();
            return (false, Some("writing firmware chunk failed"), Value::Null);
        }
        self.ota_received += decoded_len;
        (true, None, Value::Null)
    }

    fn ota_abort(&mut self) -> (bool, Option<&'static str>, Value) {
        self.ota_active = false;
        self.ota_expected = 0;
        self.ota_received = 0;
        self.ota_first_byte = None;
        (true, None, Value::Null)
    }

    #[cfg(not(feature = "chip-esp32"))]
    fn ota_end(&mut self) -> (bool, Option<&'static str>, Value) {
        if !self.ota_active {
            return (false, Some("no firmware update is running"), Value::Null);
        }
        if self.ota_received != self.ota_expected {
            self.ota_abort();
            return (false, Some("firmware image is incomplete"), Value::Null);
        }
        if self.ota_first_byte != Some(0xe9) {
            self.ota_abort();
            return (false, Some("firmware image header is invalid"), Value::Null);
        }
        let need_marker = crate::devkey::key_block().is_some()
            || self.store.as_ref().is_some_and(|store| store.chip_protected());
        if let Err(reason) = Self::ota_signature_check(self.ota_expected, need_marker) {
            self.ota_abort();
            return (false, Some(reason), Value::Null);
        }
        let mut flash = esp_storage::FlashStorage::new();
        let mut partition_table = [0u8; PARTITION_TABLE_MAX_LEN];
        let activated = Self::ota_updater(&mut flash, &mut partition_table)
            .and_then(|mut updater| updater.activate_next_partition().map_err(|_| ()));
        self.ota_active = false;
        self.ota_expected = 0;
        self.ota_received = 0;
        self.ota_first_byte = None;
        if activated.is_err() {
            return (
                false,
                Some("could not select updated firmware"),
                Value::Null,
            );
        }
        self.restart_after_response = true;
        (true, None, Value::Null)
    }

    fn passkey_status(&mut self) -> Value {
        #[cfg(all(
            feature = "passkey-store",
            any(feature = "chip-s2", feature = "chip-s3", feature = "chip-esp32")
        ))]
        let ready = self.passkey_ready;
        #[cfg(not(all(
            feature = "passkey-store",
            any(feature = "chip-s2", feature = "chip-s3", feature = "chip-esp32")
        )))]
        let ready = false;
        let Some(store) = self.store.as_mut() else {
            return Value::Null;
        };
        let pin_key = esp_nvs::Key::from_str("pin");
        let retry_key = esp_nvs::Key::from_str("retries");
        let touch_key = esp_nvs::Key::from_str("touch");
        let mut pin_blob = store
            .read_blob(&crate::storage::PASSKEY_NAMESPACE, &pin_key)
            .ok()
            .flatten();
        let pin_set = pin_blob.as_ref().is_some_and(|pin| pin.len() == 16);
        if let Some(pin) = pin_blob.as_mut() {
            pin.zeroize();
        }
        let retries = store
            .read_u32(&crate::storage::PASSKEY_NAMESPACE, &retry_key)
            .ok()
            .flatten()
            .unwrap_or(8);
        let touch = store
            .read_u32(&crate::storage::PASSKEY_NAMESPACE, &touch_key)
            .ok()
            .flatten()
            .unwrap_or(0);
        let credentials = resident_count(store);
        let stats = store.entry_counts().unwrap_or_default();
        let mac = esp_hal::efuse::Efuse::mac_address();
        let device_id = alloc::format!(
            "{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
            mac[0],
            mac[1],
            mac[2],
            mac[3],
            mac[4],
            mac[5]
        );
        serde_json::json!({
            "firmware": "espcrypt",
            "version": crate::ESP_APP_DESC.version(),
            "chip": chip_name(),
            "ready": ready,
            "rgbLed": crate::led::rgb_present(),
            "combined": !cfg!(feature = "passkey-only"),
            "deviceId": device_id,
            "pinSet": pin_set,
            "pinRetries": retries as u8,
            "credentials": credentials,
            "maxCredentials": 50,
            "credentialBytes": 396,
            "touch": if touch == 1 { "auto" } else { "button" },
            "rename": true,
            "usage": true,
            "extensions": ["credProtect", "hmac-secret", "largeBlobKey"],
            "storage": {
                "usedEntries": stats.0,
                "freeEntries": stats.1,
                "totalEntries": stats.2,
                "entryBytes": 32,
                "partitionBytes": crate::storage::nvs_size()
            },
        })
    }

    fn passkey_list(&mut self) -> (bool, Option<&'static str>, Value) {
        let Some(store) = self.store.as_mut() else {
            return (false, Some("storage is not ready"), Value::Null);
        };
        let mut credentials = Vec::new();
        for slot in 0..50 {
            let key = resident_key(slot);
            let Some(mut raw) = store
                .read_blob(&crate::storage::PASSKEY_NAMESPACE, &key)
                .ok()
                .flatten()
            else {
                continue;
            };
            if let Some(resident) = Resident::decode(&raw) {
                credentials.push(serde_json::json!({
                    "id": hex_lower(&resident.credential_id),
                    "rpId": resident.rp_id,
                    "userName": resident.user_name,
                    "displayName": resident.display_name,
                    "created": resident.created,
                    "protect": resident.credential_id[0],
                    "slot": slot
                }));
            }
            raw.fill(0);
        }
        for row in credentials.iter_mut() {
            let id = row.get("id").and_then(Value::as_str).and_then(decode_credential_id);
            if let Some(id) = id {
                self.add_usage(row, crate::usage::PASSKEYS, crate::usage::passkey_key(&id));
            }
        }
        (
            true,
            None,
            serde_json::json!({ "credentials": credentials }),
        )
    }

    fn passkey_delete(&mut self, encoded_id: Option<&str>) -> (bool, Option<&'static str>, Value) {
        let Some(id) = encoded_id.and_then(decode_credential_id) else {
            return (false, Some("invalid passkey id"), Value::Null);
        };
        let Some(store) = self.store.as_mut() else {
            return (false, Some("storage is not ready"), Value::Null);
        };
        let mut found = None;
        for slot in 0..50 {
            let key = resident_key(slot);
            let Some(mut raw) = store
                .read_blob(&crate::storage::PASSKEY_NAMESPACE, &key)
                .ok()
                .flatten()
            else {
                continue;
            };
            let matches = raw.len() == 396 && raw.get(..33) == Some(id.as_slice());
            raw.fill(0);
            if matches {
                found = Some(key);
                break;
            }
        }
        let Some(key) = found else {
            return (false, Some("passkey not found"), Value::Null);
        };
        if store
            .delete(&crate::storage::PASSKEY_NAMESPACE, &key)
            .is_err()
        {
            return (false, Some("passkey not found"), Value::Null);
        }
        bump_passkey_revision(store);
        (true, None, Value::Null)
    }

    /// Changes the name shown for a passkey (its display name), in place.
    fn passkey_rename(&mut self, encoded_id: Option<&str>, name: Option<&str>) -> (bool, Option<&'static str>, Value) {
        let Some(id) = encoded_id.and_then(decode_credential_id) else {
            return (false, Some("invalid passkey id"), Value::Null);
        };
        let name = name.unwrap_or("").trim();
        if name.is_empty() || name.len() > 64 {
            return (false, Some("give the passkey a name (at most 64 bytes)"), Value::Null);
        }
        let Some(store) = self.store.as_mut() else {
            return (false, Some("storage is not ready"), Value::Null);
        };
        for slot in 0..50 {
            let key = resident_key(slot);
            let Some(mut raw) = store
                .read_blob(&crate::storage::PASSKEY_NAMESPACE, &key)
                .ok()
                .flatten()
            else {
                continue;
            };
            if raw.len() != 396 || raw.get(..33) != Some(id.as_slice()) {
                raw.fill(0);
                continue;
            }
            raw[324..389].fill(0);
            raw[324..324 + name.len()].copy_from_slice(name.as_bytes());
            let result = store.write_blob(&crate::storage::PASSKEY_NAMESPACE, &key, &raw);
            raw.fill(0);
            if result.is_err() {
                return (false, Some("could not save the passkey"), Value::Null);
            }
            bump_passkey_revision(store);
            return (true, None, Value::Null);
        }
        (false, Some("passkey not found"), Value::Null)
    }

    /// Makes a passkey or signs in with one for a website that the browser
    /// extension is on. `data` (base64) is the CTAP request, and so is the
    /// answer.
    #[cfg(all(
        feature = "passkey-store",
        any(feature = "chip-s2", feature = "chip-s3", feature = "chip-esp32")
    ))]
    async fn passkey_use(&mut self, encoded: Option<&str>) -> (bool, Option<&'static str>, Value) {
        if !self.vault.is_unlocked() {
            return LOCKED;
        }
        let Some(request) = encoded.and_then(|text| STANDARD.decode(text).ok()) else {
            return (false, Some("invalid base64 data"), Value::Null);
        };
        // Without a passphrase nobody showed who they are.
        let verified = !self.no_passphrase();
        let Some(store) = self.store.as_mut() else {
            return (false, Some("storage is not ready"), Value::Null);
        };
        let button = self.passkey_button.as_ref().unwrap_or(&self.boot_button);
        // On the heap: this is a large one, and every command would carry it.
        let work = self.ctap.handle_for_app(&request, verified, store, &mut self.rng, button);
        let response = alloc::boxed::Box::pin(work).await;
        self.note_passkey_use();
        (true, None, serde_json::json!({ "data": STANDARD.encode(&response) }))
    }

    #[cfg(not(all(
        feature = "passkey-store",
        any(feature = "chip-s2", feature = "chip-s3", feature = "chip-esp32")
    )))]
    async fn passkey_use(&mut self, _encoded: Option<&str>) -> (bool, Option<&'static str>, Value) {
        (false, Some("unknown command"), Value::Null)
    }

    /// Counts the passkey that was used to sign in.
    #[cfg(all(
        feature = "passkey-store",
        any(feature = "chip-s2", feature = "chip-s3", feature = "chip-esp32")
    ))]
    fn note_passkey_use(&mut self) {
        if let (Some(id), Some(store)) = (self.ctap.used.take(), self.store.as_mut()) {
            self.usage.record(store, crate::usage::PASSKEYS, crate::usage::passkey_key(&id), self.via);
        }
    }

    /// How passkey_use asks whether somebody is there: with BOOT, or not at
    /// all. Nothing when this board cannot do it.
    fn passkey_use_mode(&mut self) -> &'static str {
        if !self.passkey_ready() {
            return "";
        }
        let touch = self
            .store
            .as_mut()
            .and_then(|store| store.read_u32(&crate::storage::PASSKEY_NAMESPACE, &esp_nvs::Key::from_str("touch")).ok().flatten());
        if touch == Some(1) { "auto" } else { "button" }
    }

    fn passkey_set_touch(&mut self, mode: Option<&str>) -> (bool, Option<&'static str>, Value) {
        let Some(mode) = mode.filter(|mode| *mode == "auto" || *mode == "button") else {
            return (
                false,
                Some("touch mode must be button or auto"),
                Value::Null,
            );
        };
        let Some(store) = self.store.as_mut() else {
            return (false, Some("storage is not ready"), Value::Null);
        };
        let touch = if mode == "auto" { 1 } else { 0 };
        if store
            .write_u32(
                &crate::storage::PASSKEY_NAMESPACE,
                &esp_nvs::Key::from_str("touch"),
                touch,
            )
            .is_err()
        {
            return (false, Some("operation failed"), Value::Null);
        }
        bump_passkey_revision(store);
        (true, None, Value::Null)
    }

    fn passkey_set_pin(&mut self, pin: Option<&str>) -> (bool, Option<&'static str>, Value) {
        let Some(pin) = pin else {
            return (false, Some("missing PIN"), Value::Null);
        };
        let Some(store) = self.store.as_mut() else {
            return (false, Some("operation failed"), Value::Null);
        };
        if passkey_pin_is_set(store) {
            return (
                false,
                Some("a PIN is already set; change it instead"),
                Value::Null,
            );
        }
        if !(4..=63).contains(&pin.len()) {
            return (
                false,
                Some("the PIN must be 4 to 63 characters"),
                Value::Null,
            );
        }
        let digest = Sha256::digest(pin.as_bytes());
        let mut hash = [0u8; 16];
        hash.copy_from_slice(&digest[..16]);
        let saved = save_passkey_pin_hash(store, &hash);
        hash.zeroize();
        if saved {
            (true, None, Value::Null)
        } else {
            (false, Some("operation failed"), Value::Null)
        }
    }

    fn passkey_change_pin(
        &mut self,
        old_pin: Option<&str>,
        new_pin: Option<&str>,
    ) -> (bool, Option<&'static str>, Value) {
        let (Some(old_pin), Some(new_pin)) = (old_pin, new_pin) else {
            return (false, Some("missing PIN"), Value::Null);
        };
        let Some(store) = self.store.as_mut() else {
            return (false, Some("operation failed"), Value::Null);
        };
        if !passkey_pin_is_set(store) {
            return set_passkey_pin_with_store(store, new_pin);
        }
        let retries = store
            .read_u32(
                &crate::storage::PASSKEY_NAMESPACE,
                &esp_nvs::Key::from_str("retries"),
            )
            .ok()
            .flatten()
            .unwrap_or(8) as u8;
        if retries == 0 {
            return (
                false,
                Some("PIN blocked: reset the security key"),
                Value::Null,
            );
        }
        if self.pin_failures_since_boot >= 3 {
            return (
                false,
                Some("too many wrong PINs: unplug and reconnect the key"),
                Value::Null,
            );
        }
        let new_retries = retries - 1;
        let _ = store.write_u32(
            &crate::storage::PASSKEY_NAMESPACE,
            &esp_nvs::Key::from_str("retries"),
            new_retries as u32,
        );
        let Some(mut stored_hash) = passkey_pin_hash(store) else {
            return (false, Some("operation failed"), Value::Null);
        };
        let old_hash = Sha256::digest(old_pin.as_bytes());
        let matches = constant_time_equal(&stored_hash, &old_hash[..16]);
        stored_hash.zeroize();
        if !matches {
            self.pin_failures_since_boot = self.pin_failures_since_boot.saturating_add(1);
            if new_retries == 0 {
                return (
                    false,
                    Some("PIN blocked: reset the security key"),
                    Value::Null,
                );
            }
            if self.pin_failures_since_boot >= 3 {
                return (
                    false,
                    Some("too many wrong PINs: unplug and reconnect the key"),
                    Value::Null,
                );
            }
            return (false, Some("wrong PIN"), Value::Null);
        }
        let _ = store.write_u32(
            &crate::storage::PASSKEY_NAMESPACE,
            &esp_nvs::Key::from_str("retries"),
            8,
        );
        self.pin_failures_since_boot = 0;
        if !(4..=63).contains(&new_pin.len()) {
            return (
                false,
                Some("the PIN must be 4 to 63 characters"),
                Value::Null,
            );
        }
        let digest = Sha256::digest(new_pin.as_bytes());
        let mut hash = [0u8; 16];
        hash.copy_from_slice(&digest[..16]);
        let saved = save_passkey_pin_hash(store, &hash);
        hash.zeroize();
        if saved {
            (true, None, Value::Null)
        } else {
            (false, Some("operation failed"), Value::Null)
        }
    }

    async fn passkey_reset(&mut self) -> (bool, Option<&'static str>, Value) {
        if !self.confirm_passkey_presence().await {
            return (
                false,
                Some(RESET_NOT_PRESSED),
                Value::Null,
            );
        }
        let Some(store) = self.store.as_mut() else {
            return (false, Some("could not erase the passkeys"), Value::Null);
        };
        let revision = store
            .read_u32(
                &crate::storage::PASSKEY_NAMESPACE,
                &esp_nvs::Key::from_str("rev"),
            )
            .ok()
            .flatten()
            .unwrap_or(0)
            .wrapping_add(1);
        if store
            .erase_namespace(&crate::storage::PASSKEY_NAMESPACE)
            .is_err()
        {
            return (false, Some("could not erase the passkeys"), Value::Null);
        }
        store.set_resident_sequence(0);
        let mut master = [0u8; 32];
        self.rng.fill_random(&mut master);
        let result = store
            .write_blob(
                &crate::storage::PASSKEY_NAMESPACE,
                &esp_nvs::Key::from_str("master"),
                &master,
            )
            .and_then(|()| {
                store.write_u32(
                    &crate::storage::PASSKEY_NAMESPACE,
                    &esp_nvs::Key::from_str("rev"),
                    revision,
                )
            });
        master.zeroize();
        self.pin_failures_since_boot = 0;
        if result.is_err() {
            return (false, Some("could not erase the passkeys"), Value::Null);
        }
        (true, None, Value::Null)
    }

    fn passkey_export(&mut self) -> (bool, Option<&'static str>, Value) {
        if !self.vault.is_unlocked() {
            return (false, Some("locked"), Value::Null);
        }
        let Some(mut state) = self.export_passkey_state() else {
            return (false, Some("could not export the passkeys"), Value::Null);
        };
        let wrapped = self
            .vault
            .seal_session_payload(&mut self.rng, b"PKS1", &state);
        state.zeroize();
        let Ok(mut wrapped) = wrapped else {
            return (false, Some("could not export the passkeys"), Value::Null);
        };
        let encoded = STANDARD.encode(&wrapped);
        wrapped.zeroize();
        let revision = self
            .store
            .as_mut()
            .and_then(|store| {
                store
                    .read_u32(
                        &crate::storage::PASSKEY_NAMESPACE,
                        &esp_nvs::Key::from_str("rev"),
                    )
                    .ok()
                    .flatten()
            })
            .unwrap_or(0);
        (
            true,
            None,
            serde_json::json!({ "data": encoded, "rev": revision }),
        )
    }

    fn export_passkey_state(&mut self) -> Option<Vec<u8>> {
        const HEAD: usize = 64;
        let store = self.store.as_mut()?;
        let master = esp_nvs::Key::from_str("master");
        let mut master = store
            .read_blob(&crate::storage::PASSKEY_NAMESPACE, &master)
            .ok()??;
        if master.len() != 32 {
            master.zeroize();
            return None;
        }
        let pin_key = esp_nvs::Key::from_str("pin");
        let mut pin = store
            .read_blob(&crate::storage::PASSKEY_NAMESPACE, &pin_key)
            .ok()
            .flatten()
            .unwrap_or_default();
        let pin_set = pin.len() == 16;
        if !pin_set {
            pin.fill(0);
            pin.resize(16, 0);
        }
        let retries = store
            .read_u32(
                &crate::storage::PASSKEY_NAMESPACE,
                &esp_nvs::Key::from_str("retries"),
            )
            .ok()
            .flatten()
            .unwrap_or(8) as u8;
        let touch = u8::from(
            store
                .read_u32(
                    &crate::storage::PASSKEY_NAMESPACE,
                    &esp_nvs::Key::from_str("touch"),
                )
                .ok()
                .flatten()
                .unwrap_or(0)
                == 1,
        );
        let counter = store
            .read_u32(
                &crate::storage::PASSKEY_NAMESPACE,
                &esp_nvs::Key::from_str("counter"),
            )
            .ok()
            .flatten()
            .unwrap_or(0);
        let revision = store
            .read_u32(
                &crate::storage::PASSKEY_NAMESPACE,
                &esp_nvs::Key::from_str("rev"),
            )
            .ok()
            .flatten()
            .unwrap_or(0);
        let mut state = Vec::with_capacity(HEAD + 50 * 396);
        state.extend_from_slice(b"PKS1");
        state.extend_from_slice(&master);
        state.push(u8::from(pin_set));
        state.extend_from_slice(&pin);
        state.push(retries);
        state.push(touch);
        state.extend_from_slice(&counter.to_le_bytes());
        state.extend_from_slice(&revision.to_le_bytes());
        state.push(0);
        master.zeroize();
        pin.zeroize();

        for slot in 0..50 {
            let Some(mut resident) = store
                .read_blob(&crate::storage::PASSKEY_NAMESPACE, &resident_key(slot))
                .ok()
                .flatten()
            else {
                continue;
            };
            if resident.len() == 396 {
                state.extend_from_slice(&resident);
                state[63] = state[63].saturating_add(1);
            }
            resident.zeroize();
        }
        Some(state)
    }

    fn passkey_import(&mut self, encoded: Option<&str>) -> (bool, Option<&'static str>, Value) {
        if !self.vault.is_unlocked() {
            return (false, Some("locked"), Value::Null);
        }
        let mut wrapped = Vec::new();
        if STANDARD
            .decode_vec(encoded.unwrap_or(""), &mut wrapped)
            .is_err()
            || wrapped.len() < 32
        {
            wrapped.zeroize();
            return (false, Some("invalid passkey backup"), Value::Null);
        }
        let state = self.vault.open_session_payload(b"PKS1", &wrapped);
        wrapped.zeroize();
        let Ok(mut state) = state else {
            return (
                false,
                Some("this passkey backup belongs to another Vault container"),
                Value::Null,
            );
        };
        let result = self.import_passkey_state(&state);
        state.zeroize();
        match result {
            Ok(()) => (true, None, Value::Null),
            Err(()) => (false, Some("could not save the passkeys"), Value::Null),
        }
    }

    fn import_passkey_state(&mut self, state: &[u8]) -> Result<(), ()> {
        const HEAD: usize = 64;
        if state.len() < HEAD || &state[..4] != b"PKS1" {
            return Err(());
        }
        let count = state[63] as usize;
        if count > 50 || state.len() != HEAD + count * 396 {
            return Err(());
        }
        let store = self.store.as_mut().ok_or(())?;
        let ns = &crate::storage::PASSKEY_NAMESPACE;
        let local_counter = store
            .read_u32(ns, &esp_nvs::Key::from_str("counter"))
            .map_err(|_| ())?
            .unwrap_or(0);
        let imported_counter = u32::from_le_bytes(state[55..59].try_into().map_err(|_| ())?);
        let counter = imported_counter.max(local_counter).wrapping_add(1);
        store
            .write_blob(ns, &esp_nvs::Key::from_str("master"), &state[4..36])
            .map_err(|_| ())?;
        if state[36] != 0 {
            store
                .write_blob(ns, &esp_nvs::Key::from_str("pin"), &state[37..53])
                .map_err(|_| ())?;
        } else {
            store
                .delete(ns, &esp_nvs::Key::from_str("pin"))
                .map_err(|_| ())?;
        }
        store
            .write_u32(ns, &esp_nvs::Key::from_str("retries"), state[53] as u32)
            .map_err(|_| ())?;
        store
            .write_u32(ns, &esp_nvs::Key::from_str("touch"), state[54] as u32)
            .map_err(|_| ())?;
        store
            .write_u32(ns, &esp_nvs::Key::from_str("counter"), counter)
            .map_err(|_| ())?;
        let revision = u32::from_le_bytes(state[59..63].try_into().map_err(|_| ())?);
        store
            .write_u32(ns, &esp_nvs::Key::from_str("rev"), revision)
            .map_err(|_| ())?;
        for slot in 0..50 {
            let key = resident_key(slot);
            if slot < count {
                let start = HEAD + slot * 396;
                store
                    .write_blob(ns, &key, &state[start..start + 396])
                    .map_err(|_| ())?;
            } else {
                store.delete(ns, &key).map_err(|_| ())?;
            }
        }
        let sequence = (0..count)
            .map(|slot| {
                let start = HEAD + slot * 396 + 392;
                u32::from_le_bytes(state[start..start + 4].try_into().unwrap_or([0; 4]))
            })
            .max()
            .unwrap_or(0);
        store.set_resident_sequence(sequence);
        Ok(())
    }

    pub(crate) fn load_led_levels(&mut self) {
        let Some(store) = self.store.as_mut() else {
            return;
        };
        if let Ok(Some(levels)) = store.read_blob(&crate::storage::LED_NAMESPACE, &esp_nvs::Key::from_str("levels")) {
            crate::led::load_levels(&levels);
        }
    }

    fn set_led_levels(&mut self, data: Option<&str>) -> (bool, Option<&'static str>, Value) {
        if !crate::led::rgb_present() && !crate::led::single_present() {
            return (false, Some("this board has no LED to set"), Value::Null);
        }
        let Some(config) = data.and_then(|data| serde_json::from_str::<Value>(data).ok()) else {
            return (false, Some("invalid LED settings"), Value::Null);
        };
        let Some(entries) = config.as_object() else {
            return (false, Some("invalid LED settings"), Value::Null);
        };
        let mut levels = crate::led::levels();
        for (name, value) in entries {
            let slot = crate::led::ACTIONS.iter().position(|action| action == name);
            let level = value.as_u64().and_then(|level| u8::try_from(level).ok());
            let (Some(slot), Some(level)) = (slot, level) else {
                return (false, Some("invalid LED settings"), Value::Null);
            };
            levels[slot] = level;
        }
        for (slot, level) in levels.iter().enumerate() {
            crate::led::set_level(slot, *level);
        }
        let Some(store) = self.store.as_mut() else {
            return (false, Some("storage is not ready"), Value::Null);
        };
        let saved = crate::led::levels();
        if store
            .write_blob(&crate::storage::LED_NAMESPACE, &esp_nvs::Key::from_str("levels"), &saved)
            .is_err()
        {
            return (false, Some("could not save the LED settings"), Value::Null);
        }
        (true, None, led_status())
    }

    fn radio_status(&mut self) -> Value {
        let flags_key = esp_nvs::Key::from_str("flags");
        let name_key = esp_nvs::Key::from_str("name");
        let ssid_key = esp_nvs::Key::from_str("ssid");
        let Some(store) = self.store.as_mut() else {
            return serde_json::json!({});
        };
        let (flags, saved_name, ssid, clients) = {
            let flags = store
                .read_u32(&crate::storage::RADIO_NAMESPACE, &flags_key)
                .ok()
                .flatten()
                .unwrap_or(0)
                & RADIO_FLAGS;
            let saved_name = store
                .read_string(&crate::storage::RADIO_NAMESPACE, &name_key)
                .ok()
                .flatten();
            let ssid = store
                .read_string(&crate::storage::RADIO_NAMESPACE, &ssid_key)
                .ok()
                .flatten()
                .unwrap_or_default();
            let mut clients = Vec::new();
            for slot in 0..8 {
                let key = esp_nvs::Key::from_str(match slot {
                    0 => "c0",
                    1 => "c1",
                    2 => "c2",
                    3 => "c3",
                    4 => "c4",
                    5 => "c5",
                    6 => "c6",
                    _ => "c7",
                });
                let Some(mut raw) = store
                    .read_blob(&crate::storage::RADIO_NAMESPACE, &key)
                    .ok()
                    .flatten()
                else {
                    continue;
                };
                if raw.len() == 72 {
                    let mut kid = String::with_capacity(16);
                    for byte in &raw[..8] {
                        let _ = write!(&mut kid, "{byte:02x}");
                    }
                    let label_end = raw[40..72].iter().position(|byte| *byte == 0).unwrap_or(32);
                    let label = String::from_utf8_lossy(&raw[40..40 + label_end]).into_owned();
                    clients.push(serde_json::json!({ "kid": kid, "label": label }));
                }
                raw.fill(0);
            }
            (flags, saved_name, ssid, clients)
        };
        let name = if let Some(name) = saved_name {
            name
        } else {
            let suffix = random_u16(&mut self.rng);
            let name = alloc::format!("espcrypt {suffix:04X}");
            if let Some(store) = self.store.as_mut() {
                let _ = store.write_string(&crate::storage::RADIO_NAMESPACE, &name_key, &name);
            }
            name
        };
        let safe_mode = self.wifi_safe_mode();
        let spare = self.spare_network().map(|spare| spare.ssid.clone()).unwrap_or_default();
        serde_json::json!({
            "supported": true,
            "name": name,
            "features": { "wifiMirror": flags & RADIO_WIFI_MIRROR != 0, "ble": flags & RADIO_BLE != 0 },
            "ssid": ssid,
            // For when that network is not there.
            "spare": spare,
            "onSpare": crate::wifi::on_spare(),
            "wifiConnected": crate::wifi::connected(),
            "wifiActive": crate::wifi::active(),
            "rssi": if crate::ble::active() { crate::ble::signal() } else { crate::wifi::signal() },
            "txPower": crate::wifi::power(),
            "radioOff": crate::wifi::powered_off(),
            "tooWarm": crate::wifi::too_warm(),
            "bleActive": crate::ble::active(),
            "bleConnected": crate::ble::connected(),
            "bleStats": crate::ble::stats(),
            "ip": crate::wifi::address(),
            "port": crate::wifi::PORT,
            "safeMode": safe_mode,
            // On a charger a press on BOOT changes what the radio does.
            "button": cfg!(all(feature = "passkey-store", feature = "chip-s3")),
            "clients": clients
        })
    }

    async fn set_radio(&mut self, encoded: Option<&str>) -> (bool, Option<&'static str>, Value) {
        let Some(encoded) = encoded else {
            return (false, Some("radio settings are missing"), Value::Null);
        };
        let Ok(mut config) = serde_json::from_str::<Value>(encoded) else {
            return (false, Some("radio settings are missing"), Value::Null);
        };
        let random_suffix = config
            .get("newName")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            .then(|| random_u16(&mut self.rng));
        let flags_key = esp_nvs::Key::from_str("flags");
        let name_key = esp_nvs::Key::from_str("name");
        let ssid_key = esp_nvs::Key::from_str("ssid");
        let pass_key = esp_nvs::Key::from_str("wpass");
        let boots_key = esp_nvs::Key::from_str("boots");
        let (old_flags, old_ssid) = {
            let Some(store) = self.store.as_mut() else {
                wipe_value(&mut config);
                return (false, Some("storage is not ready"), Value::Null);
            };
            let flags = store
                .read_u32(&crate::storage::RADIO_NAMESPACE, &flags_key)
                .ok()
                .flatten()
                .unwrap_or(0)
                & RADIO_FLAGS;
            let ssid = store
                .read_string(&crate::storage::RADIO_NAMESPACE, &ssid_key)
                .ok()
                .flatten()
                .unwrap_or_default();
            (flags, ssid)
        };
        let wanted = |feature: &str| config.get("features").and_then(|v| v.get(feature)).and_then(Value::as_bool);
        let flags = match (wanted("wifiMirror"), wanted("ble")) {
            (Some(true), Some(true)) => {
                wipe_value(&mut config);
                return (false, Some("choose Wi-Fi or Bluetooth: the radio does one of the two"), Value::Null);
            }
            (Some(true), _) => RADIO_WIFI_MIRROR,
            (_, Some(true)) => RADIO_BLE,
            (wifi, ble) => {
                old_flags & !(if wifi.is_some() { RADIO_WIFI_MIRROR } else { 0 }) & !(if ble.is_some() { RADIO_BLE } else { 0 })
            }
        };
        let ssid = config
            .get("ssid")
            .and_then(Value::as_str)
            .unwrap_or(&old_ssid);
        let password = config.get("password").and_then(Value::as_str);
        if ssid.len() > 32 || password.is_some_and(|p| p.len() > 64) {
            wipe_value(&mut config);
            return (
                false,
                Some("Wi-Fi name or password is too long"),
                Value::Null,
            );
        }
        let new_name = config
            .get("newName")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        // {"ssid", "password"}, and null for none any more.
        let spare = config.get("spare").map(|spare| {
            let part = |name: &str| spare.get(name).and_then(Value::as_str).unwrap_or("").into();
            Some(crate::wifi::Network { ssid: part("ssid"), password: part("password") }).filter(|spare| !spare.ssid.is_empty())
        });
        if let Some(spare) = spare
            && let Err(error) = self.set_spare(spare)
        {
            wipe_value(&mut config);
            return (false, Some(error), Value::Null);
        }
        let Some(store) = self.store.as_mut() else {
            wipe_value(&mut config);
            return (false, Some("storage is not ready"), Value::Null);
        };
        let result = store
            .write_u32(&crate::storage::RADIO_NAMESPACE, &flags_key, flags)
            .and_then(|()| store.write_string(&crate::storage::RADIO_NAMESPACE, &ssid_key, ssid))
            .and_then(|()| store.write_u8(&crate::storage::RADIO_NAMESPACE, &boots_key, 0));
        if result.is_err() {
            wipe_value(&mut config);
            return (
                false,
                Some("could not save the radio settings"),
                Value::Null,
            );
        }
        if let Some(mut password) = password.map(String::from) {
            if store
                .write_string(&crate::storage::RADIO_NAMESPACE, &pass_key, &password)
                .is_err()
            {
                password.zeroize();
                wipe_value(&mut config);
                return (
                    false,
                    Some("could not save the radio settings"),
                    Value::Null,
                );
            }
            password.zeroize();
        }
        if new_name {
            let suffix = random_suffix.unwrap_or(0);
            let name = alloc::format!("espcrypt {suffix:04X}");
            if store
                .write_string(&crate::storage::RADIO_NAMESPACE, &name_key, &name)
                .is_err()
            {
                wipe_value(&mut config);
                return (
                    false,
                    Some("could not save the radio settings"),
                    Value::Null,
                );
            }
        }
        wipe_value(&mut config);
        self.restart_after_response = true;
        (true, None, Value::Null)
    }

    async fn pair_radio(&mut self, label: Option<&str>) -> (bool, Option<&'static str>, Value) {
        let slot = {
            let Some(store) = self.store.as_mut() else {
                return (false, Some("storage is not ready"), Value::Null);
            };
            let mut slot = None;
            for index in 0..8 {
                let key = radio_client_key(index);
                let valid = store
                    .read_blob(&crate::storage::RADIO_NAMESPACE, &key)
                    .ok()
                    .flatten()
                    .is_some_and(|blob| blob.len() == 72);
                if !valid {
                    slot = Some((index, key));
                    break;
                }
            }
            slot
        };
        let Some((index, key)) = slot else {
            return (
                false,
                Some("8 apps are paired already; remove one first"),
                Value::Null,
            );
        };
        let status = self.radio_status();
        let name = status
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("espcrypt");
        let mut client = [0u8; 72];
        self.rng.fill_random(&mut client[..8]);
        self.rng.fill_random(&mut client[8..40]);
        if let Some(label) = label {
            let bytes = label.as_bytes();
            let count = bytes.len().min(31);
            client[40..40 + count].copy_from_slice(&bytes[..count]);
        } else {
            client[40..43].copy_from_slice(b"app");
        }
        let Some(store) = self.store.as_mut() else {
            client.zeroize();
            return (false, Some("storage is not ready"), Value::Null);
        };
        if store
            .write_blob(&crate::storage::RADIO_NAMESPACE, &key, &client)
            .is_err()
        {
            client.zeroize();
            return (false, Some("could not save the pairing"), Value::Null);
        }
        let kid = hex_lower(&client[..8]);
        let key_base64 = STANDARD.encode(&client[8..40]);
        let mac = esp_hal::efuse::Efuse::mac_address();
        let device_id = alloc::format!(
            "{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
            mac[0],
            mac[1],
            mac[2],
            mac[3],
            mac[4],
            mac[5]
        );
        client.zeroize();
        let _ = index;
        self.restart_after_response = true;
        (
            true,
            None,
            serde_json::json!({ "kid": kid, "key": key_base64, "id": device_id, "name": name }),
        )
    }

    fn unpair_radio(&mut self, selector: Option<&str>) -> (bool, Option<&'static str>, Value) {
        let selector = selector.unwrap_or("");
        let all = selector == "all";
        let kid = if all {
            None
        } else {
            let Some(kid) = decode_hex8(selector) else {
                return (false, Some("unknown pairing"), Value::Null);
            };
            Some(kid)
        };
        let Some(store) = self.store.as_mut() else {
            return (false, Some("storage is not ready"), Value::Null);
        };
        let mut removed = false;
        for index in 0..8 {
            let key = radio_client_key(index);
            let Some(mut client) = store
                .read_blob(&crate::storage::RADIO_NAMESPACE, &key)
                .ok()
                .flatten()
            else {
                continue;
            };
            let matches = client.len() == 72
                && (all || client.get(..8) == kid.as_ref().map(|v| v.as_slice()));
            client.zeroize();
            if matches && store.delete(&crate::storage::RADIO_NAMESPACE, &key).is_ok() {
                removed = true;
            }
        }
        if !removed && !all {
            return (false, Some("unknown pairing"), Value::Null);
        }
        self.restart_after_response = true;
        (true, None, Value::Null)
    }

    /// Place and id of the items of these kinds.
    fn places(&self, kinds: &[u8]) -> Vec<(usize, u32)> {
        self.vault
            .items()
            .enumerate()
            .filter(|(_, (_, kind))| kinds.contains(kind))
            .map(|(index, (id, _))| (index, id))
            .collect()
    }

    fn item(&mut self, index: usize) -> Option<Value> {
        let mut raw = self.vault.row(self.store.as_mut()?, index).ok()?;
        let row = serde_json::from_slice(&raw).ok();
        raw.zeroize();
        row
    }

    /// The item with this id, if it is of one of these kinds, and its place.
    fn find_id(&mut self, object_id: Option<i64>, kinds: &[u8]) -> Option<(usize, Value)> {
        let index = self.find_place(object_id, kinds)?;
        self.item(index).map(|row| (index, row))
    }

    fn find_place(&self, object_id: Option<i64>, kinds: &[u8]) -> Option<usize> {
        let id = u32::try_from(object_id?).ok()?;
        self.vault.items().position(|(found, kind)| found == id && kinds.contains(&kind))
    }

    /// An id for a new entry. After 255 come the multiples of 256: apps up to
    /// 0.0.104 keep the last byte of an id only. That is 0 for these, which no
    /// item has, so such an app never takes one item for another.
    fn free_object_id(&self) -> Result<u64, &'static str> {
        const PLACES: usize = 256 + espcrypt_vault_core::MAX_ITEMS;
        let limit = crate::storage::item_limit();
        if self.vault.count() >= limit {
            return Err(PLACES_FULL);
        }
        // Saving takes the memory of the list once more.
        if esp_alloc::HEAP.free() < self.vault.count() * espcrypt_vault_core::ENTRY_BYTES + FREE_MEMORY {
            return Err("not enough free memory for more items");
        }
        let id_of = |place: usize| if place < 256 { place } else { (place - 255) * 256 };
        let mut used = [0u32; PLACES.div_ceil(32)];
        for (id, _) in self.vault.items() {
            let id = id as usize;
            let place = if id < 256 { id } else if id % 256 == 0 { id / 256 + 255 } else { continue };
            if let Some(bits) = used.get_mut(place / 32) {
                *bits |= 1 << (place % 32);
            }
        }
        (1..PLACES)
            .find(|place| used[place / 32] & (1 << (place % 32)) == 0)
            .map(|place| id_of(place) as u64)
            .ok_or(PLACES_FULL)
    }

    /// Changes one item and saves it.
    fn save_row(&mut self, edit: Edit, row: &mut Value) -> Result<(), &'static str> {
        let text = serde_json::to_vec(&*row);
        wipe_value(row);
        let mut text = text.map_err(|_| "could not save encrypted storage")?;
        let result = match self.store.as_mut() {
            Some(store) => self.vault.change(store, &mut self.rng, edit, &text),
            None => Err(VaultError::Storage(StoreError::Flash)),
        };
        text.zeroize();
        result.map_err(|error| match error {
            VaultError::Storage(StoreError::Full) | VaultError::Container(ContainerError::TooLarge) => "encrypted storage is full",
            VaultError::DamagedItem => "an item in the storage is damaged; delete it first",
            VaultError::Memory => "not enough free memory; try again",
            _ => "could not save encrypted storage",
        })
    }

    /// The entries that `wanted` accepts, as `show` gives them. A long list
    /// goes in parts: `next` is the offset to ask for then.
    fn list_rows(
        &mut self,
        name: &str,
        offset: Option<i64>,
        kinds: &[u8],
        show: impl Fn(&Value) -> Value,
    ) -> (bool, Option<&'static str>, Value) {
        const USAGE_BYTES: usize = 90;
        // A part takes about six times its length in memory while it is made.
        let part = (esp_alloc::HEAP.free().saturating_sub(20 * 1024) / 6).clamp(1500, LIST_BYTES);
        if !self.vault.is_unlocked() {
            return LOCKED;
        }
        let from = offset.unwrap_or(0).max(0) as usize;
        let mut list: Vec<Value> = Vec::new();
        let mut size = 0;
        let mut next = None;
        for (index, id) in self.places(kinds) {
            if index < from {
                continue;
            }
            // Still shown when it is damaged, so it can be deleted.
            let mut row = self
                .item(index)
                .unwrap_or_else(|| serde_json::json!({ "id": id, "label": "(damaged)" }));
            let shown = show(&row);
            wipe_value(&mut row);
            size += serde_json::to_vec(&shown).map_or(0, |text| text.len()) + USAGE_BYTES;
            if size > part && !list.is_empty() {
                if offset.is_none() {
                    return (false, Some("the list is too long for this version of the app; update the app"), Value::Null);
                }
                next = Some(index);
                break;
            }
            list.push(shown);
        }
        self.add_object_usage(&mut list);
        let mut result = serde_json::json!({ name: list });
        if let Some(next) = next {
            result["next"] = Value::from(next);
        }
        (true, None, result)
    }

    fn status_result(&mut self, with_log: bool) -> Value {
        let storage_ready = self.store.is_some();
        let mut container_bytes = 0usize;
        let mut initialized = false;
        let mut revision = self.vault.revision();
        let mut container_hash = String::new();
        let mut entry_counts = (0u32, 0u32, 0u32);
        let mut pages_used = 0u32;
        // Change counters of what is kept outside the container, so a mirror
        // sees that passkeys or slots changed, also while this is locked.
        let mut passkey_revision = 0u32;
        let mut slot_revision = 0u32;
        if let Some(store) = self.store.as_mut() {
            let rev_key = esp_nvs::Key::from_str("rev");
            passkey_revision = store
                .read_u32(&crate::storage::PASSKEY_NAMESPACE, &rev_key)
                .ok()
                .flatten()
                .unwrap_or(0);
            slot_revision = store
                .read_u32(&crate::storage::SLOT_NAMESPACE, &rev_key)
                .ok()
                .flatten()
                .unwrap_or(0);
            entry_counts = store.entry_counts().unwrap_or_default();
            pages_used = store.pages_used();
            revision = store
                .read_u32(
                    &crate::storage::VAULT_NAMESPACE,
                    &esp_nvs::Key::from_str("rev"),
                )
                .ok()
                .flatten()
                .unwrap_or(revision);
            if let Some((bytes, hash)) = self.status_container.as_ref() {
                container_bytes = *bytes;
                initialized = *bytes >= 48;
                container_hash.push_str(hash);
            } else {
                // While it is open this is known. Reading it from flash takes
                // a large block of memory, which may not be there.
                let about = match self.vault.container() {
                    Some(about) => Ok(Some(about)),
                    None => store.sealed().map(|blob| {
                        blob.and_then(|blob| espcrypt_vault_core::describe(&blob)).map(|about| (about.size, about.hash))
                    }),
                };
                match about {
                    Ok(Some((size, hash))) => {
                        initialized = size >= 48;
                        container_bytes = size;
                        for byte in hash {
                            let _ = write!(&mut container_hash, "{byte:02x}");
                        }
                        self.status_container = Some((container_bytes, container_hash.clone()));
                    }
                    Ok(None) => {}
                    Err(_) => initialized = store.vault_present(),
                }
            }
        }
        let mac = esp_hal::efuse::Efuse::mac_address();
        let device_id = alloc::format!(
            "{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
            mac[0],
            mac[1],
            mac[2],
            mac[3],
            mac[4],
            mac[5]
        );
        let serial = alloc::format!("{:02X}{:02X}{:02X}", mac[3], mac[4], mac[5]);
        let storage = serde_json::json!({
            "usedEntries": entry_counts.0,
            "freeEntries": entry_counts.1,
            "totalEntries": entry_counts.2,
            "entryBytes": 32,
            "partitionBytes": crate::storage::nvs_size(),
            "containerBytes": container_bytes,
            "maxContainerBytes": crate::storage::container_limit(),
            "maxObjects": crate::storage::item_limit(),
            "maxObjectBytes": 4096,
            "objects": self.vault.count(),
            // Flash wear: pages taken into use since the storage was made, and
            // the erases each 4 KB sector stands (100,000 for this flash).
            "pagesUsed": pages_used,
            "pageBytes": 4096,
            "eraseCycles": 100_000
        });
        let radio = self.radio_status();
        #[cfg(feature = "chip-esp32")]
        let battery = crate::screen::battery().map(|(percent, cable, millivolts)| {
            serde_json::json!({ "percent": percent, "cable": cable, "millivolts": millivolts })
        });
        #[cfg(not(feature = "chip-esp32"))]
        let battery = ();
        let passkey_enabled = cfg!(all(
            feature = "passkey-store",
            any(feature = "chip-s2", feature = "chip-s3", feature = "chip-esp32")
        ));
        #[cfg(all(
            feature = "passkey-store",
            any(feature = "chip-s2", feature = "chip-s3", feature = "chip-esp32")
        ))]
        let trigger = crate::totp::last_trigger();
        #[cfg(not(all(
            feature = "passkey-store",
            any(feature = "chip-s2", feature = "chip-s3", feature = "chip-esp32")
        )))]
        let trigger = Value::Null;
        let heap_free = esp_alloc::HEAP.free();
        #[cfg(feature = "chip-esp32")]
        let air_updates = crate::layout::spread() && crate::settle::takes_updates();
        #[cfg(not(feature = "chip-esp32"))]
        let air_updates = false;
        crate::note_heap(heap_free);
        let fuses = crate::devkey::fuses();
        let no_passphrase = self.no_passphrase();
        let skip_confirm = self.skip_confirm();
        let passkey_use = self.passkey_use_mode();
        // App versions before 0.0.102 write around firmware that refuses their
        // update, straight over most of the storage, but never on a board
        // that names a key block. 255 is no block: it only keeps them away.
        let spread = crate::layout::spread();
        let block = crate::devkey::key_block().map(i32::from).or(spread.then_some(255));
        let chip_key = match self.store.as_ref().map(|store| store.chip_key_status()) {
            Some(key) => serde_json::json!({
                "state": key.state,
                "note": key.note,
                "plain": key.plain,
                "block": block,
            }),
            None => serde_json::json!({
                "state": "unknown",
                "block": block,
            }),
        };
        serde_json::json!({
            "chip": chip_name(),
            "initialized": initialized,
            "unlocked": self.vault.is_unlocked(),
            // Items are kept one by one: a backup is made here, while
            // unlocked, and restoring one takes no memory for all of it.
            "itemStore": core::hint::black_box(&ITEM_STORE_MARKER)[0] != 0,
            // Updates go to the recovery, over USB (`recovery` starts it).
            "recoveryUpdates": spread,
            // The longest firmware that this board has room for.
            "slotBytes": crate::layout::places().main_size,
            "serial": serial,
            "deviceId": device_id,
            "secureBoot": fuses.secure_boot,
            "flashEncrypted": fuses.flash_encrypted,
            "secureDownload": fuses.secure_download,
            "downloadDisabled": fuses.download_disabled,
            "jtagDisabled": fuses.jtag_disabled,
            "chipKey": chip_key,
            "storageReady": storage_ready,
            "rev": revision,
            "passkeyRev": passkey_revision,
            "slotRev": slot_revision,
            "pwStore": true,
            "pwMax": crate::pwstore::max_bytes(),
            "containerHash": container_hash,
            "version": crate::ESP_APP_DESC.version(),
            "built": alloc::format!("{} {}", crate::ESP_APP_DESC.date(), crate::ESP_APP_DESC.time()),
            "via": crate::usage::via_name(self.via),
            "heapFree": heap_free,
            "heapMin": crate::HEAP_MIN.load(core::sync::atomic::Ordering::Relaxed),
            "stackFree": crate::stack::free(),
            "kdf": kdf_name(),
            "uptime": embassy_time::Instant::now().as_secs(),
            "clockSet": crate::usage::is_sure() || cfg!(all(
                feature = "passkey-store",
                any(feature = "chip-s2", feature = "chip-s3", feature = "chip-esp32")
            )) && {
                #[cfg(all(
                    feature = "passkey-store",
                    any(feature = "chip-s2", feature = "chip-s3", feature = "chip-esp32")
                ))]
                {
                    crate::totp::now().is_some()
                }
                #[cfg(not(all(
                    feature = "passkey-store",
                    any(feature = "chip-s2", feature = "chip-s3", feature = "chip-esp32")
                )))]
                {
                    false
                }
            },
            // A board with a screen shows codes from the vault.
            "totp": passkey_enabled && !cfg!(feature = "chip-esp32"),
            "trigger": trigger,
            "resetReason": crate::crash::reset_reason(),
            "lastCrash": crate::crash::last(),
            "radioLog": if with_log { radio_log() } else { Value::Null },
            "passkey": passkey_enabled,
            "ssh": cfg!(feature = "ssh"),
            "rsaKeys": true,
            "rsaExport": true,
            "keyTypes": ["rsa", "ed25519", "p256", "p384"],
            "certificates": true,
            "dangerConfirm": true,
            "boardOptions": true,
            "noPassphrase": no_passphrase,
            // Whether there is one; nothing about it while locked.
            "wipeCode": self.vault.is_unlocked().then(|| self.vault.wipes()),
            "skipConfirm": skip_confirm,
            "usage": true,
            "passkeyRename": true,
            "passkeyUse": passkey_use,
            "sshKeyTypes": ["ed25519", "p256", "p384", "rsa"],
            "hardening": cfg!(any(feature = "chip-s3", feature = "chip-c3")),
            "factoryReset": true,
            // The keys to receive files with; 0.1.77 had another kind ("send").
            "send2": true,
            "pss": true,
            "firmware": env!("ESPCRYPT_FIRMWARE_NAME"),
            // Asks on its screen, and has keys for a passphrase with letters.
            "screen": cfg!(feature = "chip-esp32"),
            "letters": cfg!(feature = "chip-esp32"),
            // Its cable takes long questions in pieces.
            "pieces": cfg!(feature = "chip-esp32"),
            // Updates can come in over Wi-Fi and Bluetooth as well.
            "airUpdates": air_updates,
            // Those can be packed: LZMA without a header, with 0 for lc, lp
            // and pb and no further back than 8 KB.
            "airPacked": air_updates,
            // Its owner can reach it through their Tailscale network.
            "tailnet": cfg!(feature = "chip-esp32"),
            "card": cfg!(feature = "chip-esp32"),
            "battery": battery,
            "radio": radio,
            "diag": crate::diag::report(),
            "storage": storage
        })
    }

    fn list_keyfiles(&mut self, offset: Option<i64>) -> (bool, Option<&'static str>, Value) {
        self.list_rows("objects", offset, FILES, |item| {
            let id = item.get("id").and_then(Value::as_i64).unwrap_or(0);
            let data = item.get("data").and_then(Value::as_str).unwrap_or("");
            let mut decoded_len = data.len() / 4 * 3;
            if data.ends_with('=') {
                decoded_len = decoded_len.saturating_sub(1);
            }
            if data.ends_with("==") {
                decoded_len = decoded_len.saturating_sub(1);
            }
            serde_json::json!({
                "id": id,
                "fid": alloc::format!("EV{:04X}", id),
                "label": item.get("label").and_then(Value::as_str).unwrap_or(""),
                "app": item.get("app").and_then(Value::as_str).unwrap_or(""),
                "private": true,
                "size": decoded_len
            })
        })
    }

    fn random_bytes(&mut self, size: Option<f64>) -> (bool, Option<&'static str>, Value) {
        if !self.vault.is_unlocked() {
            return (false, Some("locked"), Value::Null);
        }
        let size = size.unwrap_or(0.0) as i32;
        if !(1..=4096).contains(&size) {
            return (false, Some("size must be 1 to 4096 bytes"), Value::Null);
        }
        let mut bytes = alloc::vec![0u8; size as usize];
        self.rng.fill_random(&mut bytes);
        let encoded = STANDARD.encode(&bytes);
        bytes.fill(0);
        (true, None, serde_json::json!({ "data": encoded }))
    }

    async fn create_keyfile(
        &mut self,
        label: Option<&str>,
        app: Option<&str>,
        data: Option<&str>,
    ) -> (bool, Option<&'static str>, Value) {
        if !self.vault.is_unlocked() {
            return (false, Some("locked"), Value::Null);
        }
        let id = match self.free_object_id() {
            Ok(id) => id,
            Err(error) => return (false, Some(error), Value::Null),
        };
        let label = label.unwrap_or("");
        let encoded = data.unwrap_or("");
        let mut decoded_len = encoded.len() / 4 * 3;
        if encoded.ends_with('=') {
            decoded_len = decoded_len.saturating_sub(1);
        }
        if encoded.ends_with("==") {
            decoded_len = decoded_len.saturating_sub(1);
        }
        if label.is_empty() || !(1..=4096).contains(&decoded_len) {
            return (false, Some("invalid keyfile or empty name"), Value::Null);
        }
        let mut decoded = Vec::new();
        if STANDARD.decode_vec(encoded, &mut decoded).is_err() {
            decoded.fill(0);
            return (false, Some("invalid base64 data"), Value::Null);
        }
        if decoded.len() != decoded_len {
            decoded.fill(0);
            return (false, Some("invalid base64 data"), Value::Null);
        }
        let mut safe_data = STANDARD.encode(&decoded);
        decoded.fill(0);
        let mut row = serde_json::json!({
            "id": id,
            "label": label,
            "app": app.unwrap_or(""),
            "data": safe_data
        });
        safe_data.zeroize();
        match self.save_row(Edit::Append, &mut row) {
            Ok(()) => (true, None, serde_json::json!({ "id": id })),
            Err(error) => (false, Some(error), Value::Null),
        }
    }

    fn read_keyfile(&mut self, object_id: Option<i64>) -> (bool, Option<&'static str>, Value) {
        if !self.vault.is_unlocked() {
            return LOCKED;
        }
        let Some((_, mut item)) = self.find_id(object_id, FILES) else {
            return (false, Some("keyfile not found"), Value::Null);
        };
        if item.get("app").and_then(Value::as_str) == Some(SEND_APP) {
            wipe_value(&mut item);
            return (false, Some("this key never leaves the board"), Value::Null);
        }
        let data = item.get_mut("data").map(Value::take).filter(Value::is_string);
        (true, None, serde_json::json!({ "data": data.unwrap_or_else(|| Value::from("")) }))
    }

    /// The secret for files that others send here, as it is kept.
    fn send_secret(&mut self) -> Option<[u8; 32]> {
        for (index, _) in self.places(&[KIND_FILE]) {
            let Some(mut item) = self.item(index) else { continue };
            // Decoding wants room for whole groups of four characters.
            let mut room = [0u8; 36];
            let found = item.get("app").and_then(Value::as_str) == Some(SEND_APP)
                && item
                    .get("data")
                    .and_then(Value::as_str)
                    .is_some_and(|data| STANDARD.decode_slice(data, &mut room) == Ok(32));
            wipe_value(&mut item);
            let mut secret = [0u8; 32];
            secret.copy_from_slice(&room[..32]);
            room.zeroize();
            if found {
                return Some(secret);
            }
        }
        None
    }

    /// Without data: a new id and the public key that goes with it, for
    /// somebody who wants to send something. With an id and the public key of
    /// the sender: the key of that one file.
    async fn send_key(&mut self, data: Option<&str>) -> (bool, Option<&'static str>, Value) {
        use espcrypt_protocol::send::{ID_BYTES, PUBLIC_BYTES};
        if !self.vault.is_unlocked() {
            return LOCKED;
        }
        let known = self.send_secret();
        if let Some(data) = data.filter(|data| !data.is_empty()) {
            let mut ask = Vec::new();
            if STANDARD.decode_vec(data, &mut ask).is_err() || ask.len() != ID_BYTES + PUBLIC_BYTES {
                return (false, Some("invalid base64 data"), Value::Null);
            }
            let Some(mut secret) = known else {
                return (false, Some("nothing was ever asked for with this board"), Value::Null);
            };
            let mut id = [0u8; ID_BYTES];
            id.copy_from_slice(&ask[..ID_BYTES]);
            let sender = ask.split_off(ID_BYTES);
            let key = crate::receive::ask(Zeroizing::new(secret), id, Some(sender)).await;
            secret.zeroize();
            let Some(key) = key else {
                return (false, Some("invalid public key"), Value::Null);
            };
            return (true, None, serde_json::json!({ "key": STANDARD.encode(&*key) }));
        }
        let mut secret = match known {
            Some(secret) => secret,
            None => {
                let mut secret = [0u8; 32];
                self.rng.fill_random(&mut secret);
                let mut text = STANDARD.encode(secret);
                let made = self.create_keyfile(Some("Receiving files"), Some(SEND_APP), Some(&text)).await;
                text.zeroize();
                if !made.0 {
                    secret.zeroize();
                    return made;
                }
                secret
            }
        };
        let mut id = [0u8; ID_BYTES];
        self.rng.fill_random(&mut id);
        let public = crate::receive::ask(Zeroizing::new(secret), id, None).await;
        secret.zeroize();
        let Some(public) = public else {
            return (false, Some("could not make a key"), Value::Null);
        };
        (true, None, serde_json::json!({ "id": STANDARD.encode(id), "public": STANDARD.encode(&*public) }))
    }

    fn chip_key_on(&self) -> bool {
        self.store
            .as_ref()
            .is_some_and(|store| store.chip_key_status().state == "on")
    }

    /// What the app needs for the secure boot wizard: which step is next
    /// and, if a step cannot run, why.
    fn harden_status(&mut self) -> Value {
        let initialized = self.vault_initialized();
        let ready = crate::harden::readiness(self.store.is_some(), self.chip_key_on(), self.ota_active);
        let fuses = crate::devkey::fuses();
        let reason = |result: Result<(), &'static str>| match result {
            Ok(()) => Value::Null,
            Err(reason) => Value::from(reason),
        };
        serde_json::json!({
            "supported": ready.supported,
            "chipKey": crate::devkey::key_block().is_some(),
            "chipKeyOn": self.chip_key_on(),
            "secureBoot": fuses.secure_boot,
            "unlocked": self.vault.is_unlocked(),
            "initialized": initialized,
            "chipKeyBlocked": reason(ready.chip_key_ready),
            "secureBootBlocked": reason(ready.secure_boot_ready),
            "bootloaderMax": crate::harden::BOOTLOADER_MAX,
            "wrDis": crate::harden::wr_dis_value(),
        })
    }

    async fn chip_key_burn(&mut self) -> (bool, Option<&'static str>, Value) {
        // A board that was never set up (no passphrase yet) may be hardened
        // before it is handed over; one with data must be unlocked.
        if !self.vault.is_unlocked() && self.vault_initialized() {
            return (false, Some("unlock the board first"), Value::Null);
        }
        if let Err(reason) = crate::harden::chip_key_blockers(self.store.is_some()) {
            return (false, Some(reason), Value::Null);
        }
        if !self.confirm_danger_always(30).await {
            return (false, Some(NOT_CONFIRMED), Value::Null);
        }
        // Checked again: the press took time.
        if let Err(reason) = crate::harden::chip_key_blockers(self.store.is_some()) {
            return (false, Some(reason), Value::Null);
        }
        let rng = &mut self.rng;
        let result = crate::harden::burn_chip_key(&mut |out: &mut [u8]| rng.fill_random(out));
        match result {
            Ok(()) => {
                // The firmware seals its secrets with the new key as it starts.
                self.restart_after_response = true;
                (true, None, serde_json::json!({ "restarting": true }))
            }
            Err(reason) => (false, Some(reason), Value::Null),
        }
    }

    /// Makes the board as good as new for its next owner: everything on it is
    /// erased, the firmware stays. No passphrase needed, as nobody can read
    /// anything this way, but somebody has to be at the board: it takes the
    /// cable and a longer hold than anything else asks for, whatever the
    /// confirm setting. Secure boot and the chip key are eFuses and stay.
    async fn factory_reset(&mut self) -> (bool, Option<&'static str>, Value) {
        if self.via != crate::usage::VIA_USB {
            return (false, Some("a reset only goes over USB: connect the board with a cable"), Value::Null);
        }
        if self.ota_active {
            return (false, Some("a firmware update is running"), Value::Null);
        }
        if !self.confirm_hold(30, 5000).await {
            return (false, Some(NOT_HELD), Value::Null);
        }
        // The storage is erased as the board starts, before anything uses it.
        if let Err(reason) = crate::settle::request_wipe() {
            return (false, Some(reason), Value::Null);
        }
        self.pw_clear();
        self.vault.lock();
        self.restart_after_response = true;
        (true, None, serde_json::json!({ "restarting": true }))
    }

    fn secure_boot_begin(&mut self, size: Option<f64>) -> (bool, Option<&'static str>, Value) {
        if let Err(reason) = crate::harden::secure_boot_blockers(self.chip_key_on(), self.ota_active) {
            return (false, Some(reason), Value::Null);
        }
        let Some(size) = size.filter(|n| {
            n.is_finite() && *n >= 8192.0 && *n <= crate::harden::BOOTLOADER_MAX as f64 && *n as usize % 4096 == 0
        }) else {
            return (false, Some("the bootloader has the wrong size"), Value::Null);
        };
        let mut image = Vec::new();
        if image.try_reserve_exact(size as usize).is_err() {
            return (false, Some("not enough memory"), Value::Null);
        }
        self.boot_image = Some(image);
        self.boot_expected = size as usize;
        (true, None, Value::Null)
    }

    fn secure_boot_write(&mut self, encoded: Option<&str>) -> (bool, Option<&'static str>, Value) {
        let expected = self.boot_expected;
        let Some(image) = self.boot_image.as_mut() else {
            return (false, Some("no bootloader upload is running"), Value::Null);
        };
        let mut decoded = Vec::new();
        let valid = encoded.is_some_and(|text| STANDARD.decode_vec(text, &mut decoded).is_ok())
            && !decoded.is_empty()
            && image.len() + decoded.len() <= expected;
        if !valid {
            self.boot_image = None;
            self.boot_expected = 0;
            return (false, Some("invalid bootloader chunk"), Value::Null);
        }
        image.extend_from_slice(&decoded);
        (true, None, serde_json::json!({ "received": image.len() }))
    }

    async fn secure_boot_end(&mut self) -> (bool, Option<&'static str>, Value) {
        let Some(image) = self.boot_image.take() else {
            return (false, Some("no bootloader upload is running"), Value::Null);
        };
        let expected = core::mem::take(&mut self.boot_expected);
        if image.len() != expected {
            return (false, Some("the bootloader is incomplete"), Value::Null);
        }
        if !self.vault.is_unlocked() && self.vault_initialized() {
            return (false, Some("unlock the board first"), Value::Null);
        }
        if let Err(reason) = crate::harden::secure_boot_blockers(self.chip_key_on(), self.ota_active)
            .and_then(|()| crate::harden::check_bootloader(&image))
        {
            return (false, Some(reason), Value::Null);
        }
        if !self.confirm_danger_always(30).await {
            return (false, Some(NOT_CONFIRMED), Value::Null);
        }
        if let Err(reason) = crate::harden::secure_boot_blockers(self.chip_key_on(), self.ota_active) {
            return (false, Some(reason), Value::Null);
        }
        match crate::harden::write_bootloader(&image) {
            Ok(()) => {
                // The new bootloader turns secure boot on as it starts.
                self.restart_after_response = true;
                (true, None, serde_json::json!({ "restarting": true }))
            }
            Err(reason) => (false, Some(reason), Value::Null),
        }
    }

    /// "rsa", "ed25519", "p256" or "p384".
    fn key_alg(item: &Value) -> &str {
        if item.get("kind").and_then(Value::as_str) == Some("rsa") {
            "rsa"
        } else {
            item.get("alg").and_then(Value::as_str).unwrap_or("")
        }
    }

    /// Keys in the encrypted storage (RSA, Ed25519, ECDSA P-256 and P-384):
    /// name, type, size, public key (SPKI DER, base64), a certificate if one
    /// is attached and whether the private key is kept.
    fn rsa_list(&mut self, offset: Option<i64>) -> (bool, Option<&'static str>, Value) {
        self.list_rows("keys", offset, &[KIND_KEY], |item| {
            serde_json::json!({
                "id": item.get("id").and_then(Value::as_i64).unwrap_or(0),
                "label": item.get("label").and_then(Value::as_str).unwrap_or(""),
                "alg": Self::key_alg(item),
                "bits": item.get("bits").and_then(Value::as_u64).unwrap_or(0),
                "pub": item.get("pub").and_then(Value::as_str).unwrap_or(""),
                "cert": item.get("cert").and_then(Value::as_str).unwrap_or(""),
                "private": item.get("priv").and_then(Value::as_str).is_some_and(|text| !text.is_empty()),
                "origin": item.get("origin").and_then(Value::as_str).unwrap_or(""),
                "ssh": item.get("ssh").and_then(Value::as_bool).unwrap_or(false),
            })
        })
    }

    async fn rsa_store(
        &mut self,
        label: Option<&str>,
        key: KeyMaterial,
        origin: &str,
    ) -> (bool, Option<&'static str>, Value) {
        let label = label.unwrap_or("").trim();
        if label.is_empty() || label.len() > 64 {
            return (false, Some("give the key a name (at most 64 characters)"), Value::Null);
        }
        if !self.vault.is_unlocked() {
            return LOCKED;
        }
        let id = match self.free_object_id() {
            Ok(id) => id,
            Err(error) => return (false, Some(error), Value::Null),
        };
        let public_b64 = STANDARD.encode(&key.public_der);
        let mut private_b64 = key.private_der.as_ref().map(|der| STANDARD.encode(der)).unwrap_or_default();
        let mut row = serde_json::json!({
            "id": id,
            "kind": if key.alg == "rsa" { "rsa" } else { "key" },
            "label": label,
            "bits": key.bits,
            "origin": origin,
            "priv": private_b64,
            "pub": public_b64,
        });
        if key.alg != "rsa" {
            if let Some(object) = row.as_object_mut() {
                object.insert("alg".into(), Value::from(key.alg));
            }
        }
        private_b64.zeroize();
        let alg = key.alg;
        drop(key);
        match self.save_row(Edit::Append, &mut row) {
            Ok(()) => (
                true,
                None,
                serde_json::json!({ "id": id, "pub": public_b64, "alg": alg }),
            ),
            Err(error) => (false, Some(error), Value::Null),
        }
    }

    /// `data`: base64 DER of a private key (PKCS#8, or PKCS#1 for RSA) or a
    /// public key (SubjectPublicKeyInfo, or PKCS#1 for RSA). The app turns
    /// PEM, OpenSSH and other formats into DER first.
    async fn rsa_import(&mut self, label: Option<&str>, data: Option<&str>) -> (bool, Option<&'static str>, Value) {
        if !self.vault.is_unlocked() {
            return (false, Some("locked"), Value::Null);
        }
        let mut der = Vec::new();
        if STANDARD.decode_vec(data.unwrap_or(""), &mut der).is_err() || der.is_empty() || der.len() > 6144 {
            der.zeroize();
            return (false, Some("expected a key"), Value::Null);
        }
        let material = KeyMaterial::from_der(&der);
        der.zeroize();
        match material {
            Ok(material) => self.rsa_store(label, material, "imported").await,
            Err(error) => (false, Some(error), Value::Null),
        }
    }

    /// `alg`: "rsa" (with `size` bits, by the RSA accelerator), "ed25519",
    /// "p256" or "p384".
    async fn rsa_generate(
        &mut self,
        label: Option<&str>,
        size: Option<f64>,
        alg: Option<&str>,
    ) -> (bool, Option<&'static str>, Value) {
        if !self.vault.is_unlocked() {
            return (false, Some("locked"), Value::Null);
        }
        if label.unwrap_or("").trim().is_empty() {
            return (false, Some("give the key a name (at most 64 characters)"), Value::Null);
        }
        let started = embassy_time::Instant::now();
        let alg = alg.unwrap_or("rsa");
        let material = if alg == "rsa" {
            let bits = size.unwrap_or(2048.0) as usize;
            let rng = &mut self.rng;
            let mut random = |out: &mut [u8]| rng.fill_random(out);
            let key = match crate::rsa_hw::generate(bits, &mut random).await {
                Ok(key) => key,
                Err(error) => return (false, Some(error), Value::Null),
            };
            let material = KeyMaterial::from_private(&key);
            drop(key);
            material
        } else {
            let rng = &mut self.rng;
            KeyMaterial::generate(alg, &mut |out: &mut [u8]| rng.fill_random(out))
        };
        let millis = started.elapsed().as_millis();
        match material {
            Ok(material) => {
                let (ok, error, mut result) = self.rsa_store(label, material, "generated").await;
                if let Some(object) = result.as_object_mut() {
                    object.insert("millis".into(), Value::from(millis));
                }
                (ok, error, result)
            }
            Err(error) => (false, Some(error), Value::Null),
        }
    }

    /// The type and stored private key (PKCS#8 DER, base64) of key `object_id`.
    fn key_private(&mut self, object_id: Option<i64>) -> Result<(&'static str, String), &'static str> {
        if !self.vault.is_unlocked() {
            return Err("locked");
        }
        let Some((_, mut item)) = self.find_id(object_id, &[KIND_KEY]) else {
            return Err("key not found");
        };
        let alg = KeyMaterial::alg_name(Self::key_alg(&item));
        let private_text: String = item.get("priv").and_then(Value::as_str).unwrap_or("").into();
        wipe_value(&mut item);
        let Some(alg) = alg else {
            return Err("unknown key type");
        };
        if private_text.is_empty() {
            return Err("only the public part of this key is stored");
        }
        Ok((alg, private_text))
    }

    /// Hands out a private key, only after a BOOT press and then BOOT held
    /// for two seconds on the board: no program on the computer can take it
    /// unnoticed.
    async fn rsa_export(&mut self, object_id: Option<i64>) -> (bool, Option<&'static str>, Value) {
        if let Err(error) = self.key_private(object_id).map(|(_, mut text)| text.zeroize()) {
            return (false, Some(error), Value::Null);
        }
        if !self.confirm_danger(30).await {
            return (false, Some(NOT_CONFIRMED), Value::Null);
        }
        match self.key_private(object_id) {
            Ok((alg, text)) => (true, None, serde_json::json!({ "priv": text, "alg": alg })),
            Err(error) => (false, Some(error), Value::Null),
        }
    }

    /// Signs with key `object_id`. `data` (base64): for RSA (PKCS#1 v1.5)
    /// and ECDSA a SHA-256/384/512 digest, for Ed25519 the message itself.
    /// The signature is checked before it is returned. ECDSA signatures are
    /// DER, Ed25519 64 bytes.
    fn rsa_sign(&mut self, object_id: Option<i64>, data_b64: Option<&str>, pss: bool) -> (bool, Option<&'static str>, Value) {
        let (alg, mut private_text) = match self.key_private(object_id) {
            Ok(found) => found,
            Err(error) => return (false, Some(error), Value::Null),
        };
        let mut der = Vec::new();
        let decoded = STANDARD.decode_vec(private_text.as_bytes(), &mut der);
        private_text.zeroize();
        let mut data = Vec::new();
        if decoded.is_err() || STANDARD.decode_vec(data_b64.unwrap_or(""), &mut data).is_err() || data.is_empty() {
            der.zeroize();
            return (false, Some("nothing to sign"), Value::Null);
        }
        let signed = if pss {
            let mut salt = [0u8; 32];
            self.rng.fill_random(&mut salt);
            KeyMaterial::sign_pss(alg, &der, &data, &salt)
        } else {
            KeyMaterial::sign(alg, &der, &data)
        };
        der.zeroize();
        match signed {
            Ok(signature) => (true, None, serde_json::json!({ "signature": STANDARD.encode(signature) })),
            Err(error) => (false, Some(error), Value::Null),
        }
    }

    /// Attaches a certificate (base64 DER, at most 4 KB) to key `object_id`,
    /// or removes it when `data` is empty. The app checks that it belongs.
    async fn key_set_cert(&mut self, object_id: Option<i64>, data: Option<&str>) -> (bool, Option<&'static str>, Value) {
        let mut der = Vec::new();
        let data = data.unwrap_or("");
        if !data.is_empty()
            && (STANDARD.decode_vec(data, &mut der).is_err() || der.len() < 64 || der.len() > 4096 || der[0] != 0x30)
        {
            return (false, Some("expected a certificate"), Value::Null);
        }
        if !self.vault.is_unlocked() {
            return LOCKED;
        }
        let Some((index, mut row)) = self.find_id(object_id, &[KIND_KEY]) else {
            return (false, Some("key not found"), Value::Null);
        };
        if let Some(object) = row.as_object_mut() {
            if der.is_empty() {
                object.remove("cert");
            } else {
                object.insert("cert".into(), Value::from(STANDARD.encode(&der)));
            }
        }
        match self.save_row(Edit::Replace(index), &mut row) {
            Ok(()) => (true, None, Value::Null),
            Err(error) => (false, Some(error), Value::Null),
        }
    }

    /// Marks key `object_id` as an SSH key (`label` "on") or not ("off"):
    /// the app's SSH agent then offers it, whatever its type.
    async fn key_set_ssh(&mut self, object_id: Option<i64>, mode: Option<&str>) -> (bool, Option<&'static str>, Value) {
        let on = match mode {
            Some("on") => true,
            Some("off") => false,
            _ => return (false, Some("expected on or off"), Value::Null),
        };
        if !self.vault.is_unlocked() {
            return LOCKED;
        }
        let Some((index, mut row)) = self.find_id(object_id, &[KIND_KEY]) else {
            return (false, Some("key not found"), Value::Null);
        };
        let has_private = row.get("priv").and_then(Value::as_str).is_some_and(|text| !text.is_empty());
        if on && !has_private {
            return (false, Some("a public key alone cannot sign in"), Value::Null);
        }
        if let Some(object) = row.as_object_mut() {
            if on {
                object.insert("ssh".into(), Value::Bool(true));
            } else {
                object.remove("ssh");
            }
        }
        match self.save_row(Edit::Replace(index), &mut row) {
            Ok(()) => (true, None, Value::Null),
            Err(error) => (false, Some(error), Value::Null),
        }
    }

    fn list_ssh_keys(&mut self, offset: Option<i64>) -> (bool, Option<&'static str>, Value) {
        self.list_rows("keys", offset, &[KIND_SSH], |item| {
            serde_json::json!({
                "id": item.get("id").and_then(Value::as_i64).unwrap_or(0),
                "label": item.get("label").and_then(Value::as_str).unwrap_or(""),
                "pub": item.get("pub").and_then(Value::as_str).unwrap_or("")
            })
        })
    }

    async fn generate_ssh_key(
        &mut self,
        label: Option<&str>,
    ) -> (bool, Option<&'static str>, Value) {
        if !self.vault.is_unlocked() {
            return (false, Some("locked"), Value::Null);
        }
        let id = match self.free_object_id() {
            Ok(id) => id,
            Err(error) => return (false, Some(error), Value::Null),
        };
        let label = label.unwrap_or("");
        if label.is_empty() {
            return (false, Some("SSH key name is empty"), Value::Null);
        }

        let mut private = [0u8; 32];
        let key = (0..8).find_map(|_| {
            self.rng.fill_random(&mut private);
            SigningKey::from_slice(&private).ok()
        });
        private.fill(0);
        let Some(key) = key else {
            return (false, Some("could not create SSH key"), Value::Null);
        };
        let mut private = key.to_bytes().to_vec();
        let public = key.verifying_key().to_encoded_point(false);
        let mut private_b64 = STANDARD.encode(&private);
        let public_b64 = STANDARD.encode(public.as_bytes());
        private.fill(0);
        let mut row = serde_json::json!({
            "id": id,
            "kind": "ssh",
            "label": label,
            "priv": private_b64,
            "pub": public_b64
        });
        private_b64.zeroize();
        match self.save_row(Edit::Append, &mut row) {
            Ok(()) => (
                true,
                None,
                serde_json::json!({ "id": id, "pub": public_b64 }),
            ),
            Err(error) => (false, Some(error), Value::Null),
        }
    }

    fn sign_ssh(
        &mut self,
        object_id: Option<i64>,
        digest_b64: Option<&str>,
    ) -> (bool, Option<&'static str>, Value) {
        if !self.vault.is_unlocked() {
            return (false, Some("locked"), Value::Null);
        }
        let Some((_, mut item)) = self.find_id(object_id, &[KIND_SSH]) else {
            return (false, Some("SSH key not found"), Value::Null);
        };
        let Some(encoded_digest) = digest_b64 else {
            wipe_value(&mut item);
            return (false, Some("expected a SHA-256 digest"), Value::Null);
        };
        let mut digest = Vec::new();
        if STANDARD.decode_vec(encoded_digest, &mut digest).is_err() || digest.len() != 32 {
            digest.fill(0);
            wipe_value(&mut item);
            return (false, Some("expected a SHA-256 digest"), Value::Null);
        }
        let private_text = item.get("priv").and_then(Value::as_str).unwrap_or("");
        let mut private = Vec::new();
        if STANDARD.decode_vec(private_text, &mut private).is_err() || private.len() != 32 {
            private.fill(0);
            digest.fill(0);
            wipe_value(&mut item);
            return (false, Some("signing failed"), Value::Null);
        }
        let result: Option<p256::ecdsa::Signature> = SigningKey::from_slice(&private)
            .ok()
            .and_then(|key| key.sign_prehash(&digest).ok());
        private.fill(0);
        digest.fill(0);
        wipe_value(&mut item);
        let Some(signature) = result else {
            return (false, Some("signing failed"), Value::Null);
        };
        let r = signature.r().to_bytes();
        let s = signature.s().to_bytes();
        (
            true,
            None,
            serde_json::json!({ "r": STANDARD.encode(r), "s": STANDARD.encode(s) }),
        )
    }

    /// The slot list from its own NVS entry: an array of {id, label, data}.
    fn read_slots(&mut self) -> Vec<Value> {
        let Some(store) = self.store.as_mut() else {
            return Vec::new();
        };
        let Ok(Some(mut raw)) =
            store.read_blob(&crate::storage::SLOT_NAMESPACE, &crate::storage::SLOT_KEY)
        else {
            return Vec::new();
        };
        let parsed: Option<Vec<Value>> = serde_json::from_slice(&raw).ok();
        raw.zeroize();
        parsed.unwrap_or_default()
    }

    fn write_slots(&mut self, slots: &mut Vec<Value>) -> Result<(), ()> {
        let Some(store) = self.store.as_mut() else {
            return Err(());
        };
        let result = if slots.is_empty() {
            match store.delete(&crate::storage::SLOT_NAMESPACE, &crate::storage::SLOT_KEY) {
                Ok(()) | Err(esp_nvs::error::Error::KeyNotFound | esp_nvs::error::Error::NamespaceNotFound) => Ok(()),
                Err(_) => Err(()),
            }
        } else {
            match serde_json::to_vec(slots) {
                Ok(mut raw) => {
                    let written = store
                        .write_blob(&crate::storage::SLOT_NAMESPACE, &crate::storage::SLOT_KEY, &raw)
                        .map_err(|_| ());
                    raw.zeroize();
                    written
                }
                Err(_) => Err(()),
            }
        };
        slots.iter_mut().for_each(wipe_value);
        result?;
        let rev_key = esp_nvs::Key::from_str("rev");
        let revision = store
            .read_u32(&crate::storage::SLOT_NAMESPACE, &rev_key)
            .ok()
            .flatten()
            .unwrap_or(0)
            .wrapping_add(1);
        store
            .write_u32(&crate::storage::SLOT_NAMESPACE, &rev_key, revision)
            .map_err(|_| ())
    }

    // Managing slots needs the passphrase, so the secrets cannot be read out
    // over USB by someone who only holds the espvault. Typing them does not.
    fn slot_list(&mut self) -> (bool, Option<&'static str>, Value) {
        if !self.vault.is_unlocked() {
            return (false, Some("locked"), Value::Null);
        }
        let slots = self.read_slots();
        (true, None, serde_json::json!({ "slots": slots }))
    }

    fn slot_write(
        &mut self,
        object_id: Option<i64>,
        label: Option<&str>,
        data: Option<&str>,
    ) -> (bool, Option<&'static str>, Value) {
        const MAX_SLOTS: usize = 8;
        if !self.vault.is_unlocked() {
            return (false, Some("locked"), Value::Null);
        }
        let label = label.unwrap_or("").trim();
        let encoded = data.unwrap_or("");
        if label.is_empty() || label.len() > 64 {
            return (false, Some("the slot name must contain 1 to 64 characters"), Value::Null);
        }
        let mut decoded = Vec::new();
        if STANDARD.decode_vec(encoded, &mut decoded).is_err() || decoded.is_empty() || decoded.len() > 1024 {
            decoded.zeroize();
            return (false, Some("invalid slot data"), Value::Null);
        }
        decoded.zeroize();
        let mut slots = self.read_slots();
        let existing = object_id.and_then(|id| {
            slots.iter().position(|slot| slot.get("id").and_then(Value::as_i64) == Some(id))
        });
        let id = match existing {
            Some(index) => {
                wipe_value(&mut slots[index]);
                slots.remove(index);
                object_id.unwrap_or(0)
            }
            None => {
                if slots.len() >= MAX_SLOTS {
                    slots.iter_mut().for_each(wipe_value);
                    return (false, Some("all 8 slots are in use; delete one first"), Value::Null);
                }
                let mut used = [false; 256];
                for slot in &slots {
                    if let Some(id) = slot.get("id").and_then(Value::as_u64).filter(|id| (1..=255).contains(id)) {
                        used[id as usize] = true;
                    }
                }
                match (1..=255).find(|id| !used[*id]) {
                    Some(id) => id as i64,
                    None => {
                        slots.iter_mut().for_each(wipe_value);
                        return (false, Some("all 8 slots are in use; delete one first"), Value::Null);
                    }
                }
            }
        };
        let position = existing.unwrap_or(slots.len());
        slots.insert(
            position,
            serde_json::json!({ "id": id, "label": label, "data": encoded }),
        );
        match self.write_slots(&mut slots) {
            Ok(()) => (true, None, serde_json::json!({ "id": id })),
            Err(()) => (false, Some("could not save the slot"), Value::Null),
        }
    }

    // Slots for a backup or a mirror: sealed with the key of the passphrase
    // container, like the passkeys, so they never leave the espvault readable.
    // Only a board holding the same container (same passphrase) opens them.
    fn slot_export(&mut self) -> (bool, Option<&'static str>, Value) {
        if !self.vault.is_unlocked() {
            return (false, Some("locked"), Value::Null);
        }
        let mut slots = self.read_slots();
        let count = slots.len();
        let plain = serde_json::to_vec(&slots);
        slots.iter_mut().for_each(wipe_value);
        let Ok(mut plain) = plain else {
            return (false, Some("could not export the slots"), Value::Null);
        };
        let wrapped = self.vault.seal_session_payload(&mut self.rng, b"SLT1", &plain);
        plain.zeroize();
        let Ok(mut wrapped) = wrapped else {
            return (false, Some("could not export the slots"), Value::Null);
        };
        let encoded = STANDARD.encode(&wrapped);
        wrapped.zeroize();
        (true, None, serde_json::json!({ "data": encoded, "count": count }))
    }

    fn slot_import(&mut self, encoded: Option<&str>) -> (bool, Option<&'static str>, Value) {
        if !self.vault.is_unlocked() {
            return (false, Some("locked"), Value::Null);
        }
        let mut wrapped = Vec::new();
        if STANDARD.decode_vec(encoded.unwrap_or(""), &mut wrapped).is_err() || wrapped.len() < 28 {
            wrapped.zeroize();
            return (false, Some("invalid slot backup"), Value::Null);
        }
        let plain = self.vault.open_session_payload(b"SLT1", &wrapped);
        wrapped.zeroize();
        let Ok(mut plain) = plain else {
            return (false, Some("these slots belong to another Vault container"), Value::Null);
        };
        let parsed: Option<Vec<Value>> = serde_json::from_slice(&plain).ok();
        plain.zeroize();
        let Some(mut slots) = parsed.filter(|s| s.len() <= 8) else {
            return (false, Some("invalid slot backup"), Value::Null);
        };
        let count = slots.len();
        match self.write_slots(&mut slots) {
            Ok(()) => (true, None, serde_json::json!({ "count": count })),
            Err(()) => (false, Some("could not save the slots"), Value::Null),
        }
    }

    fn slot_delete(&mut self, object_id: Option<i64>) -> (bool, Option<&'static str>, Value) {
        if !self.vault.is_unlocked() {
            return (false, Some("locked"), Value::Null);
        }
        let mut slots = self.read_slots();
        let Some(index) = slots
            .iter()
            .position(|slot| slot.get("id").and_then(Value::as_i64) == object_id)
        else {
            slots.iter_mut().for_each(wipe_value);
            return (false, Some("slot not found"), Value::Null);
        };
        wipe_value(&mut slots[index]);
        slots.remove(index);
        match self.write_slots(&mut slots) {
            Ok(()) => (true, None, Value::Null),
            Err(()) => (false, Some("could not save the slots"), Value::Null),
        }
    }

    async fn delete_object(&mut self, object_id: Option<i64>) -> (bool, Option<&'static str>, Value) {
        if !self.vault.is_unlocked() {
            return LOCKED;
        }
        let Some(index) = self.find_place(object_id, ALL) else {
            return (false, Some("keyfile not found"), Value::Null);
        };
        match self.save_row(Edit::Remove(index), &mut Value::Null) {
            Ok(()) => (true, None, Value::Null),
            Err(error) => (false, Some(error), Value::Null),
        }
    }

    async fn rename_object(
        &mut self,
        object_id: Option<i64>,
        label: Option<&str>,
    ) -> (bool, Option<&'static str>, Value) {
        if !self.vault.is_unlocked() {
            return LOCKED;
        }
        let found = label.filter(|label| !label.is_empty()).zip(self.find_id(object_id, ALL));
        let Some((label, (index, mut row))) = found else {
            return (false, Some("keyfile not found or name is empty"), Value::Null);
        };
        if let Some(map) = row.as_object_mut() {
            map.insert("label".into(), Value::String(label.into()));
        }
        match self.save_row(Edit::Replace(index), &mut row) {
            Ok(()) => (true, None, Value::Null),
            Err(error) => (false, Some(error), Value::Null),
        }
    }

    fn pw_clear(&mut self) {
        self.pw_active = false;
        self.pw_received = 0;
        self.pw_size = 0;
    }

    fn pw_read(&mut self, offset: Option<i64>, wrap: bool) -> (bool, Option<&'static str>, Value) {
        if !self.vault.is_unlocked() {
            return (false, Some("locked"), Value::Null);
        }
        let Some(store) = self.store.as_mut() else {
            return (false, Some("storage is not ready"), Value::Null);
        };
        let offset = offset.filter(|value| *value > 0).unwrap_or(0) as usize;
        let total = crate::pwstore::total(store);
        let revision = crate::pwstore::revision(store);
        if total == 0 {
            return (true, None, serde_json::json!({ "data": "", "offset": 0, "total": 0, "rev": revision }));
        }
        if offset >= total || offset % PW_CHUNK != 0 {
            return (false, Some("invalid offset"), Value::Null);
        }
        match crate::pwstore::read_chunk(store, &self.vault, &mut self.rng, offset / PW_CHUNK) {
            Ok(mut plain) => {
                let data = if wrap {
                    match self.vault.seal_session_payload(&mut self.rng, &pw_wrap_aad(offset / PW_CHUNK), &plain) {
                        Ok(mut sealed) => {
                            let text = STANDARD.encode(&sealed);
                            sealed.fill(0);
                            text
                        }
                        Err(_) => {
                            plain.fill(0);
                            return (false, Some("could not seal the passwords"), Value::Null);
                        }
                    }
                } else {
                    STANDARD.encode(&plain)
                };
                plain.fill(0);
                (true, None, serde_json::json!({ "data": data, "offset": offset, "total": total, "rev": revision }))
            }
            Err(reason) => (false, Some(reason), Value::Null),
        }
    }

    /// `read` is the revision that the computer made its changes in: somebody
    /// may have changed one here or on another computer since.
    fn pw_write_begin(&mut self, size: Option<f64>, read: Option<u32>) -> (bool, Option<&'static str>, Value) {
        if !self.vault.is_unlocked() {
            return (false, Some("locked"), Value::Null);
        }
        self.pw_clear();
        let size = size.filter(|size| *size >= 0.0).unwrap_or(0.0) as usize;
        if size > crate::pwstore::max_bytes() {
            return (false, Some("the password store is too large for the encrypted storage"), Value::Null);
        }
        let Some(store) = self.store.as_mut() else {
            return (false, Some("storage is not ready"), Value::Null);
        };
        if read.is_some_and(|read| read != crate::pwstore::revision(store)) {
            return (false, Some("the passwords were changed in the meantime"), Value::Null);
        }
        self.pw_target = 1 - crate::pwstore::parity(store);
        crate::pwstore::begin(store, self.pw_target);
        // They are written next to the old ones first.
        if store.room_bytes() < size + size / 16 {
            return (false, Some("encrypted storage is full"), Value::Null);
        }
        self.pw_size = size;
        self.pw_active = true;
        (true, None, serde_json::json!({ "max": crate::pwstore::max_bytes() }))
    }

    fn pw_write(&mut self, offset: Option<i64>, encoded: Option<&str>, wrap: bool) -> (bool, Option<&'static str>, Value) {
        if !self.pw_active || !self.vault.is_unlocked() {
            return (false, Some("chunk out of order"), Value::Null);
        }
        let Some(offset) = offset
            .and_then(|value| usize::try_from(value).ok())
            .filter(|offset| *offset == self.pw_received && offset % PW_CHUNK == 0)
        else {
            return (false, Some("chunk out of order"), Value::Null);
        };
        let mut decoded = Vec::new();
        if STANDARD.decode_vec(encoded.unwrap_or(""), &mut decoded).is_err() {
            decoded.fill(0);
            return (false, Some("invalid chunk"), Value::Null);
        }
        if wrap {
            match self.vault.open_session_payload(&pw_wrap_aad(offset / PW_CHUNK), &decoded) {
                Ok(plain) => {
                    decoded.fill(0);
                    decoded = plain;
                }
                Err(_) => {
                    decoded.fill(0);
                    return (false, Some("these passwords were sealed with another passphrase"), Value::Null);
                }
            }
        }
        let end = offset.saturating_add(decoded.len());
        if decoded.is_empty() || decoded.len() > PW_CHUNK || end > self.pw_size || (end != self.pw_size && decoded.len() != PW_CHUNK) {
            decoded.fill(0);
            return (false, Some("chunk out of order"), Value::Null);
        }
        let Some(store) = self.store.as_mut() else {
            decoded.fill(0);
            return (false, Some("storage is not ready"), Value::Null);
        };
        let result = crate::pwstore::write_chunk(store, &self.vault, &mut self.rng, self.pw_target, offset / PW_CHUNK, &mut decoded);
        decoded.fill(0);
        match result {
            Ok(()) => {
                self.pw_received = end;
                (true, None, Value::Null)
            }
            Err(reason) => {
                self.pw_clear();
                (false, Some(reason), Value::Null)
            }
        }
    }

    fn pw_write_end(&mut self) -> (bool, Option<&'static str>, Value) {
        if !self.vault.is_unlocked() || !self.pw_active {
            return (false, Some("chunk out of order"), Value::Null);
        }
        let (size, received, target) = (self.pw_size, self.pw_received, self.pw_target);
        self.pw_clear();
        if received != size {
            return (false, Some("the password store is incomplete"), Value::Null);
        }
        let Some(store) = self.store.as_mut() else {
            return (false, Some("storage is not ready"), Value::Null);
        };
        if size == 0 {
            let revision = crate::pwstore::clear(store);
            return (true, None, serde_json::json!({ "total": 0, "rev": revision }));
        }
        match crate::pwstore::commit(store, target, size.div_ceil(PW_CHUNK), size) {
            Ok(revision) => (true, None, serde_json::json!({ "total": size, "rev": revision })),
            Err(reason) => (false, Some(reason), Value::Null),
        }
    }

    /// The items leave the board as one container under the passphrase. It
    /// is made here piece by piece, so the board has to be unlocked.
    fn backup_export(&mut self, offset: Option<i64>) -> (bool, Option<&'static str>, Value) {
        if !self.vault_initialized() {
            return (
                false,
                Some("this espvault has no passphrase-protected container yet"),
                Value::Null,
            );
        }
        if !self.vault.is_unlocked() {
            return (
                false,
                Some("unlock this espvault first: its data only leaves it unlocked"),
                Value::Null,
            );
        }
        let Some(store) = self.store.as_mut() else {
            return (false, Some("Vault storage is not initialized"), Value::Null);
        };
        let offset = offset.filter(|value| *value > 0).unwrap_or(0) as usize;
        match self.vault.export(store, offset) {
            Ok((data, total)) => (
                true,
                None,
                serde_json::json!({
                    "data": STANDARD.encode(&data),
                    "offset": offset,
                    "total": total,
                    "rev": self.vault.revision()
                }),
            ),
            Err(VaultError::DamagedItem) => (false, Some("an item in the storage is damaged; delete it first"), Value::Null),
            Err(VaultError::Memory) => (false, Some("not enough free memory; try again"), Value::Null),
            Err(_) => (false, Some("invalid backup offset"), Value::Null),
        }
    }

    fn backup_import_begin(
        &mut self,
        size: Option<f64>,
        revision: Option<u32>,
    ) -> (bool, Option<&'static str>, Value) {
        self.import = None;
        self.import_received = 0;
        let size = size.filter(|size| *size > 0.0).unwrap_or(0.0) as usize;
        let Some(store) = self.store.as_mut() else {
            return (false, Some("Vault storage is not initialized"), Value::Null);
        };
        match self.vault.import_begin(store, size) {
            Ok(side) => {
                self.import = Some((size, side, Vec::with_capacity(PART_BYTES)));
                self.import_revision = revision.unwrap_or(0);
                (true, None, Value::Null)
            }
            Err(VaultError::Storage(StoreError::Full)) => {
                (false, Some("not enough free storage on this espvault for this backup"), Value::Null)
            }
            Err(_) => (false, Some("backup size is invalid"), Value::Null),
        }
    }

    fn backup_import_write(
        &mut self,
        offset: Option<i64>,
        encoded: Option<&str>,
    ) -> (bool, Option<&'static str>, Value) {
        const ORDER: (bool, Option<&str>, Value) = (false, Some("backup chunk out of order"), Value::Null);
        let (Some((size, side, waiting)), Some(store)) = (self.import.as_mut(), self.store.as_mut()) else {
            return ORDER;
        };
        let offset = offset.and_then(|value| usize::try_from(value).ok());
        let Some(offset) = offset.filter(|offset| *offset == self.import_received) else {
            return ORDER;
        };
        let mut decoded = Vec::new();
        if STANDARD.decode_vec(encoded.unwrap_or(""), &mut decoded).is_err() {
            return (false, Some("invalid backup chunk"), Value::Null);
        }
        let end = offset.saturating_add(decoded.len());
        if decoded.is_empty() || end > *size {
            return ORDER;
        }
        let mut at = offset;
        let mut rest = decoded.as_slice();
        while !rest.is_empty() {
            let (now, later) = rest.split_at(rest.len().min(PART_BYTES - waiting.len()));
            waiting.extend_from_slice(now);
            at += now.len();
            rest = later;
            if waiting.len() == PART_BYTES || at == *size {
                if store.write_part(*side, (at - 1) / PART_BYTES, waiting).is_err() {
                    self.import = None;
                    return (false, Some("could not save the backup; what was here stays"), Value::Null);
                }
                waiting.clear();
            }
        }
        self.import_received = end;
        (true, None, Value::Null)
    }

    async fn backup_import_end(&mut self) -> (bool, Option<&'static str>, Value) {
        let Some((size, side, _)) = self.import.take() else {
            return (false, Some("backup is incomplete"), Value::Null);
        };
        let revision = self.import_revision;
        if core::mem::take(&mut self.import_received) != size {
            return (false, Some("backup is incomplete"), Value::Null);
        }
        let result = match self.store.as_mut() {
            Some(store) => self.vault.import_end(store, &mut self.rng, side, size, revision).await,
            None => Err(VaultError::Storage(StoreError::Flash)),
        };
        // A backup of a board without a passphrase opens with the fixed one;
        // one with a passphrase needs it. The setting follows the backup.
        if result.is_ok() && !self.vault.is_unlocked() {
            if let Some(store) = self.store.as_mut() {
                let failures = store.pin_failures().unwrap_or(0);
                let opens = self.vault.unlock(store, &mut self.rng, NO_PASSPHRASE).await.is_ok();
                if !opens {
                    let _ = store.set_pin_failures(failures);
                }
                let _ = self.set_board_flag(NO_PASSPHRASE_FLAG, opens);
            }
        }
        match result {
            Ok(unlocked) => (true, None, serde_json::json!({ "unlocked": unlocked || self.vault.is_unlocked() })),
            Err(VaultError::InvalidContainer) => (false, Some("this is not an espcrypt backup"), Value::Null),
            Err(_) => (false, Some("could not save the backup"), Value::Null),
        }
    }

    fn encode_reply<const N: usize>(
        id: u64,
        ok: bool,
        error: Option<&'static str>,
        result: Value,
    ) -> Result<FixedVec<u8, N>, Infallible> {
        // Straight into the answer: a long one twice in memory is too much for a
        // small board.
        let mut result = result;
        let mut out = FixedVec::new();
        let head = |ok, error| serde_json::to_vec(&VaultReply { id: id as u32, ok, error, result: Some(Value::Null) }).unwrap_or_default();
        let start = head(ok, error);
        let _ = out.extend_from_slice(start.strip_suffix(b"null}").unwrap_or_default());
        if core::fmt::write(&mut out, format_args!("{result}}}")).is_err() {
            out.as_mut_slice().fill(0);
            out.clear();
            let _ = out.extend_from_slice(&head(false, Some("response too large")));
        }
        wipe_value(&mut result);
        Ok(out)
    }
}

#[cfg(all(
    feature = "passkey-store",
    any(feature = "chip-s2", feature = "chip-s3")
))]
impl<T: esp_nvs::platform::Platform> crate::usb_cdc::CtapHandler for DeviceCommands<T> {
    fn ctap_ready(&self) -> bool {
        self.passkey_ready
    }

    fn wink(&self) {
        crate::led::wink();
    }

    async fn ctap(&mut self, request: &[u8]) -> Vec<u8> {
        let Some(store) = self.store.as_mut() else {
            return alloc::vec![0x7f];
        };
        let button = self.passkey_button.as_ref().unwrap_or(&self.boot_button);
        let response = self.ctap.handle(request, false, store, &mut self.rng, button).await;
        self.via = crate::usage::VIA_USB;
        self.note_passkey_use();
        response
    }
}

struct Resident {
    credential_id: [u8; 33],
    rp_id: String,
    user_name: String,
    display_name: String,
    created: u32,
}

impl Resident {
    fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() != 396 {
            return None;
        }
        Some(Self {
            credential_id: raw[..33].try_into().ok()?,
            rp_id: c_string(&raw[65..194]),
            user_name: c_string(&raw[259..324]),
            display_name: c_string(&raw[324..389]),
            created: u32::from_le_bytes(raw[392..396].try_into().ok()?),
        })
    }
}

fn c_string(bytes: &[u8]) -> String {
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

/// What belongs to a piece of the passwords that leaves the board.
fn pw_wrap_aad(index: usize) -> [u8; 6] {
    let index = (index as u16).to_be_bytes();
    [b'P', b'W', b'E', b'1', index[0], index[1]]
}

fn resident_key(slot: usize) -> esp_nvs::Key {
    let name = [
        b'r',
        b'k',
        b'0' + (slot / 10) as u8,
        b'0' + (slot % 10) as u8,
    ];
    esp_nvs::Key::from_slice(&name)
}

fn radio_client_key(slot: usize) -> esp_nvs::Key {
    let name = [b'c', b'0' + slot as u8];
    esp_nvs::Key::from_slice(&name)
}

fn decode_hex8(encoded: &str) -> Option<[u8; 8]> {
    if encoded.len() != 16 {
        return None;
    }
    let mut output = [0u8; 8];
    for (index, byte) in output.iter_mut().enumerate() {
        let high = hex_nibble(*encoded.as_bytes().get(index * 2)?)?;
        let low = hex_nibble(*encoded.as_bytes().get(index * 2 + 1)?)?;
        *byte = (high << 4) | low;
    }
    Some(output)
}

fn resident_count<T: esp_nvs::platform::Platform>(store: &mut PersistentStore<T>) -> usize {
    let mut count = 0;
    for slot in 0..50 {
        if let Some(mut blob) = store
            .read_blob(&crate::storage::PASSKEY_NAMESPACE, &resident_key(slot))
            .ok()
            .flatten()
        {
            if blob.len() == 396 {
                count += 1;
            }
            blob.zeroize();
        }
    }
    count
}

fn bump_passkey_revision<T: esp_nvs::platform::Platform>(store: &mut PersistentStore<T>) {
    let key = esp_nvs::Key::from_str("rev");
    let revision = store
        .read_u32(&crate::storage::PASSKEY_NAMESPACE, &key)
        .ok()
        .flatten()
        .unwrap_or(0);
    let _ = store.write_u32(
        &crate::storage::PASSKEY_NAMESPACE,
        &key,
        revision.wrapping_add(1),
    );
}

fn passkey_pin_hash<T: esp_nvs::platform::Platform>(
    store: &mut PersistentStore<T>,
) -> Option<[u8; 16]> {
    let mut blob = store
        .read_blob(
            &crate::storage::PASSKEY_NAMESPACE,
            &esp_nvs::Key::from_str("pin"),
        )
        .ok()??;
    if blob.len() != 16 {
        blob.zeroize();
        return None;
    }
    let hash = blob.as_slice().try_into().ok();
    blob.zeroize();
    hash
}

fn passkey_pin_is_set<T: esp_nvs::platform::Platform>(store: &mut PersistentStore<T>) -> bool {
    let mut hash = passkey_pin_hash(store);
    let present = hash.is_some();
    if let Some(hash) = hash.as_mut() {
        hash.zeroize();
    }
    present
}

fn save_passkey_pin_hash<T: esp_nvs::platform::Platform>(
    store: &mut PersistentStore<T>,
    hash: &[u8; 16],
) -> bool {
    if store
        .write_blob(
            &crate::storage::PASSKEY_NAMESPACE,
            &esp_nvs::Key::from_str("pin"),
            hash,
        )
        .is_err()
    {
        return false;
    }
    if store
        .write_u32(
            &crate::storage::PASSKEY_NAMESPACE,
            &esp_nvs::Key::from_str("retries"),
            8,
        )
        .is_err()
    {
        return false;
    }
    bump_passkey_revision(store);
    true
}

fn set_passkey_pin_with_store<T: esp_nvs::platform::Platform>(
    store: &mut PersistentStore<T>,
    pin: &str,
) -> (bool, Option<&'static str>, Value) {
    if passkey_pin_is_set(store) {
        return (
            false,
            Some("a PIN is already set; change it instead"),
            Value::Null,
        );
    }
    if !(4..=63).contains(&pin.len()) {
        return (
            false,
            Some("the PIN must be 4 to 63 characters"),
            Value::Null,
        );
    }
    let digest = Sha256::digest(pin.as_bytes());
    let mut hash = [0u8; 16];
    hash.copy_from_slice(&digest[..16]);
    let saved = save_passkey_pin_hash(store, &hash);
    hash.zeroize();
    if saved {
        (true, None, Value::Null)
    } else {
        (false, Some("operation failed"), Value::Null)
    }
}

fn constant_time_equal(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right)
        .fold(0u8, |difference, (left, right)| {
            difference | (*left ^ *right)
        })
        == 0
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(&mut output, "{byte:02x}");
    }
    output
}

fn decode_credential_id(encoded: &str) -> Option<[u8; 33]> {
    if encoded.len() != 66 {
        return None;
    }
    let mut output = [0u8; 33];
    for (index, byte) in output.iter_mut().enumerate() {
        let high = hex_nibble(*encoded.as_bytes().get(index * 2)?)?;
        let low = hex_nibble(*encoded.as_bytes().get(index * 2 + 1)?)?;
        *byte = (high << 4) | low;
    }
    Some(output)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn random_u16(rng: &mut DeviceRng) -> u16 {
    let mut bytes = [0u8; 2];
    rng.fill_random(&mut bytes);
    u16::from_le_bytes(bytes)
}

fn led_status() -> Value {
    let mut brightness = serde_json::Map::new();
    for (name, level) in crate::led::ACTIONS.iter().zip(crate::led::levels()) {
        brightness.insert((*name).into(), Value::from(level));
    }
    let mut defaults = serde_json::Map::new();
    for (name, level) in crate::led::ACTIONS.iter().zip(crate::led::usual_levels()) {
        defaults.insert((*name).into(), Value::from(level));
    }
    let mut colors = serde_json::Map::new();
    for (name, [r, g, b]) in crate::led::ACTIONS.iter().zip(crate::led::colors()) {
        colors.insert((*name).into(), Value::from(alloc::format!("#{r:02x}{g:02x}{b:02x}")));
    }
    serde_json::json!({
        "colors": colors,
        "adjustable": crate::led::rgb_present(),
        // One LED of one colour: it is on or off per state, nothing between.
        "switchable": crate::led::single_present(),
        "default": crate::led_config::BRIGHTNESS,
        "defaults": defaults,
        "brightness": brightness
    })
}

/// Whether the last unlock used the SHA accelerator.
fn kdf_name() -> &'static str {
    #[cfg(any(feature = "chip-s3", feature = "chip-c3", feature = "chip-esp32"))]
    {
        crate::sha_hw::kdf_name()
    }
    #[cfg(not(any(feature = "chip-s3", feature = "chip-c3", feature = "chip-esp32")))]
    {
        "software"
    }
}

const fn chip_name() -> &'static str {
    #[cfg(feature = "chip-c3")]
    {
        "ESP32-C3"
    }
    #[cfg(feature = "chip-c6")]
    {
        "ESP32-C6"
    }
    #[cfg(feature = "chip-esp32")]
    {
        "ESP32"
    }
    #[cfg(feature = "chip-s2")]
    {
        "ESP32-S2"
    }
    #[cfg(feature = "chip-s3")]
    {
        "ESP32-S3"
    }
}

impl<T: esp_nvs::platform::Platform> AsyncLineHandler<12_288> for DeviceCommands<T> {
    type Error = Infallible;

    async fn handle(&mut self, request_bytes: &[u8]) -> Result<FixedVec<u8, 12_288>, Self::Error> {
        let request = match Request::decode(request_bytes) {
            Ok(request) => request,
            Err(_) => {
                return Self::encode_reply(0, false, Some("invalid JSON request"), Value::Null);
            }
        };
        let id = request.id.unwrap_or(0);
        match request.command() {
            Some(Command::Unlock) => crate::led::set_state(crate::led::UNLOCKING),
            Some(Command::SetupPin | Command::ChangePin | Command::WipeCode | Command::RsaGenerate) => {
                crate::led::set_state(crate::led::BUSY)
            }
            Some(Command::BackupExport | Command::BackupImportBegin | Command::BackupImportWrite) => {
                crate::led::set_state(crate::led::BACKUP_SYNC)
            }
            _ => {}
        }
        let working = request.command() != Some(Command::Status);
        let awake = if working {
            Some(crate::wifi::wake_radio(request.command() != Some(Command::OtaWrite)).await)
        } else {
            None
        };
        let command = request.command().filter(|_| request.peek != Some(true));
        if let Some(command) = request.command() {
            self.presence.heard(self.who, command, request.peek == Some(true), embassy_time::Instant::now().as_secs());
        }
        let object_id = request.object_id;
        let passkey = (command == Some(Command::PasskeyDelete))
            .then(|| request.data.as_deref().and_then(decode_credential_id))
            .flatten();
        #[cfg(feature = "chip-esp32")]
        {
            crate::screen::heard();
            if self.via == crate::usage::VIA_USB {
                crate::screen::on_cable();
            }
            crate::screen::counts(match request.command() {
                // A new key is made twice, to compare.
                Some(Command::ChangePin) => self.keys_to_change(),
                Some(Command::WipeCode) => 3,
                Some(Command::SetupPin) => 2,
                _ => 1,
            });
        }
        if !matches!(request.command(), Some(Command::Lock | Command::Leave | Command::PassphraseMode)) {
            self.auto_unlock().await;
        }
        let (ok, error, result) = self.dispatch(request).await;
        if let (true, Some(command)) = (ok, command) {
            self.note_usage(command, object_id, passkey);
            // Signing asks on the screen, and what it does not ask for is
            // what an app does by itself.
            #[cfg(feature = "chip-esp32")]
            if !crate::presence::by_itself(command, false) && !matches!(command, Command::SshSign | Command::RsaSign | Command::Leave) {
                crate::screen::used();
            }
        }
        if let Some(store) = self.store.as_mut() {
            self.usage.flush(store, false);
        }
        drop(awake);
        #[cfg(feature = "chip-esp32")]
        crate::screen::counts(1);
        if self.ota_active {
            crate::led::set_state(crate::led::UPDATING);
        } else if self.import.is_some() {
            crate::led::set_state(crate::led::BACKUP_SYNC);
        } else {
            self.set_led_from_storage();
        }
        Self::encode_reply(id, ok, error, result)
    }

    fn too_large(&mut self) -> Result<FixedVec<u8, 12_288>, Self::Error> {
        Self::encode_reply(0, false, Some("invalid JSON request"), Value::Null)
    }

    async fn after_response(&mut self) {
        if core::mem::replace(&mut self.restart_after_response, false) {
            #[cfg(feature = "chip-esp32")]
            crate::screen::leaves(espcrypt_touch::board::Going::Restart);
            Timer::after_millis(500).await;
            esp_hal::system::software_reset();
        }
    }
}

impl<T: esp_nvs::platform::Platform> AsyncLineHandler<12_288> for SharedDeviceHandler<'_, T> {
    type Error = Infallible;

    async fn handle(&mut self, request: &[u8]) -> Result<FixedVec<u8, 12_288>, Self::Error> {
        let mut commands = lock_shared(self.shared).await;
        commands.via = self.via;
        commands.who = self.who;
        // Only what somebody does on the screen itself goes without a question.
        #[cfg(feature = "chip-esp32")]
        {
            commands.boot_button.here = false;
        }
        commands.handle(request).await
    }

    fn too_large(&mut self) -> Result<FixedVec<u8, 12_288>, Self::Error> {
        DeviceCommands::<T>::encode_reply(0, false, Some("invalid JSON request"), Value::Null)
    }

    async fn after_response(&mut self) {
        lock_shared(self.shared).await.after_response().await;
    }
}

#[cfg(all(
    feature = "passkey-store",
    any(feature = "chip-s2", feature = "chip-s3")
))]
impl<T: esp_nvs::platform::Platform> crate::usb_cdc::CtapHandler for SharedDeviceHandler<'_, T> {
    fn ctap_ready(&self) -> bool {
        self.passkey_ready
    }

    fn wink(&self) {
        crate::led::wink();
    }

    async fn ctap(&mut self, request: &[u8]) -> Vec<u8> {
        let mut commands = lock_shared(self.shared).await;
        let _awake = crate::wifi::wake_radio(true).await;
        commands.ctap(request).await
    }
}

/// An RSA key as it is kept: private key as PKCS#8 DER (if any), public key
/// as SubjectPublicKeyInfo DER.
struct KeyMaterial {
    alg: &'static str,
    bits: usize,
    private_der: Option<Vec<u8>>,
    public_der: Vec<u8>,
}

impl Drop for KeyMaterial {
    fn drop(&mut self) {
        if let Some(der) = self.private_der.as_mut() {
            der.zeroize();
        }
    }
}

impl KeyMaterial {
    const MIN_BITS: usize = 1024;
    const MAX_BITS: usize = 4096;

    fn alg_name(alg: &str) -> Option<&'static str> {
        ["rsa", "ed25519", "p256", "p384"].into_iter().find(|known| *known == alg)
    }

    fn from_private(key: &rsa::RsaPrivateKey) -> Result<Self, &'static str> {
        use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey};
        use rsa::traits::{PrivateKeyParts, PublicKeyParts};
        let bits = key.n().bits();
        if !(Self::MIN_BITS..=Self::MAX_BITS).contains(&bits) {
            return Err("RSA keys of 1024 to 4096 bits are supported");
        }
        if key.primes().len() != 2 {
            return Err("only RSA keys with two primes are supported");
        }
        key.validate().map_err(|_| "the RSA key is not valid")?;
        crate::rsa_hw::self_check(key)?;
        let private_der = key.to_pkcs8_der().map_err(|_| "could not store the key")?.as_bytes().to_vec();
        let public_der = key.to_public_key().to_public_key_der().map_err(|_| "could not store the key")?.as_bytes().to_vec();
        Ok(Self { alg: "rsa", bits, private_der: Some(private_der), public_der })
    }

    /// An Ed25519, P-256 or P-384 key from 32 or 48 random bytes, checked by
    /// signing and verifying once.
    fn generate(alg: &str, random: &mut dyn FnMut(&mut [u8])) -> Result<Self, &'static str> {
        let mut seed = [0u8; 48];
        for _ in 0..8 {
            random(&mut seed);
            let made = match alg {
                "ed25519" => Some(Self::ed25519(ed25519_dalek::SigningKey::from_bytes(&seed[..32].try_into().unwrap()))),
                "p256" => p256::SecretKey::from_slice(&seed[..32]).ok().map(Self::p256),
                "p384" => p384::SecretKey::from_slice(&seed[..48]).ok().map(Self::p384),
                _ => {
                    seed.zeroize();
                    return Err("unknown key type");
                }
            };
            if let Some(made) = made {
                seed.zeroize();
                let made = made?;
                Self::sign(made.alg, made.private_der.as_deref().unwrap_or(&[]), &[0x5a; 32])?;
                return Ok(made);
            }
        }
        seed.zeroize();
        Err("the random generator failed")
    }

    fn ed25519(key: ed25519_dalek::SigningKey) -> Result<Self, &'static str> {
        use ed25519_dalek::pkcs8::{EncodePrivateKey, EncodePublicKey};
        let private_der = key.to_pkcs8_der().map_err(|_| "could not store the key")?.as_bytes().to_vec();
        let public_der = key.verifying_key().to_public_key_der().map_err(|_| "could not store the key")?.as_bytes().to_vec();
        Ok(Self { alg: "ed25519", bits: 256, private_der: Some(private_der), public_der })
    }

    fn p256(key: p256::SecretKey) -> Result<Self, &'static str> {
        use p256::pkcs8::{EncodePrivateKey, EncodePublicKey};
        let private_der = key.to_pkcs8_der().map_err(|_| "could not store the key")?.as_bytes().to_vec();
        let public_der = key.public_key().to_public_key_der().map_err(|_| "could not store the key")?.as_bytes().to_vec();
        Ok(Self { alg: "p256", bits: 256, private_der: Some(private_der), public_der })
    }

    fn p384(key: p384::SecretKey) -> Result<Self, &'static str> {
        use p384::pkcs8::{EncodePrivateKey, EncodePublicKey};
        let private_der = key.to_pkcs8_der().map_err(|_| "could not store the key")?.as_bytes().to_vec();
        let public_der = key.public_key().to_public_key_der().map_err(|_| "could not store the key")?.as_bytes().to_vec();
        Ok(Self { alg: "p384", bits: 384, private_der: Some(private_der), public_der })
    }

    fn from_der(der: &[u8]) -> Result<Self, &'static str> {
        use rsa::pkcs1::{DecodeRsaPrivateKey, DecodeRsaPublicKey};
        use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePublicKey};
        use rsa::traits::PublicKeyParts;
        if let Ok(key) = rsa::RsaPrivateKey::from_pkcs8_der(der).or_else(|_| rsa::RsaPrivateKey::from_pkcs1_der(der)) {
            return Self::from_private(&key);
        }
        if let Ok(key) = ed25519_dalek::SigningKey::from_pkcs8_der(der) {
            return Self::ed25519(key);
        }
        if let Ok(key) = p256::SecretKey::from_pkcs8_der(der) {
            return Self::p256(key);
        }
        if let Ok(key) = p384::SecretKey::from_pkcs8_der(der) {
            return Self::p384(key);
        }
        let public_only = |alg, bits, public_der: Vec<u8>| Self { alg, bits, private_der: None, public_der };
        if let Ok(public) = RsaPublicKey::from_public_key_der(der).or_else(|_| RsaPublicKey::from_pkcs1_der(der)) {
            let bits = public.n().bits();
            if !(Self::MIN_BITS..=Self::MAX_BITS).contains(&bits) {
                return Err("RSA keys of 1024 to 4096 bits are supported");
            }
            let public_der = public.to_public_key_der().map_err(|_| "could not store the key")?.as_bytes().to_vec();
            return Ok(public_only("rsa", bits, public_der));
        }
        if ed25519_dalek::VerifyingKey::from_public_key_der(der).is_ok() {
            return Ok(public_only("ed25519", 256, der.to_vec()));
        }
        if p256::PublicKey::from_public_key_der(der).is_ok() {
            return Ok(public_only("p256", 256, der.to_vec()));
        }
        if p384::PublicKey::from_public_key_der(der).is_ok() {
            return Ok(public_only("p384", 384, der.to_vec()));
        }
        Err("this is not a key the board understands (RSA, Ed25519, P-256 or P-384)")
    }

    /// RSA-PSS with SHA-256, for the secure boot of ESP32 firmware.
    fn sign_pss(alg: &str, private_der: &[u8], digest: &[u8], salt: &[u8; 32]) -> Result<Vec<u8>, &'static str> {
        use rsa::pkcs8::DecodePrivateKey;
        if alg != "rsa" {
            return Err("only an RSA key can sign this");
        }
        let key = rsa::RsaPrivateKey::from_pkcs8_der(private_der).map_err(|_| "signing failed")?;
        crate::rsa_hw::sign_pss(&key, digest, salt)
    }

    /// Signs and checks the signature before it leaves.
    fn sign(alg: &str, private_der: &[u8], data: &[u8]) -> Result<Vec<u8>, &'static str> {
        use rsa::pkcs8::DecodePrivateKey;
        match alg {
            "rsa" => {
                let key = rsa::RsaPrivateKey::from_pkcs8_der(private_der).map_err(|_| "signing failed")?;
                crate::rsa_hw::sign(&key, data)
            }
            "ed25519" => {
                use ed25519_dalek::Signer;
                if data.len() > 8192 {
                    return Err("the message is too long (at most 8 KB)");
                }
                let key = ed25519_dalek::SigningKey::from_pkcs8_der(private_der).map_err(|_| "signing failed")?;
                let signature = key.sign(data);
                key.verifying_key().verify_strict(data, &signature).map_err(|_| "signing failed")?;
                Ok(signature.to_bytes().to_vec())
            }
            "p256" => {
                use p256::ecdsa::signature::hazmat::{PrehashSigner, PrehashVerifier};
                if !matches!(data.len(), 32 | 48 | 64) {
                    return Err("expected a SHA-256, SHA-384 or SHA-512 digest");
                }
                let key = p256::ecdsa::SigningKey::from_pkcs8_der(private_der).map_err(|_| "signing failed")?;
                let signature: p256::ecdsa::Signature = key.sign_prehash(data).map_err(|_| "signing failed")?;
                key.verifying_key().verify_prehash(data, &signature).map_err(|_| "signing failed")?;
                Ok(signature.to_der().as_bytes().to_vec())
            }
            "p384" => {
                use p384::ecdsa::signature::hazmat::{PrehashSigner, PrehashVerifier};
                if !matches!(data.len(), 32 | 48 | 64) {
                    return Err("expected a SHA-256, SHA-384 or SHA-512 digest");
                }
                let key = p384::ecdsa::SigningKey::from_pkcs8_der(private_der).map_err(|_| "signing failed")?;
                let signature: p384::ecdsa::Signature = key.sign_prehash(data).map_err(|_| "signing failed")?;
                key.verifying_key().verify_prehash(data, &signature).map_err(|_| "signing failed")?;
                Ok(signature.to_der().as_bytes().to_vec())
            }
            _ => Err("unknown key type"),
        }
    }
}
