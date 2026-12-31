//! What only a board with a screen does: every question of a computer comes
//! on it, and the pages do their work with the vault here.

use alloc::{borrow::Cow, boxed::Box, format, string::ToString};

use embassy_time::{Duration, Instant};
use espcrypt_touch::board::{
    About, Answer, Ask, From as Who, Going, Group, Item, Job, KeySort, Kind, Login, Network, Only, Part, Problem, Radio,
    Remote, Reply, Secret, Settings, Sort, State, Why,
};
use espcrypt_vault_core::logins::{self, Change};
use hkdf::Hkdf;

use super::*;
use crate::{cbor, desks, inside, pwstore, screen, usage};

type Outcome = (bool, Option<&'static str>, Value);
type Shared = SharedDeviceCommands<crate::layout::Board>;

/// So long somebody has to answer a question.
const PATIENCE: u64 = 30;
/// After "longer" the same computer can use the same key again without one.
const LONGER: Duration = Duration::from_secs(15 * 60);
const NO_KEYS: &str = "the passphrase of this espvault is 4 to 64 digits, letters without accents and signs: its screen has no more";
/// A secret text without anything around it, such as an API key.
pub(super) const STATIC: &str = "APIKEY";
/// What the app keeps for itself: its servers, the key of its sealed files,
/// and the one for files that others send.
const HIDDEN: [&str; 3] = ["SERVER", FILE_APP, SEND_APP];
const FILE_APP: &str = "FILE";
const ALWAYS_ASKS: &str = "an espvault with a screen always asks on it";

struct Permit {
    who: [u8; 8],
    key: i64,
    until: Instant,
}

/// What was found last, so that a list does not search again for every page.
struct Found {
    group: Group,
    only: Only,
    find: String,
    /// Of the vault and of the passwords.
    revision: (u32, u32),
    /// The items of the vault, and after them the logins.
    places: Vec<usize>,
    logins: Vec<u32>,
}

#[derive(Default)]
pub(super) struct Kept {
    permits: Vec<Permit>,
    found: Option<Found>,
    /// The servers in this vault, as it was then.
    servers: Option<(u32, Vec<Remote>)>,
    /// Why the screen locks it now.
    why: Option<Why>,
    /// The file on the card that a computer reads now.
    pub(super) blocks: Option<crate::card::Blocks>,
    /// The vaults on the card that computers use as disks, and when each was
    /// used last.
    pub(super) vaults: Vec<(crate::card::Blocks, Instant)>,
}

fn key(name: &str) -> esp_nvs::Key {
    esp_nvs::Key::from_str(name)
}

/// The screen has keys for all of it.
fn has_keys(pin: Option<&str>) -> bool {
    pin.is_some_and(|pin| (4..=64).contains(&pin.len()) && pin.bytes().all(|sign| (b' '..=b'~').contains(&sign)))
}

/// The website a passkey request is for.
fn website(request: &[u8]) -> Option<(Ask, String)> {
    let (first, rest) = request.split_first()?;
    let (ask, wanted) = match first {
        1 => (Ask::PasskeyMake, 2),
        2 => (Ask::PasskeyUse, 1),
        _ => return None,
    };
    let mut reader = cbor::Reader::new(rest);
    for _ in 0..reader.map()? {
        if reader.int()? != wanted {
            reader.skip().then_some(())?;
            continue;
        }
        if ask == Ask::PasskeyUse {
            return Some((ask, text(reader.text()?)));
        }
        for _ in 0..reader.map()? {
            if reader.text()? == b"id" {
                return Some((ask, text(reader.text()?)));
            }
            reader.skip().then_some(())?;
        }
    }
    None
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

pub(super) fn problem(error: Option<&'static str>) -> Problem {
    let error = error.unwrap_or("");
    let has = |part: &str| error.contains(part);
    if has("incorrect passphrase") {
        Problem::WrongPassphrase
    } else if has("too much alike") {
        Problem::TooAlike
    } else if has("memory") {
        Problem::Memory
    } else if has("full") || has("in use") || has("free storage") {
        Problem::Full
    } else if has("damaged") || has("cannot be opened") {
        Problem::Damaged
    } else {
        Problem::Other
    }
}

pub(super) fn done(outcome: Outcome) -> Reply {
    if outcome.0 { Reply::Done } else { Reply::Failed(problem(outcome.1)) }
}

/// As `ssh-keygen -l` writes it.
fn fingerprint(blob: &[u8]) -> String {
    let hash = STANDARD.encode(Sha256::digest(blob));
    format!("SHA256:{}", hash.trim_end_matches('='))
}

/// An ECDSA key as OpenSSH has it.
fn ssh_blob(point: &[u8]) -> Vec<u8> {
    let mut blob = Vec::new();
    for part in [&b"ecdsa-sha2-nistp256"[..], b"nistp256", point] {
        blob.extend_from_slice(&(part.len() as u32).to_be_bytes());
        blob.extend_from_slice(part);
    }
    blob
}

fn decoded(item: &Value, name: &str) -> Zeroizing<Vec<u8>> {
    let encoded = item.get(name).and_then(Value::as_str).unwrap_or("");
    Zeroizing::new(STANDARD.decode(encoded).unwrap_or_default())
}

fn said<'a>(item: &'a Value, name: &str) -> &'a str {
    item.get(name).and_then(Value::as_str).unwrap_or("")
}

/// The address of a server that the app keeps here, and its key.
fn server(item: &Value) -> Option<(String, String)> {
    #[derive(serde::Deserialize)]
    struct Server {
        host: String,
        key: String,
    }
    let server: Server = serde_json::from_slice(&decoded(item, "data")).ok()?;
    Some((server.host, server.key))
}

impl<T: esp_nvs::platform::Platform> DeviceCommands<T> {
    pub(super) async fn confirm_boot(&mut self, seconds: u64) -> bool {
        self.boot_button.allowed(seconds).await
    }

    /// Always asked: with a screen the question is no trouble.
    pub(super) async fn confirm_danger(&mut self, seconds: u64) -> bool {
        self.boot_button.allowed(seconds).await
    }

    pub(super) async fn confirm_danger_always(&mut self, seconds: u64) -> bool {
        self.boot_button.allowed(seconds).await
    }

    /// The screen itself wants a button held for these.
    pub(super) async fn confirm_hold(&mut self, seconds: u64, _hold_ms: u64) -> bool {
        self.boot_button.allowed(seconds).await
    }

    pub(super) async fn confirm_passkey_presence(&mut self) -> bool {
        self.boot_button.allowed(PATIENCE).await
    }

    fn paired_as(&mut self, who: &[u8; 8]) -> Option<String> {
        let store = self.store.as_mut()?;
        (0..8).find_map(|slot| {
            let mut raw = store.read_blob(&crate::storage::RADIO_NAMESPACE, &radio_client_key(slot)).ok()??;
            let name = (raw.len() == 72 && raw[..8] == who[..]).then(|| c_string(&raw[40..72]));
            raw.zeroize();
            name
        })
    }

    fn label_of(&mut self, id: Option<i64>, kinds: &[u8]) -> Option<String> {
        let (_, mut item) = self.find_id(id, kinds)?;
        let label = said(&item, "label").into();
        wipe_value(&mut item);
        Some(label)
    }

    /// Fills in what a command is going to ask, and by whom. Gives an answer
    /// when it does not have to run at all.
    pub(super) async fn before(&mut self, command: Command, request: &Request<'_>) -> Option<Outcome> {
        let refused = |why| Some((false, Some(why), Value::Null));
        let label = request.label.as_deref();
        let id = request.object_id;
        let open = self.vault.is_unlocked();
        let (ask, about) = match command {
            Command::RsaExport => (Ask::Export, self.label_of(id, &[KIND_KEY])),
            Command::RsaSign | Command::SshSign if open => {
                let kinds = [if command == Command::SshSign { KIND_SSH } else { KIND_KEY }];
                (Ask::Sign, Some(self.label_of(id, &kinds)?))
            }
            Command::PasskeyUse if open => {
                let request = request.data.as_deref().and_then(|data| STANDARD.decode(data).ok());
                website(&request.unwrap_or_default()).map_or((Ask::Action, None), |(ask, site)| (ask, Some(site)))
            }
            Command::PasskeyReset => (Ask::PasskeysErase, None),
            Command::RadioPair => (Ask::Pair, label.map(String::from)),
            Command::Tailnet => (Ask::Tailnet, None),
            Command::FactoryReset => (Ask::EraseAll, None),
            Command::OtaBegin => (Ask::Update, label.map(String::from)),
            Command::DangerConfirm => (Ask::Danger, label.map(String::from)),
            Command::ChipKeyBurn | Command::SecureBootEnd => (Ask::Danger, None),
            Command::Ask => {
                let ask = match label.unwrap_or("") {
                    "extension" => Ask::Extension,
                    "fill" => Ask::Fill,
                    "vault_open" => Ask::VaultOpen,
                    "vault_create" => Ask::VaultMake,
                    "vault_delete" => Ask::VaultDelete,
                    _ => Ask::Action,
                };
                (ask, request.data.as_deref().map(String::from))
            }
            Command::SetupPin if !has_keys(request.pin.as_deref()) => return refused(NO_KEYS),
            Command::ChangePin if !has_keys(request.new_pin.as_deref()) => return refused(NO_KEYS),
            Command::WipeCode if label == Some("on") => {
                if !has_keys(request.new_pin.as_deref()) {
                    return refused(NO_KEYS);
                }
                (Ask::WipeCode, None)
            }
            Command::PassphraseMode if label != Some("on") => return refused(ALWAYS_ASKS),
            Command::PassphraseMode if !has_keys(request.new_pin.as_deref()) => return refused(NO_KEYS),
            Command::ConfirmMode if label != Some("on") => return refused(ALWAYS_ASKS),
            Command::PasskeySetTouch if label == Some("auto") => return refused(ALWAYS_ASKS),
            // Nothing types codes here, so they are kept in the vault, where
            // the screen finds them.
            Command::SlotList | Command::SlotWrite | Command::SlotDelete | Command::SlotExport | Command::SlotImport => {
                return refused("unknown command");
            }
            _ => (Ask::Action, None),
        };
        let from = match self.via {
            usage::VIA_WIFI | usage::VIA_TAILNET => Who::Wifi(self.paired_as(&self.who.clone()).unwrap_or_default()),
            usage::VIA_BLUETOOTH => Who::Bluetooth(self.paired_as(&self.who.clone()).unwrap_or_default()),
            _ => Who::Cable,
        };
        let about = about.unwrap_or_default().chars().filter(|sign| !sign.is_control()).take(96).collect();
        self.boot_button = Boot { ask, from, about, here: self.boot_button.here };
        match command {
            Command::RsaSign | Command::SshSign if open && !self.permit(id.unwrap_or(0)).await => refused(NOT_CONFIRMED),
            Command::RadioPair if !self.confirm_boot(PATIENCE).await => refused(NOT_CONFIRMED),
            Command::Ask => Some(if self.confirm_boot(PATIENCE).await {
                (true, None, Value::Null)
            } else {
                (false, Some(NOT_CONFIRMED), Value::Null)
            }),
            Command::Card if open => Some(Box::pin(self.on_card(request)).await),
            Command::Tailnet if open => Some(Box::pin(self.tailnet(request)).await),
            Command::Card | Command::Tailnet => refused("the vault is locked"),
            Command::RemoteState => {
                let told = request.data.as_deref().and_then(|data| serde_json::from_str(data).ok());
                // Also locked: the app shows at once what somebody does here.
                let answer = if open {
                    let name = self.paired_as(&self.who.clone());
                    desks::report(self.who, name, told.unwrap_or_default())
                } else {
                    let again = if screen::is_lit() { 1 } else { 4 };
                    // An app that keeps it open stays away from what was
                    // locked here.
                    let by_hand = matches!(screen::why(), Why::Here | Why::Quiet(_));
                    serde_json::json!({ "actions": [], "again": again, "open": false, "byHand": by_hand })
                };
                Some((true, None, answer))
            }
            _ => None,
        }
    }

    /// Whether this computer may use this key now.
    async fn permit(&mut self, id: i64) -> bool {
        self.kept.permits.retain(|permit| permit.until > Instant::now());
        if self.kept.permits.iter().any(|permit| permit.who == self.who && permit.key == id) {
            return true;
        }
        if !self.asks_inside() && self.is_for_inside(id) {
            self.kept.permits.push(Permit { who: self.who, key: id, until: Instant::now() + LONGER });
            return true;
        }
        match self.boot_button.answered(PATIENCE).await {
            Answer::No => false,
            Answer::Yes => true,
            Answer::Longer => {
                self.kept.permits.push(Permit { who: self.who, key: id, until: Instant::now() + LONGER });
                true
            }
        }
    }

    fn asks_inside(&mut self) -> bool {
        self.screen_settings().is_some_and(|settings| settings.ask_inside)
    }

    /// Whether a key is only for servers in the network at home: the app signs
    /// in to those by itself, many times a day.
    fn is_for_inside(&mut self, id: i64) -> bool {
        let Some((_, mut item)) = self.find_id(Some(id), &[KIND_SSH, KIND_KEY]) else {
            return false;
        };
        let public = decoded(&item, "pub");
        wipe_value(&mut item);
        let mut found = false;
        for (place, _) in self.places(&[KIND_FILE]) {
            let Some(mut item) = self.item(place) else {
                continue;
            };
            let server = (said(&item, "app") == "SERVER").then(|| self::server(&item)).flatten();
            wipe_value(&mut item);
            if let Some((host, key)) = server
                && inside::same_key(&key, &public)
            {
                if !inside::inside(&host) {
                    return false;
                }
                found = true;
            }
        }
        found
    }

    /// Who did what locked the vault just now.
    pub(super) fn who_locked(&mut self) -> Why {
        match (self.kept.why.take(), self.via) {
            (Some(why), _) => why,
            (None, usage::VIA_SCREEN) => Why::Here,
            _ => {
                let name = self.paired_as(&self.who.clone()).or_else(|| desks::name(self.who));
                Why::Computer(name.unwrap_or_default())
            }
        }
    }

    /// Nothing of an open vault stays behind when it locks.
    pub(super) fn forget_open(&mut self) {
        self.kept = Kept::default();
    }

    pub fn screen_settings(&mut self) -> Option<Settings> {
        let saved = self.store.as_mut()?.read_blob(&crate::storage::LED_NAMESPACE, &key("screen")).ok()??;
        let settings = Settings::from_bytes(&saved);
        crate::card::set_zone(settings.zone);
        crate::firmware::set_daily(settings.daily);
        Some(settings)
    }

    pub fn save_screen(&mut self, settings: &[u8]) {
        self.kept.permits.clear();
        let now = Settings::from_bytes(settings);
        crate::card::set_zone(now.zone);
        crate::firmware::set_daily(now.daily);
        if let Some(store) = self.store.as_mut() {
            let _ = store.write_blob(&crate::storage::LED_NAMESPACE, &key("screen"), settings);
        }
    }

    /// Whether the board knows a Wi-Fi network, for the pages.
    pub fn note_network(&mut self) {
        let known = self.store.as_mut().and_then(|store| {
            store.read_string(&crate::storage::RADIO_NAMESPACE, &key("ssid")).ok().flatten()
        });
        screen::set_network(known.is_some_and(|name| !name.is_empty()));
    }

    fn tailnet_plan(&mut self) -> crate::tailnet::Plan {
        let kept = self.store.as_mut().and_then(|store| {
            store.read_blob(&crate::storage::RADIO_NAMESPACE, &crate::storage::TAILNET_KEY).ok().flatten()
        });
        kept.map(|kept| crate::tailnet::Plan::read(&Zeroizing::new(kept))).unwrap_or_default()
    }

    fn keep_tailnet(&mut self, plan: crate::tailnet::Plan) -> core::result::Result<(), &'static str> {
        let store = self.store.as_mut().ok_or("storage is not ready")?;
        let saved = store.write_blob(&crate::storage::RADIO_NAMESPACE, &crate::storage::TAILNET_KEY, &Zeroizing::new(plan.write()));
        saved.map_err(|_| "could not save the tailnet settings")?;
        crate::tailnet::follow(plan);
        Ok(())
    }

    /// As the board starts: nothing happens when nobody ever set it up.
    pub fn start_tailnet(&mut self) {
        let plan = self.tailnet_plan();
        if plan.is_set() {
            crate::tailnet::follow(plan);
        }
    }

    /// For the app: "" and "look" tell how it is, "key" makes the key that the
    /// board signs in with, and "set" changes the settings.
    async fn tailnet(&mut self, request: &Request<'_>) -> Outcome {
        let refused = |why| (false, Some(why), Value::Null);
        let what = request.label.as_deref().unwrap_or("");
        let mut plan = self.tailnet_plan();
        if what == "key" || what == "set" {
            plan = plan.with_key();
            if what == "set" {
                let Some(change) = request.data.as_deref().and_then(|data| serde_json::from_str(data).ok()) else {
                    return refused("these tailnet settings are not right");
                };
                // The board goes out through this server from now on, so
                // somebody at the board says yes first.
                if let Some(name) = plan.other_door(&change) {
                    self.boot_button.about = name.chars().filter(|sign| !sign.is_control()).take(40).collect();
                    if !self.confirm_boot(PATIENCE).await {
                        return refused(NOT_CONFIRMED);
                    }
                }
                if let Err(why) = plan.change(change) {
                    return refused(why);
                }
            }
            if let Err(why) = self.keep_tailnet(plan.clone()) {
                return refused(why);
            }
        }
        (true, None, crate::tailnet::tell(&plan, what == "look"))
    }

    /// Before the power goes: nothing is open and nothing is lost.
    pub fn before_sleep(&mut self) {
        self.pw_clear();
        self.vault.lock();
        self.set_led_from_storage();
        if let Some(store) = self.store.as_mut() {
            self.usage.flush(store, true);
        }
    }

    async fn ask_self(&mut self, command: &str, change: impl FnOnce(&mut Request<'_>)) -> Outcome {
        let mut request = Request { command: Some(Cow::Owned(command.into())), ..Default::default() };
        change(&mut request);
        self.dispatch(request).await
    }

    async fn job(&mut self, job: Job) -> Reply {
        match job {
            Job::Setup(pin) => {
                // A new key is made twice, to compare.
                screen::counts(2);
                done(self.ask_self("setup_pin", |r| r.pin = Some(Cow::Owned(pin.to_string()))).await)
            }
            // A backup of a board without a passphrase can be on this one.
            Job::Unlock(_) if self.no_passphrase() => {
                self.auto_unlock().await;
                if self.vault.is_unlocked() { Reply::Done } else { Reply::Failed(Problem::Damaged) }
            }
            Job::Unlock(pin) => {
                let pin = Cow::Owned(pin.to_string());
                done(self.ask_self("unlock", |r| (r.label, r.pin) = (Some(super::TYPED.into()), Some(pin))).await)
            }
            Job::Change { new, .. } if self.no_passphrase() => {
                let new = Cow::Owned(new.to_string());
                done(self.ask_self("passphrase_mode", |r| (r.label, r.new_pin) = (Some("on".into()), Some(new))).await)
            }
            Job::Change { old, new } => {
                screen::counts(self.keys_to_change());
                let (old, new) = (Cow::Owned(old.to_string()), Cow::Owned(new.to_string()));
                done(self.ask_self("change_pin", |r| (r.pin, r.new_pin) = (Some(old), Some(new))).await)
            }
            Job::WipeCode { pin, code } => {
                screen::counts(if code.is_some() { 3 } else { 1 });
                let mode = if code.is_some() { "on" } else { "off" };
                let (pin, code) = (Cow::Owned(pin.to_string()), code.map(|code| Cow::Owned(code.to_string())));
                done(self.ask_self("wipe_code", |r| (r.label, r.pin, r.new_pin) = (Some(mode.into()), Some(pin), code)).await)
            }
            // Somebody used it while this waited for that.
            Job::Lock(Why::Quiet(_)) if screen::in_use() => Reply::Done,
            Job::Lock(why) => {
                self.kept.why = Some(why);
                done(self.ask_self("lock", |_| {}).await)
            }
            Job::List { group, only, find, first, count } => {
                self.list(group, only, find, first, count).unwrap_or_else(|error| Reply::Failed(problem(Some(error))))
            }
            Job::Tags => match self.sides().and_then(|mut sides| logins::tags(&mut sides)) {
                Ok(tags) => Reply::Tags(tags),
                Err(error) => Reply::Failed(problem(Some(error))),
            },
            Job::Open { id, kind } => self.look(id, kind),
            Job::AddStatic { label, text } => {
                let data = Zeroizing::new(STANDARD.encode(text.as_bytes()));
                done(self.create_keyfile(Some(&label), Some(STATIC), Some(&data)).await)
            }
            Job::AddLogin { title, username, password } => {
                self.logins_done(Change::Add { title: &title, username: &username, password: &password, totp: "" })
            }
            Job::SetLogin { id, part, mut text } => {
                let part = match part {
                    Part::Title => logins::Part::Title,
                    Part::Username => logins::Part::Username,
                    Part::Email => logins::Part::Email,
                    Part::Password => logins::Part::Password,
                    Part::Notes => logins::Part::Notes,
                    Part::Tag => logins::Part::Folder,
                    Part::Site => logins::Part::Site,
                    Part::Code => {
                        if !text.is_empty() {
                            let Some(secret) = secret_of_code(&text) else {
                                return Reply::Failed(Problem::NotUsable);
                            };
                            text = secret;
                        }
                        logins::Part::Totp
                    }
                };
                self.logins_done(Change::Set { id: id as u32, part, text: &text })
            }
            Job::ToLogins(id) => self.to_logins(id).await,
            Job::AddCode { label, secret } => match secret_of_code(&secret) {
                Some(secret) => self.logins_done(Change::Add { title: &label, username: "", password: "", totp: &secret }),
                None => Reply::Failed(Problem::NotUsable),
            },
            Job::AddKey { label, sort: KeySort::P256, ssh: true } => done(self.generate_ssh_key(Some(&label)).await),
            Job::AddKey { label, sort, ssh } => {
                let (alg, bits) = match sort {
                    KeySort::Ed25519 => ("ed25519", 0.0),
                    KeySort::P256 => ("p256", 0.0),
                    KeySort::P384 => ("p384", 0.0),
                    KeySort::Rsa2048 => ("rsa", 2048.0),
                    KeySort::Rsa3072 => ("rsa", 3072.0),
                };
                let made = self.rsa_generate(Some(&label), Some(bits), Some(alg)).await;
                match made.2.get("id").and_then(Value::as_i64).filter(|_| made.0 && ssh) {
                    Some(id) => done(self.key_set_ssh(Some(id), Some("on")).await),
                    None => done(made),
                }
            }
            Job::AddKeyfile { label } => {
                let mut bytes = Zeroizing::new([0; 64]);
                crate::entropy::random(&mut *bytes);
                let data = Zeroizing::new(STANDARD.encode(&*bytes));
                done(self.create_keyfile(Some(&label), Some(""), Some(&data)).await)
            }
            Job::Rename { id, kind: Kind::Passkey, label } => {
                let found = self.passkey(id).map(|resident| hex_lower(&resident.credential_id));
                done(self.passkey_rename(found.as_deref(), Some(&label)))
            }
            Job::Rename { id, kind: Kind::Login, label } => {
                self.logins_done(Change::Set { id: id as u32, part: logins::Part::Title, text: &label })
            }
            Job::Rename { id, label, .. } => done(self.rename_object(Some(id), Some(&label)).await),
            Job::Delete(mut items) => {
                // These all in once: every time all of them are written again.
                let ids: Vec<u32> = items.iter().filter(|item| item.1 == Kind::Login).map(|item| item.0 as u32).collect();
                items.retain(|item| item.1 != Kind::Login);
                if !ids.is_empty()
                    && let Err(error) = self.change_logins(Change::Delete { ids: &ids })
                {
                    return Reply::Failed(problem(Some(error)));
                }
                for (id, kind) in items {
                    if let Err(error) = self.remove(id, kind).await {
                        return Reply::Failed(problem(Some(error)));
                    }
                }
                Reply::Done
            }
            Job::Radio { radio, network } => {
                let mut wanted = serde_json::json!({
                    "features": { "wifiMirror": radio == Radio::Wifi, "ble": radio == Radio::Bluetooth }
                });
                if let Some((name, password)) = network {
                    wanted["ssid"] = name.into();
                    wanted["password"] = password.as_str().into();
                }
                let text = Zeroizing::new(wanted.to_string());
                wipe_value(&mut wanted);
                done(self.set_radio(Some(&text)).await)
            }
            Job::Spare(network) => {
                let network = network.map(|(ssid, password)| crate::wifi::Network { ssid, password: password.as_str().into() });
                match self.set_spare(network) {
                    Ok(()) => Reply::Done,
                    Err(error) => Reply::Failed(problem(Some(error))),
                }
            }
            Job::SwitchTailnet(on) => {
                let mut plan = self.tailnet_plan();
                match plan.change(crate::tailnet::Change::switch(on)).and_then(|()| self.keep_tailnet(plan)) {
                    Ok(()) => Reply::Tailnet(crate::tailnet::look()),
                    Err(error) => Reply::Failed(problem(Some(error))),
                }
            }
            Job::Known => {
                let status = self.radio_status();
                Reply::Known { first: said(&status, "ssid").into(), spare: said(&status, "spare").into() }
            }
            Job::Computers => {
                let status = self.radio_status();
                let clients = status.get("clients").and_then(Value::as_array).into_iter().flatten();
                let paired = clients.filter_map(|client| Some((decode_hex8(said(client, "kid"))?, said(client, "label").into())));
                Reply::Computers(desks::computers(paired.collect()))
            }
            Job::Pair { label } => self.pair_with_code(&label),
            Job::Unpair(id) => done(self.unpair_radio(Some(&hex_lower(&id)))),
            Job::About => self.about(),
            Job::SetTime(unix) => done(self.ask_self("set_time", |r| r.time = Some(unix)).await),
            Job::Erase => match crate::settle::request_wipe() {
                Ok(()) => {
                    self.pw_clear();
                    self.vault.lock();
                    self.restart_after_response = true;
                    Reply::Done
                }
                Err(_) => Reply::Failed(Problem::Other),
            },
            Job::Export { items, keep } => self.to_card(items, keep).await,
            Job::Import { file, passphrase } => self.from_card(&file, passphrase).await,
            _ => Reply::Failed(Problem::Other),
        }
    }

    pub(super) fn passkey(&mut self, slot: i64) -> Option<Resident> {
        let slot = usize::try_from(slot).ok().filter(|slot| *slot < 50)?;
        let store = self.store.as_mut()?;
        let mut raw = store.read_blob(&crate::storage::PASSKEY_NAMESPACE, &resident_key(slot)).ok()??;
        let resident = Resident::decode(&raw);
        raw.zeroize();
        resident
    }

    pub(super) async fn remove(&mut self, id: i64, kind: Kind) -> Result<(), &'static str> {
        let outcome = if kind == Kind::Passkey {
            let found = self.passkey(id).map(|resident| resident.credential_id);
            let outcome = self.passkey_delete(found.as_ref().map(|id| hex_lower(id)).as_deref());
            self.note_usage(Command::PasskeyDelete, None, found.filter(|_| outcome.0));
            outcome
        } else {
            let outcome = self.delete_object(Some(id)).await;
            self.note_usage(Command::Delete, Some(id).filter(|_| outcome.0), None);
            outcome
        };
        if outcome.0 { Ok(()) } else { Err(outcome.1.unwrap_or("")) }
    }

    fn list(
        &mut self,
        group: Group,
        only: Only,
        find: String,
        first: usize,
        count: usize,
    ) -> core::result::Result<Reply, &'static str> {
        if !self.vault.is_unlocked() {
            return Err("locked");
        }
        if group == Group::Passkeys {
            let find = find.to_lowercase();
            let all: Vec<Item> = (0..50)
                .filter_map(|slot| {
                    let resident = self.passkey(slot)?;
                    let name = if resident.display_name.is_empty() { &resident.user_name } else { &resident.display_name };
                    let detail = name.clone();
                    Some(Item { id: slot, kind: Kind::Passkey, label: resident.rp_id, detail, code: None })
                })
                .filter(|item| item.label.to_lowercase().contains(&find) || item.detail.to_lowercase().contains(&find))
                .collect();
            let total = all.len();
            return Ok(Reply::Items { rows: all.into_iter().skip(first).take(count).collect(), total, first });
        }
        let revision = (self.vault.revision(), self.store.as_mut().map_or(0, pwstore::revision));
        let known = self.kept.found.take().filter(|found| {
            found.group == group && found.only == only && found.find == find && found.revision == revision
        });
        let found = match known {
            Some(found) => found,
            None => {
                let places = self.search(group, &only, &find.to_lowercase());
                let logins = if group == Group::Logins {
                    let only = match &only {
                        Only::All => logins::Only::All,
                        Only::Codes => logins::Only::Codes,
                        Only::Tag(tag) => logins::Only::Tag(tag),
                    };
                    logins::find(&mut self.sides()?, &find, only)?
                } else {
                    Vec::new()
                };
                Found { group, only, find, revision, places, logins }
            }
        };
        let codes = found.only == Only::Codes;
        let page: Vec<usize> = found.places.iter().skip(first).take(count).copied().collect();
        let mut rows: Vec<Item> = page.into_iter().filter_map(|place| self.row(place, codes)).collect();
        let before = first.saturating_sub(found.places.len());
        let page: Vec<u32> = found.logins.iter().skip(before).take(count - rows.len().min(count)).copied().collect();
        if !page.is_empty() {
            for row in logins::rows(&mut self.sides()?, &page, codes)? {
                let code = row.code.and_then(|code| code_now(&code.secret, code.algorithm, code.digits, code.period));
                let code = code.map(|(digits, left, _)| (digits, left));
                rows.push(Item { id: row.id.into(), kind: Kind::Login, label: row.title, detail: row.name, code });
            }
        }
        let total = found.places.len() + found.logins.len();
        self.kept.found = Some(found);
        Ok(Reply::Items { rows, total, first })
    }

    /// The items of the vault that belong to a group, with this in their name.
    fn search(&mut self, group: Group, only: &Only, find: &str) -> Vec<usize> {
        let kinds: &[u8] = match group {
            Group::Logins if matches!(only, Only::Tag(_)) => &[],
            Group::Logins => &[KIND_TOTP],
            Group::Ssh => &[KIND_SSH, KIND_KEY],
            Group::Keys => &[KIND_KEY],
            _ => &[KIND_FILE],
        };
        let mut places: Vec<usize> = self.places(kinds).into_iter().map(|(place, _)| place).collect();
        if find.is_empty() && matches!(group, Group::Logins | Group::Keys) {
            return places;
        }
        let ssh: Vec<usize> = self.places(&[KIND_SSH]).into_iter().map(|(place, _)| place).collect();
        places.retain(|place| {
            // What cannot be read is still shown, with the keyfiles.
            let Some(mut item) = self.item(*place) else {
                return group == Group::Files && find.is_empty();
            };
            let app = said(&item, "app");
            let belongs = match group {
                Group::Static => app == STATIC,
                Group::Files => app != STATIC && !HIDDEN.contains(&app),
                Group::Ssh => ssh.contains(place) || item.get("ssh").and_then(Value::as_bool) == Some(true),
                _ => true,
            };
            let matches = belongs && said(&item, "label").to_lowercase().contains(find);
            wipe_value(&mut item);
            matches
        });
        places
    }

    fn row(&mut self, place: usize, codes: bool) -> Option<Item> {
        let (id, kind) = self.vault.items().nth(place)?;
        let mut item = self.item(place).unwrap_or_else(|| serde_json::json!({ "label": "(damaged)" }));
        let mut code = None;
        let (kind, detail) = match kind {
            KIND_TOTP => {
                if codes && let Reply::Code { digits, left, .. } = self::code(&decoded(&item, "data")) {
                    code = Some((digits, left));
                }
                (Kind::Code, String::new())
            }
            KIND_SSH => (Kind::Ssh, "P-256".into()),
            KIND_KEY => (Kind::Key, key_sort(&item)),
            _ if said(&item, "app") == STATIC => (Kind::Static, String::new()),
            _ => (Kind::File, String::new()),
        };
        let label = said(&item, "label").into();
        wipe_value(&mut item);
        Some(Item { id: id.into(), kind, label, detail, code })
    }

    /// The servers that the app keeps in this vault, for when no computer
    /// tells of them.
    fn servers(&mut self) -> Vec<Remote> {
        #[derive(Default, serde::Deserialize)]
        #[serde(default)]
        struct Server {
            id: String,
            host: String,
            port: u32,
            user: String,
        }
        if !self.vault.is_unlocked() {
            return Vec::new();
        }
        let revision = self.vault.revision();
        if let Some((_, known)) = self.kept.servers.as_ref().filter(|known| known.0 == revision) {
            return known.clone();
        }
        let mut rows = Vec::new();
        for (place, _) in self.places(&[KIND_FILE]) {
            let Some(mut item) = self.item(place) else { continue };
            if said(&item, "app") == "SERVER"
                && let Ok(server) = serde_json::from_slice::<Server>(&decoded(&item, "data"))
            {
                let port = if matches!(server.port, 0 | 22) { String::new() } else { format!(":{}", server.port) };
                rows.push(Remote {
                    sort: Sort::Server,
                    computer: String::new(),
                    id: server.id,
                    others: Vec::new(),
                    name: said(&item, "label").into(),
                    at: format!("{}@{}{port}", server.user, server.host),
                    state: State::Unknown,
                    busy: None,
                    time: 0,
                    note: String::new(),
                    why: String::new(),
                });
            }
            wipe_value(&mut item);
        }
        self.kept.servers = Some((revision, rows.clone()));
        rows
    }

    /// The keys that files are encrypted with, here and in the app. With
    /// `make` there is always one.
    async fn file_keys(&mut self, make: bool) -> core::result::Result<crate::card::Keys, Problem> {
        if !self.vault.is_unlocked() {
            return Err(Problem::Other);
        }
        let mut keys = crate::card::Keys::new();
        for (place, _) in self.places(&[KIND_FILE]) {
            let Some(mut item) = self.item(place) else { continue };
            let key = if said(&item, "app") == FILE_APP { decoded(&item, "data") } else { Default::default() };
            wipe_value(&mut item);
            if key.len() == 32 {
                keys.push(key);
            }
        }
        if keys.is_empty() && make {
            let mut key = Zeroizing::new(alloc::vec![0u8; 32]);
            crate::entropy::random(&mut key);
            let text = Zeroizing::new(STANDARD.encode(&*key));
            let made = self.create_keyfile(Some("Encrypted files"), Some(FILE_APP), Some(&text)).await;
            if !made.0 {
                return Err(problem(made.1));
            }
            keys.push(key);
        }
        Ok(keys)
    }

    fn sides(&mut self) -> core::result::Result<pwstore::Sides<'_, T, DeviceRng>, &'static str> {
        if !self.vault.is_unlocked() {
            return Err("locked");
        }
        let store = self.store.as_mut().ok_or("storage is not ready")?;
        Ok(pwstore::Sides { store, vault: &self.vault, rng: &mut self.rng })
    }

    /// Writes the passwords again with this change, next to what is there.
    fn change_logins(&mut self, change: Change<'_>) -> core::result::Result<(), &'static str> {
        let now = usage::now().unwrap_or(0);
        self.write_logins(|sides, most| logins::change(sides, change, now, most).map(Some))
    }

    /// `write` gives how large it is, or nothing when all of it can stay.
    pub(super) fn write_logins(
        &mut self,
        write: impl FnOnce(&mut dyn logins::Pieces, usize) -> core::result::Result<Option<usize>, &'static str>,
    ) -> core::result::Result<(), &'static str> {
        // What a computer is writing goes to the same place, and does not know
        // of this change: it has to begin again.
        self.pw_clear();
        let mut sides = self.sides()?;
        let target = 1 - pwstore::parity(sides.store);
        pwstore::begin(sides.store, target);
        let room = sides.store.room_bytes();
        let most = pwstore::max_bytes().min(room - room / 16);
        let written = write(&mut sides, most).and_then(|total| match total {
            Some(total) => pwstore::commit(sides.store, target, total.div_ceil(pwstore::CHUNK), total).map(drop),
            None => Ok(()),
        });
        if written.is_err() && pwstore::parity(sides.store) != target {
            pwstore::begin(sides.store, target);
        }
        written
    }

    fn logins_done(&mut self, change: Change<'_>) -> Reply {
        match self.change_logins(change) {
            Ok(()) => Reply::Done,
            Err(error) => Reply::Failed(problem(Some(error))),
        }
    }

    /// First it is a password, and only then the static key goes.
    async fn to_logins(&mut self, id: i64) -> Reply {
        let Some((_, mut item)) = self.find_id(Some(id), &[KIND_FILE]) else {
            return Reply::Failed(Problem::Damaged);
        };
        let title = String::from(said(&item, "label"));
        let known = said(&item, "app") == STATIC;
        let text = plain(&decoded(&item, "data"));
        wipe_value(&mut item);
        let Reply::Text(password) = text else {
            return text;
        };
        if !known {
            return Reply::Failed(Problem::NotUsable);
        }
        let made = self.logins_done(Change::Add { title: &title, username: "", password: &password, totp: "" });
        if !matches!(made, Reply::Done) {
            return made;
        }
        match self.remove(id, Kind::Static).await {
            Ok(()) => Reply::Done,
            Err(error) => Reply::Failed(problem(Some(error))),
        }
    }

    fn login(&mut self, id: i64) -> core::result::Result<Reply, &'static str> {
        let opened = logins::open(&mut self.sides()?, id as u32)?;
        let code = opened.code.as_ref();
        let needs_time = code.is_some() && usage::now().is_none();
        let code = code.and_then(|code| code_now(&code.secret, code.algorithm, code.digits, code.period));
        Ok(Reply::Login(Login {
            username: opened.username,
            email: opened.email,
            password: opened.password,
            sites: opened.sites,
            tag: opened.tag,
            notes: opened.notes,
            code,
            needs_time,
            fields: opened.fields,
        }))
    }

    /// What is in an item.
    fn look(&mut self, id: i64, kind: Kind) -> Reply {
        let kinds: &[u8] = match kind {
            Kind::Login => return self.login(id).unwrap_or_else(|error| Reply::Failed(problem(Some(error)))),
            Kind::Static | Kind::File => &[KIND_FILE],
            Kind::Code => &[KIND_TOTP],
            Kind::Ssh => &[KIND_SSH],
            Kind::Key => &[KIND_KEY],
            Kind::Passkey => &[],
        };
        let Some((_, mut item)) = self.find_id(Some(id), kinds) else {
            return Reply::Failed(Problem::Damaged);
        };
        let reply = match kind {
            // The others are no text, or are not to be seen.
            Kind::Static if said(&item, "app") == STATIC => plain(&decoded(&item, "data")),
            Kind::Code => code(&decoded(&item, "data")),
            Kind::Static | Kind::File => Reply::Failed(Problem::NotText),
            Kind::Ssh => Reply::Public(format!("ecdsa-sha2-nistp256\n{}", fingerprint(&ssh_blob(&decoded(&item, "pub"))))),
            _ => Reply::Public(format!("{}\n{}", key_sort(&item), fingerprint(&decoded(&item, "pub")))),
        };
        wipe_value(&mut item);
        if matches!(reply, Reply::Text(_) | Reply::Code { .. }) {
            self.note_usage(Command::Read, Some(id), None);
        }
        reply
    }

    /// A code for a computer without a cable. Both sides make the same key of
    /// it, so nothing secret goes through the air.
    fn pair_with_code(&mut self, label: &str) -> Reply {
        const SIGNS: &[u8; 32] = b"ABCDEFGHJKMNPQRSTVWXYZ0123456789";
        let Some(store) = self.store.as_mut() else {
            return Reply::Failed(Problem::Other);
        };
        let free = (0..8).map(radio_client_key).find(|slot| {
            !matches!(store.read_blob(&crate::storage::RADIO_NAMESPACE, slot), Ok(Some(blob)) if blob.len() == 72)
        });
        let Some(slot) = free else {
            return Reply::Failed(Problem::Full);
        };
        let mut random = Zeroizing::new([0; 20]);
        self.rng.fill_random(&mut *random);
        let code: Secret = Zeroizing::new(random.iter().map(|byte| char::from(SIGNS[usize::from(byte % 32)])).collect());
        let mut client = Zeroizing::new([0u8; 72]);
        let made = Hkdf::<Sha256>::new(Some(b"espcrypt pairing code"), code.as_bytes())
            .expand(device_identifier().as_bytes(), &mut client[..40]);
        let mut end = label.len().min(31);
        while !label.is_char_boundary(end) {
            end -= 1;
        }
        client[40..40 + end].copy_from_slice(&label.as_bytes()[..end]);
        if made.is_err() || store.write_blob(&crate::storage::RADIO_NAMESPACE, &slot, &client[..]).is_err() {
            return Reply::Failed(Problem::Full);
        }
        Reply::PairCode(code)
    }

    fn about(&mut self) -> Reply {
        let status = self.radio_status();
        let (used, _, total) = self.store.as_mut().and_then(|store| store.entry_counts()).unwrap_or_default();
        Reply::About(About {
            version: crate::ESP_APP_DESC.version().into(),
            serial: device_identifier(),
            address: said(&status, "ip").into(),
            network: match (crate::wifi::active(), crate::wifi::on_spare()) {
                (false, _) => String::new(),
                (true, spare) => said(&status, if spare { "spare" } else { "ssid" }).into(),
            },
            items: self.vault.count(),
            used: used as usize * 32,
            total: total as usize * 32,
            memory: esp_alloc::HEAP.free(),
        })
    }
}

fn key_sort(item: &Value) -> String {
    let alg = match said(item, "alg") {
        "ed25519" => return "Ed25519".into(),
        "p256" => return "P-256".into(),
        "p384" => return "P-384".into(),
        _ => "RSA",
    };
    match item.get("bits").and_then(Value::as_u64) {
        Some(bits) => format!("{alg} {bits}"),
        None => alg.into(),
    }
}

/// Text for the screen, when it is text.
pub fn plain(bytes: &[u8]) -> Reply {
    match core::str::from_utf8(bytes) {
        Ok(text) if !text.chars().any(|sign| sign.is_control() && !sign.is_whitespace()) => {
            Reply::Text(Zeroizing::new(text.into()))
        }
        _ => Reply::Failed(Problem::NotText),
    }
}

/// The secret of a code as somebody typed it, as the app keeps it.
fn secret_of_code(typed: &str) -> Option<Zeroizing<String>> {
    let clean: Zeroizing<String> =
        Zeroizing::new(typed.chars().filter(|sign| !matches!(sign, ' ' | '-' | '=')).collect::<String>().to_uppercase());
    let raw = Zeroizing::new(crate::totp::base32_decode(&clean)?);
    (raw.len() >= 5).then_some(clean)
}

/// The code of now in two halves, for how many seconds, and of how many.
/// None when the board does not know the time.
fn code_now(secret: &str, algorithm: &str, digits: u32, period: u64) -> Option<(Secret, u8, u8)> {
    let now = usage::now()?;
    let secret = Zeroizing::new(crate::totp::base32_decode(secret)?);
    let period = period.clamp(1, 240);
    let mut digits = crate::totp::code(&secret, algorithm, digits, period, now)?;
    let mut shown = Zeroizing::new(String::with_capacity(12));
    for (at, digit) in digits.iter().enumerate() {
        if at > 0 && at == digits.len() / 2 {
            shown.push(' ');
        }
        shown.push((*digit).into());
    }
    digits.as_mut_slice().zeroize();
    Some((shown, (period - now % period) as u8, period as u8))
}

/// The code of now, or the password that the app keeps in the same way.
fn code(record: &[u8]) -> Reply {
    let Ok(mut record) = serde_json::from_slice::<Value>(record) else {
        return Reply::Failed(Problem::Damaged);
    };
    let number = |name: &str, usual: u64| record.get(name).and_then(Value::as_u64).unwrap_or(usual);
    let reply = if said(&record, "kind") == "password" {
        Reply::Text(Zeroizing::new(said(&record, "password").into()))
    } else if usage::now().is_some() {
        let algorithm = Some(said(&record, "algorithm")).filter(|name| !name.is_empty()).unwrap_or("SHA1");
        match code_now(said(&record, "secret"), algorithm, number("digits", 6) as u32, number("period", 30)) {
            Some((digits, left, period)) => Reply::Code { digits, left, period },
            None => Reply::Failed(Problem::NotUsable),
        }
    } else {
        Reply::Failed(Problem::NoTime)
    };
    wipe_value(&mut record);
    reply
}

async fn networks() -> Reply {
    let Some(mut found) = crate::wifi::look_around().await else {
        return Reply::Failed(Problem::Other);
    };
    found.sort_by_key(|point| -i32::from(point.signal_strength));
    let mut rows: Vec<Network> = Vec::new();
    for point in found {
        if point.ssid.is_empty() || rows.iter().any(|row| row.name == point.ssid) {
            continue;
        }
        let bars = match point.signal_strength {
            -55.. => 4,
            -67..-55 => 3,
            -78..-67 => 2,
            _ => 1,
        };
        let open = matches!(point.auth_method, None | Some(esp_wifi::wifi::AuthMethod::None));
        rows.push(Network { name: point.ssid, bars, open });
    }
    Reply::Networks(rows)
}

fn asked(there: bool) -> Reply {
    if there { Reply::Done } else { Reply::Failed(Problem::Other) }
}

/// The work of a page. The vault is only held for what needs it.
pub async fn do_job(shared: &'static Shared, job: Job) -> Reply {
    match job {
        Job::Networks => networks().await,
        Job::Listen(band, look) => crate::sniff::listen(band, look),
        Job::Scan(watch) => crate::sniff::scan(watch),
        Job::Spectrum(band, part) => crate::sniff::spectrum(band, part),
        Job::Pause => {
            crate::sniff::make_room();
            Reply::Done
        }
        Job::Hush => {
            crate::sniff::end();
            Reply::Done
        }
        Job::Look(sort) => {
            let mut reply = desks::look(sort);
            if let Reply::Remotes { rows, .. } = &mut reply
                && sort == Sort::Server
            {
                let mut own = lock_shared(shared).await.servers();
                own.retain(|own| !rows.iter().any(|row| row.id == own.id || row.name == own.name));
                rows.append(&mut own);
                rows.sort_by_cached_key(|row| (row.name.to_lowercase(), row.computer.clone()));
            }
            reply
        }
        Job::Wish { sort, computer, id, wish } => asked(desks::wish(sort, &computer, &id, wish)),
        Job::Update(update) => {
            crate::firmware::want(update);
            Reply::Done
        }
        Job::FirmwareFiles => match Box::pin(crate::firmware::files()).await {
            Ok(files) => Reply::FirmwareFiles(files),
            Err(problem) => Reply::Failed(problem),
        },
        Job::Tailnet => Reply::Tailnet(crate::tailnet::look()),
        Job::HelpTailnet => match desks::help() {
            Some(helper) => Reply::Tailnet(espcrypt_touch::board::Tailnet { helper, ..crate::tailnet::look() }),
            None => Reply::Failed(Problem::NoComputer),
        },
        Job::CloseVaults => {
            desks::close_all();
            Reply::Done
        }
        Job::MakeVault { spot, name, megabytes } => asked(desks::make(&spot, &name, megabytes)),
        job @ (Job::Files { .. }
        | Job::Carry { .. }
        | Job::DeleteFiles(_)
        | Job::MakeFolder(_)
        | Job::RenameFile { .. }
        | Job::ReadFile(_)
        | Job::Photo { .. }
        | Job::Seal(_)
        | Job::Unseal(_)
        | Job::HasCard
        | Job::Space
        | Job::Format) => {
            let mut keys = crate::card::Keys::new();
            if let Some(make) = crate::card::needs(&job) {
                match lock_shared(shared).await.file_keys(make).await {
                    Ok(found) => keys = found,
                    Err(problem) => return Reply::Failed(problem),
                }
            }
            Box::pin(crate::card::job(job, keys)).await
        }
        job => {
            let mut commands = lock_shared(shared).await;
            commands.via = usage::VIA_SCREEN;
            commands.who = crate::presence::SCREEN;
            commands.boot_button.here = true;
            let now = Instant::now().as_secs();
            commands.presence.heard(crate::presence::SCREEN, Command::Read, false, now);
            let reply = Box::pin(commands.job(job)).await;
            commands.boot_button.here = false;
            commands.settle().await;
            reply
        }
    }
}

impl<T: esp_nvs::platform::Platform> DeviceCommands<T> {
    /// After every job: what was used is saved, the pages know how the vault
    /// is, and the board restarts when that was asked.
    pub(super) async fn settle(&mut self) {
        if let Some(store) = self.store.as_mut() {
            self.usage.flush(store, false);
        }
        self.set_led_from_storage();
        self.note_network();
        if core::mem::take(&mut self.restart_after_response) {
            self.before_sleep();
            screen::leaves(Going::Restart);
            Timer::after_millis(500).await;
            esp_hal::system::software_reset();
        }
    }
}
