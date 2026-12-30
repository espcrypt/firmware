//! What the pages need of the board. The firmware does it with the vault, and
//! a trial on a computer with a made-up one.

use alloc::{string::String, vec::Vec};
use zeroize::Zeroizing;

use crate::pen::Calibration;

/// Text that leaves no copy behind in memory.
pub type Secret = Zeroizing<String>;

pub trait Board {
    fn status(&self) -> Status;
    /// Starts work; there is only one at a time.
    fn start(&mut self, job: Job);
    /// Other work waits: what only fills a page can stop now.
    fn hurry(&mut self);
    /// The result of that work, once.
    fn reply(&mut self) -> Option<Reply>;
    fn answer(&mut self, question: u32, answer: Answer);
    fn save(&mut self, settings: &Settings);
    fn random(&mut self, out: &mut [u8]);
    /// Locks the vault and goes into deep sleep.
    fn turn_off(&mut self);
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Lock {
    /// Nobody has chosen a passphrase yet.
    New,
    #[default]
    Closed,
    Open,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Radio {
    #[default]
    Off,
    Wifi,
    Bluetooth,
}

#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Status {
    pub lock: Lock,
    /// How far the work on the passphrase is, of 100.
    pub progress: Option<u8>,
    /// Seconds to wait after a wrong passphrase, before the next is tried.
    pub wait: u8,
    /// None: there is no battery.
    pub battery: Option<Battery>,
    pub radio: Radio,
    /// On the network, or with a computer that is connected.
    pub linked: bool,
    /// Seconds since 1970, when known.
    pub time: Option<u64>,
    /// The board knows a Wi-Fi network.
    pub network: bool,
    /// A computer asked something in the last minute: the board stays on.
    pub talking: bool,
    /// A computer used the vault in the last minute: it stays open.
    pub working: bool,
    pub question: Option<Question>,
    pub going: Going,
}

/// The board is about to restart.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Going {
    #[default]
    No,
    Restart,
    /// Into the program that writes new firmware. That has no pages: what is
    /// on the screen then stays there until it is done.
    Update,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Battery {
    pub percent: u8,
    pub millivolts: u16,
    pub charge: Charge,
    /// There is power on the cable: it charges, or it is full.
    pub cable: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Charge {
    Fine,
    Low,
    /// The board turns itself off.
    Empty,
}

/// Something a computer asks for, that needs somebody at the board.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Question {
    pub id: u32,
    pub ask: Ask,
    pub from: From,
    /// The key, the website or the thing it is about.
    pub about: String,
    /// Seconds that are left to answer.
    pub left: u16,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Ask {
    /// Log in with an SSH key, or sign something with one.
    Sign,
    PasskeyMake,
    PasskeyUse,
    /// A key that leaves the board.
    Export,
    /// A step that cannot be undone or that makes the board less safe.
    Danger,
    /// Another computer may use the board without a cable.
    Pair,
    /// The extension of a browser wants to use the board.
    Extension,
    /// It fills in a password on a website.
    Fill,
    VaultOpen,
    VaultMake,
    VaultDelete,
    /// New firmware comes in without a cable.
    Update,
    /// Something else that a computer wants to do.
    Action,
    PasskeysErase,
    EraseAll,
}

impl Ask {
    /// These need a button that is held down.
    pub fn hold(self) -> bool {
        matches!(self, Ask::PasskeysErase | Ask::EraseAll)
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum From {
    Cable,
    Wifi(String),
    Bluetooth(String),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Answer {
    No,
    Yes,
    /// Yes, and also for the same question of the same computer in the next
    /// quarter of an hour.
    Longer,
}

/// The items are shown in these groups.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Group {
    Logins,
    Codes,
    Passkeys,
    Keys,
    Static,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    /// A website or a program with a password.
    Login,
    Code,
    Passkey,
    Ssh,
    /// A key for signing or for certificates.
    Key,
    /// The keyfile of a vault.
    File,
    /// A secret text without anything around it, such as an API key.
    Static,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Item {
    pub id: i64,
    pub kind: Kind,
    pub label: String,
    /// Who signs in, or the sort of key.
    pub detail: String,
}

/// What is in a login.
#[derive(Default)]
pub struct Login {
    pub username: String,
    pub password: Secret,
    pub site: String,
    pub notes: Secret,
    /// The code of now, how many seconds are left and how many it lasts.
    pub code: Option<(Secret, u8, u8)>,
}

/// The texts of a login that can be changed here.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Part {
    Title,
    Username,
    Password,
    Notes,
}

pub enum Job {
    Setup(Secret),
    Unlock(Secret),
    Change { old: Secret, new: Secret },
    Lock,
    /// The items of a group with this in their name, `count` from `first` on.
    List { group: Group, find: String, first: usize, count: usize },
    Open { id: i64, kind: Kind },
    AddLogin { title: String, username: String, password: Secret },
    SetLogin { id: i64, part: Part, text: Secret },
    AddStatic { label: String, text: Secret },
    /// A static key becomes the password of a login with the same name.
    ToLogins(i64),
    AddCode { label: String, secret: Secret },
    AddSsh { label: String },
    Rename { id: i64, kind: Kind, label: String },
    Delete(Vec<(i64, Kind)>),
    Networks,
    /// With a network and its password when that changes.
    Radio { radio: Radio, network: Option<(String, Secret)> },
    Computers,
    Pair { label: String },
    Unpair([u8; 8]),
    About,
    SetTime(u64),
    Erase,
    /// What the computers that use this board have.
    Look(Sort),
    /// Asks the computer of it to do this.
    Wish { sort: Sort, computer: String, id: String, wish: Wish },
    CloseVaults,
    MakeVault { computer: String, name: String, megabytes: u32 },
    /// What is in a folder of the memory card, `count` from `first` on.
    /// Places on the card start with a /.
    Files { folder: String, first: usize, count: usize },
    /// Copies, or moves when `keep` is false.
    Carry { files: Vec<String>, to: String, keep: bool },
    DeleteFiles(Vec<String>),
    MakeFolder(String),
    RenameFile { file: String, name: String },
    ReadFile(String),
    /// Items go to the card in an encrypted file; without `keep` they leave
    /// the vault. No items means all there are.
    Export { items: Vec<(i64, Kind)>, keep: bool },
    /// Such a file, or another small one, goes into the vault. The passphrase
    /// is for a file of another board.
    Import { file: String, passphrase: Option<Secret> },
    /// How much there is on the card.
    Space,
    Format,
    /// Start or change the listening tools (see crate sniff).
    Listen(Band),
    /// The devices heard now.
    Heard,
    /// Stop listening.
    Hush,
}

pub enum Reply {
    Done,
    Failed(Problem),
    /// Because of `hurry`.
    Stopped,
    Login(Login),
    /// `total` counts all of the group that match.
    Items { rows: Vec<Item>, total: usize },
    Text(Secret),
    /// What a key says about itself: no secrets.
    Public(String),
    /// The code of now, how many seconds are left and how many it lasts.
    Code { digits: Secret, left: u8, period: u8 },
    Networks(Vec<Network>),
    Computers(Vec<Computer>),
    PairCode(Secret),
    About(About),
    /// What the computers have. `able` are those that can make a vault, and
    /// `heard` says whether there is any computer that tells about this.
    Remotes { rows: Vec<Remote>, able: Vec<String>, heard: bool },
    Files { rows: Vec<File>, total: usize },
    /// In megabytes.
    Space { free: u32, total: u32 },
    /// What the listening tools heard: the devices, how many attack frames in
    /// all, and whether the radio is actually listening (it needs wireless
    /// off).
    Heard { devices: Vec<Device>, attacks: u32, listening: bool },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Problem {
    WrongPassphrase,
    /// The file needs the passphrase of another board.
    OtherPassphrase,
    /// No place for more items, or no storage left.
    Full,
    Memory,
    /// Another item has this name, or the secret of a code is not one.
    NotUsable,
    NoTime,
    /// The item is binary, so there is no text to show.
    NotText,
    NoNetwork,
    Damaged,
    NoCard,
    /// There is a card, with something on it that is not FAT.
    OtherCard,
    /// Something with this name is there already.
    Exists,
    TooLarge,
    Other,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Network {
    pub name: String,
    /// 1 to 4.
    pub bars: u8,
    pub open: bool,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Computer {
    pub id: [u8; 8],
    pub label: String,
}

/// The sorts of things on a computer that the board can work with.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Sort {
    Vault,
    Machine,
    Server,
}

/// What the listening tools watch.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Band {
    /// Every Wi-Fi device in the air.
    Wifi,
    /// Only ESP-NOW and other mesh-style frames.
    Mesh,
}

/// What a device looks like on the air, for the listening tools.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Device {
    pub mac: [u8; 6],
    /// True for an access point, false for something that talks to one.
    pub access: bool,
    pub mesh: bool,
    /// How strong it came in last, in dBm.
    pub rssi: i8,
    /// Smoothed, from 0 (weak) to 100 (very close), for a bar.
    pub bar: u8,
    pub channel: u8,
    pub packets: u32,
    pub attacks: u32,
}

/// Something on a computer that uses this board.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Remote {
    pub sort: Sort,
    pub computer: String,
    pub id: String,
    pub name: String,
    /// The server it is on, or what the computer says about it.
    pub at: String,
    pub state: State,
    /// What the computer is doing with it now.
    pub busy: Option<Wish>,
    /// Why the last thing did not work, as the computer says it.
    pub why: String,
}

/// Open, on or there; what that is called depends on its sort.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum State {
    #[default]
    Unknown,
    Off,
    On,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Wish {
    /// Opens a vault or starts a machine.
    Open,
    Close,
    Delete,
    /// Looks whether a server is there.
    Check,
}

/// Something on the memory card.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct File {
    pub name: String,
    pub folder: bool,
    pub bytes: u32,
}

#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct About {
    pub version: String,
    pub serial: String,
    pub address: String,
    pub network: String,
    pub items: usize,
    pub used: usize,
    pub total: usize,
    pub memory: usize,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Settings {
    pub language: Language,
    /// 1 to 10.
    pub light: u8,
    /// In seconds; the others in minutes. 0 is never.
    pub dark_after: u16,
    pub lock_after: u16,
    pub off_after: u16,
    /// Which way round the colours, black and white, and the picture are:
    /// `panel` below.
    pub panel: u8,
    /// The picture is on its side.
    pub wide: bool,
    /// Dark letters on a light screen.
    pub day: bool,
    /// Also ask before a key signs in to a server in the network at home.
    pub ask_inside: bool,
    /// Only while somebody types letters, so the keys are wider.
    pub wide_keys: bool,
    /// Quarters of an hour from UTC.
    pub zone: i8,
    pub calibration: Calibration,
}

/// Bits of `Settings::panel`.
pub mod panel {
    /// Blue comes before red.
    pub const BGR: u8 = 1;
    /// White is sent as black.
    pub const INVERT: u8 = 2;
    pub const MIRROR: u8 = 4;
    /// Upside down.
    pub const TURNED: u8 = 8;
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            language: Language::English,
            light: 8,
            dark_after: 30,
            lock_after: 5,
            off_after: 10,
            panel: panel::BGR | panel::TURNED,
            wide: false,
            day: false,
            ask_inside: false,
            wide_keys: false,
            zone: 4,
            calibration: Calibration::default(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Language {
    English,
    Dutch,
    German,
    French,
}

pub const LANGUAGES: [(Language, &str); 4] = [
    (Language::English, "English"),
    (Language::Dutch, "Nederlands"),
    (Language::German, "Deutsch"),
    (Language::French, "Français"),
];

const SETTINGS_BYTES: usize = 11;

impl Settings {
    /// For the storage of the board.
    pub fn to_bytes(&self) -> Vec<u8> {
        let [dark, lock, off] = [self.dark_after, self.lock_after, self.off_after].map(u16::to_le_bytes);
        let switches = u8::from(self.wide_keys) | u8::from(self.wide) << 1 | u8::from(self.day) << 2 | u8::from(self.ask_inside) << 3;
        let mut out = Vec::from([self.language as u8, self.light, dark[0], dark[1], lock[0], lock[1], off[0], off[1]]);
        out.extend([self.panel, switches, self.zone as u8]);
        out.extend(self.calibration.to_bytes());
        out
    }

    /// What cannot be right becomes what a new board has.
    pub fn from_bytes(b: &[u8]) -> Settings {
        let new = Settings::default();
        let Some((s, rest)) = b.split_first_chunk::<SETTINGS_BYTES>() else {
            return new;
        };
        let two = |at: usize| u16::from_le_bytes([s[at], s[at + 1]]);
        Settings {
            language: LANGUAGES.get(usize::from(s[0])).map_or(new.language, |l| l.0),
            light: s[1].clamp(1, 10),
            dark_after: two(2),
            lock_after: two(4),
            off_after: two(6),
            panel: s[8] & 15,
            wide: s[9] & 2 != 0,
            day: s[9] & 4 != 0,
            ask_inside: s[9] & 8 != 0,
            wide_keys: s[9] & 1 != 0,
            zone: (s[10] as i8).clamp(-48, 56),
            calibration: Calibration::from_bytes(rest).unwrap_or_default(),
        }
    }
}
