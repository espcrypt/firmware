//! What the pages need of the board. The firmware does it with the vault, and
//! a trial on a computer with a made-up one.

use alloc::{string::String, vec::Vec};
use core::fmt;
use zeroize::Zeroizing;

use crate::{pen::Calibration, text::Text};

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

/// Why the board is locked, for the page that says so.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub enum Why {
    /// It was turned on.
    #[default]
    On,
    /// Nobody used it for so many minutes.
    Quiet(u16),
    /// Somebody did that on its screen.
    Here,
    /// A computer, or nothing for the one on the cable without a name.
    Computer(String),
    /// It started again: with other firmware, after a crash, or because a
    /// setting needs that.
    Updated,
    Crashed,
    Again,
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
    pub why: Why,
    /// There is a code that has the board erase itself. Only known while the
    /// vault is open.
    pub wipes: bool,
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
    /// Somebody at a computer used the vault just now, which counts as a touch.
    pub working: bool,
    pub question: Option<Question>,
    pub going: Going,
    /// How much of new firmware is here, of 100, while a computer sends it.
    pub update: Option<u8>,
    /// The last that a computer began with.
    pub doing: Option<Doing>,
    pub firmware: Firmware,
}

/// A version of the firmware, such as 0.1.90.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Default)]
pub struct Version(pub [u16; 3]);

impl Version {
    /// With or without a v in front, and whatever comes after it.
    pub fn read(text: &str) -> Option<Version> {
        let mut parts = text.trim_start_matches('v').splitn(3, '.').map(|part| {
            let end = part.find(|sign: char| !sign.is_ascii_digit()).unwrap_or(part.len());
            part[..end].parse().ok()
        });
        Some(Version([parts.next()??, parts.next()??, parts.next()??]))
    }
}

impl fmt::Display for Version {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [first, second, third] = self.0;
        write!(out, "{first}.{second}.{third}")
    }
}

/// How it goes with new firmware that the board gets for itself.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Firmware {
    /// What runs now.
    pub own: Version,
    /// The newest there is, as it was when the board last looked, and how
    /// many bytes that is.
    pub newest: Option<(Version, u32)>,
    pub step: Step,
    /// Why the last thing that somebody asked did not work.
    pub wrong: Option<Problem>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Step {
    #[default]
    Rest,
    /// For a newer version.
    Looks,
    /// It comes in, so much of 100.
    Fetches(u8),
    /// The signature, and whether it is for this board.
    Checks(u8),
    /// It goes into the storage of the board.
    Installs(u8),
}

/// What somebody wants with new firmware. That goes on beside other work, and
/// `Status` says how it goes.
pub enum Update {
    Look,
    /// To the memory card, on from where it was.
    Fetch,
    /// Onto the board without a card.
    Direct,
    /// Is this file good?
    Check(String),
    Install(String),
    Stop,
}

/// Firmware on the memory card.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct FirmwareFile {
    pub name: String,
    /// None: it is not for this board.
    pub version: Option<Version>,
    pub bytes: u32,
    /// Not all of it is here yet.
    pub part: bool,
}

/// What a computer is doing with something it has. That can take minutes, so
/// the pages say how it goes.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Doing {
    /// Another one has another number.
    pub id: u32,
    pub sort: Sort,
    pub name: String,
    pub wish: Wish,
    /// How many seconds already.
    pub time: u16,
    /// How far it is, of 100.
    pub part: Option<u8>,
    /// It is done now, or why that did not work.
    pub end: Option<Result<(), String>>,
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
    /// The board goes out through a server, to computers that are not on this
    /// network.
    Tailnet,
    /// New firmware comes in without a cable.
    Update,
    /// Something else that a computer wants to do.
    Action,
    PasskeysErase,
    /// A code to unlock with that erases everything.
    WipeCode,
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

/// The items are shown in these groups, the ones of the app.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Group {
    /// With the codes that stand on their own.
    Logins,
    Passkeys,
    Static,
    Ssh,
    /// For signing and for certificates.
    Keys,
    /// The keyfiles of vaults.
    Files,
}

/// Which of the logins a list shows.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub enum Only {
    #[default]
    All,
    /// Those with a code.
    Codes,
    Tag(String),
}

/// The keys that the board makes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum KeySort {
    Ed25519,
    P256,
    P384,
    Rsa2048,
    Rsa3072,
}

pub const KEY_SORTS: [(KeySort, &str); 5] = [
    (KeySort::Ed25519, "Ed25519"),
    (KeySort::P256, "P-256"),
    (KeySort::P384, "P-384"),
    (KeySort::Rsa2048, "RSA 2048"),
    (KeySort::Rsa3072, "RSA 3072"),
];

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
    /// The code of now and how many seconds are left, in a list of those.
    pub code: Option<(Secret, u8)>,
}

/// What is in a login.
#[derive(Default)]
pub struct Login {
    pub username: String,
    pub email: String,
    pub password: Secret,
    pub sites: Vec<String>,
    pub tag: String,
    pub notes: Secret,
    /// The code of now, how many seconds are left and how many it lasts.
    pub code: Option<(Secret, u8, u8)>,
    /// It has a code, that needs the time.
    pub needs_time: bool,
    /// What somebody added in the app: a name, and what stands there.
    pub fields: Vec<(String, Secret)>,
}

/// The texts of a login that can be changed here.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Part {
    Title,
    Username,
    Email,
    Password,
    Notes,
    Tag,
    /// The first website.
    Site,
    /// What the code is made of.
    Code,
}

pub enum Job {
    Setup(Secret),
    Unlock(Secret),
    Change { old: Secret, new: Secret },
    /// The code to have everything erased with, or none any more. `pin` is the
    /// one of the vault.
    WipeCode { pin: Secret, code: Option<Secret> },
    Lock(Why),
    /// The items of a group with this in their name, `count` from `first` on.
    List { group: Group, only: Only, find: String, first: usize, count: usize },
    /// The tags that logins have.
    Tags,
    Open { id: i64, kind: Kind },
    AddLogin { title: String, username: String, password: Secret },
    SetLogin { id: i64, part: Part, text: Secret },
    AddStatic { label: String, text: Secret },
    /// A static key becomes the password of a login with the same name.
    ToLogins(i64),
    /// A login with only a code.
    AddCode { label: String, secret: Secret },
    /// `ssh` when it is for signing in to servers.
    AddKey { label: String, sort: KeySort, ssh: bool },
    AddKeyfile { label: String },
    Rename { id: i64, kind: Kind, label: String },
    Delete(Vec<(i64, Kind)>),
    Networks,
    /// With a network and its password when that changes.
    Radio { radio: Radio, network: Option<(String, Secret)> },
    /// The network for when the first is not there, or none any more.
    Spare(Option<(String, Secret)>),
    /// The names of those two networks.
    Known,
    Computers,
    /// How the computers and servers are that are not on this network.
    Tailnet,
    SwitchTailnet(bool),
    /// Opens the wizard for that on a computer.
    HelpTailnet,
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
    MakeVault { spot: Spot, name: String, megabytes: u32 },
    /// What is in a folder of the memory card, `count` from `first` on.
    /// Places on the card start with a /. With something to `find` it also
    /// looks in the folders of that folder.
    Files { folder: String, find: String, order: Order, first: usize, count: usize },
    /// Copies, or moves when `keep` is false.
    Carry { files: Vec<String>, to: String, keep: bool },
    DeleteFiles(Vec<String>),
    MakeFolder(String),
    RenameFile { file: String, name: String },
    ReadFile(String),
    /// Puts a photo on the screen, or the next one of its folder, or the one
    /// before. `room` is the size of the screen.
    Photo { file: String, step: i8, room: (i32, i32) },
    /// Encrypts files as the app does; the readable ones go.
    Seal(Vec<String>),
    /// Makes a readable file next to one of those.
    Unseal(String),
    /// Items go to the card in an encrypted file; without `keep` they leave
    /// the vault. No items means all there are.
    Export { items: Vec<(i64, Kind)>, keep: bool },
    /// Such a file, or another small one, goes into the vault. The passphrase
    /// is for a file of another board.
    Import { file: String, passphrase: Option<Secret> },
    /// Is the card still in?
    HasCard,
    /// How much there is on the card.
    Space,
    Format,
    /// Listen to the air, or keep on with it. With the device that somebody
    /// looks at, or zeros.
    Listen(Band, [u8; 6]),
    /// The same for the signal scan.
    Scan(Watch),
    /// The same for the spectrogram, of this part of the air.
    Spectrum(Band, Focus),
    /// The connection of the board makes room for the listening tools, for as
    /// long as somebody looks.
    Pause,
    /// Stop listening. A connection that made room comes back.
    Hush,
    Update(Update),
    /// The firmware on the memory card.
    FirmwareFiles,
}

pub enum Reply {
    Done,
    Tags(Vec<String>),
    /// "" is none.
    Known { first: String, spare: String },
    Failed(Problem),
    /// Because of `hurry`.
    Stopped,
    Login(Login),
    /// The rows from `first` on; `total` counts all of the group that match.
    Items { rows: Vec<Item>, total: usize, first: usize },
    Text(Secret),
    /// What a key says about itself: no secrets.
    Public(String),
    /// The code of now, how many seconds are left and how many it lasts.
    Code { digits: Secret, left: u8, period: u8 },
    Networks(Vec<Network>),
    Computers(Vec<Computer>),
    Tailnet(Tailnet),
    PairCode(Secret),
    About(About),
    /// What the computers have. `able` is where a vault can be made, and
    /// `heard` says whether there is any computer that tells about this.
    Remotes { rows: Vec<Remote>, able: Vec<Spot>, heard: bool },
    Files { rows: Vec<File>, total: usize, first: usize },
    /// This one is on the screen now.
    Photo(String),
    /// In megabytes.
    Space { free: u32, total: u32 },
    /// What the listening tools heard, in a calm order with the strongest
    /// first; how many frames in a row tried to kick a device off a network;
    /// and whether the board listens at all. It does not when the connection
    /// has to make room first.
    Heard { band: Band, devices: Vec<Device>, attacks: u32, listening: bool },
    Signal(Signal),
    Slice(Slice),
    FirmwareFiles(Vec<FirmwareFile>),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Problem {
    WrongPassphrase,
    /// The passphrase and the wipe code.
    TooAlike,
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
    /// A file on the card is not whole, or was changed.
    BadFile,
    /// It has the name of a backup, but nothing of one in it.
    NoBackup,
    /// The end of the backup is gone. What was still in it is on the board.
    HalfBackup,
    /// All of the backup is on the board but what only works on another one.
    NotAll,
    /// It was encrypted with a key that is not in this vault.
    OtherKey,
    /// A photo of a sort that the board cannot read.
    NotPhoto,
    /// The rest is about new firmware. The board is not on a Wi-Fi network.
    NoWifi,
    /// The network has no way to the internet.
    NoInternet,
    /// The website with the firmware does not answer as it should.
    NoSite,
    NotSigned,
    /// It is for another board, or for another layout of the storage.
    OtherBoard,
    Older,
    /// Not enough free storage on the board to put it in.
    NoStorage,
    /// No computer uses this board now.
    NoComputer,
    Other,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Network {
    pub name: String,
    /// 1 to 4.
    pub bars: u8,
    pub open: bool,
}

#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Computer {
    /// None for one that is only here with a cable.
    pub id: Option<[u8; 8]>,
    pub label: String,
    /// Its app works with the board now.
    pub here: bool,
    /// The version of that app, and the browsers that may use the board.
    pub app: String,
    pub browsers: String,
}

/// The way to computers and servers that are not on this network.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Tailnet {
    pub on: bool,
    /// The server that the board goes through. Empty before it is set up.
    pub through: String,
    pub way: Way,
    pub rows: Vec<Reach>,
    /// The computer that opened the wizard just now.
    pub helper: String,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Way {
    #[default]
    Off,
    NoWifi,
    Calling,
    /// How many milliseconds it takes to that server and back.
    Open(u16),
    Gone,
    /// Another server answers there.
    Other,
    /// The server does not know the board.
    NoKey,
    Memory,
}

/// Something that the board reaches that way.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Reach {
    pub name: String,
    pub computer: bool,
    pub there: There,
    /// Its app uses the board now, and this way.
    pub uses: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum There {
    #[default]
    Unknown,
    /// In milliseconds, there and back.
    Yes(u16),
    /// That server may not go there for the board.
    Forbidden,
    No,
}

/// Where a computer can make a vault: on itself, or on a server.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Spot {
    pub computer: String,
    /// The id and the name of the server, or nothing.
    pub server: String,
    pub name: String,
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
    /// The networks and what talks to them.
    Wifi,
    Bluetooth,
    /// Only ESP-NOW and other mesh-style frames.
    Mesh,
}

/// Where the signal scan has the radio.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Watch {
    /// On one channel after another.
    All,
    One(u8),
    /// On the channel of this access point, now and then on that of another
    /// one with the same name.
    Point([u8; 6]),
    /// The same, but in between on 1, 6 and 11, to compare them.
    Compare([u8; 6]),
}

/// What the signal scan measured.
pub struct Signal {
    /// What was asked for.
    pub watch: Watch,
    /// In milliseconds, on the clock of the board.
    pub now: u32,
    /// False when the connection has to make room first.
    pub listening: bool,
    /// From 1 on.
    pub channels: [Channel; 13],
    /// In a calm order with the strongest first.
    pub points: Vec<Point>,
    /// Of the access point that is watched: how strong it was on average
    /// since the last time that somebody asked, or `FAR`.
    pub level: i8,
}

/// Which part of the air the spectrogram is of.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Focus {
    /// Every channel, one after another. For Bluetooth everything.
    All,
    Channel(u8),
    /// The radio does not tell on which of its three channels it heard
    /// something of Bluetooth, so there it goes by device.
    Device([u8; 6]),
}

/// The steps of 5 dB from `WEAKEST` on that the spectrogram tells apart.
pub const STEPS: usize = 14;
pub const WEAKEST: i8 = -100;

/// What the spectrogram heard since the last time that somebody asked.
pub struct Slice {
    pub band: Band,
    pub part: Focus,
    /// In milliseconds, on the clock of the board.
    pub now: u32,
    /// False when the connection has to make room first.
    pub listening: bool,
    /// How much of the time something was on the air, of 1000: on every
    /// channel for all of them, and else at every strength.
    pub shares: [u16; STEPS],
    /// What was measured on the one that it is of.
    pub channel: Channel,
    /// Who is on that channel, or everything of Bluetooth, in a calm order
    /// with the strongest first.
    pub devices: Vec<Device>,
}

/// What was measured on a channel, the last time that the radio was there.
#[derive(Clone, Copy, Default)]
pub struct Channel {
    /// How strong the noise is between what is sent, in dBm.
    pub noise: Option<i8>,
    /// Which part of the time something was on the air, of 100, and how much
    /// of that is of the access point that is watched and what talks to it.
    pub busy: u8,
    pub own: u8,
    /// Another number for every time that the radio was there; 0 is never.
    pub turn: u8,
    /// So many tenths of a second ago.
    pub ago: u8,
}

/// An access point: a network can have more of them.
#[derive(Clone, Copy)]
pub struct Point {
    pub mac: [u8; 6],
    pub name: Name,
    pub channel: u8,
    /// It also takes the 20 MHz above that, or below: 1 or -1.
    pub side: i8,
    pub rssi: i8,
    /// That strength was measured so many tenths of a second ago.
    pub ago: u8,
    /// How many devices talk to it.
    pub clients: u8,
}

/// A name from the air: at most 32 bytes, and always text that can be shown.
#[derive(Clone, Copy, Default)]
pub struct Name {
    long: u8,
    text: [u8; 32],
}

impl Name {
    pub fn new(raw: &[u8]) -> Self {
        let mut name = Self::default();
        let raw = &raw[..raw.len().min(name.text.len())];
        // Nothing but zeros is how some networks hide theirs.
        if raw.iter().any(|byte| *byte > 0) {
            let whole = core::str::from_utf8(raw).is_ok();
            for (to, byte) in name.text.iter_mut().zip(raw) {
                *to = if byte.is_ascii_control() || !byte.is_ascii() && !whole { b'?' } else { *byte };
            }
            name.long = raw.len() as u8;
        }
        name
    }

    pub fn text(&self) -> &str {
        core::str::from_utf8(&self.text[..usize::from(self.long)]).unwrap_or_default()
    }
}

/// Something in the air, for the listening tools.
#[derive(Clone, Copy)]
pub struct Device {
    pub mac: [u8; 6],
    /// It is a network, and not something that talks to one.
    pub network: bool,
    pub mesh: bool,
    /// The address is not of the maker: it made one up, and mostly changes it.
    pub random: bool,
    pub channel: u8,
    /// A network that also takes the 20 MHz above that, or below: 1 or -1.
    pub side: i8,
    /// How strong it comes in, in dBm. `FAR` when only the network was heard
    /// that sends to it, or a network only from the channel next to its own.
    pub rssi: i8,
    /// When that was measured, on the clock of the board.
    pub at: u32,
    /// Its own, or for something without one the network it looks for.
    pub name: Name,
    /// The network it talks to, or zeros.
    pub of: [u8; 6],
    /// Who made it; for a network how it is closed, such as WPA2.
    pub label: &'static str,
    /// What it is, or that a network is open.
    pub kind: Option<Text>,
    /// Frames that kick a device off this network.
    pub attacks: u32,
    /// So many seconds ago.
    pub first: u32,
    pub last: u32,
}

/// The strength of something that was not heard itself.
pub const FAR: i8 = i8::MIN;
/// One such frame is normal when a device leaves. This many right after each
/// other are not.
pub const ATTACK: u32 = 5;

/// Something on a computer that uses this board.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Remote {
    pub sort: Sort,
    /// Empty for a server that only this vault knows of now.
    pub computer: String,
    pub id: String,
    /// Other computers that have the same one, and what they call it.
    pub others: Vec<(String, String)>,
    pub name: String,
    /// The server it is on, or what the computer says about it.
    pub at: String,
    pub state: State,
    /// What the computer is doing with it now.
    pub busy: Option<Wish>,
    /// For how many seconds, and what it says about that.
    pub time: u16,
    pub note: String,
    /// Why the last thing did not work, as the computer says it.
    pub why: String,
}

/// What a computer says about how far it is, such as "Copying 40%": the text,
/// and the number of the 100.
pub fn part(note: &str) -> (&str, Option<u8>) {
    let split = note.strip_suffix('%').map(|note| note.split_at(note.trim_end_matches(|sign: char| sign.is_ascii_digit()).len()));
    match split.and_then(|(text, part)| Some((text.trim_end(), part.parse().ok()?))) {
        Some((text, part)) if part <= 100 => (text, Some(part)),
        _ => (note, None),
    }
}

impl Remote {
    /// Something on a server is one thing, also when more computers tell of it.
    /// The one where something happens with it, or that has it open, goes first.
    pub fn join(rows: Vec<Remote>) -> Vec<Remote> {
        let mut all: Vec<Remote> = Vec::with_capacity(rows.len());
        for mut row in rows {
            let same = |other: &&mut Remote| {
                let known = other.computer == row.computer || other.others.iter().any(|(computer, _)| *computer == row.computer);
                let far = !row.id.is_empty() && !other.id.is_empty() && !row.at.is_empty();
                !known && far && (other.id == row.id || row.sort != Sort::Server && other.at == row.at && other.name == row.name)
            };
            let Some(place) = all.iter_mut().find(same) else {
                all.push(row);
                continue;
            };
            let first = |v: &Remote| (v.busy.is_some(), v.state as u8);
            if first(&row) > first(place) {
                core::mem::swap(place, &mut row);
            }
            place.others.push((row.computer, row.id));
            place.others.append(&mut row.others);
        }
        all
    }

    /// The same thing, maybe through another computer.
    pub fn is(&self, other: &Remote) -> bool {
        let at = |computer: &str, id: &str| self.computer == computer && self.id == id || self.others.iter().any(|v| v.0 == computer && v.1 == id);
        // One that is being made has no id yet.
        self.sort == other.sort && at(&other.computer, &other.id) && (!self.id.is_empty() || self.name == other.name)
    }

    /// Goes on with it through this computer, or without a name through the
    /// next one.
    pub fn through(&mut self, computer: &str) {
        if self.others.is_empty() || self.computer == computer {
            return;
        }
        let place = self.others.iter().position(|v| v.0 == computer);
        if place.is_none() && !computer.is_empty() {
            return;
        }
        let (computer, id) = self.others.remove(place.unwrap_or(0));
        let before = (core::mem::replace(&mut self.computer, computer), core::mem::replace(&mut self.id, id));
        self.others.push(before);
    }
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
    /// Something new, that is not there yet.
    Make,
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
    /// When it changed, as FAT writes that: the day in the upper half and the
    /// time in the lower one. A later one is a larger number.
    pub changed: u32,
    /// The folder it is in.
    pub place: String,
}

/// How the files of a folder are put in order; folders come first.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Order {
    #[default]
    Name,
    New,
    Large,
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
    /// Look for newer firmware once a day.
    pub daily: bool,
    /// The BOOT button turns the screen off and locks the vault, and turns it
    /// on again. A touch does that no more.
    pub button: bool,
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
    /// It gets its picture at half the speed: for one that cannot keep up,
    /// after a start with a finger on it.
    pub const SLOW: u8 = 16;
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
            daily: false,
            button: false,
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
        let switches = u8::from(self.wide) << 1 | u8::from(self.day) << 2 | u8::from(self.ask_inside) << 3 | u8::from(self.daily) << 6 | u8::from(self.button) << 7;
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
            panel: s[8] & 31,
            wide: s[9] & 2 != 0,
            day: s[9] & 4 != 0,
            ask_inside: s[9] & 8 != 0,
            daily: s[9] & 64 != 0,
            button: s[9] & 128 != 0,
            zone: (s[10] as i8).clamp(-48, 56),
            calibration: Calibration::from_bytes(rest).unwrap_or_default(),
        }
    }
}
