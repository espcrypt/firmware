//! New firmware without a computer: the board looks for it on the internet,
//! keeps it on the memory card, and gives it to the way that updates without
//! a cable go already (see `commands::firmware`). This runs beside everything
//! else, so nothing waits for it, and it goes on while the board is locked:
//! there is nothing secret in it.

use alloc::{format, string::String, vec::Vec};
use core::{
    cell::Cell,
    pin::{Pin, pin},
    sync::atomic::{AtomicBool, Ordering},
};

use embassy_futures::{
    select::{Either, select},
    yield_now,
};
use embassy_sync::{
    blocking_mutex::{Mutex, raw::CriticalSectionRawMutex},
    signal::Signal,
};
use embassy_time::{Duration, Instant, Timer, with_timeout};
use espcrypt_slots::{LAYOUT_MARKER, signature};
use espcrypt_touch::board::{Firmware, FirmwareFile, Problem, Step, Update, Version};
use sha2::{Digest, Sha256};

use crate::{
    card::{self, Read, Seek, SeekFrom, inside, wrong},
    commands::{SharedDeviceCommands, lock_shared},
    dial::{Net, Room, dial, is_up},
    layout::places,
    tls::{Line, Lost, Own},
    web::{ask, parts},
};

type Shared = SharedDeviceCommands<crate::layout::Board>;
type Result<T> = core::result::Result<T, Problem>;

const RELEASES: &str = "https://github.com/espcrypt/firmware/releases";
const ASSET: &str = "esp32-espcrypt-cyd-wide-ota.pak";
const FOLDER: &str = "/espcrypt/firmware";
const DONE: &str = ".pak";
const PART: &str = ".part";
/// As a computer gets it, which somebody can put on the card.
const PLAIN: &str = ".bin";
/// What the site has is packed, behind `HEAD` bytes that package.py makes:
/// this, how long the image is, at `HASH` the SHA-256 of what is packed, and
/// at `START` how the image begins.
const PACKED: [u8; 16] = *b"espcrypt:packed!";
const HEAD: usize = 256;
const HASH: usize = 32;
const START: usize = 64;
/// A site sends us this often to another place at most.
const HOPS: usize = 5;
/// So often in a row the board tries again when nothing more comes in.
const TRIES: u32 = 6;
/// A site that needs longer for one step is gone.
const PATIENCE: Duration = Duration::from_secs(20);
const DAY: u64 = 86_400;
/// Sectors of the flash and the signature have this size.
const SECTOR: usize = 4096;
/// Before the card is opened there has to be this much memory left.
const LEAST: usize = 18 * 1024;
/// Before the signature is checked.
const CHECK: usize = 25 * 1024;
/// And this much in one piece before the work begins, which is what it takes.
const WORK: usize = 6 * 1024;

static STATE: Mutex<CriticalSectionRawMutex, Cell<Firmware>> = Mutex::new(Cell::new(Firmware {
    own: Version([0; 3]),
    newest: None,
    step: Step::Rest,
    wrong: None,
}));
static WANTED: Signal<CriticalSectionRawMutex, Update> = Signal::new();
static STOP: Signal<CriticalSectionRawMutex, ()> = Signal::new();
static DAILY: AtomicBool = AtomicBool::new(false);

pub fn state() -> Firmware {
    STATE.lock(Cell::get)
}

fn change(change: impl FnOnce(&mut Firmware)) {
    STATE.lock(|state| {
        let mut now = state.get();
        change(&mut now);
        state.set(now);
    });
}

fn step(step: Step) {
    change(|state| (state.step, state.wrong) = (step, None));
}

/// The switch in the settings.
pub fn set_daily(on: bool) {
    DAILY.store(on, Ordering::Relaxed);
}

/// Somebody wants this; it goes on by itself.
pub fn want(update: Update) {
    if matches!(update, Update::Stop) {
        return STOP.signal(());
    }
    // Two at a time is not possible, and the pages do not ask it.
    if state().step != Step::Rest {
        return;
    }
    STOP.reset();
    // The pages know at once that it began.
    change(|state| {
        state.wrong = None;
        state.step = match update {
            Update::Look | Update::Stop => Step::Looks,
            Update::Fetch => Step::Fetches(0),
            Update::Direct => Step::Installs(0),
            Update::Check(_) | Update::Install(_) => Step::Checks(0),
        };
    });
    WANTED.signal(update);
}

fn percent(at: u32, of: u32) -> u8 {
    (u64::from(at) * 100 / u64::from(of.max(1))) as u8
}

fn path(version: Version, end: &str) -> String {
    format!("{FOLDER}/espcrypt-cyd-{version}{end}")
}

fn buffer(count: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(count).map_err(|_| Problem::Memory)?;
    bytes.resize(count, 0);
    Ok(bytes)
}

/// For what goes to or from the card: larger pieces are faster, but take more
/// memory.
fn piece() -> Result<Vec<u8>> {
    buffer(if esp_alloc::HEAP.free() > 2 * LEAST { 2 * SECTOR } else { SECTOR })
}

/// Waits until there is so much memory: a computer that talks to the board
/// needs that too, and goes first.
async fn roomy(least: usize) -> Result<()> {
    for _ in 0..50 {
        if esp_alloc::HEAP.free() >= least {
            return Ok(());
        }
        Timer::after_millis(200).await;
    }
    Err(Problem::Memory)
}

/// How long the image is, when the file starts like a packed one.
fn packed(start: &[u8]) -> Option<usize> {
    let length = start.strip_prefix(&PACKED)?.first_chunk()?;
    Some(u32::from_le_bytes(*length) as usize)
}

/// The version that the start of a file tells, when it is for this board.
pub fn described(start: &[u8]) -> Option<Version> {
    const MAGIC: [u8; 4] = 0xabcd_5432_u32.to_le_bytes();
    let start = if packed(start).is_some() { start.get(START..)? } else { start };
    let text = |at: usize| start.get(at..at + 32)?.split(|byte| *byte == 0).next().and_then(|text| core::str::from_utf8(text).ok());
    // The chip is 0 for the ESP32; the name tells for which board it is.
    let here = start.first() == Some(&0xe9) && start.get(12..14) == Some(&[0, 0]) && start.get(32..36) == Some(&MAGIC);
    (here && text(80)? == crate::ESP_APP_DESC.project_name()).then(|| Version::read(text(48)?))?
}

/// Looks at firmware while it goes by in pieces of whole sectors, before any
/// of it can run.
struct Examined {
    /// The site said that it is this one.
    said: Option<Version>,
    bytes: usize,
    done: usize,
    hash: Sha256,
    layout: bool,
    /// When it is packed: what the hash has to be. The signature is inside, so
    /// that is checked when all of it is in the storage.
    packed: Option<[u8; 32]>,
}

impl Examined {
    fn new(bytes: u32, said: Option<Version>) -> Self {
        Self { said, bytes: bytes as usize, done: 0, hash: Sha256::new(), layout: false, packed: None }
    }

    fn pass(&mut self, piece: &[u8]) -> Result<()> {
        if self.done == 0 {
            let version = described(piece).ok_or(Problem::OtherBoard)?;
            // Older firmware may not know how the vault is kept now, and would
            // begin with an empty one.
            if version <= state().own {
                return Err(Problem::Older);
            }
            if self.said.is_some_and(|said| said != version) {
                return Err(Problem::BadFile);
            }
            if packed(piece).is_some() {
                self.packed = piece.get(HASH..START).and_then(|hash| hash.try_into().ok());
            }
        }
        let start = if self.done == 0 { HEAD } else { 0 };
        self.done += piece.len();
        let last = self.done == self.bytes;
        if let Some(hash) = self.packed {
            self.hash.update(piece.get(start..).ok_or(Problem::BadFile)?);
            let good = !last || self.hash.clone().finalize()[..] == hash;
            return if good { Ok(()) } else { Err(Problem::BadFile) };
        }
        // The signature is behind the image.
        let image = &piece[..piece.len().saturating_sub(if last { SECTOR } else { 0 })];
        self.hash.update(image);
        // It is aligned like this in every image.
        self.layout |= image.chunks_exact(32).any(|part| part.starts_with(&LAYOUT_MARKER));
        if last && !self.layout { Err(Problem::OtherBoard) } else { Ok(()) }
    }
}

/// What the board remembers, also without power.
#[derive(Clone, Copy, Default)]
struct Notes {
    /// When it last looked, in seconds since 1970 or 0.
    looked: u64,
    newest: Option<(Version, u32)>,
    /// The last files that the board itself put on the card: a whole one, and
    /// a part of one. No other file is ever removed.
    kept: Option<Version>,
    part: Option<Version>,
}

impl Notes {
    fn to_bytes(self) -> Vec<u8> {
        let mut out = Vec::with_capacity(26);
        out.extend_from_slice(&(self.looked as u32).to_le_bytes());
        let (newest, bytes) = self.newest.unwrap_or_default();
        out.extend_from_slice(&bytes.to_le_bytes());
        for version in [newest, self.kept.unwrap_or_default(), self.part.unwrap_or_default()] {
            version.0.iter().for_each(|number| out.extend_from_slice(&number.to_le_bytes()));
        }
        out
    }

    fn from_bytes(bytes: &[u8]) -> Option<Notes> {
        let four = |at: usize| Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?));
        let two = |at: usize| Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?));
        let version = |at: usize| Some(Version([two(at)?, two(at + 2)?, two(at + 4)?]));
        let known = |version: Version| (version != Version::default()).then_some(version);
        let size = four(4)?;
        Some(Notes {
            looked: four(0)?.into(),
            newest: known(version(8)?).map(|version| (version, size)),
            kept: known(version(14)?),
            part: known(version(20)?),
        })
    }
}

/// Where the file is now, which version it is and how large.
struct Found {
    address: String,
    version: Version,
    bytes: u32,
}

struct Work {
    net: Option<Net>,
    shared: &'static Shared,
    notes: Notes,
    /// The update that goes into the storage now.
    installs: Option<u32>,
}

/// Where the pieces go.
enum Goal {
    Card(String),
    /// Which update it is, once the first piece told how long the image is.
    Board(Option<u32>, Examined),
}

/// What of a piece goes in the storage: not the head of a packed file.
fn body(at: u32, piece: &[u8]) -> &[u8] {
    if at == 0 && packed(piece).is_some() { &piece[HEAD.min(piece.len())..] } else { piece }
}

/// The step stays where it is, because it is large.
async fn timely<T>(step: Pin<&mut impl Future<Output = core::result::Result<T, Lost>>>) -> Result<T> {
    with_timeout(PATIENCE, step).await.ok().and_then(core::result::Result::ok).ok_or(Problem::NoSite)
}

/// Until the board is not on the network any more.
async fn away(net: Net) {
    while is_up(net) {
        Timer::after_secs(2).await;
    }
}

impl Work {
    async fn note(&mut self) {
        lock_shared(self.shared).await.note_firmware(&self.notes.to_bytes());
    }

    /// Goes from place to place until the file is there. Without a version it
    /// is the newest one.
    async fn find(&self, own: &Own, version: Option<Version>) -> Result<Found> {
        let net = self.net.ok_or(Problem::NoWifi)?;
        let mut address = match version {
            Some(version) => format!("{RELEASES}/download/v{version}/{ASSET}"),
            None => format!("{RELEASES}/latest/download/{ASSET}"),
        };
        let mut room = Room::new()?;
        let mut piece = buffer(1024)?;
        let mut found = version;
        for _ in 0..HOPS {
            // The site says the version while it sends us on.
            if let Some((_, version)) = address.split_once("/releases/download/") {
                found = found.or(Version::read(version));
            }
            let at = parts(&address).ok_or(Problem::NoSite)?;
            let socket = dial(net, at.0, &mut room).await?;
            let mut line = timely(pin!(Line::new(socket, at.0, own))).await?;
            let (head, _) = timely(pin!(ask(&mut line, at, None, &mut piece))).await?;
            drop(line);
            match (head.status, head.place, head.length) {
                (200, _, Some(bytes)) if bytes > 0 && bytes as usize % SECTOR == 0 => {
                    let version = found.ok_or(Problem::NoSite)?;
                    return Ok(Found { address, version, bytes });
                }
                (301..=308, Some(place), _) => address = place,
                _ => return Err(Problem::NoSite),
            }
        }
        Err(Problem::NoSite)
    }

    async fn look(&mut self) -> Result<()> {
        let own = Own::new().await;
        let found = self.find(&own, None).await?;
        self.notes.newest = Some((found.version, found.bytes));
        self.notes.looked = crate::usage::now().unwrap_or(0);
        change(|state| state.newest = self.notes.newest);
        self.note().await;
        Ok(())
    }

    /// Puts a piece where it has to go.
    async fn put(&mut self, goal: &mut Goal, at: u32, piece: &[u8]) -> Result<()> {
        // The board does not turn itself off now.
        crate::screen::heard();
        match goal {
            Goal::Card(path) => {
                roomy(LEAST).await?;
                card::add_part(path, at, piece).await
            }
            Goal::Board(id, examined) => {
                examined.pass(piece)?;
                let begun = match *id {
                    Some(begun) => begun,
                    None => self.begin(examined.bytes, piece).await?,
                };
                *id = Some(begun);
                lock_shared(self.shared).await.install_add(begun, body(at, piece))
            }
        }
    }

    /// The file from byte `at` on over one line, for as long as that goes well.
    async fn stream(&mut self, own: &Own, (version, bytes): (Version, u32), goal: &mut Goal, at: &mut u32) -> Result<()> {
        let net = self.net.ok_or(Problem::NoWifi)?;
        let found = self.find(own, Some(version)).await?;
        if found.bytes != bytes {
            return Err(Problem::NoSite);
        }
        let place = parts(&found.address).ok_or(Problem::NoSite)?;
        let mut room = Room::new()?;
        let mut piece = piece()?;
        let socket = dial(net, place.0, &mut room).await?;
        let mut line = timely(pin!(Line::new(socket, place.0, own))).await?;
        let (head, mut count) = timely(pin!(ask(&mut line, place, Some(*at), &mut piece))).await?;
        // A site that does not go on in the middle begins at the start.
        let mut before = match head.status {
            206 if head.from == *at => 0,
            200 => *at as usize,
            _ => return Err(Problem::NoSite),
        };
        if head.length != Some(bytes - *at + before as u32) {
            return Err(Problem::NoSite);
        }
        loop {
            let gone = before.min(count);
            piece.copy_within(gone..count, 0);
            (before, count) = (before - gone, count - gone);
            let size = piece.len();
            let want = (size - *at as usize % size).min((bytes - *at) as usize);
            if before > 0 || count < want {
                let _awake = crate::wifi::wake_radio(false).await;
                match select(timely(pin!(line.read(&mut piece[count..]))), away(net)).await {
                    Either::First(Ok(more)) if more > 0 => count += more,
                    Either::First(_) => return Err(Problem::NoSite),
                    Either::Second(()) => return Err(Problem::NoWifi),
                }
                continue;
            }
            self.put(goal, *at, &piece[..want]).await?;
            *at += want as u32;
            piece.copy_within(want..count, 0);
            count -= want;
            let part = percent(*at, bytes);
            step(if matches!(goal, Goal::Card(_)) { Step::Fetches(part) } else { Step::Installs(part) });
            if *at == bytes {
                return Ok(());
            }
            yield_now().await;
        }
    }

    /// All of the file from byte `at` on: it goes on when the network or the
    /// site is away for a while.
    async fn download(&mut self, what: (Version, u32), goal: &mut Goal, mut at: u32) -> Result<()> {
        let own = Own::new().await;
        let mut tries = 0;
        loop {
            let before = at;
            let problem = match self.stream(&own, what, goal, &mut at).await {
                Ok(()) => return Ok(()),
                // Memory comes back when a computer is done with the board.
                Err(problem @ (Problem::NoWifi | Problem::NoInternet | Problem::NoSite | Problem::Memory)) => problem,
                Err(problem) => return Err(problem),
            };
            tries = if at > before { 1 } else { tries + 1 };
            if tries > TRIES || self.net.is_none() {
                return Err(problem);
            }
            // The pages say what it waits for.
            change(|state| state.wrong = Some(problem));
            Timer::after_secs(1 << tries).await;
        }
    }

    /// Gets the newest one onto the card, or the rest of it.
    async fn fetch(&mut self) -> Result<()> {
        let what @ (version, bytes) = self.newest()?;
        let (done, part) = (path(version, DONE), path(version, PART));
        roomy(LEAST).await?;
        let files = card::open().await?;
        let there = |path: &str| files.root_dir().open_file(inside(path)).and_then(|mut file| file.seek(SeekFrom::End(0))).ok();
        let whole = there(&done).is_some();
        let mut at = there(&part).unwrap_or(0) as u32;
        if !whole {
            for folder in ["espcrypt", inside(FOLDER)] {
                files.root_dir().create_dir(folder).map_err(wrong)?;
            }
            // A part of another version is of no use any more.
            if let Some(other) = self.notes.part.filter(|part| *part != version) {
                let _gone = files.root_dir().remove(inside(&path(other, PART)));
            }
            if at > bytes {
                files.root_dir().remove(inside(&part)).map_err(wrong)?;
                at = 0;
            }
        }
        card::close(files)?;
        let own = !whole || self.notes.kept == Some(version);
        if !whole {
            self.notes.part = Some(version);
            self.note().await;
            // Some cards do not say how much room there is.
            if card::room().await.is_ok_and(|(free, _)| u64::from(free) << 20 < u64::from(bytes - at)) {
                return Err(Problem::Full);
            }
        }
        if !whole && at < bytes {
            step(Step::Fetches(percent(at, bytes)));
            self.download(what, &mut Goal::Card(part.clone()), at).await?;
        }
        let there = if whole { &done } else { &part };
        let good = self.examine(there, None, Some(version)).await;
        roomy(LEAST).await?;
        let files = card::open().await?;
        let root = files.root_dir();
        match good {
            Ok(()) if !whole => {
                root.rename(inside(&part), &root, inside(&done)).map_err(wrong)?;
                if let Some(other) = self.notes.kept.filter(|kept| *kept != version) {
                    let _gone = root.remove(inside(&path(other, DONE)));
                }
                (self.notes.kept, self.notes.part) = (Some(version), None);
            }
            // The next time it begins at the start.
            Err(Problem::NotSigned | Problem::OtherBoard | Problem::Older | Problem::BadFile) if own => {
                root.remove(inside(there)).map_err(wrong)?;
            }
            _ => {}
        }
        drop(root);
        card::close(files)?;
        self.note().await;
        good
    }

    /// The version that it is about, and how large that is.
    fn newest(&self) -> Result<(Version, u32)> {
        let newest = self.notes.newest.ok_or(Problem::NoSite)?;
        if newest.1 as usize > places().main_size { Err(Problem::TooLarge) } else { Ok(newest) }
    }

    /// Reads a file on the card to see whether it is good, or puts it in the
    /// storage on the way when there is a number for that: then the signature
    /// is checked in there, at the end.
    async fn examine(&mut self, path: &str, onto: Option<u32>, said: Option<Version>) -> Result<()> {
        let mut piece = piece()?;
        let (mut at, mut bytes, mut last) = (0, 0, 0);
        let mut examined = Examined::new(0, said);
        while at == 0 || at < bytes {
            // The card is not kept for long, and never while waiting for the
            // vault: whoever has the vault can be waiting for the card.
            let (mut waits, mut from) = (0, 0);
            roomy(LEAST).await?;
            let files = card::open().await?;
            let mut file = files.root_dir().open_file(inside(path)).map_err(wrong)?;
            let size = file.seek(SeekFrom::End(0)).map_err(wrong)? as u32;
            if at == 0 {
                (bytes, examined.bytes) = (size, size as usize);
            }
            if size as usize > places().main_size {
                return Err(Problem::TooLarge);
            }
            if size != bytes || size == 0 || size as usize % SECTOR > 0 {
                return Err(Problem::BadFile);
            }
            file.seek(SeekFrom::Start(at.into())).map_err(wrong)?;
            let until = Instant::now() + Duration::from_millis(300);
            while at < bytes && waits == 0 && Instant::now() < until {
                let count = piece.len().min((bytes - at) as usize);
                file.read_exact(&mut piece[..count]).map_err(wrong)?;
                examined.pass(&piece[..count])?;
                if let Some(id) = onto {
                    match self.shared.try_lock() {
                        Ok(mut commands) => commands.install_add(id, body(at, &piece[..count]))?,
                        Err(_) => (waits, from) = (count, at),
                    }
                }
                (at, last) = (at + count as u32, count);
                let part = percent(at, bytes);
                step(if onto.is_some() { Step::Installs(part) } else { Step::Checks(part) });
                yield_now().await;
            }
            drop(file);
            card::close(files)?;
            if let Some(id) = onto.filter(|_| waits > 0) {
                lock_shared(self.shared).await.install_add(id, body(from, &piece[..waits]))?;
            }
            crate::screen::heard();
            Timer::after_millis(5).await;
        }
        if onto.is_some() || examined.packed.is_some() {
            return Ok(());
        }
        // This takes more memory than there is with the card open.
        piece.copy_within(last - SECTOR..last, 0);
        piece.truncate(SECTOR);
        piece.shrink_to_fit();
        roomy(CHECK).await?;
        signature::check(&piece, &examined.hash.finalize().into()).map_err(|_| Problem::NotSigned)
    }

    /// For a file of so many bytes that starts like this.
    async fn begin(&mut self, bytes: usize, start: &[u8]) -> Result<u32> {
        let (bytes, whole) = packed(start).map_or((bytes, bytes), |whole| (bytes.saturating_sub(HEAD), whole));
        let id = lock_shared(self.shared).await.install_begin(bytes, whole).await?;
        self.installs = Some(id);
        Ok(id)
    }

    /// Not with so little memory that something else of the board could not go
    /// on: that would start it again.
    async fn begins(&mut self, update: Update) -> Result<()> {
        roomy(LEAST).await?;
        self.work(update).await
    }

    async fn work(&mut self, update: Update) -> Result<()> {
        match update {
            Update::Look => self.look().await,
            Update::Fetch => self.fetch().await,
            Update::Direct => {
                let what = self.newest()?;
                self.download(what, &mut Goal::Board(None, Examined::new(what.1, Some(what.0))), 0).await
            }
            Update::Check(name) => self.examine(&format!("{FOLDER}/{name}"), None, None).await,
            Update::Install(name) => {
                let path = format!("{FOLDER}/{name}");
                let (start, bytes) = card::read_part(&path, 0, HEAD).await?;
                let id = self.begin(bytes as usize, &start).await?;
                self.examine(&path, Some(id), None).await
            }
            Update::Stop => Ok(()),
        }
    }

    /// Whether it is time to look by itself. Without a clock that is a day
    /// after the board started.
    fn is_due(&self, tried: Option<Instant>) -> bool {
        let waited = |since: u64, long: u64| Instant::now().as_secs().saturating_sub(since) >= long;
        DAILY.load(Ordering::Relaxed)
            && self.net.is_some_and(is_up)
            // Not again and again when that does not work.
            && tried.is_none_or(|tried| waited(tried.as_secs(), DAY / 12))
            && match crate::usage::now() {
                Some(now) => now.abs_diff(self.notes.looked) >= DAY,
                None => waited(tried.map_or(0, |tried| tried.as_secs()), DAY),
            }
    }
}

#[embassy_executor::task]
pub async fn task(net: Option<Net>, shared: &'static Shared) {
    let own = Version::read(crate::ESP_APP_DESC.version()).unwrap_or_default();
    let notes = lock_shared(shared).await.firmware_notes().and_then(|notes| Notes::from_bytes(&notes)).unwrap_or_default();
    change(|state| (state.own, state.newest) = (own, notes.newest));
    let mut work = Work { net, shared, notes, installs: None };
    let mut tried = None;
    let mut clock = crate::nettime::Clock::new();
    loop {
        let pause = if clock.wants() { 5 } else { 60 };
        let (update, asked) = match select(WANTED.wait(), Timer::after_secs(pause)).await {
            Either::First(update) => (update, true),
            Either::Second(()) if work.is_due(tried) => {
                step(Step::Looks);
                (Update::Look, false)
            }
            Either::Second(()) => {
                if let Some(net) = net.filter(|_| clock.wants() && esp_alloc::HEAP.free() >= LEAST) {
                    alloc::boxed::Box::pin(clock.set(net)).await;
                }
                continue;
            }
        };
        if matches!(update, Update::Look) {
            tried = Some(Instant::now());
        }
        let (mut done, whole) = match buffer(WORK).map(drop) {
            Err(problem) => (Err(problem), false),
            Ok(()) => match select(alloc::boxed::Box::pin(work.begins(update)), STOP.wait()).await {
                Either::First(done) => (done, done.is_ok()),
                Either::Second(()) => (Ok(()), false),
            },
        };
        if let Some(id) = work.installs.take() {
            let mut commands = lock_shared(shared).await;
            if whole {
                // Everything is in the storage and good: the board restarts
                // here, and the recovery does the rest.
                done = commands.install_end(id).await;
            } else {
                commands.install_stop(id);
            }
        }
        change(|state| {
            state.step = Step::Rest;
            state.wrong = done.err().filter(|_| asked);
        });
    }
}

/// The firmware in the folder on the card, for the pages.
pub async fn files() -> Result<Vec<FirmwareFile>> {
    let files = card::open().await?;
    let mut found = Vec::new();
    // Nobody made the folder yet when it is not there.
    if let Ok(folder) = files.root_dir().open_dir(inside(FOLDER)) {
        for entry in folder.iter() {
            let entry = entry.map_err(wrong)?;
            let name = entry.file_name();
            let part = name.ends_with(PART);
            let ends = |end: &str| name.to_ascii_lowercase().ends_with(end);
            if entry.is_dir() || name.starts_with('.') || !(part || ends(DONE) || ends(PLAIN)) {
                continue;
            }
            let mut start = [0; START + 112];
            let version = entry.to_file().read_exact(&mut start).ok().and_then(|()| described(&start));
            found.push(FirmwareFile { name, version, bytes: entry.len() as u32, part });
            if found.len() == 30 {
                break;
            }
            yield_now().await;
        }
    }
    card::close(files)?;
    // The newest first.
    found.sort_by(|one, other| (other.version, &one.name).cmp(&(one.version, &other.name)));
    Ok(found)
}
