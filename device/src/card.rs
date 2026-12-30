//! The memory card: its driver, the FAT on it, and what the pages do with
//! files. The card is opened for every job, because it can be taken out at
//! any moment. Long work stops often to let the rest of the board go on, and
//! ends when somebody wants that.

use alloc::{boxed::Box, format, string::String, vec::Vec};
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, Ordering};

use embassy_futures::yield_now;
use embassy_sync::{
    blocking_mutex::raw::CriticalSectionRawMutex,
    channel::Channel,
    mutex::{Mutex, MutexGuard},
};
use embassy_time::{Duration, Instant};
use embedded_sdmmc::{Block, BlockDevice, BlockIdx, SdCard};
use esp_hal::{
    Blocking,
    delay::Delay,
    gpio::{Level, Output, OutputConfig},
    peripherals as chip,
    spi::{
        Mode,
        master::{Config, Spi},
    },
    time::Rate,
};
use espcrypt_touch::{
    board::{File as Row, Job, Order, Problem, Reply},
    canvas::rect,
    photo::{Band, Photo, Source, Wrong},
};
use fatfs::{Date, DateTime, FileSystem, FsOptions, Time, TimeProvider};
use zeroize::Zeroizing;

use crate::{
    files::{FileError, OpenFile, SealFile, key_id},
    screen::{copied, in_a_hurry},
};

pub use core_io::{Read, Seek, SeekFrom, Write};

const SECTOR: usize = Block::LEN;
/// Sectors that go to or from the card in one go.
const RUN: usize = 16;
const KEPT: usize = 6;
/// What is copied between two pauses.
pub const PIECE: usize = 8 * 1024;
/// Of a folder with more, the first are shown.
const MOST: usize = 1000;
/// So much of a text goes on the screen.
const TEXT: usize = 16 * 1024;
/// A search ends when it found so many.
const HITS: usize = 60;
/// The end of the name of a file that is encrypted as the app does it.
const ENCRYPTED: &str = ".ef32";
/// That of a backup, which is encrypted already.
const BACKUP: &str = ".espcrypt";
const LOST: &str = "the card does not answer";
const LOST_CARD: core_io::Error = core_io::Error::new(core_io::ErrorKind::Other, LOST);
const SPACE: &str = "No space left on device";

pub type Result<T> = core::result::Result<T, Problem>;
pub type Files = FileSystem<Disk>;
pub type File<'a> = fatfs::File<'a, Disk>;

pub struct Parts {
    pub spi: chip::SPI3<'static>,
    pub clock: chip::GPIO18<'static>,
    pub out: chip::GPIO23<'static>,
    pub input: chip::GPIO19<'static>,
    pub select: chip::GPIO5<'static>,
}

struct Bus {
    spi: Spi<'static, Blocking>,
    select: Output<'static>,
}

impl embedded_hal::spi::ErrorType for Bus {
    type Error = esp_hal::spi::Error;
}

impl embedded_hal::spi::SpiDevice for Bus {
    fn transaction(&mut self, steps: &mut [embedded_hal::spi::Operation<'_, u8>]) -> core::result::Result<(), Self::Error> {
        use embedded_hal::spi::{Operation, SpiBus};
        self.select.set_low();
        let mut done = Ok(());
        for step in steps {
            done = done.and_then(|()| match step {
                Operation::Read(out) => SpiBus::read(&mut self.spi, out),
                Operation::Write(bytes) => SpiBus::write(&mut self.spi, bytes),
                Operation::Transfer(out, bytes) => SpiBus::transfer(&mut self.spi, out, bytes),
                Operation::TransferInPlace(bytes) => SpiBus::transfer_in_place(&mut self.spi, bytes),
                Operation::DelayNs(time) => {
                    Delay::new().delay_nanos(*time);
                    Ok(())
                }
            });
        }
        done = done.and_then(|()| SpiBus::flush(&mut self.spi));
        self.select.set_high();
        done
    }
}

type Card = SdCard<Bus, Delay>;

struct Slot {
    card: Option<Card>,
    adding: Option<Adding>,
}

static CARD: Mutex<CriticalSectionRawMutex, Slot> = Mutex::new(Slot { card: None, adding: None });

/// The card, for one job at a time.
struct Held(MutexGuard<'static, CriticalSectionRawMutex, Slot>);

impl Held {
    fn read(&self, blocks: &mut [Block], at: u32) -> core_io::Result<()> {
        self.0.card.as_ref().and_then(|card| card.read(blocks, BlockIdx(at)).ok()).ok_or(LOST_CARD)
    }

    fn write(&self, blocks: &[Block], at: u32) -> core_io::Result<()> {
        self.0.card.as_ref().and_then(|card| card.write(blocks, BlockIdx(at)).ok()).ok_or(LOST_CARD)
    }
}

/// A file that gets longer piece by piece, as the last piece left it. To open
/// the card and look for the end of the file takes longer than a piece does, so
/// that happens once. All of the file is on the card by then; only how much is
/// free is not. In between others can have the card, and who opens it ends this
/// first.
struct Adding {
    path: String,
    place: fatfs::Place,
    files: Files,
    since: Instant,
}

impl Adding {
    fn end(self, card: Held) {
        self.files.disk().card = Some(card);
        // Without the card there is nothing to do about it.
        let _ = self.files.unmount();
    }
}

/// Is asked every second: ends a file that got no more for a while.
pub fn tidy() {
    const WAITS: Duration = Duration::from_secs(1);
    if let Ok(mut card) = CARD.try_lock().map(Held)
        && let Some(adding) = card.0.adding.take_if(|adding| adding.since.elapsed() >= WAITS)
    {
        adding.end(card);
    }
}

/// Everything is on the card after this, for when the power goes.
pub async fn settle() {
    let mut card = Held(CARD.lock().await);
    if let Some(adding) = card.0.adding.take() {
        adding.end(card);
    }
}

/// The card starts slowly, and is fast once it answers.
fn speed(khz: u32) -> Config {
    Config::default().with_frequency(Rate::from_khz(khz)).with_mode(Mode::_0)
}

pub fn install(parts: Parts) {
    let Ok(spi) = Spi::new(parts.spi, speed(400)) else { return };
    let spi = spi.with_sck(parts.clock).with_mosi(parts.out).with_miso(parts.input);
    let select = Output::new(parts.select, Level::High, OutputConfig::default());
    if let Ok(mut place) = CARD.try_lock() {
        *place = Slot { card: Some(SdCard::new(Bus { spi, select }, Delay::new())), adding: None };
    }
}

/// The sector that was used last.
static LAST: AtomicU32 = AtomicU32::new(0);

struct Sector {
    at: u32,
    changed: bool,
    used: u32,
    block: Block,
}

/// The part of the card with files, as FAT code wants it: any bytes of it.
/// The sectors that were used last stay here, because it asks for a few bytes
/// at a time.
pub struct Disk {
    /// Not while this waits for more of a file.
    card: Option<Held>,
    first: u32,
    sectors: u32,
    place: u64,
    kept: Vec<Sector>,
    turn: u32,
    run: Vec<Block>,
}

impl Disk {
    fn save(&mut self, index: usize) -> core_io::Result<()> {
        let sector = &mut self.kept[index];
        if sector.changed {
            self.card.as_ref().ok_or(LOST_CARD)?.write(core::slice::from_ref(&sector.block), self.first + sector.at)?;
            sector.changed = false;
        }
        Ok(())
    }

    fn sector(&mut self, at: u32) -> core_io::Result<&mut Sector> {
        LAST.store(at, Ordering::Relaxed);
        self.turn += 1;
        let index = match self.kept.iter().position(|sector| sector.at == at) {
            Some(index) => index,
            None => {
                let index = if self.kept.len() < KEPT {
                    self.kept.push(Sector { at: u32::MAX, changed: false, used: 0, block: Block::new() });
                    self.kept.len() - 1
                } else {
                    (0..KEPT).min_by_key(|index| self.kept[*index].used).unwrap_or(0)
                };
                self.save(index)?;
                let sector = &mut self.kept[index];
                sector.at = u32::MAX;
                self.card.as_ref().ok_or(LOST_CARD)?.read(core::slice::from_mut(&mut sector.block), self.first + at)?;
                sector.at = at;
                index
            }
        };
        self.kept[index].used = self.turn;
        Ok(&mut self.kept[index])
    }

    /// Whole sectors go past the ones that are kept. Gives how many.
    fn whole(&mut self, bytes: usize) -> Option<(u32, usize)> {
        let at = (self.place / SECTOR as u64) as u32;
        let count = (bytes / SECTOR).min(self.run.len()).min(self.sectors.saturating_sub(at) as usize);
        (self.place % SECTOR as u64 == 0 && count > 1).then_some((at, count))
    }

    fn room(&self) -> core_io::Result<(u32, usize)> {
        let at = (self.place / SECTOR as u64) as u32;
        if at >= self.sectors {
            return Err(core_io::Error::new(core_io::ErrorKind::UnexpectedEof, "past the end of the card"));
        }
        Ok((at, (self.place % SECTOR as u64) as usize))
    }
}

impl Read for Disk {
    fn read(&mut self, out: &mut [u8]) -> core_io::Result<usize> {
        let count = if let Some((at, count)) = self.whole(out.len()) {
            for index in 0..self.kept.len() {
                if (at..at + count as u32).contains(&self.kept[index].at) {
                    self.save(index)?;
                }
            }
            self.card.as_ref().ok_or(LOST_CARD)?.read(&mut self.run[..count], self.first + at)?;
            for (part, block) in out.chunks_exact_mut(SECTOR).zip(&self.run[..count]) {
                part.copy_from_slice(&block.contents);
            }
            count * SECTOR
        } else {
            let (at, from) = self.room()?;
            let count = out.len().min(SECTOR - from);
            out[..count].copy_from_slice(&self.sector(at)?.block.contents[from..from + count]);
            count
        };
        self.place += count as u64;
        Ok(count)
    }
}

impl Write for Disk {
    fn write(&mut self, bytes: &[u8]) -> core_io::Result<usize> {
        let count = if let Some((at, count)) = self.whole(bytes.len()) {
            self.kept.retain(|sector| !(at..at + count as u32).contains(&sector.at));
            for (part, block) in bytes.chunks_exact(SECTOR).zip(&mut self.run[..count]) {
                block.contents.copy_from_slice(part);
            }
            self.card.as_ref().ok_or(LOST_CARD)?.write(&self.run[..count], self.first + at)?;
            count * SECTOR
        } else {
            let (at, from) = self.room()?;
            let count = bytes.len().min(SECTOR - from);
            let sector = self.sector(at)?;
            sector.block.contents[from..from + count].copy_from_slice(&bytes[..count]);
            sector.changed = true;
            count
        };
        self.place += count as u64;
        Ok(count)
    }

    /// From front to back: where the parts of a file are comes before the
    /// folder that says how long it is. When the power goes in between, the file
    /// is shorter instead of not whole.
    fn flush(&mut self) -> core_io::Result<()> {
        let next = |kept: &[Sector]| (0..kept.len()).filter(|index| kept[*index].changed).min_by_key(|index| kept[*index].at);
        while let Some(index) = next(&self.kept) {
            self.save(index)?;
        }
        Ok(())
    }
}

/// The last sectors could not be written.
static UNSAVED: AtomicBool = AtomicBool::new(false);

impl Drop for Disk {
    fn drop(&mut self) {
        UNSAVED.store(self.flush().is_err(), Ordering::Relaxed);
    }
}

impl Seek for Disk {
    fn seek(&mut self, to: SeekFrom) -> core_io::Result<u64> {
        let end = u64::from(self.sectors) * SECTOR as u64;
        let place = match to {
            SeekFrom::Start(place) => Some(place),
            SeekFrom::End(by) => end.checked_add_signed(by),
            SeekFrom::Current(by) => self.place.checked_add_signed(by),
        };
        self.place = place
            .filter(|place| *place <= end)
            .ok_or(core_io::Error::new(core_io::ErrorKind::InvalidInput, "past the end of the card"))?;
        Ok(self.place)
    }
}

/// Quarters of an hour from UTC, first as on a new board: files get the time
/// of here, as FAT wants.
static ZONE: AtomicI32 = AtomicI32::new(4);

pub fn set_zone(quarters: i8) {
    ZONE.store(quarters.into(), Ordering::Relaxed);
}

/// As it is written behind a time.
pub fn zone() -> String {
    let minutes = ZONE.load(Ordering::Relaxed) * 15;
    let sign = if minutes < 0 { '-' } else { '+' };
    format!("{sign}{:02}:{:02}", minutes.abs() / 60, minutes.abs() % 60)
}

/// The time of here, when the board knows it.
pub fn local_time() -> Option<DateTime> {
    let here = crate::usage::now()?.checked_add_signed(i64::from(ZONE.load(Ordering::Relaxed)) * 900)?;
    let (days, rest) = ((here / 86_400) as u32, (here % 86_400) as u32);
    // Days since the year 0, in years that start in March.
    let days = days + 719_468;
    let era = days / 146_097;
    let day_of_era = days % 146_097;
    let year = (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year + year / 4 - year / 100);
    let from_march = (5 * day_of_year + 2) / 153;
    let month = if from_march < 10 { from_march + 3 } else { from_march - 9 };
    let date = Date {
        year: (year + era * 400 + u32::from(month <= 2)) as u16,
        month: month as u16,
        day: (day_of_year - (153 * from_march + 2) / 5 + 1) as u16,
    };
    let time = Time { hour: (rest / 3600) as u16, min: (rest / 60 % 60) as u16, sec: (rest % 60) as u16, millis: 0 };
    Some(DateTime { date, time })
}

#[derive(Debug)]
struct Clock;

impl TimeProvider for Clock {
    fn get_current_date(&self) -> Date {
        self.get_current_date_time().date
    }

    fn get_current_date_time(&self) -> DateTime {
        local_time().unwrap_or(DateTime {
            date: Date { year: 1980, month: 1, day: 1 },
            time: Time { hour: 0, min: 0, sec: 0, millis: 0 },
        })
    }
}

pub fn wrong(error: core_io::Error) -> Problem {
    match (error.kind(), error.text()) {
        (core_io::ErrorKind::AlreadyExists, _) => Problem::Exists,
        (_, LOST) => Problem::NoCard,
        (_, SPACE) => Problem::Full,
        (_, text) if text.starts_with("File name") => Problem::NotUsable,
        (core_io::ErrorKind::UnexpectedEof, _) => Problem::Damaged,
        _ => Problem::Other,
    }
}

/// Sends an order to the card, and gives its first answer: 0xff is none.
fn order(bus: &mut Bus, bytes: [u8; 6]) -> u8 {
    use embedded_hal::spi::SpiBus;
    bus.select.set_low();
    let mut answer = [0xff; 8];
    let sent = SpiBus::write(&mut bus.spi, &bytes).and_then(|()| SpiBus::transfer_in_place(&mut bus.spi, &mut answer));
    bus.select.set_high();
    // The card lets go of the line after one more byte.
    let _ = SpiBus::write(&mut bus.spi, &[0xff]);
    let _ = SpiBus::flush(&mut bus.spi);
    if sent.is_err() { 0xff } else { answer.into_iter().find(|byte| byte & 0x80 == 0).unwrap_or(0xff) }
}

/// Whether the card that was opened is still in. This is asked often, so it
/// only wants to know how the card is.
async fn is_in() -> bool {
    const STATUS: [u8; 6] = [0x4d, 0, 0, 0, 0, 0x0d];
    let held = Held(CARD.lock().await);
    held.0.card.as_ref().is_some_and(|card| card.spi(|bus| order(bus, STATUS) != 0xff || order(bus, STATUS) != 0xff))
}

/// Without a card the driver tries for more than half a second, with all else
/// on hold. This is known in a few milliseconds.
async fn wakes(card: &Card) -> bool {
    const REST: [u8; 6] = [0x40, 0, 0, 0, 0, 0x95];
    for _ in 0..10 {
        if card.spi(|bus| order(bus, REST)) == 1 {
            return true;
        }
        embassy_time::Timer::after_millis(2).await;
    }
    false
}

/// How often a card was woken: it can be another one since, or have changed.
static WOKEN: AtomicU32 = AtomicU32::new(0);

/// Wakes the card that is in now. Gives how many sectors it has.
async fn begin() -> Result<(Held, u32)> {
    settle().await;
    let held = Held(CARD.lock().await);
    // Only whoever has the card counts, so that it knows its own number.
    WOKEN.fetch_add(1, Ordering::Relaxed);
    let card = held.0.card.as_ref().ok_or(Problem::NoCard)?;
    card.mark_card_uninit();
    card.spi(|bus| {
        let _ = bus.spi.apply_config(&speed(400));
        bus.select.set_high();
        // It wants to hear the clock before the first order.
        let _ = bus.spi.write(&[0xff; 16]);
        let _ = embedded_hal::spi::SpiBus::flush(&mut bus.spi);
    });
    if !wakes(card).await {
        return Err(Problem::NoCard);
    }
    let bytes = card.num_bytes().map_err(|_| Problem::NoCard)?;
    card.spi(|bus| {
        let _ = bus.spi.apply_config(&speed(20_000));
    });
    Ok((held, (bytes / SECTOR as u64).min(u32::MAX.into()) as u32))
}

fn number(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

/// Where the FAT is: on most cards in a partition.
fn find(card: &Held, sectors: u32) -> Result<(u32, u32)> {
    let mut block = [Block::new()];
    card.read(&mut block, 0).map_err(wrong)?;
    let start = &block[0].contents;
    if start[510..] != [0x55, 0xaa] {
        return Err(Problem::OtherCard);
    }
    if matches!(start[0], 0xeb | 0xe9) && (&start[54..57] == b"FAT" || &start[82..85] == b"FAT") {
        return Ok((0, sectors));
    }
    start[446..510]
        .chunks_exact(16)
        .find(|part| matches!(part[4], 0x01 | 0x04 | 0x06 | 0x0b | 0x0c | 0x0e))
        .map(|part| (number(&part[8..]), number(&part[12..])))
        .filter(|(first, count)| *first > 0 && first.checked_add(*count).is_some_and(|end| end <= sectors))
        .ok_or(Problem::OtherCard)
}

pub async fn open() -> Result<Files> {
    let (card, sectors) = begin().await?;
    let (first, sectors) = find(&card, sectors)?;
    open_with(card, first, sectors)
}

fn open_with(card: Held, first: u32, sectors: u32) -> Result<Files> {
    static CLOCK: Clock = Clock;
    let mut kept = Vec::new();
    kept.try_reserve_exact(KEPT).map_err(|_| Problem::Memory)?;
    let disk = Disk { card: Some(card), first, sectors, place: 0, kept, turn: 0, run: some()? };
    FileSystem::new(disk, FsOptions::new().time_provider(&CLOCK)).map_err(|error| match wrong(error) {
        Problem::NoCard => Problem::NoCard,
        _ => Problem::OtherCard,
    })
}

/// Only after this is everything on the card.
pub fn close(files: Files) -> Result<()> {
    files.unmount().map_err(wrong)?;
    if UNSAVED.load(Ordering::Relaxed) { Err(Problem::NoCard) } else { Ok(()) }
}

/// A place without the first /, as the FAT code wants it.
pub fn inside(path: &str) -> &str {
    path.trim_matches('/')
}

fn parted(path: &str) -> (&str, &str) {
    inside(path).rsplit_once('/').unwrap_or(("", inside(path)))
}

fn joined(folder: &str, name: &str) -> String {
    let folder = inside(folder);
    if folder.is_empty() { name.into() } else { format!("{folder}/{name}") }
}

/// What has this name; upper and lower case are the same to FAT.
fn look(files: &Files, path: &str) -> Result<Option<Row>> {
    let (folder, name) = parted(path);
    let name = name.to_lowercase();
    Ok(rows(files, folder)?.find(|row| row.as_ref().map_or(true, |row| row.name.to_lowercase() == name)).transpose()?)
}

fn rows<'a>(files: &'a Files, folder: &str) -> Result<impl Iterator<Item = Result<Row>> + 'a> {
    let root = files.root_dir();
    let folder = if folder.is_empty() { root } else { root.open_dir(folder).map_err(wrong)? };
    Ok(folder.iter().filter_map(|entry| {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => return Some(Err(wrong(error))),
        };
        let name = entry.file_name();
        if name == "." || name == ".." {
            return None;
        }
        let DateTime { date, time } = entry.modified();
        let day = date.year.saturating_sub(1980) << 9 | date.month << 5 | date.day;
        let moment = time.hour << 11 | time.min << 5 | time.sec / 2;
        Some(Ok(Row {
            name,
            folder: entry.is_dir(),
            bytes: entry.len().min(u32::MAX.into()) as u32,
            changed: u32::from(day) << 16 | u32::from(moment),
            place: String::new(),
        }))
    }))
}

/// When something changed, in seconds since 1970.
fn unix(changed: u32) -> i64 {
    let part = |from: u32, bits: u32| i64::from(changed >> from & ((1 << bits) - 1));
    // Years that start in March, so that a leap day is the last.
    let from_march = (part(21, 4) + 9) % 12;
    let year = 1980 + part(25, 7) - i64::from(from_march >= 10);
    let days = 365 * year + year / 4 - year / 100 + year / 400 + (153 * from_march + 2) / 5 + part(16, 5) - 1 - 719_468;
    let seconds = part(11, 5) * 3600 + part(5, 6) * 60 + part(0, 5) * 2;
    days * 86_400 + seconds - i64::from(ZONE.load(Ordering::Relaxed)) * 900
}

/// Windows makes this folder on every card.
const TRASH: &str = "System Volume Information";

/// Something that computers and phones keep there for themselves.
fn hidden(name: &str) -> bool {
    name.starts_with('.') || name == TRASH
}

fn ends(name: &str, end: &str) -> bool {
    name.len().checked_sub(end.len()).and_then(|at| name.get(at..)).is_some_and(|last| last.eq_ignore_ascii_case(end))
}

/// A name in the folder that nothing has yet: `name`, or with a number.
pub fn free_name(files: &Files, folder: &str, name: &str) -> Result<String> {
    let (start, end) = name.rfind('.').filter(|at| *at > 0).map_or((name, ""), |at| name.split_at(at));
    for number in 1..1000 {
        let path = joined(folder, &if number == 1 { name.into() } else { format!("{start} ({number}){end}") });
        if look(files, &path)?.is_none() {
            return Ok(path);
        }
    }
    Err(Problem::Exists)
}

fn in_order(all: &mut [(String, Row)], order: Order) {
    let place = |row: &Row| match order {
        Order::Name => 0,
        Order::New => u32::MAX - row.changed,
        Order::Large => u32::MAX - row.bytes,
    };
    all.sort_unstable_by(|(a, x), (b, y)| (!x.folder, place(x), a).cmp(&(!y.folder, place(y), b)));
}

fn list(files: &Files, folder: &str, order: Order, first: usize, count: usize) -> Result<Reply> {
    let mut all: Vec<(String, Row)> = Vec::new();
    for row in rows(files, inside(folder))? {
        let row = row?;
        if hidden(&row.name) {
            continue;
        }
        if all.len() == MOST || esp_alloc::HEAP.free() < 40 * 1024 {
            break;
        }
        all.push((row.name.to_lowercase(), row));
    }
    in_order(&mut all, order);
    let total = all.len();
    let page = all.into_iter().skip(first).take(count);
    Ok(Reply::Files { rows: page.map(|(_, row)| Row { place: folder.into(), ..row }).collect(), total, first })
}

/// What has this in its name, also in the folders of this folder.
async fn search(files: &Files, folder: &str, find: &str, order: Order) -> Result<Reply> {
    let find = find.to_lowercase();
    let mut found = Vec::new();
    let mut folders = Vec::from([String::from(folder)]);
    'all: while let Some(folder) = folders.pop() {
        for (count, row) in rows(files, inside(&folder))?.enumerate() {
            let row = row?;
            if count % 32 == 31 {
                pause().await?;
            }
            if hidden(&row.name) {
                continue;
            }
            if row.folder && folders.len() < MOST {
                folders.push(format!("{folder}/{}", row.name));
            }
            let name = row.name.to_lowercase();
            if name.contains(&find) {
                found.push((name, Row { place: folder.clone(), ..row }));
                if found.len() == HITS {
                    break 'all;
                }
            }
        }
        pause().await?;
    }
    in_order(&mut found, order);
    // All of them at once, so that it does not search again for the next.
    let rows: Vec<Row> = found.into_iter().map(|(_, row)| row).collect();
    Ok(Reply::Files { total: rows.len(), rows, first: 0 })
}

/// Lets the rest of the board go on. An error when somebody wants this to
/// end; the reply says so then, whatever the error is.
async fn pause() -> Result<()> {
    yield_now().await;
    if in_a_hurry() { Err(Problem::Other) } else { Ok(()) }
}

fn buffer(count: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(count).map_err(|_| Problem::Memory)?;
    bytes.resize(count, 0);
    Ok(bytes)
}

/// All of a folder: where it is, seen from there, and what it is. A folder
/// comes before what is in it.
async fn tree(files: &Files, path: &str) -> Result<Vec<(String, bool, u32)>> {
    let start = look(files, path)?.ok_or(Problem::Other)?;
    let mut found = Vec::from([(String::new(), start.folder, start.bytes)]);
    let mut at = 0;
    while at < found.len() {
        if found[at].1 {
            let folder = found[at].0.clone();
            for row in rows(files, &joined(path, &folder).trim_end_matches('/'))? {
                let row = row?;
                if found.len() == MOST {
                    return Err(Problem::TooLarge);
                }
                found.push((joined(&folder, &row.name), row.folder, row.bytes));
            }
            yield_now().await;
        }
        at += 1;
    }
    Ok(found)
}

async fn copy(files: &Files, from: &str, to: &str, progress: &mut impl FnMut(usize)) -> Result<()> {
    let root = files.root_dir();
    let mut source = root.open_file(from).map_err(wrong)?;
    let mut target = root.create_file(to).map_err(wrong)?;
    let mut piece = buffer(PIECE)?;
    loop {
        let mut filled = 0;
        while filled < PIECE {
            match source.read(&mut piece[filled..]).map_err(wrong)? {
                0 => break,
                count => filled += count,
            }
        }
        target.write_all(&piece[..filled]).map_err(wrong)?;
        progress(filled);
        pause().await?;
        if filled < PIECE {
            return target.flush().map_err(wrong);
        }
    }
}

/// With `stops` somebody can end it halfway.
async fn delete(files: &Files, path: &str, stops: bool) -> Result<()> {
    for (place, ..) in tree(files, path).await?.iter().rev() {
        let path = joined(path, place);
        files.root_dir().remove(path.trim_end_matches('/')).map_err(wrong)?;
        let go_on = pause().await;
        if stops {
            go_on?;
        }
    }
    Ok(())
}

async fn carry(files: &Files, from: &[String], to: &str, keep: bool) -> Result<()> {
    // All of it is looked at first, so that nothing is done by half.
    let mut work = Vec::new();
    let mut bytes = 0u64;
    for from in from.iter().map(|path| inside(path)) {
        let (folder, name) = parted(from);
        let same = folder.eq_ignore_ascii_case(inside(to));
        if same && !keep {
            continue;
        }
        let parts = tree(files, from).await?;
        // A folder does not go into itself.
        let own = format!("{}/", from.to_lowercase());
        if parts[0].1 && format!("{}/", inside(to).to_lowercase()).starts_with(&own) {
            return Err(Problem::NotUsable);
        }
        let target = if same { free_name(files, to, name)? } else { joined(to, name) };
        if look(files, &target)?.is_some() {
            return Err(Problem::Exists);
        }
        bytes += parts.iter().map(|part| u64::from(part.2)).sum::<u64>();
        work.push((from, target, parts));
    }
    let root = files.root_dir();
    let mut done = 0u64;
    for (from, target, parts) in work {
        let mut result = Ok(());
        for (place, folder, _) in &parts {
            let [from, target] = [joined(from, place), joined(&target, place)];
            let [from, target] = [from.trim_end_matches('/'), target.trim_end_matches('/')];
            result = if *folder {
                root.create_dir(target).map(drop).map_err(wrong)
            } else if keep {
                copy(files, from, target, &mut |count| {
                    done += count as u64;
                    copied(Some((done * 100 / bytes.max(1)) as u8));
                })
                .await
            } else {
                root.rename(from, &root, target).map_err(wrong)
            };
            if result.is_err() {
                break;
            }
            yield_now().await;
        }
        if result.is_err() && keep {
            // Half a copy is of no use to anybody.
            let _ = delete(files, &target, false).await;
        }
        result?;
        if !keep {
            // Only the folders are left; what was a file has moved.
            for (place, ..) in parts.iter().rev().filter(|part| part.1) {
                root.remove(joined(from, place).trim_end_matches('/')).map_err(wrong)?;
            }
        }
    }
    Ok(())
}

fn rename(files: &Files, path: &str, name: &str) -> Result<()> {
    let (folder, now) = parted(path);
    let target = joined(folder, name);
    if name == now {
        return Ok(());
    }
    let root = files.root_dir();
    // Only another case is still the same name.
    if name.to_lowercase() == now.to_lowercase() {
        let between = free_name(files, folder, "between")?;
        root.rename(inside(path), &root, &between).map_err(wrong)?;
        return root.rename(&between, &root, &target).map_err(wrong);
    }
    root.rename(inside(path), &root, &target).map_err(wrong)
}

/// A file on the card that is read in whole sectors, which is much faster.
struct Reader<'a> {
    file: File<'a>,
    kept: Vec<u8>,
    at: usize,
    count: usize,
}

impl<'a> Reader<'a> {
    fn new(file: File<'a>, kept: usize) -> Result<Self> {
        Ok(Self { file, kept: buffer(kept)?, at: 0, count: 0 })
    }

    fn read(&mut self, out: &mut [u8]) -> Result<usize> {
        if self.at == self.count {
            (self.at, self.count) = (0, 0);
            while self.count < self.kept.len() {
                match self.file.read(&mut self.kept[self.count..]).map_err(wrong)? {
                    0 => break,
                    count => self.count += count,
                }
            }
        }
        let count = out.len().min(self.count - self.at);
        out[..count].copy_from_slice(&self.kept[self.at..self.at + count]);
        self.at += count;
        Ok(count)
    }

    fn fill(&mut self, mut out: &mut [u8]) -> Result<()> {
        while !out.is_empty() {
            let count = self.read(out)?;
            if count == 0 {
                return Err(Problem::BadFile);
            }
            out = &mut out[count..];
        }
        Ok(())
    }
}

/// The same for one that is written.
struct Writer<'a> {
    file: File<'a>,
    kept: Vec<u8>,
    at: usize,
}

impl<'a> Writer<'a> {
    fn new(file: File<'a>) -> Result<Self> {
        Ok(Self { file, kept: buffer(PIECE)?, at: 0 })
    }

    fn write(&mut self, mut bytes: &[u8]) -> Result<()> {
        while !bytes.is_empty() {
            let count = bytes.len().min(PIECE - self.at);
            self.kept[self.at..self.at + count].copy_from_slice(&bytes[..count]);
            (self.at, bytes) = (self.at + count, &bytes[count..]);
            if self.at == PIECE {
                self.file.write_all(&self.kept).map_err(wrong)?;
                self.at = 0;
            }
        }
        Ok(())
    }

    fn end(mut self) -> Result<()> {
        self.file.write_all(&self.kept[..self.at]).map_err(wrong)?;
        self.file.flush().map_err(wrong)
    }
}

/// The keys for files in the vault.
pub type Keys = Vec<Zeroizing<Vec<u8>>>;

type Fill<'a> = Box<dyn FnMut(&mut [u8]) -> Result<()> + 'a>;

/// What is in a file, encrypted or not.
enum Contents<'a> {
    Plain(Reader<'a>),
    Sealed(Box<OpenFile<Fill<'a>>>),
}

fn bad(error: FileError<Problem>) -> Problem {
    match error {
        FileError::Unknown => Problem::NotUsable,
        FileError::OtherKey => Problem::OtherKey,
        FileError::Damaged => Problem::BadFile,
        FileError::Place(problem) => problem,
    }
}

/// An encrypted file, and what it says about itself.
fn unlocked<'a>(files: &'a Files, path: &str, keys: &Keys, kept: usize) -> Result<(OpenFile<Fill<'a>>, serde_json::Value)> {
    let mut file = files.root_dir().open_file(inside(path)).map_err(wrong)?;
    let size = file.seek(SeekFrom::End(0)).map_err(wrong)?;
    file.seek(SeekFrom::Start(0)).map_err(wrong)?;
    let mut reader = Reader::new(file, kept)?;
    let fill: Fill = Box::new(move |out| reader.fill(out));
    let key = |id: &[u8; 8]| keys.iter().find(|key| key_id(key) == *id).cloned();
    let (file, about) = OpenFile::new(fill, size, key).map_err(bad)?;
    let about: serde_json::Value = serde_json::from_slice(&about).map_err(|_| Problem::BadFile)?;
    if about["folder"] == true {
        // A folder is in there as an archive, which only the app opens.
        return Err(Problem::NotUsable);
    }
    Ok((file, about))
}

impl<'a> Contents<'a> {
    fn open(files: &'a Files, path: &str, keys: &Keys, kept: usize) -> Result<Self> {
        if ends(path, ENCRYPTED) {
            return Ok(Self::Sealed(Box::new(unlocked(files, path, keys, kept)?.0)));
        }
        Ok(Self::Plain(Reader::new(files.root_dir().open_file(inside(path)).map_err(wrong)?, kept)?))
    }
}

impl Source for Contents<'_> {
    type Error = Problem;

    fn read(&mut self, out: &mut [u8]) -> Result<usize> {
        if in_a_hurry() {
            return Err(Problem::Other);
        }
        match self {
            Self::Plain(file) => file.read(out),
            Self::Sealed(file) => file.read(out).map_err(bad),
        }
    }
}

/// The start of a text; most are not longer than that.
async fn text(files: &Files, path: &str, keys: &Keys) -> Result<Reply> {
    let mut file = Contents::open(files, path, keys, PIECE)?;
    let mut bytes = Zeroizing::new(buffer(TEXT)?);
    let mut filled = 0;
    while filled < TEXT {
        match file.read(&mut bytes[filled..])? {
            0 => break,
            count => filled += count,
        }
        yield_now().await;
    }
    bytes.truncate(filled);
    if filled == TEXT && file.read(&mut [0])? > 0 {
        // Not in the middle of a letter.
        if let Err(error) = core::str::from_utf8(&bytes)
            && error.error_len().is_none()
        {
            let end = error.valid_up_to();
            bytes.truncate(end);
        }
        let end = bytes.len().saturating_sub(4);
        let end = core::str::from_utf8(&bytes).map_or(end, |text| text.floor_char_boundary(end));
        bytes.truncate(end);
        bytes.extend_from_slice("\n…".as_bytes());
    }
    Ok(crate::commands::plain(&bytes))
}

/// Parts of a photo, on their way to the screen. One without points is a
/// black screen.
pub static BANDS: Channel<CriticalSectionRawMutex, Band, 1> = Channel::new();

/// The photos of a folder, by name.
fn photos(files: &Files, folder: &str) -> Result<Vec<String>> {
    let mut all = Vec::new();
    for row in rows(files, folder)? {
        let row = row?;
        if !row.folder && !hidden(&row.name) && row.photo() && all.len() < MOST {
            all.push(row.name);
        }
    }
    all.sort_unstable_by_key(|name| name.to_lowercase());
    Ok(all)
}

async fn photo(files: &Files, path: &str, step: i8, room: (i32, i32), keys: &Keys) -> Result<Reply> {
    let (folder, name) = parted(path);
    if step == 0 {
        show(files, path, room, keys).await?;
        return Ok(Reply::Photo(path.into()));
    }
    let all = photos(files, folder)?;
    let here = all.iter().position(|other| other == name).unwrap_or(0) as isize;
    let mut result = Err(Problem::NotPhoto);
    for far in 1..=all.len() as isize {
        let next = (here + far * isize::from(step)).rem_euclid(all.len() as isize);
        let path = format!("/{}", joined(folder, &all[next as usize]));
        result = show(files, &path, room, keys).await.map(|()| Reply::Photo(path));
        // One that cannot be shown is not in the way of the others.
        if !matches!(result, Err(Problem::NotPhoto | Problem::BadFile | Problem::NotUsable | Problem::OtherKey)) {
            break;
        }
    }
    result
}

async fn show(files: &Files, path: &str, room: (i32, i32), keys: &Keys) -> Result<()> {
    let not = |error| match error {
        Wrong::Unknown => Problem::NotPhoto,
        Wrong::Damaged => Problem::BadFile,
        Wrong::Memory => Problem::Memory,
        Wrong::Source(problem) => problem,
    };
    let mut photo = Photo::open(Contents::open(files, path, keys, PIECE / 2)?, room).map_err(not)?;
    BANDS.send(Band { at: rect(0, 0, room.0, room.1), points: Vec::new() }).await;
    while let Some(band) = photo.band().map_err(not)? {
        if !band.points.is_empty() {
            BANDS.send(band).await;
        }
        pause().await?;
    }
    Ok(())
}

/// How far a lot of files is.
struct Progress {
    done: u64,
    all: u64,
}

impl Progress {
    fn add(&mut self, count: usize) {
        self.done += count as u64;
        copied(Some((self.done * 100 / self.all.max(1)).min(100) as u8));
    }
}

/// Encrypts files as the app does. Of a folder that is all that is in it.
async fn seal(files: &Files, paths: &[String], keys: &Keys) -> Result<()> {
    let key = keys.first().ok_or(Problem::Other)?;
    let mut work = Vec::new();
    for path in paths {
        for (place, folder, _) in tree(files, inside(path)).await? {
            let path = joined(inside(path), &place);
            let path = path.trim_end_matches('/');
            if !folder && !hidden(parted(path).1) && !ends(path, ENCRYPTED) && !ends(path, BACKUP) {
                work.push(String::from(path));
            }
        }
        pause().await?;
    }
    if work.is_empty() {
        return Err(Problem::NotUsable);
    }
    let mut rows = Vec::with_capacity(work.len());
    for path in &work {
        rows.push(look(files, path)?.ok_or(Problem::Other)?);
    }
    // It is written, and then read to see that it is good.
    let all = rows.iter().map(|row| u64::from(row.bytes) * 2).sum();
    let mut progress = Progress { done: 0, all };
    for (path, row) in work.iter().zip(&rows) {
        let (folder, name) = parted(path);
        let target = free_name(files, folder, &format!("{name}{ENCRYPTED}"))?;
        let result = seal_one(files, path, row, &target, key, keys, &mut progress).await;
        if result.is_err() {
            let _ = files.root_dir().remove(&target);
        }
        result?;
        files.root_dir().remove(path).map_err(wrong)?;
    }
    Ok(())
}

async fn seal_one(
    files: &Files,
    path: &str,
    row: &Row,
    target: &str,
    key: &[u8],
    keys: &Keys,
    progress: &mut Progress,
) -> Result<()> {
    let mut source = files.root_dir().open_file(path).map_err(wrong)?;
    let mut target_file = Writer::new(files.root_dir().create_file(target).map_err(wrong)?)?;
    let about = serde_json::json!({ "name": row.name, "size": row.bytes, "modified": unix(row.changed) });
    let about = Zeroizing::new(serde_json::to_vec(&about).map_err(|_| Problem::Other)?);
    let mut salt = [0; 32];
    crate::entropy::random(&mut salt);
    let mut sealed = SealFile::new(|bytes: &[u8]| target_file.write(bytes), key, &salt, about, row.bytes.into())?;
    let mut piece = Zeroizing::new(buffer(PIECE)?);
    while !sealed.done() {
        let count = source.read(&mut piece).map_err(wrong)?;
        if count == 0 {
            return Err(Problem::BadFile);
        }
        sealed.write(&mut piece[..count])?;
        progress.add(count);
        pause().await?;
    }
    drop(sealed);
    target_file.end()?;
    drop(source);
    let (mut file, _) = unlocked(files, target, keys, PIECE)?;
    let mut size = 0;
    loop {
        let count = file.read(&mut piece).map_err(bad)?;
        if count == 0 {
            break;
        }
        size += count as u64;
        progress.add(count);
        pause().await?;
    }
    if size == u64::from(row.bytes) { Ok(()) } else { Err(Problem::BadFile) }
}

/// Makes the readable file next to an encrypted one, which stays.
async fn unseal(files: &Files, path: &str, keys: &Keys) -> Result<()> {
    let (mut file, about) = unlocked(files, path, keys, PIECE)?;
    let (folder, name) = parted(path);
    // The name comes out of the file, so it can be anything.
    let own = about["name"].as_str().unwrap_or_default().rsplit(['/', '\\']).next().unwrap_or_default();
    let own: String = own.chars().filter(|sign| !sign.is_control() && !"<>:\"|?*".contains(*sign)).collect();
    let own = own.trim_end_matches(['.', ' ']).trim_start();
    let own = if own.is_empty() { &name[..name.len() - ENCRYPTED.len()] } else { own };
    let target = free_name(files, folder, own)?;
    let mut progress = Progress { done: 0, all: file.left() };
    let result = async {
        let mut out = Writer::new(files.root_dir().create_file(&target).map_err(wrong)?)?;
        let mut piece = Zeroizing::new(buffer(PIECE)?);
        loop {
            let count = file.read(&mut piece).map_err(bad)?;
            if count == 0 {
                return out.end();
            }
            out.write(&piece[..count])?;
            progress.add(count);
            pause().await?;
        }
    };
    let result = result.await;
    if result.is_err() {
        let _ = files.root_dir().remove(&target);
    }
    result
}

/// All of a small file.
pub fn read(files: &Files, path: &str, most: u64) -> Result<Vec<u8>> {
    let mut file = files.root_dir().open_file(inside(path)).map_err(wrong)?;
    let size = file.seek(SeekFrom::End(0)).map_err(wrong)?;
    if size > most {
        return Err(Problem::TooLarge);
    }
    file.seek(SeekFrom::Start(0)).map_err(wrong)?;
    let mut bytes = buffer(size as usize)?;
    file.read_exact(&mut bytes).map_err(wrong)?;
    Ok(bytes)
}

async fn work(files: &Files, job: Job, keys: &Keys) -> Result<Reply> {
    match job {
        Job::Files { folder, find, order, first, count } if find.is_empty() => return list(files, &folder, order, first, count),
        Job::Files { folder, find, order, .. } => return search(files, &folder, &find, order).await,
        Job::Carry { files: from, to, keep } => carry(files, &from, &to, keep).await?,
        Job::DeleteFiles(paths) => {
            for path in &paths {
                delete(files, inside(path), true).await?;
            }
        }
        Job::MakeFolder(path) => {
            if look(files, &path)?.is_some() {
                return Err(Problem::Exists);
            }
            files.root_dir().create_dir(inside(&path)).map_err(wrong)?;
        }
        Job::RenameFile { file, name } => rename(files, &file, &name)?,
        Job::ReadFile(path) => return text(files, &path, keys).await,
        Job::Photo { file, step, room } => return photo(files, &file, step, room, keys).await,
        Job::Seal(paths) => seal(files, &paths, keys).await?,
        Job::Unseal(path) => unseal(files, &path, keys).await?,
        _ => return Err(Problem::Other),
    }
    Ok(Reply::Done)
}

/// Whether this needs the keys for files, and one is made when there is none.
pub fn needs(job: &Job) -> Option<bool> {
    match job {
        Job::Seal(_) => Some(true),
        Job::Unseal(_) | Job::Photo { .. } => Some(false),
        Job::ReadFile(path) if ends(path, ENCRYPTED) => Some(false),
        _ => None,
    }
}

/// The jobs that need no vault.
pub async fn job(job: Job, keys: Keys) -> Reply {
    let result = async {
        match job {
            Job::Format => return format_card().await.map(|()| Reply::Done),
            Job::Space => return space().await,
            Job::HasCard => return if is_in().await { Ok(Reply::Done) } else { Err(Problem::NoCard) },
            _ => {}
        }
        let files = open().await?;
        let reply = Box::pin(work(&files, job, &keys)).await;
        let closed = close(files);
        let reply = reply?;
        closed.map(|()| reply)
    };
    match result.await {
        Ok(reply) => reply,
        Err(_) if in_a_hurry() => Reply::Stopped,
        Err(problem) => Reply::Failed(problem),
    }
}

/// How the FAT on the card is laid out, in sectors.
struct Layout {
    cluster: u32,
    /// Where the table is, and what the clusters begin with.
    table: u32,
    data: u32,
    clusters: u32,
    /// Bytes for a cluster in the table, and 0 for the smallest kind of FAT.
    wide: usize,
    /// Where a wide one says how much is free.
    note: u32,
    all: u32,
}

fn layout(card: &Held, first: u32) -> Result<Layout> {
    let mut start = [Block::new()];
    card.read(&mut start, first).map_err(wrong)?;
    let b = &start[0].contents;
    let two = |at: usize| u32::from(u16::from_le_bytes([b[at], b[at + 1]]));
    let either = |short: u32, long: u32| if short > 0 { short } else { long };
    let (cluster, table, fats) = (u32::from(b[13]), two(14), u32::from(b[16]));
    let (all, fat) = (either(two(19), number(&b[32..])), either(two(22), number(&b[36..])));
    if two(11) as usize != SECTOR || cluster == 0 {
        return Err(Problem::OtherCard);
    }
    let taken = u64::from(table) + u64::from(fats) * u64::from(fat) + u64::from(two(17) / 16);
    let clusters = (u64::from(all).checked_sub(taken).ok_or(Problem::OtherCard)? / u64::from(cluster)) as u32;
    let wide = match clusters {
        ..4085 => 0,
        4085..65_525 => 2,
        _ => 4,
    };
    Ok(Layout { cluster, table, data: taken as u32, clusters, wide, note: two(48), all })
}

/// How much is free. The FAT code can tell as well, but takes a minute for a
/// large card, in which nothing else goes on.
async fn space() -> Result<Reply> {
    let (card, sectors) = begin().await?;
    let (first, _) = find(&card, sectors)?;
    let read = |at: u32, blocks: &mut [Block]| card.read(blocks, first + at).map_err(wrong);
    let Layout { cluster, table: reserved, clusters, wide, note, all, .. } = layout(&card, first)?;
    let megabytes = |count: u32| (u64::from(count) * u64::from(cluster) >> 11) as u32;
    let total = megabytes(clusters);
    if wide == 0 {
        let space = open_with(card, first, all)?.stats().map_err(wrong)?;
        return Ok(Reply::Space { free: megabytes(space.free_clusters()), total });
    }
    if wide == 4 {
        // What was written there last.
        let mut start = [Block::new()];
        read(note, &mut start)?;
        let free = number(&start[0].contents[488..]);
        if start[0].contents[484..488] == *b"rrAa" && free <= clusters {
            return Ok(Reply::Space { free: megabytes(free), total });
        }
    }
    let mut run = some()?;
    let size = wide;
    let (mut at, mut left, mut free) = (reserved, clusters + 2, 0);
    while left > 0 {
        read(at, &mut run)?;
        at += run.len() as u32;
        for block in &run {
            let count = left.min((SECTOR / size) as u32);
            let entries = block.contents.chunks_exact(size).take(count as usize);
            free += entries.filter(|entry| entry.iter().all(|byte| *byte == 0)).count() as u32;
            left -= count;
        }
        yield_now().await;
        if in_a_hurry() {
            return Ok(Reply::Stopped);
        }
    }
    Ok(Reply::Space { free: megabytes(free), total })
}

/// A file on the card that a computer uses as a disk: its sectors are read and
/// written one by one, without the FAT code. That is only safe while nothing
/// else used the card, so after that the file is looked up again.
///
/// After a ? the path has a mark: the number that the second sector of a vault
/// has to begin with. Whoever opens the vault puts another one there, so a
/// computer that had it before, or another card with a copy of the same file,
/// is noticed before anything is read or written.
pub struct Blocks {
    path: String,
    pub bytes: u32,
    /// Where its parts are on the card, and how many sectors each has.
    parts: Vec<(u32, u32)>,
    woken: u32,
}

/// Where the mark of a vault is: VeraCrypt has only noise there.
pub const MARK_AT: u32 = SECTOR as u32;

impl Blocks {
    pub async fn open(path: &str) -> Result<Blocks> {
        let (name, mark) = path.split_once('?').map_or((path, None), |(name, mark)| (name, Some(mark)));
        let files = open().await?;
        let mut file = files.root_dir().open_file(inside(name)).map_err(wrong)?;
        let bytes = file.seek(SeekFrom::End(0)).map_err(wrong)? as u32;
        if bytes == 0 {
            return Err(Problem::NotUsable);
        }
        file.seek(SeekFrom::Start(0)).map_err(wrong)?;
        file.read_exact(&mut [0]).map_err(wrong)?;
        let start = LAST.load(Ordering::Relaxed);
        drop(file);
        close(files)?;
        let (card, sectors) = begin().await?;
        let (first, _) = find(&card, sectors)?;
        let layout = layout(&card, first)?;
        if layout.wide == 0 || start < layout.data {
            return Err(Problem::NotUsable);
        }
        let mut cluster = (start - layout.data) / layout.cluster + 2;
        let mut left = bytes.div_ceil(SECTOR as u32);
        let mut parts: Vec<(u32, u32)> = Vec::new();
        let (mut table, mut held) = ([Block::new()], u32::MAX);
        while left > 0 {
            if !(2..layout.clusters + 2).contains(&cluster) {
                return Err(Problem::Damaged);
            }
            let at = first + layout.data + (cluster - 2) * layout.cluster;
            let count = left.min(layout.cluster);
            match parts.last_mut() {
                Some((from, length)) if *from + *length == at => *length += count,
                _ => {
                    parts.try_reserve(1).map_err(|_| Problem::Memory)?;
                    parts.push((at, count));
                }
            }
            left -= count;
            let place = cluster as usize * layout.wide;
            let sector = (place / SECTOR) as u32;
            if sector != held {
                card.read(&mut table, first + layout.table + sector).map_err(wrong)?;
                held = sector;
                yield_now().await;
            }
            let entry = &table[0].contents[place % SECTOR..];
            cluster = if layout.wide == 4 { number(entry) & 0x0fff_ffff } else { u32::from(entry[0]) | u32::from(entry[1]) << 8 };
        }
        let blocks = Blocks { path: path.into(), bytes, parts, woken: WOKEN.load(Ordering::Relaxed) };
        if let Some(mark) = mark {
            blocks.each(MARK_AT, SECTOR, |from, _| card.read(&mut table, from).map_err(wrong))?;
            let there = table[0].contents.first_chunk().map(|bytes| u64::from_le_bytes(*bytes));
            if u64::from_str_radix(mark, 16).ok() != there {
                return Err(Problem::BadFile);
            }
        }
        Ok(blocks)
    }

    pub fn is(&self, path: &str) -> bool {
        self.path == path
    }

    /// Whether it is this file, with whatever mark.
    pub fn of(&self, file: &str) -> bool {
        self.path.split('?').next().is_some_and(|name| name.eq_ignore_ascii_case(file))
    }

    /// The card, when all is still where it was.
    async fn card(&mut self) -> Result<Held> {
        if self.woken != WOKEN.load(Ordering::Relaxed) {
            let now = Blocks::open(&self.path).await?;
            if now.bytes != self.bytes {
                return Err(Problem::Damaged);
            }
            *self = now;
        }
        let card = Held(CARD.lock().await);
        // Somebody had it while this waited.
        if self.woken == WOKEN.load(Ordering::Relaxed) { Ok(card) } else { Err(Problem::Other) }
    }

    /// Gives `each` the sectors from there on, some at a time: where they are
    /// on the card, and which part of the bytes that is.
    fn each(&self, at: u32, bytes: usize, mut each: impl FnMut(u32, core::ops::Range<usize>) -> Result<()>) -> Result<()> {
        let whole = at as usize % SECTOR == 0 && bytes % SECTOR == 0;
        if !whole || u64::from(at) + bytes as u64 > u64::from(self.bytes).next_multiple_of(SECTOR as u64) {
            return Err(Problem::NotUsable);
        }
        let (mut skip, mut done, all) = (at / SECTOR as u32, 0, (bytes / SECTOR) as u32);
        for &(from, length) in &self.parts {
            if skip >= length {
                skip -= length;
                continue;
            }
            let (mut from, mut length) = (from + skip, length - skip);
            skip = 0;
            while length > 0 && done < all {
                let count = length.min(all - done).min(RUN as u32);
                each(from, done as usize * SECTOR..(done + count) as usize * SECTOR)?;
                (from, length, done) = (from + count, length - count, done + count);
            }
            if done == all {
                return Ok(());
            }
        }
        if done == all { Ok(()) } else { Err(Problem::Damaged) }
    }

    pub async fn read(&mut self, at: u32, out: &mut [u8]) -> Result<()> {
        let card = self.card().await?;
        let mut run = room_for(out.len())?;
        self.each(at, out.len(), |from, range| {
            let blocks = &mut run[..range.len() / SECTOR];
            card.read(blocks, from).map_err(wrong)?;
            for (part, block) in out[range].chunks_exact_mut(SECTOR).zip(blocks) {
                part.copy_from_slice(&block.contents);
            }
            Ok(())
        })
    }

    pub async fn write(&mut self, at: u32, bytes: &[u8]) -> Result<()> {
        let card = self.card().await?;
        let mut run = room_for(bytes.len())?;
        self.each(at, bytes.len(), |from, range| {
            let blocks = &mut run[..range.len() / SECTOR];
            for (part, block) in bytes[range].chunks_exact(SECTOR).zip(&mut *blocks) {
                block.contents.copy_from_slice(part);
            }
            card.write(blocks, from).map_err(wrong)
        })
    }
}

/// Sectors for in between. With little memory left it are fewer, which is only
/// slower, and there has to be some for everything else: without that the
/// board starts again.
fn some() -> Result<Vec<Block>> {
    const SPARE: usize = 8 * 1024;
    let mut count = RUN;
    while count > 1 {
        if esp_alloc::HEAP.free() >= count * SECTOR + SPARE
            && let Ok(run) = room_for(count * SECTOR)
        {
            return Ok(run);
        }
        count /= 2;
    }
    Err(Problem::Memory)
}

fn room_for(bytes: usize) -> Result<Vec<Block>> {
    let count = (bytes / SECTOR).min(RUN);
    let mut run = Vec::new();
    run.try_reserve_exact(count).map_err(|_| Problem::Memory)?;
    run.resize(count, Block::new());
    Ok(run)
}

/// Gives `take` what is in a folder, in no order and from this number on, until
/// it has no more room: a large folder does not fit in the memory. Then it gives
/// the number to go on with, and 0 at the end. A computer also gets the names
/// with a dot: it takes folders away when it moved all that it saw in them.
pub async fn show_folder(folder: &str, first: usize, mut take: impl FnMut(Row) -> bool) -> Result<usize> {
    let files = open().await?;
    let mut next = 0;
    for (number, row) in rows(&files, inside(folder))?.enumerate() {
        let row = row?;
        if number % 32 == 31 {
            yield_now().await;
        }
        if number >= first && row.name != TRASH && !take(row) {
            next = number;
            break;
        }
    }
    close(files)?;
    Ok(next)
}

/// What is at a place on the card, if anything.
pub async fn look_at(path: &str) -> Result<Option<Row>> {
    let files = open().await?;
    let row = look(&files, path)?;
    close(files)?;
    Ok(row)
}

/// A part of a file, and how large all of it is.
pub async fn read_part(path: &str, at: u32, most: usize) -> Result<(Vec<u8>, u32)> {
    let files = open().await?;
    let mut file = files.root_dir().open_file(inside(path)).map_err(wrong)?;
    let size = file.seek(SeekFrom::End(0)).map_err(wrong)? as u32;
    let mut part = buffer(most.min(size.saturating_sub(at) as usize))?;
    file.seek(SeekFrom::Start(at.min(size).into())).map_err(wrong)?;
    file.read_exact(&mut part).map_err(wrong)?;
    drop(file);
    close(files)?;
    Ok((part, size))
}

/// Puts a piece at the end of a file, which has to be there: at 0 it is a new
/// one.
///
/// After this the piece is on the card, also when more of the file follows.
pub async fn add_part(path: &str, at: u32, bytes: &[u8]) -> Result<()> {
    let run = room_for(bytes.len())?;
    let mut card = Held(CARD.lock().await);
    let next = |adding: &mut Adding| at > 0 && adding.place.offset() == at && adding.path == path;
    let (path, place, files) = if let Some(Adding { path, place, files, .. }) = card.0.adding.take_if(next) {
        let mut disk = files.disk();
        (disk.card, disk.run) = (Some(card), run);
        drop(disk);
        (path, place, files)
    } else {
        drop((card, run));
        let files = open().await?;
        let place = last_of(&files, path, at)?.place();
        (path.into(), place, files)
    };
    let mut file = files.file_at(place);
    file.write_all(bytes).map_err(wrong)?;
    file.flush().map_err(wrong)?;
    let place = file.place();
    if bytes.is_empty() {
        return close(files);
    }
    let mut disk = files.disk();
    disk.run = Vec::new();
    let card = disk.card.take();
    drop(disk);
    if let Some(mut card) = card {
        card.0.adding = Some(Adding { path, place, files, since: Instant::now() });
    }
    Ok(())
}

/// Makes a file longer with zeros, for about a second. Gives how long it is.
pub async fn grow(path: &str, at: u32, bytes: u32) -> Result<u32> {
    const LONGEST: embassy_time::Duration = embassy_time::Duration::from_millis(900);
    let since = embassy_time::Instant::now();
    let files = open().await?;
    let mut file = last_of(&files, path, at)?;
    let zeros = buffer(PIECE)?;
    let mut now = at;
    while now < bytes && since.elapsed() < LONGEST {
        let count = (bytes - now).min(PIECE as u32);
        file.write_all(&zeros[..count as usize]).map_err(wrong)?;
        now += count;
        yield_now().await;
    }
    file.flush().map_err(wrong)?;
    drop(file);
    close(files)?;
    Ok(now)
}

fn last_of<'a>(files: &'a Files, path: &str, at: u32) -> Result<File<'a>> {
    let root = files.root_dir();
    if at == 0 {
        if look(files, path)?.is_some_and(|row| row.folder || row.bytes > 0) {
            return Err(Problem::Exists);
        }
        return root.create_file(inside(path)).map_err(wrong);
    }
    let mut file = root.open_file(inside(path)).map_err(wrong)?;
    if file.seek(SeekFrom::End(0)).map_err(wrong)? != u64::from(at) {
        return Err(Problem::BadFile);
    }
    Ok(file)
}

/// The time of a file as everybody has it.
pub fn when(row: &Row) -> i64 {
    unix(row.changed)
}

/// The free space and all of it, in megabytes.
pub async fn room() -> Result<(u32, u32)> {
    match space().await? {
        Reply::Space { free, total } => Ok((free, total)),
        _ => Err(Problem::Other),
    }
}

/// Makes the card empty, with FAT32 in one partition: every computer and
/// phone reads that.
async fn format_card() -> Result<()> {
    const FIRST: u32 = 8192;
    const RESERVED: u32 = 32;
    const FATS: u32 = 2;
    /// With less than this it is not FAT32 anymore.
    const FEWEST: u32 = 65_525 + 16;
    let (card, all) = begin().await?;
    let sectors = all.checked_sub(FIRST).ok_or(Problem::OtherCard)? / FIRST * FIRST;
    let mut cluster: u32 = match sectors >> 21 {
        ..8 => 8,
        8..16 => 16,
        16..32 => 32,
        _ => 64,
    };
    while cluster > 1 && sectors / cluster < FEWEST + 1024 {
        cluster /= 2;
    }
    if sectors / cluster < FEWEST + 1024 {
        return Err(Problem::OtherCard);
    }
    let fat = (sectors - RESERVED).div_ceil((256 * cluster + FATS) / 2);
    let clusters = (sectors - RESERVED - FATS * fat) / cluster;
    let zeros = room_for(RUN * SECTOR)?;
    let write = |at: u32, blocks: &[Block]| card.write(blocks, at).map_err(wrong);
    // First what says where everything is: a card that is taken out halfway
    // is no card with old names and new contents.
    write(0, &zeros[..1])?;
    let root = FIRST + RESERVED + FATS * fat;
    let end = root + cluster;
    let mut at = FIRST;
    while at < end {
        let count = (end - at).min(zeros.len() as u32);
        write(at, &zeros[..count as usize])?;
        at += count;
        copied(Some((u64::from(at - FIRST) * 100 / u64::from(end - FIRST)) as u8));
        yield_now().await;
    }
    drop(zeros);
    let mut start = Block::new();
    let b = &mut start.contents;
    b[..11].copy_from_slice(b"\xeb\x58\x90MSDOS5.0");
    b[11..13].copy_from_slice(&(SECTOR as u16).to_le_bytes());
    b[13] = cluster as u8;
    b[14] = RESERVED as u8;
    b[16] = FATS as u8;
    b[21] = 0xf8;
    b[24] = 63;
    b[26] = 255;
    b[28..32].copy_from_slice(&FIRST.to_le_bytes());
    b[32..36].copy_from_slice(&sectors.to_le_bytes());
    b[36..40].copy_from_slice(&fat.to_le_bytes());
    // The root folder, what is free, and the copy of this sector.
    (b[44], b[48], b[50]) = (2, 1, 6);
    (b[64], b[66]) = (0x80, 0x29);
    let mut name = [0; 4];
    crate::entropy::random(&mut name);
    b[67..71].copy_from_slice(&name);
    b[71..82].copy_from_slice(b"ESPCRYPT   ");
    b[82..90].copy_from_slice(b"FAT32   ");
    b[510..].copy_from_slice(&[0x55, 0xaa]);
    let mut info = Block::new();
    let b = &mut info.contents;
    b[..4].copy_from_slice(b"RRaA");
    b[484..488].copy_from_slice(b"rrAa");
    b[488..492].copy_from_slice(&(clusters - 1).to_le_bytes());
    b[492..496].copy_from_slice(&3u32.to_le_bytes());
    b[510..].copy_from_slice(&[0x55, 0xaa]);
    for at in [FIRST, FIRST + 6] {
        write(at, &[start.clone(), info.clone()])?;
    }
    let mut table = Block::new();
    for (place, value) in [0x0fff_fff8u32, 0x0fff_ffff, 0x0fff_ffff].into_iter().enumerate() {
        table.contents[place * 4..place * 4 + 4].copy_from_slice(&value.to_le_bytes());
    }
    for index in 0..FATS {
        write(FIRST + RESERVED + index * fat, core::slice::from_ref(&table))?;
    }
    let mut label = Block::new();
    label.contents[..12].copy_from_slice(b"ESPCRYPT   \x08");
    write(root, core::slice::from_ref(&label))?;
    let mut parts = Block::new();
    let b = &mut parts.contents;
    b[440..444].copy_from_slice(&name);
    b[446..454].copy_from_slice(&[0, 0xfe, 0xff, 0xff, 0x0c, 0xfe, 0xff, 0xff]);
    b[454..458].copy_from_slice(&FIRST.to_le_bytes());
    b[458..462].copy_from_slice(&sectors.to_le_bytes());
    b[510..].copy_from_slice(&[0x55, 0xaa]);
    write(0, core::slice::from_ref(&parts))
}
