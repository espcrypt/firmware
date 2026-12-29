//! The memory card: its driver, the FAT on it, and what the pages do with
//! files. The card is opened for every job, because it can be taken out at
//! any moment. Long work stops often to let the rest of the board go on.

use alloc::{format, string::String, vec::Vec};
use core::sync::atomic::{AtomicBool, AtomicI32, Ordering};

use embassy_futures::yield_now;
use embassy_sync::{blocking_mutex::raw::CriticalSectionRawMutex, mutex::{Mutex, MutexGuard}};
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
use espcrypt_touch::board::{File as Row, Job, Problem, Reply};
use fatfs::{Date, DateTime, FileSystem, FsOptions, Time, TimeProvider};

pub use core_io::{Read, Seek, SeekFrom, Write};

const SECTOR: usize = Block::LEN;
/// Sectors that go to or from the card in one go.
const RUN: usize = 16;
const KEPT: usize = 6;
/// What is copied between two pauses.
pub const PIECE: usize = 8 * 1024;
/// Of a folder with more, the first are shown.
const MOST: usize = 1000;
/// The longest text that the screen shows.
const TEXT: u64 = 16 * 1024;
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

static CARD: Mutex<CriticalSectionRawMutex, Option<Card>> = Mutex::new(None);

/// The card, for one job at a time.
struct Held(MutexGuard<'static, CriticalSectionRawMutex, Option<Card>>);

impl Held {
    fn read(&self, blocks: &mut [Block], at: u32) -> core_io::Result<()> {
        self.0.as_ref().and_then(|card| card.read(blocks, BlockIdx(at)).ok()).ok_or(LOST_CARD)
    }

    fn write(&self, blocks: &[Block], at: u32) -> core_io::Result<()> {
        self.0.as_ref().and_then(|card| card.write(blocks, BlockIdx(at)).ok()).ok_or(LOST_CARD)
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
        *place = Some(SdCard::new(Bus { spi, select }, Delay::new()));
    }
}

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
    card: Held,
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
            self.card.write(core::slice::from_ref(&sector.block), self.first + sector.at)?;
            sector.changed = false;
        }
        Ok(())
    }

    fn sector(&mut self, at: u32) -> core_io::Result<&mut Sector> {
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
                self.card.read(core::slice::from_mut(&mut sector.block), self.first + at)?;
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
        let count = (bytes / SECTOR).min(RUN).min(self.sectors.saturating_sub(at) as usize);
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
            self.card.read(&mut self.run[..count], self.first + at)?;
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
            self.card.write(&self.run[..count], self.first + at)?;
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

    fn flush(&mut self) -> core_io::Result<()> {
        (0..self.kept.len()).try_for_each(|index| self.save(index))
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

/// Wakes the card that is in now. Gives how many sectors it has.
async fn begin() -> Result<(Held, u32)> {
    let held = Held(CARD.lock().await);
    let card = held.0.as_ref().ok_or(Problem::NoCard)?;
    card.mark_card_uninit();
    card.spi(|bus| {
        let _ = bus.spi.apply_config(&speed(400));
        bus.select.set_high();
        // It wants to hear the clock before the first order.
        let _ = bus.spi.write(&[0xff; 16]);
        let _ = embedded_hal::spi::SpiBus::flush(&mut bus.spi);
    });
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
    let run = alloc::vec![Block::new(); RUN];
    let disk = Disk { card, first, sectors, place: 0, kept: Vec::with_capacity(KEPT), turn: 0, run };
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
        Some(Ok(Row { name, folder: entry.is_dir(), bytes: entry.len().min(u32::MAX.into()) as u32 }))
    }))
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

fn list(files: &Files, folder: &str, first: usize, count: usize) -> Result<Reply> {
    let mut all: Vec<(bool, String, Row)> = Vec::new();
    for row in rows(files, inside(folder))? {
        let row = row?;
        // What computers and phones keep there for themselves.
        if row.name.starts_with('.') || row.name == "System Volume Information" {
            continue;
        }
        if all.len() == MOST || esp_alloc::HEAP.free() < 40 * 1024 {
            break;
        }
        all.push((!row.folder, row.name.to_lowercase(), row));
    }
    all.sort_unstable_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
    let total = all.len();
    Ok(Reply::Files { rows: all.into_iter().skip(first).take(count).map(|row| row.2).collect(), total })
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
    let mut piece = alloc::vec![0u8; PIECE];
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
        yield_now().await;
        if filled < PIECE {
            return target.flush().map_err(wrong);
        }
    }
}

async fn delete(files: &Files, path: &str) -> Result<()> {
    for (place, ..) in tree(files, path).await?.iter().rev() {
        let path = joined(path, place);
        files.root_dir().remove(path.trim_end_matches('/')).map_err(wrong)?;
        yield_now().await;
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
                    crate::screen::copied(Some((done * 100 / bytes.max(1)) as u8));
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
            let _ = delete(files, &target).await;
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
    // Only another case is still the same name.
    if name.to_lowercase() != now.to_lowercase() && look(files, &target)?.is_some() {
        return Err(Problem::Exists);
    }
    let root = files.root_dir();
    if name.to_lowercase() == now.to_lowercase() {
        let between = free_name(files, folder, "between")?;
        root.rename(inside(path), &root, &between).map_err(wrong)?;
        return root.rename(&between, &root, &target).map_err(wrong);
    }
    root.rename(inside(path), &root, &target).map_err(wrong)
}

/// All of a small file.
pub fn read(files: &Files, path: &str, most: u64) -> Result<Vec<u8>> {
    let mut file = files.root_dir().open_file(inside(path)).map_err(wrong)?;
    let size = file.seek(SeekFrom::End(0)).map_err(wrong)?;
    if size > most {
        return Err(Problem::TooLarge);
    }
    file.seek(SeekFrom::Start(0)).map_err(wrong)?;
    let mut bytes = alloc::vec![0u8; size as usize];
    file.read_exact(&mut bytes).map_err(wrong)?;
    Ok(bytes)
}

async fn work(files: &Files, job: Job) -> Result<Reply> {
    match job {
        Job::Files { folder, first, count } => return list(files, &folder, first, count),
        Job::Carry { files: from, to, keep } => carry(files, &from, &to, keep).await?,
        Job::DeleteFiles(paths) => {
            for path in &paths {
                delete(files, inside(path)).await?;
            }
        }
        Job::MakeFolder(path) => {
            if look(files, &path)?.is_some() {
                return Err(Problem::Exists);
            }
            files.root_dir().create_dir(inside(&path)).map_err(wrong)?;
        }
        Job::RenameFile { file, name } => rename(files, &file, &name)?,
        Job::ReadFile(path) => return Ok(crate::commands::plain(&read(files, &path, TEXT)?)),
        _ => return Err(Problem::Other),
    }
    Ok(Reply::Done)
}

/// The jobs that need no vault.
pub async fn job(job: Job) -> Reply {
    let result = async {
        match job {
            Job::Format => return format_card().await.map(|()| Reply::Done),
            Job::Space => return space().await,
            _ => {}
        }
        let files = open().await?;
        let reply = work(&files, job).await;
        let closed = close(files);
        let reply = reply?;
        closed.map(|()| reply)
    };
    result.await.unwrap_or_else(Reply::Failed)
}

/// How much is free. The FAT code can tell as well, but takes a minute for a
/// large card, in which nothing else goes on.
async fn space() -> Result<Reply> {
    let (card, sectors) = begin().await?;
    let (first, _) = find(&card, sectors)?;
    let read = |at: u32, blocks: &mut [Block]| card.read(blocks, first + at).map_err(wrong);
    let mut start = [Block::new()];
    read(0, &mut start)?;
    let b = &start[0].contents;
    let two = |at: usize| u32::from(u16::from_le_bytes([b[at], b[at + 1]]));
    let either = |short: u32, long: u32| if short > 0 { short } else { long };
    let (cluster, reserved, fats) = (u32::from(b[13]), two(14), u32::from(b[16]));
    let (all, fat) = (either(two(19), number(&b[32..])), either(two(22), number(&b[36..])));
    if two(11) as usize != SECTOR || cluster == 0 {
        return Err(Problem::OtherCard);
    }
    let taken = u64::from(reserved) + u64::from(fats) * u64::from(fat) + u64::from(two(17) / 16);
    let clusters = (u64::from(all).checked_sub(taken).ok_or(Problem::OtherCard)? / u64::from(cluster)) as u32;
    let megabytes = |count: u32| (u64::from(count) * u64::from(cluster) >> 11) as u32;
    let total = megabytes(clusters);
    if clusters < 4085 {
        let space = open_with(card, first, all)?.stats().map_err(wrong)?;
        return Ok(Reply::Space { free: megabytes(space.free_clusters()), total });
    }
    let wide = clusters >= 65_525;
    if wide {
        // What was written there last.
        let note = two(48);
        read(note, &mut start)?;
        let free = number(&start[0].contents[488..]);
        if start[0].contents[484..488] == *b"rrAa" && free <= clusters {
            return Ok(Reply::Space { free: megabytes(free), total });
        }
    }
    let mut run = alloc::vec![Block::new(); RUN];
    let size = if wide { 4 } else { 2 };
    let (mut at, mut left, mut free) = (reserved, clusters + 2, 0);
    while left > 0 {
        read(at, &mut run)?;
        at += RUN as u32;
        for block in &run {
            let count = left.min((SECTOR / size) as u32);
            let entries = block.contents.chunks_exact(size).take(count as usize);
            free += entries.filter(|entry| entry.iter().all(|byte| *byte == 0)).count() as u32;
            left -= count;
        }
        yield_now().await;
        if crate::screen::in_a_hurry() {
            return Ok(Reply::Stopped);
        }
    }
    Ok(Reply::Space { free: megabytes(free), total })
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
    let zeros = alloc::vec![Block::new(); 32];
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
        crate::screen::copied(Some((u64::from(at - FIRST) * 100 / u64::from(end - FIRST)) as u8));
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
