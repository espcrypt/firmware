#![no_std]
//! Where the firmware lives in flash and how it gets there. Shared by the
//! firmware and the recovery, so both agree on every byte.
//!
//! ```text
//! 0x009000  storage, part 1
//! 0x070000  otadata: which of the two starts
//! 0x073000  request: the recovery has to wait for an update or put one in
//!           place that is in the storage, or the firmware has to erase the
//!           storage as it starts
//! 0x080000  firmware (ota_0)
//! 0x1f0000  storage, part 2
//! 0x240000  recovery (ota_1)
//! 0x260000  storage, part 3
//! 0x3ff000  layout: the storage uses all of its parts
//! ```
//!
//! The partition table keeps the two slots it always had. Only their first
//! part is used for a program, so no board ever has its table rewritten. With
//! `long-main` a board goes on from here to the layout of `wide`.

extern crate alloc;

pub mod signature;
pub mod staged;
pub mod unpack;
#[cfg(feature = "long-main")]
mod wide;

#[cfg(feature = "long-main")]
pub use wide::places;

use sha2::{Digest, Sha256};

pub const SECTOR: usize = 4096;
pub const OTADATA: usize = 0x7_0000;
pub const REQUEST: usize = 0x7_3000;
pub const MAIN: usize = 0x8_0000;
/// With `long-main` it goes up to the recovery, and the storage has no part 2.
/// All of this is before a board has the layout of `wide`: see `places`.
pub const MAIN_SIZE: usize = if cfg!(feature = "long-main") { RECOVERY - MAIN } else { 0x17_0000 };
pub const RECOVERY: usize = 0x24_0000;
pub const RECOVERY_SIZE: usize = 0x2_0000;
pub const FLASH_END: usize = 0x40_0000;
/// Says that the storage uses all of its parts. At the very end, where no
/// install over USB writes: those stop after the firmware, and would take
/// this away while the data it is about stays.
pub const LAYOUT: usize = FLASH_END - SECTOR;
/// The first part of the storage, and the end of the last one.
pub const STORAGE: usize = 0x9000;
pub const STORAGE_SIZE: usize = 0x6_7000;
pub const STORAGE_END: usize = LAYOUT;

/// The name of the recovery in its app description, at `NAME_AT` in every
/// image. Not a marker to search for: the firmware carries the recovery along
/// and would find it in itself.
pub const RECOVERY_NAME: &str = "espcrypt recovery";
const NAME_AT: usize = 0x50;
/// In every firmware that knows this layout. Older firmware would take its
/// storage for a smaller one and lose what is past the end of that.
pub const LAYOUT_MARKER: [u8; 24] = *b"espcrypt:one-slot:v1:ok!";
/// In every firmware that also knows the layout of `wide`.
pub const WIDE_MARKER: [u8; 24] = *b"espcrypt:big-slot:v1:ok!";

pub trait Flash {
    fn read(&mut self, offset: usize, out: &mut [u8]) -> Result<(), ()>;
    /// Erases the sector and writes `data`, at most a sector, to it.
    fn write_sector(&mut self, offset: usize, data: &[u8]) -> Result<(), ()>;
    fn erase_sector(&mut self, offset: usize) -> Result<(), ()>;
    /// Writes words over what is there, which only takes bits away.
    fn program(&mut self, offset: usize, data: &[u8]) -> Result<(), ()>;
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Slot {
    Main,
    Recovery,
}

/// Where the recovery is, and so what is left for the firmware and the
/// storage.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Places {
    pub main_size: usize,
    pub recovery: usize,
}

impl Places {
    pub const USUAL: Places = Places { main_size: MAIN_SIZE, recovery: RECOVERY };
    #[cfg(feature = "long-main")]
    pub const WIDE: Places = wide::PLACES;

    /// The parts of the storage: where each starts and how long it is.
    pub const fn storage(self) -> [(usize, usize); 3] {
        let (second, third) = (MAIN + self.main_size, self.recovery + RECOVERY_SIZE);
        [(STORAGE, STORAGE_SIZE), (second, self.recovery - second), (third, STORAGE_END - third)]
    }

    /// Every page of the storage.
    pub fn pages(self) -> impl Iterator<Item = usize> {
        self.storage().into_iter().flat_map(|(start, size)| (start..start + size).step_by(SECTOR))
    }
}

/// Every board without `long-main` has the same.
#[cfg(not(feature = "long-main"))]
pub fn places(_: &mut impl Flash) -> Places {
    Places::USUAL
}

pub fn crc32(seed: u32, bytes: &[u8]) -> u32 {
    let mut crc = !seed;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & (0u32.wrapping_sub(crc & 1)));
        }
    }
    !crc
}

/// End of an ESP image: header, segments, checksum padded to 16 bytes and the
/// SHA-256 if appended.
pub fn image_end(flash: &mut impl Flash, at: usize, limit: usize) -> Option<usize> {
    let mut header = [0u8; 24];
    flash.read(at, &mut header).ok()?;
    if header[0] != 0xe9 || header[1] == 0 || header[1] > 16 {
        return None;
    }
    let mut offset = 24usize;
    for _ in 0..header[1] {
        if offset + 8 > limit {
            return None;
        }
        let mut segment = [0u8; 8];
        flash.read(at + offset, &mut segment).ok()?;
        let length = u32::from_le_bytes([segment[4], segment[5], segment[6], segment[7]]) as usize;
        if length > limit {
            return None;
        }
        offset += 8 + length;
    }
    let end = (offset + 1).next_multiple_of(16) + if header[23] == 1 { 32 } else { 0 };
    (end <= limit).then_some(end)
}

/// A signed image: its length with the signature sector, and the hash of
/// everything before that sector.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Image {
    pub length: usize,
    pub digest: [u8; 32],
    pub recovery: bool,
    pub layout: bool,
    pub wide: bool,
}

impl Image {
    /// Firmware that may go in the main slot.
    pub fn is_firmware(&self) -> bool {
        self.layout && !self.recovery
    }

    /// The same, on a board where everything is in these places.
    pub fn fits(&self, places: Places) -> bool {
        self.is_firmware() && self.length <= places.main_size && (self.wide || places == Places::USUAL)
    }
}

/// Goes over an image from begin to end, a sector at a time.
struct Look {
    hasher: Sha256,
    recovery: bool,
    layout: bool,
    wide: bool,
}

impl Look {
    fn new() -> Self {
        Look { hasher: Sha256::new(), recovery: false, layout: false, wide: false }
    }

    fn at(&mut self, offset: usize, sector: &[u8; SECTOR]) {
        self.hasher.update(sector);
        if offset == 0 {
            self.recovery = sector[NAME_AT..].starts_with(RECOVERY_NAME.as_bytes());
        }
        // Aligned in the image, so it never lies across two sectors.
        self.layout |= holds(sector, &LAYOUT_MARKER);
        self.wide |= holds(sector, &WIDE_MARKER);
    }

    /// With the last sector: `body` is how much came before it.
    fn end(self, body: usize, signature: &[u8; SECTOR], key: &[u8; 32]) -> Option<Image> {
        let digest: [u8; 32] = self.hasher.finalize().into();
        signature::check_by(signature, &digest, key).ok()?;
        Some(Image { length: body + SECTOR, digest, recovery: self.recovery, layout: self.layout, wide: self.wide })
    }
}

/// Reads the image at `at` and checks that it is whole and signed with the
/// release key. Nothing else is ever started or copied.
pub fn signed_image(flash: &mut impl Flash, at: usize, limit: usize) -> Option<Image> {
    signed_image_by(flash, at, limit, &signature::RELEASE_KEY)
}

pub fn signed_image_by(flash: &mut impl Flash, at: usize, limit: usize, key: &[u8; 32]) -> Option<Image> {
    let body = image_end(flash, at, limit)?.next_multiple_of(SECTOR);
    if body + SECTOR > limit {
        return None;
    }
    let mut sector = [0u8; SECTOR];
    let mut look = Look::new();
    for offset in (0..body).step_by(SECTOR) {
        flash.read(at + offset, &mut sector).ok()?;
        look.at(offset, &sector);
    }
    flash.read(at + body, &mut sector).ok()?;
    look.end(body, &sector, key)
}

fn holds(sector: &[u8], marker: &[u8; 24]) -> bool {
    sector.chunks_exact(32).any(|line| line[..24] == marker[..])
}

/// Copies an image and reads it back. The first sector goes last: until it is
/// there the bootloader sees no image, and never starts half of one.
pub fn copy(flash: &mut impl Flash, from: usize, to: usize, length: usize) -> Result<(), ()> {
    let mut sector = [0u8; SECTOR];
    flash.erase_sector(to)?;
    let sectors = length.div_ceil(SECTOR);
    for index in (1..sectors).chain([0]) {
        flash.read(from + index * SECTOR, &mut sector)?;
        flash.write_sector(to + index * SECTOR, &sector)?;
    }
    Ok(())
}

const ENTRY: usize = 32;

/// The number of a choice, and whether the firmware or the recovery made it.
/// The bootloader makes one itself after an install over USB, and marks that
/// as good.
fn entry_sequence(flash: &mut impl Flash, index: usize) -> Option<(u32, bool)> {
    let mut entry = [0u8; ENTRY];
    flash.read(OTADATA + index * SECTOR, &mut entry).ok()?;
    let sequence = u32::from_le_bytes([entry[0], entry[1], entry[2], entry[3]]);
    let crc = u32::from_le_bytes([entry[28], entry[29], entry[30], entry[31]]);
    let state = u32::from_le_bytes([entry[24], entry[25], entry[26], entry[27]]);
    // 3 and 4: marked invalid or aborted, which the bootloader skips.
    (sequence != 0 && sequence != u32::MAX && crc == crc32(u32::MAX, &entry[..4]) && state != 3 && state != 4)
        .then_some((sequence, state == u32::MAX))
}

/// The number of the choice in force.
fn sequence(flash: &mut impl Flash) -> Option<u32> {
    entry_sequence(flash, 0).max(entry_sequence(flash, 1)).map(|(sequence, _)| sequence)
}

/// The slot the bootloader starts. In the table of `wide` both slots are
/// twice, and the numbers go over all four.
pub fn selected(flash: &mut impl Flash) -> Slot {
    let slots = if places(flash) == Places::USUAL { 2 } else { 4 };
    match sequence(flash) {
        Some(sequence) if sequence % slots != 1 => Slot::Recovery,
        _ => Slot::Main,
    }
}

/// Has the bootloader start `slot`.
pub fn select(flash: &mut impl Flash, slot: Slot) -> Result<(), ()> {
    if selected(flash) == slot && chosen(flash) { Ok(()) } else { choose(flash, slot) }
}

/// Writes a choice. The one in force stays until the new one is written, so a
/// power cut leaves one of the two, never none. The number is right with two
/// slots in the table and with four.
fn choose(flash: &mut impl Flash, slot: Slot) -> Result<(), ()> {
    let (first, second) = (entry_sequence(flash, 0), entry_sequence(flash, 1));
    let want = match slot {
        Slot::Main => 1,
        Slot::Recovery => 2,
    };
    let mut number = sequence(flash).unwrap_or(0) + 1;
    while number % 4 != want {
        number += 1;
    }
    let target = usize::from(first >= second && first.is_some());
    let mut entry = [0xffu8; ENTRY];
    entry[..4].copy_from_slice(&number.to_le_bytes());
    let crc = crc32(u32::MAX, &entry[..4]);
    entry[28..].copy_from_slice(&crc.to_le_bytes());
    flash.write_sector(OTADATA + target * SECTOR, &entry)?;
    (sequence(flash) == Some(number)).then_some(()).ok_or(())
}

const REQUEST_MAGIC: [u8; 16] = *b"espcrypt:update!";
const LAYOUT_MAGIC: [u8; 16] = *b"espcrypt:layout2";

fn marked(flash: &mut impl Flash, at: usize, magic: &[u8; 16]) -> bool {
    let mut raw = [0u8; 16];
    flash.read(at, &mut raw).is_ok() && raw == *magic
}

/// Has the recovery wait for an update, also with whole firmware in place.
pub fn request_update(flash: &mut impl Flash) -> Result<(), ()> {
    flash.write_sector(REQUEST, &REQUEST_MAGIC)?;
    select(flash, Slot::Recovery)
}

pub fn update_requested(flash: &mut impl Flash) -> bool {
    marked(flash, REQUEST, &REQUEST_MAGIC)
}

pub fn clear_request(flash: &mut impl Flash) -> Result<(), ()> {
    if update_requested(flash) || staged::requested(flash).is_some() { flash.erase_sector(REQUEST) } else { Ok(()) }
}

const WIPE_MAGIC: [u8; 16] = *b"espcrypt:reset!!";

/// Has the firmware erase the whole storage as it starts next.
pub fn request_wipe(flash: &mut impl Flash) -> Result<(), ()> {
    flash.write_sector(REQUEST, &WIPE_MAGIC)
}

pub fn wipe_requested(flash: &mut impl Flash) -> bool {
    marked(flash, REQUEST, &WIPE_MAGIC)
}

/// Nothing but zeros over a sector, as far as that goes without erasing it.
fn zero(flash: &mut impl Flash, sector: usize) {
    #[repr(align(4))]
    struct Zeros([u8; 256]);
    let zeros = Zeros([0; 256]);
    for at in (sector..sector + SECTOR).step_by(zeros.0.len()) {
        let _ = flash.program(at, &zeros.0);
    }
}

/// Erases everything the owner kept on the board, for the next one. All of it
/// is written over first, so that the erased flash has no trace of it. What
/// starts the board stays: with secure boot on nothing else can be put there.
/// The request goes last, so after a power cut the next start goes on with it.
/// Do not go on starting while `wipe_requested` still holds after this: what
/// is stored from then on would be erased too.
pub fn wipe(flash: &mut impl Flash) {
    // Without the layout the other parts belong to the two firmware slots, and
    // this may be running from one of them.
    let first = STORAGE_SIZE / SECTOR;
    let used = if large_storage(flash) { usize::MAX } else { first };
    for sector in places(flash).pages().take(used) {
        for _ in 0..3 {
            if blank(flash, sector) {
                break;
            }
            zero(flash, sector);
            let _ = flash.erase_sector(sector);
        }
    }
    for _ in 0..3 {
        if !wipe_requested(flash) {
            break;
        }
        let _ = flash.erase_sector(REQUEST);
    }
}

fn blank(flash: &mut impl Flash, at: usize) -> bool {
    let mut sector = [0u8; SECTOR];
    flash.read(at, &mut sector).is_ok() && sector.iter().all(|byte| *byte == 0xff)
}

/// Whether the storage uses all of its parts. Once set this stays: what is
/// kept past the first part is only found this way.
pub fn large_storage(flash: &mut impl Flash) -> bool {
    marked(flash, LAYOUT, &LAYOUT_MAGIC)
}

/// Whether nothing is in the first part of the storage. That alone does not
/// say that the storage is empty: it takes its pages in turn, so all that is
/// kept can be in the other parts.
fn storage_blank(flash: &mut impl Flash) -> bool {
    (STORAGE..STORAGE + STORAGE_SIZE).step_by(SECTOR).all(|page| {
        let mut head = [0u8; 32];
        flash.read(page, &mut head).is_ok() && head == [0xff; 32]
    })
}

/// Whether the firmware or the recovery chose a slot since the last install
/// over USB, which always writes the first part of the flash and leaves no
/// choice in it but that of the bootloader.
fn chosen(flash: &mut impl Flash) -> bool {
    (0..2).any(|index| entry_sequence(flash, index).is_some_and(|(_, ours)| ours))
}

/// What to do before the firmware goes on starting.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Next {
    Go,
    Restart,
}

/// Brings a board that still has two slots for the firmware to this layout,
/// and keeps the recovery up to date. Runs at every start; without anything
/// to do it only reads. At every moment the slot that starts holds a whole,
/// signed image, so a power cut anywhere is made up for at the next start.
/// `busy` runs before work that takes a while.
pub fn settle(flash: &mut impl Flash, recovery: &dyn Source, key: &[u8; 32], busy: &mut dyn FnMut()) -> Next {
    if recovery.length() == 0 {
        return Next::Go;
    }
    let next = settled(flash, recovery, key);
    #[cfg(feature = "long-main")]
    if next == Next::Go && large_storage(flash) && places(flash) == Places::USUAL {
        let ready = selected(flash) == Slot::Main && recovery.matches(flash, RECOVERY);
        let _ = wide::finish(flash).and_then(|()| if ready { wide::widen(flash, recovery, busy) } else { Err(()) });
    }
    #[cfg(not(feature = "long-main"))]
    let _ = busy;
    next
}

fn settled(flash: &mut impl Flash, recovery: &dyn Source, key: &[u8; 32]) -> Next {
    let places = places(flash);
    // Before this layout the second slot is as large as the first.
    let mut large = large_storage(flash);
    if large && storage_blank(flash) {
        if chosen(flash) {
            // All of it is further on. Something that is no page of the storage
            // tells an install over USB that keeps what is here.
            let _ = flash.write_sector(STORAGE, &[0; 32]);
        } else {
            // A factory install erased the first part only. What is in the
            // other parts belongs to nobody any more.
            if flash.erase_sector(LAYOUT).is_err() {
                return Next::Go;
            }
            large = false;
        }
    }
    if large && selected(flash) == Slot::Main && recovery.matches(flash, places.recovery) {
        // From now on an empty first part is no reason to erase the others.
        let _ = select(flash, Slot::Main);
        return Next::Go;
    }
    if !large
        && places == Places::USUAL
        && selected(flash) == Slot::Recovery
        && let Some(own) = signed_image_by(flash, RECOVERY, MAIN_SIZE, key).filter(Image::is_firmware)
    {
        // This firmware runs from the second slot: move it to the first.
        let moved = copy(flash, RECOVERY, MAIN, own.length).is_ok()
            && signed_image_by(flash, MAIN, MAIN_SIZE, key) == Some(own)
            && select(flash, Slot::Main).is_ok();
        return if moved { Next::Restart } else { Next::Go };
    }
    if signed_image_by(flash, MAIN, places.main_size, key).filter(Image::is_firmware).is_none() {
        return Next::Go;
    }
    // Only with the firmware itself in the slot that starts may the other
    // one be written.
    if selected(flash) != Slot::Main && select(flash, Slot::Main).is_err() {
        return Next::Go;
    }
    if !recovery.matches(flash, places.recovery) {
        let fits = recovery.length() <= RECOVERY_SIZE;
        if !fits || recovery.write(flash, places.recovery).is_err() || !recovery.matches(flash, places.recovery) {
            return Next::Go;
        }
    }
    if !large && signed_image_by(flash, places.recovery, RECOVERY_SIZE, key).is_some_and(|image| image.recovery) {
        // Pages of an earlier life of this board must not come back as data.
        for sector in places.pages().skip(STORAGE_SIZE / SECTOR) {
            let mut state = [0u8; 4];
            if flash.read(sector, &mut state).is_err()
                || (state[0] & 1 == 0 && state[1..] == [0xff; 3] && flash.erase_sector(sector).is_err())
            {
                return Next::Go;
            }
        }
        let _ = flash.write_sector(LAYOUT, &LAYOUT_MAGIC);
    }
    // Last: without it the next start does all of this again.
    let _ = select(flash, Slot::Main);
    let _ = clear_request(flash);
    Next::Go
}

/// The recovery image the firmware carries along.
pub trait Source {
    /// 0 when there is none.
    fn length(&self) -> usize;
    /// Whether it is at this place in the flash.
    fn matches(&self, flash: &mut dyn Reader, at: usize) -> bool;
    fn write(&self, flash: &mut dyn Reader, at: usize) -> Result<(), ()>;
}

/// `Flash` in a form `Source` can take without knowing its type.
pub trait Reader {
    fn read_at(&mut self, offset: usize, out: &mut [u8]) -> Result<(), ()>;
    fn write_at(&mut self, offset: usize, data: &[u8]) -> Result<(), ()>;
    fn erase_at(&mut self, offset: usize) -> Result<(), ()>;
}

impl<F: Flash> Reader for F {
    fn read_at(&mut self, offset: usize, out: &mut [u8]) -> Result<(), ()> {
        self.read(offset, out)
    }
    fn write_at(&mut self, offset: usize, data: &[u8]) -> Result<(), ()> {
        self.write_sector(offset, data)
    }
    fn erase_at(&mut self, offset: usize) -> Result<(), ()> {
        self.erase_sector(offset)
    }
}

/// An image as package.py packs it: its length, its SHA-256 and the packed
/// bytes.
pub struct Packed(pub &'static [u8]);

/// How far back the packer of the recovery looks.
const RECOVERY_WINDOW: usize = 4096;

impl Packed {
    fn split(&self) -> Option<(usize, &'static [u8; 32], &'static [u8])> {
        let (length, rest) = self.0.split_first_chunk()?;
        let (digest, bytes) = rest.split_first_chunk()?;
        Some((u32::from_le_bytes(*length) as usize, digest, bytes))
    }
}

impl Source for Packed {
    fn length(&self) -> usize {
        self.split().map_or(0, |(length, ..)| length)
    }

    /// By its hash: this is asked at every start, and unpacking takes longer.
    fn matches(&self, flash: &mut dyn Reader, at: usize) -> bool {
        let Some((length, digest, _)) = self.split() else { return false };
        let mut hasher = Sha256::new();
        let mut sector = [0u8; SECTOR];
        for offset in (0..length).step_by(SECTOR) {
            let part = &mut sector[..SECTOR.min(length - offset)];
            if flash.read_at(at + offset, part).is_err() {
                return false;
            }
            hasher.update(part);
        }
        hasher.finalize()[..] == digest[..]
    }

    /// The first sector last, as in `copy`.
    fn write(&self, flash: &mut dyn Reader, at: usize) -> Result<(), ()> {
        let (length, _, mut rest) = self.split().ok_or(())?;
        let mut from = unpack::Unpack::new(RECOVERY_WINDOW).ok_or(())?;
        let mut first = [0xffu8; SECTOR];
        let mut sector = [0xffu8; SECTOR];
        flash.erase_at(at)?;
        for offset in (0..length).step_by(SECTOR) {
            sector.fill(0xff);
            from.read(&mut sector[..SECTOR.min(length - offset)], |packed| {
                let (now, later) = rest.split_at(rest.len().min(256));
                packed.extend_from_slice(now);
                rest = later;
                Some(())
            })
            .ok_or(())?;
            if offset == 0 {
                first = sector;
            } else {
                flash.write_at(at + offset, &sector)?;
            }
        }
        flash.write_at(at, &first)
    }
}
