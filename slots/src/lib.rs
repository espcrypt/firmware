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
//! part is used for a program, so no board ever has its table rewritten.

pub mod signature;
pub mod staged;

use sha2::{Digest, Sha256};

pub const SECTOR: usize = 4096;
pub const OTADATA: usize = 0x7_0000;
pub const REQUEST: usize = 0x7_3000;
pub const MAIN: usize = 0x8_0000;
/// With `long-main` it goes up to the recovery, and the storage has no part 2.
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

pub trait Flash {
    fn read(&mut self, offset: usize, out: &mut [u8]) -> Result<(), ()>;
    /// Erases the sector and writes `data`, at most a sector, to it.
    fn write_sector(&mut self, offset: usize, data: &[u8]) -> Result<(), ()>;
    fn erase_sector(&mut self, offset: usize) -> Result<(), ()>;
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Slot {
    Main,
    Recovery,
}

impl Slot {
    pub const fn offset(self) -> usize {
        match self {
            Slot::Main => MAIN,
            Slot::Recovery => RECOVERY,
        }
    }

    pub const fn size(self) -> usize {
        match self {
            Slot::Main => MAIN_SIZE,
            Slot::Recovery => RECOVERY_SIZE,
        }
    }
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
}

impl Image {
    /// Firmware that may go in the main slot.
    pub fn is_firmware(&self) -> bool {
        self.layout && !self.recovery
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
    let mut hasher = Sha256::new();
    let (mut recovery, mut layout) = (false, false);
    let mut offset = 0;
    while offset < body {
        flash.read(at + offset, &mut sector).ok()?;
        hasher.update(sector);
        if offset == 0 {
            recovery = sector[NAME_AT..].starts_with(RECOVERY_NAME.as_bytes());
        }
        // Aligned in the image, so it never lies across two sectors.
        layout |= holds(&sector, &LAYOUT_MARKER);
        offset += SECTOR;
    }
    let digest: [u8; 32] = hasher.finalize().into();
    flash.read(at + body, &mut sector).ok()?;
    signature::check_by(&sector, &digest, key).ok()?;
    Some(Image { length: body + SECTOR, digest, recovery, layout })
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

fn entry_sequence(flash: &mut impl Flash, index: usize) -> Option<u32> {
    let mut entry = [0u8; ENTRY];
    flash.read(OTADATA + index * SECTOR, &mut entry).ok()?;
    let sequence = u32::from_le_bytes([entry[0], entry[1], entry[2], entry[3]]);
    let crc = u32::from_le_bytes([entry[28], entry[29], entry[30], entry[31]]);
    let state = u32::from_le_bytes([entry[24], entry[25], entry[26], entry[27]]);
    // 3 and 4: marked invalid or aborted, which the bootloader skips.
    (sequence != 0 && sequence != u32::MAX && crc == crc32(u32::MAX, &entry[..4]) && state != 3 && state != 4)
        .then_some(sequence)
}

/// The slot the bootloader starts.
pub fn selected(flash: &mut impl Flash) -> Slot {
    let newest = entry_sequence(flash, 0).max(entry_sequence(flash, 1));
    match newest {
        Some(sequence) if sequence % 2 == 0 => Slot::Recovery,
        _ => Slot::Main,
    }
}

/// Has the bootloader start `slot`. The entry in force stays until the new
/// one is written, so a power cut leaves one of the two choices, never none.
pub fn select(flash: &mut impl Flash, slot: Slot) -> Result<(), ()> {
    if selected(flash) == slot && chosen(flash) {
        return Ok(());
    }
    let (first, second) = (entry_sequence(flash, 0), entry_sequence(flash, 1));
    let newest = first.max(second).unwrap_or(0);
    let parity = match slot {
        Slot::Main => 1,
        Slot::Recovery => 0,
    };
    let mut sequence = newest + 1;
    if sequence % 2 != parity {
        sequence += 1;
    }
    let target = usize::from(first >= second && first.is_some());
    let mut entry = [0xffu8; ENTRY];
    entry[..4].copy_from_slice(&sequence.to_le_bytes());
    let crc = crc32(u32::MAX, &entry[..4]);
    entry[28..].copy_from_slice(&crc.to_le_bytes());
    flash.write_sector(OTADATA + target * SECTOR, &entry)?;
    (selected(flash) == slot).then_some(()).ok_or(())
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

/// Erases everything the owner kept on the board, for the next one. What
/// starts the board stays: with secure boot on nothing else can be put there.
/// The request goes last, so after a power cut the next start goes on with it.
/// Do not go on starting while `wipe_requested` still holds after this: what
/// is stored from then on would be erased too.
pub fn wipe(flash: &mut impl Flash) {
    let parts = [
        STORAGE..STORAGE + STORAGE_SIZE,
        MAIN + MAIN_SIZE..RECOVERY,
        RECOVERY + RECOVERY_SIZE..STORAGE_END,
    ];
    // Without the layout the other parts belong to the two firmware slots, and
    // this may be running from one of them.
    let used = if large_storage(flash) { parts.len() } else { 1 };
    for sector in parts.into_iter().take(used).flat_map(|part| part.step_by(SECTOR)) {
        for _ in 0..3 {
            if blank(flash, sector) {
                break;
            }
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

/// Whether a slot was chosen since the last install over USB, which always
/// writes the first part of the flash and leaves no choice in it.
fn chosen(flash: &mut impl Flash) -> bool {
    entry_sequence(flash, 0).is_some() || entry_sequence(flash, 1).is_some()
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
pub fn settle(flash: &mut impl Flash, recovery: &dyn Source, key: &[u8; 32]) -> Next {
    if recovery.length() == 0 {
        return Next::Go;
    }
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
    if large && selected(flash) == Slot::Main && recovery.matches(flash) {
        // From now on an empty first part is no reason to erase the others.
        let _ = select(flash, Slot::Main);
        return Next::Go;
    }
    if !large
        && selected(flash) == Slot::Recovery
        && let Some(own) = signed_image_by(flash, RECOVERY, MAIN_SIZE, key).filter(Image::is_firmware)
    {
        // This firmware runs from the second slot: move it to the first.
        let moved = copy(flash, RECOVERY, MAIN, own.length).is_ok()
            && signed_image_by(flash, MAIN, MAIN_SIZE, key) == Some(own)
            && select(flash, Slot::Main).is_ok();
        return if moved { Next::Restart } else { Next::Go };
    }
    if signed_image_by(flash, MAIN, MAIN_SIZE, key).filter(Image::is_firmware).is_none() {
        return Next::Go;
    }
    // Only with the firmware itself in the slot that starts may the other
    // one be written.
    if selected(flash) != Slot::Main && select(flash, Slot::Main).is_err() {
        return Next::Go;
    }
    if !recovery.matches(flash) {
        if recovery.length() > RECOVERY_SIZE || recovery.write(flash).is_err() || !recovery.matches(flash) {
            return Next::Go;
        }
    }
    if !large && signed_image_by(flash, RECOVERY, RECOVERY_SIZE, key).is_some_and(|image| image.recovery) {
        // Pages of an earlier life of this board must not come back as data.
        for part in [MAIN + MAIN_SIZE..RECOVERY, RECOVERY + RECOVERY_SIZE..STORAGE_END] {
            for sector in part.step_by(SECTOR) {
                let mut state = [0u8; 4];
                if flash.read(sector, &mut state).is_err()
                    || (state[0] & 1 == 0 && state[1..] == [0xff; 3] && flash.erase_sector(sector).is_err())
                {
                    return Next::Go;
                }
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
    fn length(&self) -> usize;
    fn sector(&self, index: usize, out: &mut [u8; SECTOR]);

    fn matches(&self, flash: &mut dyn Reader) -> bool {
        let (mut want, mut have) = ([0u8; SECTOR], [0u8; SECTOR]);
        (0..self.length().div_ceil(SECTOR)).all(|index| {
            self.sector(index, &mut want);
            flash.read_at(RECOVERY + index * SECTOR, &mut have).is_ok() && want == have
        })
    }

    /// The first sector last, as in `copy`.
    fn write(&self, flash: &mut dyn Reader) -> Result<(), ()> {
        let mut sector = [0u8; SECTOR];
        flash.erase_at(RECOVERY)?;
        for index in (1..self.length().div_ceil(SECTOR)).chain([0]) {
            self.sector(index, &mut sector);
            flash.write_at(RECOVERY + index * SECTOR, &sector)?;
        }
        Ok(())
    }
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

/// An image with its long runs of one byte left out: `length`, then pieces of
/// a head (top bit set: a run of the byte that follows) and their bytes.
pub struct Packed(pub &'static [u8]);

impl Source for Packed {
    fn length(&self) -> usize {
        self.0.first_chunk().map_or(0, |raw| u32::from_le_bytes(*raw) as usize)
    }

    fn sector(&self, index: usize, out: &mut [u8; SECTOR]) {
        out.fill(0xff);
        let (from, to) = (index * SECTOR, (index + 1) * SECTOR);
        let (mut at, mut rest) = (0usize, self.0.get(4..).unwrap_or(&[]));
        while at < to {
            let Some((head, tail)) = rest.split_first_chunk() else { return };
            let head = u32::from_le_bytes(*head);
            let (run, count) = (head >> 31 == 1, (head & 0x7fff_ffff) as usize);
            let bytes = if run { 1 } else { count };
            let Some((data, tail)) = tail.split_at_checked(bytes) else { return };
            let (start, end) = (at.max(from), (at + count).min(to));
            if start < end {
                let place = &mut out[start - from..end - from];
                if run { place.fill(data[0]) } else { place.copy_from_slice(&data[start - at..end - at]) }
            }
            at += count;
            rest = tail;
        }
    }
}
