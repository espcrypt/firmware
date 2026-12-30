//! The layout of a board with a screen: 1 MB for the storage, and the rest of
//! the flash for the firmware. A board that has the usual layout goes over to
//! it by itself, and keeps what is in its storage.
//!
//! ```text
//! 0x009000  storage, part 1
//! 0x080000  firmware (ota_0)
//! 0x340000  recovery (ota_1)
//! 0x360000  storage, part 3
//! 0x3ff000  layout
//! ```
//!
//! Which layout a board has is only in its partition table. The storage of
//! this one lies inside that of the usual one, so while the data is there both
//! are right, and an install over USB that puts the old table back does no
//! harm: the board goes over once more.
//!
//! The table is never erased. The bootloader takes the last entry for a slot,
//! so the new ones are written after those that are there. The very last thing
//! written is one word: until then the table ends before it.

use crate::{
    Flash, LAYOUT, MAIN, MAIN_SIZE, Places, RECOVERY, RECOVERY_SIZE, SECTOR, STORAGE_END, Slot, Source, blank, choose, crc32,
    sequence,
};

pub(crate) const PLACES: Places = Places { main_size: 0x2c_0000, recovery: 0x34_0000 };
const TABLE: usize = 0x8000;
const ENTRY: usize = 32;
/// Those of every install so far, and what follows them: their checksum.
const OLD: usize = 6;
/// The bootloader reads up to an entry that is blank. After a double one it
/// skips one, so there is one more.
const NEW: usize = 3;
/// So many pages have to be free when all of it is in 1 MB.
const SPARE: usize = 24;

fn entry(slot: Slot, at: usize, size: usize) -> [u8; ENTRY] {
    let (kind, name) = match slot {
        Slot::Main => (0x10, b"ota_0"),
        Slot::Recovery => (0x11, b"ota_1"),
    };
    let mut out = [0; ENTRY];
    out[..4].copy_from_slice(&[0xaa, 0x50, 0, kind]);
    out[4..8].copy_from_slice(&(at as u32).to_le_bytes());
    out[8..12].copy_from_slice(&(size as u32).to_le_bytes());
    out[12..17].copy_from_slice(name);
    out
}

/// What goes after the entries that are there.
fn addition() -> [[u8; ENTRY]; NEW] {
    let recovery = entry(Slot::Recovery, PLACES.recovery, RECOVERY_SIZE);
    [entry(Slot::Main, MAIN, PLACES.main_size), recovery, recovery]
}

fn table(flash: &mut impl Flash) -> Option<[[u8; ENTRY]; OLD + NEW + 1]> {
    let mut entries = [[0; ENTRY]; OLD + NEW + 1];
    for (index, entry) in entries.iter_mut().enumerate() {
        flash.read(TABLE + index * ENTRY, entry).ok()?;
    }
    Some(entries)
}

/// Where the table says that the programs are.
pub fn places(flash: &mut impl Flash) -> Places {
    let mut found = [None; 2];
    for entry in table(flash).iter().flatten().take_while(|entry| entry[..4] != [0xff; 4]) {
        let at = |from: usize| u32::from_le_bytes([entry[from], entry[from + 1], entry[from + 2], entry[from + 3]]) as usize;
        if entry[..3] == [0xaa, 0x50, 0] && matches!(entry[3], 0x10 | 0x11) {
            found[usize::from(entry[3] & 1)] = Some((at(4), at(8)));
        }
    }
    let wide = found == [Some((MAIN, PLACES.main_size)), Some((PLACES.recovery, RECOVERY_SIZE))];
    if wide { PLACES } else { Places::USUAL }
}

/// The part of the head of a page that says which one it is, when it holds
/// something. Of two that are the same one is a copy.
fn page(flash: &mut impl Flash, at: usize) -> Option<[u8; 28]> {
    let mut head = [0; ENTRY];
    flash.read(at, &mut head).ok()?;
    let (state, rest) = head.split_first_chunk::<4>()?;
    // In use, full, or being emptied.
    let state = matches!(u32::from_le_bytes(*state), 0xffff_fffe | 0xffff_fffc | 0xffff_fff8);
    (state && crc32(u32::MAX, &rest[..24]).to_le_bytes() == rest[24..]).then(|| rest.try_into().ok()).flatten()
}

fn erase(flash: &mut impl Flash, at: usize) -> Result<(), ()> {
    (0..3).any(|_| flash.erase_sector(at).is_ok() && blank(flash, at)).then_some(()).ok_or(())
}

/// Copies a page to a place that holds nothing. The head goes last: a page
/// with a good one is there as a whole.
fn copy(flash: &mut impl Flash, from: usize, to: usize) -> Result<(), ()> {
    if !blank(flash, to) {
        erase(flash, to)?;
    }
    let mut piece = [0; 256];
    for at in (ENTRY..SECTOR).step_by(piece.len()) {
        let part = &mut piece[..(SECTOR - at).min(256)];
        flash.read(from + at, part)?;
        flash.program(to + at, part)?;
    }
    let mut head = [0; ENTRY];
    flash.read(from, &mut head)?;
    flash.program(to, &head[..4])?;
    if !same(flash, from + ENTRY, to + ENTRY, SECTOR - ENTRY) || !same(flash, from, to, 4) {
        return Err(());
    }
    flash.program(to + 4, &head[4..])?;
    same(flash, from, to, SECTOR).then_some(()).ok_or(())
}

fn same(flash: &mut impl Flash, one: usize, other: usize, length: usize) -> bool {
    let (mut a, mut b) = ([0; 256], [0; 256]);
    (0..length).step_by(256).all(|at| {
        let count = (length - at).min(256);
        flash.read(one + at, &mut a[..count]).is_ok() && flash.read(other + at, &mut b[..count]).is_ok() && a[..count] == b[..count]
    })
}

/// Pages that are not in the storage of the other layout any more.
fn leaving() -> impl Iterator<Item = usize> {
    (RECOVERY + RECOVERY_SIZE..PLACES.recovery + RECOVERY_SIZE).step_by(SECTOR)
}

/// Finishes a move that lost its power between the copy and the erase. This
/// has to come before the storage opens: it would find everything twice.
pub(crate) fn finish(flash: &mut impl Flash) -> Result<(), ()> {
    for from in leaving() {
        let Some(head) = page(flash, from) else { continue };
        if let Some(to) = PLACES.pages().find(|at| page(flash, *at) == Some(head)) {
            // Once more, in case it only just held.
            flash.program(to + 4, &head)?;
            if page(flash, to) != Some(head) {
                return Err(());
            }
            erase(flash, from)?;
        }
    }
    Ok(())
}

/// Brings a board with the usual layout to this one. The firmware runs from
/// the first slot, and the recovery is in place. Anything that goes wrong
/// leaves the board as it is, with all of its data, and the next start tries
/// again. Does nothing when the data does not fit. `finish` comes first.
pub(crate) fn widen(flash: &mut impl Flash, recovery: &dyn Source, busy: &mut dyn FnMut()) -> Result<(), ()> {
    let old = table(flash).ok_or(())?;
    let new = addition();
    // Only after a table that is exactly as all installs wrote it, and with
    // nothing behind it but what this wrote before a power cut.
    let end = [0xff; ENTRY];
    let known = old[3] == entry(Slot::Main, MAIN, MAIN_SIZE)
        && old[4] == entry(Slot::Recovery, RECOVERY, MAIN_SIZE)
        && old[5][..2] == [0xeb, 0xeb]
        && old[OLD][..4] == [0xff; 4]
        && old[OLD..OLD + NEW].iter().zip(&new).all(|(have, want)| have.iter().zip(want).all(|(have, want)| have & want == *want))
        && old[OLD + NEW] == end;
    if !known || recovery.length() > RECOVERY_SIZE {
        return Err(());
    }
    let count = Places::USUAL.pages().filter(|at| page(flash, *at).is_some()).count();
    if count + SPARE > PLACES.pages().count() {
        return Err(());
    }
    let mut free = PLACES.pages();
    for from in leaving() {
        if page(flash, from).is_none() {
            continue;
        }
        busy();
        loop {
            let to = free.next().ok_or(())?;
            // One that does not take it is left out.
            if page(flash, to).is_none() && copy(flash, from, to).is_ok() {
                break;
            }
            // A copy that is not good may never be taken for one that is.
            if page(flash, to) == page(flash, from) {
                flash.program(to, &[0; 4])?;
                let _ = flash.erase_sector(to);
                if page(flash, to).is_some() {
                    return Err(());
                }
            }
        }
        erase(flash, from)?;
    }
    if !recovery.matches(flash, PLACES.recovery) {
        busy();
        recovery.write(flash, PLACES.recovery)?;
        if !recovery.matches(flash, PLACES.recovery) {
            return Err(());
        }
    }
    // With twice as many slots in the table the number of the choice counts
    // in fours. This one is right for both.
    if sequence(flash).is_none_or(|number| number % 4 != 1) {
        choose(flash, Slot::Main)?;
    }
    for (index, entry) in new.iter().enumerate().rev() {
        let at = TABLE + (OLD + index) * ENTRY;
        flash.program(at + 4, &entry[4..])?;
        if index > 0 {
            flash.program(at, &entry[..4])?;
        }
    }
    let written = table(flash).ok_or(())?;
    if written[..OLD] != old[..OLD] || written[OLD][4..] != new[0][4..] || written[OLD + 1..OLD + NEW] != new[1..] || written[OLD + NEW] != end {
        return Err(());
    }
    flash.program(TABLE + OLD * ENTRY, &new[0][..4])?;
    (places(flash) == PLACES).then_some(()).ok_or(())
}

const _: () = assert!(
    PLACES.recovery == MAIN + PLACES.main_size
        && PLACES.recovery.is_multiple_of(0x1_0000)
        && PLACES.recovery + RECOVERY_SIZE < STORAGE_END
        && STORAGE_END == LAYOUT
);
