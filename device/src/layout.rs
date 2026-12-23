//! The storage as one range, whatever pieces of the flash it is made of: the
//! partition it always had, what the firmware leaves of its slot, and what
//! the recovery leaves of the other one.

use embedded_storage::nor_flash::{ErrorType, MultiwriteNorFlash, NorFlash, ReadNorFlash};
use esp_nvs::platform::Crc;
use espcrypt_slots::{MAIN, MAIN_SIZE, RECOVERY, RECOVERY_SIZE, STORAGE, STORAGE_END, STORAGE_SIZE};

const SECOND: usize = MAIN + MAIN_SIZE;
const THIRD: usize = RECOVERY + RECOVERY_SIZE;

/// Where each piece starts in flash and how long it is, in storage order.
const PIECES: [(usize, usize); 3] = [
    (STORAGE, STORAGE_SIZE),
    (SECOND, RECOVERY - SECOND),
    (THIRD, STORAGE_END - THIRD),
];

/// The storage once the recovery is in place.
pub const LARGE: usize = PIECES[0].1 + PIECES[1].1 + PIECES[2].1;
/// The storage of a board that still has two slots for the firmware.
pub const SMALL: usize = STORAGE_SIZE;

pub struct Spread<T>(pub T);

#[cfg(target_os = "none")]
pub type Board = Spread<esp_storage::FlashStorage>;

/// The flash address of a place in the storage, and how much follows it
/// there without a gap.
fn place(offset: usize) -> Option<(usize, usize)> {
    let mut start = 0;
    for (address, size) in PIECES {
        if offset < start + size {
            return Some((address + offset - start, start + size - offset));
        }
        start += size;
    }
    None
}

impl<T: ReadNorFlash> Spread<T> {
    /// Runs `each` on every unbroken part of a range: its flash address and
    /// its place in the range.
    fn parts<E>(offset: u32, length: usize, mut each: impl FnMut(usize, usize, usize) -> Result<(), E>) -> Result<(), E> {
        let mut done = 0;
        while done < length {
            // Past the end: an address no flash has, so the driver refuses it.
            let (address, rest) = place(offset as usize + done).unwrap_or((0x4000_0000, usize::MAX));
            let count = rest.min(length - done);
            each(address, done, count)?;
            done += count;
        }
        Ok(())
    }
}

impl<T: ErrorType> ErrorType for Spread<T> {
    type Error = T::Error;
}

impl<T: ReadNorFlash> ReadNorFlash for Spread<T> {
    const READ_SIZE: usize = T::READ_SIZE;

    fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), Self::Error> {
        Self::parts(offset, bytes.len(), |address, at, count| {
            self.0.read(address as u32, &mut bytes[at..at + count])
        })
    }

    fn capacity(&self) -> usize {
        LARGE
    }
}

impl<T: NorFlash> NorFlash for Spread<T> {
    const WRITE_SIZE: usize = T::WRITE_SIZE;
    const ERASE_SIZE: usize = T::ERASE_SIZE;

    fn erase(&mut self, from: u32, to: u32) -> Result<(), Self::Error> {
        Self::parts(from, to.saturating_sub(from) as usize, |address, _, count| {
            self.0.erase(address as u32, (address + count) as u32)
        })
    }

    fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), Self::Error> {
        Self::parts(offset, bytes.len(), |address, at, count| {
            self.0.write(address as u32, &bytes[at..at + count])
        })
    }
}

impl<T: MultiwriteNorFlash> MultiwriteNorFlash for Spread<T> {}

impl<T: Crc> Crc for Spread<T> {
    fn crc32(init: u32, data: &[u8]) -> u32 {
        T::crc32(init, data)
    }
}
