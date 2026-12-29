//! An update that came in without a cable. It waits in empty pages of the
//! storage until the recovery puts it in place: the firmware cannot write over
//! itself while it runs. To the storage such a page is a broken one, which it
//! erases before it uses it, so nothing has to be cleaned up.
//!
//! A page is `MAGIC`, the id of the update, the number of the page, two bytes
//! nobody uses and the CRC-32 of the rest: `ROOM` bytes of the image.

use crate::{Flash, Image, MAIN, MAIN_SIZE, RECOVERY, RECOVERY_SIZE, REQUEST, SECTOR, STORAGE, STORAGE_END, STORAGE_SIZE, Slot, copy, crc32, select, signed_image};

const MAGIC: [u8; 16] = *b"espcrypt:staged!";
const INSTALL: [u8; 16] = *b"espcrypt:install";
const HEAD: usize = 32;
pub const ROOM: usize = SECTOR - HEAD;
const MOST: usize = MAIN_SIZE.div_ceil(ROOM);

pub fn pages(length: usize) -> usize {
    length.div_ceil(ROOM)
}

/// Fills in the head of a page that has its part of the image already.
pub fn seal(page: &mut [u8; SECTOR], id: u32, index: usize) {
    let sum = crc32(0, &page[HEAD..]);
    page[..HEAD].fill(0xff);
    page[..16].copy_from_slice(&MAGIC);
    page[16..20].copy_from_slice(&id.to_le_bytes());
    page[20..22].copy_from_slice(&(index as u16).to_le_bytes());
    page[24..28].copy_from_slice(&sum.to_le_bytes());
}

fn word(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

/// Where every part of an update is. As a `Flash` it is the image itself,
/// from 0.
pub struct Staged<'a, F> {
    pub flash: &'a mut F,
    /// Sectors of the flash.
    places: [u16; MOST],
    length: usize,
}

impl<'a, F: Flash> Staged<'a, F> {
    /// None unless all of it is there, and as it was written.
    pub fn find(flash: &'a mut F, id: u32, length: usize) -> Option<Self> {
        let count = pages(length);
        if length == 0 || count > MOST {
            return None;
        }
        let mut places = [0u16; MOST];
        let mut page = [0u8; SECTOR];
        let parts = [STORAGE..STORAGE + STORAGE_SIZE, MAIN + MAIN_SIZE..RECOVERY, RECOVERY + RECOVERY_SIZE..STORAGE_END];
        for at in parts.into_iter().flat_map(|part| part.step_by(SECTOR)) {
            flash.read(at, &mut page[..HEAD]).ok()?;
            let index = usize::from(page[20]) | usize::from(page[21]) << 8;
            if page[..16] != MAGIC || word(&page[16..]) != id || index >= count {
                continue;
            }
            flash.read(at, &mut page).ok()?;
            if crc32(0, &page[HEAD..]) == word(&page[24..]) {
                places[index] = (at / SECTOR) as u16;
            }
        }
        places[..count].iter().all(|place| *place != 0).then_some(Staged { flash, places, length })
    }

    /// The image, when it is signed firmware for this chip.
    pub fn check(&mut self, chip: [u8; 2]) -> Option<Image> {
        let mut id = [0; 2];
        self.read(12, &mut id).ok()?;
        let length = self.length;
        signed_image(self, 0, length).filter(|image| image.is_firmware() && image.length == length && id == chip)
    }

    /// Puts it in place. The first sector goes last, as always.
    pub fn install(&mut self) -> Result<(), ()> {
        struct Over<'b, 'a, F>(&'b mut Staged<'a, F>);
        impl<F: Flash> Flash for Over<'_, '_, F> {
            fn read(&mut self, offset: usize, out: &mut [u8]) -> Result<(), ()> {
                // `copy` reads the image from its own place.
                self.0.read(offset, out)
            }
            fn write_sector(&mut self, offset: usize, data: &[u8]) -> Result<(), ()> {
                self.0.flash.write_sector(offset, data)
            }
            fn erase_sector(&mut self, offset: usize) -> Result<(), ()> {
                self.0.flash.erase_sector(offset)
            }
        }
        let length = self.length;
        copy(&mut Over(self), 0, MAIN, length)
    }
}

impl<F: Flash> Flash for Staged<'_, F> {
    fn read(&mut self, offset: usize, out: &mut [u8]) -> Result<(), ()> {
        if offset.checked_add(out.len()).is_none_or(|end| end > self.length) {
            return Err(());
        }
        let mut done = 0;
        while done < out.len() {
            let at = offset + done;
            let count = (ROOM - at % ROOM).min(out.len() - done);
            let place = usize::from(self.places[at / ROOM]) * SECTOR + HEAD + at % ROOM;
            self.flash.read(place, &mut out[done..done + count])?;
            done += count;
        }
        Ok(())
    }

    fn write_sector(&mut self, _: usize, _: &[u8]) -> Result<(), ()> {
        Err(())
    }

    fn erase_sector(&mut self, _: usize) -> Result<(), ()> {
        Err(())
    }
}

/// Has the recovery put this update in place at the next start.
pub fn request(flash: &mut impl Flash, id: u32, length: usize) -> Result<(), ()> {
    let mut raw = [0; 24];
    raw[..16].copy_from_slice(&INSTALL);
    raw[16..20].copy_from_slice(&id.to_le_bytes());
    raw[20..].copy_from_slice(&(length as u32).to_le_bytes());
    flash.write_sector(REQUEST, &raw)?;
    select(flash, Slot::Recovery)
}

/// The id and the length of the update that has to be put in place.
pub fn requested(flash: &mut impl Flash) -> Option<(u32, usize)> {
    let mut raw = [0; 24];
    flash.read(REQUEST, &mut raw).ok()?;
    (raw[..16] == INSTALL).then(|| (word(&raw[16..]), word(&raw[20..]) as usize))
}
