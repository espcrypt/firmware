//! An update that came in without a cable. It waits in empty pages of the
//! storage, and in what the firmware leaves of its slot, until the recovery
//! puts it in place: the firmware cannot write over itself while it runs. To
//! the storage such a page is a broken one, which it erases before it uses it,
//! so nothing has to be cleaned up.
//!
//! A page is `MAGIC`, the id of the update, the number of the page, two bytes
//! nobody uses and the CRC-32 of the rest: `ROOM` bytes of what came in. That
//! is the image, or the image packed as `unpack` reads it.

use alloc::{boxed::Box, vec, vec::Vec};

use crate::{Flash, Image, Look, MAIN, REQUEST, SECTOR, Slot, crc32, image_end, places, select, signature, unpack::Unpack};

const MAGIC: [u8; 16] = *b"espcrypt:staged!";
const INSTALL: [u8; 16] = *b"espcrypt:install";
const HEAD: usize = 32;
pub const ROOM: usize = SECTOR - HEAD;
/// How far back the packer looks.
const WINDOW: usize = 8192;

pub fn pages(length: usize) -> usize {
    length.div_ceil(ROOM)
}

/// Fills in the head of a page that has its part of the update already.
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

/// What came in: which update it is, how long it is, and how long the image.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Update {
    pub id: u32,
    pub length: usize,
    /// The same as `length` when it is not packed.
    pub whole: usize,
}

/// The sectors behind the firmware that runs and behind the one that comes.
/// Nothing uses these.
pub fn tail(flash: &mut impl Flash, whole: usize) -> core::ops::Range<usize> {
    let size = places(flash).main_size;
    let own = image_end(flash, MAIN, size).map_or(size, |end| end.next_multiple_of(SECTOR) + SECTOR);
    let from = own.max(whole).min(size);
    MAIN + from..MAIN + size
}

/// Where every part of an update is.
pub struct Staged<'a, F> {
    pub flash: &'a mut F,
    /// Sectors of the flash.
    places: Vec<u16>,
    update: Update,
    /// How far `next` is in what came in, and in the image.
    at: usize,
    done: usize,
    unpack: Option<Unpack>,
}

impl<'a, F: Flash> Staged<'a, F> {
    /// None unless all of it is there, and as it was written.
    pub fn find(flash: &'a mut F, update: Update) -> Option<Self> {
        let count = pages(update.length);
        let all = places(flash);
        if update.length == 0 || !update.whole.is_multiple_of(SECTOR) || !(2 * SECTOR..=all.main_size).contains(&update.whole) || update.length > update.whole {
            return None;
        }
        let mut found = vec![0u16; count];
        let mut page = Box::new([0u8; SECTOR]);
        let tail = (MAIN + update.whole..MAIN + all.main_size).step_by(SECTOR);
        for at in all.pages().chain(tail) {
            flash.read(at, &mut page[..HEAD]).ok()?;
            let index = usize::from(page[20]) | usize::from(page[21]) << 8;
            if page[..16] != MAGIC || word(&page[16..]) != update.id || index >= count {
                continue;
            }
            flash.read(at, &mut page[..]).ok()?;
            if crc32(0, &page[HEAD..]) == word(&page[24..]) {
                found[index] = (at / SECTOR) as u16;
            }
        }
        found.iter().all(|place| *place != 0).then_some(Staged { flash, places: found, update, at: 0, done: 0, unpack: None })
    }

    pub fn update(&self) -> Update {
        self.update
    }

    /// The next bytes of what came in, at most to the end of a page.
    fn more(&mut self, out: &mut [u8]) -> Option<usize> {
        let count = (ROOM - self.at % ROOM).min(out.len()).min(self.update.length - self.at);
        let place = usize::from(*self.places.get(self.at / ROOM)?) * SECTOR + HEAD + self.at % ROOM;
        self.flash.read(place, &mut out[..count]).ok()?;
        self.at += count;
        Some(count)
    }

    /// The next sector of the image, and where it goes in it. After the last
    /// one it begins again.
    pub fn next(&mut self, sector: &mut [u8; SECTOR]) -> Option<usize> {
        if self.done >= self.update.whole {
            self.done = 0;
        }
        if self.done == 0 {
            self.at = 0;
            self.unpack = None;
        }
        if self.update.length == self.update.whole {
            let mut have = 0;
            while have < SECTOR {
                have += self.more(&mut sector[have..]).filter(|count| *count > 0)?;
            }
        } else {
            let mut unpack = match self.unpack.take() {
                Some(unpack) => unpack,
                None => Unpack::new(WINDOW)?,
            };
            unpack.read(sector, |packed| {
                let mut piece = [0; 256];
                if self.at < self.update.length {
                    let count = self.more(&mut piece)?;
                    packed.extend_from_slice(&piece[..count]);
                }
                Some(())
            })?;
            self.unpack = Some(unpack);
        }
        let at = self.done;
        self.done += SECTOR;
        Some(at)
    }

    /// The image, when it is signed firmware for this chip that fits here.
    pub fn check(&mut self, chip: [u8; 2]) -> Option<Image> {
        let mut check = Check::new(self.update.whole, chip);
        let mut sector = Box::new([0; SECTOR]);
        loop {
            let at = self.next(&mut sector)?;
            if let Some(result) = check.at(at, &sector) {
                let places = places(self.flash);
                return result.filter(|image| image.fits(places));
            }
        }
    }

    /// Puts it in place. The first sector goes last, as always.
    pub fn install(&mut self) -> Result<(), ()> {
        self.done = 0;
        let mut first = Box::new([0; SECTOR]);
        self.next(&mut first).ok_or(())?;
        self.flash.erase_sector(MAIN)?;
        let mut sector = Box::new([0; SECTOR]);
        while self.done < self.update.whole {
            let at = self.next(&mut sector).ok_or(())?;
            self.flash.write_sector(MAIN + at, &sector[..])?;
        }
        self.flash.write_sector(MAIN, &first[..])
    }
}

/// Checks an image that comes a sector at a time.
pub struct Check {
    look: Option<Look>,
    whole: usize,
    chip: [u8; 2],
}

impl Check {
    pub fn new(whole: usize, chip: [u8; 2]) -> Self {
        Check { look: Some(Look::new()), whole, chip }
    }

    /// Some after the last sector.
    pub fn at(&mut self, at: usize, sector: &[u8; SECTOR]) -> Option<Option<Image>> {
        if at == 0 && sector[12..14] != self.chip {
            return Some(None);
        }
        if at + SECTOR < self.whole {
            self.look.as_mut()?.at(at, sector);
            return None;
        }
        Some(self.look.take().and_then(|look| look.end(at, sector, &signature::RELEASE_KEY)))
    }
}

/// Has the recovery put this update in place at the next start.
pub fn request(flash: &mut impl Flash, update: Update) -> Result<(), ()> {
    let mut raw = [0; 28];
    raw[..16].copy_from_slice(&INSTALL);
    raw[16..20].copy_from_slice(&update.id.to_le_bytes());
    raw[20..24].copy_from_slice(&(update.length as u32).to_le_bytes());
    raw[24..].copy_from_slice(&(update.whole as u32).to_le_bytes());
    flash.write_sector(REQUEST, &raw)?;
    select(flash, Slot::Recovery)
}

/// The update that has to be put in place.
pub fn requested(flash: &mut impl Flash) -> Option<Update> {
    let mut raw = [0; 28];
    flash.read(REQUEST, &mut raw).ok()?;
    (raw[..16] == INSTALL).then(|| Update {
        id: word(&raw[16..]),
        length: word(&raw[20..]) as usize,
        whole: word(&raw[24..]) as usize,
    })
}
