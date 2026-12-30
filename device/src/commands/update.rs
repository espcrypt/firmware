//! Updates without a cable: a paired computer sends signed firmware, and it
//! waits in empty pages until the recovery puts it in place. See
//! `espcrypt_slots::staged`.

use espcrypt_slots::{Flash, SECTOR, staged};

use super::*;
use crate::settle::Chip;

const CHIP_ID: [u8; 2] = [0, 0];
/// Pages that stay free for what is kept on the board.
const SPARE: usize = 12;

#[derive(Default)]
pub(super) struct Coming {
    id: u32,
    size: usize,
    /// How long the image is: `size`, or more when it comes packed.
    whole: usize,
    received: usize,
    /// What does not fill a page yet, after room for its head.
    page: Vec<u8>,
    /// How many pages came.
    pages: usize,
    /// What is left of the sectors behind the firmware. After those it goes
    /// in the storage.
    tail: core::ops::Range<usize>,
    places: Vec<u32>,
}

const NOT_RUNNING: &str = "no firmware update is running";
const NO_MEMORY: &str = "not enough free memory; try again";
const NO_ROOM: &str = "not enough free storage for an update without a cable: connect the board with a cable";

/// To check an update takes a page, a sector, and what it takes to unpack it,
/// and all else on the board still needs some. Without that the board would
/// start again, with the old firmware.
fn room_to_check() -> bool {
    const PARTS: [usize; 4] = [2 * SECTOR, SECTOR, SECTOR, SECTOR];
    const OTHERS: usize = 8 * 1024;
    let mut held: [Vec<u8>; 4] = Default::default();
    held.iter_mut().zip(PARTS).all(|(part, size)| part.try_reserve_exact(size).is_ok()) && esp_alloc::HEAP.free() >= OTHERS
}

/// Whether it is signed firmware for this board, and with `newer` also newer
/// than what runs. This goes over all of it, which takes seconds when it is
/// packed, so others get their turn.
async fn signed(mut update: staged::Staged<'_, Chip>, newer: bool) -> bool {
    let mut check = staged::Check::new(update.update().whole, CHIP_ID);
    let mut sector = alloc::boxed::Box::new([0; SECTOR]);
    while let Some(at) = update.next(&mut sector) {
        // What the file said about itself was not signed.
        if newer && at == 0 && crate::firmware::described(&sector[..]).is_none_or(|version| version <= crate::firmware::state().own) {
            return false;
        }
        if let Some(image) = check.at(at, &sector) {
            return image.is_some_and(|image| image.fits(crate::layout::places()));
        }
        embassy_futures::yield_now().await;
    }
    false
}

impl<T: esp_nvs::platform::Platform> DeviceCommands<T> {
    pub(super) async fn update_begin(
        &mut self,
        size: Option<f64>,
        whole: Option<f64>,
    ) -> (bool, Option<&'static str>, Value) {
        self.update_stop();
        let size = size.map_or(0, |size| size as usize);
        let whole = whole.map_or(size, |whole| whole as usize);
        let fits = (2 * SECTOR..=crate::layout::places().main_size).contains(&whole);
        if !fits || size == 0 || size > whole || whole % SECTOR != 0 {
            return (false, Some("firmware image is empty or invalid"), Value::Null);
        }
        if !crate::layout::spread() || !crate::settle::takes_updates() {
            return (false, Some("this board has no recovery yet"), Value::Null);
        }
        let Some(store) = self.store.as_mut() else {
            return (false, Some("storage is not ready"), Value::Null);
        };
        let tail = staged::tail(&mut Chip(esp_storage::FlashStorage::new()), whole);
        if store.free_pages() + tail.len() / SECTOR < staged::pages(size) + SPARE {
            return (false, Some(NO_ROOM), Value::Null);
        }
        if !self.confirm_boot(30).await {
            return (false, Some(NOT_CONFIRMED), Value::Null);
        }
        let mut id = [0; 4];
        self.rng.fill_random(&mut id);
        let mut places = Vec::new();
        if places.try_reserve_exact(staged::pages(size)).is_err() {
            return (false, Some(NO_MEMORY), Value::Null);
        }
        self.coming = Some(Coming { id: u32::from_le_bytes(id), size, whole, tail, places, ..Default::default() });
        crate::screen::receives(Some(0));
        (true, None, Value::Null)
    }

    pub(super) fn update_write(&mut self, encoded: Option<&str>) -> (bool, Option<&'static str>, Value) {
        let (encoded, mut part) = (encoded.unwrap_or(""), Vec::new());
        if part.try_reserve_exact(encoded.len() / 4 * 3 + 3).is_err() {
            self.update_stop();
            return (false, Some(NO_MEMORY), Value::Null);
        }
        let good = STANDARD.decode_vec(encoded, &mut part).is_ok();
        self.update_add(if good && part.len() <= SECTOR { &part } else { &[] })
    }

    /// The next part of the firmware, also when the board gets it itself.
    pub(super) fn update_add(&mut self, part: &[u8]) -> (bool, Option<&'static str>, Value) {
        let Some(coming) = self.coming.as_mut() else {
            return (false, Some(NOT_RUNNING), Value::Null);
        };
        if part.is_empty() || coming.received + part.len() > coming.size {
            self.update_stop();
            return (false, Some("invalid firmware chunk"), Value::Null);
        }
        coming.received += part.len();
        let last = coming.received == coming.size;
        crate::screen::receives(Some((coming.received * 100 / coming.size) as u8));
        let mut rest = part;
        while !rest.is_empty() {
            if coming.page.is_empty() {
                if coming.page.try_reserve_exact(SECTOR).is_err() {
                    self.update_stop();
                    return (false, Some(NO_MEMORY), Value::Null);
                }
                coming.page.resize(SECTOR - staged::ROOM, 0);
            }
            let (now, later) = rest.split_at(rest.len().min(SECTOR - coming.page.len()));
            coming.page.extend_from_slice(now);
            rest = later;
            if coming.page.len() < SECTOR && !(last && rest.is_empty()) {
                continue;
            }
            coming.page.resize(SECTOR, 0xff);
            let Ok(page) = <&mut [u8; SECTOR]>::try_from(coming.page.as_mut_slice()) else { continue };
            staged::seal(page, coming.id, coming.pages);
            coming.pages += 1;
            let kept = if let Some(at) = coming.tail.next() {
                coming.tail.start = at + SECTOR;
                Chip(esp_storage::FlashStorage::new()).write_sector(at, page).is_ok()
            } else {
                let place = self.store.as_mut().and_then(|store| store.keep_page(page, SPARE));
                coming.places.extend(place);
                place.is_some()
            };
            coming.page.clear();
            if !kept {
                self.update_stop();
                return (false, Some("writing firmware chunk failed"), Value::Null);
            }
        }
        (true, None, Value::Null)
    }

    pub(super) async fn update_end(&mut self, newer: bool) -> (bool, Option<&'static str>, Value) {
        let Some(coming) = self.coming.as_mut() else {
            return (false, Some(NOT_RUNNING), Value::Null);
        };
        coming.page = Vec::new();
        // All of it is there, so this can be asked again.
        if !room_to_check() {
            return (false, Some(NO_MEMORY), Value::Null);
        }
        let update = staged::Update { id: coming.id, length: coming.size, whole: coming.whole };
        let complete = coming.received == coming.size;
        let mut chip = Chip(esp_storage::FlashStorage::new());
        let error = if !complete {
            Some("firmware image is incomplete")
        } else {
            match staged::Staged::find(&mut chip, update) {
                None => Some("writing firmware chunk failed"),
                Some(staged) => (!signed(staged, newer).await).then_some("this firmware is not signed by espcrypt"),
            }
        };
        if let Some(error) = error {
            self.update_stop();
            return (false, Some(error), Value::Null);
        }
        if staged::request(&mut chip, update).is_err() {
            self.update_stop();
            return (false, Some("could not start the recovery"), Value::Null);
        }
        // Nothing may use the pages any more, so they are not given back.
        self.coming = None;
        self.vault.lock();
        self.restart_after_response = true;
        crate::screen::leaves(espcrypt_touch::board::Going::Update);
        crate::screen::receives(None);
        (true, None, Value::Null)
    }

    /// Which update is running: a computer can begin another one.
    pub(super) fn update_id(&self) -> Option<u32> {
        self.coming.as_ref().map(|coming| coming.id)
    }

    pub(super) fn update_stop(&mut self) {
        if let Some(coming) = self.coming.take() {
            crate::screen::receives(None);
            if let Some(store) = self.store.as_mut() {
                store.give_back(&coming.places);
            }
        }
    }
}
