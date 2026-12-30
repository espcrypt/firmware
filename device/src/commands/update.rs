//! Updates without a cable: a paired computer sends signed firmware, and it
//! waits in empty pages of the storage until the recovery puts it in place.
//! See `espcrypt_slots::staged`.

use espcrypt_slots::{MAIN_SIZE, SECTOR, staged};

use super::*;
use crate::settle::Chip;

const CHIP_ID: [u8; 2] = [0, 0];
/// Pages that stay free for what is kept on the board.
const SPARE: usize = 12;

#[derive(Default)]
pub(super) struct Coming {
    id: u32,
    size: usize,
    received: usize,
    /// What does not fill a page yet, after room for its head.
    page: Vec<u8>,
    places: Vec<u32>,
}

const NOT_RUNNING: &str = "no firmware update is running";
const NO_ROOM: &str = "not enough free storage for an update without a cable: connect the board with a cable";

impl<T: esp_nvs::platform::Platform> DeviceCommands<T> {
    pub(super) async fn update_begin(&mut self, size: Option<f64>) -> (bool, Option<&'static str>, Value) {
        self.update_stop();
        let size = size.map_or(0, |size| size as usize);
        if !(2 * SECTOR..=MAIN_SIZE).contains(&size) || size % SECTOR != 0 {
            return (false, Some("firmware image is empty or invalid"), Value::Null);
        }
        if crate::storage::nvs_size() < crate::layout::LARGE || !crate::settle::takes_updates() {
            return (false, Some("this board has no recovery yet"), Value::Null);
        }
        let Some(store) = self.store.as_mut() else {
            return (false, Some("storage is not ready"), Value::Null);
        };
        if store.free_pages() < staged::pages(size) + SPARE {
            return (false, Some(NO_ROOM), Value::Null);
        }
        if !self.confirm_boot(30).await {
            return (false, Some(NOT_CONFIRMED), Value::Null);
        }
        let mut id = [0; 4];
        self.rng.fill_random(&mut id);
        self.coming = Some(Coming { id: u32::from_le_bytes(id), size, ..Default::default() });
        crate::screen::receives(Some(0));
        (true, None, Value::Null)
    }

    pub(super) fn update_write(&mut self, encoded: Option<&str>) -> (bool, Option<&'static str>, Value) {
        let Some(coming) = self.coming.as_mut() else {
            return (false, Some(NOT_RUNNING), Value::Null);
        };
        let mut part = Vec::new();
        let good = STANDARD.decode_vec(encoded.unwrap_or(""), &mut part).is_ok();
        if !good || part.is_empty() || part.len() > SECTOR || coming.received + part.len() > coming.size {
            self.update_stop();
            return (false, Some("invalid firmware chunk"), Value::Null);
        }
        coming.received += part.len();
        let last = coming.received == coming.size;
        crate::screen::receives(Some((coming.received * 100 / coming.size) as u8));
        let mut rest = part.as_slice();
        while !rest.is_empty() {
            if coming.page.is_empty() {
                coming.page.reserve_exact(SECTOR);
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
            staged::seal(page, coming.id, coming.places.len());
            let kept = self.store.as_mut().and_then(|store| store.keep_page(page, SPARE));
            coming.page.clear();
            let Some(place) = kept else {
                self.update_stop();
                return (false, Some("writing firmware chunk failed"), Value::Null);
            };
            coming.places.push(place);
        }
        (true, None, Value::Null)
    }

    pub(super) fn update_end(&mut self) -> (bool, Option<&'static str>, Value) {
        let Some(coming) = self.coming.as_ref() else {
            return (false, Some(NOT_RUNNING), Value::Null);
        };
        let (id, size, whole) = (coming.id, coming.size, coming.received == coming.size);
        let mut chip = Chip(esp_storage::FlashStorage::new());
        let error = if !whole {
            Some("firmware image is incomplete")
        } else {
            match staged::Staged::find(&mut chip, id, size).map(|mut update| update.check(CHIP_ID).is_some()) {
                None => Some("writing firmware chunk failed"),
                Some(false) => Some("this firmware is not signed by espcrypt"),
                Some(true) => None,
            }
        };
        if let Some(error) = error {
            self.update_stop();
            return (false, Some(error), Value::Null);
        }
        if staged::request(&mut chip, id, size).is_err() {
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

    pub(super) fn update_stop(&mut self) {
        if let Some(coming) = self.coming.take() {
            crate::screen::receives(None);
            if let Some(store) = self.store.as_mut() {
                store.give_back(&coming.places);
            }
        }
    }
}
