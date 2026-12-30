//! New firmware that the board gets itself goes the same way as what a
//! computer sends without a cable, see `update`.

use espcrypt_touch::board::Problem;

use super::{screen::problem, *};

const KEY: esp_nvs::Key = esp_nvs::Key::from_str("firmware");

type Result<T> = core::result::Result<T, Problem>;

impl<T: esp_nvs::platform::Platform> DeviceCommands<T> {
    /// What the board remembers about new firmware.
    pub fn firmware_notes(&mut self) -> Option<Vec<u8>> {
        self.store.as_mut()?.read_blob(&crate::storage::LED_NAMESPACE, &KEY).ok()?
    }

    pub fn note_firmware(&mut self, notes: &[u8]) {
        if let Some(store) = self.store.as_mut() {
            let _ = store.write_blob(&crate::storage::LED_NAMESPACE, &KEY, notes);
        }
    }

    /// Gives the number of the update that begins now: so many bytes, for an
    /// image of `whole`. Somebody asked for it on the screen, so there is no
    /// question any more.
    pub async fn install_begin(&mut self, bytes: usize, whole: usize) -> Result<u32> {
        if whole > crate::layout::places().main_size {
            return Err(Problem::TooLarge);
        }
        self.boot_button.here = true;
        let begun = alloc::boxed::Box::pin(self.update_begin(Some(bytes as f64), Some(whole as f64))).await;
        self.boot_button.here = false;
        if !begun.0 {
            return Err(match problem(begun.1) {
                Problem::Full => Problem::NoStorage,
                problem => problem,
            });
        }
        self.update_id().ok_or(Problem::Other)
    }

    pub fn install_add(&mut self, id: u32, part: &[u8]) -> Result<()> {
        if self.update_id() != Some(id) || !self.update_add(part).0 { Err(Problem::Other) } else { Ok(()) }
    }

    /// The board restarts in this, unless something was wrong after all.
    pub async fn install_end(&mut self, id: u32) -> Result<()> {
        if self.update_id() != Some(id) {
            return Err(Problem::Other);
        }
        let ended = self.update_end(true).await;
        if !ended.0 {
            let signed = ended.1.is_none_or(|error| !error.contains("not signed"));
            return Err(if signed { Problem::Other } else { Problem::NotSigned });
        }
        self.settle().await;
        Ok(())
    }

    pub fn install_stop(&mut self, id: u32) {
        if self.update_id() == Some(id) {
            self.update_stop();
        }
    }
}
