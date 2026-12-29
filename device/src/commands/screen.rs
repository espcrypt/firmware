//! What only a board with a screen does: every question of a computer comes
//! on it.

use super::*;

impl<T: esp_nvs::platform::Platform> DeviceCommands<T> {
    pub(super) async fn confirm_boot(&mut self, seconds: u64) -> bool {
        self.boot_button.allowed(seconds).await
    }

    /// Always asked: with a screen the question is no trouble.
    pub(super) async fn confirm_danger(&mut self, seconds: u64) -> bool {
        self.boot_button.allowed(seconds).await
    }

    pub(super) async fn confirm_danger_always(&mut self, seconds: u64) -> bool {
        self.boot_button.allowed(seconds).await
    }

    /// The screen itself wants a button held for these.
    pub(super) async fn confirm_hold(&mut self, seconds: u64, _hold_ms: u64) -> bool {
        self.boot_button.allowed(seconds).await
    }

    pub(super) async fn confirm_passkey_presence(&mut self) -> bool {
        self.boot_button.allowed(30).await
    }
}
