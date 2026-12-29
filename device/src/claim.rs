use core::sync::atomic::{AtomicU32, Ordering};

use embassy_time::Instant;

/// The button that says yes; on a board with a screen that is a question.
#[cfg(not(feature = "chip-esp32"))]
pub type Boot = esp_hal::gpio::Input<'static>;
#[cfg(feature = "chip-esp32")]
pub use crate::ask::Boot;

static CLAIMS: AtomicU32 = AtomicU32::new(0);
static CLAIM_ENDED: AtomicU32 = AtomicU32::new(0);
const CLAIM_GUARD_MS: u32 = 3000;

fn ms_now() -> u32 {
    Instant::now().as_millis() as u32
}

pub struct BootClaim;

impl BootClaim {
    pub fn new() -> Self {
        critical_section::with(|_| CLAIMS.store(CLAIMS.load(Ordering::SeqCst) + 1, Ordering::SeqCst));
        Self
    }
}

impl Drop for BootClaim {
    fn drop(&mut self) {
        CLAIM_ENDED.store(ms_now(), Ordering::SeqCst);
        critical_section::with(|_| CLAIMS.store(CLAIMS.load(Ordering::SeqCst).saturating_sub(1), Ordering::SeqCst));
    }
}

#[cfg_attr(not(any(feature = "chip-s2", feature = "chip-s3")), allow(dead_code))]
pub fn boot_claimed() -> bool {
    CLAIMS.load(Ordering::SeqCst) > 0 || ms_now().wrapping_sub(CLAIM_ENDED.load(Ordering::SeqCst)) < CLAIM_GUARD_MS
}

