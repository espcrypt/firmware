//! The ESP32-S3 runs at 240 MHz while it has something to do, and at 80 MHz
//! while it waits. Waiting is nearly all it does, and even that makes more
//! heat at 240 MHz. The clocks of the radio, USB, the flash and the timers do
//! not depend on this speed.

use core::sync::atomic::{AtomicBool, Ordering};

/// Until the board has started, and while it joins a network: the radio
/// library then computes in the background, where nobody asks for full speed.
static KEEP_FAST: AtomicBool = AtomicBool::new(true);

pub fn keep_fast(keep: bool) {
    KEEP_FAST.store(keep, Ordering::Relaxed);
}

pub struct Idle {
    slow: bool,
}

impl Idle {
    pub const fn new() -> Self {
        Self { slow: false }
    }
}

impl esp_hal_embassy::Callbacks for Idle {
    fn before_poll(&mut self) {
        if core::mem::replace(&mut self.slow, false) {
            run_at(240);
        }
    }

    fn on_idle(&mut self) {
        if !KEEP_FAST.load(Ordering::Relaxed) {
            self.slow = true;
            run_at(80);
        }
    }
}

fn run_at(mhz: u32) {
    unsafe extern "C" {
        /// For the delays in the ROM, which count in cycles.
        fn ets_update_cpu_frequency(mhz: u32);
    }
    critical_section::with(|_| unsafe {
        esp_hal::peripherals::SYSTEM::regs()
            .cpu_per_conf()
            .modify(|_, w| w.cpuperiod_sel().bits((mhz / 80 - 1) as u8));
        ets_update_cpu_frequency(mhz);
    });
}
