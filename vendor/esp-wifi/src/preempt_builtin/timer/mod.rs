use esp_hal::{
    interrupt::{InterruptHandler, Priority},
    sync::Locked,
    time::Rate,
    trapframe::TrapFrame,
};

#[cfg_attr(xtensa, path = "xtensa.rs")]
#[cfg_attr(riscv, path = "riscv.rs")]
mod arch_specific;

pub(crate) use arch_specific::*;

use crate::TimeBase;

/// The timer responsible for time slicing.
const TIMESLICE_FREQUENCY: Rate = Rate::from_hz(crate::CONFIG.tick_rate_hz);

pub(crate) static TIMER: Locked<Option<TimeBase>> = Locked::new(None);

pub(crate) fn setup_timebase(mut timer: TimeBase) {
    // The timer needs to tick at Priority 1 to prevent accidentally interrupting
    // priority 1 limited locks.
    let cb: extern "C" fn() = unsafe { core::mem::transmute(timer_tick_handler as *const ()) };
    let handler = InterruptHandler::new(cb, Priority::Priority1);

    timer.set_interrupt_handler(handler);
    unwrap!(timer.start(TIMESLICE_FREQUENCY.as_duration()));
    TIMER.with(|t| {
        timer.enable_interrupt(true);
        t.replace(timer);
    });
}

pub(crate) fn clear_timer_interrupt() {
    TIMER.with(|timer| {
        unwrap!(timer.as_mut()).clear_interrupt();
    });
}

pub(crate) fn disable_timebase() {
    TIMER.with(|timer| {
        let mut timer = unwrap!(timer.take());
        timer.enable_interrupt(false);
        unwrap!(timer.cancel());
    });
}

extern "C" fn timer_tick_handler(_context: &mut TrapFrame) {
    clear_timer_interrupt();
    #[cfg(xtensa)]
    cpu_load::sample(_context.PC);

    // `task_switch` must be called on a single interrupt priority level only.
    // Because on ESP32 the software interrupt is triggered at priority 3 but
    // the timer interrupt is triggered at priority 1, we need to trigger the
    // software interrupt manually.
    cfg_if::cfg_if! {
        if #[cfg(esp32)] {
            yield_task();
        } else {
            super::task_switch(_context);
        }
    }
}

#[cfg(xtensa)]
pub mod cpu_load {
    use portable_atomic::{AtomicU32, Ordering};

    static TICKS: AtomicU32 = AtomicU32::new(0);
    static IDLE: AtomicU32 = AtomicU32::new(0);
    static NEXT: AtomicU32 = AtomicU32::new(0);
    static BUSY: [AtomicU32; 8] = [const { AtomicU32::new(0) }; 8];

    fn byte(address: u32) -> u8 {
        let word = unsafe { core::ptr::read_volatile((address & !3) as *const u32) };
        (word >> ((address & 3) * 8)) as u8
    }

    pub(super) fn sample(pc: u32) {
        TICKS.fetch_add(1, Ordering::Relaxed);
        let waiting = (0x4000_0000..0x4400_0000).contains(&pc)
            && byte(pc - 3) == 0
            && byte(pc - 2) & 0xf0 == 0x70
            && byte(pc - 1) == 0;
        if waiting {
            IDLE.fetch_add(1, Ordering::Relaxed);
        } else {
            let slot = NEXT.fetch_add(1, Ordering::Relaxed) as usize % BUSY.len();
            BUSY[slot].store(pc, Ordering::Relaxed);
        }
    }

    pub fn take() -> (u32, u32, [u32; 8]) {
        (
            IDLE.swap(0, Ordering::Relaxed),
            TICKS.swap(0, Ordering::Relaxed),
            core::array::from_fn(|i| BUSY[i].load(Ordering::Relaxed)),
        )
    }
}
