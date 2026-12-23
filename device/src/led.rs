use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use embassy_time::Timer;
use esp_hal::gpio::{Level, Output, OutputConfig};

use crate::led_config::{self, ActionConfig, Pattern};

#[cfg(feature = "chip-c3")]
const _: () = assert!(led_config::GPIO_ESP32C3 == 8);
#[cfg(feature = "chip-c6")]
const _: () = assert!(led_config::GPIO_ESP32C6 == 8 && led_config::GPIO_ESP32C6_STATUS == 15);
#[cfg(feature = "chip-s3")]
const _: () = assert!(led_config::GPIO_ESP32S3 == 21);

pub const LOCKED: u8 = 0;
pub const UNLOCKED: u8 = 1;
pub const NO_PASSPHRASE: u8 = 2;
pub const UNLOCKING: u8 = 3;
pub const BUSY: u8 = 4;
pub const BACKUP_SYNC: u8 = 5;
pub const UPDATING: u8 = 6;
pub const BOOT_CONFIRM: u8 = 7;

pub const ACTIONS: [&str; 8] = [
    "locked",
    "unlocked",
    "noPassphrase",
    "unlocking",
    "backupSync",
    "updating",
    "bootConfirm",
    "wireless",
];
const BOOT_CONFIRM_SLOT: usize = 6;
const BOOT_CONFIRM_MINIMUM: u8 = 8;

static LEVELS: [AtomicU8; ACTIONS.len()] =
    [const { AtomicU8::new(led_config::BRIGHTNESS) }; ACTIONS.len()];
static STATE: AtomicU8 = AtomicU8::new(NO_PASSPHRASE);
static RGB_PRESENT: AtomicBool = AtomicBool::new(false);
static WINK_TICKS: AtomicU8 = AtomicU8::new(0);
/// Whether a computer set up the USB connection. Without a USB stack of our
/// own (USB-Serial-JTAG) this stays true: it cannot be told apart there.
static USB_DATA: AtomicBool = AtomicBool::new(true);

#[cfg_attr(
    not(any(feature = "chip-s2", all(feature = "chip-s3", feature = "passkey-store"))),
    allow(dead_code)
)]
pub fn set_usb_data(connected: bool) {
    USB_DATA.store(connected, Ordering::Relaxed);
}

/// Wi-Fi is on and the USB cable only gives power: the espvault can only
/// be reached wirelessly.
fn wireless() -> bool {
    #[cfg(any(feature = "chip-c3", feature = "chip-c6", feature = "chip-s3"))]
    {
        crate::wifi::active() && !USB_DATA.load(Ordering::Relaxed)
    }
    #[cfg(not(any(feature = "chip-c3", feature = "chip-c6", feature = "chip-s3")))]
    {
        false
    }
}

pub fn wink() {
    WINK_TICKS.store(30, Ordering::Relaxed);
}

pub fn set_rgb_present(present: bool) {
    RGB_PRESENT.store(present, Ordering::Relaxed);
}

pub fn rgb_present() -> bool {
    RGB_PRESENT.load(Ordering::Relaxed)
}

/// A single one-colour LED instead of an RGB one: a level of 0 keeps it off
/// in that state, any other level lets it blink.
pub fn single_present() -> bool {
    led_config::ENABLED && !cfg!(feature = "chip-s2") && !rgb_present()
}

pub fn set_state(state: u8) {
    STATE.store(state, Ordering::Relaxed);
}

pub fn set_level(slot: usize, level: u8) {
    let level = if slot == BOOT_CONFIRM_SLOT {
        level.max(BOOT_CONFIRM_MINIMUM)
    } else {
        level
    };
    if let Some(stored) = LEVELS.get(slot) {
        stored.store(level, Ordering::Relaxed);
    }
}

pub fn levels() -> [u8; ACTIONS.len()] {
    core::array::from_fn(|slot| LEVELS[slot].load(Ordering::Relaxed))
}

fn action() -> (ActionConfig, usize) {
    match STATE.load(Ordering::Relaxed) {
        LOCKED if wireless() => (led_config::WIRELESS, 7),
        LOCKED => (led_config::LOCKED, 0),
        UNLOCKED => (led_config::UNLOCKED, 1),
        UNLOCKING => (led_config::UNLOCKING, 3),
        BUSY => (led_config::UNLOCKING, 3),
        BACKUP_SYNC => (led_config::BACKUP_SYNC, 4),
        UPDATING => (led_config::UPDATING, 5),
        BOOT_CONFIRM => (led_config::BOOT_CONFIRM, BOOT_CONFIRM_SLOT),
        _ => (led_config::NO_PASSPHRASE, 2),
    }
}

fn brightness(pattern: Pattern, ms: u32) -> u8 {
    match pattern {
        Pattern::SlowBlink => if ms % 1_200 < 180 { 255 } else { 0 },
        Pattern::FastBlink => if ms % 160 < 80 { 255 } else { 0 },
        Pattern::Blink => if ms % 700 < 300 { 255 } else { 0 },
        Pattern::DoublePulse => {
            let phase = ms % 1_000;
            if phase < 110 || (phase >= 220 && phase < 330) { 255 } else { 0 }
        }
        Pattern::TriplePulse => {
            let phase = ms % 1_200;
            if (0..3).any(|n| (phase >= n * 180) && (phase < n * 180 + 100)) { 255 } else { 0 }
        }
        Pattern::Breathe => {
            let phase = ms % 1_200;
            let triangle = if phase <= 600 { phase } else { 1_200 - phase };
            ((triangle * triangle * 255) / (600 * 600)) as u8
        }
        Pattern::Pulse => {
            const FLOOR: u32 = 40;
            const RISE: u32 = 300;
            const CYCLE: u32 = 1_400;
            let phase = ms % CYCLE;
            let curve = if phase < RISE {
                let t = phase * 1_000 / RISE;
                t * t * (3_000 - 2 * t) / 1_000_000
            } else {
                let rest = (CYCLE - phase) * 1_000 / (CYCLE - RISE);
                rest * rest / 1_000
            };
            (FLOOR + (255 - FLOOR) * curve / 1_000) as u8
        }
        Pattern::Solid => 255,
    }
}

fn digital_on(pattern: Pattern, ms: u32) -> bool {
    let level = brightness(pattern, ms);
    level >= if matches!(pattern, Pattern::Breathe) { 96 } else if matches!(pattern, Pattern::Pulse) { 160 } else { 1 }
}

async fn run_single<'d>(pin: impl esp_hal::gpio::OutputPin + 'd) {
    let mut led = Output::new(pin, Level::High, OutputConfig::default());
    let mut ms = 0u32;
    let mut wink_ticks = 0u8;
    loop {
        let (config, slot) = action();
        let requested = WINK_TICKS.load(Ordering::Relaxed);
        if requested > 0 {
            WINK_TICKS.store(0, Ordering::Relaxed);
            wink_ticks = requested;
        }
        let on = if wink_ticks > 0 {
            let pulse = (wink_ticks / 5) % 2 == 0;
            wink_ticks -= 1;
            pulse
        } else {
            LEVELS[slot].load(Ordering::Relaxed) > 0 && digital_on(config.pattern, ms)
        };
        if on {
            led.set_low();
        } else {
            led.set_high();
        }
        Timer::after_millis(20).await;
        ms = ms.wrapping_add(20);
    }
}

#[cfg(feature = "chip-c3")]
#[embassy_executor::task]
pub async fn c3(pin: esp_hal::peripherals::GPIO8<'static>) {
    run_single(pin).await;
}

#[cfg(feature = "chip-s3")]
#[embassy_executor::task]
pub async fn s3_single(pin: esp_hal::peripherals::GPIO21<'static>) {
    run_single(pin).await;
}

#[cfg(any(feature = "chip-s3", feature = "chip-c6"))]
async fn run_rgb(pin: impl esp_hal::gpio::interconnect::PeripheralOutput<'static>, rmt: esp_hal::peripherals::RMT<'static>, rgb_order: bool) {
    use esp_hal::{
        rmt::{PulseCode, Rmt, TxChannelAsync, TxChannelConfig, TxChannelCreator},
        time::Rate,
    };

    let rmt = Rmt::new(rmt, Rate::from_mhz(80)).unwrap().into_async();
    let mut channel = rmt
        .channel0
        .configure_tx(
            pin,
            TxChannelConfig::default()
                .with_clk_divider(1)
                .with_idle_output(true)
                .with_idle_output_level(Level::Low),
        )
        .unwrap();
    let mut ms = 0u32;
    let mut wink_ticks = 0u8;
    let mut shown: Option<[u8; 3]> = None;
    loop {
        let (config, slot) = action();
        let pattern_level = brightness(config.pattern, ms);
        let level = LEVELS[slot].load(Ordering::Relaxed);
        let scale = (u16::from(level) * u16::from(pattern_level)) / 255;
        let mut color = config.color.map(|c| ((u16::from(c) * scale) / 255) as u8);
        let requested = WINK_TICKS.load(Ordering::Relaxed);
        if requested > 0 {
            WINK_TICKS.store(0, Ordering::Relaxed);
            wink_ticks = requested;
        }
        if wink_ticks > 0 {
            let pulse = (wink_ticks / 5) % 2 == 0;
            color = if pulse { [led_config::BRIGHTNESS; 3] } else { [0; 3] };
            wink_ticks -= 1;
        }
        if !rgb_order {
            color = [color[1], color[0], color[2]];
        }
        if shown == Some(color) {
            Timer::after_millis(20).await;
            ms = ms.wrapping_add(20);
            continue;
        }
        shown = Some(color);
        let mut pulses = [0u32; 25];
        for (index, bit) in color
            .iter()
            .flat_map(|byte| (0..8).rev().map(move |bit| (byte >> bit) & 1))
            .enumerate()
        {
            pulses[index] = if bit == 0 {
                <u32 as PulseCode>::new(Level::High, 32, Level::Low, 64)
            } else {
                <u32 as PulseCode>::new(Level::High, 64, Level::Low, 32)
            };
        }
        pulses[24] = <u32 as PulseCode>::empty();
        let _ = channel.transmit(&pulses).await;
        Timer::after_millis(20).await;
        ms = ms.wrapping_add(20);
    }
}

#[cfg(feature = "chip-s3")]
#[embassy_executor::task]
pub async fn s3_rgb(pin: esp_hal::peripherals::GPIO21<'static>, rmt: esp_hal::peripherals::RMT<'static>) {
    run_rgb(pin, rmt, led_config::RGB_ORDER_ESP32S3).await;
}

#[cfg(feature = "chip-c6")]
#[embassy_executor::task]
pub async fn c6_rgb(pin: esp_hal::peripherals::GPIO8<'static>, rmt: esp_hal::peripherals::RMT<'static>) {
    run_rgb(pin, rmt, led_config::RGB_ORDER_ESP32C6).await;
}

#[cfg(feature = "chip-c6")]
#[embassy_executor::task]
pub async fn c6_status(pin: esp_hal::peripherals::GPIO15<'static>) {
    run_single_active_high(pin).await;
}

#[cfg(feature = "chip-c6")]
async fn run_single_active_high<'d>(pin: impl esp_hal::gpio::OutputPin + 'd) {
    let mut led = Output::new(pin, Level::Low, OutputConfig::default());
    let mut ms = 0u32;
    let mut wink_ticks = 0u8;
    loop {
        let (config, slot) = action();
        let requested = WINK_TICKS.load(Ordering::Relaxed);
        if requested > 0 {
            WINK_TICKS.store(0, Ordering::Relaxed);
            wink_ticks = requested;
        }
        let on = if wink_ticks > 0 {
            let pulse = (wink_ticks / 5) % 2 == 0;
            wink_ticks -= 1;
            pulse
        } else {
            LEVELS[slot].load(Ordering::Relaxed) > 0 && digital_on(config.pattern, ms)
        };
        if on {
            led.set_high();
        } else {
            led.set_low();
        }
        Timer::after_millis(20).await;
        ms = ms.wrapping_add(20);
    }
}
