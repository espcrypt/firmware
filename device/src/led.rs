use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering};

use embassy_time::{Instant, Timer};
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
/// BOOT was pressed and now has to be held.
pub const BOOT_HOLD: u8 = 8;

pub const ACTIONS: [&str; 10] = [
    "locked",
    "unlocked",
    "noPassphrase",
    "unlocking",
    "backupSync",
    "updating",
    "bootConfirm",
    "wireless",
    "bluetooth",
    "radioOff",
];
const BOOT_CONFIRM_SLOT: usize = 6;
const BOOT_CONFIRM_MINIMUM: u8 = 8;
/// From here on the states on a charger.
const CHARGER_SLOT: usize = 7;

static LEVELS: [AtomicU8; ACTIONS.len()] = {
    let mut levels = [const { AtomicU8::new(led_config::BRIGHTNESS) }; ACTIONS.len()];
    let mut slot = CHARGER_SLOT;
    while slot < levels.len() {
        levels[slot] = AtomicU8::new(led_config::CHARGER_BRIGHTNESS);
        slot += 1;
    }
    levels
};
static STATE: AtomicU8 = AtomicU8::new(NO_PASSPHRASE);
static RGB_PRESENT: AtomicBool = AtomicBool::new(false);
static WINK_TICKS: AtomicU8 = AtomicU8::new(0);
/// Whether a computer set up the USB connection. Without a USB stack of our
/// own (USB-Serial-JTAG) this stays true: it cannot be told apart there.
static USB_DATA: AtomicBool = AtomicBool::new(true);
/// When that changed last, in milliseconds.
static USB_CHANGED: AtomicU32 = AtomicU32::new(0);
/// A computer needs a moment to set up the connection.
const COMPUTER_MS: u32 = 2_000;

pub const RADIO_OFF: u8 = 0;
pub const RADIO_WIFI: u8 = 1;
pub const RADIO_BLUETOOTH: u8 = 2;
static RADIO: AtomicU8 = AtomicU8::new(RADIO_OFF);

/// What the radio does since the start.
pub fn set_radio(radio: u8) {
    RADIO.store(radio, Ordering::Relaxed);
}

#[cfg_attr(
    not(any(feature = "chip-s2", all(feature = "chip-s3", feature = "passkey-store"))),
    allow(dead_code)
)]
pub fn set_usb_data(connected: bool) {
    if USB_DATA.load(Ordering::Relaxed) != connected {
        USB_CHANGED.store(Instant::now().as_millis() as u32, Ordering::Relaxed);
        USB_DATA.store(connected, Ordering::Relaxed);
    }
}

/// The cable only gives power, and has done so for this long.
fn charging(ms: u32) -> bool {
    !USB_DATA.load(Ordering::Relaxed)
        && (Instant::now().as_millis() as u32).wrapping_sub(USB_CHANGED.load(Ordering::Relaxed)) >= ms
}

/// On a charger, for a press on BOOT.
#[cfg_attr(not(all(feature = "passkey-store", any(feature = "chip-s2", feature = "chip-s3"))), allow(dead_code))]
pub fn on_charger() -> bool {
    charging(COMPUTER_MS)
}

/// On a charger the LED shows how the board can be reached. After a restart by
/// the board itself that is at once: a press on BOOT ends in one.
fn charger() -> Option<(ActionConfig, usize)> {
    let restarted = crate::crash::reset_reason() == "CoreSw";
    if !charging(if restarted { 0 } else { COMPUTER_MS }) {
        return None;
    }
    Some(match RADIO.load(Ordering::Relaxed) {
        RADIO_WIFI if !crate::wifi::too_warm() => (led_config::WIRELESS, CHARGER_SLOT),
        RADIO_BLUETOOTH => (led_config::BLUETOOTH, CHARGER_SLOT + 1),
        _ => (led_config::RADIO_OFF, CHARGER_SLOT + 2),
    })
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
    led_config::ENABLED && cfg!(feature = "chip-s3") && !rgb_present()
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

/// The brightness of every state until somebody sets it, in the order of ACTIONS.
pub fn usual_levels() -> [u8; ACTIONS.len()] {
    core::array::from_fn(|slot| if slot < CHARGER_SLOT { led_config::BRIGHTNESS } else { led_config::CHARGER_BRIGHTNESS })
}

/// What was saved by firmware that had only the first eight states: the one on
/// a charger was as bright as the others then.
pub fn load_levels(saved: &[u8]) {
    for (slot, level) in saved.iter().enumerate() {
        let old = saved.len() == CHARGER_SLOT + 1 && slot == CHARGER_SLOT;
        set_level(slot, if old { (*level).min(led_config::CHARGER_BRIGHTNESS) } else { *level });
    }
}

pub fn levels() -> [u8; ACTIONS.len()] {
    core::array::from_fn(|slot| LEVELS[slot].load(Ordering::Relaxed))
}

/// In the order of ACTIONS.
pub fn colors() -> [[u8; 3]; ACTIONS.len()] {
    [
        led_config::LOCKED,
        led_config::UNLOCKED,
        led_config::NO_PASSPHRASE,
        led_config::UNLOCKING,
        led_config::BACKUP_SYNC,
        led_config::UPDATING,
        led_config::BOOT_CONFIRM,
        led_config::WIRELESS,
        led_config::BLUETOOTH,
        led_config::RADIO_OFF,
    ]
    .map(|action| action.color)
}

fn action() -> (ActionConfig, usize) {
    let state = STATE.load(Ordering::Relaxed);
    if matches!(state, LOCKED | UNLOCKED | NO_PASSPHRASE) && let Some(shown) = charger() {
        return shown;
    }
    match state {
        LOCKED => (led_config::LOCKED, 0),
        UNLOCKED => (led_config::UNLOCKED, 1),
        UNLOCKING => (led_config::UNLOCKING, 3),
        BUSY => (led_config::UNLOCKING, 3),
        BACKUP_SYNC => (led_config::BACKUP_SYNC, 4),
        UPDATING => (led_config::UPDATING, 5),
        BOOT_CONFIRM => (led_config::BOOT_CONFIRM, BOOT_CONFIRM_SLOT),
        BOOT_HOLD => (ActionConfig { pattern: Pattern::FastBlink, ..led_config::BOOT_CONFIRM }, BOOT_CONFIRM_SLOT),
        _ => (led_config::NO_PASSPHRASE, 2),
    }
}

/// In and out again, as fast one way as the other.
fn fade(ms: u32, cycle: u32) -> u8 {
    let phase = ms % cycle;
    let t = phase.min(cycle - phase) * 2_000 / cycle;
    (t * t * (3_000 - 2 * t) / 1_000_000 * 255 / 1_000) as u8
}

/// How long one breath of `FastPulse` takes.
const BREATH_MS: u32 = 1_200;

/// Quickly in and slowly out, like breathing. It never goes out.
fn pulse(ms: u32, cycle: u32) -> u8 {
    const FLOOR: u32 = 40;
    let rise = cycle * 3 / 14;
    let phase = ms % cycle;
    let curve = if phase < rise {
        let t = phase * 1_000 / rise;
        t * t * (3_000 - 2 * t) / 1_000_000
    } else {
        let rest = (cycle - phase) * 1_000 / (cycle - rise);
        rest * rest / 1_000
    };
    (FLOOR + (255 - FLOOR) * curve / 1_000) as u8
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
        Pattern::Pulse => pulse(ms, 1_400),
        Pattern::FastPulse => pulse(ms, BREATH_MS),
        Pattern::FastFade => fade(ms, 900),
        Pattern::SlowFade => fade(ms, 3_600),
        Pattern::Solid => 255,
    }
}

fn digital_on(pattern: Pattern, ms: u32) -> bool {
    let level = brightness(pattern, ms);
    level >= if matches!(pattern, Pattern::Breathe) { 96 } else if matches!(pattern, Pattern::Pulse) { 160 } else { 1 }
}

#[cfg(feature = "chip-s3")]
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
        // These are faint, and fade: a hundred times a second it is on for as
        // long as it is bright.
        if slot >= CHARGER_SLOT && wink_ticks == 0 {
            let level = u64::from(LEVELS[slot].load(Ordering::Relaxed));
            // One colour cannot tell them apart, so there the speed does.
            let pattern = match slot - CHARGER_SLOT {
                0 => Pattern::FastFade,
                1 => Pattern::SlowFade,
                _ => config.pattern,
            };
            for _ in 0..2 {
                let on = 10_000 * level * u64::from(brightness(pattern, ms)) / (255 * 255);
                if on > 0 {
                    led.set_low();
                    Timer::after_micros(on).await;
                }
                if on < 10_000 {
                    led.set_high();
                    Timer::after_micros(10_000 - on).await;
                }
                ms = ms.wrapping_add(10);
            }
            continue;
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

/// Only the ESP32-S3 shows its state. On the others the LED is put out and
/// stays out; `lit` is the level that lets it shine.
#[cfg(any(feature = "chip-c3", feature = "chip-c6"))]
pub fn keep_dark(pin: impl esp_hal::gpio::OutputPin + 'static, lit: Level) {
    core::mem::forget(Output::new(pin, !lit, OutputConfig::default()));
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
        let color = if ms / BREATH_MS % 2 == 0 { config.color } else { config.second };
        let mut color = color.map(|c| ((u16::from(c) * scale) / 255) as u8);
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
        // Told once to be dark: this LED remembers its colour over a restart.
        if !cfg!(feature = "chip-s3") {
            color = [0; 3];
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
