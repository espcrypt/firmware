use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use embassy_sync::{blocking_mutex::raw::CriticalSectionRawMutex, channel::Channel};
use embassy_time::{Instant, Timer};

#[cfg(not(feature = "chip-esp32"))]
use crate::claim::boot_claimed;
use hmac::{Hmac, Mac};
use zeroize::Zeroize;

#[cfg(not(feature = "chip-esp32"))]
use crate::commands::SharedDeviceCommands;

/// Text the keyboard types for a slot: a TOTP code, or a static password
/// (at most 64 characters) plus an optional newline for Enter.
pub type Code = heapless::Vec<u8, 72>;

static CLOCK_BASE: AtomicU32 = AtomicU32::new(0);
static CLOCK_SET: AtomicBool = AtomicBool::new(false);
/// What the keyboard types: a slot's text, or the keystrokes that open a
/// terminal and install the espcrypt app on a computer that does not have it.
pub enum Typing {
    Text(Code),
    Install { mac: bool },
}

static TYPE_QUEUE: Channel<CriticalSectionRawMutex, Typing, 1> = Channel::new();
// Set once the app has sent a command since power-up: then the computer has
// espcrypt already and the install pattern does nothing.
static APP_SEEN: AtomicBool = AtomicBool::new(false);

pub fn note_app() {
    APP_SEEN.store(true, Ordering::Relaxed);
}
// What happened to the last BOOT pattern, for the app: sequence number (bits
// 16..32), result (bits 8..16) and press count (bits 0..8), plus the hold time.
static LAST_TRIGGER: AtomicU32 = AtomicU32::new(0);
static LAST_HOLD_MS: AtomicU32 = AtomicU32::new(0);

pub const TRIGGER_TYPED: u8 = 1;
pub const TRIGGER_LOCKED: u8 = 2;
pub const TRIGGER_NO_SLOT: u8 = 3;
pub const TRIGGER_NO_CLOCK: u8 = 4;
pub const TRIGGER_INVALID: u8 = 5;
pub const TRIGGER_BUSY: u8 = 6;
pub const TRIGGER_INSTALL_WINDOWS: u8 = 7;
pub const TRIGGER_INSTALL_MAC: u8 = 8;
pub const TRIGGER_APP_PRESENT: u8 = 9;

fn note_trigger(presses: u8, hold_ms: u32, result: u8) {
    let seq = (LAST_TRIGGER.load(Ordering::Relaxed) >> 16).wrapping_add(1) & 0xffff;
    LAST_HOLD_MS.store(hold_ms, Ordering::Relaxed);
    LAST_TRIGGER.store((seq << 16) | (u32::from(result) << 8) | u32::from(presses), Ordering::Relaxed);
}

pub fn last_trigger() -> serde_json::Value {
    let last = LAST_TRIGGER.load(Ordering::Relaxed);
    let result = match (last >> 8) as u8 {
        TRIGGER_TYPED => "typed",
        TRIGGER_LOCKED => "locked",
        TRIGGER_NO_SLOT => "no slot",
        TRIGGER_NO_CLOCK => "no clock",
        TRIGGER_INVALID => "invalid slot",
        TRIGGER_BUSY => "busy",
        TRIGGER_INSTALL_WINDOWS => "install windows",
        TRIGGER_INSTALL_MAC => "install mac",
        TRIGGER_APP_PRESENT => "app present",
        _ => "",
    };
    serde_json::json!({
        "seq": last >> 16,
        "presses": last & 0xff,
        "holdMs": LAST_HOLD_MS.load(Ordering::Relaxed),
        "result": result
    })
}

/// Reads GPIO0 (BOOT) straight from the GPIO input register, so a press is seen
/// even while a USB command holds the device lock. The pin is configured as an
/// input with pull-up in main.
#[cfg(not(feature = "chip-esp32"))]
fn boot_down() -> bool {
    #[cfg(feature = "chip-s3")]
    const GPIO_IN_REG: usize = 0x6000_403c;
    #[cfg(not(feature = "chip-s3"))]
    const GPIO_IN_REG: usize = 0x3f40_403c;
    // SAFETY: a read-only volatile access to a memory-mapped status register.
    unsafe { core::ptr::read_volatile(GPIO_IN_REG as *const u32) & 1 == 0 }
}

const POLL_MS: u32 = 10;
const IDLE_POLL_MS: u32 = 40;
const SEQUENCE_GAP_MS: u32 = 450;
// The install pattern: hold BOOT 3 s, let go for less than 1 s, then hold it
// 2 s (Windows) or 4 s (macOS).
const INSTALL_FIRST_MS: u32 = 2_500;
const INSTALL_GAP_MS: u32 = 1_000;
const INSTALL_WINDOWS_MS: u32 = 1_500;
const INSTALL_MAC_MS: u32 = 3_200;
const INSTALL_MAX_MS: u32 = 7_000;
const BUSY_RESET_MS: u32 = 250;
/// Longer is not a click.
const CLICK_MS: u32 = 1_000;

pub fn set_time(unix: u64) {
    CLOCK_BASE.store(unix.saturating_sub(Instant::now().as_secs()) as u32, Ordering::Relaxed);
    CLOCK_SET.store(true, Ordering::Relaxed);
}

pub fn now() -> Option<u64> {
    CLOCK_SET
        .load(Ordering::Relaxed)
        .then(|| u64::from(CLOCK_BASE.load(Ordering::Relaxed)) + Instant::now().as_secs())
}

pub async fn next_typing() -> Typing {
    TYPE_QUEUE.receive().await
}

/// The install pattern, from the hold times of a two-press sequence.
fn install_pattern(count: u8, first_ms: u32, last_ms: u32) -> Option<bool> {
    if count != 2 || !(INSTALL_FIRST_MS..=INSTALL_MAX_MS).contains(&first_ms) {
        return None;
    }
    match last_ms {
        INSTALL_WINDOWS_MS..INSTALL_MAC_MS => Some(false),
        INSTALL_MAC_MS..=INSTALL_MAX_MS => Some(true),
        _ => None,
    }
}

pub fn base32_decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 5 / 8);
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for byte in text.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a',
            b'2'..=b'7' => byte - b'2' + 26,
            b'=' | b' ' | b'-' => continue,
            _ => {
                out.zeroize();
                return None;
            }
        };
        buffer = (buffer << 5) | u32::from(value);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
        }
    }
    Some(out)
}

fn hotp<M: Mac + hmac::digest::KeyInit>(secret: &[u8], counter: u64) -> Option<u32> {
    let mut mac = <M as hmac::digest::KeyInit>::new_from_slice(secret).ok()?;
    mac.update(&counter.to_be_bytes());
    let mut sum = mac.finalize().into_bytes();
    let offset = usize::from(sum[sum.len() - 1] & 0x0f);
    let value = u32::from_be_bytes([sum[offset], sum[offset + 1], sum[offset + 2], sum[offset + 3]])
        & 0x7fff_ffff;
    sum.as_mut_slice().zeroize();
    Some(value)
}

pub fn code(secret: &[u8], algorithm: &str, digits: u32, period: u64, unix: u64) -> Option<Code> {
    if !(6..=8).contains(&digits) || !(15..=120).contains(&period) {
        return None;
    }
    let counter = unix / period;
    let value = match algorithm {
        "SHA256" => hotp::<Hmac<sha2::Sha256>>(secret, counter)?,
        "SHA512" => hotp::<Hmac<sha2::Sha512>>(secret, counter)?,
        "SHA1" | "" => hotp::<Hmac<sha1::Sha1>>(secret, counter)?,
        _ => return None,
    };
    let value = value % 10u32.pow(digits);
    let mut out = Code::new();
    let mut divisor = 10u32.pow(digits - 1);
    while divisor > 0 {
        out.push(b'0' + ((value / divisor) % 10) as u8).ok()?;
        divisor /= 10;
    }
    Some(out)
}

#[cfg(not(feature = "chip-esp32"))]
#[embassy_executor::task]
pub async fn trigger_task(shared: &'static SharedDeviceCommands<crate::layout::Board>) {
    let mut presses = 0u8;
    let mut held_ms = 0u32;
    let mut last_hold_ms = 0u32;
    let mut first_hold_ms = 0u32;
    let mut idle_ms = 0u32;
    let mut was_down = false;
    // Set when the device lock was held for a long time while BOOT was down:
    // then the press most likely answered a passkey or confirmation prompt and
    // must not also type a slot.
    let mut tainted = false;
    let mut busy_ms = 0u32;
    loop {
        let interval = if was_down || presses > 0 { POLL_MS } else { IDLE_POLL_MS };
        Timer::after_millis(u64::from(interval)).await;
        let elapsed = interval;
        let down = boot_down();
        if boot_claimed() {
            presses = 0;
            held_ms = 0;
            idle_ms = 0;
            busy_ms = 0;
            tainted = false;
            was_down = down;
            continue;
        }
        if shared.try_lock().is_ok() {
            busy_ms = 0;
        } else {
            busy_ms = busy_ms.saturating_add(elapsed);
            if down && busy_ms >= BUSY_RESET_MS {
                tainted = true;
            }
        }
        if down {
            if !was_down {
                held_ms = 0;
            }
            held_ms = held_ms.saturating_add(elapsed);
            was_down = true;
            idle_ms = 0;
            continue;
        }
        if was_down {
            was_down = false;
            presses = presses.saturating_add(1);
            last_hold_ms = held_ms;
            if presses == 1 {
                first_hold_ms = held_ms;
            }
            idle_ms = 0;
            continue;
        }
        if presses == 0 {
            continue;
        }
        idle_ms = idle_ms.saturating_add(elapsed);
        // After a long first press, wait longer: it may be the install pattern.
        let gap = if presses == 1 && first_hold_ms >= INSTALL_FIRST_MS {
            INSTALL_GAP_MS
        } else {
            SEQUENCE_GAP_MS
        };
        if idle_ms < gap {
            continue;
        }
        let count = core::mem::replace(&mut presses, 0);
        idle_ms = 0;
        if core::mem::replace(&mut tainted, false) {
            note_trigger(count, last_hold_ms, TRIGGER_BUSY);
            continue;
        }
        // On a charger there is nothing to type into: there one click is for
        // the radio.
        if crate::led::on_charger() {
            if count == 1 && last_hold_ms < CLICK_MS {
                crate::commands::lock_shared(shared).await.next_radio().await;
            }
            continue;
        }
        if let Some(mac) = install_pattern(count, first_hold_ms, last_hold_ms) {
            if APP_SEEN.load(Ordering::Relaxed) {
                note_trigger(count, last_hold_ms, TRIGGER_APP_PRESENT);
            } else {
                note_trigger(count, last_hold_ms, if mac { TRIGGER_INSTALL_MAC } else { TRIGGER_INSTALL_WINDOWS });
                crate::led::wink();
                let _ = TYPE_QUEUE.try_send(Typing::Install { mac });
            }
            continue;
        }
        // Passwords type without a clock; one-time codes need the time the app
        // sets over USB.
        let generated = crate::commands::lock_shared(shared).await.totp_for_trigger(count, last_hold_ms, now());
        match generated {
            Ok(code) => {
                note_trigger(count, last_hold_ms, TRIGGER_TYPED);
                crate::led::wink();
                let _ = TYPE_QUEUE.try_send(Typing::Text(code));
            }
            Err(reason) => note_trigger(count, last_hold_ms, reason),
        }
    }
}
