use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use embassy_sync::{blocking_mutex::raw::CriticalSectionRawMutex, channel::Channel};
use embassy_time::{Instant, Timer};
use hmac::{Hmac, Mac};
use zeroize::Zeroize;

use crate::commands::SharedDeviceCommands;

/// Text the keyboard types for a slot: a TOTP code, or a static password
/// (at most 64 characters) plus an optional newline for Enter.
pub type Code = heapless::Vec<u8, 72>;

static CLOCK_BASE: AtomicU32 = AtomicU32::new(0);
static CLOCK_SET: AtomicBool = AtomicBool::new(false);
static TYPE_QUEUE: Channel<CriticalSectionRawMutex, Code, 1> = Channel::new();

const POLL_MS: u32 = 10;
const IDLE_POLL_MS: u32 = 40;
const SEQUENCE_GAP_MS: u32 = 450;
const BUSY_RESET_MS: u32 = 250;

pub fn set_time(unix: u64) {
    CLOCK_BASE.store(unix.saturating_sub(Instant::now().as_secs()) as u32, Ordering::Relaxed);
    CLOCK_SET.store(true, Ordering::Relaxed);
}

pub fn now() -> Option<u64> {
    CLOCK_SET
        .load(Ordering::Relaxed)
        .then(|| u64::from(CLOCK_BASE.load(Ordering::Relaxed)) + Instant::now().as_secs())
}

pub async fn next_code() -> Code {
    TYPE_QUEUE.receive().await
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

#[embassy_executor::task]
pub async fn trigger_task(shared: &'static SharedDeviceCommands<esp_storage::FlashStorage>) {
    let mut presses = 0u8;
    let mut held_ms = 0u32;
    let mut last_hold_ms = 0u32;
    let mut idle_ms = 0u32;
    let mut was_down = false;
    let mut wait_release = false;
    let mut busy_ms = 0u32;
    loop {
        let interval = if was_down || presses > 0 || wait_release || busy_ms > 0 {
            POLL_MS
        } else {
            IDLE_POLL_MS
        };
        Timer::after_millis(u64::from(interval)).await;
        let elapsed = interval;
        let down = match shared.try_lock() {
            Ok(commands) => {
                busy_ms = 0;
                commands.boot_low()
            }
            Err(_) => {
                busy_ms = busy_ms.saturating_add(elapsed);
                if busy_ms < BUSY_RESET_MS {
                    continue;
                }
                presses = 0;
                held_ms = 0;
                idle_ms = 0;
                was_down = false;
                wait_release = true;
                continue;
            }
        };
        if wait_release {
            if !down {
                wait_release = false;
            }
            continue;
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
            idle_ms = 0;
            continue;
        }
        if presses == 0 {
            continue;
        }
        idle_ms = idle_ms.saturating_add(elapsed);
        if idle_ms < SEQUENCE_GAP_MS {
            continue;
        }
        let count = core::mem::replace(&mut presses, 0);
        idle_ms = 0;
        // Passwords type without a clock; one-time codes need the time the app
        // sets over USB.
        let generated = shared.lock().await.totp_for_trigger(count, last_hold_ms, now());
        if let Some(code) = generated {
            crate::led::wink();
            let _ = TYPE_QUEUE.try_send(code);
        }
    }
}
