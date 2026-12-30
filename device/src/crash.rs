use alloc::string::String;
use core::fmt::Write;

const MAGIC: u32 = 0x4352_4153;
const CAPACITY: usize = 192;

#[unsafe(link_section = ".rtc_fast.persistent")]
static mut CRASH_MAGIC: u32 = 0;
#[unsafe(link_section = ".rtc_fast.persistent")]
static mut CRASH_LEN: u32 = 0;
#[unsafe(link_section = ".rtc_fast.persistent")]
static mut CRASH_TEXT: [u8; CAPACITY] = [0; CAPACITY];
#[unsafe(link_section = ".rtc_fast.persistent")]
static mut STAGE: u32 = 0;

const STAGE_MAGIC: u32 = 0x5354_0000;

#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Stage {
    Boot = 1,
    Usb,
    RadioInit,
    Wifi,
    Stable,
    BleInit,
    BleHost,
    BleAdvertise,
}

const STAGE_NAMES: [&str; 9] = [
    "",
    "boot",
    "usb",
    "radio init",
    "wifi start",
    "stable",
    "bluetooth controller start",
    "bluetooth host start",
    "bluetooth start",
];

/// The start of the Bluetooth controller in steps: a hang there is somewhere
/// in code of Espressif, and this says where.
const BLE_STEP_BASE: u32 = 20;
const BLE_STEP_NAMES: [&str; 9] = [
    "",
    "bluetooth rom data init",
    "bluetooth osi register",
    "bluetooth controller init",
    "bluetooth after controller init",
    "bluetooth phy enable",
    "bluetooth controller enable",
    "bluetooth vhci register",
    "bluetooth init done",
];

/// Called by the esp-wifi in vendor/.
#[unsafe(no_mangle)]
pub fn espcrypt_ble_step(step: u8) {
    unsafe { core::ptr::addr_of_mut!(STAGE).write_volatile(STAGE_MAGIC | (BLE_STEP_BASE + u32::from(step))) }
}

pub fn stage(stage: Stage) {
    unsafe { core::ptr::addr_of_mut!(STAGE).write_volatile(STAGE_MAGIC | stage as u32) }
}

fn previous_stage() -> &'static str {
    let raw = unsafe { core::ptr::addr_of!(STAGE).read_volatile() };
    if raw & 0xffff_ff00 != STAGE_MAGIC {
        return "";
    }
    let code = (raw & 0xff) as usize;
    let step = code.checked_sub(BLE_STEP_BASE as usize).and_then(|step| BLE_STEP_NAMES.get(step));
    step.or(STAGE_NAMES.get(code)).copied().unwrap_or("")
}

/// What was kept over a restart. A byte at a time: read as one array, the
/// compiler writes out every byte, which took 80 KB of the firmware.
#[inline(never)]
fn kept(from: *const u8, length: usize) -> alloc::vec::Vec<u8> {
    (0..length).map(|at| unsafe { from.add(at).read_volatile() }).collect()
}

static LAST: spin::Once<String> = spin::Once::new();

struct Recorder {
    len: usize,
}

impl Write for Recorder {
    fn write_str(&mut self, text: &str) -> core::fmt::Result {
        for byte in text.bytes() {
            if self.len >= CAPACITY {
                break;
            }
            unsafe {
                (*core::ptr::addr_of_mut!(CRASH_TEXT))[self.len] = byte;
            }
            self.len += 1;
        }
        Ok(())
    }
}

fn record(args: core::fmt::Arguments<'_>) {
    let mut recorder = Recorder { len: 0 };
    let _ = recorder.write_fmt(args);
    unsafe {
        core::ptr::addr_of_mut!(CRASH_LEN).write_volatile(recorder.len as u32);
        core::ptr::addr_of_mut!(CRASH_MAGIC).write_volatile(MAGIC);
    }
}

/// Why the chip started. Written out here: the build leaves out what `{:?}`
/// would print, and what follows from this text has to keep working.
pub fn reset_reason() -> &'static str {
    match esp_hal::system::reset_reason().map(|reason| reason as u32) {
        Some(0x01) => "ChipPowerOn",
        Some(0x03) => "CoreSw",
        Some(0x05) => "CoreDeepSleep",
        Some(0x07) => "CoreMwdt0",
        Some(0x08) => "CoreMwdt1",
        Some(0x09) => "CoreRtcWdt",
        Some(0x0b) => "CpuMwdt0",
        Some(0x0c) => "CpuSw",
        Some(0x0d) => "CpuRtcWdt",
        Some(0x0f) => "SysBrownOut",
        Some(0x10) => "SysRtcWdt",
        Some(0x11) => "CpuMwdt1",
        Some(0x12) => "SysSuperWdt",
        Some(0x13) => "SysClkGlitch",
        Some(0x14) => "CoreEfuseCrc",
        Some(0x15) => "CoreUsbUart",
        Some(0x16) => "CoreUsbJtag",
        Some(0x17) => "CorePwrGlitch",
        Some(_) => "Other",
        None => "Unknown",
    }
}

pub fn collect() {
    LAST.call_once(|| unsafe {
        let stage = previous_stage();
        if core::ptr::addr_of!(CRASH_MAGIC).read_volatile() == MAGIC {
            core::ptr::addr_of_mut!(CRASH_MAGIC).write_volatile(0);
            let len = (core::ptr::addr_of!(CRASH_LEN).read_volatile() as usize).min(CAPACITY);
            let text = kept(core::ptr::addr_of!(CRASH_TEXT).cast(), len);
            return alloc::format!("{} (during {stage})", String::from_utf8_lossy(&text));
        }
        let reason = reset_reason();
        if reason.contains("Wdt") && !stage.is_empty() && stage != "stable" {
            return alloc::format!("hung during {stage}, reset by watchdog");
        }
        String::new()
    });
    stage(Stage::Boot);
}

pub fn last() -> &'static str {
    LAST.get().map(String::as_str).unwrap_or("")
}

/// The version that leaves for an update. Alone in this memory, so that other
/// firmware finds it in the same place.
#[cfg(feature = "chip-esp32")]
#[unsafe(link_section = ".rtc_slow.persistent")]
static mut LEFT: [u32; 2] = [0; 2];

#[cfg(feature = "chip-esp32")]
fn version() -> u32 {
    crate::ESP_APP_DESC.version().bytes().fold(7, |sum: u32, byte| sum.wrapping_mul(31).wrapping_add(byte.into()))
}

#[cfg(feature = "chip-esp32")]
pub fn expect_other_firmware() {
    unsafe { core::ptr::addr_of_mut!(LEFT).write_volatile([MAGIC, version()]) }
}

/// Why the board starts, for the page of the lock. Once: it forgets that.
#[cfg(feature = "chip-esp32")]
pub fn why_locked() -> espcrypt_touch::board::Why {
    use espcrypt_touch::board::Why;
    let [magic, before] = unsafe { core::ptr::addr_of_mut!(LEFT).read_volatile() };
    unsafe { core::ptr::addr_of_mut!(LEFT).write_volatile([0; 2]) };
    match reset_reason() {
        "ChipPowerOn" | "CoreDeepSleep" => Why::On,
        reason if !last().is_empty() || ["Wdt", "Brown", "Glitch"].iter().any(|part| reason.contains(part)) => Why::Crashed,
        _ if magic == MAGIC && before != version() => Why::Updated,
        _ => Why::Again,
    }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    record(format_args!("{info}"));
    // How much memory there was tells whether that was the reason. Asking can
    // go wrong as well, and then what is written already stays.
    static ASKED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    if !ASKED.load(core::sync::atomic::Ordering::Relaxed) {
        ASKED.store(true, core::sync::atomic::Ordering::Relaxed);
        record(format_args!("{info} ({} bytes free)", esp_alloc::HEAP.free()));
    }
    esp_println::println!("ESPCRYPT_PANIC:{info}");
    restart()
}

#[unsafe(no_mangle)]
fn custom_halt() -> ! {
    if unsafe { core::ptr::addr_of!(CRASH_MAGIC).read_volatile() } != MAGIC {
        record(format_args!("cpu exception"));
    }
    restart()
}

fn restart() -> ! {
    // The serial port of this one still sends what was printed.
    #[cfg(feature = "chip-esp32")]
    esp_hal::delay::Delay::new().delay_millis(30);
    esp_hal::system::software_reset()
}

// The radio's own log lines (esp-wifi and its blobs) while the radio starts,
// kept in RTC memory so they survive a watchdog reset. The status shows the
// tail of the previous start as `radioLog`.
const LOG_MAGIC: u32 = 0x524c_4f47;
const LOG_CAPACITY: usize = 1536;
#[unsafe(link_section = ".rtc_fast.persistent")]
static mut LOG_MAGIC_WORD: u32 = 0;
#[unsafe(link_section = ".rtc_fast.persistent")]
static mut LOG_POS: u32 = 0;
#[unsafe(link_section = ".rtc_fast.persistent")]
static mut LOG_BUF: [u8; LOG_CAPACITY] = [0; LOG_CAPACITY];

static LAST_LOG: spin::Once<String> = spin::Once::new();
static LOG_ON: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

fn log_push(bytes: &[u8]) {
    critical_section::with(|_| unsafe {
        let mut pos = core::ptr::addr_of!(LOG_POS).read_volatile() as usize % LOG_CAPACITY;
        for &b in bytes {
            (*core::ptr::addr_of_mut!(LOG_BUF))[pos] = b;
            pos = (pos + 1) % LOG_CAPACITY;
        }
        core::ptr::addr_of_mut!(LOG_POS).write_volatile(pos as u32);
        core::ptr::addr_of_mut!(LOG_MAGIC_WORD).write_volatile(LOG_MAGIC);
    });
}

/// Called once at boot, before the radio starts: keeps the previous start's
/// log and clears the buffer.
pub fn collect_log() {
    LAST_LOG.call_once(|| unsafe {
        if core::ptr::addr_of!(LOG_MAGIC_WORD).read_volatile() != LOG_MAGIC {
            return String::new();
        }
        let pos = core::ptr::addr_of!(LOG_POS).read_volatile() as usize % LOG_CAPACITY;
        let mut out = kept(core::ptr::addr_of!(LOG_BUF).cast(), LOG_CAPACITY);
        out.rotate_left(pos);
        out.retain(|&b| b != 0);
        core::ptr::addr_of_mut!(LOG_MAGIC_WORD).write_volatile(0);
        core::ptr::addr_of_mut!(LOG_POS).write_volatile(0);
        (*core::ptr::addr_of_mut!(LOG_BUF)).fill(0);
        String::from_utf8_lossy(&out).into_owned()
    });
}

pub fn last_log() -> &'static str {
    LAST_LOG.get().map(String::as_str).unwrap_or("")
}

/// Records radio log lines from now on (until `stop_radio_log`).
pub fn start_radio_log() {
    LOG_ON.store(true, core::sync::atomic::Ordering::Relaxed);
    // Racy versions: the C3 has no atomic compare-and-swap. Only the radio
    // task calls these, once each.
    unsafe {
        let _ = log::set_logger_racy(&RadioLog);
        log::set_max_level_racy(log::LevelFilter::Trace);
    }
}

pub fn stop_radio_log() {
    LOG_ON.store(false, core::sync::atomic::Ordering::Relaxed);
    unsafe { log::set_max_level_racy(log::LevelFilter::Off) };
}

struct RadioLog;

struct LogWriter;

impl Write for LogWriter {
    fn write_str(&mut self, text: &str) -> core::fmt::Result {
        log_push(text.as_bytes());
        Ok(())
    }
}

impl log::Log for RadioLog {
    fn enabled(&self, _: &log::Metadata<'_>) -> bool {
        LOG_ON.load(core::sync::atomic::Ordering::Relaxed)
    }

    fn log(&self, record: &log::Record<'_>) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let _ = write!(LogWriter, "{}|", record.args());
    }

    fn flush(&self) {}
}
