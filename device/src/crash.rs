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
    BleConnected,
}

const STAGE_NAMES: [&str; 10] = [
    "",
    "boot",
    "usb",
    "radio init",
    "wifi start",
    "stable",
    "bluetooth controller start",
    "bluetooth host start",
    "bluetooth advertising",
    "bluetooth connection",
];

pub fn stage(stage: Stage) {
    unsafe { core::ptr::addr_of_mut!(STAGE).write_volatile(STAGE_MAGIC | stage as u32) }
}

fn previous_stage() -> &'static str {
    let raw = unsafe { core::ptr::addr_of!(STAGE).read_volatile() };
    if raw & 0xffff_ff00 != STAGE_MAGIC {
        return "";
    }
    let code = (raw & 0xff) as usize;
    if (BLE_STEP_BASE as usize..BLE_STEP_BASE as usize + BLE_STEP_NAMES.len()).contains(&code) {
        return BLE_STEP_NAMES[code - BLE_STEP_BASE as usize];
    }
    STAGE_NAMES.get(code).copied().unwrap_or("")
}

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

/// Called by the vendored esp-wifi at each step of the Bluetooth controller
/// start, so a hang there names the step that never finished.
#[unsafe(no_mangle)]
pub fn espcrypt_ble_step(step: u8) {
    unsafe { core::ptr::addr_of_mut!(STAGE).write_volatile(STAGE_MAGIC | (BLE_STEP_BASE + step as u32)) }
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

pub fn collect() {
    LAST.call_once(|| unsafe {
        let stage = previous_stage();
        if core::ptr::addr_of!(CRASH_MAGIC).read_volatile() == MAGIC {
            core::ptr::addr_of_mut!(CRASH_MAGIC).write_volatile(0);
            let len = (core::ptr::addr_of!(CRASH_LEN).read_volatile() as usize).min(CAPACITY);
            let text = core::ptr::addr_of!(CRASH_TEXT).read_volatile();
            return alloc::format!("{} (during {stage})", String::from_utf8_lossy(&text[..len]));
        }
        let reason = alloc::format!("{:?}", esp_hal::system::reset_reason());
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

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    record(format_args!("{info}"));
    esp_println::println!("ESPCRYPT_PANIC:{info}");
    esp_hal::system::software_reset()
}

#[unsafe(no_mangle)]
fn custom_halt() -> ! {
    if unsafe { core::ptr::addr_of!(CRASH_MAGIC).read_volatile() } != MAGIC {
        record(format_args!("cpu exception"));
    }
    esp_hal::system::software_reset()
}
