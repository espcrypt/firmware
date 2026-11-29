use alloc::string::String;
use core::fmt::Write;

const MAGIC: u32 = 0x4352_4153;
const CAPACITY: usize = 192;

#[esp_hal::ram(unstable(rtc_fast, persistent))]
static mut CRASH_MAGIC: u32 = 0;
#[esp_hal::ram(unstable(rtc_fast, persistent))]
static mut CRASH_LEN: u32 = 0;
#[esp_hal::ram(unstable(rtc_fast, persistent))]
static mut CRASH_TEXT: [u8; CAPACITY] = [0; CAPACITY];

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
        if core::ptr::addr_of!(CRASH_MAGIC).read_volatile() != MAGIC {
            return String::new();
        }
        core::ptr::addr_of_mut!(CRASH_MAGIC).write_volatile(0);
        let len = (core::ptr::addr_of!(CRASH_LEN).read_volatile() as usize).min(CAPACITY);
        let text = core::ptr::addr_of!(CRASH_TEXT).read_volatile();
        String::from_utf8_lossy(&text[..len]).into_owned()
    });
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
