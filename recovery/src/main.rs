#![no_std]
#![no_main]
//! The smallest program that can put the firmware back. It takes it over USB,
//! or from the pages of the storage where the firmware left it. It only starts
//! firmware signed with the release key, has no radio, and never writes the
//! storage or reads what is kept there.

extern crate alloc;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use embedded_storage::nor_flash::{NorFlash, ReadNorFlash};
use esp_backtrace as _;
use esp_hal::time::{Duration, Instant};
#[cfg(not(feature = "chip-esp32"))]
type Port = esp_hal::usb_serial_jtag::UsbSerialJtag<'static, esp_hal::Blocking>;
use espcrypt_slots::{
    Flash, Image, MAIN, SECTOR, Slot, clear_request, places, select, signed_image, update_requested,
};
#[cfg(feature = "chip-esp32")]
use espcrypt_slots::staged;

esp_bootloader_esp_idf::esp_app_desc!(
    match option_env!("FIRMWARE_VERSION") {
        Some(version) => version,
        None => env!("CARGO_PKG_VERSION"),
    },
    espcrypt_slots::RECOVERY_NAME,
    esp_bootloader_esp_idf::BUILD_TIME,
    esp_bootloader_esp_idf::BUILD_DATE,
    esp_bootloader_esp_idf::ESP_IDF_COMPATIBLE_VERSION,
    esp_bootloader_esp_idf::MMU_PAGE_SIZE,
    0,
    u16::MAX,
    esp_bootloader_esp_idf::SECURE_VERSION
);

struct Chip(esp_storage::FlashStorage);

#[repr(align(4))]
struct Aligned([u8; SECTOR]);

impl Flash for Chip {
    fn read(&mut self, offset: usize, out: &mut [u8]) -> Result<(), ()> {
        use embedded_storage::ReadStorage;
        ReadStorage::read(&mut self.0, offset as u32, out).map_err(|_| ())
    }

    fn erase_sector(&mut self, offset: usize) -> Result<(), ()> {
        self.0.erase(offset as u32, (offset + SECTOR) as u32).map_err(|_| ())
    }

    fn write_sector(&mut self, offset: usize, data: &[u8]) -> Result<(), ()> {
        let mut whole = Aligned([0xff; SECTOR]);
        whole.0.get_mut(..data.len()).ok_or(())?.copy_from_slice(data);
        self.erase_sector(offset)?;
        NorFlash::write(&mut self.0, offset as u32, &whole.0).map_err(|_| ())?;
        let mut back = Aligned([0; SECTOR]);
        ReadNorFlash::read(&mut self.0, offset as u32, &mut back.0).map_err(|_| ())?;
        (back.0 == whole.0).then_some(()).ok_or(())
    }

    fn program(&mut self, offset: usize, data: &[u8]) -> Result<(), ()> {
        NorFlash::write(&mut self.0, offset as u32, data).map_err(|_| ())
    }
}

#[unsafe(no_mangle)]
fn custom_halt() -> ! {
    esp_hal::system::software_reset()
}

/// The chip in the header of its images. Firmware for another chip is signed
/// just as well, but would never start here.
const CHIP_ID: [u8; 2] = if cfg!(feature = "chip-s3") {
    [9, 0]
} else if cfg!(feature = "chip-c6") {
    [13, 0]
} else if cfg!(feature = "chip-esp32") {
    [0, 0]
} else {
    [5, 0]
};

fn for_this_chip(flash: &mut impl Flash) -> bool {
    let mut id = [0u8; 2];
    flash.read(MAIN + 12, &mut id).is_ok() && id == CHIP_ID
}

/// The USB port of the ESP32-S3 stays with the firmware's own USB device over
/// a restart. This gives it back to the serial port of the chip, and drops
/// off the bus for a moment so that the computer looks again.
#[cfg(feature = "chip-s3")]
fn take_usb() {
    use esp_hal::peripherals::{LPWR, USB_DEVICE};
    USB_DEVICE::regs().conf0().modify(|_, w| {
        w.phy_sel().clear_bit();
        w.pad_pull_override().set_bit();
        w.dp_pullup().clear_bit();
        w.dp_pulldown().set_bit();
        w.usb_pad_enable().set_bit()
    });
    LPWR::regs().usb_conf().modify(|_, w| {
        w.sw_hw_usb_phy_sel().set_bit();
        w.sw_usb_phy_sel().clear_bit()
    });
    esp_hal::delay::Delay::new().delay_millis(200);
    USB_DEVICE::regs().conf0().modify(|_, w| {
        w.dp_pulldown().clear_bit();
        // This one tells the computer that something is plugged in.
        w.dp_pullup().set_bit();
        w.pad_pull_override().clear_bit()
    });
}

/// The ESP32 has no USB: another chip on the board makes a serial port of
/// UART0. The firmware talks just as fast.
#[cfg(feature = "chip-esp32")]
struct Port(esp_hal::uart::Uart<'static, esp_hal::Blocking>);

#[cfg(feature = "chip-esp32")]
impl Port {
    /// The count of the chip is wrong right after a read, a known fault of the
    /// ESP32. The places where it writes and reads are right, but the same when
    /// it is full as when it is empty; only a count that stays tells those apart.
    fn read_byte(&mut self) -> Result<u8, ()> {
        let uart = esp_hal::peripherals::UART0::regs();
        let same = || {
            let status = uart.mem_rx_status().read();
            status.mem_rx_rd_addr().bits() == status.mem_rx_wr_addr().bits()
        };
        if same() && !(0..32).all(|_| uart.status().read().rxfifo_cnt().bits() > 0 && same()) {
            // Clears an error, also that of a line that is full.
            let _ = self.0.check_for_rx_errors();
            return Err(());
        }
        let mut byte = [0];
        match self.0.read_buffered(&mut byte) {
            Ok(1) => Ok(byte[0]),
            _ => Err(()),
        }
    }

    fn write(&mut self, mut bytes: &[u8]) -> Result<(), ()> {
        while !bytes.is_empty() {
            bytes = &bytes[self.0.write(bytes).map_err(|_| ())?..];
        }
        Ok(())
    }

    fn flush_tx(&mut self) -> Result<(), ()> {
        self.0.flush().map_err(|_| ())
    }
}

/// Starts the firmware when it is whole and signed.
fn start_firmware(flash: &mut Chip) {
    let places = places(flash);
    if signed_image(flash, MAIN, places.main_size).is_some_and(|image: Image| image.fits(places))
        && for_this_chip(flash)
        && clear_request(flash).is_ok()
        && select(flash, Slot::Main).is_ok()
    {
        esp_hal::system::software_reset();
    }
}

#[esp_hal::main]
fn main() -> ! {
    let peripherals = esp_hal::init(esp_hal::Config::default().with_cpu_clock(esp_hal::clock::CpuClock::max()));
    esp_alloc::heap_allocator!(size: 48 * 1024);
    let mut flash = Chip(esp_storage::FlashStorage::new());
    // The screen still has the last picture of the firmware, which says that
    // an update is on its way: this gives it light.
    #[cfg(feature = "chip-esp32")]
    let _light = esp_hal::gpio::Output::new(peripherals.GPIO21, esp_hal::gpio::Level::High, Default::default());
    #[cfg(feature = "chip-esp32")]
    if let Some(update) = staged::requested(&mut flash) {
        put_in_place(&mut flash, update);
    }

    // It stays only when an update was asked for or there is nothing to start.
    if !update_requested(&mut flash) {
        start_firmware(&mut flash);
    }
    #[cfg(feature = "chip-s3")]
    take_usb();
    #[cfg(not(feature = "chip-esp32"))]
    let usb = Port::new(peripherals.USB_DEVICE);
    #[cfg(feature = "chip-esp32")]
    let usb = {
        let config = esp_hal::uart::Config::default().with_baudrate(460_800);
        let Ok(uart) = esp_hal::uart::Uart::new(peripherals.UART0, config) else {
            esp_hal::system::software_reset();
        };
        Port(uart.with_tx(peripherals.GPIO1).with_rx(peripherals.GPIO3))
    };
    serve(usb, flash)
}

/// An update that came in without a cable. All of it is checked before the
/// firmware that is there goes; after a power cut it simply starts again.
#[cfg(feature = "chip-esp32")]
#[inline(never)]
fn put_in_place(flash: &mut Chip, update: staged::Update) {
    if let Some(mut update) = staged::Staged::find(flash, update)
        && update.check(CHIP_ID).is_some()
    {
        for _ in 0..3 {
            if update.install().is_ok() {
                start_firmware(update.flash);
            }
        }
    }
    // Then the firmware from before goes on, or a cable has to help.
    let _ = clear_request(flash);
}

/// The value of a text or number field in a flat JSON object.
fn field<'a>(line: &'a [u8], name: &str) -> Option<&'a [u8]> {
    let mut at = 0;
    while at + name.len() + 3 <= line.len() {
        if line[at] == b'"' && line[at + 1..].starts_with(name.as_bytes()) && line[at + 1 + name.len()..].starts_with(b"\":") {
            let rest = &line[at + name.len() + 3..];
            let rest = &rest[rest.iter().position(|byte| *byte != b' ')?..];
            return if rest.first() == Some(&b'"') {
                let rest = &rest[1..];
                Some(&rest[..rest.iter().position(|byte| *byte == b'"')?])
            } else {
                Some(&rest[..rest.iter().position(|byte| !byte.is_ascii_digit())?])
            };
        }
        at += 1;
    }
    None
}

fn number(text: Option<&[u8]>) -> Option<usize> {
    core::str::from_utf8(text?).ok()?.parse().ok()
}

fn hex(bytes: &[u8], out: &mut alloc::string::String) {
    for byte in bytes {
        for nibble in [byte >> 4, byte & 15] {
            out.push(char::from(b"0123456789ABCDEF"[usize::from(nibble)]));
        }
    }
}

struct Update {
    size: usize,
    received: usize,
    first: [u8; SECTOR],
}

fn serve(mut usb: Port, mut flash: Chip) -> ! {
    let mut line = alloc::vec::Vec::with_capacity(6144);
    let mut update: Option<alloc::boxed::Box<Update>> = None;
    let mut started = false;
    let mut heard = Instant::now();
    loop {
        let Ok(byte) = usb.read_byte() else {
            // Nobody came with an update: go on with what is there. Without
            // whole firmware this does nothing, and it keeps waiting.
            if heard.elapsed() > Duration::from_secs(120) {
                start_firmware(&mut flash);
                heard = Instant::now();
            }
            continue;
        };
        heard = Instant::now();
        if byte != b'\n' {
            if line.len() == line.capacity() {
                line.clear();
            }
            line.push(byte);
            continue;
        }
        let id = number(field(&line, "id")).unwrap_or(0);
        let mut result = alloc::string::String::from("null");
        let outcome = match field(&line, "command") {
            Some(b"status") => {
                result = status(places(&mut flash).main_size);
                Ok(())
            }
            Some(b"ota_begin") => begin(&line, &mut update, places(&mut flash).main_size),
            Some(b"ota_write") => write(&line, &mut update, &mut flash),
            Some(b"ota_end") => end(&mut update, &mut flash).inspect(|()| started = true),
            Some(b"ota_abort") => {
                update = None;
                Ok(())
            }
            Some(b"restart") => {
                started = clear_request(&mut flash).is_ok();
                Ok(())
            }
            None => {
                line.clear();
                continue;
            }
            _ => Err("this board is in recovery: put the firmware back first"),
        };
        line.clear();
        let reply = match outcome {
            Ok(()) => alloc::format!("{{\"id\":{id},\"ok\":true,\"result\":{result}}}\n"),
            Err(error) => alloc::format!("{{\"id\":{id},\"ok\":false,\"error\":\"{error}\",\"result\":null}}\n"),
        };
        let _ = usb.write(reply.as_bytes());
        let _ = usb.flush_tx();
        if started {
            esp_hal::delay::Delay::new().delay_millis(300);
            esp_hal::system::software_reset();
        }
    }
}

fn status(slot: usize) -> alloc::string::String {
    let chip = if cfg!(feature = "chip-s3") {
        "ESP32-S3"
    } else if cfg!(feature = "chip-c6") {
        "ESP32-C6"
    } else if cfg!(feature = "chip-esp32") {
        "ESP32"
    } else {
        "ESP32-C3"
    };
    let mut out = alloc::format!(
        "{{\"recovery\":true,\"firmware\":\"espcrypt recovery\",\"version\":\"{}\",\"chip\":\"{chip}\",\"deviceId\":\"",
        option_env!("FIRMWARE_VERSION").unwrap_or(env!("CARGO_PKG_VERSION")),
    );
    hex(&esp_hal::efuse::Efuse::mac_address(), &mut out);
    out.push_str(&alloc::format!("\",\"slotBytes\":{slot}}}"));
    out
}

fn begin(line: &[u8], update: &mut Option<alloc::boxed::Box<Update>>, most: usize) -> Result<(), &'static str> {
    let size = number(field(line, "size")).filter(|size| (2 * SECTOR..=most).contains(size) && size % SECTOR == 0);
    *update = None;
    let size = size.ok_or("firmware image is empty or invalid")?;
    *update = Some(alloc::boxed::Box::new(Update { size, received: 0, first: [0; SECTOR] }));
    Ok(())
}

/// Takes the image a sector at a time. The first sector is kept back, so
/// nothing can start before the whole image is checked.
fn write(
    line: &[u8],
    update: &mut Option<alloc::boxed::Box<Update>>,
    flash: &mut Chip,
) -> Result<(), &'static str> {
    let state = update.as_mut().ok_or("no firmware update is running")?;
    let mut sector = alloc::vec![0u8; SECTOR + 3];
    let length = STANDARD
        .decode_slice(field(line, "data").unwrap_or(b""), &mut sector)
        .map_err(|_| "invalid firmware chunk")?;
    if length != SECTOR || state.received + length > state.size {
        return Err("invalid firmware chunk");
    }
    let written = if state.received == 0 {
        state.first.copy_from_slice(&sector[..SECTOR]);
        flash.erase_sector(MAIN)
    } else {
        flash.write_sector(MAIN + state.received, &sector[..SECTOR])
    };
    written.map_err(|()| "writing firmware chunk failed")?;
    state.received += length;
    Ok(())
}

/// Checks the image as it will be before its first sector is written.
fn end(update: &mut Option<alloc::boxed::Box<Update>>, flash: &mut Chip) -> Result<(), &'static str> {
    struct Pending<'a>(&'a mut Chip, &'a [u8; SECTOR]);
    impl Flash for Pending<'_> {
        fn read(&mut self, offset: usize, out: &mut [u8]) -> Result<(), ()> {
            if (MAIN..MAIN + SECTOR).contains(&offset) {
                let from = offset - MAIN;
                out.copy_from_slice(self.1.get(from..from + out.len()).ok_or(())?);
                return Ok(());
            }
            self.0.read(offset, out)
        }
        fn write_sector(&mut self, _: usize, _: &[u8]) -> Result<(), ()> {
            Err(())
        }
        fn erase_sector(&mut self, _: usize) -> Result<(), ()> {
            Err(())
        }
        fn program(&mut self, _: usize, _: &[u8]) -> Result<(), ()> {
            Err(())
        }
    }
    let state = update.take().ok_or("no firmware update is running")?;
    if state.received != state.size {
        return Err("firmware image is incomplete");
    }
    let places = places(flash);
    let image = signed_image(&mut Pending(flash, &state.first), MAIN, places.main_size)
        .ok_or("this firmware is not signed by espcrypt")?;
    if !image.fits(places) || image.length != state.size || state.first[12..14] != CHIP_ID {
        return Err("this firmware is too old for this board, or not made for it");
    }
    flash.write_sector(MAIN, &state.first).map_err(|()| "writing firmware chunk failed")?;
    clear_request(flash).and_then(|()| select(flash, Slot::Main)).map_err(|()| "could not select updated firmware")
}
