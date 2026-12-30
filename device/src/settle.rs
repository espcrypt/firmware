//! Puts the board in the layout of `espcrypt_slots` before the storage opens.

use embedded_storage::nor_flash::{NorFlash, ReadNorFlash};
use esp_bootloader_esp_idf::partitions::{
    AppPartitionSubType, DataPartitionSubType, PARTITION_TABLE_MAX_LEN, PartitionType, read_partition_table,
};
use espcrypt_slots::{FLASH_END, Flash, LAYOUT_MARKER, MAIN, Next, Packed, Places, RECOVERY, SECTOR, signature::RELEASE_KEY};

/// The signed recovery for this chip, packed by package.py; empty in a build
/// without one, which then leaves the board as it is.
static RECOVERY_IMAGE: Packed = Packed(include_bytes!(concat!(env!("OUT_DIR"), "/recovery.bin")));

#[repr(align(32))]
struct Marker([u8; 24]);
static MARKER: Marker = Marker(LAYOUT_MARKER);
#[cfg(feature = "chip-esp32")]
static WIDE_MARKER: Marker = Marker(espcrypt_slots::WIDE_MARKER);

pub struct Chip(pub esp_storage::FlashStorage);

#[repr(align(4))]
struct Aligned([u8; SECTOR]);

impl Flash for Chip {
    fn read(&mut self, offset: usize, out: &mut [u8]) -> Result<(), ()> {
        embedded_storage::ReadStorage::read(&mut self.0, offset as u32, out).map_err(|_| ())
    }

    fn erase_sector(&mut self, offset: usize) -> Result<(), ()> {
        self.0.erase(offset as u32, (offset + SECTOR) as u32).map_err(|_| ())
    }

    fn write_sector(&mut self, offset: usize, data: &[u8]) -> Result<(), ()> {
        let mut whole = Aligned([0xff; SECTOR]);
        whole.0.get_mut(..data.len()).ok_or(())?.copy_from_slice(data);
        self.erase_sector(offset)?;
        NorFlash::write(&mut self.0, offset as u32, &whole.0).map_err(|_| ())?;
        ReadNorFlash::read(&mut self.0, offset as u32, &mut whole.0).map_err(|_| ())?;
        (whole.0[..data.len()] == *data).then_some(()).ok_or(())
    }

    fn program(&mut self, offset: usize, data: &[u8]) -> Result<(), ()> {
        NorFlash::write(&mut self.0, offset as u32, data).map_err(|_| ())
    }
}

/// The two slots and the storage are where every espcrypt board has them.
fn usual_table(flash: &mut esp_storage::FlashStorage) -> bool {
    if embedded_storage::ReadStorage::capacity(flash) < FLASH_END {
        return false;
    }
    let mut buffer = [0u8; PARTITION_TABLE_MAX_LEN];
    let Ok(table) = read_partition_table(flash, &mut buffer) else { return false };
    let at = |kind, offset: usize, size: usize| {
        table.find_partition(kind).ok().flatten().is_some_and(|entry| {
            entry.offset() as usize == offset && entry.len() as usize == size
        })
    };
    let programs = at(PartitionType::App(AppPartitionSubType::Ota0), MAIN, 0x1c_0000)
        && at(PartitionType::App(AppPartitionSubType::Ota1), RECOVERY, 0x1c_0000);
    (programs || espcrypt_slots::places(&mut Chip(esp_storage::FlashStorage::new())) != Places::USUAL)
        && at(PartitionType::Data(DataPartitionSubType::Nvs), crate::storage::NVS_PARTITION_OFFSET, crate::layout::SMALL)
}

/// Whether this board can erase itself.
pub fn can_wipe() -> Result<(), &'static str> {
    let known = usual_table(&mut esp_storage::FlashStorage::new());
    known.then_some(()).ok_or("this board has an older layout: erase it with a new install over USB")
}

/// Has the next start erase everything kept on this board.
pub fn request_wipe() -> Result<(), &'static str> {
    can_wipe()?;
    let mut flash = Chip(esp_storage::FlashStorage::new());
    espcrypt_slots::request_wipe(&mut flash).map_err(|()| "could not start the reset; nothing was erased")
}

/// The same for the wipe code, which nothing may stop: when the request does
/// not stay, everything goes right now.
pub fn must_wipe() {
    if (0..3).all(|_| request_wipe().is_err()) {
        espcrypt_slots::wipe(&mut Chip(esp_storage::FlashStorage::new()));
    }
}

/// Whether the recovery on the board is that of this firmware. An older one
/// does not know updates that wait in the storage.
#[cfg(feature = "chip-esp32")]
static RECOVERY_KNOWS: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

#[cfg(feature = "chip-esp32")]
pub fn takes_updates() -> bool {
    RECOVERY_KNOWS.load(core::sync::atomic::Ordering::Relaxed)
}

/// The size of the storage, with the board settled as far as it goes.
#[inline(never)]
pub fn run(flash: &mut Chip) -> Option<usize> {
    core::hint::black_box(&MARKER.0);
    #[cfg(feature = "chip-esp32")]
    core::hint::black_box(&WIDE_MARKER.0);
    if !usual_table(&mut flash.0) {
        return None;
    }
    // Erasing everything and going over to another layout take up to half a
    // minute. The screen still has the picture of before the restart, that says
    // what goes on: this gives it light.
    #[cfg(feature = "chip-esp32")]
    let mut light = None;
    let mut busy = || {
        #[cfg(feature = "chip-esp32")]
        light.get_or_insert_with(|| {
            // Safe: the screen starts after this, when it is let go.
            let pin = unsafe { esp_hal::peripherals::GPIO21::steal() };
            esp_hal::gpio::Output::new(pin, esp_hal::gpio::Level::High, Default::default())
        });
    };
    if espcrypt_slots::wipe_requested(flash) {
        busy();
        espcrypt_slots::wipe(flash);
        if espcrypt_slots::wipe_requested(flash) {
            esp_hal::system::software_reset();
        }
    }
    // The firmware runs, so nothing waits to be put in place any more.
    if espcrypt_slots::staged::requested(flash).is_some() {
        let _ = espcrypt_slots::clear_request(flash);
    }
    if espcrypt_slots::settle(flash, &RECOVERY_IMAGE, &RELEASE_KEY, &mut busy) == Next::Restart {
        esp_hal::system::software_reset();
    }
    #[cfg(feature = "chip-esp32")]
    {
        use espcrypt_slots::Source;
        let places = espcrypt_slots::places(flash);
        crate::layout::set(places);
        RECOVERY_KNOWS.store(
            RECOVERY_IMAGE.length() > 0 && RECOVERY_IMAGE.matches(flash, places.recovery),
            core::sync::atomic::Ordering::Relaxed,
        );
    }
    Some(if espcrypt_slots::large_storage(flash) { crate::layout::large() } else { crate::layout::SMALL })
}
