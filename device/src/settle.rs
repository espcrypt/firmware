//! Puts the board in the layout of `espcrypt_slots` before the storage opens.

use embedded_storage::nor_flash::{NorFlash, ReadNorFlash};
use esp_bootloader_esp_idf::partitions::{
    AppPartitionSubType, DataPartitionSubType, PARTITION_TABLE_MAX_LEN, PartitionType, read_partition_table,
};
use espcrypt_slots::{FLASH_END, Flash, LAYOUT_MARKER, MAIN, Next, Packed, RECOVERY, SECTOR, signature::RELEASE_KEY};

/// The signed recovery for this chip, packed by package.py; empty in a build
/// without one, which then leaves the board as it is.
static RECOVERY_IMAGE: Packed = Packed(include_bytes!(concat!(env!("OUT_DIR"), "/recovery.bin")));

#[repr(align(32))]
struct Marker([u8; 24]);
static MARKER: Marker = Marker(LAYOUT_MARKER);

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
    at(PartitionType::App(AppPartitionSubType::Ota0), MAIN, 0x1c_0000)
        && at(PartitionType::App(AppPartitionSubType::Ota1), RECOVERY, 0x1c_0000)
        && at(PartitionType::Data(DataPartitionSubType::Nvs), crate::storage::NVS_PARTITION_OFFSET, crate::layout::SMALL)
}

/// Has the next start erase everything kept on this board.
pub fn request_wipe() -> Result<(), &'static str> {
    let mut flash = Chip(esp_storage::FlashStorage::new());
    if !usual_table(&mut flash.0) {
        return Err("this board has an older layout: erase it with a new install over USB");
    }
    espcrypt_slots::request_wipe(&mut flash).map_err(|()| "could not start the reset; nothing was erased")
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
    if !usual_table(&mut flash.0) {
        return None;
    }
    if espcrypt_slots::wipe_requested(flash) {
        espcrypt_slots::wipe(flash);
        if espcrypt_slots::wipe_requested(flash) {
            esp_hal::system::software_reset();
        }
    }
    // The firmware runs, so nothing waits to be put in place any more.
    if espcrypt_slots::staged::requested(flash).is_some() {
        let _ = espcrypt_slots::clear_request(flash);
    }
    if espcrypt_slots::settle(flash, &RECOVERY_IMAGE, &RELEASE_KEY) == Next::Restart {
        esp_hal::system::software_reset();
    }
    #[cfg(feature = "chip-esp32")]
    RECOVERY_KNOWS.store(
        espcrypt_slots::Source::length(&RECOVERY_IMAGE) > 0 && espcrypt_slots::Source::matches(&RECOVERY_IMAGE, flash),
        core::sync::atomic::Ordering::Relaxed,
    );
    Some(if espcrypt_slots::large_storage(flash) { crate::layout::LARGE } else { crate::layout::SMALL })
}
