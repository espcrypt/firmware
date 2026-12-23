//! Hardening an ESP32-S3 or ESP32-C3 from the running firmware, in two steps.
//! Each one is permanent and runs only when every check passes:
//!
//! 1. Chip key: a random secret is burned into eFuse KEY1 with purpose
//!    HMAC_UP, read- and write-protected, the same way `espefuse burn-key`
//!    does it. After a restart the firmware seals its secrets with it.
//! 2. Secure boot: the release's signed secure boot bootloader is written at
//!    0x0. On the next start it burns the digest of the release key into
//!    KEY0 and turns secure boot on; from then on only firmware signed with
//!    the release key starts.
//!
//! Nothing here turns off download mode or USB, so a board can always be
//! reached with esptool (in secure download mode once secure boot is on).

#![cfg_attr(not(any(feature = "chip-s3", feature = "chip-c3")), allow(dead_code))]

use alloc::vec::Vec;
use core::cell::Cell;

use critical_section::Mutex;
use sha2::{Digest, Sha256};

/// Requests that came in over Wi-Fi and are still being handled. While any
/// is, nothing here runs: hardening needs the board on USB and in reach.
/// (A counter under a critical section: the ESP32-C3 has no atomic add.)
static REMOTE_REQUESTS: Mutex<Cell<usize>> = Mutex::new(Cell::new(0));

pub fn remote_request_started() {
    critical_section::with(|cs| {
        let count = REMOTE_REQUESTS.borrow(cs);
        count.set(count.get().saturating_add(1));
    });
}

pub fn remote_request_finished() {
    critical_section::with(|cs| {
        let count = REMOTE_REQUESTS.borrow(cs);
        count.set(count.get().saturating_sub(1));
    });
}

pub fn over_usb() -> bool {
    critical_section::with(|cs| REMOTE_REQUESTS.borrow(cs).get() == 0)
}

/// The largest bootloader that fits before the partition table at 0x8000.
pub const BOOTLOADER_MAX: usize = 0x8000;
const SECTOR: usize = 4096;
/// The block the chip key goes into: KEY1 (eFuse block 5). KEY0 stays free
/// for the secure boot digest, which the bootloader puts in the first
/// unused key block.
const CHIP_KEY_BLOCK: u8 = 1;
/// WR_DIS bits the chip key sets: KEY_PURPOSE_1 (bit 9) and BLOCK_KEY1 (bit 24).
const CHIP_KEY_WR_DIS: u32 = (1 << 9) | (1 << 24);
/// WR_DIS bits the secure boot bootloader needs to be free: the fuses it burns
/// against JTAG (bit 2), for secure download mode (bit 18) and the secure boot
/// flags themselves (SECURE_BOOT_EN bit 15, AGGRESSIVE_REVOKE bit 16), and
/// SPI_BOOT_CRYPT_CNT (bit 4). The same bits on the S3 and the C3. Other
/// protections, such as the ones Espressif sets on new chips for the MAC
/// address and calibration data, do not matter.
const SECURE_BOOT_NEEDS_FREE: u32 = (1 << 2) | (1 << 4) | (1 << 15) | (1 << 16) | (1 << 18);

/// What the app shows before it offers a step, and why a step is refused.
pub struct Readiness {
    pub supported: bool,
    pub chip_key_ready: Result<(), &'static str>,
    pub secure_boot_ready: Result<(), &'static str>,
}

/// Checks for step 1, the chip key. `storage_ready`: the firmware's storage
/// opened, so it can seal its secrets after the restart.
pub fn chip_key_blockers(storage_ready: bool) -> Result<(), &'static str> {
    #[cfg(any(feature = "chip-s3", feature = "chip-c3"))]
    {
        use efuse::*;
        if !over_usb() {
            return Err("connect the board with USB: this is not done over Wi-Fi");
        }
        if crate::devkey::key_block().is_some() {
            return Err("the chip key is already on");
        }
        if !storage_ready {
            return Err("the board's storage did not open");
        }
        if repeat_errors() {
            return Err("the chip reports an eFuse read error");
        }
        if !key_block_unused(CHIP_KEY_BLOCK) {
            return Err("eFuse key block KEY1 is already in use");
        }
        if wr_dis() & 1 != 0 {
            return Err("the read protection of the chip is locked");
        }
        Ok(())
    }
    #[cfg(not(any(feature = "chip-s3", feature = "chip-c3")))]
    {
        let _ = storage_ready;
        Err("this chip cannot have a chip key")
    }
}

/// Checks for step 2, before any bootloader is looked at. `chip_key_on`: the
/// chip key works and every secret is sealed with it.
pub fn secure_boot_blockers(chip_key_on: bool, ota_active: bool) -> Result<(), &'static str> {
    #[cfg(any(feature = "chip-s3", feature = "chip-c3"))]
    {
        use efuse::*;
        let fuses = crate::devkey::fuses();
        if !over_usb() {
            return Err("connect the board with USB: this is not done over Wi-Fi");
        }
        if fuses.secure_boot {
            return Err("secure boot is already on");
        }
        #[cfg(feature = "chip-c3")]
        if chip_revision() < 3 {
            return Err("this ESP32-C3 is older than revision 0.3 and has no secure boot for these keys");
        }
        if !chip_key_on
            || crate::devkey::key_block() != Some(CHIP_KEY_BLOCK)
            || !crate::devkey::key_read_protected(CHIP_KEY_BLOCK)
        {
            return Err("turn on the chip key first and restart the board");
        }
        if fuses.flash_encrypted {
            return Err("flash encryption is on; this bootloader does not support it");
        }
        if fuses.download_disabled {
            return Err("download mode is off, so a failed step could not be repaired");
        }
        if repeat_errors() {
            return Err("the chip reports an eFuse read error");
        }
        if secure_boot_revoked() {
            return Err("a secure boot key slot is revoked on this chip");
        }
        if !key_block_unused(0) {
            return Err("eFuse key block KEY0 is in use; the secure boot digest goes there");
        }
        if wr_dis() & CHIP_KEY_WR_DIS != CHIP_KEY_WR_DIS {
            return Err("the chip key protection is not complete");
        }
        if wr_dis() & !CHIP_KEY_WR_DIS & SECURE_BOOT_NEEDS_FREE != 0 {
            return Err("an eFuse write protection that secure boot needs is already set on this chip");
        }
        if ota_active {
            return Err("a firmware update is running");
        }
        selected_app_signed()?;
        Ok(())
    }
    #[cfg(not(any(feature = "chip-s3", feature = "chip-c3")))]
    {
        let _ = (chip_key_on, ota_active);
        Err("secure boot is not offered for this chip")
    }
}

/// Chip revision as major * 100 + minor, like ESP-IDF counts it. The secure
/// boot bootloader does not start on an ESP32-C3 before 0.3.
#[cfg(feature = "chip-c3")]
fn chip_revision() -> u32 {
    use esp_hal::efuse::{Efuse, WAFER_VERSION_MAJOR, WAFER_VERSION_MINOR_HI, WAFER_VERSION_MINOR_LO};
    let major = Efuse::read_field_le::<u8>(WAFER_VERSION_MAJOR) & 0x3;
    let high = Efuse::read_field_le::<u8>(WAFER_VERSION_MINOR_HI) & 0x1;
    let low = Efuse::read_field_le::<u8>(WAFER_VERSION_MINOR_LO) & 0x7;
    u32::from(major) * 100 + u32::from(high << 3 | low)
}

/// The WR_DIS register, for diagnosis (0 on chips without these eFuses).
pub fn wr_dis_value() -> u32 {
    #[cfg(any(feature = "chip-s3", feature = "chip-c3"))]
    {
        efuse::wr_dis()
    }
    #[cfg(not(any(feature = "chip-s3", feature = "chip-c3")))]
    {
        0
    }
}

pub fn readiness(storage_ready: bool, chip_key_on: bool, ota_active: bool) -> Readiness {
    Readiness {
        supported: cfg!(any(feature = "chip-s3", feature = "chip-c3")),
        chip_key_ready: chip_key_blockers(storage_ready),
        secure_boot_ready: secure_boot_blockers(chip_key_on, ota_active),
    }
}

/// Burns the chip key. `random` is 32 bytes from the hardware RNG; it is
/// mixed with more before use and wiped afterwards. Call only after
/// `chip_key_blockers` passed and the owner pressed BOOT.
pub fn burn_chip_key(random: &mut dyn FnMut(&mut [u8])) -> Result<(), &'static str> {
    #[cfg(any(feature = "chip-s3", feature = "chip-c3"))]
    {
        use efuse::*;
        use zeroize::Zeroize;
        // 256 bytes of RNG output into SHA-256: whatever the RNG's quality
        // at this moment, the key is as good as the best of it.
        let mut pool = [0u8; 256];
        random(&mut pool);
        let mut key: [u8; 32] = Sha256::digest(pool).into();
        pool.zeroize();
        if key.iter().all(|b| *b == 0) || key.iter().all(|b| *b == 0xff) {
            key.zeroize();
            return Err("the random generator failed");
        }
        let mut words = [0u32; 8];
        for (word, bytes) in words.iter_mut().zip(key.chunks_exact(4)) {
            *word = u32::from_le_bytes(bytes.try_into().unwrap());
        }
        key.zeroize();

        // The key itself, checked before any protection is set (the way
        // espefuse checks "write block == read block").
        let written = program_key_block(CHIP_KEY_BLOCK, &words);
        words.zeroize();
        written?;

        // Then purpose HMAC_UP, read protection and write protection of the
        // key block; the purpose is write-protected last, on its own.
        let mut block0 = [0u32; 8];
        block0[0] = 1 << 24;
        block0[1] = 1 << CHIP_KEY_BLOCK;
        block0[2] = 8 << 28;
        program_block0(&block0)?;
        let mut block0 = [0u32; 8];
        block0[0] = 1 << 9;
        program_block0(&block0)?;

        if crate::devkey::key_block() != Some(CHIP_KEY_BLOCK)
            || !crate::devkey::key_read_protected(CHIP_KEY_BLOCK)
            || wr_dis() & CHIP_KEY_WR_DIS != CHIP_KEY_WR_DIS
            || (0..8).any(|i| read_key_word(CHIP_KEY_BLOCK, i) != 0)
        {
            return Err("the eFuses do not read back as expected");
        }
        match crate::devkey::derive() {
            crate::devkey::DeviceKey::Ready(mut key) => {
                key.zeroize();
                Ok(())
            }
            crate::devkey::DeviceKey::Fault(reason) => Err(reason),
            crate::devkey::DeviceKey::Absent => Err("the chip does not see its key"),
        }
    }
    #[cfg(not(any(feature = "chip-s3", feature = "chip-c3")))]
    {
        let _ = random;
        Err("this chip cannot have a chip key")
    }
}

/// Everything about a bootloader image the board can check before writing
/// it: format, chip, flash settings equal to the bootloader in flash now,
/// the appended SHA-256 and the secure boot v2 signature by the release key.
pub fn check_bootloader(image: &[u8]) -> Result<(), &'static str> {
    if image.len() < 2 * SECTOR || image.len() > BOOTLOADER_MAX || image.len() % SECTOR != 0 {
        return Err("the bootloader has the wrong size");
    }
    if image[0] != 0xe9 {
        return Err("this is not a bootloader image");
    }
    // Extended header: chip id at 12..14, ESP32-S3 is 9, ESP32-C3 is 5.
    let chip_id = if cfg!(feature = "chip-c3") { 5 } else { 9 };
    if u16::from_le_bytes([image[12], image[13]]) != chip_id {
        return Err("this bootloader is for another chip");
    }
    let mut current = [0u8; 4];
    read_flash(0, &mut current)?;
    if current[0] != 0xe9 {
        return Err("the bootloader in flash now is not readable");
    }
    // Flash mode, size and speed: a signed image cannot be changed, so they
    // must already be what this board uses.
    if current[2] != image[2] || current[3] != image[3] {
        return Err("the bootloader's flash settings differ from this board's");
    }
    let end = image_end(image)?;
    let padded_end = end.next_multiple_of(SECTOR);
    if padded_end + SECTOR != image.len() {
        return Err("the bootloader's signature is not where it belongs");
    }
    if image[23] == 1 {
        let digest = Sha256::digest(&image[..end - 32]);
        if digest[..] != image[end - 32..end] {
            return Err("the bootloader's own checksum is wrong");
        }
    }
    let digest: [u8; 32] = Sha256::digest(&image[..padded_end]).into();
    crate::commands::check_signature_sector(&image[padded_end..], &digest)
        .map_err(|_| "the bootloader is not signed with the espcrypt release key")
}

/// Writes the bootloader at 0x0, last sector first so the header in sector
/// 0 changes last, and reads it back. If it does not read back right it
/// writes again; if that fails too it puts the old bootloader back.
pub fn write_bootloader(image: &[u8]) -> Result<(), &'static str> {
    let mut old = Vec::new();
    old.try_reserve_exact(image.len())
        .map_err(|_| "not enough memory; turn Wi-Fi off on the board, restart it and try again")?;
    old.resize(image.len(), 0);
    read_flash(0, &mut old)?;
    if old == image {
        return Ok(());
    }
    for _ in 0..2 {
        if write_region(image).is_ok() && region_equals(image) {
            return Ok(());
        }
    }
    for _ in 0..3 {
        if write_region(&old).is_ok() && region_equals(&old) {
            return Err("the new bootloader did not write correctly; the old one is back");
        }
    }
    Err("the bootloader could not be written; repair it over USB in download mode")
}

fn write_region(data: &[u8]) -> Result<(), ()> {
    use embedded_storage::nor_flash::NorFlash;
    let mut flash = esp_storage::FlashStorage::new();
    for index in (0..data.len() / SECTOR).rev() {
        let start = index * SECTOR;
        flash.erase(start as u32, (start + SECTOR) as u32).map_err(|_| ())?;
        flash.write(start as u32, &data[start..start + SECTOR]).map_err(|_| ())?;
    }
    Ok(())
}

fn region_equals(data: &[u8]) -> bool {
    let mut chunk = [0u8; 1024];
    data.chunks(chunk.len()).enumerate().all(|(index, expected)| {
        read_flash(index * chunk.len(), &mut chunk[..expected.len()]).is_ok()
            && &chunk[..expected.len()] == expected
    })
}

fn read_flash(offset: usize, out: &mut [u8]) -> Result<(), &'static str> {
    use embedded_storage::nor_flash::ReadNorFlash;
    let mut flash = esp_storage::FlashStorage::new();
    flash.read(offset as u32, out).map_err(|_| "could not read the flash")
}

/// End of an ESP image: header, segments, checksum padded to 16 bytes and
/// the SHA-256 if appended.
fn image_end(image: &[u8]) -> Result<usize, &'static str> {
    image_end_with(|offset, out| {
        let slice = image.get(offset..offset + out.len()).ok_or(())?;
        out.copy_from_slice(slice);
        Ok(())
    })
}

fn image_end_with(mut read: impl FnMut(usize, &mut [u8]) -> Result<(), ()>) -> Result<usize, &'static str> {
    let mut header = [0u8; 24];
    read(0, &mut header).map_err(|_| "the image is cut off")?;
    if header[0] != 0xe9 || header[1] == 0 || header[1] > 16 {
        return Err("the image header is not valid");
    }
    let mut offset = 24usize;
    for _ in 0..header[1] {
        let mut segment = [0u8; 8];
        read(offset, &mut segment).map_err(|_| "the image is cut off")?;
        let length = u32::from_le_bytes(segment[4..8].try_into().unwrap()) as usize;
        if length > 0x40_0000 {
            return Err("the image header is not valid");
        }
        offset += 8 + length;
    }
    let mut end = (offset + 1).next_multiple_of(16);
    if header[23] == 1 {
        end += 32;
    }
    Ok(end)
}

/// The app the bootloader starts next must be signed with the release key:
/// once secure boot is on, nothing else starts.
#[cfg(any(feature = "chip-s3", feature = "chip-c3"))]
fn selected_app_signed() -> Result<(), &'static str> {
    use esp_bootloader_esp_idf::{
        ota_updater::OtaUpdater,
        partitions::{PARTITION_TABLE_MAX_LEN, PartitionType},
    };
    let mut flash = esp_storage::FlashStorage::new();
    let mut table = [0u8; PARTITION_TABLE_MAX_LEN];
    let mut updater = OtaUpdater::new(&mut flash, &mut table).map_err(|_| "could not read the partition table")?;
    let slot = updater.selected_partition().map_err(|_| "could not read which app starts")?;
    let mut flash = esp_storage::FlashStorage::new();
    let mut table = [0u8; PARTITION_TABLE_MAX_LEN];
    let partitions = esp_bootloader_esp_idf::partitions::read_partition_table(&mut flash, &mut table)
        .map_err(|_| "could not read the partition table")?;
    let entry = partitions
        .find_partition(PartitionType::App(slot))
        .ok()
        .flatten()
        .ok_or("could not find the app that starts")?;
    let mut flash = esp_storage::FlashStorage::new();
    let mut region = entry.as_embedded_storage(&mut flash);
    use embedded_storage::ReadStorage;
    let capacity = region.capacity();
    let end = image_end_with(|offset, out| {
        if offset + out.len() > capacity {
            return Err(());
        }
        region.read(offset as u32, out).map_err(|_| ())
    })
    .map_err(|_| "the app that starts is not a valid image")?;
    let padded_end = end.next_multiple_of(SECTOR);
    if padded_end + SECTOR > capacity {
        return Err("the app that starts is not signed");
    }
    let mut hasher = Sha256::new();
    let mut chunk = [0u8; 1024];
    let mut offset = 0;
    while offset < padded_end {
        let count = (padded_end - offset).min(chunk.len());
        region
            .read(offset as u32, &mut chunk[..count])
            .map_err(|_| "could not read the app")?;
        hasher.update(&chunk[..count]);
        offset += count;
    }
    let digest: [u8; 32] = hasher.finalize().into();
    let mut sector = [0u8; SECTOR];
    region
        .read(padded_end as u32, &mut sector)
        .map_err(|_| "could not read the app")?;
    crate::commands::check_signature_sector(&sector, &digest)
        .map_err(|_| "the app that starts is not signed with the espcrypt release key; update the firmware first")
}

/// Raw eFuse access for the ESP32-S3 and ESP32-C3, after ESP-IDF 5.4's
/// efuse_hal and esp_efuse_utility (register addresses from soc/efuse_reg.h).
/// Block 0 has the same layout on both for every field used here.
#[cfg(any(feature = "chip-s3", feature = "chip-c3"))]
mod efuse {
    use core::ptr::{read_volatile, write_volatile};

    #[cfg(feature = "chip-s3")]
    const BASE: usize = 0x6000_7000;
    #[cfg(feature = "chip-c3")]
    const BASE: usize = 0x6000_8800;
    const PGM_DATA0: usize = BASE + 0x000;
    const PGM_CHECK_VALUE0: usize = BASE + 0x020;
    const RD_WR_DIS: usize = BASE + 0x02c;
    const RD_REPEAT_DATA0: usize = BASE + 0x030;
    const RD_KEY0_DATA0: usize = BASE + 0x09c;
    const RD_REPEAT_ERR0: usize = BASE + 0x17c;
    const RD_RS_ERR0: usize = BASE + 0x1c0;
    const CONF: usize = BASE + 0x1cc;
    const CMD: usize = BASE + 0x1d4;
    const DAC_CONF: usize = BASE + 0x1e8;
    const WR_TIM_CONF1: usize = BASE + if cfg!(feature = "chip-c3") { 0x1f0 } else { 0x1f4 };
    const WR_TIM_CONF2: usize = BASE + if cfg!(feature = "chip-c3") { 0x1f4 } else { 0x1f8 };

    const WRITE_OP_CODE: u32 = 0x5a5a;
    const READ_OP_CODE: u32 = 0x5aa5;
    const READ_CMD: u32 = 1 << 0;
    const PGM_CMD: u32 = 1 << 1;

    fn reg(address: usize) -> u32 {
        unsafe { read_volatile(address as *const u32) }
    }

    fn set(address: usize, value: u32) {
        unsafe { write_volatile(address as *mut u32, value) }
    }

    /// Word `index` of block 0 as read: 0 is WR_DIS, 1..=5 RD_REPEAT_DATA0..4.
    fn block0_word(index: usize) -> u32 {
        if index == 0 { reg(RD_WR_DIS) } else { reg(RD_REPEAT_DATA0 + 4 * (index - 1)) }
    }

    pub fn wr_dis() -> u32 {
        reg(RD_WR_DIS)
    }

    pub fn read_key_word(key: u8, index: usize) -> u32 {
        reg(RD_KEY0_DATA0 + 0x20 * key as usize + 4 * index)
    }

    pub fn repeat_errors() -> bool {
        (0..5).any(|i| reg(RD_REPEAT_ERR0 + 4 * i) != 0)
    }

    /// KEY_PURPOSE_n, 4 bits each: KEY0 and KEY1 in word 2 (bits 24, 28),
    /// KEY2..KEY5 in word 3 (bits 0, 4, 8, 12).
    fn key_purpose(key: u8) -> u32 {
        match key {
            0 => block0_word(2) >> 24 & 0xf,
            1 => block0_word(2) >> 28 & 0xf,
            n => block0_word(3) >> (4 * (n as u32 - 2)) & 0xf,
        }
    }

    /// RS error count or failure for key block `key` (eFuse block 4 + key).
    #[cfg(feature = "chip-c3")]
    fn key_rs_error(key: u8) -> bool {
        // Only on the C3 the fail bit of a block sits one place further than
        // its error count (efuse_hal_is_coding_error_in_block).
        let block = 4 + key as usize;
        let nibble = |index: usize| reg(RD_RS_ERR0 + 4 * (index / 8)) >> (4 * (index % 8));
        nibble(block) & 0x8 != 0 || nibble(block - 1) & 0x7 != 0
    }

    /// RS error count or failure for key block `key` (eFuse block 4 + key).
    #[cfg(feature = "chip-s3")]
    fn key_rs_error(key: u8) -> bool {
        let index = 3 + key as usize; // block number minus one
        let word = reg(RD_RS_ERR0 + 4 * (index / 8));
        (word >> (4 * (index % 8))) & 0xf != 0
    }

    pub fn secure_boot_revoked() -> bool {
        // SECURE_BOOT_KEY_REVOKE0..2: block 0 bits 85..87, word 2 bits 21..23.
        block0_word(2) >> 21 & 0b111 != 0
    }

    /// Like esp_efuse_key_block_unused: purpose USER, all zero, not read-
    /// or write-protected, key data and purpose both.
    pub fn key_block_unused(key: u8) -> bool {
        let read_protected = block0_word(1) & (1 << key) != 0;
        let key_locked = wr_dis() & (1 << (23 + key as u32)) != 0;
        let purpose_locked = wr_dis() & (1 << (8 + key as u32)) != 0;
        key_purpose(key) == 0
            && !read_protected
            && !key_locked
            && !purpose_locked
            && !key_rs_error(key)
            && (0..8).all(|i| read_key_word(key, i) == 0)
    }

    fn set_timing() {
        // efuse_hal_set_timing: the same fixed values on both chips.
        let dac = reg(DAC_CONF) & !(0xff | (0xff << 9));
        set(DAC_CONF, dac | 0x28 | (0xff << 9));
        let on = reg(WR_TIM_CONF1) & !(0xffff << 8);
        set(WR_TIM_CONF1, on | (0x3000 << 8));
        let off = reg(WR_TIM_CONF2) & !0xffff;
        set(WR_TIM_CONF2, off | 0x190);
    }

    fn wait_idle(bit: u32) -> Result<(), &'static str> {
        for _ in 0..50_000_000u32 {
            if reg(CMD) & bit == 0 {
                return Ok(());
            }
        }
        Err("the eFuse controller did not finish")
    }

    fn clear_program_registers() {
        for i in 0..8 {
            set(PGM_DATA0 + 4 * i, 0);
        }
        for i in 0..3 {
            set(PGM_CHECK_VALUE0 + 4 * i, 0);
        }
    }

    pub fn read() -> Result<(), &'static str> {
        set_timing();
        set(CONF, READ_OP_CODE);
        set(CMD, READ_CMD);
        wait_idle(READ_CMD)?;
        // ESP-IDF waits twice: "make sure the efuse clock is normal".
        wait_idle(READ_CMD)
    }

    fn program(block: u32, words: &[u32; 8], rs: Option<[u32; 3]>) -> Result<(), &'static str> {
        clear_program_registers();
        for (i, word) in words.iter().enumerate() {
            set(PGM_DATA0 + 4 * i, *word);
        }
        if let Some(rs) = rs {
            for (i, word) in rs.iter().enumerate() {
                set(PGM_CHECK_VALUE0 + 4 * i, *word);
            }
        }
        set_timing();
        set(CONF, WRITE_OP_CODE);
        set(CMD, ((block & 0xf) << 2) | PGM_CMD);
        let done = wait_idle(PGM_CMD);
        clear_program_registers();
        done?;
        read()
    }

    /// Reed-Solomon check bytes for a 32-byte key block, by the ROM.
    fn rs_calculate(words: &[u32; 8]) -> [u32; 3] {
        type Calculate = unsafe extern "C" fn(*const u8, *mut u8);
        // esp32s3.rom.ld, esp32c3.rom.ld
        const ETS_EFUSE_RS_CALCULATE: usize = if cfg!(feature = "chip-c3") { 0x4000_06f0 } else { 0x4000_1ef0 };
        let mut rs = [0u32; 3];
        unsafe {
            let calculate: Calculate = core::mem::transmute(ETS_EFUSE_RS_CALCULATE);
            calculate(words.as_ptr().cast(), rs.as_mut_ptr().cast());
        }
        rs
    }

    /// Programs key block `key` (eFuse block 4 + key) and reads it back,
    /// up to three times like ESP-IDF.
    pub fn program_key_block(key: u8, words: &[u32; 8]) -> Result<(), &'static str> {
        let rs = rs_calculate(words);
        for _ in 0..3 {
            program(4 + key as u32, words, Some(rs))?;
            let same = (0..8).all(|i| read_key_word(key, i) == words[i]);
            if same && !key_rs_error(key) {
                return Ok(());
            }
        }
        Err("the key block did not read back as written; nothing else was burned")
    }

    /// Programs bits of block 0 (no coding scheme) and checks they are set,
    /// up to three times like ESP-IDF.
    pub fn program_block0(words: &[u32; 8]) -> Result<(), &'static str> {
        for _ in 0..3 {
            program(0, words, None)?;
            let set = (0..6).all(|i| block0_word(i) & words[i] == words[i]);
            if set && !repeat_errors() {
                return Ok(());
            }
        }
        Err("eFuse block 0 did not read back as written")
    }
}
