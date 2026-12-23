//! The chip's own key: HMAC-SHA-256 of a fixed message, made by the HMAC
//! peripheral with a secret burned into an eFuse key block (purpose HMAC_UP,
//! read-protected). No software can read that secret, so what is sealed with
//! this key only opens on this chip, and only with firmware that secure boot
//! lets run.
//!
//! The HMAC is made by the chip's own ROM routine `ets_hmac_calculate_message`.
//! A register-level driver written after ESP-IDF's `esp_hmac_calculate` gave
//! a different result after its first run on real hardware; the ROM routine
//! gave the same result every time, before and after anything else.

/// What the chip offers. Not `Copy`: the key is moved once, into storage.
pub enum DeviceKey {
    /// No eFuse key block has the HMAC_UP purpose: nothing changes.
    Absent,
    /// The key, derived three times with the same result.
    Ready([u8; 32]),
    /// A key block has the purpose but cannot be used safely.
    Fault(&'static str),
}

/// The eFuse key block (0..=5) with purpose HMAC_UP, if any.
pub fn key_block() -> Option<u8> {
    #[cfg(any(feature = "chip-s3", feature = "chip-c3"))]
    {
        use esp_hal::efuse::{
            Efuse, KEY_PURPOSE_0, KEY_PURPOSE_1, KEY_PURPOSE_2, KEY_PURPOSE_3, KEY_PURPOSE_4,
            KEY_PURPOSE_5,
        };
        const HMAC_UP: u8 = 8;
        let purposes = [
            KEY_PURPOSE_0,
            KEY_PURPOSE_1,
            KEY_PURPOSE_2,
            KEY_PURPOSE_3,
            KEY_PURPOSE_4,
            KEY_PURPOSE_5,
        ];
        for (index, field) in purposes.into_iter().enumerate() {
            if Efuse::read_field_le::<u8>(field) & 0x0f == HMAC_UP {
                return Some(index as u8);
            }
        }
        None
    }
    #[cfg(not(any(feature = "chip-s3", feature = "chip-c3")))]
    {
        None
    }
}

/// Whether software is kept from reading key block `block`.
pub fn key_read_protected(block: u8) -> bool {
    #[cfg(any(feature = "chip-s3", feature = "chip-c3"))]
    {
        use esp_hal::efuse::{Efuse, RD_DIS};
        block < 6 && Efuse::read_field_le::<u8>(RD_DIS) & (1 << block) != 0
    }
    #[cfg(not(any(feature = "chip-s3", feature = "chip-c3")))]
    {
        let _ = block;
        false
    }
}

/// Security fuses as the chip reports them, for the app.
pub struct Fuses {
    pub secure_boot: bool,
    pub secure_download: bool,
    pub download_disabled: bool,
    pub jtag_disabled: bool,
    pub flash_encrypted: bool,
}

pub fn fuses() -> Fuses {
    #[cfg(any(feature = "chip-s3", feature = "chip-c3"))]
    {
        use esp_hal::efuse::{
            DIS_DOWNLOAD_MODE, DIS_PAD_JTAG, DIS_USB_JTAG, ENABLE_SECURITY_DOWNLOAD, Efuse,
            SECURE_BOOT_EN, SPI_BOOT_CRYPT_CNT,
        };
        Fuses {
            secure_boot: Efuse::read_bit(SECURE_BOOT_EN),
            secure_download: Efuse::read_bit(ENABLE_SECURITY_DOWNLOAD),
            download_disabled: Efuse::read_bit(DIS_DOWNLOAD_MODE),
            jtag_disabled: Efuse::read_bit(DIS_PAD_JTAG) && Efuse::read_bit(DIS_USB_JTAG),
            flash_encrypted: Efuse::read_field_le::<u8>(SPI_BOOT_CRYPT_CNT).count_ones() % 2 == 1,
        }
    }
    #[cfg(not(any(feature = "chip-s3", feature = "chip-c3")))]
    {
        Fuses {
            secure_boot: false,
            secure_download: false,
            download_disabled: false,
            jtag_disabled: false,
            flash_encrypted: false,
        }
    }
}

/// Derives the chip's key: three times through the ROM, all three the same.
/// Call once at start, before anything else uses the SHA accelerator.
pub fn derive() -> DeviceKey {
    let Some(block) = key_block() else {
        return DeviceKey::Absent;
    };
    if !key_read_protected(block) {
        return DeviceKey::Fault("the eFuse key can be read, so it is not used");
    }
    #[cfg(any(feature = "chip-s3", feature = "chip-c3"))]
    {
        use zeroize::Zeroize;
        const MESSAGE: &[u8] = b"espcrypt storage key v1";
        let mut runs = [[0u8; 32]; 3];
        for run in runs.iter_mut() {
            match hmac_up::hmac_rom(block, MESSAGE) {
                Ok(result) => *run = result,
                Err(_) => {
                    runs.zeroize();
                    return DeviceKey::Fault("the chip did not make its key");
                }
            }
        }
        let same = runs[0] == runs[1] && runs[1] == runs[2];
        let blank = runs[0] == [0; 32] || runs[0] == [0xff; 32];
        let key = runs[0];
        runs.zeroize();
        if !same || blank {
            return DeviceKey::Fault("the chip made different keys");
        }
        DeviceKey::Ready(key)
    }
    #[cfg(not(any(feature = "chip-s3", feature = "chip-c3")))]
    {
        DeviceKey::Fault("this chip is not supported")
    }
}

/// Lets the SHA accelerator run: esp-hal only takes SHA itself out of reset,
/// but DS and HMAC in reset (as they are after power-on) hold it in reset
/// too (ESP-IDF's sha_ll_reset_register). Without this the PIN key derivation
/// fell back to software, which takes many times longer.
#[cfg(any(feature = "chip-s3", feature = "chip-c3"))]
pub fn enable_sha() {
    hmac_up::restore_sha();
}

/// Self-test with a message that is not used for any key: a short
/// fingerprint of each result (never the result itself).
pub fn self_test() -> alloc::vec::Vec<alloc::string::String> {
    #[cfg(any(feature = "chip-s3", feature = "chip-c3"))]
    {
        let mut out = alloc::vec::Vec::new();
        let Some(block) = key_block() else {
            out.push(alloc::string::String::from("no HMAC_UP key block"));
            return out;
        };
        out.push(alloc::format!("block {} read-protected {}", block, key_read_protected(block)));
        for run in 0..3 {
            let result = hmac_up::hmac_rom(block, b"espcrypt hmac self-test");
            out.push(alloc::format!("R{} {}", run, describe(&result)));
        }
        out
    }
    #[cfg(not(any(feature = "chip-s3", feature = "chip-c3")))]
    {
        alloc::vec![alloc::string::String::from("not supported on this chip")]
    }
}

/// The PIN key derivation in hardware (`sha_hw`) still gives what software
/// gives: after the HMAC the SHA accelerator must be usable as before.
#[cfg(any(feature = "chip-s3", feature = "chip-c3"))]
pub async fn sha_check() -> bool {
    use hmac::Mac;
    const PIN: &[u8] = b"espcrypt sha check";
    const SALT: [u8; 16] = [7; 16];
    const ROUNDS: u32 = 3;
    let prf = |data: &[u8]| -> [u8; 32] {
        let mut mac = <hmac::Hmac<sha2::Sha256> as Mac>::new_from_slice(PIN).unwrap();
        mac.update(data);
        mac.finalize().into_bytes().into()
    };
    let mut first = [0u8; 20];
    first[..16].copy_from_slice(&SALT);
    first[19] = 1;
    let mut u = prf(&first);
    let mut software = u;
    for _ in 1..ROUNDS {
        u = prf(&u);
        for (total, byte) in software.iter_mut().zip(u) {
            *total ^= byte;
        }
    }
    use crate::sha_hw::{Blocks, derive_key};
    derive_key(PIN, &SALT, ROUNDS, Blocks::Tail).await == Some(software)
        || derive_key(PIN, &SALT, ROUNDS, Blocks::Full).await == Some(software)
}

#[cfg(any(feature = "chip-s3", feature = "chip-c3"))]
fn describe(result: &Result<[u8; 32], &'static str>) -> alloc::string::String {
    use sha2::Digest;
    match result {
        Err(reason) => alloc::format!("error {}", reason),
        Ok(bytes) if bytes.iter().all(|b| *b == 0) => alloc::string::String::from("zero"),
        Ok(bytes) if bytes.iter().all(|b| *b == 0xff) => alloc::string::String::from("ff"),
        Ok(bytes) => {
            let digest = sha2::Sha256::digest(bytes);
            alloc::format!("fp {:02x}{:02x}{:02x}{:02x}", digest[0], digest[1], digest[2], digest[3])
        }
    }
}

#[cfg(any(feature = "chip-s3", feature = "chip-c3"))]
mod hmac_up {
    /// Clocks on and resets released for HMAC, SHA and DS, as ESP-IDF does
    /// before an HMAC: DS otherwise holds SHA in reset.
    fn enable() {
        let system = esp_hal::peripherals::SYSTEM::regs();
        system.perip_clk_en1().modify(|_, w| {
            w.crypto_hmac_clk_en().set_bit();
            w.crypto_sha_clk_en().set_bit();
            w.crypto_ds_clk_en().set_bit()
        });
        system.perip_rst_en1().modify(|_, w| {
            w.crypto_hmac_rst().set_bit();
            w.crypto_sha_rst().set_bit();
            w.crypto_ds_rst().set_bit()
        });
        system.perip_rst_en1().modify(|_, w| {
            w.crypto_hmac_rst().clear_bit();
            w.crypto_sha_rst().clear_bit();
            w.crypto_ds_rst().clear_bit()
        });
    }

    /// Afterwards: SHA (and DS, which would hold it in reset) clocked and out
    /// of reset, whatever the ROM left; the PIN key derivation uses SHA.
    pub fn restore_sha() {
        let system = esp_hal::peripherals::SYSTEM::regs();
        system.perip_clk_en1().modify(|_, w| {
            w.crypto_sha_clk_en().set_bit();
            w.crypto_ds_clk_en().set_bit()
        });
        system.perip_rst_en1().modify(|_, w| {
            w.crypto_hmac_rst().clear_bit();
            w.crypto_sha_rst().clear_bit();
            w.crypto_ds_rst().clear_bit()
        });
    }

    /// HMAC-SHA-256(eFuse key `block`, `message`) by the ROM.
    pub fn hmac_rom(block: u8, message: &[u8]) -> Result<[u8; 32], &'static str> {
        type Plain = unsafe extern "C" fn();
        type Calculate = unsafe extern "C" fn(u32, *const u8, usize, *mut u8) -> i32;
        // esp32s3.rom.ld
        #[cfg(feature = "chip-s3")]
        const ROM: [usize; 3] = [0x4000_1d58, 0x4000_1d64, 0x4000_1d70];
        // esp32c3.rom.ld
        #[cfg(feature = "chip-c3")]
        const ROM: [usize; 3] = [0x4000_0668, 0x4000_066c, 0x4000_0670];
        let [ets_hmac_enable, ets_hmac_disable, ets_hmac_calculate_message] = ROM;
        // ets_efuse_block_t: ETS_EFUSE_BLOCK_KEY0 is 4.
        const BLOCK_KEY0: u32 = 4;
        if block > 5 {
            return Err("bad input");
        }
        let mut out = [0u8; 32];
        enable();
        let status = unsafe {
            let rom_enable: Plain = core::mem::transmute(ets_hmac_enable);
            let rom_disable: Plain = core::mem::transmute(ets_hmac_disable);
            let calculate: Calculate = core::mem::transmute(ets_hmac_calculate_message);
            rom_enable();
            let status = calculate(BLOCK_KEY0 + u32::from(block), message.as_ptr(), message.len(), out.as_mut_ptr());
            rom_disable();
            status
        };
        restore_sha();
        if status != 0 {
            use zeroize::Zeroize;
            out.zeroize();
            return Err("the ROM refused");
        }
        Ok(out)
    }
}
