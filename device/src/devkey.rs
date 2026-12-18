//! The chip's own key: HMAC-SHA-256 of a fixed message, made by the HMAC
//! peripheral with a secret burned into an eFuse key block (purpose HMAC_UP,
//! read-protected). No software can read that secret, so what is sealed with
//! this key only opens on this chip, and only with firmware that secure boot
//! lets run.
//!
//! The steps follow ESP-IDF's `esp_hmac_calculate` (v5.4) for a message that
//! fits in one block, with a bounded wait everywhere: a peripheral that does
//! not answer gives a fault, never a board that hangs at start.

/// What the chip offers. Not `Copy`: the key is moved once, into storage.
pub enum DeviceKey {
    /// No eFuse key block has the HMAC_UP purpose: nothing changes.
    Absent,
    /// The key, derived twice with the same result.
    Ready([u8; 32]),
    /// A key block has the purpose but cannot be used safely.
    Fault(&'static str),
}

/// The eFuse key block (0..=5) with purpose HMAC_UP, if any.
pub fn key_block() -> Option<u8> {
    #[cfg(feature = "chip-s3")]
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
    #[cfg(not(feature = "chip-s3"))]
    {
        None
    }
}

/// Whether software is kept from reading key block `block`.
pub fn key_read_protected(block: u8) -> bool {
    #[cfg(feature = "chip-s3")]
    {
        use esp_hal::efuse::{Efuse, RD_DIS};
        block < 6 && Efuse::read_field_le::<u8>(RD_DIS) & (1 << block) != 0
    }
    #[cfg(not(feature = "chip-s3"))]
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
    #[cfg(feature = "chip-s3")]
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
    #[cfg(not(feature = "chip-s3"))]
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

const SEALING_ENABLED: bool = false;

/// Self-test of the HMAC peripheral with a message that is not used for any
/// key: for each way of asking it, a few runs with a short fingerprint of the
/// result (never the result itself) and how long each step was busy.
pub fn self_test(rom: bool) -> alloc::vec::Vec<alloc::string::String> {
    #[cfg(feature = "chip-s3")]
    {
        let mut out = alloc::vec::Vec::new();
        let Some(block) = key_block() else {
            out.push(alloc::string::String::from("no HMAC_UP key block"));
            return out;
        };
        out.push(alloc::format!("block {} read-protected {}", block, key_read_protected(block)));
        const TEST: &[u8] = b"espcrypt hmac self-test";
        for (name, fenced) in [("A", false), ("B", true)] {
            for run in 0..4 {
                let mut trace = s3::Trace::default();
                let result = s3::hmac_traced(block, TEST, fenced, &mut trace);
                out.push(alloc::format!("{}{} {} polls {:?} err {} stable {}", name, run, describe(&result), trace.polls, trace.error, trace.stable));
            }
        }
        if rom {
            for run in 0..4 {
                let result = s3::hmac_rom(block, TEST);
                out.push(alloc::format!("R{} {}", run, describe(&result)));
            }
        }
        out
    }
    #[cfg(not(feature = "chip-s3"))]
    {
        let _ = rom;
        alloc::vec![alloc::string::String::from("not supported on this chip")]
    }
}

#[cfg(feature = "chip-s3")]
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

/// Derives the chip's key. Call once at start, before anything else uses the
/// SHA accelerator: the HMAC peripheral computes with it.
pub fn derive() -> DeviceKey {
    let Some(block) = key_block() else {
        return DeviceKey::Absent;
    };
    if !key_read_protected(block) {
        return DeviceKey::Fault("the eFuse key can be read, so it is not used");
    }
    // Switched off until the self-test shows which way of asking the HMAC
    // peripheral gives the same key every time: a key that differs between
    // starts would lock data away.
    if !SEALING_ENABLED {
        return DeviceKey::Fault("the chip key is not used by this firmware yet");
    }
    #[cfg(feature = "chip-s3")]
    {
        const MESSAGE: &[u8] = b"espcrypt storage key v1";
        let Some(first) = s3::hmac(block, MESSAGE) else {
            return DeviceKey::Fault("the chip did not make its key");
        };
        let Some(second) = s3::hmac(block, MESSAGE) else {
            return DeviceKey::Fault("the chip did not make its key");
        };
        if first != second || first == [0; 32] || first == [0xff; 32] {
            return DeviceKey::Fault("the chip made two different keys");
        }
        DeviceKey::Ready(first)
    }
    #[cfg(not(feature = "chip-s3"))]
    {
        DeviceKey::Fault("this chip is not supported")
    }
}

#[cfg(feature = "chip-s3")]
mod s3 {
    const BASE: usize = 0x6003_E000;
    const SET_START: usize = BASE + 0x40;
    const SET_PARA_PURPOSE: usize = BASE + 0x44;
    const SET_PARA_KEY: usize = BASE + 0x48;
    const SET_PARA_FINISH: usize = BASE + 0x4c;
    const SET_MESSAGE_ONE: usize = BASE + 0x50;
    const SET_RESULT_FINISH: usize = BASE + 0x5c;
    const QUERY_ERROR: usize = BASE + 0x68;
    const QUERY_BUSY: usize = BASE + 0x6c;
    const WR_MESSAGE: usize = BASE + 0x80;
    const RD_RESULT: usize = BASE + 0xc0;
    const ONE_BLOCK: usize = BASE + 0xf4;
    const PURPOSE_UP: u32 = 8;

    fn write(address: usize, value: u32) {
        unsafe { (address as *mut u32).write_volatile(value) }
    }

    fn read(address: usize) -> u32 {
        unsafe { (address as *const u32).read_volatile() }
    }

    fn wait_idle() -> bool {
        for _ in 0..2_000_000 {
            if read(QUERY_BUSY) == 0 {
                return true;
            }
        }
        false
    }

    /// Clocks on and resets released for HMAC, SHA and DS, as ESP-IDF does:
    /// DS otherwise holds SHA in reset. SHA stays on afterwards: the PIN key
    /// derivation uses it.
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

    fn disable_hmac() {
        let system = esp_hal::peripherals::SYSTEM::regs();
        system
            .perip_clk_en1()
            .modify(|_, w| w.crypto_hmac_clk_en().clear_bit());
    }

    /// HMAC-SHA-256(eFuse key `block`, `message`), `message` at most 55 bytes.
    pub fn hmac(block: u8, message: &[u8]) -> Option<[u8; 32]> {
        if message.len() > 55 || block > 5 {
            return None;
        }
        let mut padded = [0u8; 64];
        padded[..message.len()].copy_from_slice(message);
        padded[message.len()] = 0x80;
        // The length counts the 64-byte key block that HMAC hashes first.
        let bits = (message.len() as u64) * 8 + 512;
        padded[56..].copy_from_slice(&bits.to_be_bytes());

        enable();
        let result = calculate(block, &padded);
        padded.fill(0);
        disable_hmac();
        result
    }

    #[derive(Default)]
    pub struct Trace {
        /// Polls until idle at: start, configure, message, one block, result.
        pub polls: [u32; 5],
        pub error: u32,
        /// The result read twice, with a pause between, was the same.
        pub stable: bool,
    }

    fn settle(fenced: bool) {
        if fenced {
            core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
            let _ = read(QUERY_BUSY);
            for _ in 0..256 {
                core::hint::spin_loop();
            }
        }
    }

    fn wait_counted(slot: &mut u32) -> bool {
        for count in 0..2_000_000u32 {
            if read(QUERY_BUSY) == 0 {
                *slot = count;
                return true;
            }
        }
        *slot = u32::MAX;
        false
    }

    fn pad(message: &[u8]) -> [u8; 64] {
        let mut padded = [0u8; 64];
        padded[..message.len()].copy_from_slice(message);
        padded[message.len()] = 0x80;
        let bits = (message.len() as u64) * 8 + 512;
        padded[56..].copy_from_slice(&bits.to_be_bytes());
        padded
    }

    pub fn hmac_traced(block: u8, message: &[u8], fenced: bool, trace: &mut Trace) -> Result<[u8; 32], &'static str> {
        if message.len() > 55 || block > 5 {
            return Err("bad input");
        }
        let padded = pad(message);
        enable();
        settle(fenced);
        let result = (|| {
            if !wait_counted(&mut trace.polls[0]) {
                return Err("busy before start");
            }
            write(SET_START, 1);
            settle(fenced);
            if !wait_counted(&mut trace.polls[1]) {
                return Err("busy after start");
            }
            write(SET_PARA_PURPOSE, PURPOSE_UP);
            write(SET_PARA_KEY, u32::from(block));
            write(SET_PARA_FINISH, 1);
            settle(fenced);
            if !wait_counted(&mut trace.polls[2]) {
                return Err("busy after configure");
            }
            trace.error = read(QUERY_ERROR);
            if trace.error != 0 {
                write(SET_RESULT_FINISH, 2);
                return Err("configure error");
            }
            for (index, chunk) in padded.chunks_exact(4).enumerate() {
                write(WR_MESSAGE + index * 4, u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
            }
            write(SET_MESSAGE_ONE, 1);
            settle(fenced);
            if !wait_counted(&mut trace.polls[3]) {
                return Err("busy after message");
            }
            write(ONE_BLOCK, 1);
            settle(fenced);
            if !wait_counted(&mut trace.polls[4]) {
                return Err("busy after one block");
            }
            let mut first = [0u8; 32];
            for index in 0..8 {
                first[index * 4..index * 4 + 4].copy_from_slice(&read(RD_RESULT + index * 4).to_le_bytes());
            }
            for _ in 0..4096 {
                core::hint::spin_loop();
            }
            let mut again = [0u8; 32];
            for index in 0..8 {
                again[index * 4..index * 4 + 4].copy_from_slice(&read(RD_RESULT + index * 4).to_le_bytes());
            }
            trace.stable = first == again;
            write(SET_RESULT_FINISH, 2);
            Ok(first)
        })();
        disable_hmac();
        result
    }

    /// The same through the chip's ROM (`ets_hmac_calculate_message`).
    pub fn hmac_rom(block: u8, message: &[u8]) -> Result<[u8; 32], &'static str> {
        type Plain = unsafe extern "C" fn();
        type Calculate = unsafe extern "C" fn(u32, *const u8, usize, *mut u8) -> i32;
        // esp32s3.rom.ld
        const ETS_HMAC_ENABLE: usize = 0x4000_1d58;
        const ETS_HMAC_DISABLE: usize = 0x4000_1d64;
        const ETS_HMAC_CALCULATE_MESSAGE: usize = 0x4000_1d70;
        // ets_efuse_block_t: ETS_EFUSE_BLOCK_KEY0 is 4.
        const BLOCK_KEY0: u32 = 4;
        if block > 5 {
            return Err("bad input");
        }
        let mut out = [0u8; 32];
        enable();
        let status = unsafe {
            let rom_enable: Plain = core::mem::transmute(ETS_HMAC_ENABLE);
            let rom_disable: Plain = core::mem::transmute(ETS_HMAC_DISABLE);
            let calculate: Calculate = core::mem::transmute(ETS_HMAC_CALCULATE_MESSAGE);
            rom_enable();
            let status = calculate(BLOCK_KEY0 + u32::from(block), message.as_ptr(), message.len(), out.as_mut_ptr());
            rom_disable();
            status
        };
        if status != 0 {
            return Err("rom returned an error");
        }
        Ok(out)
    }

    fn calculate(block: u8, padded: &[u8; 64]) -> Option<[u8; 32]> {
        if !wait_idle() {
            return None;
        }
        write(SET_START, 1);
        if !wait_idle() {
            return None;
        }
        write(SET_PARA_PURPOSE, PURPOSE_UP);
        write(SET_PARA_KEY, u32::from(block));
        write(SET_PARA_FINISH, 1);
        if !wait_idle() {
            return None;
        }
        if read(QUERY_ERROR) != 0 {
            write(SET_RESULT_FINISH, 2);
            return None;
        }
        for (index, chunk) in padded.chunks_exact(4).enumerate() {
            let word = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            write(WR_MESSAGE + index * 4, word);
        }
        write(SET_MESSAGE_ONE, 1);
        if !wait_idle() {
            return None;
        }
        write(ONE_BLOCK, 1);
        if !wait_idle() {
            return None;
        }
        let mut out = [0u8; 32];
        for index in 0..8 {
            out[index * 4..index * 4 + 4].copy_from_slice(&read(RD_RESULT + index * 4).to_le_bytes());
        }
        write(SET_RESULT_FINISH, 2);
        Some(out)
    }
}
