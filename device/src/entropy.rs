//! Random numbers of the ESP32. Its generator only has real noise while the
//! radio runs or while its second ADC measures noise, and then the battery
//! cannot be measured. So it fills a pool with noise once, at the start, and
//! numbers are made from that; what the generator gives later is mixed in.

use core::cell::Cell;

use embassy_sync::blocking_mutex::{Mutex, raw::CriticalSectionRawMutex};
use esp_hal::{delay::Delay, peripherals as chip, rng::Trng};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

static POOL: Mutex<CriticalSectionRawMutex, Cell<[u8; 32]>> = Mutex::new(Cell::new([0; 32]));

/// Words of noise for the pool: many times what its 256 bits need.
const WORDS: usize = 512;
/// The generator gets new noise slower than the processor can ask for it.
const PAUSE_US: u32 = 4;

/// Before anything asks for random numbers, and before the radio starts.
pub fn fill_pool(generator: chip::RNG<'static>, adc: chip::ADC1<'_>) {
    let mut noise = Trng::new(generator, adc);
    let wait = Delay::new();
    wait.delay_micros(200);
    let mut hash = Sha256::new();
    for _ in 0..WORDS {
        wait.delay_micros(PAUSE_US);
        hash.update(noise.random().to_le_bytes());
    }
    let mut pool: [u8; 32] = hash.finalize().into();
    POOL.lock(|kept| kept.set(pool));
    pool.zeroize();
}

pub fn random(out: &mut [u8]) {
    let rng = chip::RNG::regs();
    for chunk in out.chunks_mut(32) {
        let mut made: [u8; 32] = POOL.lock(|kept| {
            let mut pool = kept.get();
            let mut hash = Sha256::new_with_prefix(b"next");
            hash.update(pool);
            for _ in 0..8 {
                hash.update(rng.data().read().bits().to_le_bytes());
            }
            pool = hash.finalize().into();
            kept.set(pool);
            let made = Sha256::new_with_prefix(b"give").chain_update(pool).finalize().into();
            pool.zeroize();
            made
        });
        chunk.copy_from_slice(&made[..chunk.len()]);
        made.zeroize();
    }
}
