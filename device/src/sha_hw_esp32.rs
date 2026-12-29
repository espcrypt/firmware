//! PBKDF2 with the SHA accelerator of the ESP32. It cannot go on from a state
//! that was kept, so every round starts from the passphrase; that is still
//! many times faster than software.

use zeroize::Zeroize;

const BASE: usize = 0x3FF0_3000;
const TEXT: *mut u32 = BASE as *mut u32;
const START: *mut u32 = (BASE + 0x90) as *mut u32;
const CONTINUE: *mut u32 = (BASE + 0x94) as *mut u32;
/// Puts the hash in `TEXT`.
const LOAD: *mut u32 = (BASE + 0x98) as *mut u32;
const BUSY: *const u32 = (BASE + 0x9C) as *const u32;
const YIELD_EVERY: u32 = 128;

type State = [u32; 8];

/// What the last key derivation used, for `status`: 0 none yet, 1 the
/// accelerator, 3 software.
pub static KDF_MODE: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);

pub fn kdf_name() -> &'static str {
    match KDF_MODE.load(core::sync::atomic::Ordering::Relaxed) {
        0 => "none yet",
        1 => "hardware",
        _ => "software",
    }
}

fn put(at: usize, words: &[u32]) {
    for (i, word) in words.iter().enumerate() {
        unsafe { TEXT.add(at + i).write_volatile(*word) };
    }
}

fn run(order: *mut u32) {
    unsafe {
        order.write_volatile(1);
        while BUSY.read_volatile() != 0 {}
    }
}

/// The hash of a block and of a message of `rest`, which is `end` long.
fn hash(first: &[u32; 16], rest: &[u32], end: &[u32]) -> State {
    put(0, first);
    run(START);
    put(0, rest);
    put(rest.len(), end);
    run(CONTINUE);
    run(LOAD);
    core::array::from_fn(|i| unsafe { TEXT.add(i).read_volatile() })
}

pub async fn derive_key(pin: &[u8], salt: &[u8; 16], rounds: u32) -> Option<[u8; 32]> {
    if pin.len() > 64 {
        return None;
    }
    let word = |bytes: &[u8]| u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let mut padded = [0u8; 64];
    padded[..pin.len()].copy_from_slice(pin);
    let [mut inner, mut outer] =
        [0x3636_3636, 0x5c5c_5c5c].map(|mask| core::array::from_fn::<u32, 16, _>(|i| word(&padded[i * 4..]) ^ mask));
    padded.zeroize();
    // What comes after a hash: the end mark, and the length in bits.
    const AFTER: State = [0x8000_0000, 0, 0, 0, 0, 0, 0, (64 + 32) * 8];
    let first: [u32; 5] = core::array::from_fn(|i| if i < 4 { word(&salt[i * 4..]) } else { 1 });
    let mut last = [0; 11];
    (last[0], last[10]) = (0x8000_0000, (64 + 20) * 8);
    let mut u = hash(&outer, &hash(&inner, &first, &last), &AFTER);
    let mut result = u;
    let mut done = 1;
    while done < rounds {
        let chunk = YIELD_EVERY.min(rounds - done);
        for _ in 0..chunk {
            u = hash(&outer, &hash(&inner, &u, &AFTER), &AFTER);
            for (total, word) in result.iter_mut().zip(u) {
                *total ^= word;
            }
        }
        done += chunk;
        espcrypt_vault_core::note_rounds(chunk);
        embassy_futures::yield_now().await;
    }
    let mut key = [0u8; 32];
    for (bytes, word) in key.chunks_exact_mut(4).zip(result) {
        bytes.copy_from_slice(&word.to_be_bytes());
    }
    inner.zeroize();
    outer.zeroize();
    u.zeroize();
    result.zeroize();
    put(0, &[0; 32]);
    run(START);
    Some(key)
}
