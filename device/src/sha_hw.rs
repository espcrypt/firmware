const BASE: usize = 0x6003_B000;
const MODE: *mut u32 = BASE as *mut u32;
const START: *mut u32 = (BASE + 0x10) as *mut u32;
const CONTINUE: *mut u32 = (BASE + 0x14) as *mut u32;
const BUSY: *const u32 = (BASE + 0x18) as *const u32;
const HASH: *mut u32 = (BASE + 0x40) as *mut u32;
const MESSAGE: *mut u32 = (BASE + 0x80) as *mut u32;
const SHA256: u32 = 2;
const YIELD_EVERY: u32 = 128;

type State = [u32; 8];

unsafe fn write(target: *mut u32, words: &[u32]) {
    for (i, word) in words.iter().enumerate() {
        unsafe { target.add(i).write_volatile(*word) };
    }
}

unsafe fn compress(trigger: *mut u32) -> State {
    unsafe {
        trigger.write_volatile(1);
        while BUSY.read_volatile() != 0 {}
        core::array::from_fn(|i| HASH.add(i).read_volatile())
    }
}

fn words(bytes: &[u8; 64]) -> [u32; 16] {
    core::array::from_fn(|i| {
        u32::from_ne_bytes([bytes[i * 4], bytes[i * 4 + 1], bytes[i * 4 + 2], bytes[i * 4 + 3]])
    })
}

fn padded(message: &[u8]) -> [u32; 16] {
    let mut block = [0u8; 64];
    block[..message.len()].copy_from_slice(message);
    block[message.len()] = 0x80;
    block[56..].copy_from_slice(&((64 + message.len() as u64) * 8).to_be_bytes());
    words(&block)
}

unsafe fn finish(midstate: &State, block: &[u32]) -> State {
    unsafe {
        write(HASH, midstate);
        write(MESSAGE, block);
        compress(CONTINUE)
    }
}

/// What the last key derivation used, for `status`: 0 none yet, 1 and 2 the
/// SHA accelerator (`Blocks::Tail`, `Blocks::Full`), 3 software.
pub static KDF_MODE: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);

pub fn kdf_name() -> &'static str {
    match KDF_MODE.load(core::sync::atomic::Ordering::Relaxed) {
        0 => "none yet",
        1 | 2 => "hardware",
        _ => "software",
    }
}

/// How the message block is written in every round: `Tail` writes the padding
/// once and counts on the chip keeping it, `Full` writes it every time. The
/// caller compares a short run with software first and takes what is right.
#[derive(Clone, Copy, PartialEq)]
pub enum Blocks {
    Tail,
    Full,
}

pub async fn derive_key(pin: &[u8], salt: &[u8; 16], rounds: u32, blocks: Blocks) -> Option<[u8; 32]> {
    if pin.len() > 64 {
        return None;
    }
    let mut inner_pad = [0x36u8; 64];
    let mut outer_pad = [0x5cu8; 64];
    for (i, byte) in pin.iter().enumerate() {
        inner_pad[i] ^= byte;
        outer_pad[i] ^= byte;
    }
    let mut first = [0u8; 20];
    first[..16].copy_from_slice(salt);
    first[19] = 1;

    let (mut inner, mut outer, mut u) = unsafe {
        MODE.write_volatile(SHA256);
        write(MESSAGE, &words(&inner_pad));
        let inner = compress(START);
        write(MESSAGE, &words(&outer_pad));
        let outer = compress(START);
        let digest = finish(&inner, &padded(&first));
        let mut block = padded(&[0u8; 32]);
        block[..8].copy_from_slice(&digest);
        let u = finish(&outer, &block);
        (inner, outer, u)
    };
    let mut result = u;
    let mut block = padded(&[0u8; 32]);

    let mut done = 1;
    while done < rounds {
        let chunk = YIELD_EVERY.min(rounds - done);
        unsafe {
            MODE.write_volatile(SHA256);
            write(MESSAGE, &block);
            for _ in 0..chunk {
                if blocks == Blocks::Full {
                    write(MESSAGE.add(8), &block[8..]);
                }
                let digest = finish(&inner, &u);
                if blocks == Blocks::Full {
                    write(MESSAGE.add(8), &block[8..]);
                }
                u = finish(&outer, &digest);
                for (total, word) in result.iter_mut().zip(u) {
                    *total ^= word;
                }
            }
        }
        done += chunk;
        embassy_futures::yield_now().await;
    }

    let mut key = [0u8; 32];
    for (bytes, word) in key.chunks_exact_mut(4).zip(result) {
        bytes.copy_from_slice(&word.to_ne_bytes());
    }
    use zeroize::Zeroize;
    inner_pad.zeroize();
    outer_pad.zeroize();
    inner.zeroize();
    outer.zeroize();
    u.zeroize();
    result.zeroize();
    block.zeroize();
    unsafe {
        write(MESSAGE, &[0u32; 16]);
        write(HASH, &[0u32; 8]);
    }
    Some(key)
}
