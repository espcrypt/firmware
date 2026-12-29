use core::{
    future::Future,
    sync::atomic::{AtomicU32, Ordering},
    task::{Context, Poll},
};

use sha2::{Digest, Sha256};
use zeroize::Zeroize;

pub const PBKDF2_ROUNDS: u32 = 200_000;
const YIELD_EVERY: u32 = 128;
/// Rounds that were done, for a screen that shows how far it is. Whoever
/// starts the work sets it back.
pub static ROUNDS: AtomicU32 = AtomicU32::new(0);

pub fn note_rounds(count: u32) {
    ROUNDS.store(ROUNDS.load(Ordering::Relaxed) + count, Ordering::Relaxed);
}

pub async fn derive_key_async(pin: &[u8], salt: &[u8; 16]) -> [u8; 32] {
    derive_key_rounds_async(pin, salt, PBKDF2_ROUNDS).await
}

pub async fn derive_key_rounds_async(pin: &[u8], salt: &[u8; 16], rounds: u32) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if pin.len() > key_block.len() {
        key_block[..32].copy_from_slice(&Sha256::digest(pin));
    } else {
        key_block[..pin.len()].copy_from_slice(pin);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }
    let mut inner_base = Sha256::new();
    inner_base.update(ipad);
    let mut outer_base = Sha256::new();
    outer_base.update(opad);

    let mut first = [0u8; 20];
    first[..16].copy_from_slice(salt);
    first[19] = 1;
    let mut u = hmac_from_bases(&inner_base, &outer_base, &first);
    let mut result = u;

    for round in 1..rounds {
        u = hmac_from_bases(&inner_base, &outer_base, &u);
        for i in 0..32 {
            result[i] ^= u[i];
        }
        if round % YIELD_EVERY == 0 {
            note_rounds(YIELD_EVERY);
            YieldOnce(false).await;
        }
    }

    key_block.zeroize();
    ipad.zeroize();
    opad.zeroize();
    first.zeroize();
    u.zeroize();
    result
}

fn hmac_from_bases(inner_base: &Sha256, outer_base: &Sha256, message: &[u8]) -> [u8; 32] {
    let mut inner = inner_base.clone();
    inner.update(message);
    let digest = inner.finalize();
    let mut outer = outer_base.clone();
    outer.update(digest);
    outer.finalize().into()
}

pub(crate) struct YieldOnce(pub(crate) bool);

impl Future for YieldOnce {
    type Output = ();

    fn poll(mut self: core::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.0 {
            Poll::Ready(())
        } else {
            self.0 = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}
