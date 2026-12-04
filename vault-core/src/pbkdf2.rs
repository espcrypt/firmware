use core::{
    future::Future,
    task::{Context, Poll},
};

use sha2::{Digest, Sha256};
use zeroize::Zeroize;

pub const PBKDF2_ROUNDS: u32 = 200_000;
const YIELD_EVERY: u32 = 128;

pub async fn derive_key_async(pin: &[u8], salt: &[u8; 16]) -> [u8; 32] {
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

    for round in 1..PBKDF2_ROUNDS {
        u = hmac_from_bases(&inner_base, &outer_base, &u);
        for i in 0..32 {
            result[i] ^= u[i];
        }
        if round % YIELD_EVERY == 0 {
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

struct YieldOnce(bool);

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

#[cfg(test)]
mod tests {
    // The manager opens backup files itself with standard PBKDF2-HMAC-SHA256;
    // this key comes from Go's golang.org/x/crypto/pbkdf2 for the same input.
    #[test]
    fn matches_standard_pbkdf2() {
        let salt: [u8; 16] = core::array::from_fn(|i| i as u8);
        let key = futures_lite_block_on(super::derive_key_async(b"test passphrase", &salt));
        let hex: alloc::string::String = key.iter().map(|b| alloc::format!("{b:02x}")).collect();
        assert_eq!(hex, "bae97e867c05e3fe1575c10713e7bc1bbcd4bb1cbd0db4cf025993e0cdb5b50a");
    }

    fn futures_lite_block_on<F: core::future::Future>(f: F) -> F::Output {
        use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
        fn noop(_: *const ()) {}
        fn clone(p: *const ()) -> RawWaker { RawWaker::new(p, &VTABLE) }
        static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
        let waker = unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VTABLE)) };
        let mut cx = Context::from_waker(&waker);
        let mut f = core::pin::pin!(f);
        loop {
            if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
                return v;
            }
        }
    }
}
