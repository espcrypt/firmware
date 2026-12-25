//! Files from one espvault to another. The board has one secret for this that
//! never leaves it. For every time that something is received it makes another
//! key pair from that secret and a random id, and only then gives out the
//! public half. The sender makes a new pair and capsule for every file.
//!
//! The pair is two in one: X25519, and ML-KEM-1024 (FIPS 203), which a quantum
//! computer cannot break either. Whoever wants the key of a file has to break
//! both.

use alloc::{boxed::Box, vec::Vec};
use fips203::{
    ml_kem_1024::{CipherText, DecapsKey, KG},
    traits::{Decaps, KeyGen, SerDes},
};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

pub const ID_BYTES: usize = 16;
/// An X25519 key and then what goes with ML-KEM-1024: the public key of the
/// receiver, or the capsule of the sender. Both are as long.
pub const PUBLIC_BYTES: usize = 32 + 1568;

// ML-KEM takes much of the stack. Every step of it stands on its own, and the
// keys wait on the heap in between.

fn seed(secret: &[u8; 32], id: &[u8; ID_BYTES]) -> Zeroizing<[u8; 96]> {
    let mut own = Zeroizing::new([0u8; 96]);
    // 96 bytes is never too long for HKDF.
    let _ = Hkdf::<Sha256>::new(Some(id), secret).expand(b"espcrypt send v2|pair", own.as_mut());
    own
}

fn half(own: &[u8; 96], at: usize) -> [u8; 32] {
    let mut part = [0u8; 32];
    part.copy_from_slice(&own[at..at + 32]);
    part
}

fn classic(own: &[u8; 96]) -> StaticSecret {
    let mut part = half(own, 0);
    let key = StaticSecret::from(part);
    part.zeroize();
    key
}

/// Adds the public half to `public` and gives the other one.
#[inline(never)]
fn kem_pair(own: &[u8; 96], public: &mut Vec<u8>) -> Box<DecapsKey> {
    let (encaps, decaps) = KG::keygen_from_seed(half(own, 32), half(own, 64));
    public.extend_from_slice(&encaps.into_bytes());
    Box::new(decaps)
}

#[inline(never)]
fn kem_open(key: &DecapsKey, capsule: &[u8]) -> Option<Zeroizing<[u8; 32]>> {
    let capsule = CipherText::try_from_bytes(capsule.try_into().ok()?).ok()?;
    Some(Zeroizing::new(key.try_decaps(&capsule).ok()?.into_bytes()))
}

fn pair(secret: &[u8; 32], id: &[u8; ID_BYTES]) -> (StaticSecret, Box<DecapsKey>, Vec<u8>) {
    let own = seed(secret, id);
    let first = classic(&own);
    let mut public = Vec::with_capacity(PUBLIC_BYTES);
    public.extend_from_slice(PublicKey::from(&first).as_bytes());
    let second = kem_pair(&own, &mut public);
    (first, second, public)
}

/// The public key for the sender, who needs nothing else.
#[inline(never)]
pub fn public_key(secret: &[u8; 32], id: &[u8; ID_BYTES]) -> Vec<u8> {
    pair(secret, id).2
}

/// The key of a file, from what the sender put in it. `None` when that is not
/// of this length, or has a public key that gives the same result for everyone.
#[inline(never)]
pub fn file_key(secret: &[u8; 32], id: &[u8; ID_BYTES], sender: &[u8]) -> Option<[u8; 32]> {
    if sender.len() != PUBLIC_BYTES {
        return None;
    }
    let mut theirs = [0u8; 32];
    theirs.copy_from_slice(&sender[..32]);
    let (first, second, public) = pair(secret, id);
    let shared = first.diffie_hellman(&PublicKey::from(theirs));
    if !shared.was_contributory() {
        return None;
    }
    let opened = kem_open(&second, &sender[32..])?;
    let mut both = Zeroizing::new([0u8; 64]);
    both[..32].copy_from_slice(shared.as_bytes());
    both[32..].copy_from_slice(opened.as_ref());
    let salt = Sha256::new().chain_update(id).chain_update(sender).chain_update(&public).finalize();
    let mut key = [0u8; 32];
    Hkdf::<Sha256>::new(Some(&salt), both.as_ref()).expand(b"espcrypt send v2|file", &mut key).ok()?;
    Some(key)
}
