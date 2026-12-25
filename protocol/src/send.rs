//! Files from one espvault to another. The board has one secret for this that
//! never leaves it. For every time that something is received it makes another
//! key pair from that secret and a random id, and only then gives out the
//! public half. The sender makes a key pair of its own for every file.

use hkdf::Hkdf;
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

pub const ID_BYTES: usize = 16;

fn pair(secret: &[u8; 32], id: &[u8; ID_BYTES]) -> StaticSecret {
    let mut own = [0u8; 32];
    // 32 bytes is never too long for HKDF.
    let _ = Hkdf::<Sha256>::new(Some(id), secret).expand(b"espcrypt send v1|pair", &mut own);
    let pair = StaticSecret::from(own);
    own.zeroize();
    pair
}

/// The public key for the sender, who needs nothing else.
pub fn public_key(secret: &[u8; 32], id: &[u8; ID_BYTES]) -> [u8; 32] {
    PublicKey::from(&pair(secret, id)).to_bytes()
}

/// The key of a file, from the public key that is in it. `None` for a public
/// key that gives the same result for everyone.
pub fn file_key(secret: &[u8; 32], id: &[u8; ID_BYTES], sender: &[u8; 32]) -> Option<[u8; 32]> {
    let pair = pair(secret, id);
    let shared = pair.diffie_hellman(&PublicKey::from(*sender));
    if !shared.was_contributory() {
        return None;
    }
    let mut both = [0u8; 64];
    both[..32].copy_from_slice(sender);
    both[32..].copy_from_slice(PublicKey::from(&pair).as_bytes());
    let mut key = [0u8; 32];
    Hkdf::<Sha256>::new(Some(&both), shared.as_bytes()).expand(b"espcrypt send v1|file", &mut key).ok()?;
    Some(key)
}
