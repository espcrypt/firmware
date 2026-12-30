//! A second passphrase that opens nothing: who types it has the board erase
//! itself. The real one is always tried first, and only the exact code counts.

use alloc::vec::Vec;

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub(crate) const AAD: &[u8] = b"WIPE";
/// What is kept of it starts with this; the code itself follows, sealed with
/// the vault, to compare a new passphrase with.
pub(crate) const MARK: usize = 32;

/// Tells the code by the key that the board makes of what is typed. So it
/// takes just as long as any other wrong passphrase.
pub(crate) fn mark(key: &[u8; 32]) -> [u8; MARK] {
    let mut hash = Sha256::new();
    hash.update(b"espcrypt:wipe code");
    hash.update(key);
    hash.finalize().into()
}

/// Whether a slip of a finger can make the one of the other: the same but for
/// one sign or two that changed places, or typed only in part.
pub fn too_alike(one: &[u8], other: &[u8]) -> bool {
    let signs = |text: &[u8]| -> Zeroizing<Vec<char>> {
        let text = Zeroizing::new(alloc::string::String::from_utf8_lossy(text).into_owned());
        let mut out = Zeroizing::new(Vec::with_capacity(text.len()));
        out.extend(text.chars().flat_map(char::to_lowercase));
        out
    };
    let (one, other) = (signs(one), signs(other));
    if one.starts_with(&other) || other.starts_with(&one) {
        return true;
    }
    let start = one.iter().zip(other.iter()).take_while(|(a, b)| a == b).count();
    let (one, other) = (&one[start..], &other[start..]);
    let end = one.iter().rev().zip(other.iter().rev()).take_while(|(a, b)| a == b).count();
    match (&one[..one.len() - end], &other[..other.len() - end]) {
        ([a, b], [c, d]) => a == d && b == c,
        (one, other) => one.len() < 2 && other.len() < 2,
    }
}
