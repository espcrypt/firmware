//! The secure boot v2 signature sector after an image.

use rsa::{
    BigUint, RsaPublicKey,
    pss::{Signature as RsaPssSignature, VerifyingKey as RsaPssVerifyingKey},
    signature::hazmat::PrehashVerifier,
};
use sha2::{Digest, Sha256};

const BLOCK: usize = 1216;
/// SHA-256 of the modulus of the release key.
pub const RELEASE_KEY: [u8; 32] = [
    0xf7, 0xe7, 0x30, 0x5c, 0x8a, 0x6c, 0x18, 0x3a, 0x6c, 0x96, 0x4d, 0xcb, 0xf1, 0x9d, 0xe7, 0x09,
    0x21, 0x2f, 0xa0, 0x2e, 0x5b, 0x38, 0xbb, 0x04, 0x55, 0x89, 0x83, 0xba, 0xa0, 0x1f, 0x4e, 0x56,
];

pub fn check(sector: &[u8], image_digest: &[u8; 32]) -> Result<(), &'static str> {
    check_by(sector, image_digest, &RELEASE_KEY)
}

/// Checks a secure boot v2 signature sector (up to three 1216-byte blocks)
/// against the SHA-256 of the image before it: a block with a valid CRC,
/// this digest, the release signing key and a valid RSA-PSS signature.
pub fn check_by(sector: &[u8], image_digest: &[u8; 32], key: &[u8; 32]) -> Result<(), &'static str> {
    let mut found_block = false;
    let mut found_digest = false;
    let mut found_key = false;
    for block in sector.chunks_exact(BLOCK) {
        if block[0] != 0xe7 || block[1] != 0x02 {
            continue;
        }
        found_block = true;
        if u32::from_le_bytes(block[1196..1200].try_into().unwrap())
            != crate::crc32(0, &block[..1196])
            || block[4..36] != image_digest[..]
        {
            continue;
        }
        found_digest = true;

        let mut modulus = [0u8; 384];
        for (dst, src) in modulus.iter_mut().zip(block[36..420].iter().rev()) {
            *dst = *src;
        }
        if Sha256::digest(modulus).as_slice() != key {
            continue;
        }
        found_key = true;
        let exponent = u32::from_le_bytes(block[420..424].try_into().unwrap());
        let exponent = BigUint::from(exponent);
        let public_key = match RsaPublicKey::new(BigUint::from_bytes_be(&modulus), exponent) {
            Ok(key) => key,
            Err(_) => continue,
        };
        let mut signature_bytes = [0u8; 384];
        for (dst, src) in signature_bytes
            .iter_mut()
            .zip(block[812..1196].iter().rev())
        {
            *dst = *src;
        }
        let Ok(signature) = RsaPssSignature::try_from(signature_bytes.as_slice()) else {
            continue;
        };
        let verifier = RsaPssVerifyingKey::<Sha256>::new_with_salt_len(public_key, 32);
        if verifier.verify_prehash(&image_digest[..], &signature).is_ok() {
            return Ok(());
        }
    }
    Err(if !found_block {
        "firmware image has no RSA-3072 signature block"
    } else if !found_digest {
        "firmware image digest or signature-block CRC is invalid"
    } else if !found_key {
        "firmware image is signed with an unknown key"
    } else {
        "firmware RSA-PSS signature is invalid"
    })
}
