use alloc::vec::Vec;

use aes::{
    Aes256,
    cipher::{BlockDecrypt, BlockEncrypt, KeyInit, generic_array::GenericArray},
};
use hmac::{Hmac, Mac};
use p256::{
    PublicKey, SecretKey,
    ecdh::diffie_hellman,
    ecdsa::{Signature, SigningKey, signature::hazmat::PrehashSigner},
    elliptic_curve::sec1::ToEncodedPoint,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

type HmacSha256 = Hmac<Sha256>;

pub fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac =
        <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC-SHA256 accepts any key length");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

pub fn private_from_seed(seed: &[u8; 32]) -> Option<[u8; 32]> {
    let mut candidate = *seed;
    for attempt in 0..16 {
        if let Ok(secret) = SecretKey::from_slice(&candidate) {
            let bytes = secret.to_bytes();
            let result = bytes.as_slice().try_into().ok();
            candidate.zeroize();
            return result;
        }
        if attempt != 15 {
            candidate = Sha256::digest(candidate).into();
        }
    }
    candidate.zeroize();
    None
}

pub fn public_from_private(private: &[u8; 32]) -> Option<[u8; 64]> {
    let secret = SecretKey::from_slice(private).ok()?;
    let encoded = secret.public_key().to_encoded_point(false);
    let bytes = encoded.as_bytes();
    if bytes.len() != 65 || bytes[0] != 4 {
        return None;
    }
    Some(bytes[1..].try_into().ok()?)
}

pub fn ecdh(private: &[u8; 32], peer_public: &[u8; 64]) -> Option<[u8; 32]> {
    let secret = SecretKey::from_slice(private).ok()?;
    let mut point = [0u8; 65];
    point[0] = 4;
    point[1..].copy_from_slice(peer_public);
    let peer = PublicKey::from_sec1_bytes(&point).ok()?;
    point.zeroize();
    let shared = diffie_hellman(secret.to_nonzero_scalar(), peer.as_affine());
    shared.raw_secret_bytes().as_slice().try_into().ok()
}

pub fn sign_digest_der(private: &[u8; 32], digest: &[u8; 32]) -> Option<Vec<u8>> {
    let key = SigningKey::from_slice(private).ok()?;
    let signature: Signature = key.sign_prehash(digest).ok()?;
    Some(signature.to_der().as_bytes().to_vec())
}

pub fn aes256_cbc(encrypt: bool, key: &[u8; 32], input: &[u8]) -> Option<Vec<u8>> {
    if input.len() % 16 != 0 {
        return None;
    }
    let cipher = Aes256::new_from_slice(key).ok()?;
    let mut output = input.to_vec();
    let mut iv = [0u8; 16];
    for chunk in output.chunks_exact_mut(16) {
        let mut block = GenericArray::clone_from_slice(chunk);
        if encrypt {
            for index in 0..16 {
                block[index] ^= iv[index];
            }
            cipher.encrypt_block(&mut block);
            iv.copy_from_slice(&block);
        } else {
            let ciphertext: [u8; 16] = block.as_slice().try_into().ok()?;
            cipher.decrypt_block(&mut block);
            for index in 0..16 {
                block[index] ^= iv[index];
            }
            iv = ciphertext;
        }
        chunk.copy_from_slice(&block);
        block.as_mut_slice().fill(0);
    }
    iv.zeroize();
    Some(output)
}
