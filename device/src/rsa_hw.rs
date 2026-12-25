//! RSA keys with the chip's RSA accelerator: prime search (Miller-Rabin with
//! hardware modular exponentiation) and signing (CRT, both halves in
//! hardware). Every key and every signature is checked in software before it
//! is used, so a fault in the accelerator gives an error, never a bad key.

use alloc::vec::Vec;
use esp_hal::{
    Blocking,
    peripherals::RSA,
    rsa::{Rsa, RsaModularExponentiation, RsaMode, operand_sizes::{Op512, Op1024, Op1536, Op2048}},
};
use rsa::{
    BigUint, RsaPrivateKey, RsaPublicKey,
    traits::{PrivateKeyParts, PublicKeyParts},
};
use zeroize::Zeroize;

static ACCELERATOR: spin::Mutex<Option<Rsa<'static, Blocking>>> = spin::Mutex::new(None);

/// Takes the accelerator at start.
pub fn install(peripheral: RSA<'static>) {
    let mut rsa = Rsa::new(peripheral);
    while rsa.ready().is_err() {}
    *ACCELERATOR.lock() = Some(rsa);
}

/// Key sizes this firmware makes.
pub const GENERATE_BITS: [usize; 3] = [2048, 3072, 4096];
const PUBLIC_EXPONENT: u32 = 65_537;
/// Miller-Rabin rounds with random bases, more than FIPS 186-5 asks for
/// primes of these sizes.
const ROUNDS: usize = 12;

fn to_words<const N: usize>(value: &BigUint) -> Option<[u32; N]> {
    let bytes = value.to_bytes_le();
    if bytes.len() > N * 4 {
        return None;
    }
    let mut words = [0u32; N];
    for (index, byte) in bytes.iter().enumerate() {
        words[index / 4] |= u32::from(*byte) << ((index % 4) * 8);
    }
    Some(words)
}

fn from_words(words: &[u32]) -> BigUint {
    let mut bytes = Vec::with_capacity(words.len() * 4);
    for word in words {
        bytes.extend_from_slice(&word.to_le_bytes());
    }
    let value = BigUint::from_bytes_le(&bytes);
    bytes.zeroize();
    value
}

/// -(m^-1) mod 2^32 for odd m.
fn m_prime(modulus: &BigUint) -> u32 {
    let low = modulus.to_bytes_le();
    let m0 = u32::from_le_bytes([low[0], *low.get(1).unwrap_or(&0), *low.get(2).unwrap_or(&0), *low.get(3).unwrap_or(&0)]);
    let mut inverse: u32 = 1;
    for _ in 0..5 {
        inverse = inverse.wrapping_mul(2u32.wrapping_sub(m0.wrapping_mul(inverse)));
    }
    inverse.wrapping_neg()
}

fn modexp_sized<T, const N: usize>(rsa: &mut Rsa<'static, Blocking>, base: &BigUint, exponent: &BigUint, modulus: &BigUint) -> Option<BigUint>
where
    T: RsaMode<InputType = [u32; N]>,
{
    let mut exponent_words = to_words::<N>(exponent)?;
    let modulus_words = to_words::<N>(modulus)?;
    let mut base_words = to_words::<N>(&(base % modulus))?;
    let r = (BigUint::from(1u32) << (N * 32 * 2)) % modulus;
    let r_words = to_words::<N>(&r)?;
    let mut out = [0u32; N];
    {
        let mut operation = RsaModularExponentiation::<T, Blocking>::new(rsa, &exponent_words, &modulus_words, m_prime(modulus));
        operation.start_exponentiation(&base_words, &r_words);
        operation.read_results(&mut out);
    }
    let result = from_words(&out);
    exponent_words.zeroize();
    base_words.zeroize();
    out.zeroize();
    Some(result)
}

/// base^exponent mod modulus in hardware; modulus odd, at most 2048 bits.
fn modexp(base: &BigUint, exponent: &BigUint, modulus: &BigUint) -> Option<BigUint> {
    if modulus.bits() < 2 || modulus.to_bytes_le()[0] & 1 == 0 {
        return None;
    }
    let mut guard = ACCELERATOR.try_lock()?;
    let rsa = guard.as_mut()?;
    match modulus.bits() {
        0..=512 => modexp_sized::<Op512, 16>(rsa, base, exponent, modulus),
        513..=1024 => modexp_sized::<Op1024, 32>(rsa, base, exponent, modulus),
        1025..=1536 => modexp_sized::<Op1536, 48>(rsa, base, exponent, modulus),
        1537..=2048 => modexp_sized::<Op2048, 64>(rsa, base, exponent, modulus),
        _ => None,
    }
}

fn small_primes() -> Vec<u32> {
    const LIMIT: usize = 4096;
    let mut composite = alloc::vec![false; LIMIT];
    let mut primes = Vec::new();
    for n in 3..LIMIT {
        if !composite[n] {
            primes.push(n as u32);
            let mut multiple = n * n;
            while multiple < LIMIT {
                composite[multiple] = true;
                multiple += n;
            }
        }
        // even numbers are never candidates
    }
    primes.retain(|p| p % 2 == 1);
    primes
}

fn residue(value: &BigUint, divisor: u32) -> u32 {
    let rest = value % BigUint::from(divisor);
    let bytes = rest.to_bytes_le();
    let mut out = 0u32;
    for (index, byte) in bytes.iter().take(4).enumerate() {
        out |= u32::from(*byte) << (index * 8);
    }
    out
}

/// Random value in [2, n - 2].
fn random_base(n: &BigUint, random: &mut dyn FnMut(&mut [u8])) -> BigUint {
    let mut bytes = alloc::vec![0u8; (n.bits() + 7) / 8 + 8];
    random(&mut bytes);
    let value = BigUint::from_bytes_le(&bytes) % (n - BigUint::from(3u32)) + BigUint::from(2u32);
    bytes.zeroize();
    value
}

async fn probably_prime(n: &BigUint, random: &mut dyn FnMut(&mut [u8])) -> Option<bool> {
    let one = BigUint::from(1u32);
    let minus_one = n - &one;
    let mut d = minus_one.clone();
    let mut s = 0usize;
    while d.to_bytes_le()[0] & 1 == 0 {
        d >>= 1;
        s += 1;
    }
    'rounds: for _ in 0..ROUNDS {
        let a = random_base(n, random);
        let mut x = modexp(&a, &d, n)?;
        embassy_futures::yield_now().await;
        if x == one || x == minus_one {
            continue;
        }
        for _ in 1..s {
            x = (&x * &x) % n;
            if x == minus_one {
                continue 'rounds;
            }
            if x == one {
                return Some(false);
            }
        }
        return Some(false);
    }
    Some(true)
}

/// A random prime of exactly `bits` bits with its top two bits set (so two of
/// them make a modulus of exactly twice the size) and p - 1 coprime to e.
async fn random_prime(bits: usize, sieve: &[u32], random: &mut dyn FnMut(&mut [u8])) -> Option<BigUint> {
    let mut bytes = alloc::vec![0u8; bits / 8];
    loop {
        random(&mut bytes);
        let last = bytes.len() - 1;
        bytes[last] |= 0xc0;
        bytes[0] |= 1;
        let start = BigUint::from_bytes_le(&bytes);
        let residues: Vec<u32> = sieve.iter().map(|p| residue(&start, *p)).collect();
        let mut delta: u32 = 0;
        while delta < 1 << 20 {
            let passes = sieve.iter().zip(&residues).all(|(p, r)| (r + delta) % p != 0);
            if passes {
                let candidate = &start + BigUint::from(delta);
                if candidate.bits() != bits {
                    break;
                }
                if residue(&candidate, PUBLIC_EXPONENT) != 1 && probably_prime(&candidate, random).await? {
                    bytes.zeroize();
                    return Some(candidate);
                }
            }
            delta += 2;
            if delta % 512 == 0 {
                embassy_futures::yield_now().await;
            }
        }
    }
}

/// A new key of `bits` bits, made with the accelerator.
pub async fn generate(bits: usize, random: &mut dyn FnMut(&mut [u8])) -> Result<RsaPrivateKey, &'static str> {
    if !GENERATE_BITS.contains(&bits) {
        return Err("key size must be 2048, 3072 or 4096 bits");
    }
    let sieve = small_primes();
    let half = bits / 2;
    for _ in 0..4 {
        let p = random_prime(half, &sieve, random).await.ok_or("the RSA accelerator is busy")?;
        let q = random_prime(half, &sieve, random).await.ok_or("the RSA accelerator is busy")?;
        // |p - q| must not be small (FIPS 186-5 A.1.3).
        let distance = if p > q { &p - &q } else { &q - &p };
        if distance.bits() + 100 <= half {
            continue;
        }
        let key = RsaPrivateKey::from_p_q(p, q, BigUint::from(PUBLIC_EXPONENT)).map_err(|_| "could not make the key")?;
        if key.n().bits() != bits || key.validate().is_err() {
            continue;
        }
        self_check(&key)?;
        return Ok(key);
    }
    Err("could not make the key")
}

/// Signs and verifies a fixed digest: catches a key or accelerator that is wrong.
pub fn self_check(key: &RsaPrivateKey) -> Result<(), &'static str> {
    let digest = [0x5au8; 32];
    let signature = sign(key, &digest)?;
    verify(&key.to_public_key(), &digest, &signature)
}

fn digest_info(digest: &[u8]) -> Option<&'static [u8]> {
    Some(match digest.len() {
        32 => &[0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20],
        48 => &[0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30],
        64 => &[0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40],
        _ => return None,
    })
}

/// EMSA-PKCS1-v1_5 encoding of a SHA-256/384/512 digest for a modulus of `k` bytes.
fn encode(digest: &[u8], k: usize) -> Option<Vec<u8>> {
    let prefix = digest_info(digest)?;
    let t_len = prefix.len() + digest.len();
    if k < t_len + 11 {
        return None;
    }
    let mut em = alloc::vec![0xffu8; k];
    em[0] = 0;
    em[1] = 1;
    em[k - t_len - 1] = 0;
    em[k - t_len..k - digest.len()].copy_from_slice(prefix);
    em[k - digest.len()..].copy_from_slice(digest);
    Some(em)
}

/// EMSA-PSS encoding (RFC 8017, 9.1.1) of a SHA-256 digest with a salt of 32
/// bytes, for a modulus of `k` bytes whose highest bit is set.
fn encode_pss(digest: &[u8], salt: &[u8; 32], k: usize) -> Option<Vec<u8>> {
    use sha2::{Digest, Sha256};
    if digest.len() != 32 || k < 66 {
        return None;
    }
    let hash = Sha256::new().chain_update([0u8; 8]).chain_update(digest).chain_update(salt).finalize();
    let masked = k - 33;
    let mut em = alloc::vec![0u8; k];
    em[masked - 33] = 1;
    em[masked - 32..masked].copy_from_slice(salt);
    for (counter, part) in em[..masked].chunks_mut(32).enumerate() {
        let mask = Sha256::new().chain_update(hash).chain_update((counter as u32).to_be_bytes()).finalize();
        for (byte, mask) in part.iter_mut().zip(mask) {
            *byte ^= mask;
        }
    }
    em[0] &= 0x7f;
    em[masked..k - 1].copy_from_slice(&hash);
    em[k - 1] = 0xbc;
    Some(em)
}

/// RSA-PSS signature of a SHA-256 digest, as secure boot of the ESP32 wants it.
pub fn sign_pss(key: &RsaPrivateKey, digest: &[u8], salt: &[u8; 32]) -> Result<Vec<u8>, &'static str> {
    if key.n().bits() != key.size() * 8 {
        return Err("signing failed");
    }
    sign_encoded(key, &encode_pss(digest, salt, key.size()).ok_or("expected a SHA-256 digest")?)
}

/// PKCS#1 v1.5 signature of a SHA-256, SHA-384 or SHA-512 digest. The two
/// CRT halves run in hardware; the result is checked with the public key.
pub fn sign(key: &RsaPrivateKey, digest: &[u8]) -> Result<Vec<u8>, &'static str> {
    sign_encoded(key, &encode(digest, key.size()).ok_or("expected a SHA-256, SHA-384 or SHA-512 digest")?)
}

fn sign_encoded(key: &RsaPrivateKey, em: &[u8]) -> Result<Vec<u8>, &'static str> {
    let k = key.size();
    let primes = key.primes();
    if primes.len() != 2 {
        return Err("only keys with two primes are supported");
    }
    let (p, q) = (&primes[0], &primes[1]);
    let (Some(dp), Some(dq), Some(qinv)) = (key.dp(), key.dq(), key.crt_coefficient()) else {
        return Err("the key is incomplete");
    };
    let m = BigUint::from_bytes_be(em);
    let mut m1 = modexp(&(&m % p), dp, p).ok_or("the RSA accelerator is busy")?;
    let mut m2 = modexp(&(&m % q), dq, q).ok_or("the RSA accelerator is busy")?;
    let mut h = (&qinv * ((&m1 + p) - (&m2 % p))) % p;
    let s = &m2 + &h * q;
    m1.zeroize();
    m2.zeroize();
    h.zeroize();
    let mut out = s.to_bytes_be();
    while out.len() < k {
        out.insert(0, 0);
    }
    // A signature that does not verify must never leave: a faulty CRT result
    // would give the factors of the key away.
    if verify_encoded(&key.to_public_key(), em, &out).is_err() {
        out.zeroize();
        return Err("signing failed");
    }
    Ok(out)
}

pub fn verify(key: &RsaPublicKey, digest: &[u8], signature: &[u8]) -> Result<(), &'static str> {
    verify_encoded(key, &encode(digest, key.size()).ok_or("bad digest")?, signature)
}

fn verify_encoded(key: &RsaPublicKey, em: &[u8], signature: &[u8]) -> Result<(), &'static str> {
    let k = key.size();
    if signature.len() != k {
        return Err("signing failed");
    }
    let s = BigUint::from_bytes_be(signature);
    if &s >= key.n() {
        return Err("signing failed");
    }
    let back = s.modpow(key.e(), key.n());
    let mut bytes = back.to_bytes_be();
    while bytes.len() < k {
        bytes.insert(0, 0);
    }
    if bytes == em { Ok(()) } else { Err("signing failed") }
}
