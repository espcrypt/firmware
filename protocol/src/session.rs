use alloc::{string::String, vec::Vec};

use aes_gcm::{
    Aes256Gcm, Nonce, Tag,
    aead::{AeadInPlace, KeyInit},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

const SESSION_VERSION: u8 = 1;
const TAG_BYTES: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionError {
    BadJson,
    BadHello,
    UnknownClient,
    KeyExchange,
    BadFin,
    NotReady,
    BadFrame,
    Authentication,
    Crypto,
    Encode,
    /// Too little of it for this answer; the session goes on.
    Memory,
}

#[derive(Deserialize)]
struct HandshakeInput<'a> {
    #[serde(borrow)]
    hs: Option<&'a str>,
    v: Option<u8>,
    #[serde(borrow)]
    kid: Option<&'a str>,
    #[serde(borrow)]
    epk: Option<&'a str>,
    #[serde(borrow)]
    n: Option<&'a str>,
    #[serde(borrow)]
    mac: Option<&'a str>,
}

#[derive(Deserialize)]
struct EncryptedInput<'a> {
    #[serde(borrow)]
    e: Option<&'a str>,
}

#[derive(Serialize)]
struct HelloReply<'a> {
    hs: &'static str,
    epk: String,
    n: String,
    id: &'a str,
    mac: String,
}

#[derive(Serialize)]
struct HsReply {
    hs: &'static str,
}

#[derive(Serialize)]
struct ErrorReply {
    hs: &'static str,
    error: &'static str,
}

pub struct VaultSession {
    recv: Aes256Gcm,
    send: Aes256Gcm,
    transcript: [u8; 32],
    confirm_key: [u8; 32],
    recv_seq: u64,
    send_seq: u64,
    ready: bool,
    dead: bool,
}

impl VaultSession {
    pub fn client_id(line: &[u8]) -> Result<[u8; 8], SessionError> {
        let hello: HandshakeInput<'_> =
            serde_json::from_slice(line).map_err(|_| SessionError::BadJson)?;
        if hello.hs != Some("hello") || hello.v != Some(SESSION_VERSION) {
            return Err(SessionError::BadHello);
        }
        decode_hex8(hello.kid.ok_or(SessionError::BadHello)?)
    }

    pub fn accept_hello(
        line: &[u8],
        pair_key: &[u8; 32],
        device_id: &str,
        ephemeral_secret: [u8; 32],
        device_nonce: [u8; 16],
    ) -> Result<(Self, Vec<u8>), SessionError> {
        let hello: HandshakeInput<'_> =
            serde_json::from_slice(line).map_err(|_| SessionError::BadJson)?;
        if hello.hs != Some("hello") || hello.v != Some(SESSION_VERSION) {
            return Err(SessionError::BadHello);
        }
        let kid = decode_hex8(hello.kid.ok_or(SessionError::BadHello)?)?;
        let client_public = decode_b64::<32>(hello.epk.ok_or(SessionError::BadHello)?)?;
        let client_nonce = decode_b64::<16>(hello.n.ok_or(SessionError::BadHello)?)?;

        let secret = StaticSecret::from(ephemeral_secret);
        let server_public = PublicKey::from(&secret).to_bytes();
        let shared = secret
            .diffie_hellman(&PublicKey::from(client_public))
            .to_bytes();
        if shared.iter().all(|b| *b == 0) {
            return Err(SessionError::KeyExchange);
        }

        let mut transcript_hash = Sha256::new();
        transcript_hash.update(b"VS1");
        for part in [
            &kid[..],
            &client_public[..],
            &client_nonce[..],
            &server_public[..],
            &device_nonce[..],
            device_id.as_bytes(),
        ] {
            let len = u16::try_from(part.len()).map_err(|_| SessionError::BadHello)?;
            transcript_hash.update(len.to_be_bytes());
            transcript_hash.update(part);
        }
        let transcript: [u8; 32] = transcript_hash.finalize().into();

        let hkdf = Hkdf::<Sha256>::new(Some(pair_key), &shared);
        let mut info = [0u8; 40];
        info[..8].copy_from_slice(b"VS1 keys");
        info[8..].copy_from_slice(&transcript);
        let mut okm = [0u8; 96];
        hkdf.expand(&info, &mut okm)
            .map_err(|_| SessionError::Crypto)?;
        let recv = Aes256Gcm::new_from_slice(&okm[..32]).map_err(|_| SessionError::Crypto)?;
        let send = Aes256Gcm::new_from_slice(&okm[32..64]).map_err(|_| SessionError::Crypto)?;
        let mut confirm_key = [0u8; 32];
        confirm_key.copy_from_slice(&okm[64..]);

        let mac = hmac_sha256(&confirm_key, b"D", &transcript);
        let reply = HelloReply {
            hs: "ok",
            epk: STANDARD.encode(server_public),
            n: STANDARD.encode(device_nonce),
            id: device_id,
            mac: STANDARD.encode(mac),
        };
        let encoded = serde_json::to_vec(&reply).map_err(|_| SessionError::Encode)?;
        let mut secret_copy = ephemeral_secret;
        secret_copy.zeroize();
        let mut shared_copy = shared;
        shared_copy.zeroize();
        okm.zeroize();

        Ok((
            Self {
                recv,
                send,
                transcript,
                confirm_key,
                recv_seq: 0,
                send_seq: 0,
                ready: false,
                dead: false,
            },
            encoded,
        ))
    }

    pub fn finish(&mut self, line: &[u8]) -> Result<Vec<u8>, SessionError> {
        if self.dead || self.ready {
            return Err(SessionError::NotReady);
        }
        let input: HandshakeInput<'_> = match serde_json::from_slice(line) {
            Ok(v) => v,
            Err(_) => return self.kill(SessionError::BadJson),
        };
        if input.hs != Some("fin") {
            return self.kill(SessionError::BadFin);
        }
        let Some(mac_text) = input.mac else {
            return self.kill(SessionError::BadFin);
        };
        let Ok(got) = decode_b64::<32>(mac_text) else {
            return self.kill(SessionError::BadFin);
        };
        let want = hmac_sha256(&self.confirm_key, b"C", &self.transcript);
        if !constant_time_eq(&got, &want) {
            self.confirm_key.zeroize();
            return self.kill(SessionError::Authentication);
        }
        self.confirm_key.zeroize();
        self.ready = true;
        serde_json::to_vec(&HsReply { hs: "ready" }).map_err(|_| SessionError::Encode)
    }

    /// What is in a line. It comes in the place of that: a long one does not
    /// fit in the memory of every board twice.
    pub fn decrypt<'a>(&mut self, line: &'a mut [u8]) -> Result<&'a mut [u8], SessionError> {
        if !self.ready || self.dead {
            return Err(SessionError::NotReady);
        }
        let place = match serde_json::from_slice::<EncryptedInput<'_>>(line) {
            Ok(input) => input.e.map(|e| (e.as_ptr() as usize - line.as_ptr() as usize, e.len())),
            Err(_) => return self.kill(SessionError::BadJson),
        };
        let Some(count) = place.and_then(|(from, length)| decode_in_place(line, from, length)).filter(|count| *count > TAG_BYTES) else {
            return self.kill(SessionError::BadFrame);
        };
        let (text, tag) = line[..count].split_at_mut(count - TAG_BYTES);
        let nonce = make_nonce(b"C2D\0", self.recv_seq);
        let nonce = Nonce::from_slice(&nonce);
        if self.recv.decrypt_in_place_detached(nonce, b"", text, Tag::from_slice(tag)).is_err() {
            return self.kill(SessionError::Authentication);
        }
        self.recv_seq = self.recv_seq.wrapping_add(1);
        Ok(text)
    }

    /// The line for an answer, which is encrypted where it is. A long one does
    /// not fit in the memory of every board a few times, so it asks for the
    /// line once, at the length that it gets, with room for its end.
    pub fn encrypt(&mut self, answer: &mut [u8]) -> Result<Vec<u8>, SessionError> {
        const HEAD: &[u8] = b"{\"e\":\"";
        const TAIL: &[u8] = b"\"}";
        if !self.ready || self.dead {
            return Err(SessionError::NotReady);
        }
        let coded = (answer.len() + TAG_BYTES).div_ceil(3) * 4;
        let mut line = Vec::new();
        line.try_reserve_exact(HEAD.len() + coded + TAIL.len() + 1).map_err(|_| SessionError::Memory)?;
        let nonce = make_nonce(b"D2C\0", self.send_seq);
        self.send_seq = self.send_seq.wrapping_add(1);
        let tag = self
            .send
            .encrypt_in_place_detached(Nonce::from_slice(&nonce), b"", answer)
            .map_err(|_| SessionError::Crypto)?;
        // Three bytes make four letters. What is left over goes with the tag.
        let (whole, rest) = answer.split_at(answer.len() / 3 * 3);
        let mut end = [0u8; 2 + TAG_BYTES];
        end[..rest.len()].copy_from_slice(rest);
        end[rest.len()..rest.len() + TAG_BYTES].copy_from_slice(&tag);
        line.extend_from_slice(HEAD);
        line.resize(HEAD.len() + coded, 0);
        let (first, last) = line[HEAD.len()..].split_at_mut(whole.len() / 3 * 4);
        STANDARD.encode_slice(whole, first).map_err(|_| SessionError::Encode)?;
        STANDARD.encode_slice(&end[..rest.len() + TAG_BYTES], last).map_err(|_| SessionError::Encode)?;
        line.extend_from_slice(TAIL);
        Ok(line)
    }

    pub fn error_line(reason: &'static str) -> Result<Vec<u8>, SessionError> {
        serde_json::to_vec(&ErrorReply {
            hs: "err",
            error: reason,
        })
        .map_err(|_| SessionError::Encode)
    }

    pub const fn wire_error(error: SessionError) -> Option<&'static str> {
        match error {
            SessionError::BadHello => Some("bad hello"),
            SessionError::UnknownClient => Some("unknown client"),
            SessionError::KeyExchange => Some("key exchange failed"),
            SessionError::Authentication => Some("authentication failed"),
            _ => None,
        }
    }

    fn kill<T>(&mut self, error: SessionError) -> Result<T, SessionError> {
        self.dead = true;
        self.confirm_key.zeroize();
        Err(error)
    }
}

/// Puts what the letters from there on stand for at the start of the line, and
/// gives how much that is.
fn decode_in_place(line: &mut [u8], from: usize, length: usize) -> Option<usize> {
    const LETTERS: usize = 64;
    let mut count = 0;
    let mut at = from;
    while at < from + length {
        let mut letters = [0u8; LETTERS];
        let piece = LETTERS.min(from + length - at);
        letters[..piece].copy_from_slice(&line[at..at + piece]);
        at += piece;
        // Never past what was read: three bytes come out of four letters.
        let made = STANDARD.decode_slice_unchecked(&letters[..piece], &mut line[count..at]).ok()?;
        if made < piece / 4 * 3 && at < from + length {
            return None;
        }
        count += made;
    }
    Some(count)
}

fn decode_b64<const N: usize>(s: &str) -> Result<[u8; N], SessionError> {
    let mut out = [0u8; N];
    let written = STANDARD
        .decode_slice(s.as_bytes(), &mut out)
        .map_err(|_| SessionError::BadHello)?;
    if written != N {
        return Err(SessionError::BadHello);
    }
    Ok(out)
}

fn decode_hex8(s: &str) -> Result<[u8; 8], SessionError> {
    if s.len() != 16 {
        return Err(SessionError::BadHello);
    }
    let mut out = [0u8; 8];
    for (i, pair) in s.as_bytes().chunks_exact(2).enumerate() {
        out[i] = (hex(pair[0]).ok_or(SessionError::BadHello)? << 4)
            | hex(pair[1]).ok_or(SessionError::BadHello)?;
    }
    Ok(out)
}

fn hex(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

fn hmac_sha256(key: &[u8], label: &[u8], transcript: &[u8; 32]) -> [u8; 32] {
    use hmac::{Hmac, Mac};
    let mut mac =
        <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC accepts every key length");
    mac.update(label);
    mac.update(transcript);
    mac.finalize().into_bytes().into()
}

fn constant_time_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    use subtle::ConstantTimeEq;
    bool::from(a.ct_eq(b))
}

fn make_nonce(direction: &[u8; 4], sequence: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[..4].copy_from_slice(direction);
    nonce[4..].copy_from_slice(&sequence.to_be_bytes());
    nonce
}
