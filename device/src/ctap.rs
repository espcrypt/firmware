use alloc::{vec, vec::Vec};

use embassy_time::Timer;
use esp_nvs::platform::Platform;
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::{
    claim::Boot,
    cbor::{Reader, Writer},
    fido_crypto,
    resident::{self, Resident},
    storage::{PASSKEY_NAMESPACE, PersistentStore},
};

const CTAP_OK: u8 = 0x00;
const CTAP_INVALID_COMMAND: u8 = 0x01;
const CTAP_INVALID_PARAMETER: u8 = 0x02;
const CTAP_INVALID_LENGTH: u8 = 0x03;
const CTAP_INVALID_SEQ: u8 = 0x04;
const CTAP_INVALID_OPTION: u8 = 0x2c;
const CTAP_NO_CREDENTIALS: u8 = 0x2e;
const CTAP_LARGE_BLOB_STORAGE_FULL: u8 = 0x3b;
const CTAP_INTEGRITY_FAILURE: u8 = 0x3c;
const CTAP_CREDENTIAL_EXCLUDED: u8 = 0x19;
const CTAP_UNSUPPORTED_ALGORITHM: u8 = 0x26;
const CTAP_KEY_STORE_FULL: u8 = 0x28;
const CTAP_INVALID_CBOR: u8 = 0x12;
const CTAP_MISSING_PARAMETER: u8 = 0x14;
const CTAP_UNSUPPORTED_OPTION: u8 = 0x2b;
const CTAP_USER_ACTION_TIMEOUT: u8 = 0x2f;
const CTAP_NOT_ALLOWED: u8 = 0x30;
const CTAP_PIN_INVALID: u8 = 0x31;
const CTAP_PIN_BLOCKED: u8 = 0x32;
const CTAP_PIN_AUTH_INVALID: u8 = 0x33;
const CTAP_PIN_AUTH_BLOCKED: u8 = 0x34;
const CTAP_PIN_NOT_SET: u8 = 0x35;
const CTAP_PIN_REQUIRED: u8 = 0x36;
const CTAP_PIN_POLICY: u8 = 0x37;
const CTAP_REQUEST_TOO_LARGE: u8 = 0x39;
const CTAP_OTHER: u8 = 0x7f;
const MAX_MESSAGE: usize = 2048;
/// Largest serialized large-blob array kept (CTAP asks at least 1024 bytes).
const LARGE_BLOB_MAX: usize = 2048;
const LARGE_BLOB_FRAGMENT: usize = MAX_MESSAGE - 64;
const LARGE_BLOB_KEY: esp_nvs::Key = esp_nvs::Key::from_str("lblob");
/// An empty CBOR array followed by the first 16 bytes of its SHA-256.
const LARGE_BLOB_EMPTY: [u8; 17] = [
    0x80, 0x76, 0xbe, 0x8b, 0x52, 0x8d, 0x00, 0x75, 0xf7, 0xaa, 0xe9, 0x8d, 0x6f, 0xa5, 0x7a, 0x6d, 0x3c,
];
const AAGUID: [u8; 16] = [
    0x7a, 0x4e, 0x2c, 0x91, 0x5b, 0x63, 0x4f, 0x0d, 0x9e, 0x21, 0xc4, 0x86, 0x3f, 0xb5, 0x10, 0x58,
];

/// The hmac-secret extension of one getAssertion: the shared secret with the
/// platform and the one or two decrypted salts.
struct HmacSecret {
    shared: [u8; 32],
    salts: Vec<u8>,
}

impl Drop for HmacSecret {
    fn drop(&mut self) {
        self.shared.zeroize();
        self.salts.zeroize();
    }
}

struct NextAssertion {
    hmac: Option<HmacSecret>,
    large_blob_key: bool,
    slots: [u8; 50],
    count: usize,
    next: usize,
    rp_id_hash: [u8; 32],
    client_data_hash: [u8; 32],
    flags: u8,
    at: embassy_time::Instant,
}

pub struct Ctap {
    pin_token: [u8; 32],
    ka_private: [u8; 32],
    ka_public: [u8; 64],
    failures_since_boot: u8,
    started_at: embassy_time::Instant,
    next_assertion: Option<NextAssertion>,
    /// A large-blob array being written in fragments.
    large_blob: Option<(Vec<u8>, usize)>,
    /// The passkey of the last assertion, for the usage log.
    pub used: Option<[u8; 33]>,
}

impl Ctap {
    pub fn new(rng: &mut crate::commands::DeviceRng) -> Self {
        let mut result = Self {
            pin_token: [0; 32],
            ka_private: [0; 32],
            ka_public: [0; 64],
            failures_since_boot: 0,
            started_at: embassy_time::Instant::now(),
            next_assertion: None,
            large_blob: None,
            used: None,
        };
        result.forget_session(rng);
        result.new_key_agreement(rng);
        result
    }

    fn forget_session(&mut self, rng: &mut crate::commands::DeviceRng) {
        self.pin_token.zeroize();
        rng.fill_random(&mut self.pin_token);
        self.next_assertion = None;
    }

    fn new_key_agreement(&mut self, rng: &mut crate::commands::DeviceRng) {
        let mut seed = [0u8; 32];
        rng.fill_random(&mut seed);
        if let Some(private) = fido_crypto::private_from_seed(&seed) {
            if let Some(public) = fido_crypto::public_from_private(&private) {
                self.ka_private.zeroize();
                self.ka_private = private;
                self.ka_public = public;
            }
        }
        seed.zeroize();
    }

    /// A request of the app, over the connection that is only for paired
    /// computers. The passphrase that opened the vault stands for the PIN when
    /// `verified`; BOOT is asked for as over USB. Only to make a passkey and to
    /// sign in with one.
    pub async fn handle_for_app<T: Platform>(
        &mut self,
        request: &[u8],
        verified: bool,
        store: &mut PersistentStore<T>,
        rng: &mut crate::commands::DeviceRng,
        boot_button: &Boot,
    ) -> Vec<u8> {
        if !matches!(request.first(), Some(0x01 | 0x02)) {
            return vec![CTAP_INVALID_COMMAND];
        }
        let response = self.handle(request, verified, store, rng, boot_button).await;
        // What comes next over USB has nothing to do with this one.
        self.next_assertion = None;
        response
    }

    pub async fn handle<T: Platform>(
        &mut self,
        request: &[u8],
        verified: bool,
        store: &mut PersistentStore<T>,
        rng: &mut crate::commands::DeviceRng,
        boot_button: &Boot,
    ) -> Vec<u8> {
        if request.is_empty() {
            return vec![CTAP_INVALID_CBOR];
        }
        let mut writer = Writer::new(MAX_MESSAGE - 1);
        let status = match request[0] {
            0x01 => {
                self.make_credential(&request[1..], verified, &mut writer, store, rng, boot_button)
                    .await
            }
            0x04 => self.get_info(&mut writer, store),
            0x06 => self.client_pin(&request[1..], &mut writer, store, rng),
            0x07 => {
                if self.started_at.elapsed().as_millis() > 60_000 {
                    CTAP_NOT_ALLOWED
                } else if !wait_presence(store, boot_button).await {
                    CTAP_USER_ACTION_TIMEOUT
                } else if self.reset(store, rng).is_err() {
                    CTAP_OTHER
                } else {
                    CTAP_OK
                }
            }
            0x0b => {
                if wait_presence(store, boot_button).await {
                    CTAP_OK
                } else {
                    CTAP_USER_ACTION_TIMEOUT
                }
            }
            0x02 => {
                self.get_assertion(&request[1..], verified, &mut writer, store, boot_button)
                    .await
            }
            0x08 => self.get_next_assertion(&mut writer, store),
            0x0c => self.large_blobs(&request[1..], &mut writer, store),
            _ => CTAP_INVALID_COMMAND,
        };
        if status != CTAP_OK {
            return vec![status];
        }
        if writer.overflowed() {
            return vec![CTAP_REQUEST_TOO_LARGE];
        }
        let mut response = Vec::with_capacity(writer.as_slice().len() + 1);
        response.push(CTAP_OK);
        response.extend_from_slice(writer.as_slice());
        response
    }

    fn get_info<T: Platform>(&self, writer: &mut Writer, store: &mut PersistentStore<T>) -> u8 {
        writer.map(7);
        writer.int(1);
        writer.array(1);
        writer.text("FIDO_2_0");
        writer.int(2);
        writer.array(3);
        writer.text("credProtect");
        writer.text("hmac-secret");
        writer.text("largeBlobKey");
        writer.int(3);
        writer.bytes(&AAGUID);
        writer.int(4);
        writer.map(5);
        writer.text("rk");
        writer.boolean(true);
        writer.text("up");
        writer.boolean(true);
        writer.text("plat");
        writer.boolean(false);
        writer.text("clientPin");
        writer.boolean(pin_is_set(store));
        writer.text("largeBlobs");
        writer.boolean(true);
        writer.int(5);
        writer.uint(MAX_MESSAGE as u64);
        writer.int(6);
        writer.array(1);
        writer.uint(1);
        writer.int(0x0b);
        writer.uint(LARGE_BLOB_MAX as u64);
        CTAP_OK
    }

    async fn make_credential<T: Platform>(
        &mut self,
        encoded: &[u8],
        verified: bool,
        writer: &mut Writer,
        store: &mut PersistentStore<T>,
        rng: &mut crate::commands::DeviceRng,
        button: &Boot,
    ) -> u8 {
        let mut reader = Reader::new(encoded);
        let Some(pairs) = reader.map() else {
            return CTAP_INVALID_CBOR;
        };
        let mut client_data_hash = None;
        let mut rp_hash = None;
        let mut record = Resident::new();
        let mut have_rp = false;
        let mut have_user = false;
        let mut have_parameters = false;
        let mut has_es256 = false;
        let mut resident_key_requested = false;
        let mut uv_requested = false;
        let mut pin_auth: Option<&[u8]> = None;
        let mut pin_protocol = 0i64;
        let mut exclude_items: Option<&[u8]> = None;
        let mut hmac_secret = false;
        let mut cred_protect: Option<u8> = None;
        let mut large_blob_key = false;

        for _ in 0..pairs {
            let Some(key) = reader.int() else {
                return CTAP_INVALID_CBOR;
            };
            match key {
                1 => {
                    let Some(bytes) = reader.bytes().filter(|bytes| bytes.len() == 32) else {
                        return CTAP_INVALID_CBOR;
                    };
                    client_data_hash = Some(bytes);
                }
                2 => {
                    let Some(fields) = reader.map() else {
                        return CTAP_INVALID_CBOR;
                    };
                    for _ in 0..fields {
                        let Some(name) = reader.text() else {
                            return CTAP_INVALID_CBOR;
                        };
                        if name == b"id" {
                            let Some(rp_id) = reader.text() else {
                                return CTAP_INVALID_CBOR;
                            };
                            if rp_id.is_empty() || rp_id.len() > resident::RP_ID_MAX {
                                return CTAP_INVALID_CBOR;
                            }
                            if !record.set_rp_id_bytes(rp_id) {
                                return CTAP_INVALID_CBOR;
                            }
                            let digest: [u8; 32] = Sha256::digest(rp_id).into();
                            record.0[33..65].copy_from_slice(&digest);
                            rp_hash = Some(digest);
                            have_rp = true;
                        } else if !reader.skip() {
                            return CTAP_INVALID_CBOR;
                        }
                    }
                }
                3 => {
                    let Some(fields) = reader.map() else {
                        return CTAP_INVALID_CBOR;
                    };
                    for _ in 0..fields {
                        let Some(name) = reader.text() else {
                            return CTAP_INVALID_CBOR;
                        };
                        match name {
                            b"id" => {
                                let Some(id) = reader.bytes() else {
                                    return CTAP_INVALID_CBOR;
                                };
                                if !record.set_user_id(id) {
                                    return CTAP_INVALID_CBOR;
                                }
                                have_user = true;
                            }
                            b"name" | b"displayName" if reader.peek_type() == Some(3) => {
                                let Some(value) = reader.text() else {
                                    return CTAP_INVALID_CBOR;
                                };
                                let (offset, end) = if name == b"name" {
                                    (259, 324)
                                } else {
                                    (324, 389)
                                };
                                record.0[offset..end].fill(0);
                                let count = value.len().min(end - offset - 1);
                                record.0[offset..offset + count].copy_from_slice(&value[..count]);
                            }
                            _ if !reader.skip() => return CTAP_INVALID_CBOR,
                            _ => {}
                        }
                    }
                }
                4 => {
                    let Some(count) = reader.array() else {
                        return CTAP_INVALID_CBOR;
                    };
                    have_parameters = true;
                    for _ in 0..count {
                        let Some(fields) = reader.map() else {
                            return CTAP_INVALID_CBOR;
                        };
                        let mut public_key = false;
                        let mut algorithm = 0i64;
                        for _ in 0..fields {
                            let Some(name) = reader.text() else {
                                return CTAP_INVALID_CBOR;
                            };
                            match name {
                                b"type" => {
                                    let Some(value) = reader.text() else {
                                        return CTAP_INVALID_CBOR;
                                    };
                                    public_key = value == b"public-key";
                                }
                                b"alg" => {
                                    let Some(value) = reader.int() else {
                                        return CTAP_INVALID_CBOR;
                                    };
                                    algorithm = value;
                                }
                                _ if !reader.skip() => return CTAP_INVALID_CBOR,
                                _ => {}
                            }
                        }
                        has_es256 |= public_key && algorithm == -7;
                    }
                }
                5 => {
                    exclude_items = reader.item();
                    if exclude_items.is_none() {
                        return CTAP_INVALID_CBOR;
                    }
                }
                6 => {
                    let Some(fields) = reader.map() else {
                        return CTAP_INVALID_CBOR;
                    };
                    for _ in 0..fields {
                        let Some(name) = reader.text() else {
                            return CTAP_INVALID_CBOR;
                        };
                        if name == b"hmac-secret" {
                            let Some(value) = reader.boolean() else {
                                return CTAP_INVALID_CBOR;
                            };
                            hmac_secret = value;
                        } else if name == b"credProtect" {
                            let Some(level) = reader.int().filter(|level| (1..=3).contains(level)) else {
                                return CTAP_INVALID_PARAMETER;
                            };
                            cred_protect = Some(level as u8);
                        } else if name == b"largeBlobKey" {
                            let Some(value) = reader.boolean() else {
                                return CTAP_INVALID_CBOR;
                            };
                            if !value {
                                return CTAP_INVALID_OPTION;
                            }
                            large_blob_key = true;
                        } else if !reader.skip() {
                            return CTAP_INVALID_CBOR;
                        }
                    }
                }
                7 => {
                    let Some(fields) = reader.map() else {
                        return CTAP_INVALID_CBOR;
                    };
                    for _ in 0..fields {
                        let Some(name) = reader.text() else {
                            return CTAP_INVALID_CBOR;
                        };
                        let Some(value) = reader.boolean() else {
                            return CTAP_INVALID_CBOR;
                        };
                        match name {
                            b"rk" => resident_key_requested = value,
                            b"uv" => uv_requested = value,
                            b"up" if !value => return 0x2c,
                            _ => {}
                        }
                    }
                }
                8 => {
                    let Some(bytes) = reader.bytes() else {
                        return CTAP_INVALID_CBOR;
                    };
                    pin_auth = Some(bytes);
                }
                9 => {
                    let Some(value) = reader.int() else {
                        return CTAP_INVALID_CBOR;
                    };
                    pin_protocol = value;
                }
                _ if !reader.skip() => return CTAP_INVALID_CBOR,
                _ => {}
            }
        }

        if pin_auth.is_some_and(|auth| auth.is_empty()) {
            return if wait_presence(store, button).await {
                if pin_is_set(store) {
                    CTAP_PIN_INVALID
                } else {
                    CTAP_PIN_NOT_SET
                }
            } else {
                CTAP_USER_ACTION_TIMEOUT
            };
        }
        let (Some(client_data_hash), Some(rp_hash)) = (client_data_hash, rp_hash) else {
            return CTAP_MISSING_PARAMETER;
        };
        if !have_rp || !have_user || !have_parameters {
            return CTAP_MISSING_PARAMETER;
        }
        if !has_es256 {
            return CTAP_UNSUPPORTED_ALGORITHM;
        }
        // largeBlobKey is only for passkeys stored on the board.
        if large_blob_key && !resident_key_requested {
            return CTAP_INVALID_OPTION;
        }
        let mut flags = 0x01 | 0x40;
        if verified {
            flags |= 0x04;
        } else if let Some(auth) = pin_auth {
            if pin_protocol != 1 {
                return CTAP_PIN_AUTH_INVALID;
            }
            if !pin_is_set(store) {
                return CTAP_PIN_NOT_SET;
            }
            let expected = fido_crypto::hmac_sha256(&self.pin_token, &[&client_data_hash]);
            if auth.len() != 16 || !constant_time_equal(&expected[..16], auth) {
                return CTAP_PIN_AUTH_INVALID;
            }
            flags |= 0x04;
        } else {
            if uv_requested {
                return CTAP_UNSUPPORTED_OPTION;
            }
            if pin_is_set(store) {
                return CTAP_PIN_REQUIRED;
            }
        }

        if let Some(items) = exclude_items {
            let mut excluded = Reader::new(items);
            let Some(count) = excluded.array() else {
                return CTAP_INVALID_CBOR;
            };
            for _ in 0..count {
                let Some(fields) = excluded.map() else {
                    return CTAP_INVALID_CBOR;
                };
                for _ in 0..fields {
                    let Some(name) = excluded.text() else {
                        return CTAP_INVALID_CBOR;
                    };
                    if name == b"id" {
                        let Some(id) = excluded.bytes() else {
                            return CTAP_INVALID_CBOR;
                        };
                        if credential_id_valid(store, id, &rp_hash) {
                            let _ = wait_presence(store, button).await;
                            return CTAP_CREDENTIAL_EXCLUDED;
                        }
                    } else if !excluded.skip() {
                        return CTAP_INVALID_CBOR;
                    }
                }
            }
        }

        if resident_key_requested && resident::count(store) >= resident::RECORDS_MAX {
            let replaces = (0..resident::RECORDS_MAX).any(|slot| {
                resident::get(store, slot).is_some_and(|saved| {
                    saved.rp_id_hash() == rp_hash && saved.user_id() == record.user_id()
                })
            });
            if !replaces {
                return CTAP_KEY_STORE_FULL;
            }
        }
        if !wait_presence(store, button).await {
            return CTAP_USER_ACTION_TIMEOUT;
        }

        let Some(mut master) = resident::master_key(store) else {
            return CTAP_OTHER;
        };
        let mut nonce = [0u8; 16];
        rng.fill_random(&mut nonce);
        // The first byte is the credProtect level (1 = none, as before), and
        // levels 2 and 3 are covered by the tag so nobody can lower them.
        let level = cred_protect.unwrap_or(1);
        let tag = credential_tag(&master, &rp_hash, &nonce, level);
        let mut credential_id = [0u8; 33];
        credential_id[0] = level;
        credential_id[1..17].copy_from_slice(&nonce);
        credential_id[17..].copy_from_slice(&tag[..16]);
        let blob_key = large_blob_key.then(|| fido_crypto::hmac_sha256(&master, &[b"largeBlobKey", &rp_hash, &nonce]));
        let mut seed = fido_crypto::hmac_sha256(&master, &[b"key", &rp_hash, &nonce]);
        master.zeroize();
        let private_result = fido_crypto::private_from_seed(&seed);
        seed.zeroize();
        let Some(mut private) = private_result else {
            return CTAP_OTHER;
        };
        let Some(public) = fido_crypto::public_from_private(&private) else {
            private.zeroize();
            return CTAP_OTHER;
        };
        record.0[..33].copy_from_slice(&credential_id);
        if resident_key_requested && !resident::put(store, &mut record) {
            private.zeroize();
            return CTAP_KEY_STORE_FULL;
        }

        if hmac_secret || cred_protect.is_some() {
            flags |= 0x80;
        }
        let counter = resident::next_counter(store);
        let mut auth_data = Vec::with_capacity(256);
        auth_data.extend_from_slice(&rp_hash);
        auth_data.push(flags);
        auth_data.extend_from_slice(&counter.to_be_bytes());
        auth_data.extend_from_slice(&AAGUID);
        auth_data.extend_from_slice(&(credential_id.len() as u16).to_be_bytes());
        auth_data.extend_from_slice(&credential_id);
        let mut cose = Writer::new(128);
        put_cose_public(&mut cose, &public, -7);
        auth_data.extend_from_slice(cose.as_slice());
        if hmac_secret || cred_protect.is_some() {
            // The hmac secret itself is derived from the credential when it is
            // used, so it works for stored and not-stored passkeys alike.
            let mut extensions = Writer::new(48);
            extensions.map(usize::from(hmac_secret) + usize::from(cred_protect.is_some()));
            if let Some(level) = cred_protect {
                extensions.text("credProtect");
                extensions.uint(u64::from(level));
            }
            if hmac_secret {
                extensions.text("hmac-secret");
                extensions.boolean(true);
            }
            auth_data.extend_from_slice(extensions.as_slice());
        }
        let digest = hash_parts(&auth_data, client_data_hash);
        let Some(signature) = fido_crypto::sign_digest_der(&private, &digest) else {
            private.zeroize();
            return CTAP_OTHER;
        };
        private.zeroize();

        writer.map(if blob_key.is_some() { 4 } else { 3 });
        writer.int(1);
        writer.text("packed");
        writer.int(2);
        writer.bytes(&auth_data);
        writer.int(3);
        writer.map(2);
        writer.text("alg");
        writer.int(-7);
        writer.text("sig");
        writer.bytes(&signature);
        if let Some(mut key) = blob_key {
            writer.int(5);
            writer.bytes(&key);
            key.zeroize();
        }
        CTAP_OK
    }

    async fn get_assertion<T: Platform>(
        &mut self,
        encoded: &[u8],
        verified: bool,
        writer: &mut Writer,
        store: &mut PersistentStore<T>,
        button: &Boot,
    ) -> u8 {
        let mut reader = Reader::new(encoded);
        let Some(pairs) = reader.map() else {
            return CTAP_INVALID_CBOR;
        };
        let mut rp_hash = None;
        let mut client_data_hash = None;
        let mut allow_list = None;
        let mut up = true;
        let mut uv = false;
        let mut pin_auth = None;
        let mut pin_protocol = 0i64;
        let mut hmac_request: Option<([u8; 64], &[u8], &[u8], i64)> = None;
        let mut large_blob_key = false;
        for _ in 0..pairs {
            let Some(key) = reader.int() else {
                return CTAP_INVALID_CBOR;
            };
            match key {
                4 => {
                    let Some(fields) = reader.map() else {
                        return CTAP_INVALID_CBOR;
                    };
                    for _ in 0..fields {
                        let Some(name) = reader.text() else {
                            return CTAP_INVALID_CBOR;
                        };
                        if name == b"largeBlobKey" {
                            let Some(value) = reader.boolean() else {
                                return CTAP_INVALID_CBOR;
                            };
                            if !value {
                                return CTAP_INVALID_OPTION;
                            }
                            large_blob_key = true;
                            continue;
                        }
                        if name != b"hmac-secret" {
                            if !reader.skip() {
                                return CTAP_INVALID_CBOR;
                            }
                            continue;
                        }
                        let Some(inputs) = reader.map() else {
                            return CTAP_INVALID_CBOR;
                        };
                        let (mut platform, mut salt_enc, mut salt_auth, mut protocol) = (None, None, None, 1i64);
                        for _ in 0..inputs {
                            let ok = match reader.int() {
                                Some(1) => read_cose_public(&mut reader).map(|v| platform = Some(v)).is_some(),
                                Some(2) => reader.bytes().map(|v| salt_enc = Some(v)).is_some(),
                                Some(3) => reader.bytes().map(|v| salt_auth = Some(v)).is_some(),
                                Some(4) => reader.int().map(|v| protocol = v).is_some(),
                                Some(_) => reader.skip(),
                                None => false,
                            };
                            if !ok {
                                return CTAP_INVALID_CBOR;
                            }
                        }
                        let (Some(platform), Some(salt_enc), Some(salt_auth)) = (platform, salt_enc, salt_auth) else {
                            return CTAP_MISSING_PARAMETER;
                        };
                        hmac_request = Some((platform, salt_enc, salt_auth, protocol));
                    }
                }
                1 => {
                    let Some(rp_id) = reader.text().filter(|rp_id| !rp_id.is_empty()) else {
                        return CTAP_INVALID_CBOR;
                    };
                    rp_hash = Some(Sha256::digest(rp_id).into());
                }
                2 => {
                    let Some(hash) = reader.bytes().filter(|hash| hash.len() == 32) else {
                        return CTAP_INVALID_CBOR;
                    };
                    client_data_hash = Some(hash.try_into().unwrap_or([0; 32]));
                }
                3 => {
                    allow_list = reader.item();
                    if allow_list.is_none() {
                        return CTAP_INVALID_CBOR;
                    }
                }
                5 => {
                    let Some(options) = reader.map() else {
                        return CTAP_INVALID_CBOR;
                    };
                    for _ in 0..options {
                        let Some(name) = reader.text() else {
                            return CTAP_INVALID_CBOR;
                        };
                        let Some(value) = reader.boolean() else {
                            return CTAP_INVALID_CBOR;
                        };
                        match name {
                            b"up" => up = value,
                            b"uv" => uv = value,
                            b"rk" => return 0x2c,
                            _ => {}
                        }
                    }
                }
                6 => {
                    let Some(auth) = reader.bytes() else {
                        return CTAP_INVALID_CBOR;
                    };
                    pin_auth = Some(auth);
                }
                7 => {
                    let Some(protocol) = reader.int() else {
                        return CTAP_INVALID_CBOR;
                    };
                    pin_protocol = protocol;
                }
                _ if !reader.skip() => return CTAP_INVALID_CBOR,
                _ => {}
            }
        }
        if pin_auth.is_some_and(|auth| auth.is_empty()) {
            return if wait_presence(store, button).await {
                if pin_is_set(store) {
                    CTAP_PIN_INVALID
                } else {
                    CTAP_PIN_NOT_SET
                }
            } else {
                CTAP_USER_ACTION_TIMEOUT
            };
        }
        let (Some(rp_id_hash), Some(client_data_hash)) = (rp_hash, client_data_hash) else {
            return CTAP_MISSING_PARAMETER;
        };
        let mut flags = 0;
        if verified {
            flags |= 0x04;
        } else if let Some(auth) = pin_auth {
            if pin_protocol != 1 {
                return CTAP_PIN_AUTH_INVALID;
            }
            if !pin_is_set(store) {
                return CTAP_PIN_NOT_SET;
            }
            let expected = fido_crypto::hmac_sha256(&self.pin_token, &[&client_data_hash]);
            if auth.len() != 16 || !constant_time_equal(&expected[..16], auth) {
                return CTAP_PIN_AUTH_INVALID;
            }
            flags |= 0x04;
        } else if uv {
            return CTAP_UNSUPPORTED_OPTION;
        }

        // hmac-secret: agree on a key with the platform (the same key
        // agreement as for the PIN), check the salts are from it, decrypt them.
        let mut hmac = None;
        if let Some((platform, salt_enc, salt_auth, protocol)) = hmac_request {
            if protocol != 1 {
                return CTAP_INVALID_PARAMETER;
            }
            if !matches!(salt_enc.len(), 32 | 64) || salt_auth.len() != 16 {
                return CTAP_INVALID_PARAMETER;
            }
            let Some(mut ecdh) = fido_crypto::ecdh(&self.ka_private, &platform) else {
                return CTAP_INVALID_PARAMETER;
            };
            let shared: [u8; 32] = Sha256::digest(ecdh).into();
            ecdh.zeroize();
            let mut secret = HmacSecret { shared, salts: Vec::new() };
            let expected = fido_crypto::hmac_sha256(&secret.shared, &[salt_enc]);
            if !constant_time_equal(&expected[..16], salt_auth) {
                return CTAP_PIN_AUTH_INVALID; // CTAP 2.1: saltAuth wrong
            }
            let Some(salts) = fido_crypto::aes256_cbc(false, &secret.shared, salt_enc) else {
                return CTAP_INVALID_PARAMETER;
            };
            secret.salts = salts;
            hmac = Some(secret);
        }

        self.next_assertion = None;
        let mut slots = [0u8; 50];
        let count;
        let mut credential_id = [0u8; 33];
        let total;
        if let Some(encoded_allow) = allow_list {
            let mut allow = Reader::new(encoded_allow);
            let Some(credential_count) = allow.array() else {
                return CTAP_INVALID_CBOR;
            };
            let mut selected = false;
            for _ in 0..credential_count {
                let Some(fields) = allow.map() else {
                    return CTAP_INVALID_CBOR;
                };
                for _ in 0..fields {
                    let Some(name) = allow.text() else {
                        return CTAP_INVALID_CBOR;
                    };
                    if name == b"id" {
                        let Some(id) = allow.bytes() else {
                            return CTAP_INVALID_CBOR;
                        };
                        // credProtect 3: only with the PIN.
                        if !selected
                            && credential_id_valid(store, id, &rp_id_hash)
                            && (id[0] < 3 || flags & 0x04 != 0)
                        {
                            credential_id.copy_from_slice(id);
                            selected = true;
                        }
                    } else if !allow.skip() {
                        return CTAP_INVALID_CBOR;
                    }
                }
            }
            if !selected {
                return CTAP_NO_CREDENTIALS;
            }
            count = 0;
            total = 1;
        } else {
            let mut found = 0;
            for slot in 0..resident::RECORDS_MAX {
                // credProtect 2 and 3: not found without the PIN.
                if resident::get(store, slot).is_some_and(|record| {
                    record.rp_id_hash() == rp_id_hash
                        && (record.credential_id()[0] < 2 || flags & 0x04 != 0)
                }) {
                    let mut index = found;
                    while index > 0 {
                        let previous = resident::get(store, slots[index - 1] as usize)
                            .map_or(0, |record| record.created());
                        let current =
                            resident::get(store, slot).map_or(0, |record| record.created());
                        if previous >= current {
                            break;
                        }
                        slots[index] = slots[index - 1];
                        index -= 1;
                    }
                    slots[index] = slot as u8;
                    found += 1;
                }
            }
            if found == 0 {
                return CTAP_NO_CREDENTIALS;
            }
            count = found;
            total = found;
            let Some(first) = resident::get(store, slots[0] as usize) else {
                return CTAP_OTHER;
            };
            credential_id.copy_from_slice(first.credential_id());
        }

        if up {
            if !wait_presence(store, button).await {
                self.next_assertion = None;
                return CTAP_USER_ACTION_TIMEOUT;
            }
            flags |= 0x01;
        }
        let user = resident::find(store, &credential_id).map(|(_, record)| record);
        let status = Self::write_assertion(
            writer,
            &credential_id,
            &rp_id_hash,
            &client_data_hash,
            flags,
            user.as_ref(),
            total,
            hmac.as_ref(),
            large_blob_key,
            store,
        );
        if status == CTAP_OK {
            self.used = Some(credential_id);
        }
        if status == CTAP_OK && allow_list.is_none() && total > 1 {
            self.next_assertion = Some(NextAssertion {
                large_blob_key,
                hmac,
                slots,
                count,
                next: 1,
                rp_id_hash,
                client_data_hash,
                flags,
                at: embassy_time::Instant::now(),
            });
        }
        status
    }

    fn get_next_assertion<T: Platform>(
        &mut self,
        writer: &mut Writer,
        store: &mut PersistentStore<T>,
    ) -> u8 {
        let Some(state) = self.next_assertion.as_mut() else {
            return CTAP_NOT_ALLOWED;
        };
        if state.next >= state.count || state.at.elapsed().as_millis() > 30_000 {
            self.next_assertion = None;
            return CTAP_NOT_ALLOWED;
        }
        let Some(record) = resident::get(store, state.slots[state.next] as usize) else {
            return CTAP_OTHER;
        };
        state.next += 1;
        state.at = embassy_time::Instant::now();
        let state_done = state.next >= state.count;
        let status = Self::write_assertion(
            writer,
            record.credential_id(),
            &state.rp_id_hash,
            &state.client_data_hash,
            state.flags,
            Some(&record),
            1,
            state.hmac.as_ref(),
            state.large_blob_key,
            store,
        );
        if status == CTAP_OK {
            self.used = record.credential_id().try_into().ok();
        }
        if state_done {
            self.next_assertion = None;
        }
        status
    }

    fn write_assertion<T: Platform>(
        writer: &mut Writer,
        credential_id: &[u8],
        rp_id_hash: &[u8; 32],
        client_data_hash: &[u8; 32],
        flags: u8,
        user: Option<&Resident>,
        total: usize,
        hmac: Option<&HmacSecret>,
        large_blob_key: bool,
        store: &mut PersistentStore<T>,
    ) -> u8 {
        let Some(mut master) = resident::master_key(store) else {
            return CTAP_OTHER;
        };
        // Only passkeys stored on the board have a large-blob key.
        let blob_key = (large_blob_key && user.is_some())
            .then(|| fido_crypto::hmac_sha256(&master, &[b"largeBlobKey", rp_id_hash, &credential_id[1..17]]));
        let mut seed =
            fido_crypto::hmac_sha256(&master, &[b"key", rp_id_hash, &credential_id[1..17]]);
        // hmac-secret: CredRandom is derived from the credential (a separate
        // one with and without the PIN, as CTAP asks), then HMAC of each salt.
        let mut extensions = None;
        if let Some(hmac) = hmac {
            let uv: &[u8] = if flags & 0x04 != 0 { b"uv" } else { b"up" };
            let mut cred_random =
                fido_crypto::hmac_sha256(&master, &[b"hmac-secret", rp_id_hash, &credential_id[1..17], uv]);
            let mut output = Vec::with_capacity(hmac.salts.len());
            for salt in hmac.salts.chunks_exact(32) {
                output.extend_from_slice(&fido_crypto::hmac_sha256(&cred_random, &[salt]));
            }
            cred_random.zeroize();
            let encrypted = fido_crypto::aes256_cbc(true, &hmac.shared, &output);
            output.zeroize();
            let Some(encrypted) = encrypted else {
                master.zeroize();
                seed.zeroize();
                return CTAP_OTHER;
            };
            let mut ext = Writer::new(96);
            ext.map(1);
            ext.text("hmac-secret");
            ext.bytes(&encrypted);
            extensions = Some(ext);
        }
        master.zeroize();
        let private_result = fido_crypto::private_from_seed(&seed);
        seed.zeroize();
        let Some(mut private) = private_result else {
            return CTAP_OTHER;
        };
        let mut auth_data = Vec::with_capacity(37 + 96);
        auth_data.extend_from_slice(rp_id_hash);
        auth_data.push(flags | if extensions.is_some() { 0x80 } else { 0 });
        auth_data.extend_from_slice(&resident::next_counter(store).to_be_bytes());
        if let Some(ext) = &extensions {
            auth_data.extend_from_slice(ext.as_slice());
        }
        let digest = hash_parts(&auth_data, client_data_hash);
        let Some(signature) = fido_crypto::sign_digest_der(&private, &digest) else {
            private.zeroize();
            return CTAP_OTHER;
        };
        private.zeroize();

        let mut fields = 3
            + if user.is_some() { 1 } else { 0 }
            + if total > 1 { 1 } else { 0 }
            + if blob_key.is_some() { 1 } else { 0 };
        writer.map(fields);
        writer.int(1);
        writer.map(2);
        writer.text("id");
        writer.bytes(credential_id);
        writer.text("type");
        writer.text("public-key");
        writer.int(2);
        writer.bytes(&auth_data);
        writer.int(3);
        writer.bytes(&signature);
        if let Some(user) = user {
            let names = flags & 0x04 != 0 && total > 1;
            let username = user.user_name();
            let display_name = user.display_name();
            fields = 1
                + if names && !username.is_empty() { 1 } else { 0 }
                + if names && !display_name.is_empty() {
                    1
                } else {
                    0
                };
            writer.int(4);
            writer.map(fields);
            writer.text("id");
            writer.bytes(user.user_id());
            if names && !username.is_empty() {
                writer.text("name");
                writer.text(&username);
            }
            if names && !display_name.is_empty() {
                writer.text("displayName");
                writer.text(&display_name);
            }
        }
        if total > 1 {
            writer.int(5);
            writer.uint(total as u64);
        }
        if let Some(mut key) = blob_key {
            writer.int(7);
            writer.bytes(&key);
            key.zeroize();
        }
        CTAP_OK
    }

    /// authenticatorLargeBlobs: one serialized array (CBOR array plus a
    /// 16-byte SHA-256 check) that sites keep encrypted data in, read and
    /// written in fragments. Writing needs the PIN when one is set.
    fn large_blobs<T: Platform>(
        &mut self,
        encoded: &[u8],
        writer: &mut Writer,
        store: &mut PersistentStore<T>,
    ) -> u8 {
        let mut reader = Reader::new(encoded);
        let Some(pairs) = reader.map() else {
            return CTAP_INVALID_CBOR;
        };
        let (mut get, mut set, mut offset, mut length) = (None, None, None, None);
        let (mut pin_auth, mut pin_protocol) = (None, None);
        for _ in 0..pairs {
            let ok = match reader.int() {
                Some(1) => reader.int().map(|v| get = Some(v)).is_some(),
                Some(2) => reader.bytes().map(|v| set = Some(v)).is_some(),
                Some(3) => reader.int().map(|v| offset = Some(v)).is_some(),
                Some(4) => reader.int().map(|v| length = Some(v)).is_some(),
                Some(5) => reader.bytes().map(|v| pin_auth = Some(v)).is_some(),
                Some(6) => reader.int().map(|v| pin_protocol = Some(v)).is_some(),
                Some(_) => reader.skip(),
                None => false,
            };
            if !ok {
                return CTAP_INVALID_CBOR;
            }
        }
        let Some(offset) = offset.filter(|offset| *offset >= 0).map(|offset| offset as usize) else {
            return CTAP_MISSING_PARAMETER;
        };
        match (get, set) {
            (Some(_), Some(_)) | (None, None) => CTAP_INVALID_PARAMETER,
            (Some(count), None) => {
                if length.is_some() {
                    return CTAP_INVALID_PARAMETER;
                }
                if count < 0 || count as usize > LARGE_BLOB_FRAGMENT {
                    return CTAP_INVALID_LENGTH;
                }
                let stored = store
                    .read_blob(&PASSKEY_NAMESPACE, &LARGE_BLOB_KEY)
                    .ok()
                    .flatten()
                    .unwrap_or_else(|| LARGE_BLOB_EMPTY.to_vec());
                if offset > stored.len() {
                    return CTAP_INVALID_PARAMETER;
                }
                let end = (offset + count as usize).min(stored.len());
                writer.map(1);
                writer.int(1);
                writer.bytes(&stored[offset..end]);
                CTAP_OK
            }
            (None, Some(fragment)) => {
                if fragment.len() > LARGE_BLOB_FRAGMENT {
                    return CTAP_INVALID_LENGTH;
                }
                if offset == 0 {
                    let Some(total) = length else {
                        return CTAP_INVALID_PARAMETER;
                    };
                    if total > LARGE_BLOB_MAX as i64 {
                        return CTAP_LARGE_BLOB_STORAGE_FULL;
                    }
                    if total < 17 {
                        return CTAP_INVALID_PARAMETER;
                    }
                    self.large_blob = Some((Vec::with_capacity(total as usize), total as usize));
                } else if length.is_some() {
                    return CTAP_INVALID_PARAMETER;
                }
                let Some((buffer, total)) = self.large_blob.as_ref() else {
                    return CTAP_INVALID_SEQ;
                };
                if offset != buffer.len() {
                    return CTAP_INVALID_SEQ;
                }
                if pin_is_set(store) {
                    let Some(auth) = pin_auth else {
                        return CTAP_PIN_REQUIRED;
                    };
                    if pin_protocol != Some(1) {
                        return CTAP_INVALID_PARAMETER;
                    }
                    let digest: [u8; 32] = Sha256::digest(fragment).into();
                    let mut message = [0xffu8; 32 + 2 + 4 + 32];
                    message[32] = 0x0c;
                    message[33] = 0x00;
                    message[34..38].copy_from_slice(&(offset as u32).to_le_bytes());
                    message[38..].copy_from_slice(&digest);
                    let expected = fido_crypto::hmac_sha256(&self.pin_token, &[&message]);
                    if auth.len() != 16 || !constant_time_equal(&expected[..16], auth) {
                        return CTAP_PIN_AUTH_INVALID;
                    }
                }
                if offset + fragment.len() > *total {
                    return CTAP_INVALID_PARAMETER;
                }
                let total = *total;
                let Some((buffer, _)) = self.large_blob.as_mut() else {
                    return CTAP_INVALID_SEQ;
                };
                buffer.extend_from_slice(fragment);
                if buffer.len() < total {
                    return CTAP_OK;
                }
                let Some((buffer, _)) = self.large_blob.take() else {
                    return CTAP_OTHER;
                };
                let (array, check) = buffer.split_at(buffer.len() - 16);
                let digest = Sha256::digest(array);
                if !constant_time_equal(&digest[..16], check) {
                    return CTAP_INTEGRITY_FAILURE;
                }
                if store.write_blob(&PASSKEY_NAMESPACE, &LARGE_BLOB_KEY, &buffer).is_err() {
                    return CTAP_OTHER;
                }
                CTAP_OK
            }
        }
    }

    fn client_pin<T: Platform>(
        &mut self,
        encoded: &[u8],
        writer: &mut Writer,
        store: &mut PersistentStore<T>,
        rng: &mut crate::commands::DeviceRng,
    ) -> u8 {
        let mut reader = Reader::new(encoded);
        let Some(pairs) = reader.map() else {
            return CTAP_INVALID_CBOR;
        };
        let mut protocol = 0i64;
        let mut subcommand = 0i64;
        let mut platform_public = None;
        let mut pin_auth = None;
        let mut new_pin_encrypted = None;
        let mut pin_hash_encrypted = None;
        for _ in 0..pairs {
            let Some(key) = reader.int() else {
                return CTAP_INVALID_CBOR;
            };
            let valid = match key {
                1 => reader.int().map(|v| protocol = v).is_some(),
                2 => reader.int().map(|v| subcommand = v).is_some(),
                3 => read_cose_public(&mut reader)
                    .map(|v| platform_public = Some(v))
                    .is_some(),
                4 => reader.bytes().map(|v| pin_auth = Some(v)).is_some(),
                5 => reader
                    .bytes()
                    .map(|v| new_pin_encrypted = Some(v))
                    .is_some(),
                6 => reader
                    .bytes()
                    .map(|v| pin_hash_encrypted = Some(v))
                    .is_some(),
                _ => reader.skip(),
            };
            if !valid {
                return CTAP_INVALID_CBOR;
            }
        }
        if protocol != 1 {
            return CTAP_INVALID_PARAMETER;
        }
        match subcommand {
            1 => {
                writer.map(1);
                writer.int(3);
                writer.uint(pin_retries(store) as u64);
                CTAP_OK
            }
            2 => {
                writer.map(1);
                writer.int(1);
                put_cose_public(writer, &self.ka_public, -25);
                CTAP_OK
            }
            3 | 4 | 5 => {
                let Some(peer_public) = platform_public else {
                    return CTAP_MISSING_PARAMETER;
                };
                let Some(mut ecdh) = fido_crypto::ecdh(&self.ka_private, &peer_public) else {
                    return CTAP_INVALID_PARAMETER;
                };
                let mut shared: [u8; 32] = Sha256::digest(ecdh).into();
                ecdh.zeroize();
                let status = match subcommand {
                    3 | 4 => self.set_or_change_pin(
                        subcommand,
                        pin_auth,
                        new_pin_encrypted,
                        pin_hash_encrypted,
                        &shared,
                        writer,
                        store,
                        rng,
                    ),
                    5 => self.get_pin_token(pin_hash_encrypted, &shared, writer, store, rng),
                    _ => CTAP_INVALID_PARAMETER,
                };
                shared.zeroize();
                status
            }
            _ => CTAP_INVALID_PARAMETER,
        }
    }

    fn set_or_change_pin<T: Platform>(
        &mut self,
        subcommand: i64,
        pin_auth: Option<&[u8]>,
        new_pin_encrypted: Option<&[u8]>,
        pin_hash_encrypted: Option<&[u8]>,
        shared: &[u8; 32],
        _writer: &mut Writer,
        store: &mut PersistentStore<T>,
        rng: &mut crate::commands::DeviceRng,
    ) -> u8 {
        let (Some(pin_auth), Some(new_pin_encrypted)) = (pin_auth, new_pin_encrypted) else {
            return CTAP_MISSING_PARAMETER;
        };
        if subcommand == 4 && pin_hash_encrypted.is_none() {
            return CTAP_MISSING_PARAMETER;
        }
        if new_pin_encrypted.len() < 64
            || new_pin_encrypted.len() > 256
            || new_pin_encrypted.len() % 16 != 0
        {
            return CTAP_PIN_POLICY;
        }
        if subcommand == 3 && pin_is_set(store) {
            return CTAP_NOT_ALLOWED;
        }
        if subcommand == 4 && !pin_is_set(store) {
            return CTAP_PIN_NOT_SET;
        }
        let mut expected = if subcommand == 3 {
            fido_crypto::hmac_sha256(shared, &[new_pin_encrypted])
        } else {
            fido_crypto::hmac_sha256(
                shared,
                &[new_pin_encrypted, pin_hash_encrypted.unwrap_or_default()],
            )
        };
        if pin_auth.len() != 16 || !constant_time_equal(&expected[..16], pin_auth) {
            expected.zeroize();
            return CTAP_PIN_AUTH_INVALID;
        }
        expected.zeroize();
        if subcommand == 4 {
            let pin_hash_encrypted = pin_hash_encrypted.unwrap_or_default();
            if pin_hash_encrypted.len() != 16 {
                return CTAP_INVALID_PARAMETER;
            }
            let Some(mut given) = fido_crypto::aes256_cbc(false, shared, pin_hash_encrypted) else {
                return CTAP_INVALID_PARAMETER;
            };
            if given.len() != 16 {
                given.zeroize();
                return CTAP_INVALID_PARAMETER;
            }
            let mut hash: [u8; 16] = match given.as_slice().try_into() {
                Ok(hash) => hash,
                Err(_) => {
                    given.zeroize();
                    return CTAP_INVALID_PARAMETER;
                }
            };
            given.zeroize();
            let result = self.verify_pin_hash(&hash, store, rng);
            hash.zeroize();
            if result != CTAP_OK {
                return result;
            }
        }
        let Some(mut padded) = fido_crypto::aes256_cbc(false, shared, new_pin_encrypted) else {
            return CTAP_OTHER;
        };
        let pin_len = padded
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(padded.len());
        if !(4..=63).contains(&pin_len) {
            padded.zeroize();
            return CTAP_PIN_POLICY;
        }
        let digest = Sha256::digest(&padded[..pin_len]);
        padded.zeroize();
        let mut pin_hash = [0u8; 16];
        pin_hash.copy_from_slice(&digest[..16]);
        let saved = save_pin_hash(store, &pin_hash);
        pin_hash.zeroize();
        if saved {
            self.forget_session(rng);
            CTAP_OK
        } else {
            CTAP_OTHER
        }
    }

    fn get_pin_token<T: Platform>(
        &mut self,
        pin_hash_encrypted: Option<&[u8]>,
        shared: &[u8; 32],
        writer: &mut Writer,
        store: &mut PersistentStore<T>,
        rng: &mut crate::commands::DeviceRng,
    ) -> u8 {
        let Some(pin_hash_encrypted) = pin_hash_encrypted else {
            return CTAP_MISSING_PARAMETER;
        };
        if pin_hash_encrypted.len() != 16 {
            return CTAP_MISSING_PARAMETER;
        }
        if !pin_is_set(store) {
            return CTAP_PIN_NOT_SET;
        }
        let Some(mut given) = fido_crypto::aes256_cbc(false, shared, pin_hash_encrypted) else {
            return CTAP_OTHER;
        };
        let Ok(mut hash) = <[u8; 16]>::try_from(given.as_slice()) else {
            given.zeroize();
            return CTAP_OTHER;
        };
        given.zeroize();
        let status = self.verify_pin_hash(&hash, store, rng);
        hash.zeroize();
        if status != CTAP_OK {
            return status;
        }
        let Some(mut encrypted) = fido_crypto::aes256_cbc(true, shared, &self.pin_token) else {
            return CTAP_OTHER;
        };
        writer.map(1);
        writer.int(2);
        writer.bytes(&encrypted);
        encrypted.zeroize();
        CTAP_OK
    }

    fn verify_pin_hash<T: Platform>(
        &mut self,
        given: &[u8; 16],
        store: &mut PersistentStore<T>,
        rng: &mut crate::commands::DeviceRng,
    ) -> u8 {
        let retries = pin_retries(store);
        if retries == 0 {
            return CTAP_PIN_BLOCKED;
        }
        if self.failures_since_boot >= 3 {
            return CTAP_PIN_AUTH_BLOCKED;
        }
        set_pin_retries(store, retries - 1);
        let Some(mut stored) = read_pin_hash(store) else {
            return CTAP_PIN_NOT_SET;
        };
        let valid = constant_time_equal(&stored, given);
        stored.zeroize();
        if !valid {
            self.new_key_agreement(rng);
            self.failures_since_boot = self.failures_since_boot.saturating_add(1);
            if retries - 1 == 0 {
                return CTAP_PIN_BLOCKED;
            }
            if self.failures_since_boot >= 3 {
                return CTAP_PIN_AUTH_BLOCKED;
            }
            return CTAP_PIN_INVALID;
        }
        set_pin_retries(store, 8);
        self.failures_since_boot = 0;
        CTAP_OK
    }

    fn reset<T: Platform>(
        &mut self,
        store: &mut PersistentStore<T>,
        rng: &mut crate::commands::DeviceRng,
    ) -> Result<(), ()> {
        let revision = store
            .read_u32(&PASSKEY_NAMESPACE, &esp_nvs::Key::from_str("rev"))
            .ok()
            .flatten()
            .unwrap_or(0)
            .wrapping_add(1);
        store.erase_namespace(&PASSKEY_NAMESPACE).map_err(|_| ())?;
        let mut master = [0u8; 32];
        rng.fill_random(&mut master);
        store.set_resident_sequence(0);
        let result = store
            .write_blob(
                &PASSKEY_NAMESPACE,
                &esp_nvs::Key::from_str("master"),
                &master,
            )
            .and_then(|()| {
                store.write_u32(&PASSKEY_NAMESPACE, &esp_nvs::Key::from_str("rev"), revision)
            });
        master.zeroize();
        result.map_err(|_| ())?;
        self.failures_since_boot = 0;
        self.forget_session(rng);
        self.new_key_agreement(rng);
        Ok(())
    }
}

impl Drop for Ctap {
    fn drop(&mut self) {
        self.pin_token.zeroize();
        self.ka_private.zeroize();
        self.ka_public.zeroize();
        self.next_assertion = None;
    }
}

async fn wait_presence<T: Platform>(
    store: &mut PersistentStore<T>,
    button: &Boot,
) -> bool {
    let automatic = store
        .read_u32(&PASSKEY_NAMESPACE, &esp_nvs::Key::from_str("touch"))
        .ok()
        .flatten()
        .unwrap_or(0)
        == 1;
    if automatic {
        return true;
    }
    #[cfg(feature = "chip-esp32")]
    return button.allowed(30).await;
    #[cfg(not(feature = "chip-esp32"))]
    return pressed(button).await;
}

#[cfg(not(feature = "chip-esp32"))]
async fn pressed(button: &Boot) -> bool {
    let _claim = crate::claim::BootClaim::new();
    crate::led::wink();
    let mut released = !button.is_low();
    let mut elapsed = 0;
    while elapsed < 30_000 {
        if elapsed > 0 && elapsed % 500 == 0 {
            crate::led::wink();
        }
        let down = button.is_low();
        if !down {
            released = true;
        } else if released {
            return true;
        }
        Timer::after_millis(10).await;
        elapsed += 10;
    }
    false
}

fn read_cose_public(reader: &mut Reader<'_>) -> Option<[u8; 64]> {
    let pairs = reader.map()?;
    let mut public = [0u8; 64];
    let mut have_x = false;
    let mut have_y = false;
    for _ in 0..pairs {
        let key = reader.int()?;
        if key == -2 || key == -3 {
            let bytes = reader.bytes()?;
            if bytes.len() != 32 {
                return None;
            }
            let offset = if key == -2 { 0 } else { 32 };
            public[offset..offset + 32].copy_from_slice(bytes);
            if key == -2 {
                have_x = true;
            } else {
                have_y = true;
            }
        } else if !reader.skip() {
            return None;
        }
    }
    (have_x && have_y).then_some(public)
}

fn put_cose_public(writer: &mut Writer, public: &[u8; 64], algorithm: i64) {
    writer.map(5);
    writer.int(1);
    writer.int(2);
    writer.int(3);
    writer.int(algorithm);
    writer.int(-1);
    writer.int(1);
    writer.int(-2);
    writer.bytes(&public[..32]);
    writer.int(-3);
    writer.bytes(&public[32..]);
}

/// The check part of a credential ID. Level 1 (no credProtect) keeps the
/// original form, so passkeys made before stay valid.
fn credential_tag(master: &[u8; 32], rp_id_hash: &[u8], nonce: &[u8], level: u8) -> [u8; 32] {
    if level <= 1 {
        fido_crypto::hmac_sha256(master, &[b"tag", rp_id_hash, nonce])
    } else {
        fido_crypto::hmac_sha256(master, &[b"tag", rp_id_hash, nonce, &[level]])
    }
}

fn credential_id_valid<T: Platform>(
    store: &mut PersistentStore<T>,
    credential_id: &[u8],
    rp_id_hash: &[u8; 32],
) -> bool {
    if credential_id.len() != 33 || !(1..=3).contains(&credential_id[0]) {
        return false;
    }
    let Some(mut master) = resident::master_key(store) else {
        return false;
    };
    let tag = credential_tag(&master, rp_id_hash, &credential_id[1..17], credential_id[0]);
    master.zeroize();
    constant_time_equal(&tag[..16], &credential_id[17..])
}

fn hash_parts(left: &[u8], right: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(left);
    hash.update(right);
    hash.finalize().into()
}

fn pin_is_set<T: Platform>(store: &mut PersistentStore<T>) -> bool {
    let Some(mut hash) = read_pin_hash(store) else {
        return false;
    };
    hash.zeroize();
    true
}

fn read_pin_hash<T: Platform>(store: &mut PersistentStore<T>) -> Option<[u8; 16]> {
    let mut blob = store
        .read_blob(&PASSKEY_NAMESPACE, &esp_nvs::Key::from_str("pin"))
        .ok()??;
    if blob.len() != 16 {
        blob.zeroize();
        return None;
    }
    let hash = blob.as_slice().try_into().ok();
    blob.zeroize();
    hash
}

fn save_pin_hash<T: Platform>(store: &mut PersistentStore<T>, hash: &[u8; 16]) -> bool {
    store
        .write_blob(&PASSKEY_NAMESPACE, &esp_nvs::Key::from_str("pin"), hash)
        .and_then(|()| set_pin_retries(store, 8))
        .and_then(|()| bump_revision(store))
        .is_ok()
}

fn pin_retries<T: Platform>(store: &mut PersistentStore<T>) -> u8 {
    store
        .read_u32(&PASSKEY_NAMESPACE, &esp_nvs::Key::from_str("retries"))
        .ok()
        .flatten()
        .unwrap_or(8) as u8
}

fn set_pin_retries<T: Platform>(
    store: &mut PersistentStore<T>,
    retries: u8,
) -> Result<(), esp_nvs::error::Error> {
    store.write_u32(
        &PASSKEY_NAMESPACE,
        &esp_nvs::Key::from_str("retries"),
        retries as u32,
    )
}

fn bump_revision<T: Platform>(store: &mut PersistentStore<T>) -> Result<(), esp_nvs::error::Error> {
    let revision = store
        .read_u32(&PASSKEY_NAMESPACE, &esp_nvs::Key::from_str("rev"))?
        .unwrap_or(0);
    store.write_u32(
        &PASSKEY_NAMESPACE,
        &esp_nvs::Key::from_str("rev"),
        revision.wrapping_add(1),
    )
}

fn constant_time_equal(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right)
        .fold(0u8, |diff, (left, right)| diff | (*left ^ *right))
        == 0
}
