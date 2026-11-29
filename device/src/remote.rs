use espcrypt_protocol::{AsyncLineHandler, VaultSession};
use heapless::Vec as FixedVec;
use zeroize::Zeroize;

use crate::commands::{SharedDeviceCommands, SharedDeviceHandler};

pub const REQUEST_CAP: usize = 20_480;
pub const RESPONSE_CAP: usize = 17_408;

type Shared = SharedDeviceCommands<esp_storage::FlashStorage>;

enum Phase {
    Hello,
    Finish(VaultSession),
    Ready(VaultSession),
    Closed,
}

pub struct SessionHandler {
    shared: &'static Shared,
    inner: SharedDeviceHandler<'static, esp_storage::FlashStorage>,
    phase: Phase,
}

fn line(mut bytes: alloc::vec::Vec<u8>) -> Result<FixedVec<u8, RESPONSE_CAP>, ()> {
    let out = FixedVec::from_slice(&bytes).map_err(|_| ());
    bytes.zeroize();
    out
}

fn error_line(reason: &'static str) -> Result<FixedVec<u8, RESPONSE_CAP>, ()> {
    line(VaultSession::error_line(reason).map_err(|_| ())?)
}

impl AsyncLineHandler<RESPONSE_CAP> for SessionHandler {
    type Error = ();

    async fn handle(&mut self, request: &[u8]) -> Result<FixedVec<u8, RESPONSE_CAP>, ()> {
        match core::mem::replace(&mut self.phase, Phase::Closed) {
            Phase::Hello => {
                let kid = match VaultSession::client_id(request) {
                    Ok(kid) => kid,
                    Err(error) => {
                        return error_line(VaultSession::wire_error(error).unwrap_or("bad hello"));
                    }
                };
                let material = self.shared.lock().await.session_material(&kid);
                let Some((mut key, device_id, secret, nonce)) = material else {
                    return error_line("unknown client");
                };
                let accepted = VaultSession::accept_hello(request, &key, &device_id, secret, nonce);
                key.zeroize();
                match accepted {
                    Ok((session, reply)) => {
                        self.phase = Phase::Finish(session);
                        line(reply)
                    }
                    Err(error) => error_line(VaultSession::wire_error(error).unwrap_or("bad hello")),
                }
            }
            Phase::Finish(mut session) => match session.finish(request) {
                Ok(reply) => {
                    self.phase = Phase::Ready(session);
                    line(reply)
                }
                Err(error) => error_line(VaultSession::wire_error(error).unwrap_or("authentication failed")),
            },
            Phase::Ready(mut session) => {
                let Ok(mut plain) = session.decrypt(request) else {
                    return error_line("authentication failed");
                };
                let response = self.inner.handle(&plain).await;
                plain.zeroize();
                let Ok(mut response) = response;
                let sealed = session.encrypt(&response);
                response.as_mut_slice().fill(0);
                let sealed = sealed.map_err(|_| ())?;
                self.phase = Phase::Ready(session);
                line(sealed)
            }
            Phase::Closed => Err(()),
        }
    }

    fn too_large(&mut self) -> Result<FixedVec<u8, RESPONSE_CAP>, ()> {
        self.phase = Phase::Closed;
        error_line("message too large")
    }

    async fn after_response(&mut self) {
        if matches!(self.phase, Phase::Ready(_)) {
            self.inner.after_response().await;
        }
    }
}

impl SessionHandler {
    pub async fn new(shared: &'static Shared) -> Self {
        let passkey_ready = shared.lock().await.passkey_ready();
        Self {
            shared,
            inner: SharedDeviceHandler::new(shared, passkey_ready),
            phase: Phase::Hello,
        }
    }

    pub fn close(&mut self) {
        self.phase = Phase::Closed;
    }
}
