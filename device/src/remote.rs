use alloc::boxed::Box;
use alloc::vec::Vec;

use embedded_io_async::{Read, Write};
use espcrypt_protocol::{AsyncLineHandler, VaultSession};
use zeroize::Zeroize;

use crate::commands::{SharedDeviceCommands, SharedDeviceHandler, lock_shared};

/// A session that was quiet this long can make place for another computer.
const QUIET: embassy_time::Duration = embassy_time::Duration::from_secs(15);
const QUIET_CHECK: embassy_time::Duration = embassy_time::Duration::from_secs(2);
const REQUEST_CAP: usize = 20_480;
/// Before a computer has shown who it is: a few of them must not be able to
/// use up the memory.
const HELLO_CAP: usize = 1024;

type Shared = SharedDeviceCommands<crate::layout::Board>;

enum Phase {
    Hello,
    Finish(VaultSession),
    Ready(VaultSession),
    Closed,
}

struct SessionHandler {
    shared: &'static Shared,
    inner: SharedDeviceHandler<'static, crate::layout::Board>,
    phase: Phase,
}

fn error_vec(reason: &'static str) -> Result<Vec<u8>, ()> {
    VaultSession::error_line(reason).map_err(|_| ())
}

impl SessionHandler {
    /// One request, answered with a reply on the heap.
    async fn handle_line(&mut self, request: &[u8]) -> Result<Vec<u8>, ()> {
        match core::mem::replace(&mut self.phase, Phase::Closed) {
            Phase::Hello => {
                let kid = match VaultSession::client_id(request) {
                    Ok(kid) => kid,
                    Err(error) => {
                        return error_vec(VaultSession::wire_error(error).unwrap_or("bad hello"));
                    }
                };
                let material = lock_shared(self.shared).await.session_material(&kid);
                let Some((mut key, device_id, secret, nonce)) = material else {
                    return error_vec("unknown client");
                };
                let accepted = VaultSession::accept_hello(request, &key, &device_id, secret, nonce);
                key.zeroize();
                match accepted {
                    Ok((session, reply)) => {
                        self.inner.from(kid);
                        self.phase = Phase::Finish(session);
                        Ok(reply)
                    }
                    Err(error) => error_vec(VaultSession::wire_error(error).unwrap_or("bad hello")),
                }
            }
            Phase::Finish(mut session) => match session.finish(request) {
                Ok(reply) => {
                    self.phase = Phase::Ready(session);
                    Ok(reply)
                }
                Err(error) => error_vec(VaultSession::wire_error(error).unwrap_or("authentication failed")),
            },
            Phase::Ready(mut session) => {
                let Ok(mut plain) = session.decrypt(request) else {
                    return error_vec("authentication failed");
                };
                crate::harden::remote_request_started();
                let response = self.inner.handle(&plain).await;
                crate::harden::remote_request_finished();
                plain.zeroize();
                let Ok(mut response) = response;
                let sealed = session.encrypt(&response);
                response.as_mut_slice().fill(0);
                let sealed = sealed.map_err(|_| ())?;
                self.phase = Phase::Ready(session);
                Ok(sealed)
            }
            Phase::Closed => Err(()),
        }
    }

    fn ready(&self) -> bool {
        matches!(self.phase, Phase::Ready(_))
    }

    async fn after_response(&mut self) {
        if self.ready() {
            self.inner.after_response().await;
        }
    }

    async fn new(shared: &'static Shared) -> Self {
        let passkey_ready = lock_shared(shared).await.passkey_ready();
        Self {
            shared,
            inner: SharedDeviceHandler::new(shared, passkey_ready).over(crate::usage::VIA_WIFI),
            phase: Phase::Hello,
        }
    }

    fn close(&mut self) {
        self.phase = Phase::Closed;
    }
}

/// A whole session over a byte stream (Bluetooth or Wi-Fi), until the computer
/// stops or the session ends. The request line and the reply live on the heap
/// and the reply is built in a boxed future, so a request does not need tens
/// of KB of stack: the stack is shared by every task, and running past its end
/// corrupted the tasks stored below it.
///
/// `idle`: end the session when the computer sends nothing for this long.
/// Over Wi-Fi a computer that left without closing (killed, asleep, another
/// network) is otherwise only noticed by TCP, and its session keeps a place
/// the next one needs. The app and the TUI ask for status every few seconds
/// and connect again by themselves when a session has ended.
pub async fn serve<R: Read, W: Write>(
    shared: &'static Shared,
    reader: &mut R,
    writer: &mut W,
    idle: Option<embassy_time::Duration>,
) {
    let mut handler = SessionHandler::new(shared).await;
    let mut request: Vec<u8> = Vec::new();
    let mut input = [0u8; 128];
    'session: loop {
        let read = match idle {
            Some(limit) => {
                let since = embassy_time::Instant::now();
                let mut read = core::pin::pin!(reader.read(&mut input));
                loop {
                    if let Ok(read) = embassy_time::with_timeout(QUIET_CHECK, read.as_mut()).await {
                        break read;
                    }
                    let quiet = since.elapsed();
                    if quiet >= limit || (quiet >= QUIET && crate::wifi::give_up_place()) {
                        break 'session;
                    }
                }
            }
            None => reader.read(&mut input).await,
        };
        let count = match read {
            Ok(0) | Err(_) => break,
            Ok(count) => count,
        };
        for &byte in &input[..count] {
            let reply = match byte {
                b'\r' => continue,
                b'\n' if request.is_empty() => continue,
                b'\n' => {
                    let reply = Box::pin(handler.handle_line(&request)).await;
                    request.zeroize();
                    reply
                }
                _ if request.len() >= if handler.ready() { REQUEST_CAP } else { HELLO_CAP } => {
                    request.zeroize();
                    handler.close();
                    error_vec("message too large")
                }
                _ => {
                    request.push(byte);
                    continue;
                }
            };
            let Ok(mut reply) = reply else {
                break 'session;
            };
            reply.push(b'\n');
            let sent = writer.write_all(&reply).await;
            reply.zeroize();
            if sent.is_err() || writer.flush().await.is_err() {
                break 'session;
            }
            handler.after_response().await;
        }
        input.fill(0);
    }
    input.fill(0);
    request.zeroize();
    handler.close();
}
