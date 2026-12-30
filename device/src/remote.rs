use alloc::boxed::Box;
use alloc::vec::Vec;

use embedded_io_async::{Read, Write};
use espcrypt_protocol::{AsyncLineHandler, SessionError, VaultSession};
use zeroize::Zeroize;

use crate::commands::{SharedDeviceCommands, SharedDeviceHandler, lock_shared};

/// The connection a session came in over.
#[derive(Clone, Copy)]
pub struct Way {
    /// One of `crate::usage::VIA_*`.
    via: u8,
    /// Whether this session has to give up its place.
    crowded: fn() -> bool,
}

pub const WIFI: Way = Way { via: crate::usage::VIA_WIFI, crowded: crate::wifi::give_up_place };
/// Through a server, to a computer that is not on this network.
#[cfg(feature = "chip-esp32")]
pub const TAILNET: Way = Way { via: crate::usage::VIA_TAILNET, crowded: || false };
pub const BLUETOOTH: Way = Way { via: crate::usage::VIA_BLUETOOTH, crowded: crate::ble::give_up_place };

/// The session ends when the computer sends nothing for this long. One that
/// left without closing (killed, asleep, another network) is otherwise only
/// noticed late, and its session keeps a place the next one needs. The app
/// asks for status more often, and connects again by itself.
const IDLE: embassy_time::Duration = embassy_time::Duration::from_secs(120);
/// The same before it has shown who it is.
const UNKNOWN: embassy_time::Duration = embassy_time::Duration::from_secs(30);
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

/// Lets a request grow in a few large steps: each time the old and the new one
/// are there together. Tells whether there is memory for it.
fn room_for_one(request: &mut Vec<u8>) -> bool {
    let length = request.len();
    if length < request.capacity() {
        return true;
    }
    let next = [HELLO_CAP, 4096, 8192, 12_288, REQUEST_CAP].into_iter().find(|step| *step > length).unwrap_or(length + 1);
    let mut larger = Vec::new();
    if larger.try_reserve_exact(next).is_err() {
        return false;
    }
    larger.extend_from_slice(request);
    // Over the cable it is not encrypted, so nothing of it stays behind.
    request.zeroize();
    *request = larger;
    true
}

/// Instead of an answer that there is no memory for, to the same question.
fn no_room(answer: &[u8]) -> Vec<u8> {
    let id = answer.iter().position(|byte| *byte == b',').unwrap_or(0);
    [&answer[..id], br#","ok":false,"error":"not enough free memory; try again","result":null}"#].concat()
}

/// The longest request over the cable.
#[cfg(feature = "chip-esp32")]
const CABLE_CAP: usize = 12_288;

/// One request over the cable, with the answer on the heap.
#[cfg(feature = "chip-esp32")]
async fn over_cable(handler: &mut SharedDeviceHandler<'static, crate::layout::Board>, request: &[u8]) -> Vec<u8> {
    let Ok(mut answer) = handler.handle(request).await;
    let mut out = Vec::new();
    if out.try_reserve_exact(answer.len() + 1).is_ok() {
        out.extend_from_slice(&answer);
    } else {
        out = no_room(&answer);
    }
    answer.as_mut_slice().fill(0);
    out
}

/// The cable of a board with little memory. What a request and its answer take
/// is only gone from it for as long as there is one: most of the time nothing
/// comes over the cable, and Wi-Fi and the memory card need it more.
#[cfg(feature = "chip-esp32")]
pub async fn serve_cable<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    handler: &mut SharedDeviceHandler<'static, crate::layout::Board>,
) {
    let mut request: Vec<u8> = Vec::new();
    let mut input = [0u8; 128];
    // The rest of a line that was too long goes by.
    let mut skips = false;
    loop {
        let count = match reader.read(&mut input).await {
            Ok(0) | Err(_) => return,
            Ok(count) => count,
        };
        for &byte in &input[..count] {
            let mut reply = match byte {
                b'\r' => continue,
                b'\n' if core::mem::take(&mut skips) || request.is_empty() => continue,
                b'\n' => {
                    let reply = Box::pin(over_cable(handler, &request)).await;
                    request.zeroize();
                    request = Vec::new();
                    reply
                }
                _ if skips => continue,
                _ if request.len() < CABLE_CAP && room_for_one(&mut request) => {
                    request.push(byte);
                    continue;
                }
                _ => {
                    let long = request.len() >= CABLE_CAP;
                    request.zeroize();
                    request = Vec::new();
                    skips = true;
                    match handler.too_large() {
                        Ok(answer) if long => Vec::from(answer.as_slice()),
                        _ => no_room(br#"{"id":0,"#),
                    }
                }
            };
            reply.push(b'\n');
            let sent = writer.write_all(&reply).await;
            reply.zeroize();
            if sent.is_err() || writer.flush().await.is_err() {
                return;
            }
            handler.after_response().await;
        }
        input.fill(0);
    }
}

impl SessionHandler {
    /// One request, answered with a reply on the heap.
    async fn handle_line(&mut self, request: &mut [u8]) -> Result<Vec<u8>, ()> {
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
                let Ok(plain) = session.decrypt(request) else {
                    return error_vec("authentication failed");
                };
                crate::harden::remote_request_started();
                let response = self.inner.handle(plain).await;
                crate::harden::remote_request_finished();
                plain.zeroize();
                let Ok(mut response) = response;
                let mut sealed = session.encrypt(&mut response);
                if matches!(sealed, Err(SessionError::Memory)) {
                    // The computer hears it, and asks again.
                    let mut short = no_room(&response);
                    response.as_mut_slice().fill(0);
                    drop(response);
                    sealed = session.encrypt(&mut short);
                } else {
                    response.as_mut_slice().fill(0);
                }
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

    async fn new(shared: &'static Shared, via: u8) -> Self {
        let passkey_ready = lock_shared(shared).await.passkey_ready();
        Self {
            shared,
            inner: SharedDeviceHandler::new(shared, passkey_ready).over(via),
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
pub async fn serve<R: Read, W: Write>(
    shared: &'static Shared,
    reader: &mut R,
    writer: &mut W,
    way: Way,
) {
    let mut handler = SessionHandler::new(shared, way.via).await;
    let mut request: Vec<u8> = Vec::new();
    // Each read tells the computer that there is room again.
    let mut input = [0u8; if cfg!(feature = "chip-esp32") { 512 } else { 128 }];
    'session: loop {
        let limit = if handler.ready() { IDLE } else { UNKNOWN };
        let since = embassy_time::Instant::now();
        let read = {
            let mut read = core::pin::pin!(reader.read(&mut input));
            loop {
                if let Ok(read) = embassy_time::with_timeout(QUIET_CHECK, read.as_mut()).await {
                    break read;
                }
                let quiet = since.elapsed();
                if quiet >= limit || (quiet >= QUIET && (way.crowded)()) {
                    break 'session;
                }
            }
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
                    let reply = Box::pin(handler.handle_line(&mut request)).await;
                    request.zeroize();
                    // A long one does not keep its memory. To make it smaller
                    // would need new memory, which may not be there.
                    if request.capacity() > HELLO_CAP {
                        request = Vec::new();
                    }
                    reply
                }
                _ if request.len() >= if handler.ready() { REQUEST_CAP } else { HELLO_CAP } => {
                    request.zeroize();
                    handler.close();
                    error_vec("message too large")
                }
                _ if !room_for_one(&mut request) => {
                    // The computer connects again, and the board goes on.
                    request.zeroize();
                    break 'session;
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
