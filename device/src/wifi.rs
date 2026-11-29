use alloc::string::String;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use embassy_executor::Spawner;
use embassy_net::{
    Runner, Stack, StackResources,
    tcp::TcpSocket,
    udp::{PacketMetadata, UdpSocket},
};
use embassy_time::{Duration, Timer};
use esp_hal::rng::Rng;
use esp_wifi::{
    EspWifiController,
    wifi::{AuthMethod, ClientConfiguration, Configuration, WifiController, WifiDevice, WifiEvent, WifiState},
};
use espcrypt_protocol::{AsyncLineHandler, VaultSession, serve_lines};
use heapless::Vec as FixedVec;
use static_cell::StaticCell;
use zeroize::Zeroize;

use crate::commands::{SharedDeviceCommands, SharedDeviceHandler};

pub const PORT: u16 = 7531;
const REQUEST_CAP: usize = 20_480;
const RESPONSE_CAP: usize = 17_408;

type Shared = SharedDeviceCommands<esp_storage::FlashStorage>;

static CONNECTED: AtomicBool = AtomicBool::new(false);
static ADDRESS: AtomicU32 = AtomicU32::new(0);
static ACTIVE: AtomicBool = AtomicBool::new(false);
static CONTROLLER: StaticCell<EspWifiController<'static>> = StaticCell::new();
static RESOURCES: StaticCell<StackResources<4>> = StaticCell::new();

pub struct Settings {
    pub ssid: String,
    pub password: String,
    pub name: String,
    pub device_id: String,
}

pub fn active() -> bool {
    ACTIVE.load(Ordering::Relaxed)
}

pub fn connected() -> bool {
    CONNECTED.load(Ordering::Relaxed)
}

pub fn address() -> String {
    if !connected() {
        return String::new();
    }
    let [a, b, c, d] = ADDRESS.load(Ordering::Relaxed).to_be_bytes();
    alloc::format!("{a}.{b}.{c}.{d}")
}

pub fn start(
    spawner: &Spawner,
    timer: esp_hal::timer::timg::Timer<'static>,
    mut rng: Rng,
    radio: esp_hal::peripherals::WIFI<'static>,
    settings: Settings,
    shared: &'static Shared,
) -> bool {
    let Ok(controller) = esp_wifi::init(timer, rng) else {
        return false;
    };
    let controller = CONTROLLER.init(controller);
    let Ok((wifi, interfaces)) = esp_wifi::wifi::new(controller, radio) else {
        return false;
    };
    let seed = (u64::from(rng.random()) << 32) | u64::from(rng.random());
    let (stack, runner) = embassy_net::new(
        interfaces.sta,
        embassy_net::Config::dhcpv4(Default::default()),
        RESOURCES.init(StackResources::new()),
        seed,
    );
    let Settings {
        ssid,
        password,
        name,
        device_id,
    } = settings;
    let spawned = spawner.spawn(link_task(wifi, ssid, password)).is_ok()
        && spawner.spawn(net_task(runner)).is_ok()
        && spawner.spawn(address_task(stack, shared)).is_ok()
        && spawner.spawn(discovery_task(stack, name, device_id)).is_ok()
        && spawner.spawn(server_task(stack, shared)).is_ok();
    ACTIVE.store(spawned, Ordering::Relaxed);
    spawned
}

#[embassy_executor::task]
async fn link_task(mut wifi: WifiController<'static>, ssid: String, mut password: String) {
    let auth_method = if password.is_empty() {
        AuthMethod::None
    } else {
        AuthMethod::WPA2Personal
    };
    let configuration = Configuration::Client(ClientConfiguration {
        ssid,
        password: password.clone(),
        auth_method,
        ..Default::default()
    });
    password.zeroize();
    if wifi.set_configuration(&configuration).is_err() {
        return;
    }
    drop(configuration);
    let mut backoff = 2u64;
    loop {
        if esp_wifi::wifi::sta_state() == WifiState::StaConnected {
            wifi.wait_for_event(WifiEvent::StaDisconnected).await;
            CONNECTED.store(false, Ordering::Relaxed);
            Timer::after_secs(1).await;
        }
        if !matches!(wifi.is_started(), Ok(true)) && wifi.start_async().await.is_err() {
            Timer::after_secs(backoff).await;
            continue;
        }
        match wifi.connect_async().await {
            Ok(()) => backoff = 2,
            Err(_) => {
                Timer::after_secs(backoff).await;
                backoff = (backoff * 2).min(30);
            }
        }
    }
}

#[embassy_executor::task]
async fn net_task(mut runner: Runner<'static, WifiDevice<'static>>) {
    runner.run().await
}

#[embassy_executor::task]
async fn address_task(stack: Stack<'static>, shared: &'static Shared) {
    let mut confirmed = false;
    loop {
        stack.wait_config_up().await;
        if let Some(config) = stack.config_v4() {
            ADDRESS.store(u32::from_be_bytes(config.address.address().octets()), Ordering::Relaxed);
            CONNECTED.store(true, Ordering::Relaxed);
            if !confirmed {
                confirmed = true;
                shared.lock().await.reset_wifi_boots();
            }
        }
        stack.wait_config_down().await;
        CONNECTED.store(false, Ordering::Relaxed);
    }
}

fn chip_name() -> &'static str {
    #[cfg(feature = "chip-c3")]
    {
        "ESP32-C3"
    }
    #[cfg(feature = "chip-c6")]
    {
        "ESP32-C6"
    }
    #[cfg(feature = "chip-s2")]
    {
        "ESP32-S2"
    }
    #[cfg(feature = "chip-s3")]
    {
        "ESP32-S3"
    }
}

#[embassy_executor::task]
async fn discovery_task(stack: Stack<'static>, name: String, device_id: String) {
    let mut rx_meta = [PacketMetadata::EMPTY; 4];
    let mut tx_meta = [PacketMetadata::EMPTY; 4];
    let mut rx = [0u8; 256];
    let mut tx = [0u8; 512];
    let reply = serde_json::to_vec(&serde_json::json!({
        "name": name,
        "id": device_id,
        "chip": chip_name(),
        "port": PORT,
        "firmware": if cfg!(feature = "passkey-store") { "espcrypt" } else { "espcrypt lite" },
    }))
    .unwrap_or_default();
    stack.wait_config_up().await;
    let mut socket = UdpSocket::new(stack, &mut rx_meta, &mut rx, &mut tx_meta, &mut tx);
    if socket.bind(PORT).is_err() {
        return;
    }
    let mut packet = [0u8; 64];
    loop {
        let Ok((count, from)) = socket.recv_from(&mut packet).await else {
            continue;
        };
        let query = &packet[..count];
        if query.starts_with(b"ESPCRYPT?") || query.starts_with(b"ESPVAULT?") {
            let _ = socket.send_to(&reply, from.endpoint).await;
        }
    }
}

enum Phase {
    Hello,
    Finish(VaultSession),
    Ready(VaultSession),
    Closed,
}

struct SessionHandler {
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

#[embassy_executor::task]
async fn server_task(stack: Stack<'static>, shared: &'static Shared) {
    let mut rx = [0u8; 4096];
    let mut tx = [0u8; 4096];
    loop {
        stack.wait_config_up().await;
        let mut socket = TcpSocket::new(stack, &mut rx, &mut tx);
        socket.set_timeout(Some(net_time::Duration::from_secs(180)));
        socket.set_keep_alive(Some(net_time::Duration::from_secs(30)));
        if socket.accept(PORT).await.is_err() {
            continue;
        }
        let passkey_ready = shared.lock().await.passkey_ready();
        let mut handler = SessionHandler {
            shared,
            inner: SharedDeviceHandler::new(shared, passkey_ready),
            phase: Phase::Hello,
        };
        {
            let (mut reader, mut writer) = socket.split();
            let _ = serve_lines::<REQUEST_CAP, RESPONSE_CAP, _, _, _>(
                &mut reader,
                &mut writer,
                &mut handler,
            )
            .await;
        }
        handler.phase = Phase::Closed;
        socket.close();
        let _ = embassy_time::with_timeout(Duration::from_secs(2), socket.flush()).await;
        socket.abort();
        drop(socket);
        rx.fill(0);
        tx.fill(0);
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn esp_wifi_allocate_from_internal_ram(size: usize) -> *mut u8 {
    let total = size + 4;
    unsafe {
        let pointer = esp_alloc::HEAP.alloc_caps(
            esp_alloc::MemoryCapability::Internal.into(),
            core::alloc::Layout::from_size_align_unchecked(total, 4),
        );
        if pointer.is_null() {
            return pointer;
        }
        *(pointer as *mut usize) = total;
        pointer.add(4)
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn esp_wifi_deallocate_internal_ram(pointer: *mut u8) {
    use core::alloc::GlobalAlloc;
    unsafe {
        let base = pointer.sub(4);
        let total = *(base as *const usize);
        esp_alloc::HEAP.dealloc(base, core::alloc::Layout::from_size_align_unchecked(total, 4));
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn esp_wifi_free_internal_heap() -> usize {
    esp_alloc::HEAP.free_caps(esp_alloc::MemoryCapability::Internal.into())
}
