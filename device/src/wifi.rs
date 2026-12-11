use alloc::string::String;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use embassy_executor::Spawner;
use embassy_futures::select::{Either3, select3};
use embassy_net::{
    Runner, Stack, StackResources,
    tcp::TcpSocket,
    udp::{PacketMetadata, UdpSocket},
};
use embassy_sync::{blocking_mutex::raw::CriticalSectionRawMutex, signal::Signal};
use embassy_time::{Duration, Timer};
use esp_hal::rng::Rng;
use esp_wifi::{
    EspWifiController,
    config::PowerSaveMode,
    wifi::{AuthMethod, ClientConfiguration, Configuration, WifiController, WifiDevice, WifiEvent, WifiState},
};
use static_cell::StaticCell;
use zeroize::Zeroize;

use crate::commands::SharedDeviceCommands;

pub const PORT: u16 = 7531;

type Shared = SharedDeviceCommands<esp_storage::FlashStorage>;

static CONNECTED: AtomicBool = AtomicBool::new(false);
static ADDRESS: AtomicU32 = AtomicU32::new(0);
static ACTIVE: AtomicBool = AtomicBool::new(false);
static TRAFFIC: Signal<CriticalSectionRawMutex, ()> = Signal::new();
const MAX_TX_POWER: i8 = 34;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const AWAKE_AFTER_TRAFFIC: Duration = Duration::from_millis(1500);
static CONTROLLER: StaticCell<EspWifiController<'static>> = StaticCell::new();
static RESOURCES: StaticCell<StackResources<5>> = StaticCell::new();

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

static COMMAND_RUNNING: AtomicBool = AtomicBool::new(false);

pub async fn wake_radio() {
    COMMAND_RUNNING.store(true, Ordering::Relaxed);
    if active() {
        TRAFFIC.signal(());
        Timer::after_millis(20).await;
    }
    #[cfg(feature = "chip-s3")]
    if crate::ble::active() {
        esp_wifi::ble::hold_awake(true);
        Timer::after_millis(5).await;
    }
}

pub fn rest_radio() {
    COMMAND_RUNNING.store(false, Ordering::Relaxed);
    #[cfg(feature = "chip-s3")]
    if crate::ble::active() {
        esp_wifi::ble::hold_awake(false);
    }
}

pub fn init_radio(
    timer: esp_hal::timer::timg::Timer<'static>,
    rng: Rng,
) -> Option<&'static EspWifiController<'static>> {
    let controller = esp_wifi::init(timer, rng).ok()?;
    Some(CONTROLLER.init(controller))
}

pub fn start(
    spawner: &Spawner,
    controller: &'static EspWifiController<'static>,
    mut rng: Rng,
    radio: esp_hal::peripherals::WIFI<'static>,
    settings: Settings,
    shared: &'static Shared,
) -> bool {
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
        && spawner.spawn(address_task(stack)).is_ok()

        && spawner
            .spawn(crate::mdns::mdns_task(stack, name.clone(), device_id.clone(), chip_name(), PORT))
            .is_ok()
        && spawner.spawn(discovery_task(stack, name, device_id)).is_ok()
        && (0..SESSIONS).all(|_| spawner.spawn(server_task(stack, shared)).is_ok());
    ACTIVE.store(spawned, Ordering::Relaxed);
    spawned
}

struct Traffic<R>(R);

impl<R: embedded_io_async::Read> embedded_io_async::ErrorType for Traffic<R> {
    type Error = R::Error;
}

impl<R: embedded_io_async::Read> embedded_io_async::Read for Traffic<R> {
    async fn read(&mut self, buffer: &mut [u8]) -> Result<usize, Self::Error> {
        let count = self.0.read(buffer).await?;
        TRAFFIC.signal(());
        Ok(count)
    }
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
            while esp_wifi::wifi::sta_state() == WifiState::StaConnected {
                let next = select3(
                    wifi.wait_for_event(WifiEvent::StaDisconnected),
                    TRAFFIC.wait(),
                    Timer::after(AWAKE_AFTER_TRAFFIC),
                )
                .await;
                let _ = match next {
                    Either3::First(()) => Ok(()),
                    Either3::Second(()) => wifi.set_power_saving(PowerSaveMode::None),
                    Either3::Third(()) if COMMAND_RUNNING.load(Ordering::Relaxed) => Ok(()),
                    Either3::Third(()) => wifi.set_power_saving(PowerSaveMode::Minimum),
                };
            }
            CONNECTED.store(false, Ordering::Relaxed);
            Timer::after_secs(1).await;
        }
        if !matches!(wifi.is_started(), Ok(true)) {
            if wifi.start_async().await.is_err() {
                Timer::after_secs(backoff).await;
                continue;
            }
            let _ = wifi.set_power_saving(PowerSaveMode::Minimum);
            let _ = wifi.set_max_tx_power(MAX_TX_POWER);
        }
        let connected = embassy_time::with_timeout(CONNECT_TIMEOUT, wifi.connect_async()).await;
        let Ok(connected) = connected else {
            let _ = wifi.stop_async().await;
            Timer::after_secs(backoff).await;
            continue;
        };
        match connected {
            // The connected state can lag behind: without a pause this loop
            // would spin and starve every other task until the watchdog
            // resets the espvault.
            Ok(()) => {
                backoff = 2;
                Timer::after_secs(1).await;
            }
            Err(_) => {
                Timer::after_secs(backoff).await;
                backoff = (backoff * 2).min(30);
            }
        }
    }
}

pub async fn config_up(stack: Stack<'static>) {
    while !stack.is_config_up() {
        Timer::after_millis(250).await;
    }
}

pub async fn address_lost(stack: Stack<'static>, address: embassy_net::Ipv4Address) {
    while stack.is_link_up()
        && stack.config_v4().is_some_and(|config| config.address.address() == address)
    {
        Timer::after_secs(1).await;
    }
}

#[embassy_executor::task]
async fn net_task(mut runner: Runner<'static, WifiDevice<'static>>) {
    runner.run().await
}

#[embassy_executor::task]
async fn address_task(stack: Stack<'static>) {
    loop {
        config_up(stack).await;
        if let Some(config) = stack.config_v4() {
            let address = config.address.address();
            ADDRESS.store(u32::from_be_bytes(address.octets()), Ordering::Relaxed);
            CONNECTED.store(true, Ordering::Relaxed);
            address_lost(stack, address).await;
            CONNECTED.store(false, Ordering::Relaxed);
        }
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
        "host": crate::mdns::host_name(&device_id),
        "chip": chip_name(),
        "port": PORT,
        "firmware": if cfg!(feature = "passkey-store") { "espcrypt" } else { "espcrypt lite" },
    }))
    .unwrap_or_default();
    config_up(stack).await;
    let mut socket = UdpSocket::new(stack, &mut rx_meta, &mut rx, &mut tx_meta, &mut tx);
    if socket.bind(PORT).is_err() {
        return;
    }
    let mut packet = [0u8; 64];
    loop {
        let Ok((count, from)) = socket.recv_from(&mut packet).await else {
            Timer::after_millis(50).await;
            continue;
        };
        let query = &packet[..count];
        if query.starts_with(b"ESPCRYPT?") || query.starts_with(b"ESPVAULT?") {
            let _ = socket.send_to(&reply, from.endpoint).await;
        }
    }
}

// Two sessions at once: the app and the TUI can both use the board, and a
// session the other side left without closing (the app was killed, the
// computer slept) never keeps a new one out while it times out.
const SESSIONS: usize = 2;

#[embassy_executor::task(pool_size = SESSIONS)]
async fn server_task(stack: Stack<'static>, shared: &'static Shared) {
    let mut rx = [0u8; 4096];
    let mut tx = [0u8; 4096];
    loop {
        config_up(stack).await;
        let mut socket = TcpSocket::new(stack, &mut rx, &mut tx);
        // A gone peer shows within ~a minute: a probe every 10 s, and the
        // socket gives up when nothing comes back before the time-out.
        socket.set_timeout(Some(net_time::Duration::from_secs(60)));
        socket.set_keep_alive(Some(net_time::Duration::from_secs(10)));
        if socket.accept(PORT).await.is_err() {
            Timer::after_millis(500).await;
            continue;
        }
        TRAFFIC.signal(());
        {
            let (reader, mut writer) = socket.split();
            let mut reader = Traffic(reader);
            alloc::boxed::Box::pin(crate::remote::serve(
                shared,
                &mut reader,
                &mut writer,
                Some(Duration::from_secs(120)),
            ))
            .await;
        }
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
