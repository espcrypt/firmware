use alloc::string::String;
use core::{
    cell::{Cell, RefCell},
    sync::atomic::{AtomicBool, AtomicI32, AtomicU32, Ordering},
};

use embassy_executor::Spawner;
use embassy_futures::select::{Either3, select3};
use embassy_net::{
    Runner, Stack, StackResources,
    tcp::{Error, TcpSocket, TcpWriter},
    udp::{PacketMetadata, UdpSocket},
};
use embassy_sync::{
    blocking_mutex::{Mutex, raw::CriticalSectionRawMutex},
    signal::Signal,
};
use embassy_time::{Duration, Instant, Timer, with_timeout};
use embedded_io_async::{ErrorType, Write};
use espcrypt_protocol::pace::{LATE_MS, Pace, WHOLE};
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

type Shared = SharedDeviceCommands<crate::layout::Board>;

static CONNECTED: AtomicBool = AtomicBool::new(false);
static ADDRESS: AtomicU32 = AtomicU32::new(0);
static ACTIVE: AtomicBool = AtomicBool::new(false);
static TRAFFIC: Signal<CriticalSectionRawMutex, ()> = Signal::new();
static PACE: Mutex<CriticalSectionRawMutex, Cell<Pace>> = Mutex::new(Cell::new(Pace::new()));
static SIGNAL: AtomicI32 = AtomicI32::new(0);
const PATIENCE: Duration = Duration::from_secs(6);
const POWER_AFTER: u32 = 3;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(12);
// After a restart the router often still has the old connection and refuses the
// first attempts: these follow each other quickly, only later ones wait longer.
const QUICK_ATTEMPTS: u32 = 6;
const ADDRESS_WAIT: Duration = Duration::from_secs(10);
/// On the network but without an address for this long: the radio starts over.
const NO_ADDRESS: Duration = Duration::from_secs(60);
const AWAKE_AFTER_TRAFFIC: Duration = Duration::from_millis(300);
const LINK_CHECK: Duration = Duration::from_secs(5);
/// In degrees, of the chip itself: a plastic case around it stays some ten
/// degrees cooler, and PLA gets soft from about 55. From WARM on the radio
/// sleeps longer. From HOT on it is off until the chip is COOL again.
const WARM: f32 = 58.0;
const HOT: f32 = 68.0;
const COOL: f32 = 60.0;
/// One odd reading of the sensor changes nothing.
const HOT_CHECKS: u32 = 3;
const SHORTEST_REST: Duration = Duration::from_secs(60);
static CONTROLLER: StaticCell<EspWifiController<'static>> = StaticCell::new();
#[cfg(not(feature = "chip-esp32"))]
static RESOURCES: StaticCell<StackResources<{ SESSIONS + 4 }>> = StaticCell::new();

/// A Wi-Fi network and its password; an open one has none.
pub struct Network {
    pub ssid: String,
    pub password: String,
}

impl Drop for Network {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

/// For when the first network is not there, such as the hotspot of a phone.
static SPARE: Mutex<CriticalSectionRawMutex, RefCell<Option<Network>>> = Mutex::new(RefCell::new(None));
/// The board is on the spare one, or tries to be.
static ON_SPARE: AtomicBool = AtomicBool::new(false);
/// So often in a row the same network is tried when there is another.
const TRIES: u32 = 3;

pub fn set_spare(spare: Option<Network>) {
    SPARE.lock(|place| *place.borrow_mut() = spare);
}

pub fn on_spare() -> bool {
    connected() && ON_SPARE.load(Ordering::Relaxed)
}

/// Makes the radio use the first network, or the spare one when there is one.
fn choose(wifi: &mut WifiController<'static>, first: &Network, spare: bool) -> bool {
    let set = |wifi: &mut WifiController<'static>, network: &Network| {
        let auth_method = if network.password.is_empty() { AuthMethod::None } else { AuthMethod::WPA2Personal };
        wifi.set_configuration(&Configuration::Client(ClientConfiguration {
            ssid: network.ssid.clone(),
            password: network.password.clone(),
            auth_method,
            ..Default::default()
        }))
        .is_ok()
    };
    let on = spare && SPARE.lock(|place| place.borrow().as_ref().is_some_and(|spare| set(wifi, spare)));
    ON_SPARE.store(on, Ordering::Relaxed);
    on || set(wifi, first)
}

pub struct Settings {
    pub network: Network,
    pub spare: Option<Network>,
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

pub fn signal() -> i32 {
    if connected() { SIGNAL.load(Ordering::Relaxed) } else { 0 }
}

pub fn power() -> i8 {
    pace(|pace| pace.power())
}

fn pace<R>(change: impl FnOnce(&mut Pace) -> R) -> R {
    PACE.lock(|cell| {
        let mut pace = cell.get();
        let result = change(&mut pace);
        cell.set(pace);
        result
    })
}

struct Steady<'a> {
    inner: TcpWriter<'a>,
    waiting: usize,
}

impl Steady<'_> {
    async fn settle(&mut self) -> Result<(), Error> {
        let sent = core::mem::take(&mut self.waiting);
        if sent == 0 {
            return self.inner.flush().await;
        }
        let began = Instant::now();
        let mut flush = core::pin::pin!(self.inner.flush());
        if let Ok(done) = with_timeout(Duration::from_millis(LATE_MS), flush.as_mut()).await {
            pace(|pace| pace.arrived(sent, began.elapsed().as_millis(), Instant::now().as_millis()));
            return done;
        }
        late(sent);
        with_timeout(PATIENCE, flush).await.unwrap_or(Err(Error::ConnectionReset))
    }
}

/// For what this board itself calls.
#[cfg(feature = "chip-esp32")]
pub fn steady(inner: TcpWriter<'_>) -> impl Write + '_ {
    Steady { inner, waiting: 0 }
}

fn late(sent: usize) {
    pace(|pace| pace.late(sent, Instant::now().as_millis()));
    TRAFFIC.signal(());
}

impl ErrorType for Steady<'_> {
    type Error = Error;
}

impl Write for Steady<'_> {
    async fn write(&mut self, buf: &[u8]) -> Result<usize, Error> {
        let piece = pace(|pace| pace.piece());
        if piece >= WHOLE {
            let Ok(sent) = with_timeout(PATIENCE, self.inner.write(buf)).await else {
                late(WHOLE);
                return Err(Error::ConnectionReset);
            };
            let sent = sent?;
            self.waiting += sent;
            return Ok(sent);
        }
        if self.waiting >= piece {
            self.settle().await?;
        }
        let room = piece.saturating_sub(self.waiting).max(1).min(buf.len());
        let sent = self.inner.write(&buf[..room]).await?;
        self.waiting += sent;
        if self.waiting >= piece {
            self.settle().await?;
        }
        Ok(sent)
    }

    async fn flush(&mut self) -> Result<(), Error> {
        self.settle().await
    }
}

static COMMAND_RUNNING: AtomicBool = AtomicBool::new(false);

/// The radio does not sleep as long as this exists.
pub struct Awake {
    _bluetooth: crate::ble::Awake,
}

impl Drop for Awake {
    fn drop(&mut self) {
        COMMAND_RUNNING.store(false, Ordering::Relaxed);
    }
}

pub async fn wake_radio(settle: bool) -> Awake {
    let awake = Awake { _bluetooth: crate::ble::Awake::new() };
    COMMAND_RUNNING.store(true, Ordering::Relaxed);
    if active() {
        TRAFFIC.signal(());
        if settle {
            Timer::after_millis(20).await;
        }
    }
    awake
}

static TOO_WARM: AtomicBool = AtomicBool::new(false);

/// Wi-Fi is off for a while because the chip got too hot, for `status`.
pub fn too_warm() -> bool {
    TOO_WARM.load(Ordering::Relaxed)
}

/// Only the ESP32-S3 has its sensor in use, and gets this hot.
fn temperature() -> Option<f32> {
    #[cfg(feature = "chip-s3")]
    {
        crate::diag::chip_temperature().filter(|degrees| (5.0..125.0).contains(degrees))
    }
    #[cfg(not(feature = "chip-s3"))]
    {
        None
    }
}

#[derive(Default)]
struct Heat {
    warm: bool,
    hot: u32,
}

impl Heat {
    fn check(&mut self) {
        if let Some(degrees) = temperature() {
            self.warm = degrees >= if self.warm { WARM - 5.0 } else { WARM };
            self.hot = if degrees >= HOT { self.hot + 1 } else { 0 };
        }
    }

    fn too_much(&self) -> bool {
        self.hot >= HOT_CHECKS
    }

    fn sleep(&self) -> PowerSaveMode {
        if self.warm { PowerSaveMode::Maximum } else { PowerSaveMode::Minimum }
    }
}

/// Turns the radio off. Waits no longer than it takes: one that was off already
/// never says that it stopped, and the board would stay off the network until
/// somebody unplugs it.
async fn stop(wifi: &mut WifiController<'static>) {
    let _ = with_timeout(CONNECT_TIMEOUT, wifi.stop_async()).await;
}

/// Wi-Fi off until the chip has cooled down. Over USB everything goes on.
async fn cool_down(wifi: &mut WifiController<'static>, heat: &mut Heat) {
    TOO_WARM.store(true, Ordering::Relaxed);
    stop(wifi).await;
    CONNECTED.store(false, Ordering::Relaxed);
    keep_fast(false);
    let since = Instant::now();
    while since.elapsed() < SHORTEST_REST || temperature().is_some_and(|degrees| degrees > COOL) {
        Timer::after(LINK_CHECK).await;
    }
    *heat = Heat::default();
    TOO_WARM.store(false, Ordering::Relaxed);
}

fn keep_fast(_keep: bool) {
    #[cfg(feature = "chip-s3")]
    crate::clock::keep_fast(_keep);
}

/// The random numbers of the ESP32-S3 also get noise from its free running
/// 8 MHz clock, enough by itself according to Espressif: the radio gives none
/// while it sleeps or is off. Its ADC would put the temperature sensor off.
#[cfg(feature = "chip-s3")]
fn noise_from_clock() {
    const RNG_CLOCK: u32 = 1 << 15;
    esp_hal::peripherals::APB_CTRL::regs()
        .wifi_clk_en()
        .modify(|r, w| unsafe { w.bits(r.bits() | RNG_CLOCK) });
    esp_hal::peripherals::LPWR::regs()
        .clk_conf()
        .modify(|_, w| w.dig_clk8m_en().set_bit());
}

/// With wireless off the radio gets no power at all. The random numbers of
/// the chip then get their noise from another source than the radio.
#[cfg(not(feature = "chip-esp32"))]
pub fn keep_off(rng: Rng, adc: esp_hal::peripherals::ADC1<'static>) {
    #[cfg(feature = "chip-s3")]
    {
        let _ = adc;
        noise_from_clock();
    }
    // The others: that clock and the ADC. `rng` just reads the register.
    #[cfg(not(feature = "chip-s3"))]
    {
        let source = unsafe { esp_hal::peripherals::RNG::steal() };
        core::mem::forget(esp_hal::rng::Trng::new(source, adc));
    }
    // The ESP32-C6 has no such switch; its radio clocks stay off.
    #[cfg(any(feature = "chip-c3", feature = "chip-s3"))]
    {
        let power = |on: bool| {
            let rtc = esp_hal::peripherals::LPWR::regs();
            if on {
                rtc.dig_pwc().modify(|_, w| w.wifi_force_pd().clear_bit());
                rtc.dig_iso().modify(|_, w| w.wifi_force_iso().clear_bit());
            } else {
                rtc.dig_iso().modify(|_, w| w.wifi_force_iso().set_bit());
                rtc.dig_pwc().modify(|_, w| w.wifi_force_pd().set_bit());
            }
        };
        power(false);
        // Never at the cost of random numbers: if they stand still, the
        // radio keeps its power, though it is still not started.
        let mut rng = rng;
        let numbers: [u32; 16] = core::array::from_fn(|_| {
            esp_hal::delay::Delay::new().delay_micros(10);
            rng.random()
        });
        if (1..numbers.len()).any(|i| numbers[..i].contains(&numbers[i])) {
            power(true);
        } else {
            OFF.store(true, Ordering::Relaxed);
        }
    }
}

/// The radio has no power, for `status`.
pub fn powered_off() -> bool {
    OFF.load(Ordering::Relaxed)
}

static OFF: AtomicBool = AtomicBool::new(false);

pub fn init_radio(
    timer: esp_hal::timer::timg::Timer<'static>,
    rng: Rng,
) -> Option<&'static EspWifiController<'static>> {
    let controller = esp_wifi::init(timer, rng).ok()?;
    #[cfg(feature = "chip-s3")]
    noise_from_clock();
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
    #[cfg(feature = "chip-esp32")]
    OWN_PLACE.store(true, Ordering::Relaxed);
    let Ok((wifi, interfaces)) = esp_wifi::wifi::new(controller, radio) else {
        return false;
    };
    let sta = interfaces.sta;
    #[cfg(feature = "chip-esp32")]
    let ears = Ears { controller, sniffer: interfaces.sniffer, aside: Default::default() };
    #[cfg(not(feature = "chip-esp32"))]
    let ears = Ears;
    let seed = (u64::from(rng.random()) << 32) | u64::from(rng.random());
    // A lost request for an address is repeated after 2 and 1 seconds, not
    // after the default 10 and 5.
    let mut dhcp = embassy_net::DhcpConfig::default();
    dhcp.retry_config.discover_timeout = dhcp.retry_config.discover_timeout / 5;
    dhcp.retry_config.initial_request_timeout = dhcp.retry_config.initial_request_timeout / 5;
    let (stack, runner) = embassy_net::new(
        sta,
        embassy_net::Config::dhcpv4(dhcp),
        #[cfg(not(feature = "chip-esp32"))]
        RESOURCES.init(StackResources::new()),
        #[cfg(feature = "chip-esp32")]
        // One too few and the board starts again: next to the computers there
        // are the address, the two that tell where the board is, the tunnel to
        // a server, what that asks, what a page asks, and the firmware.
        alloc::boxed::Box::leak(alloc::boxed::Box::new(StackResources::<{ SESSIONS + 7 }>::new())),
        seed,
    );
    let Settings { network, spare, name, device_id } = settings;
    set_spare(spare);
    let spawned = spawner.spawn(link_task(wifi, network, ears)).is_ok()
        && spawner.spawn(net_task(runner)).is_ok()
        && spawner.spawn(address_task(stack)).is_ok()
        && spawner
            .spawn(crate::mdns::mdns_task(stack, name.clone(), device_id.clone(), chip_name(), PORT))
            .is_ok()
        && tailnet(spawner, stack, shared, &name, &device_id)
        && spawner.spawn(discovery_task(stack, name, device_id)).is_ok()
        && (0..SESSIONS).all(|_| spawner.spawn(server_task(stack, shared)).is_ok());
    #[cfg(feature = "chip-esp32")]
    let _ = spawner.spawn(crate::firmware::task(Some(stack), shared));
    ACTIVE.store(spawned, Ordering::Relaxed);
    spawned
}

#[cfg(feature = "chip-esp32")]
fn tailnet(spawner: &Spawner, stack: Stack<'static>, shared: &'static Shared, name: &str, device_id: &str) -> bool {
    spawner.spawn(crate::tailnet::task(stack, shared, name.into(), device_id.into())).is_ok()
}

#[cfg(not(feature = "chip-esp32"))]
fn tailnet(_: &Spawner, _: Stack<'static>, _: &'static Shared, _: &str, _: &str) -> bool {
    true
}

#[embassy_executor::task]
async fn link_task(mut wifi: WifiController<'static>, network: Network, mut ears: Ears) {
    if !choose(&mut wifi, &network, false) {
        return;
    }
    let mut failed = 0u32;
    let mut power = 0i8;
    let mut heat = Heat::default();
    loop {
        if esp_wifi::wifi::sta_state() == WifiState::StaConnected {
            failed = 0;
            // The radio sleeps only once there is an address: asleep it can
            // miss the router's answer.
            let waiting = embassy_time::Instant::now();
            while !connected()
                && waiting.elapsed() < ADDRESS_WAIT
                && esp_wifi::wifi::sta_state() == WifiState::StaConnected
            {
                Timer::after_millis(100).await;
            }
            keep_fast(false);
            let mut warm = heat.warm;
            let mut awake = wifi.set_power_saving(heat.sleep()).is_err();
            pace(|pace| pace.joined());
            let mut heard = None::<Instant>;
            let mut reached = Instant::now();
            while esp_wifi::wifi::sta_state() == WifiState::StaConnected {
                if connected() {
                    reached = Instant::now();
                } else if reached.elapsed() >= NO_ADDRESS {
                    stop(&mut wifi).await;
                    break;
                }
                if heard.is_none_or(|at| at.elapsed() >= LINK_CHECK) {
                    heard = Some(Instant::now());
                    if let Ok(rssi) = wifi.rssi() {
                        SIGNAL.store(rssi, Ordering::Relaxed);
                        pace(|pace| {
                            pace.heard(rssi);
                            pace.ease(rssi, Instant::now().as_millis());
                        });
                    }
                    heat.check();
                    if heat.too_much() {
                        cool_down(&mut wifi, &mut heat).await;
                        break;
                    }
                    if !awake && heat.warm != warm {
                        awake = wifi.set_power_saving(heat.sleep()).is_err();
                    }
                    warm = heat.warm;
                }
                set_power(&mut wifi, &mut power);
                #[cfg(feature = "chip-esp32")]
                if LOOK.try_take().is_some() {
                    look(&mut wifi).await;
                }
                #[cfg(feature = "chip-esp32")]
                match crate::sniff::wanted() {
                    Some(_) if crate::sniff::has_room() => break,
                    Some(false) => {
                        if !awake {
                            awake = wifi.set_power_saving(PowerSaveMode::None).is_ok();
                        }
                        if ears.aside.turn(&mut wifi, &mut ears.sniffer).await {
                            continue;
                        }
                    }
                    _ => ears.aside.end(&mut ears.sniffer),
                }
                let next = select3(
                    wifi.wait_for_event(WifiEvent::StaDisconnected),
                    TRAFFIC.wait(),
                    Timer::after(if awake { AWAKE_AFTER_TRAFFIC } else { LINK_CHECK }),
                )
                .await;
                match next {
                    Either3::Second(()) if !awake => {
                        awake = wifi.set_power_saving(PowerSaveMode::None).is_ok();
                    }
                    Either3::Third(()) if awake && !COMMAND_RUNNING.load(Ordering::Relaxed) => {
                        awake = wifi.set_power_saving(heat.sleep()).is_err();
                    }
                    _ => {}
                }
            }
            CONNECTED.store(false, Ordering::Relaxed);
            Timer::after_secs(1).await;
        }
        #[cfg(feature = "chip-esp32")]
        {
            ears.aside.end(&mut ears.sniffer);
            if crate::sniff::wanted().is_some() && crate::sniff::has_room() {
                wifi = ears.make_room(wifi, &network).await;
                failed = 0;
            }
        }
        heat.check();
        if heat.too_much() {
            cool_down(&mut wifi, &mut heat).await;
        }
        keep_fast(true);
        if !matches!(wifi.is_started(), Ok(true)) {
            if !matches!(with_timeout(CONNECT_TIMEOUT, wifi.start_async()).await, Ok(Ok(()))) {
                failed += 1;
                stop(&mut wifi).await;
                keep_fast(false);
                rest(&mut wifi, &mut ears, retry_after(failed)).await;
                continue;
            }
            power = 0;
            set_power(&mut wifi, &mut power);
        }
        let _ = wifi.set_power_saving(PowerSaveMode::None);
        match embassy_time::with_timeout(CONNECT_TIMEOUT, wifi.connect_async()).await {
            // The connected state can lag behind: without a pause this loop
            // would spin and starve every other task until the watchdog
            // resets the espvault.
            Ok(Ok(())) => Timer::after_millis(250).await,
            _ => {
                failed += 1;
                if failed % POWER_AFTER == 0 {
                    pace(|pace| pace.refused());
                }
                stop(&mut wifi).await;
                keep_fast(false);
                if failed % TRIES == 0 || failed > QUICK_ATTEMPTS {
                    let other = !ON_SPARE.load(Ordering::Relaxed);
                    choose(&mut wifi, &network, other);
                }
                rest(&mut wifi, &mut ears, retry_after(failed)).await;
            }
        }
    }
}

/// Waits so many seconds with nothing to do.
#[cfg(not(feature = "chip-esp32"))]
async fn rest(_: &mut WifiController<'static>, _: &mut Ears, seconds: u64) {
    Timer::after_secs(seconds).await;
}

/// Without a connection there is nothing that the tools can disturb.
#[cfg(feature = "chip-esp32")]
async fn rest(wifi: &mut WifiController<'static>, ears: &mut Ears, seconds: u64) {
    let tools = async {
        loop {
            crate::sniff::WAKE.wait().await;
            match crate::sniff::wanted() {
                Some(_) if crate::sniff::has_room() => return false,
                Some(false) => return true,
                _ => {}
            }
        }
    };
    match select3(Timer::after_secs(seconds), LOOK.wait(), tools).await {
        Either3::Second(()) => look(wifi).await,
        Either3::Third(true) if matches!(with_timeout(CONNECT_TIMEOUT, wifi.start_async()).await, Ok(Ok(()))) => {
            crate::sniff::run(&mut ears.sniffer).await;
        }
        _ => return,
    }
    stop(wifi).await;
}

/// The listening tools next to a connection, or in the place of it.
#[cfg(not(feature = "chip-esp32"))]
struct Ears;
#[cfg(feature = "chip-esp32")]
struct Ears {
    controller: &'static EspWifiController<'static>,
    sniffer: esp_wifi::wifi::Sniffer,
    aside: crate::sniff::Aside,
}

#[cfg(feature = "chip-esp32")]
impl Ears {
    /// Wi-Fi is gone for as long as somebody looks at what this radio cannot
    /// do next to it. All that uses the network stays, and finds it back.
    async fn make_room(&mut self, mut wifi: WifiController<'static>, network: &Network) -> WifiController<'static> {
        stop(&mut wifi).await;
        drop(wifi);
        hear(self.controller).await;
        loop {
            if esp_wifi_free_internal_heap() >= ENOUGH
                // Safe: the one before is gone.
                && let Ok((mut wifi, interfaces)) = esp_wifi::wifi::new(self.controller, unsafe { esp_hal::peripherals::WIFI::steal() })
                && choose(&mut wifi, network, ON_SPARE.load(Ordering::Relaxed))
            {
                self.sniffer = interfaces.sniffer;
                return wifi;
            }
            Timer::after_secs(2).await;
        }
    }
}

/// The radio does nothing else than what the tools want, as long as somebody
/// looks.
#[cfg(feature = "chip-esp32")]
pub async fn hear(controller: &EspWifiController<'_>) {
    while let Some(bluetooth) = crate::sniff::wanted() {
        if !hear_one(controller, bluetooth).await {
            crate::sniff::fail();
        }
    }
}

#[cfg(feature = "chip-esp32")]
async fn hear_one(controller: &EspWifiController<'_>, bluetooth: bool) -> bool {
    let own = if bluetooth && active() {
        let Some(place) = Place::claim().await else {
            REFUSED[0].store(FIXED.used() as u32, Ordering::Relaxed);
            REFUSED[1].store(esp_wifi_free_internal_heap() as u32, Ordering::Relaxed);
            return false;
        };
        Some(place)
    } else {
        None
    };
    // Without enough of it the radio does not come back with an error.
    let free = esp_wifi_free_internal_heap();
    if free < if own.is_some() { ENOUGH_BESIDES } else { ENOUGH } {
        REFUSED[1].store(free as u32, Ordering::Relaxed);
        return false;
    }
    if bluetooth { crate::scan::run(controller).await } else { sniff_on(controller).await }
}

/// The parts of the memory that Bluetooth needs, which are at fixed places. On
/// a board with Wi-Fi only the large pieces of the driver of that go there: so
/// without the driver they are free, whatever else the board does.
#[cfg(feature = "chip-esp32")]
struct Place([*mut u8; 2]);
#[cfg(feature = "chip-esp32")]
pub const PLACES: [(usize, usize); 2] = [(0x3FFB_0000, 0x3FFB_6388), (0x3FFB_8000, 0x3FFB_9A20)];
/// What is behind them, for everybody.
#[cfg(feature = "chip-esp32")]
pub const TAIL: (usize, usize) = (PLACES[1].1, 0x3FFC_0000);
/// Bluetooth has a few bytes in the middle of that.
#[cfg(feature = "chip-esp32")]
const HOLE: (usize, usize) = (0x3FFB_DB28, 0x3FFB_DB5C);
#[cfg(feature = "chip-esp32")]
pub static FIXED: esp_alloc::EspHeap = esp_alloc::EspHeap::empty();

/// Nobody ever gets those bytes. This has to be the first that takes something
/// there.
#[cfg(feature = "chip-esp32")]
pub fn keep_hole() {
    use core::alloc::{GlobalAlloc, Layout};
    let tail = |layout| unsafe { esp_alloc::HEAP.alloc_caps(esp_alloc::MemoryCapability::External.into(), layout) };
    // Safe: neither of them is empty.
    let (before, hole) = unsafe {
        (Layout::from_size_align_unchecked(HOLE.0 - TAIL.0, 4), Layout::from_size_align_unchecked(HOLE.1 - HOLE.0, 4))
    };
    let (first, kept) = (tail(before), tail(hole));
    HOLE_KEPT.store(kept as usize == HOLE.0, Ordering::Relaxed);
    unsafe { esp_alloc::HEAP.dealloc(first, before) };
}
/// The bytes above are kept, so Bluetooth can start.
#[cfg(feature = "chip-esp32")]
static HOLE_KEPT: AtomicBool = AtomicBool::new(false);
/// What the driver takes from this size on it gives back when it stops.
#[cfg(feature = "chip-esp32")]
const LARGE: usize = 1024;
/// Why Bluetooth could not have its places the last time: how much of them was
/// still in use, and how much there was for the rest.
#[cfg(feature = "chip-esp32")]
static REFUSED: [AtomicU32; 2] = [AtomicU32::new(0), AtomicU32::new(0)];
#[cfg(feature = "chip-esp32")]
pub fn refused() -> [u32; 2] {
    [0, 1].map(|i| REFUSED[i].load(Ordering::Relaxed))
}
/// Long-lived things of the radio, from before the driver, do not go there.
#[cfg(feature = "chip-esp32")]
static OWN_PLACE: AtomicBool = AtomicBool::new(false);

#[cfg(feature = "chip-esp32")]
impl Place {
    /// It only fits when nothing at all is there.
    const ALL: [core::alloc::Layout; 2] = [Self::all(0), Self::all(1)];

    const fn all(i: usize) -> core::alloc::Layout {
        match core::alloc::Layout::from_size_align(PLACES[i].1 - PLACES[i].0, 4) {
            Ok(all) => all,
            Err(_) => panic!(),
        }
    }
    /// The clocks of Bluetooth, which it shares with nothing.
    const CLOCKS: u32 = 0x0003_0800;

    fn clocks(on: bool) {
        critical_section::with(|_| {
            // Safe: nothing changes for the others.
            esp_hal::peripherals::DPORT::regs()
                .wifi_clk_en()
                .modify(|r, w| unsafe { w.bits(if on { r.bits() | Self::CLOCKS } else { r.bits() & !Self::CLOCKS }) });
        });
    }

    async fn claim() -> Option<Self> {
        use core::alloc::GlobalAlloc;
        if !HOLE_KEPT.load(Ordering::Relaxed) {
            return None;
        }
        // What the connections had there is gone a moment after them.
        for _ in 0..50 {
            // Safe: neither is nothing. The largest goes first, because it only
            // fits in one of the two.
            let places = Self::ALL.map(|all| unsafe { FIXED.alloc(all) });
            if places.iter().zip(PLACES).all(|(place, (start, _))| *place as usize == start) {
                Self::clocks(true);
                return Some(Self(places));
            }
            for (place, all) in places.into_iter().zip(Self::ALL) {
                unsafe { FIXED.dealloc(place, all) };
            }
            Timer::after_millis(100).await;
        }
        None
    }
}

#[cfg(feature = "chip-esp32")]
impl Drop for Place {
    fn drop(&mut self) {
        // Whatever the radio still does, it cannot write there any more.
        Self::clocks(false);
        for (place, all) in self.0.into_iter().zip(Self::ALL) {
            // Safe: it came from there, and Bluetooth is off.
            unsafe { core::alloc::GlobalAlloc::dealloc(&FIXED, place, all) };
        }
    }
}

#[cfg(feature = "chip-esp32")]
mod around {
    //! What networks there are, for the page where somebody picks one.

    use alloc::vec::Vec;

    use esp_wifi::wifi::AccessPointInfo;

    use super::*;

    /// A search takes some three seconds.
    const ENOUGH: Duration = Duration::from_secs(20);
    const MOST: usize = 24;

    /// Whoever has the radio looks around with it.
    pub static LOOK: Signal<CriticalSectionRawMutex, ()> = Signal::new();
    static FOUND: Signal<CriticalSectionRawMutex, Option<Vec<AccessPointInfo>>> = Signal::new();

    pub async fn look(wifi: &mut WifiController<'static>) {
        FOUND.signal(found(wifi).await);
    }

    async fn found(wifi: &mut WifiController<'static>) -> Option<Vec<AccessPointInfo>> {
        if !matches!(wifi.is_started(), Ok(true)) {
            with_timeout(CONNECT_TIMEOUT, wifi.start_async()).await.ok()?.ok()?;
        }
        with_timeout(CONNECT_TIMEOUT, wifi.scan_n_async(MOST)).await.ok()?.ok()
    }

    /// With a radio that does not do Wi-Fi now.
    pub async fn look_with(controller: &EspWifiController<'_>) {
        FOUND.signal(briefly(controller).await);
    }

    async fn briefly(controller: &EspWifiController<'_>) -> Option<Vec<AccessPointInfo>> {
        // Safe: nothing else has this part of the radio now.
        let radio = unsafe { esp_hal::peripherals::WIFI::steal() };
        // Safe: it is gone before the controller is.
        let controller: &'static EspWifiController<'static> = unsafe { core::mem::transmute(controller) };
        let (mut wifi, _interfaces) = esp_wifi::wifi::new(controller, radio).ok()?;
        wifi.set_configuration(&Configuration::Client(ClientConfiguration::default())).ok()?;
        let found = found(&mut wifi).await;
        stop(&mut wifi).await;
        found
    }

    pub async fn look_around() -> Option<Vec<AccessPointInfo>> {
        FOUND.reset();
        if active() || crate::ble::active() {
            LOOK.signal(());
            TRAFFIC.signal(());
            return with_timeout(ENOUGH, FOUND.wait()).await.ok()?;
        }
        crate::sniff::end();
        let _radio = RADIO.lock().await;
        // Safe: with wireless off nothing uses these.
        let timer = unsafe { esp_hal::peripherals::TIMG1::steal() };
        let rng = Rng::new(unsafe { esp_hal::peripherals::RNG::steal() });
        let controller = esp_wifi::init(esp_hal::timer::timg::TimerGroup::new(timer).timer0, rng).ok()?;
        briefly(&controller).await
    }
}
#[cfg(feature = "chip-esp32")]
pub use around::{LOOK, look_around, look_with};

/// With wireless off: for one that looks for networks or listens at a time.
#[cfg(feature = "chip-esp32")]
static RADIO: embassy_sync::mutex::Mutex<CriticalSectionRawMutex, ()> = embassy_sync::mutex::Mutex::new(());

/// A tool wants the radio, or something else of it.
#[cfg(feature = "chip-esp32")]
pub fn wake() {
    TRAFFIC.signal(());
}

/// So much memory has to be free for the radio to start.
#[cfg(feature = "chip-esp32")]
const ENOUGH: usize = 48 * 1024;
/// For Bluetooth when it already has its own place, and the timers run.
#[cfg(feature = "chip-esp32")]
const ENOUGH_BESIDES: usize = 26 * 1024;

/// Runs the listening tools (see crate::sniff) on a board with wireless off.
/// With wireless on whoever has the radio does that.
#[cfg(feature = "chip-esp32")]
#[embassy_executor::task]
pub async fn sniff_task() {
    loop {
        crate::sniff::WAKE.wait().await;
        // Somebody can leave the page and come back while it stops.
        while let Some(bluetooth) = crate::sniff::wanted() {
            let _radio = RADIO.lock().await;
            // Without enough of it the radio does not come back with an error.
            if esp_wifi_free_internal_heap() < ENOUGH {
                crate::sniff::fail();
                break;
            }
            // Safe: with wireless off nothing else uses these.
            let timer = unsafe { esp_hal::peripherals::TIMG1::steal() };
            let rng = Rng::new(unsafe { esp_hal::peripherals::RNG::steal() });
            let heard = match esp_wifi::init(esp_hal::timer::timg::TimerGroup::new(timer).timer0, rng) {
                Ok(controller) if bluetooth => crate::scan::run(&controller).await,
                Ok(controller) => sniff_on(&controller).await,
                Err(_) => false,
            };
            if !heard {
                crate::sniff::fail();
            }
        }
    }
}

#[cfg(feature = "chip-esp32")]
async fn sniff_on(controller: &EspWifiController<'_>) -> bool {
    // Safe: with wireless off nothing else uses the radio.
    let radio = unsafe { esp_hal::peripherals::WIFI::steal() };
    // Safe: it is gone before the controller is.
    let controller: &'static EspWifiController<'static> = unsafe { core::mem::transmute(controller) };
    let Ok((mut wifi, mut interfaces)) = esp_wifi::wifi::new(controller, radio) else { return false };
    let _ = wifi.set_configuration(&Configuration::Client(ClientConfiguration::default()));
    let started = matches!(with_timeout(CONNECT_TIMEOUT, wifi.start_async()).await, Ok(Ok(())));
    if started {
        crate::sniff::run(&mut interfaces.sniffer).await;
    }
    stop(&mut wifi).await;
    started
}
#[cfg(feature = "chip-esp32")]
use around::look;

fn set_power(wifi: &mut WifiController<'static>, now: &mut i8) {
    let wanted = power();
    if wanted != *now && wifi.set_max_tx_power(wanted).is_ok() {
        *now = wanted;
    }
}

/// Seconds to wait after this many failed attempts in a row. Every attempt has
/// the radio on for seconds, so without a router in reach they get rare.
fn retry_after(failed: u32) -> u64 {
    match failed.saturating_sub(QUICK_ATTEMPTS) {
        0 => 1,
        more => (1u64 << more.min(6)).min(60),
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
    #[cfg(feature = "chip-esp32")]
    {
        "ESP32"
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
        "firmware": env!("ESPCRYPT_FIRMWARE_NAME"),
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

// Several sessions at once: apps and TUIs on more than one computer can use
// the board, and a session the other side left without closing (the app was
// killed, the computer slept) never keeps a new one out while it times out.
//
// Five computers, and one place more for the next to come in on.
#[cfg(not(feature = "chip-esp32"))]
const SESSIONS: usize = 6;
/// Three computers here: there is less memory.
#[cfg(feature = "chip-esp32")]
const SESSIONS: usize = 4;
// Load and store apart: the ESP32-C3 has nothing that does both, and all
// sessions run on one executor, so nothing comes in between.
/// Sessions that have a computer now.
static TAKEN: AtomicU32 = AtomicU32::new(0);
/// The last place was taken: one session that is not in use has to end.
static CROWDED: AtomicBool = AtomicBool::new(false);

/// For a session that waits for its computer: whether it is the one to give
/// up its place. The app connects again by itself when it needs the board.
pub fn give_up_place() -> bool {
    let crowded = CROWDED.load(Ordering::Relaxed);
    CROWDED.store(false, Ordering::Relaxed);
    crowded
}

#[embassy_executor::task(pool_size = SESSIONS)]
async fn server_task(stack: Stack<'static>, shared: &'static Shared) {
    // On the heap, or a board on Bluetooth would miss this memory too.
    #[cfg(feature = "chip-esp32")]
    alloc::boxed::Box::pin(serve_computers(stack, shared)).await;
    #[cfg(not(feature = "chip-esp32"))]
    serve_computers(stack, shared).await;
}

async fn serve_computers(stack: Stack<'static>, shared: &'static Shared) {
    // The computer sends no more than fits in here before it hears something
    // back: files for the memory card come in over a board with a screen, so
    // there it is two whole packets.
    let mut rx = [0u8; if cfg!(feature = "chip-esp32") { 2920 } else { 2048 }];
    let mut tx = [0u8; 3072];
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
        let taken = TAKEN.load(Ordering::Relaxed) + 1;
        TAKEN.store(taken, Ordering::Relaxed);
        if taken >= SESSIONS as u32 {
            CROWDED.store(true, Ordering::Relaxed);
        }
        {
            let (mut reader, writer) = socket.split();
            let mut writer = Steady { inner: writer, waiting: 0 };
            alloc::boxed::Box::pin(crate::ws::serve(
                shared,
                &mut reader,
                &mut writer,
            ))
            .await;
        }
        TAKEN.store(TAKEN.load(Ordering::Relaxed) - 1, Ordering::Relaxed);
        CROWDED.store(false, Ordering::Relaxed);
        socket.close();
        let _ = embassy_time::with_timeout(Duration::from_secs(2), socket.flush()).await;
        socket.abort();
        drop(socket);
        rx.fill(0);
        tx.fill(0);
    }
}

/// Memory that only the radio uses. It lies between the fixed places that
/// Bluetooth has.
#[cfg(feature = "chip-esp32")]
pub static BETWEEN: esp_alloc::EspHeap = esp_alloc::EspHeap::empty();

#[unsafe(no_mangle)]
pub extern "C" fn esp_wifi_allocate_from_internal_ram(size: usize) -> *mut u8 {
    let total = size + 4;
    unsafe {
        let layout = core::alloc::Layout::from_size_align_unchecked(total, 4);
        let take = |heap: &esp_alloc::EspHeap| heap.alloc_caps(esp_alloc::MemoryCapability::Internal.into(), layout);
        #[cfg(feature = "chip-esp32")]
        let pointer = {
            // See Place. Something small can stay after the driver is gone.
            let own = OWN_PLACE.load(Ordering::Relaxed);
            let mut pointer = if own && size >= LARGE { take(&FIXED) } else { core::ptr::null_mut() };
            if pointer.is_null() {
                pointer = take(&BETWEEN);
            }
            if pointer.is_null() && own {
                pointer = esp_alloc::HEAP.alloc_caps(esp_alloc::MemoryCapability::External.into(), layout);
            }
            if pointer.is_null() {
                pointer = take(&esp_alloc::HEAP);
            }
            pointer
        };
        #[cfg(not(feature = "chip-esp32"))]
        let pointer = take(&esp_alloc::HEAP);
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
        let layout = core::alloc::Layout::from_size_align_unchecked(total, 4);
        // Each of them only takes back what is its own, but it also thinks
        // that of what begins right where it ends: so this one goes first.
        #[cfg(feature = "chip-esp32")]
        {
            if PLACES.iter().any(|(start, end)| (*start..*end).contains(&(base as usize))) {
                return FIXED.dealloc(base, layout);
            }
            BETWEEN.dealloc(base, layout);
        }
        esp_alloc::HEAP.dealloc(base, layout);
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn esp_wifi_free_internal_heap() -> usize {
    let free = esp_alloc::HEAP.free_caps(esp_alloc::MemoryCapability::Internal.into());
    #[cfg(feature = "chip-esp32")]
    let free = free + BETWEEN.free() + FIXED.free();
    free
}
