//! Bluetooth LE instead of Wi-Fi: the radio does one of the two. It is slower
//! and the chip stays cooler. The radio sleeps while no computer is connected.
//!
//! Bluetooth only carries bytes. What goes over it is the same session as over
//! Wi-Fi (`remote::serve`): only a computer that was paired with this board
//! over USB can open one, both sides prove they hold the pairing key, and
//! every message is encrypted and authenticated with keys from a fresh key
//! exchange. Who listens, or pretends to be either side, learns nothing.
//!
//! The service has two characteristics: the computer writes to RX, the board
//! notifies on TX. Lines end in a newline, as on USB and Wi-Fi.

use alloc::{boxed::Box, string::String, vec::Vec};
use core::{
    cell::Cell,
    sync::atomic::{AtomicBool, AtomicI32, AtomicU32, Ordering},
};

use bt_hci::cmd::le::LeSetDataLength;
use bt_hci::controller::ExternalController;
use embassy_futures::{
    join::{join, join_array},
    select::select4,
};
#[cfg(feature = "chip-esp32")]
use embassy_futures::select::{Either3, select3};
use embassy_sync::{blocking_mutex::raw::NoopRawMutex, mutex::Mutex, pipe::Pipe};
use embassy_time::{Duration, Instant, Timer, with_timeout};
use esp_wifi::{EspWifiController, ble::controller::BleConnector};
use trouble_host::att::{AttClient, AttReq};
use trouble_host::prelude::*;
use zeroize::Zeroize;

use crate::commands::SharedDeviceCommands;
use crate::crash::{Stage, stage};

type Shared = SharedDeviceCommands<crate::layout::Board>;
type Controller = ExternalController<BleConnector<'static>, 20>;
type Host<'a> = Stack<'a, Controller, Pool>;

/// Computers at once, with one place more for the next to come in on.
#[cfg(not(feature = "chip-c6"))]
const PLACES: usize = 4;
/// The controller of the ESP32-C6 is set up for two.
#[cfg(feature = "chip-c6")]
const PLACES: usize = 2;
const CHUNK: usize = 244;

/// How long the board is easy to find after a start or a lost connection.
const EASY_TO_FIND: Duration = Duration::from_secs(30);

static ACTIVE: AtomicBool = AtomicBool::new(false);
static SIGNAL: AtomicI32 = AtomicI32::new(0);
/// Connections that are open now.
static TAKEN: AtomicU32 = AtomicU32::new(0);
/// The last place was taken: a session that is not in use has to end.
static CROWDED: AtomicBool = AtomicBool::new(false);

pub fn active() -> bool {
    ACTIVE.load(Ordering::Relaxed)
}

pub fn connected() -> bool {
    TAKEN.load(Ordering::Relaxed) > 0
}

pub fn signal() -> i32 {
    if connected() { SIGNAL.load(Ordering::Relaxed) } else { 0 }
}

/// As `wifi::give_up_place`.
pub fn give_up_place() -> bool {
    CROWDED.load(Ordering::Relaxed) && {
        CROWDED.store(false, Ordering::Relaxed);
        true
    }
}

// All tasks run on one executor, so a load and a store do not need to be one
// step. The ESP32-C3 has nothing that makes them one.
fn add(counter: &AtomicU32, by: i32) -> u32 {
    let now = counter.load(Ordering::Relaxed).wrapping_add_signed(by);
    counter.store(now, Ordering::Relaxed);
    now
}

/// What happened since the start, for `radio_get`.
static STATS: [AtomicU32; 9] = [const { AtomicU32::new(0) }; 9];
const ADVERTISED: usize = 0;
const ADVERTISE_FAILED: usize = 1;
const ACCEPTED: usize = 2;
const ACCEPT_FAILED: usize = 3;
const LOST: usize = 4;
const LAST_REASON: usize = 5;
const RUNNER_FAILED: usize = 6;
const NOTIFY_FAILED: usize = 7;
const SESSIONS_ENDED: usize = 8;

pub fn stats() -> [u32; 9] {
    core::array::from_fn(|i| STATS[i].load(Ordering::Relaxed))
}

static STARTED: AtomicBool = AtomicBool::new(false);
static AWAKE: AtomicU32 = AtomicU32::new(0);

/// The radio does not sleep as long as one of these exists.
pub struct Awake;

impl Awake {
    pub fn new() -> Self {
        if add(&AWAKE, 1) == 1 {
            allow_sleep(false);
        }
        Self
    }
}

impl Drop for Awake {
    fn drop(&mut self) {
        if add(&AWAKE, -1) == 0 {
            allow_sleep(true);
        }
    }
}

/// Only the ESP32-S3 lets its Bluetooth radio sleep; it is the one that gets
/// warm.
fn allow_sleep(_allowed: bool) {
    #[cfg(feature = "chip-s3")]
    if STARTED.load(Ordering::Relaxed) {
        esp_wifi::ble::set_sleep_allowed(_allowed);
    }
}

#[gatt_server(connections_max = PLACES, packet_type = Pool)]
struct Server {
    link: Link,
}

#[gatt_service(uuid = "6e5f0001-8b2a-4c3e-9a51-7a3c1d2e4f60")]
struct Link {
    /// Computer to board.
    #[characteristic(uuid = "6e5f0002-8b2a-4c3e-9a51-7a3c1d2e4f60", write, write_without_response, value = [0u8; CHUNK])]
    rx: [u8; CHUNK],
    /// Board to computer.
    #[characteristic(uuid = "6e5f0003-8b2a-4c3e-9a51-7a3c1d2e4f60", notify)]
    tx: heapless08::Vec<u8, CHUNK>,
}

/// The first of the UUIDs above, in the order Bluetooth sends it.
const SERVICE: [u8; 16] = 0x6e5f0001_8b2a_4c3e_9a51_7a3c1d2e4f60u128.to_le_bytes();

/// The device ID as bytes: the six of the chip's own address.
fn id_bytes(device_id: &str) -> [u8; 6] {
    core::array::from_fn(|i| {
        device_id.get(i * 2..i * 2 + 2).and_then(|pair| u8::from_str_radix(pair, 16).ok()).unwrap_or(0x5a)
    })
}

/// A fixed address made from the device ID, so that a computer knows the board
/// again.
fn address(id: [u8; 6]) -> Address {
    let mut bytes = id;
    bytes.reverse();
    bytes[5] |= 0xc0;
    Address::random(bytes)
}

/// What the board calls out: its service and device ID, and its name to who
/// asks. The first is exactly the 31 bytes there are.
struct Call {
    data: [u8; 31],
    name: [u8; 31],
    name_len: usize,
}

impl Call {
    fn new(name: &str, id: [u8; 6]) -> Self {
        let mut call = Call { data: [0; 31], name: [0; 31], name_len: 0 };
        let service = [SERVICE];
        let parts = [
            AdStructure::Flags(LE_GENERAL_DISCOVERABLE | BR_EDR_NOT_SUPPORTED),
            AdStructure::ServiceUuids128(&service),
            // 0xffff: of no company.
            AdStructure::ManufacturerSpecificData { company_identifier: 0xffff, payload: &id },
        ];
        let _ = AdStructure::encode_slice(&parts, &mut call.data[..]);
        let name = &name.as_bytes()[..name.len().min(call.name.len() - 2)];
        call.name_len = AdStructure::encode_slice(&[AdStructure::CompleteLocalName(name)], &mut call.name[..]).unwrap_or(0);
        call
    }
}

/// The packets of the radio, from the heap. The ones that trouble-host brings
/// along take 4 KB, also on a board that is on Wi-Fi.
pub struct Pool;

pub struct Packet(Box<[u8; Pool::MTU]>);

/// Packets in use.
static PACKETS: AtomicU32 = AtomicU32::new(0);

impl PacketPool for Pool {
    type Packet = Packet;
    const MTU: usize = 251;

    fn allocate() -> Option<Packet> {
        if PACKETS.load(Ordering::Relaxed) >= Self::capacity() as u32 {
            return None;
        }
        add(&PACKETS, 1);
        Some(Packet(Box::new([0; Self::MTU])))
    }

    fn capacity() -> usize {
        16
    }
}

impl trouble_host::Packet for Packet {}

impl AsRef<[u8]> for Packet {
    fn as_ref(&self) -> &[u8] {
        &self.0[..]
    }
}

impl AsMut<[u8]> for Packet {
    fn as_mut(&mut self) -> &mut [u8] {
        &mut self.0[..]
    }
}

impl Drop for Packet {
    fn drop(&mut self) {
        add(&PACKETS, -1);
    }
}

struct Air<'a> {
    host: &'a Host<'a>,
    server: &'a Server<'static>,
    call: Call,
    /// Whoever has it calls out for the next computer.
    peripheral: Mutex<NoopRawMutex, Peripheral<'a, Controller, Pool>>,
    easy_until: Cell<Instant>,
}

/// Everything lives on the heap, so that a board on Wi-Fi keeps the memory.
#[embassy_executor::task]
pub async fn ble_task(
    radio: &'static EspWifiController<'static>,
    bt: esp_hal::peripherals::BT<'static>,
    name: String,
    device_id: String,
    shared: &'static Shared,
) {
    #[cfg(not(feature = "chip-esp32"))]
    Box::pin(run(radio, bt, name, device_id, shared)).await;
    #[cfg(feature = "chip-esp32")]
    {
        drop(bt);
        loop {
            // Safe: the one before is gone.
            let bt = unsafe { esp_hal::peripherals::BT::steal() };
            let work = Box::pin(run(radio, bt, name.clone(), device_id.clone(), shared));
            let next = select3(work, crate::wifi::LOOK.wait(), crate::sniff::ROOM.wait()).await;
            if matches!(next, Either3::First(())) {
                return;
            }
            STARTED.store(false, Ordering::Relaxed);
            TAKEN.store(0, Ordering::Relaxed);
            if matches!(next, Either3::Second(())) {
                crate::wifi::look_with(radio).await;
            } else {
                crate::wifi::hear(radio).await;
                crate::sniff::ROOM.reset();
            }
        }
    }
}

async fn run(
    radio: &'static EspWifiController<'static>,
    bt: esp_hal::peripherals::BT<'static>,
    name: String,
    device_id: String,
    shared: &'static Shared,
) {
    stage(Stage::BleInit);
    let connector = BleConnector::new(radio, bt);
    stage(Stage::BleHost);
    STARTED.store(true, Ordering::Relaxed);
    if AWAKE.load(Ordering::Relaxed) > 0 {
        allow_sleep(false);
    }
    #[cfg(feature = "chip-s3")]
    crate::clock::keep_fast(false);
    let id = id_bytes(&device_id);
    let mut resources: HostResources<Pool, PLACES, { PLACES * 2 }> = HostResources::new();
    let host = trouble_host::new(ExternalController::new(connector), &mut resources).set_random_address(address(id));
    let trouble_host::Host { peripheral, mut runner, .. } = host.build();
    let gap = GapConfig::Peripheral(PeripheralConfig { name: "espcrypt", appearance: &appearance::UNKNOWN });
    let Ok(server) = Server::new_with_config(gap) else {
        return;
    };
    let air = Air {
        host: &host,
        server: &server,
        call: Call::new(&name, id),
        peripheral: Mutex::new(peripheral),
        easy_until: Cell::new(Instant::now() + EASY_TO_FIND),
    };
    ACTIVE.store(true, Ordering::Relaxed);
    stage(Stage::BleAdvertise);
    let controller = async {
        // Not again at once after an error: that would leave the other tasks
        // no time, until the watchdog resets the board.
        loop {
            #[cfg(not(feature = "chip-esp32"))]
            let ran = runner.run().await;
            #[cfg(feature = "chip-esp32")]
            let ran = runner.run_with_handler(&Ear).await;
            if ran.is_err() {
                add(&STATS[RUNNER_FAILED], 1);
                Timer::after_secs(2).await;
            }
        }
    };
    let places = core::array::from_fn::<_, PLACES, _>(|_| Box::pin(place(&air, shared)));
    #[cfg(feature = "chip-esp32")]
    let controller = join(controller, listen(&host));
    join(controller, join_array(places)).await;
}

/// Hears what devices tell to everybody, for the listening tools.
#[cfg(feature = "chip-esp32")]
struct Ear;

#[cfg(feature = "chip-esp32")]
impl EventHandler for Ear {
    fn on_adv_reports(&self, reports: bt_hci::param::LeAdvReportsIter) {
        for one in reports.flatten() {
            if let Ok(mac) = one.addr.raw().try_into() {
                crate::sniff::told(mac, one.addr_kind == bt_hci::param::AddrKind::RANDOM, one.data, one.rssi);
            }
        }
    }
}

/// Listens next to the connections: half of the time, so that these go on. The
/// board does not ask the devices for more.
#[cfg(feature = "chip-esp32")]
async fn listen(host: &Host<'_>) {
    use bt_hci::{
        cmd::le::{LeSetScanEnable, LeSetScanParams},
        param::{AddrKind, LeScanKind, ScanningFilterPolicy},
    };
    loop {
        crate::sniff::WAKE.wait().await;
        if crate::sniff::wanted() != Some(true) {
            continue;
        }
        let (every, open) = (Duration::from_millis(100), Duration::from_millis(50));
        let how = LeSetScanParams::new(LeScanKind::Passive, every.into(), open.into(), AddrKind::RANDOM, ScanningFilterPolicy::BasicUnfiltered);
        // Every time that one is heard, and not only the first.
        if host.command(how).await.is_err() || host.command(LeSetScanEnable::new(true, false)).await.is_err() {
            crate::sniff::fail();
            continue;
        }
        while crate::sniff::wanted() == Some(true) {
            Timer::after_millis(250).await;
        }
        let _ = host.command(LeSetScanEnable::new(false, false)).await;
    }
}

async fn place(air: &Air<'_>, shared: &'static Shared) {
    loop {
        let conn = accept(air).await;
        if add(&TAKEN, 1) >= PLACES as u32 {
            CROWDED.store(true, Ordering::Relaxed);
        }
        serve(air, &conn, shared).await;
        add(&TAKEN, -1);
        CROWDED.store(false, Ordering::Relaxed);
        air.easy_until.set(Instant::now() + EASY_TO_FIND);
    }
}

/// Calls out until a computer connects.
async fn accept<'a>(air: &Air<'a>) -> GattConnection<'a, 'a, Pool> {
    let mut peripheral = air.peripheral.lock().await;
    loop {
        let easy = air.easy_until.get().checked_duration_since(Instant::now());
        // The slow one is one of the paces at which macOS listens best.
        let (least, most) = if easy.is_some() { (30_000, 50_000) } else { (318_750, 331_250) };
        let params = AdvertisementParameters {
            interval_min: Duration::from_micros(least),
            interval_max: Duration::from_micros(most),
            ..Default::default()
        };
        let call = Advertisement::ConnectableScannableUndirected {
            adv_data: &air.call.data,
            scan_data: &air.call.name[..air.call.name_len],
        };
        add(&STATS[ADVERTISED], 1);
        let Ok(advertiser) = peripheral.advertise(&params, call).await else {
            add(&STATS[ADVERTISE_FAILED], 1);
            Timer::after_secs(1).await;
            continue;
        };
        let accepted = match easy {
            Some(left) => match with_timeout(left, advertiser.accept()).await {
                Ok(accepted) => accepted,
                Err(_) => continue,
            },
            None => advertiser.accept().await,
        };
        match accepted.map(|conn| conn.with_attribute_server(air.server)) {
            Ok(Ok(conn)) => {
                add(&STATS[ACCEPTED], 1);
                return conn;
            }
            _ => {
                add(&STATS[ACCEPT_FAILED], 1);
                Timer::after_millis(200).await;
            }
        }
    }
}

/// Between the radio and the session of one computer.
struct Bytes {
    inbox: Pipe<NoopRawMutex, 1024>,
    outbox: Pipe<NoopRawMutex, 1024>,
}

impl Bytes {
    async fn arrived(&self, mut data: &[u8]) {
        // A full inbox holds the radio back: the computer then waits until
        // its write is answered.
        while !data.is_empty() {
            let count = self.inbox.write(data).await;
            data = &data[count..];
        }
    }
}

/// One connection, until the computer goes or its session ends.
async fn serve(air: &Air<'_>, conn: &GattConnection<'_, '_, Pool>, shared: &'static Shared) {
    let bytes = Box::new(Bytes { inbox: Pipe::new(), outbox: Pipe::new() });
    let session = async {
        let (mut reader, mut writer) = (&bytes.inbox, &bytes.outbox);
        Box::pin(crate::remote::serve(shared, &mut reader, &mut writer, crate::remote::BLUETOOTH)).await;
        add(&STATS[SESSIONS_ENDED], 1);
        // Its last reply still goes out, then the board hangs up. Only that
        // ends the connection: going away with the link still there left the
        // board connected to nothing, and out of sight until it restarted.
        for _ in 0..150 {
            if bytes.outbox.is_empty() {
                break;
            }
            Timer::after_millis(20).await;
        }
        Timer::after_millis(300).await;
        conn.raw().disconnect();
        Timer::after_secs(5).await;
    };
    select4(receive(air, conn, &bytes), session, send(air, conn, &bytes), pace(air, conn.raw())).await;
}

async fn receive(air: &Air<'_>, conn: &GattConnection<'_, '_, Pool>, bytes: &Bytes) {
    let rx = air.server.link.rx.handle;
    // A write that does not fit in one packet comes in pieces, with one more
    // message that says that was all.
    let mut pieces: Vec<u8> = Vec::new();
    loop {
        let event = match conn.next().await {
            GattConnectionEvent::Disconnected { reason } => {
                add(&STATS[LOST], 1);
                STATS[LAST_REASON].store(u32::from(reason.into_inner()), Ordering::Relaxed);
                return;
            }
            GattConnectionEvent::Gatt { event } => event,
            _ => continue,
        };
        match &event {
            GattEvent::Write(write) if write.handle() == rx => bytes.arrived(write.data()).await,
            GattEvent::Other(other) => match other.payload().incoming() {
                AttClient::Request(AttReq::PrepareWrite { handle, offset, value }) if handle == rx => {
                    if usize::from(offset) == pieces.len() && pieces.len() + value.len() <= CHUNK {
                        pieces.extend_from_slice(value);
                    } else {
                        pieces.zeroize();
                    }
                }
                AttClient::Request(AttReq::ExecuteWrite { flags }) => {
                    if flags & 1 != 0 {
                        bytes.arrived(&pieces).await;
                    }
                    pieces.zeroize();
                }
                _ => {}
            },
            _ => {}
        }
        if let Ok(reply) = event.accept() {
            reply.send().await;
        }
    }
}

async fn send(air: &Air<'_>, conn: &GattConnection<'_, '_, Pool>, bytes: &Bytes) {
    let mut buf = [0u8; CHUNK];
    loop {
        let room = usize::from(conn.raw().att_mtu()).saturating_sub(3).clamp(20, CHUNK);
        let count = bytes.outbox.read(&mut buf[..room]).await;
        let Ok(value) = heapless08::Vec::from_slice(&buf[..count]) else {
            continue;
        };
        // No free packet for a moment is no reason to hang up.
        let mut tries = 0;
        while air.server.link.tx.notify(conn, &value).await.is_err() {
            add(&STATS[NOTIFY_FAILED], 1);
            tries += 1;
            if tries == 250 {
                return;
            }
            Timer::after_millis(20).await;
        }
    }
}

/// One pace for as long as a computer is connected. The board used to listen
/// only every eighth time, and to change the pace for every question: a
/// question then took long, and a change or a sleep that went wrong cost the
/// connection. 15 ms is the shortest macOS takes.
const PACE: ConnectParams = ConnectParams {
    min_connection_interval: Duration::from_millis(15),
    max_connection_interval: Duration::from_millis(15),
    max_latency: 0,
    event_length: Duration::from_millis(0),
    supervision_timeout: Duration::from_secs(6),
};

/// Keeps the radio awake and the link quick as long as it is there. The radio
/// still sleeps while no computer is connected.
async fn pace(air: &Air<'_>, conn: &Connection<'_, Pool>) {
    let _awake = Awake::new();
    // More bytes in one radio packet. Not the radio of twice the speed: that
    // does not reach as far, and it is not what the link waits for.
    let _ = air.host.command(LeSetDataLength::new(conn.handle(), 251, 2120)).await;
    // The computer first looks at what the board has.
    Timer::after_secs(1).await;
    let _ = conn.update_connection_params(air.host, &PACE).await;
    loop {
        if let Ok(rssi) = conn.rssi(air.host).await {
            SIGNAL.store(i32::from(rssi), Ordering::Relaxed);
        }
        Timer::after_secs(10).await;
    }
}
