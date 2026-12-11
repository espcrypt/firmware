//! Bluetooth LE: the espvault as a GATT peripheral.
//!
//! Bluetooth only carries bytes. What goes over it is the same session as over
//! Wi-Fi (`remote::serve`): only a computer that was paired with this
//! espvault over USB (`radio_pair`) can open it, both sides prove they hold the
//! pairing key, and every message is encrypted and authenticated with keys
//! from a fresh key exchange. Someone listening to, or pretending to be, either
//! side over the air learns and can do nothing.
//!
//! The service has two characteristics: the computer writes request bytes to
//! RX; the espvault sends response bytes as notifications on TX. Lines end in
//! a newline, as on USB and Wi-Fi.

use alloc::string::String;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use bt_hci::cmd::le::{LeConnUpdate, LeReadLocalSupportedFeatures, LeSetDataLength, LeSetPhy};
use bt_hci::controller::{ControllerCmdAsync, ControllerCmdSync, ExternalController};
use embassy_futures::select::{Either, Either3, select, select3};
use embassy_sync::{blocking_mutex::raw::CriticalSectionRawMutex, pipe::Pipe};
use esp_wifi::{EspWifiController, ble::controller::BleConnector};
use trouble_host::att::{AttClient, AttReq};
use trouble_host::prelude::*;
use zeroize::Zeroize;

use crate::commands::SharedDeviceCommands;


type Shared = SharedDeviceCommands<esp_storage::FlashStorage>;

/// espcrypt link service and its characteristics (the manager uses the same).
const SERVICE_UUID: [u8; 16] = uuid_bytes(0x0001);
const CHUNK: usize = 244;

static ACTIVE: AtomicBool = AtomicBool::new(false);
static CONNECTED: AtomicBool = AtomicBool::new(false);

pub fn active() -> bool {
    ACTIVE.load(Ordering::Relaxed)
}

pub fn connected() -> bool {
    CONNECTED.load(Ordering::Relaxed)
}

/// What the Bluetooth host did since boot, for `radio_get`: advertising
/// started, advertising failed, connections, accept failed, attribute server
/// failed, disconnects, last disconnect reason, runner errors, writes to RX,
/// notifications sent, notifications failed, sessions ended.
static STATS: [AtomicU32; 12] = [const { AtomicU32::new(0) }; 12];
const ADVERTISE: usize = 0;
const ADVERTISE_FAILED: usize = 1;
const ACCEPTED: usize = 2;
const ACCEPT_FAILED: usize = 3;
const SERVER_FAILED: usize = 4;
const DISCONNECTS: usize = 5;
const LAST_REASON: usize = 6;
const RUNNER_FAILED: usize = 7;
const WRITES: usize = 8;
const NOTIFIED: usize = 9;
const NOTIFY_FAILED: usize = 10;
const SESSIONS_ENDED: usize = 11;

fn count(index: usize) {
    // The C3 has no atomic add; only the Bluetooth task counts.
    let value = STATS[index].load(Ordering::Relaxed);
    STATS[index].store(value.wrapping_add(1), Ordering::Relaxed);
}

pub fn stats() -> [u32; 12] {
    core::array::from_fn(|i| STATS[i].load(Ordering::Relaxed))
}

// 6e5fXXXX-8b2a-4c3e-9a51-7a3c1d2e4f60, little-endian as Bluetooth sends it.
const fn uuid_bytes(short: u16) -> [u8; 16] {
    let be: [u8; 16] = [
        0x6e, 0x5f, (short >> 8) as u8, short as u8, 0x8b, 0x2a, 0x4c, 0x3e, 0x9a, 0x51, 0x7a,
        0x3c, 0x1d, 0x2e, 0x4f, 0x60,
    ];
    let mut le = [0u8; 16];
    let mut i = 0;
    while i < 16 {
        le[i] = be[15 - i];
        i += 1;
    }
    le
}

#[gatt_server]
struct Server {
    link: Link,
}

#[gatt_service(uuid = "6e5f0001-8b2a-4c3e-9a51-7a3c1d2e4f60")]
struct Link {
    /// Computer to espvault.
    #[characteristic(uuid = "6e5f0002-8b2a-4c3e-9a51-7a3c1d2e4f60", write, write_without_response, value = [0u8; CHUNK])]
    rx: [u8; CHUNK],
    /// espvault to computer.
    #[characteristic(uuid = "6e5f0003-8b2a-4c3e-9a51-7a3c1d2e4f60", notify)]
    tx: heapless08::Vec<u8, CHUNK>,
}

// Bytes from the computer, and bytes for it, between the radio and the session.
static INBOX: Pipe<CriticalSectionRawMutex, 2048> = Pipe::new();
static OUTBOX: Pipe<CriticalSectionRawMutex, 2048> = Pipe::new();

/// A fixed (static random) Bluetooth address from the device ID, so the
/// computer finds the same espvault again.
fn address(device_id: &str) -> Address {
    let mut bytes = [0u8; 6];
    let hex = device_id.as_bytes();
    for (i, byte) in bytes.iter_mut().enumerate() {
        let pair = hex.get(hex.len().saturating_sub(12) + i * 2..hex.len().saturating_sub(12) + i * 2 + 2);
        *byte = pair
            .and_then(|p| core::str::from_utf8(p).ok())
            .and_then(|p| u8::from_str_radix(p, 16).ok())
            .unwrap_or(0x5a);
    }
    bytes.reverse();
    bytes[5] |= 0xc0; // static random
    Address::random(bytes)
}

#[embassy_executor::task]
pub async fn ble_task(
    radio: &'static EspWifiController<'static>,
    bt: esp_hal::peripherals::BT<'static>,
    name: String,
    device_id: String,
    shared: &'static Shared,
) {
    crate::crash::stage(crate::crash::Stage::BleInit);
    let connector = BleConnector::new(radio, bt);
    crate::crash::stage(crate::crash::Stage::BleHost);
    let controller: ExternalController<_, 20> = ExternalController::new(connector);
    let mut resources: HostResources<DefaultPacketPool, 1, 2> = HostResources::new();
    let stack = trouble_host::new(controller, &mut resources).set_random_address(address(&device_id));
    let Host {
        mut peripheral,
        mut runner,
        ..
    } = stack.build();
    let Ok(server) = Server::new_with_config(GapConfig::Peripheral(PeripheralConfig {
        name: "espcrypt",
        appearance: &appearance::UNKNOWN,
    })) else {
        return;
    };
    ACTIVE.store(true, Ordering::Relaxed);

    let mut id = [0u8; 6];
    for (i, byte) in id.iter_mut().enumerate() {
        *byte = device_id
            .get(i * 2..i * 2 + 2)
            .and_then(|p| u8::from_str_radix(p, 16).ok())
            .unwrap_or(0);
    }
    let mut adv = [0u8; 31];
    let mut scan = [0u8; 31];
    // 0xFFFF: no company; the payload is the espvault's device ID. It goes in
    // the advertisement itself (exactly 31 bytes) and in the scan response, so
    // a computer finds the espvault from either packet.
    let device = AdStructure::ManufacturerSpecificData {
        company_identifier: 0xffff,
        payload: &id,
    };
    let flags = AdStructure::Flags(LE_GENERAL_DISCOVERABLE | BR_EDR_NOT_SUPPORTED);
    let service = AdStructure::ServiceUuids128(&[SERVICE_UUID]);
    let adv_len = AdStructure::encode_slice(&[flags, service, device], &mut adv[..])
        .or_else(|_| {
            let flags = AdStructure::Flags(LE_GENERAL_DISCOVERABLE | BR_EDR_NOT_SUPPORTED);
            let service = AdStructure::ServiceUuids128(&[SERVICE_UUID]);
            AdStructure::encode_slice(&[flags, service], &mut adv[..])
        })
        .unwrap_or(0);
    let name_bytes = &name.as_bytes()[..name.len().min(16)];
    let device = AdStructure::ManufacturerSpecificData {
        company_identifier: 0xffff,
        payload: &id,
    };
    let scan_len = AdStructure::encode_slice(
        &[AdStructure::CompleteLocalName(name_bytes), device],
        &mut scan[..],
    )
    .unwrap_or(0);

    let _ = embassy_futures::join::join(
        async {
            loop {
                // An error from the controller must not turn into a busy loop:
                // that starves the other tasks until the watchdog resets the
                // espvault, which then counts as a radio crash.
                if runner.run().await.is_err() {
                    count(RUNNER_FAILED);
                    ACTIVE.store(false, Ordering::Relaxed);
                    embassy_time::Timer::after_secs(2).await;
                    ACTIVE.store(true, Ordering::Relaxed);
                }
            }
        },
        async {
            let mut fast = true;
            loop {
                crate::crash::stage(crate::crash::Stage::BleAdvertise);
                count(ADVERTISE);
                let (interval_min, interval_max) = if fast { (30, 50) } else { (100, 120) };
                let params = AdvertisementParameters {
                    interval_min: embassy_time::Duration::from_millis(interval_min),
                    interval_max: embassy_time::Duration::from_millis(interval_max),
                    ..Default::default()
                };
                let Ok(advertiser) = peripheral
                    .advertise(
                        &params,
                        Advertisement::ConnectableScannableUndirected {
                            adv_data: &adv[..adv_len],
                            scan_data: &scan[..scan_len],
                        },
                    )
                    .await
                else {
                    count(ADVERTISE_FAILED);
                    embassy_time::Timer::after_secs(1).await;
                    continue;
                };
                let accepted = if fast {
                    match select(advertiser.accept(), embassy_time::Timer::after_secs(30)).await {
                        Either::First(accepted) => accepted,
                        Either::Second(()) => {
                            fast = false;
                            continue;
                        }
                    }
                } else {
                    advertiser.accept().await
                };
                let Ok(conn) = accepted else {
                    count(ACCEPT_FAILED);
                    embassy_time::Timer::after_millis(200).await;
                    continue;
                };
                count(ACCEPTED);
                let Ok(conn) = conn.with_attribute_server(&server) else {
                    count(SERVER_FAILED);
                    continue;
                };
                crate::crash::stage(crate::crash::Stage::BleConnected);
                CONNECTED.store(true, Ordering::Relaxed);
                INBOX.clear();
                OUTBOX.clear();
                #[cfg(feature = "chip-s3")]
                esp_wifi::ble::set_sleep_allowed(false);
                serve(&stack, &server, &conn, shared).await;
                #[cfg(feature = "chip-s3")]
                esp_wifi::ble::set_sleep_allowed(true);
                INBOX.clear();
                OUTBOX.clear();
                CONNECTED.store(false, Ordering::Relaxed);
                fast = true;
            }
        },
    )
    .await;
}

/// One connection: radio events, the session, and sending its replies, until
/// the computer disconnects or the session ends.
async fn serve<C, P>(stack: &Stack<'_, C, P>, server: &Server<'_>, conn: &GattConnection<'_, '_, P>, shared: &'static Shared)
where
    C: Controller
        + ControllerCmdSync<LeSetDataLength>
        + ControllerCmdAsync<LeSetPhy>
        + ControllerCmdAsync<LeConnUpdate>
        + ControllerCmdSync<LeReadLocalSupportedFeatures>,
    P: PacketPool,
{
    let rx_handle = server.link.rx.handle;
    let events = async {
        // A write longer than one packet arrives as a "long write": pieces
        // (prepare write) and then a commit (execute write). macOS sends one
        // for every piece the manager writes when the packets are small;
        // these were dropped, so the espvault never saw such a request.
        let mut prepared: alloc::vec::Vec<u8> = alloc::vec::Vec::new();
        loop {
            match conn.next().await {
                GattConnectionEvent::Disconnected { reason } => {
                    count(DISCONNECTS);
                    STATS[LAST_REASON].store(u32::from(reason.into_inner()), Ordering::Relaxed);
                    break;
                }
                GattConnectionEvent::Gatt { event } => {
                    match &event {
                        GattEvent::Write(write) if write.handle() == rx_handle => {
                            count(WRITES);
                            // A full inbox holds the radio back: the computer
                            // waits for the write to be answered.
                            let _ = INBOX.write_all_bytes(write.data()).await;
                        }
                        GattEvent::Other(other) => match other.payload().incoming() {
                            AttClient::Request(AttReq::PrepareWrite { handle, offset, value })
                                if handle == rx_handle =>
                            {
                                // The pieces come in order; anything else is
                                // dropped with the whole write.
                                if usize::from(offset) == prepared.len() && prepared.len() + value.len() <= CHUNK {
                                    prepared.extend_from_slice(value);
                                } else {
                                    prepared.zeroize();
                                }
                            }
                            AttClient::Request(AttReq::ExecuteWrite { flags }) => {
                                if flags & 1 != 0 && !prepared.is_empty() {
                                    count(WRITES);
                                    let _ = INBOX.write_all_bytes(&prepared).await;
                                }
                                prepared.zeroize();
                            }
                            _ => {}
                        },
                        _ => {}
                    }
                    if let Ok(reply) = event.accept() {
                        reply.send().await;
                    }
                }
                _ => {}
            }
        }
    };
    let session = async {
        let mut reader = &INBOX;
        let mut writer = &OUTBOX;
        let run = alloc::boxed::Box::pin(crate::remote::serve(shared, &mut reader, &mut writer, None));
        embassy_futures::join::join(tune(stack, conn.raw()), run).await;
        count(SESSIONS_ENDED);
        // The session ended (say, a refused computer): send its last reply,
        // then hang up. Only the disconnect ends this connection: returning
        // with the link still up left the espvault connected to nothing and
        // invisible until it restarted.
        for _ in 0..150 {
            if OUTBOX.is_empty() {
                break;
            }
            embassy_time::Timer::after_millis(20).await;
        }
        embassy_time::Timer::after_millis(300).await;
        conn.raw().disconnect();
        embassy_time::Timer::after_secs(5).await;
    };
    let sender = async {
        let mut buf = [0u8; CHUNK];
        loop {
            let room = (conn.raw().att_mtu() as usize).saturating_sub(3).clamp(20, CHUNK);
            let n = OUTBOX.read(&mut buf[..room]).await;
            let Ok(value) = heapless08::Vec::<u8, CHUNK>::from_slice(&buf[..n]) else {
                continue;
            };
            // No free packet for a moment is no reason to drop the
            // connection (and the reply with it): try again shortly.
            let mut sent = false;
            for _ in 0..250 {
                if server.link.tx.notify(conn, &value).await.is_ok() {
                    sent = true;
                    break;
                }
                count(NOTIFY_FAILED);
                embassy_time::Timer::after_millis(20).await;
            }
            if !sent {
                break;
            }
            count(NOTIFIED);
        }
    };
    match select3(events, session, sender).await {
        Either3::First(()) | Either3::Second(()) | Either3::Third(()) => {}
    }
}

/// Ask for a faster link than the one a connection starts with. A computer
/// opens it with 27-byte radio packets on the 1M PHY every 30 ms, so a 244-byte
/// notification takes ten packets and a status reply about 300 ms. Each step
/// is a request the computer may turn down; the link keeps working either way.
async fn tune<C, P>(stack: &Stack<'_, C, P>, conn: &Connection<'_, P>)
where
    C: Controller
        + ControllerCmdSync<LeSetDataLength>
        + ControllerCmdAsync<LeSetPhy>
        + ControllerCmdAsync<LeConnUpdate>
        + ControllerCmdSync<LeReadLocalSupportedFeatures>,
    P: PacketPool,
{
    // Data length extension: up to 251 bytes in one radio packet.
    let _ = stack.command(LeSetDataLength::new(conn.handle(), 251, 2120)).await;
    // The 2M PHY sends each packet in half the time.
    let _ = conn.set_phy(stack, PhyKind::Le2M).await;
    // 15 ms is the shortest interval macOS accepts (min = max = 15 ms is its
    // one exception to "max at least min + 15 ms").
    let params = ConnectParams {
        min_connection_interval: embassy_time::Duration::from_millis(15),
        max_connection_interval: embassy_time::Duration::from_millis(15),
        max_latency: 0,
        event_length: embassy_time::Duration::from_millis(0),
        supervision_timeout: embassy_time::Duration::from_secs(4),
    };
    let _ = conn.update_connection_params(stack, &params).await;
}

trait WriteAllBytes {
    async fn write_all_bytes(&self, data: &[u8]) -> Result<(), ()>;
}

impl<const N: usize> WriteAllBytes for Pipe<CriticalSectionRawMutex, N> {
    async fn write_all_bytes(&self, mut data: &[u8]) -> Result<(), ()> {
        while !data.is_empty() {
            let n = self.write(data).await;
            data = &data[n..];
        }
        Ok(())
    }
}
