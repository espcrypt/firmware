use alloc::{string::String, vec::Vec};
use core::sync::atomic::{AtomicBool, Ordering};

#[cfg(feature = "passkey-store")]
use embassy_futures::select::{Either3, select3};
use embassy_time::Timer;
use esp_wifi::{EspWifiController, ble::controller::BleConnector};
use heapless08::Vec as GattVec;
use rand_core::SeedableRng;
use trouble_host::prelude::*;
use trouble_host::{BondInformation, IdentityResolvingKey, LongTermKey};
use zeroize::Zeroize;

use crate::commands::SharedDeviceCommands;
use crate::crash;
use crate::remote::{REQUEST_CAP, SessionHandler};
use espcrypt_protocol::{AsyncLineHandler, LineDecoder, LineEvent};

type Shared = SharedDeviceCommands<esp_storage::FlashStorage>;

pub const BOND_LEN: usize = 40;
const FRAME_CAP: usize = 128;
#[cfg(feature = "passkey-store")]
const MESSAGE_CAP: usize = 7_609;

#[cfg(feature = "passkey-store")]
const CMD_PING: u8 = 0x81;
#[cfg(feature = "passkey-store")]
const CMD_KEEPALIVE: u8 = 0x82;
#[cfg(feature = "passkey-store")]
const CMD_MSG: u8 = 0x83;
#[cfg(feature = "passkey-store")]
const CMD_CANCEL: u8 = 0xbe;
#[cfg(feature = "passkey-store")]
const CMD_ERROR: u8 = 0xbf;

#[cfg(feature = "passkey-store")]
const ERR_INVALID_CMD: u8 = 0x01;
#[cfg(feature = "passkey-store")]
const ERR_INVALID_LEN: u8 = 0x03;
#[cfg(feature = "passkey-store")]
const ERR_INVALID_SEQ: u8 = 0x04;
#[cfg(feature = "passkey-store")]
const ERR_OTHER: u8 = 0x7f;

#[cfg(feature = "passkey-store")]
const KEEPALIVE_UP_NEEDED: u8 = 0x02;

static CONNECTED: AtomicBool = AtomicBool::new(false);
static ACTIVE: AtomicBool = AtomicBool::new(false);

pub fn active() -> bool {
    ACTIVE.load(Ordering::Relaxed)
}

pub fn connected() -> bool {
    CONNECTED.load(Ordering::Relaxed)
}

const VAULT_FRAME_CAP: usize = 244;

#[cfg(feature = "passkey-store")]
#[gatt_server]
struct DeviceServer {
    fido: FidoService,
    vault: VaultService,
}

#[cfg(not(feature = "passkey-store"))]
#[gatt_server]
struct DeviceServer {
    vault: VaultService,
}

#[gatt_service(uuid = "e5c70001-7a1b-4c2e-9d3f-5b6a8c0e1f20")]
struct VaultService {
    #[characteristic(uuid = "e5c70002-7a1b-4c2e-9d3f-5b6a8c0e1f20", write, write_without_response)]
    rx: GattVec<u8, VAULT_FRAME_CAP>,
    #[characteristic(uuid = "e5c70003-7a1b-4c2e-9d3f-5b6a8c0e1f20", notify)]
    tx: GattVec<u8, VAULT_FRAME_CAP>,
}

#[cfg(feature = "passkey-store")]
#[gatt_service(uuid = "fffd")]
struct FidoService {
    #[characteristic(uuid = "f1d0fff1-deb4-58e8-8b4a-a1f69d9b0f2f", write)]
    control_point: GattVec<u8, FRAME_CAP>,
    #[characteristic(uuid = "f1d0fff2-deb4-58e8-8b4a-a1f69d9b0f2f", notify)]
    status: GattVec<u8, FRAME_CAP>,
    #[characteristic(uuid = "f1d0fff3-deb4-58e8-8b4a-a1f69d9b0f2f", read, value = [0x00, 0x14])]
    control_point_length: [u8; 2],
    #[characteristic(uuid = "f1d0fff4-deb4-58e8-8b4a-a1f69d9b0f2f", read, write, value = [0x20])]
    revision: [u8; 1],
}

#[cfg(feature = "passkey-store")]
struct Assembler {
    command: u8,
    expected: usize,
    next_sequence: u8,
    data: Vec<u8>,
}

#[cfg(feature = "passkey-store")]
enum Assembly {
    Pending,
    Done(u8, Vec<u8>),
    Fail(u8),
}

#[cfg(feature = "passkey-store")]
impl Assembler {
    const fn new() -> Self {
        Self {
            command: 0,
            expected: 0,
            next_sequence: 0,
            data: Vec::new(),
        }
    }

    fn reset(&mut self) {
        self.data.zeroize();
        self.data = Vec::new();
        self.command = 0;
        self.expected = 0;
        self.next_sequence = 0;
    }

    fn push(&mut self, frame: &[u8]) -> Assembly {
        let Some(&first) = frame.first() else {
            return Assembly::Fail(ERR_INVALID_LEN);
        };
        if first & 0x80 != 0 {
            if frame.len() < 3 {
                self.reset();
                return Assembly::Fail(ERR_INVALID_LEN);
            }
            let expected = usize::from(u16::from_be_bytes([frame[1], frame[2]]));
            if expected > MESSAGE_CAP {
                self.reset();
                return Assembly::Fail(ERR_INVALID_LEN);
            }
            self.reset();
            self.command = first;
            self.expected = expected;
            self.data = Vec::with_capacity(expected);
            self.data.extend_from_slice(&frame[3..frame.len().min(3 + expected)]);
        } else {
            if self.command == 0 || first != self.next_sequence {
                self.reset();
                return Assembly::Fail(ERR_INVALID_SEQ);
            }
            self.next_sequence = (self.next_sequence + 1) & 0x7f;
            let room = self.expected - self.data.len();
            self.data.extend_from_slice(&frame[1..frame.len().min(1 + room)]);
        }
        if self.data.len() < self.expected {
            return Assembly::Pending;
        }
        let command = self.command;
        let data = core::mem::take(&mut self.data);
        self.reset();
        Assembly::Done(command, data)
    }
}

#[cfg(feature = "passkey-store")]
fn frame_len(conn: &GattConnection<'_, '_, DefaultPacketPool>) -> usize {
    usize::from(conn.raw().att_mtu().saturating_sub(3)).clamp(20, FRAME_CAP)
}

#[cfg(feature = "passkey-store")]
async fn send(
    server: &DeviceServer<'_>,
    conn: &GattConnection<'_, '_, DefaultPacketPool>,
    command: u8,
    payload: &[u8],
) -> bool {
    let size = frame_len(conn);
    let Ok(length) = u16::try_from(payload.len()) else {
        return false;
    };
    let mut frame = GattVec::<u8, FRAME_CAP>::new();
    let _ = frame.push(command);
    let _ = frame.extend_from_slice(&length.to_be_bytes());
    let first = payload.len().min(size - 3);
    let _ = frame.extend_from_slice(&payload[..first]);
    if server.fido.status.notify(conn, &frame).await.is_err() {
        return false;
    }
    let mut sequence = 0u8;
    for chunk in payload[first..].chunks(size - 1) {
        frame.clear();
        let _ = frame.push(sequence);
        let _ = frame.extend_from_slice(chunk);
        if server.fido.status.notify(conn, &frame).await.is_err() {
            return false;
        }
        sequence = (sequence + 1) & 0x7f;
    }
    frame.as_mut_slice().fill(0);
    true
}

async fn accept(event: GattEvent<'_, '_, DefaultPacketPool>) {
    if let Ok(reply) = event.accept() {
        reply.send().await;
    }
}

async fn reject(event: GattEvent<'_, '_, DefaultPacketPool>, code: AttErrorCode) {
    if let Ok(reply) = event.reject(code) {
        reply.send().await;
    }
}

#[cfg(feature = "passkey-store")]
async fn run_ctap(
    server: &DeviceServer<'_>,
    conn: &GattConnection<'_, '_, DefaultPacketPool>,
    shared: &'static Shared,
    mut request: Vec<u8>,
) -> bool {
    use crate::usb_cdc::CtapHandler;

    let response = {
        let work = async { shared.lock().await.ctap(&request).await };
        let mut work = core::pin::pin!(work);
        loop {
            match select3(work.as_mut(), Timer::after_millis(400), conn.next()).await {
                Either3::First(response) => break Some(response),
                Either3::Second(()) => {
                    if !send(server, conn, CMD_KEEPALIVE, &[KEEPALIVE_UP_NEEDED]).await {
                        break None;
                    }
                }
                Either3::Third(GattConnectionEvent::Disconnected { .. }) => {
                    CONNECTED.store(false, Ordering::Relaxed);
                    break None;
                }
                Either3::Third(GattConnectionEvent::Gatt { event }) => {
                    let cancel = matches!(&event, GattEvent::Write(write)
                        if write.handle() == server.fido.control_point.handle
                            && write.data().first() == Some(&CMD_CANCEL));
                    accept(event).await;
                    if cancel {
                        break Some(alloc::vec![0x2d]);
                    }
                }
                Either3::Third(GattConnectionEvent::Bonded { bond_info }) => {
                    persist_bond(shared, &bond_info).await;
                }
                Either3::Third(_) => {}
            }
        }
    };
    request.zeroize();
    match response {
        Some(mut response) => {
            let sent = send(server, conn, CMD_MSG, &response).await;
            response.zeroize();
            sent
        }
        None => false,
    }
}

fn encode_bond(bond: &BondInformation) -> [u8; BOND_LEN] {
    let mut raw = [0u8; BOND_LEN];
    raw[0] = 1;
    raw[1..7].copy_from_slice(bond.identity.bd_addr.raw());
    raw[7..23].copy_from_slice(&bond.ltk.0.to_le_bytes());
    if let Some(irk) = bond.identity.irk {
        raw[23] = 1;
        raw[24..40].copy_from_slice(&irk.0.to_le_bytes());
    }
    raw
}

fn decode_bond(raw: &[u8]) -> Option<BondInformation> {
    if raw.len() != BOND_LEN || raw[0] != 1 {
        return None;
    }
    let mut address = [0u8; 6];
    address.copy_from_slice(&raw[1..7]);
    let mut ltk = [0u8; 16];
    ltk.copy_from_slice(&raw[7..23]);
    let irk = (raw[23] == 1).then(|| {
        let mut irk = [0u8; 16];
        irk.copy_from_slice(&raw[24..40]);
        IdentityResolvingKey::new(u128::from_le_bytes(irk))
    });
    Some(BondInformation::new(
        Identity {
            bd_addr: BdAddr::new(address),
            irk,
        },
        LongTermKey::new(u128::from_le_bytes(ltk)),
    ))
}

async fn persist_bond(shared: &'static Shared, bond: &BondInformation) {
    let mut raw = encode_bond(bond);
    shared.lock().await.store_ble_bond(&raw);
    raw.zeroize();
}

#[cfg(feature = "passkey-store")]
async fn fido_write(
    server: &DeviceServer<'_>,
    conn: &GattConnection<'_, '_, DefaultPacketPool>,
    shared: &'static Shared,
    assembler: &mut Assembler,
    frame: &[u8],
) -> bool {
    match assembler.push(frame) {
        Assembly::Pending => true,
        Assembly::Fail(code) => send(server, conn, CMD_ERROR, &[code]).await,
        Assembly::Done(CMD_PING, payload) => send(server, conn, CMD_PING, &payload).await,
        Assembly::Done(CMD_CANCEL, _) => true,
        Assembly::Done(CMD_MSG, payload) => {
            if payload.is_empty() {
                send(server, conn, CMD_ERROR, &[ERR_INVALID_LEN]).await
            } else if !shared.lock().await.passkey_ready() {
                send(server, conn, CMD_ERROR, &[ERR_OTHER]).await
            } else {
                run_ctap(server, conn, shared, payload).await
            }
        }
        Assembly::Done(_, mut payload) => {
            payload.zeroize();
            send(server, conn, CMD_ERROR, &[ERR_INVALID_CMD]).await
        }
    }
}

async fn vault_send(
    server: &DeviceServer<'_>,
    conn: &GattConnection<'_, '_, DefaultPacketPool>,
    bytes: &[u8],
) -> bool {
    let size = usize::from(conn.raw().att_mtu().saturating_sub(3)).clamp(20, VAULT_FRAME_CAP);
    for chunk in bytes.chunks(size) {
        let Ok(frame) = GattVec::<u8, VAULT_FRAME_CAP>::from_slice(chunk) else {
            return false;
        };
        if server.vault.tx.notify(conn, &frame).await.is_err() {
            return false;
        }
    }
    true
}

struct VaultLink {
    decoder: alloc::boxed::Box<LineDecoder<REQUEST_CAP>>,
    handler: SessionHandler,
}

async fn vault_write(
    server: &DeviceServer<'_>,
    conn: &GattConnection<'_, '_, DefaultPacketPool>,
    shared: &'static Shared,
    link: &mut Option<VaultLink>,
    bytes: &[u8],
) -> bool {
    if link.is_none() {
        *link = Some(VaultLink {
            decoder: alloc::boxed::Box::new(LineDecoder::new()),
            handler: SessionHandler::new(shared).await,
        });
    }
    let Some(link) = link.as_mut() else {
        return false;
    };
    for byte in bytes {
        let response = match link.decoder.push(*byte) {
            LineEvent::None => continue,
            LineEvent::Line(line) => {
                let response = link.handler.handle(line).await;
                link.decoder.consume_line();
                response
            }
            LineEvent::Error(_) => link.handler.too_large(),
        };
        let Ok(mut response) = response else {
            return false;
        };
        let sent = vault_send(server, conn, &response).await && vault_send(server, conn, b"\n").await;
        response.as_mut_slice().fill(0);
        if !sent {
            return false;
        }
        link.handler.after_response().await;
    }
    true
}

async fn serve_connection(
    server: &DeviceServer<'_>,
    conn: &GattConnection<'_, '_, DefaultPacketPool>,
    shared: &'static Shared,
) {
    CONNECTED.store(true, Ordering::Relaxed);
    #[cfg(feature = "passkey-store")]
    let mut assembler = Assembler::new();
    let mut vault: Option<VaultLink> = None;
    loop {
        match conn.next().await {
            GattConnectionEvent::Disconnected { .. } => break,
            GattConnectionEvent::Bonded { bond_info } => persist_bond(shared, &bond_info).await,
            GattConnectionEvent::Gatt { event } => {
                let handle = match &event {
                    GattEvent::Read(read) => read.handle(),
                    GattEvent::Write(write) => write.handle(),
                    GattEvent::Other(_) => 0,
                };
                #[cfg(feature = "passkey-store")]
                if handle == server.fido.control_point_length.handle {
                    let length = (frame_len(conn) as u16).to_be_bytes();
                    let _ = server.set(&server.fido.control_point_length, &length);
                    accept(event).await;
                    continue;
                }
                let vault_rx = handle == server.vault.rx.handle;
                #[cfg(feature = "passkey-store")]
                let fido_rx = handle == server.fido.control_point.handle;
                #[cfg(not(feature = "passkey-store"))]
                let fido_rx = false;
                if !vault_rx && !fido_rx {
                    accept(event).await;
                    continue;
                }
                if fido_rx && !conn.raw().encrypted() {
                    reject(event, AttErrorCode::INSUFFICIENT_AUTHENTICATION).await;
                    continue;
                }
                let GattEvent::Write(write) = &event else {
                    accept(event).await;
                    continue;
                };
                let mut frame = [0u8; VAULT_FRAME_CAP];
                let count = write.data().len().min(VAULT_FRAME_CAP);
                frame[..count].copy_from_slice(&write.data()[..count]);
                accept(event).await;
                let alive = if vault_rx {
                    vault_write(server, conn, shared, &mut vault, &frame[..count]).await
                } else {
                    #[cfg(feature = "passkey-store")]
                    {
                        fido_write(server, conn, shared, &mut assembler, &frame[..count]).await
                    }
                    #[cfg(not(feature = "passkey-store"))]
                    {
                        true
                    }
                };
                frame.fill(0);
                if !alive {
                    break;
                }
            }
            _ => {}
        }
    }
    #[cfg(feature = "passkey-store")]
    assembler.reset();
    if let Some(mut link) = vault.take() {
        link.handler.close();
    }
    CONNECTED.store(false, Ordering::Relaxed);
}

#[embassy_executor::task]
pub async fn ble_task(
    radio: &'static EspWifiController<'static>,
    bt: esp_hal::peripherals::BT<'static>,
    shared: &'static Shared,
    name: String,
    bonds: Vec<[u8; BOND_LEN]>,
    mut seed: [u8; 32],
) {
    crash::stage(crash::Stage::BleHost);
    let connector = BleConnector::new(radio, bt);
    let controller: ExternalController<_, 20> = ExternalController::new(connector);
    let mut generator = rand_chacha::ChaCha20Rng::from_seed(seed);
    seed.zeroize();
    let mac = esp_hal::efuse::Efuse::mac_address();
    let address = Address::random([mac[5], mac[4], mac[3], mac[2], mac[1], mac[0] | 0xc0]);
    let mut resources: HostResources<DefaultPacketPool, 1, 2> = HostResources::new();
    let stack = trouble_host::new(controller, &mut resources)
        .set_random_address(address)
        .set_random_generator_seed(&mut generator);
    for raw in &bonds {
        if let Some(bond) = decode_bond(raw) {
            let _ = stack.add_bond_information(bond);
        }
    }
    drop(bonds);
    let Host {
        mut peripheral,
        mut runner,
        ..
    } = stack.build();
    let Ok(server) = DeviceServer::new_with_config(GapConfig::Peripheral(PeripheralConfig {
        name: &name,
        appearance: &appearance::UNKNOWN,
    })) else {
        return;
    };
    ACTIVE.store(true, Ordering::Relaxed);
    let host = async {
        loop {
            let _ = runner.run().await;
            Timer::after_millis(500).await;
        }
    };
    let gatt = async {
        let mut adv_data = [0u8; 31];
        let mut scan_data = [0u8; 31];
        let vault_uuid = [
            0x20, 0x1f, 0x0e, 0x8c, 0x6a, 0x5b, 0x3f, 0x9d, 0x2e, 0x4c, 0x1b, 0x7a, 0x01, 0x00, 0xc7, 0xe5,
        ];
        #[cfg(feature = "passkey-store")]
        let structures = [
            AdStructure::Flags(LE_GENERAL_DISCOVERABLE | BR_EDR_NOT_SUPPORTED),
            AdStructure::ServiceUuids16(&[[0xfd, 0xff]]),
            AdStructure::ServiceData16 {
                uuid: [0xfd, 0xff],
                data: &[0xc0],
            },
            AdStructure::ServiceUuids128(&[vault_uuid]),
        ];
        #[cfg(not(feature = "passkey-store"))]
        let structures = [
            AdStructure::Flags(LE_GENERAL_DISCOVERABLE | BR_EDR_NOT_SUPPORTED),
            AdStructure::ServiceUuids128(&[vault_uuid]),
        ];
        let adv_len = AdStructure::encode_slice(&structures, &mut adv_data[..]).unwrap_or(0);
        let scan_len = AdStructure::encode_slice(
            &[AdStructure::CompleteLocalName(name.as_bytes())],
            &mut scan_data[..],
        )
        .unwrap_or(0);
        loop {
            crash::stage(crash::Stage::BleAdvertise);
            let advertiser = match peripheral
                .advertise(
                    &AdvertisementParameters::default(),
                    Advertisement::ConnectableScannableUndirected {
                        adv_data: &adv_data[..adv_len],
                        scan_data: &scan_data[..scan_len],
                    },
                )
                .await
            {
                Ok(advertiser) => advertiser,
                Err(_) => {
                    Timer::after_secs(1).await;
                    continue;
                }
            };
            let Ok(connection) = advertiser.accept().await else {
                continue;
            };
            let Ok(connection) = connection.with_attribute_server(&server) else {
                continue;
            };
            crash::stage(crash::Stage::BleConnected);
            serve_connection(&server, &connection, shared).await;
        }
    };
    embassy_futures::join::join(host, gatt).await;
}
