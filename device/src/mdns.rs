//! A small mDNS responder, so a board on Wi-Fi has a name of its own:
//! `espcrypt-<id>.local`, where `<id>` is its device ID in lower case (for
//! example `espcrypt-90da72476a34.local`). With ten boards on one network each
//! still has its own name. It also answers DNS-SD browsing for
//! `_espcrypt._tcp.local`, which lists every board with its address and port.

use alloc::{format, string::String, vec::Vec};

use embassy_net::{
    IpAddress, IpEndpoint, Ipv4Address, Stack,
    udp::{PacketMetadata, UdpSocket},
};
use embassy_time::{Duration, Timer};

const MDNS_PORT: u16 = 5353;
const GROUP: Ipv4Address = Ipv4Address::new(224, 0, 0, 251);
const SERVICE: &str = "_espcrypt._tcp.local";
const BROWSE: &str = "_services._dns-sd._udp.local";
const TTL: u32 = 120;

const TYPE_A: u16 = 1;
const TYPE_PTR: u16 = 12;
const TYPE_TXT: u16 = 16;
const TYPE_SRV: u16 = 33;
const TYPE_ANY: u16 = 255;
const CLASS_IN: u16 = 1;
const CACHE_FLUSH: u16 = 0x8000;

pub fn host_name(device_id: &str) -> String {
    format!("espcrypt-{}.local", device_id.to_ascii_lowercase())
}

struct Names {
    host: String,
    instance: String,
    txt: Vec<String>,
    port: u16,
}

#[derive(Clone, Copy, PartialEq)]
enum Want {
    Host,
    Service,
    Instance,
    Browse,
}

/// Reads a (possibly compressed) name at `at`; returns it dotted and where the
/// name ends in the packet.
fn read_name(packet: &[u8], mut at: usize) -> Option<(String, usize)> {
    let mut name = String::new();
    let mut end = None;
    for _ in 0..32 {
        let len = *packet.get(at)? as usize;
        if len == 0 {
            return Some((name, end.unwrap_or(at + 1)));
        }
        if len & 0xC0 == 0xC0 {
            let low = *packet.get(at + 1)? as usize;
            end.get_or_insert(at + 2);
            at = ((len & 0x3F) << 8) | low;
            continue;
        }
        let label = packet.get(at + 1..at + 1 + len)?;
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(core::str::from_utf8(label).ok()?);
        at += 1 + len;
    }
    None
}

fn put_name(out: &mut Vec<u8>, name: &str) {
    for label in name.split('.') {
        let bytes = &label.as_bytes()[..label.len().min(63)];
        out.push(bytes.len() as u8);
        out.extend_from_slice(bytes);
    }
    out.push(0);
}

fn put_record(out: &mut Vec<u8>, name: &str, kind: u16, class: u16, data: &[u8]) {
    put_name(out, name);
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&class.to_be_bytes());
    out.extend_from_slice(&TTL.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
}

/// Asks a name server for the address of a computer on the internet.
#[cfg(feature = "chip-esp32")]
pub async fn ask(stack: Stack<'static>, server: IpEndpoint, name: &str) -> Option<Ipv4Address> {
    let (mut rx_meta, mut tx_meta) = ([PacketMetadata::EMPTY; 1], [PacketMetadata::EMPTY; 1]);
    let (mut rx, mut tx) = (alloc::vec![0; 512], alloc::vec![0; 128]);
    let mut id = [0; 2];
    crate::entropy::random(&mut id);
    let mut question = Vec::from([id[0], id[1], 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    put_name(&mut question, name);
    question.extend_from_slice(&[0, TYPE_A as u8, 0, CLASS_IN as u8]);
    let mut socket = UdpSocket::new(stack, &mut rx_meta, &mut rx, &mut tx_meta, &mut tx);
    socket.bind(0).ok()?;
    let mut packet = alloc::vec![0; 512];
    for _ in 0..3 {
        let _ = socket.send_to(&question, server).await;
        let answer = embassy_time::with_timeout(Duration::from_secs(2), socket.recv_from(&mut packet)).await;
        if let Ok(Ok((count, from))) = answer
            && from.endpoint == server
            && packet[..2] == id
        {
            return first_address(&packet[..count]);
        }
    }
    None
}

/// Of the answers of a name server.
#[cfg(feature = "chip-esp32")]
fn first_address(packet: &[u8]) -> Option<Ipv4Address> {
    let two = |at: usize| Some(u16::from_be_bytes([*packet.get(at)?, *packet.get(at + 1)?]));
    let mut at = read_name(packet, 12)?.1 + 4;
    for _ in 0..two(6)?.min(16) {
        at = read_name(packet, at)?.1;
        let (kind, long) = (two(at)?, usize::from(two(at + 8)?));
        let data = packet.get(at + 10..at + 10 + long)?;
        if kind == TYPE_A {
            return Some(<[u8; 4]>::try_from(data).ok()?.into());
        }
        at += 10 + long;
    }
    None
}

fn name_data(name: &str) -> Vec<u8> {
    let mut v = Vec::new();
    put_name(&mut v, name);
    v
}

fn record_a(out: &mut Vec<u8>, n: &Names, ip: Ipv4Address) {
    put_record(out, &n.host, TYPE_A, CLASS_IN | CACHE_FLUSH, &ip.octets());
}

fn record_srv(out: &mut Vec<u8>, n: &Names) {
    let mut data = Vec::new();
    data.extend_from_slice(&0u16.to_be_bytes());
    data.extend_from_slice(&0u16.to_be_bytes());
    data.extend_from_slice(&n.port.to_be_bytes());
    put_name(&mut data, &n.host);
    put_record(out, &n.instance, TYPE_SRV, CLASS_IN | CACHE_FLUSH, &data);
}

fn record_txt(out: &mut Vec<u8>, n: &Names) {
    let mut data = Vec::new();
    for entry in &n.txt {
        let bytes = &entry.as_bytes()[..entry.len().min(255)];
        data.push(bytes.len() as u8);
        data.extend_from_slice(bytes);
    }
    put_record(out, &n.instance, TYPE_TXT, CLASS_IN | CACHE_FLUSH, &data);
}

fn record_ptr(out: &mut Vec<u8>, n: &Names) {
    put_record(out, SERVICE, TYPE_PTR, CLASS_IN, &name_data(&n.instance));
}

/// Builds the reply: answers first, then the records a client needs next
/// (address and port) as additionals. `None` when nothing was asked of us.
fn reply(n: &Names, ip: Ipv4Address, wants: &[(Want, u16)], id: u16, question: Option<&[u8]>) -> Option<Vec<u8>> {
    if wants.is_empty() {
        return None;
    }
    let mut answers = Vec::new();
    let mut answer_count = 0u16;
    let mut extra = Vec::new();
    let mut extra_count = 0u16;
    let (mut a, mut srv, mut txt, mut ptr) = (false, false, false, false);
    for &(want, kind) in wants {
        let any = kind == TYPE_ANY;
        match want {
            Want::Host if any || kind == TYPE_A => a = true,
            Want::Service if any || kind == TYPE_PTR => ptr = true,
            Want::Instance => {
                srv |= any || kind == TYPE_SRV;
                txt |= any || kind == TYPE_TXT;
            }
            Want::Browse if any || kind == TYPE_PTR => {
                put_record(&mut answers, BROWSE, TYPE_PTR, CLASS_IN, &name_data(SERVICE));
                answer_count += 1;
            }
            _ => {}
        }
    }
    if ptr {
        record_ptr(&mut answers, n);
        answer_count += 1;
    }
    if srv {
        record_srv(&mut answers, n);
        answer_count += 1;
    }
    if txt {
        record_txt(&mut answers, n);
        answer_count += 1;
    }
    if a {
        record_a(&mut answers, n, ip);
        answer_count += 1;
    }
    if answer_count == 0 {
        return None;
    }
    if ptr && !srv {
        record_srv(&mut extra, n);
        record_txt(&mut extra, n);
        extra_count += 2;
    }
    if (ptr || srv) && !a {
        record_a(&mut extra, n, ip);
        extra_count += 1;
    }
    let mut out = Vec::with_capacity(12 + answers.len() + extra.len());
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x8400u16.to_be_bytes());
    out.extend_from_slice(&(question.is_some() as u16).to_be_bytes());
    out.extend_from_slice(&answer_count.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&extra_count.to_be_bytes());
    if let Some(q) = question {
        out.extend_from_slice(q);
    }
    out.extend_from_slice(&answers);
    out.extend_from_slice(&extra);
    Some(out)
}

/// The questions in a query that are about this board, and the first
/// question's bytes (echoed back to clients that do not use port 5353).
fn parse(packet: &[u8], n: &Names) -> Option<(u16, Vec<(Want, u16)>, Option<(usize, usize)>)> {
    if packet.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([packet[0], packet[1]]);
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if flags & 0x8000 != 0 {
        return None;
    }
    let count = u16::from_be_bytes([packet[4], packet[5]]).min(16);
    let mut at = 12;
    let mut wants = Vec::new();
    let mut first = None;
    for index in 0..count {
        let start = at;
        let (name, end) = read_name(packet, at)?;
        let kind = u16::from_be_bytes([*packet.get(end)?, *packet.get(end + 1)?]);
        at = end + 4;
        if at > packet.len() {
            return None;
        }
        if index == 0 {
            first = Some((start, at));
        }
        let want = if name.eq_ignore_ascii_case(&n.host) {
            Want::Host
        } else if name.eq_ignore_ascii_case(SERVICE) {
            Want::Service
        } else if name.eq_ignore_ascii_case(&n.instance) {
            Want::Instance
        } else if name.eq_ignore_ascii_case(BROWSE) {
            Want::Browse
        } else {
            continue;
        };
        wants.push((want, kind));
    }
    Some((id, wants, first))
}

#[embassy_executor::task]
pub async fn mdns_task(stack: Stack<'static>, name: String, device_id: String, chip: &'static str, port: u16) {
    let names = Names {
        host: host_name(&device_id),
        instance: format!("{}.{}", device_id.to_ascii_uppercase(), SERVICE),
        txt: alloc::vec![
            format!("id={device_id}"),
            format!("name={name}"),
            format!("chip={chip}"),
            String::from(concat!("fw=", env!("ESPCRYPT_FIRMWARE_NAME"))),
        ],
        port,
    };
    let mut rx_meta = [PacketMetadata::EMPTY; 4];
    let mut tx_meta = [PacketMetadata::EMPTY; 4];
    let mut rx = [0u8; 768];
    let mut tx = [0u8; 768];
    let mut packet = [0u8; 512];
    let group = IpEndpoint::new(IpAddress::Ipv4(GROUP), MDNS_PORT);
    loop {
        crate::wifi::config_up(stack).await;
        let Some(ip) = stack.config_v4().map(|c| c.address.address()) else {
            Timer::after(Duration::from_secs(1)).await;
            continue;
        };
        let _ = stack.join_multicast_group(GROUP);
        let mut socket = UdpSocket::new(stack, &mut rx_meta, &mut rx, &mut tx_meta, &mut tx);
        if socket.bind(MDNS_PORT).is_err() {
            Timer::after(Duration::from_secs(5)).await;
            continue;
        }
        // Announce, so caches on the network learn the name and address.
        let announce = [(Want::Service, TYPE_PTR), (Want::Instance, TYPE_ANY), (Want::Host, TYPE_A)];
        for _ in 0..2 {
            if let Some(out) = reply(&names, ip, &announce, 0, None) {
                let _ = socket.send_to(&out, group).await;
            }
            Timer::after(Duration::from_secs(1)).await;
        }
        loop {
            let received = embassy_futures::select::select(socket.recv_from(&mut packet), crate::wifi::address_lost(stack, ip)).await;
            let (count, from) = match received {
                embassy_futures::select::Either::First(Ok((count, meta))) => (count, meta.endpoint),
                embassy_futures::select::Either::First(Err(_)) => continue,
                embassy_futures::select::Either::Second(()) => break,
            };
            let query = &packet[..count];
            let Some((id, wants, first)) = parse(query, &names) else {
                continue;
            };
            // A client on another port is a plain resolver: it gets a unicast
            // answer with its question and ID; others get the multicast one.
            if from.port != MDNS_PORT {
                let question = first.map(|(s, e)| &query[s..e]);
                if let Some(out) = reply(&names, ip, &wants, id, question) {
                    let _ = socket.send_to(&out, from).await;
                }
            } else if let Some(out) = reply(&names, ip, &wants, 0, None) {
                let _ = socket.send_to(&out, group).await;
            }
        }
        drop(socket);
        let _ = stack.leave_multicast_group(GROUP);
    }
}
