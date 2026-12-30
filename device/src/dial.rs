//! Finds a website and connects to it.

use alloc::vec::Vec;

use embassy_net::{
    IpAddress, IpEndpoint, Stack,
    tcp::TcpSocket,
    udp::{PacketMetadata, UdpSocket},
};
use embassy_time::{Duration, with_timeout};
use espcrypt_touch::board::Problem;

pub type Net = Stack<'static>;

/// What comes in and goes out, for one line at a time.
pub struct Room {
    from: Vec<u8>,
    to: Vec<u8>,
}

/// Without the memory for it the board says so, and goes on.
fn buffer(count: usize) -> Result<Vec<u8>, Problem> {
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(count).map_err(|_| Problem::Memory)?;
    bytes.resize(count, 0);
    Ok(bytes)
}

impl Room {
    pub fn new() -> Result<Room, Problem> {
        Ok(Room { from: buffer(4096)?, to: buffer(1024)? })
    }
}

pub fn is_up(net: Net) -> bool {
    crate::wifi::connected() && net.is_config_up()
}

/// The question where a site is.
fn question(id: [u8; 2], host: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(18 + host.len());
    out.extend_from_slice(&[id[0], id[1], 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for part in host.split('.') {
        out.push(part.len() as u8);
        out.extend_from_slice(part.as_bytes());
    }
    out.extend_from_slice(&[0, 0, 1, 0, 1]);
    out
}

/// The first address in the answer to it.
fn answer(asked: &[u8], packet: &[u8]) -> Option<[u8; 4]> {
    let head = packet.get(..12)?;
    if head[..2] != asked[..2] || head[2] & 0x80 == 0 {
        return None;
    }
    // It begins with the question again.
    let mut rest = packet.get(asked.len()..)?;
    loop {
        // The name: parts with their length, up to a 0 or a place elsewhere.
        loop {
            let (&long, more) = rest.split_first()?;
            rest = more.get(if long >= 0xc0 { 1 } else { long.into() }..)?;
            if long == 0 || long >= 0xc0 {
                break;
            }
        }
        let (head, more) = rest.split_first_chunk::<10>()?;
        let (what, more) = more.split_at_checked(u16::from_be_bytes([head[8], head[9]]).into())?;
        if head[..4] == [0, 1, 0, 1] {
            return what.try_into().ok();
        }
        rest = more;
    }
}

pub async fn find(net: Net, host: &str) -> Result<IpAddress, Problem> {
    let servers = net.config_v4().ok_or(Problem::NoWifi)?.dns_servers;
    let (mut from_about, mut to_about) = ([PacketMetadata::EMPTY; 2], [PacketMetadata::EMPTY; 1]);
    let (mut from, mut to) = (buffer(512)?, [0; 96]);
    let mut socket = UdpSocket::new(net, &mut from_about, &mut from, &mut to_about, &mut to);
    socket.bind(0).map_err(|_| Problem::Other)?;
    let mut id = [0; 2];
    crate::entropy::random(&mut id);
    let asked = question(id, host);
    let mut packet = buffer(512)?;
    for _ in 0..2 {
        for server in &servers {
            let server = IpEndpoint::new((*server).into(), 53);
            if socket.send_to(&asked, server).await.is_err() {
                continue;
            }
            let answered = with_timeout(Duration::from_secs(3), async {
                loop {
                    let (count, from) = socket.recv_from(&mut packet).await.ok()?;
                    if from.endpoint == server
                        && let Some([a, b, c, d]) = answer(&asked, &packet[..count])
                    {
                        return Some(IpAddress::v4(a, b, c, d));
                    }
                }
            });
            if let Ok(Some(address)) = answered.await {
                return Ok(address);
            }
        }
    }
    Err(Problem::NoInternet)
}

pub async fn dial<'a>(net: Net, host: &str, room: &'a mut Room) -> Result<TcpSocket<'a>, Problem> {
    if !is_up(net) {
        return Err(Problem::NoWifi);
    }
    let address = find(net, host).await?;
    let mut socket = TcpSocket::new(net, &mut room.from, &mut room.to);
    match with_timeout(Duration::from_secs(15), socket.connect((address, 443))).await {
        Ok(Ok(())) => Ok(socket),
        _ => Err(Problem::NoInternet),
    }
}
