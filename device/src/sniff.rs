//! Listening tools, for a board on a cable or on a charger: what is in the air
//! around it, without joining anything. The radio is put in promiscuous mode,
//! hops through the channels, and every frame tells which device sent it and
//! how strong it came in (in dBm). Devices are kept by their address with a
//! live reading, access points apart from the things that talk to them, and
//! frames that kick a device off a network (deauth and disassoc) are counted,
//! so the board warns when somebody attacks a network near it.
//!
//! Nothing is ever sent: this only watches. It is for the owner to see their
//! own network and to notice an attack, not to disturb anyone.

use alloc::vec::Vec;
use core::cell::RefCell;

use embassy_sync::blocking_mutex::{Mutex, raw::CriticalSectionRawMutex};
use embassy_time::{Duration, Instant, Timer};
use esp_wifi::wifi::{PromiscuousPkt, Sniffer};

/// What kind of listening is going on.
#[derive(Clone, Copy, PartialEq)]
pub enum Band {
    /// Every device on the air: access points and what talks to them.
    Wifi,
    /// Only the frames of ESP-NOW and other mesh-style action frames.
    Mesh,
}

/// What a device looks like on the air.
#[derive(Clone, Copy, PartialEq)]
pub enum Kind {
    Access,
    Station,
    Mesh,
}

/// One device that was heard, by its address.
#[derive(Clone)]
pub struct Seen {
    pub mac: [u8; 6],
    pub kind: Kind,
    /// How strong it last came in, in dBm (a small negative number is close).
    pub rssi: i8,
    /// Smoothed, so the bar does not jump on one odd frame.
    pub level: i8,
    pub channel: u8,
    pub packets: u32,
    /// Frames that kick a device off a network, sent by or at this one.
    pub attacks: u32,
    last: Instant,
}

const MOST: usize = 64;
/// A device not heard for this long drops out of the list.
const GONE: Duration = Duration::from_secs(60);

struct Table {
    seen: Vec<Seen>,
    band: Band,
    channel: u8,
    attacks: u32,
    running: bool,
    /// When the page last asked for the devices: the radio is let go when
    /// nobody looks any more, whichever way the page closed.
    watched: Option<Instant>,
}

static TABLE: Mutex<CriticalSectionRawMutex, RefCell<Table>> = Mutex::new(RefCell::new(Table {
    seen: Vec::new(),
    band: Band::Wifi,
    channel: 1,
    attacks: 0,
    running: false,
    watched: None,
}));

fn with<R>(f: impl FnOnce(&mut Table) -> R) -> R {
    TABLE.lock(|t| f(&mut t.borrow_mut()))
}

/// 802.11 frame: the first two bytes say what it is, then addresses follow.
struct Frame {
    kind: Kind,
    /// Who sent it: the transmitter address.
    from: [u8; 6],
    attack: bool,
    mesh: bool,
}

fn parse(body: &[u8]) -> Option<Frame> {
    if body.len() < 16 {
        return None;
    }
    let fc = body[0];
    let kind = fc & 0x0c; // 0 management, 4 control, 8 data
    let sub = fc >> 4;
    // The transmitter is the second address for management and data frames;
    // control frames (like acknowledgements) carry only one, which is who it
    // is for, not who sent it.
    if kind == 0x04 {
        return None;
    }
    let mut from = [0u8; 6];
    from.copy_from_slice(&body[10..16]);
    let attack = kind == 0x00 && (sub == 0x0a || sub == 0x0c); // disassoc / deauth
    // A beacon or probe response comes from an access point.
    let is_ap = kind == 0x00 && (sub == 0x08 || sub == 0x05);
    // Vendor-specific action frames (subtype 13) carry ESP-NOW and mesh.
    let mesh = kind == 0x00 && sub == 0x0d;
    Some(Frame { kind: if is_ap { Kind::Access } else if mesh { Kind::Mesh } else { Kind::Station }, from, attack, mesh })
}

fn heard(pkt: PromiscuousPkt<'_>) {
    let rssi = pkt.rx_cntl.rssi.clamp(-110, 0) as i8;
    let channel = pkt.rx_cntl.channel as u8;
    let Some(frame) = parse(pkt.data) else { return };
    if frame.of_no_device() {
        return;
    }
    with(|t| {
        if !t.running {
            return;
        }
        if t.band == Band::Mesh && !frame.mesh {
            return;
        }
        if frame.attack {
            t.attacks = t.attacks.saturating_add(1);
        }
        let now = Instant::now();
        if let Some(d) = t.seen.iter_mut().find(|d| d.mac == frame.from) {
            d.rssi = rssi;
            // A running average: the bar settles, one stray frame barely moves it.
            d.level = (((d.level as i32) * 3 + rssi as i32) / 4) as i8;
            d.channel = channel;
            d.packets = d.packets.saturating_add(1);
            d.attacks = d.attacks.saturating_add(frame.attack as u32);
            d.last = now;
            // An access point stays known as one even when it also sends data.
            if frame.kind == Kind::Access {
                d.kind = Kind::Access;
            }
            return;
        }
        if t.seen.len() >= MOST {
            // Drop the weakest, so the nearest ones stay in view.
            if let Some(worst) = t.seen.iter().enumerate().min_by_key(|(_, d)| d.level).map(|(i, _)| i) {
                if t.seen[worst].level < rssi {
                    t.seen.swap_remove(worst);
                } else {
                    return;
                }
            }
        }
        t.seen.push(Seen {
            mac: frame.from,
            kind: frame.kind,
            rssi,
            level: rssi,
            channel,
            packets: 1,
            attacks: frame.attack as u32,
            last: now,
        });
    });
}

impl Frame {
    /// No device sends from the address of a group, or from none.
    fn of_no_device(&self) -> bool {
        self.from[0] & 1 == 1 || self.from == [0; 6]
    }
}

/// The devices seen now, the strongest first, with how many attack frames were
/// heard in all.
pub fn rows() -> (Vec<Seen>, u32) {
    with(|t| {
        let now = Instant::now();
        t.watched = Some(now);
        t.seen.retain(|d| now.duration_since(d.last) < GONE);
        let mut rows = t.seen.clone();
        rows.sort_by_key(|d| d.level);
        rows.reverse();
        (rows, t.attacks)
    })
}

/// Begins listening, or changes what for; clears what was seen when the band
/// changes.
pub fn begin(band: Band) {
    with(|t| {
        if t.band != band {
            t.seen.clear();
            t.attacks = 0;
        }
        t.band = band;
        t.running = true;
        t.watched = Some(Instant::now());
    });
}

pub fn end() {
    with(|t| {
        t.running = false;
        t.seen.clear();
        t.attacks = 0;
    });
}

pub fn band() -> Band {
    with(|t| t.band)
}

const ALONE: Duration = Duration::from_secs(3);

impl Table {
    fn wanted(&self) -> bool {
        self.running && self.watched.is_some_and(|at| at.elapsed() < ALONE)
    }
}

/// Whether somebody looks at the page. What was seen is forgotten when
/// nobody does.
pub fn wanted() -> bool {
    with(|t| {
        if !t.wanted() {
            (t.running, t.attacks) = (false, 0);
            t.seen = Vec::new();
        }
        t.running
    })
}

/// Runs the sniffer: promiscuous mode on, and the channel hops on so every
/// part of the band is seen. Returns when listening is turned off.
pub async fn run(sniffer: &mut Sniffer) {
    sniffer.set_receive_cb(heard);
    if sniffer.set_promiscuous_mode(true).is_err() {
        return;
    }
    let mut channel: u8 = 1;
    while with(|t| t.wanted()) {
        // Safe: only the sniffer uses the radio now.
        let _ = unsafe { esp_wifi_sys::include::esp_wifi_set_channel(channel, 0) };
        with(|t| t.channel = channel);
        Timer::after(Duration::from_millis(250)).await;
        channel = if channel >= 13 { 1 } else { channel + 1 };
    }
    let _ = sniffer.set_promiscuous_mode(false);
}
