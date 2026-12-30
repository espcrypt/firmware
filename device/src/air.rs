//! What the listening tools make of what the radio hears: which network or
//! device it is, what it is called and how strong it comes in. This only reads
//! bytes that anybody can send, so nothing in them is trusted, and it keeps no
//! more than fits in a list of a fixed size. What devices say to each other is
//! not looked at.

use alloc::vec::Vec;

use espcrypt_touch::{
    board::{Band, Device, FAR, Name},
    text::Text,
};

/// So many of both are kept.
const NETWORKS: usize = 32;
const DEVICES: usize = 48;
/// In milliseconds. Something that is silent for this long is not there.
const GONE: u32 = 60_000;
/// Only one that is silent for this long makes place for another.
const SILENT: u32 = 5_000;
/// The order changes this often, and only for one that is this much stronger:
/// a row does not go away from under a finger all the time.
const ORDER: u32 = 4_000;
const STRONGER: i32 = 5;
/// Frames of an attack come faster after each other than this.
const APART: u32 = 10_000;

pub struct Air {
    pub band: Band,
    /// The strongest first, and networks before devices. `first` and `last`
    /// are times here.
    seen: Vec<Device>,
    pub attacks: u32,
    attacked: u32,
    sorted: u32,
    /// Frames on every channel, each time that it was listened to.
    pub busy: [u16; 13],
    /// Of the channel that it listens to now.
    pub frames: u16,
    /// Somebody looks at this one.
    pub look: [u8; 6],
}

impl Air {
    pub const fn new() -> Self {
        Self { band: Band::Wifi, seen: Vec::new(), attacks: 0, attacked: 0, sorted: 0, busy: [0; 13], frames: 0, look: [0; 6] }
    }

    /// Forgets all. False when there is no memory for the list.
    pub fn start(&mut self, band: Band) -> bool {
        *self = Self { band, ..Self::new() };
        self.seen.try_reserve_exact(NETWORKS + DEVICES).is_ok()
    }

    /// The channel of what somebody looks at.
    pub fn near(&self) -> Option<u8> {
        self.seen.iter().find(|d| d.mac == self.look).map(|d| d.channel)
    }

    /// Finds one or adds it. `None` when all the places are of others that
    /// were just heard.
    fn note(&mut self, now: u32, mac: [u8; 6], network: bool, rssi: i8) -> Option<&mut Device> {
        let mut at = self.seen.iter().position(|d| d.mac == mac);
        if at.is_none() {
            let like = |d: &&Device| d.network == network;
            if self.seen.iter().filter(like).count() >= if network { NETWORKS } else { DEVICES } {
                let silence = |d: &Device| if d.mac == self.look { 0 } else { now.wrapping_sub(d.last) };
                let old = self.seen.iter().filter(like).max_by_key(|d| silence(d)).filter(|d| silence(d) > SILENT)?.mac;
                self.seen.retain(|d| d.mac != old);
            }
            let new = Device {
                mac,
                network,
                mesh: false,
                random: mac[0] & 2 > 0,
                channel: 0,
                rssi,
                name: Name::default(),
                of: [0; 6],
                label: "",
                kind: None,
                attacks: 0,
                first: now,
                last: now,
            };
            self.seen.push(new);
            at = Some(self.settle(self.seen.len() - 1));
        }
        let d = self.seen.get_mut(at?)?;
        d.last = now;
        d.network |= network;
        if d.rssi == FAR {
            d.rssi = rssi;
        } else if rssi != FAR {
            // One odd frame hardly moves it.
            d.rssi = ((i32::from(d.rssi) * 3 + i32::from(rssi)) / 4) as i8;
        }
        Some(d)
    }

    /// Brings one up to its place. Gives where that is.
    fn settle(&mut self, mut at: usize) -> usize {
        while at > 0 {
            let (above, this) = (&self.seen[at - 1], &self.seen[at]);
            let up = match above.network == this.network {
                true => i32::from(this.rssi) > i32::from(above.rssi) + STRONGER,
                false => this.network,
            };
            if !up {
                break;
            }
            self.seen.swap(at - 1, at);
            at -= 1;
        }
        at
    }

    /// What is there now, or `None` without the memory to tell it.
    pub fn rows(&mut self, now: u32) -> Option<Vec<Device>> {
        let look = self.look;
        self.seen.retain(|d| now.wrapping_sub(d.last) < GONE || d.mac == look);
        if now.wrapping_sub(self.sorted) > ORDER {
            self.sorted = now;
            for at in 1..self.seen.len() {
                self.settle(at);
            }
        }
        let mut rows = Vec::new();
        rows.try_reserve_exact(self.seen.len()).ok()?;
        let ago = |then: u32| now.wrapping_sub(then) / 1000;
        rows.extend(self.seen.iter().map(|d| Device { first: ago(d.first), last: ago(d.last), ..*d }));
        Some(rows)
    }

    /// The radio goes on to another channel.
    pub fn leave(&mut self, channel: u8) {
        if let Some(busy) = self.busy.get_mut(usize::from(channel).wrapping_sub(1)) {
            *busy = busy.div_ceil(2) + self.frames.min(9_999) / 2;
        }
        self.frames = 0;
    }

    /// A frame of Wi-Fi, without the four bytes at its end.
    pub fn frame(&mut self, now: u32, channel: u8, rssi: i8, body: &[u8]) {
        self.frames = self.frames.saturating_add(1);
        // For whom it is, who sends it, and mostly the network.
        let Some((&[first, way, _, _, ref head @ ..], body)) = body.split_at_checked(24) else { return };
        let &[to, from, third] = head.as_chunks().0 else { return };
        let (sort, sub) = (first & 0x0c, first >> 4);
        // Nobody sends from the address of a group, or from none.
        if sort & 4 > 0 || first & 3 > 0 || group(&from) || from == [0; 6] {
            return;
        }
        let data = sort == 8;
        // Of the maker, as ESP-NOW is, or of a mesh.
        let mesh = !data && sub == 13 && matches!(body, [127 | 13, ..]);
        if self.band == Band::Mesh && !mesh {
            return;
        }
        if !data && matches!(sub, 10 | 12) {
            // The sender of these is easily a lie, so only the network counts.
            self.attacks = if now.wrapping_sub(self.attacked) > APART { 1 } else { self.attacks.saturating_add(1) };
            self.attacked = now;
            if let Some(d) = self.seen.iter_mut().find(|d| d.mac == third) {
                d.attacks = d.attacks.saturating_add(1);
            }
            return;
        }
        let tells = !data && matches!(sub, 5 | 8);
        // To the network, from it, or neither.
        let way = if data { way & 3 } else { 0 };
        let Some(d) = self.note(now, from, tells || way == 2, rssi) else { return };
        // A beacon tells the channel of a network itself: it is also heard on
        // those next to its own.
        if !d.network || d.channel == 0 {
            d.channel = channel;
        }
        d.mesh |= mesh;
        let network = if way == 1 { to } else { third };
        if way < 2 && !group(&network) && network != from {
            d.of = network;
        }
        if tells {
            beacon(d, body);
        } else if !data && sub == 4 {
            // It asks for a network by its name.
            if let Some((0, name)) = parts(body, false).next()
                && !name.is_empty()
            {
                d.name = Name::new(name);
            }
        }
        // What a network sends to a device tells of that one too.
        if way == 2
            && !group(&to)
            && let Some(d) = self.note(now, to, false, FAR)
        {
            (d.of, d.channel) = (from, channel);
        }
    }

    /// What the radio says it heard over Bluetooth.
    pub fn advert(&mut self, now: u32, packet: &[u8]) {
        let &[4, 0x3e, _, 2, 1, _, address, a, b, c, d, e, f, long, ref rest @ ..] = packet else { return };
        let Some((data, &[rssi, ..])) = rest.split_at_checked(long.into()) else { return };
        let Some(d) = self.note(now, [f, e, d, c, b, a], false, (rssi as i8).min(0)) else { return };
        d.random = address & 1 > 0;
        for (sort, data) in parts(data, true) {
            match (sort, data) {
                // Shortened, or whole.
                (8, _) if !d.name.text().is_empty() => {}
                (8 | 9, _) => d.name = Name::new(data),
                (0x19, &[low, high]) => d.kind = appearance(u16::from_le_bytes([low, high])).or(d.kind),
                (2 | 3, _) => data.as_chunks().0.iter().for_each(|uuid| service(d, *uuid)),
                (0x16, &[low, high, ..]) => service(d, [low, high]),
                // Anybody can make one of these, with the number of Apple.
                (0xff, &[0x4c, 0, 2, 0x15, ..]) => d.kind = Some(Text::Beacon),
                (0xff, &[low, high, ref rest @ ..]) => {
                    let company = u16::from_le_bytes([low, high]);
                    if let Some((_, name)) = COMPANIES.iter().find(|(number, _)| *number == company) {
                        d.label = name;
                    }
                    if company == 0x4c && rest.first() == Some(&0x12) {
                        d.kind = d.kind.or(Some(Text::FindMy));
                    }
                }
                _ => {}
            }
        }
    }
}

fn group(mac: &[u8; 6]) -> bool {
    mac[0] & 1 > 0
}

/// The parts that a beacon or an advertisement is made of, until one that is
/// not whole. In the last its length comes first, and counts its sort too.
fn parts(mut rest: &[u8], advert: bool) -> impl Iterator<Item = (u8, &[u8])> {
    core::iter::from_fn(move || {
        let (&[a, b], after) = rest.split_first_chunk()?;
        let (sort, long) = if advert { (b, a.checked_sub(1)?) } else { (a, b) };
        let (part, next) = after.split_at_checked(long.into())?;
        rest = next;
        Some((sort, part))
    })
}

/// What a network tells of itself: its name, its channel and how it is closed.
fn beacon(d: &mut Device, body: &[u8]) {
    let Some((fixed, rest)) = body.split_first_chunk::<12>() else { return };
    let mut keys = 0;
    for (sort, part) in parts(rest, false) {
        match (sort, part) {
            // One that hides its name can still tell it to a device that asks.
            (0, _) => {
                let name = Name::new(part);
                if !name.text().is_empty() {
                    d.name = name;
                }
            }
            (3, &[channel]) | (61, &[channel, ..]) => d.channel = channel,
            (48, _) => keys |= suites(part).unwrap_or(2),
            (221, [0, 0x50, 0xf2, 1, ..]) => keys |= 1,
            _ => {}
        }
    }
    const NAMES: [&str; 8] = ["", "WPA", "WPA2", "WPA/WPA2", "WPA3", "WPA/WPA3", "WPA2/WPA3", "WPA2/WPA3"];
    d.label = match keys {
        0 if fixed[10] & 0x10 > 0 => "WEP",
        8.. => "OWE",
        _ => NAMES[keys],
    };
    d.kind = d.label.is_empty().then_some(Text::Open);
}

/// WPA2 is 2, WPA3 is 4, and 8 is without a password but not open to all.
fn suites(rsn: &[u8]) -> Option<usize> {
    let count = |at: usize| Some(4 * usize::from(u16::from_le_bytes(rsn.get(at..at + 2)?.try_into().ok()?)));
    let at = 8 + count(6)?;
    let all = rsn.get(at + 2..)?;
    let all = all.get(..count(at)?).unwrap_or(all).as_chunks::<4>().0;
    let found = all.iter().fold(0, |found, suite| {
        found
            | match suite {
                [0, 0x0f, 0xac, 8 | 9 | 11..=13 | 24 | 25] => 4,
                [0, 0x0f, 0xac, 18] => 8,
                _ => 2,
            }
    });
    Some(found).filter(|found| *found > 0)
}

/// Those that tell what something is. A battery does not.
fn service(d: &mut Device, uuid: [u8; 2]) {
    let (label, kind) = match u16::from_le_bytes(uuid) {
        0x180d => ("", Text::HeartRate),
        0x1812 => ("", Text::KeysOrMouse),
        0xfe2c => ("", Text::FastPair),
        0xfeaa => ("", Text::Beacon),
        0xfd6f => ("", Text::Exposure),
        0xfeed | 0xfeec | 0xfd84 => ("Tile", Text::Tracker),
        0xfd5a => ("Samsung", Text::Tracker),
        _ => return,
    };
    if !label.is_empty() {
        d.label = label;
    }
    d.kind = d.kind.or(Some(kind));
}

/// The kind that a device says it is.
fn appearance(value: u16) -> Option<Text> {
    Some(match (value >> 6, value & 63) {
        (1, _) => Text::Phone,
        (2, _) => Text::Computer,
        (3, _) => Text::Watch,
        (5, _) => Text::Screen,
        (6, _) => Text::RemoteControl,
        (8, _) => Text::Tracker,
        (0x0d, _) => Text::HeartRate,
        (0x0f, 1) => Text::Keyboard,
        (0x0f, 2) => Text::Mouse,
        (0x0f, 3 | 4) => Text::Gamepad,
        (0x0f, _) => Text::KeysOrMouse,
        (0x15, _) => Text::Sensor,
        (0x16 | 0x1f, _) => Text::Lamp,
        (0x21, _) => Text::Speaker,
        (0x25, _) => Text::Headphones,
        _ => return None,
    })
}

/// Who has which number, for the ones that are seen most.
const COMPANIES: [(u16, &str); 20] = [
    (0x004c, "Apple"),
    (0x0006, "Microsoft"),
    (0x0075, "Samsung"),
    (0x00e0, "Google"),
    (0x018e, "Google"),
    (0x0171, "Amazon"),
    (0x038f, "Xiaomi"),
    (0x0157, "Amazfit"),
    (0x027d, "Huawei"),
    (0x0087, "Garmin"),
    (0x006b, "Polar"),
    (0x012d, "Sony"),
    (0x009e, "Bose"),
    (0x0057, "Harman"),
    (0x0067, "Jabra"),
    (0x00c4, "LG"),
    (0x01da, "Logitech"),
    (0x060f, "Signify (Hue)"),
    (0x067c, "Tile"),
    (0x02e5, "Espressif"),
];
