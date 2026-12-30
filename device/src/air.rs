//! What the listening tools make of what the radio hears: which network or
//! device it is, what it is called and how strong it comes in. This only reads
//! bytes that anybody can send, so nothing in them is trusted, and it keeps no
//! more than fits in a list of a fixed size. What devices say to each other is
//! not looked at.

use alloc::vec::Vec;

use espcrypt_touch::{
    board::{Band, Channel, Device, FAR, Name, Focus, Point, STEPS, Signal, Slice, WEAKEST, Watch},
    text::Text,
};

use crate::airtime::{Meter, Sign};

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
/// A strength that is older than this says nothing of now.
const OLD: u32 = 500;
/// An access point that is watched can be on another channel by now when it is
/// silent for this long.
const LOST: u32 = 4_000;
/// In microseconds: an answer to somebody who asks for the channel comes
/// sooner than this, also a slow one.
const ANSWER: u32 = 330;

pub struct Air {
    pub band: Band,
    /// The strongest first, and networks before devices. `first` and `last`
    /// are times here.
    seen: Vec<Device>,
    pub attacks: u32,
    attacked: u32,
    sorted: u32,
    /// What was measured on every channel, and when.
    channels: [(Channel, u32); 13],
    /// The channel that the radio is on, and how busy that is.
    here: u8,
    meter: Meter,
    /// For the signal scan, or else for the lists.
    watch: Option<Watch>,
    /// Somebody looks at this one.
    look: [u8; 6],
    /// The sum of how strong that was in the signal scan, and how many times.
    levels: (i32, i32),
    /// How many times the radio went on, and the last channel of its round.
    step: u8,
    round: u8,
    /// For the spectrogram.
    part: Option<Focus>,
    /// For how many microseconds something was on the air at every strength,
    /// or only in the first of them, on the channel where the radio is now.
    times: [u32; STEPS],
    /// The same of every channel the last time, of 1000.
    shares: [u16; STEPS],
    /// When it began to count.
    since: u32,
}

const NOTHING: (Channel, u32) = (Channel { noise: None, busy: 0, own: 0, turn: 0, ago: 0 }, 0);

impl Air {
    pub const fn new() -> Self {
        Self {
            band: Band::Wifi,
            seen: Vec::new(),
            attacks: 0,
            attacked: 0,
            sorted: 0,
            channels: [NOTHING; 13],
            here: 0,
            meter: Meter::new(),
            watch: None,
            look: [0; 6],
            levels: (0, 0),
            step: 0,
            round: 0,
            part: None,
            times: [0; STEPS],
            shares: [0; STEPS],
            since: 0,
        }
    }

    /// Forgets all. False when there is no memory for the list.
    pub fn start(&mut self, band: Band) -> bool {
        *self = Self { band, ..Self::new() };
        self.seen.try_reserve_exact(NETWORKS + DEVICES).is_ok()
    }

    /// What somebody looks at now.
    pub fn look_at(&mut self, watch: Option<Watch>, look: [u8; 6]) {
        if (self.watch, self.look) != (watch, look) {
            (self.watch, self.look, self.levels, self.step) = (watch, look, (0, 0), 0);
        }
    }

    /// Which part of the air the spectrogram is of now, when there is one.
    pub fn look_into(&mut self, now: u32, part: Option<Focus>) {
        if self.part != part {
            (self.part, self.times, self.shares, self.since) = (part, [0; STEPS], [0; STEPS], now);
        }
    }

    /// The radio goes from one channel to another for the spectrogram.
    pub fn sweeps(&self) -> bool {
        self.part == Some(Focus::All) && self.band != Band::Bluetooth
    }

    /// Something was on the air for so many microseconds.
    fn count(&mut self, rssi: i8, lasts: u32) {
        if self.part.is_some() {
            let step = (i32::from(rssi) - i32::from(WEAKEST)).max(0) as usize / 5;
            let time = &mut self.times[if self.sweeps() { 0 } else { step.min(STEPS - 1) }];
            *time = time.saturating_add(lasts);
        }
    }

    /// What was heard for the spectrogram, which begins to count again then.
    pub fn slice(&mut self, now: u32, listening: bool) -> Option<Slice> {
        /// What is silent for longer is not there now.
        const HERE: u32 = 8_000;
        self.tidy(now);
        let (part, band) = (self.part?, self.band);
        let there = |d: &&Device| match part {
            Focus::Channel(channel) => d.channel == channel && now.wrapping_sub(d.last) < HERE,
            _ => band == Band::Bluetooth,
        };
        let mut devices = Vec::new();
        devices.try_reserve_exact(self.seen.iter().filter(there).count()).ok()?;
        let ago = |then: u32| now.wrapping_sub(then) / 1000;
        devices.extend(self.seen.iter().filter(there).map(|d| Device { first: ago(d.first), last: ago(d.last), ..*d }));
        if !self.sweeps() {
            // Just after it began one thing would seem to be all there is.
            let passed = now.wrapping_sub(self.since).max(100).saturating_mul(1000);
            self.shares = core::mem::replace(&mut self.times, [0; STEPS]).map(|time| share(time, passed));
            self.since = now;
        }
        let channel = match part {
            Focus::Channel(channel) => self.channels.get(usize::from(channel).wrapping_sub(1)),
            _ => None,
        };
        let channel = channel.map(|(channel, at)| Channel { ago: (now.wrapping_sub(*at) / 100).min(255) as u8, ..*channel });
        Some(Slice { band, part, now, listening, shares: self.shares, channel: channel.unwrap_or_default(), devices })
    }

    /// Where the radio goes now.
    pub fn next(&mut self, now: u32) -> u8 {
        self.step = self.step.wrapping_add(1);
        let step = usize::from(self.step);
        let known = |d: &&Device| (1..=13).contains(&d.channel);
        let look = self.seen.iter().find(|d| d.mac == self.look).filter(known);
        let to = match (self.watch, look) {
            (Some(Watch::One(channel)), _) => Some(channel).filter(|channel| (1..=13).contains(channel)),
            // One in the lists gets half of the time.
            (None, Some(d)) if step % 2 == 0 => Some(d.channel),
            (Some(Watch::Point(_) | Watch::Compare(_)), Some(d)) if now.wrapping_sub(d.at) > LOST && step % 2 == 0 => None,
            (Some(Watch::Point(_)), Some(d)) if step % 8 == 0 => {
                let same = |other: &&Device| other.network && other.channel != d.channel && other.name.text() == d.name.text();
                let others = || self.seen.iter().filter(|_| !d.name.text().is_empty()).filter(same).filter(known);
                let other = others().nth(step / 8 % others().count().max(1));
                Some(other.unwrap_or(d).channel)
            }
            // The others are only heard now and then, to know who is there.
            (Some(Watch::Compare(_)), Some(_)) if step % 2 == 0 => [Some(1), Some(6), Some(11), None][step / 2 % 4],
            (Some(Watch::Point(_) | Watch::Compare(_)), Some(d)) => Some(d.channel),
            _ => None,
        };
        to.unwrap_or_else(|| {
            self.round = self.round % 13 + 1;
            self.round
        })
    }

    /// The radio is on this channel from now on.
    pub fn come(&mut self, channel: u8) {
        (self.here, self.meter) = (channel, Meter::new());
    }

    /// It was there for so many microseconds, and this is the noise.
    pub fn leave(&mut self, now: u32, passed: u32, noise: Option<i8>) {
        if let Some((channel, at)) = self.channels.get_mut(usize::from(self.here).wrapping_sub(1)) {
            let turn = channel.turn.checked_add(1).unwrap_or(1);
            let (busy, own) = self.meter.share(passed);
            (*channel, *at) = (Channel { noise, busy, own, turn, ago: 0 }, now);
        }
        if self.sweeps() {
            let time = core::mem::take(&mut self.times[0]);
            if let Some(at) = self.shares.get_mut(usize::from(self.here).wrapping_sub(1)) {
                *at = share(time, passed);
            }
        }
    }

    /// Finds one or adds it. `None` when all the places are of others that
    /// were just heard. `FAR` is a strength that is not known.
    fn note(&mut self, now: u32, mac: [u8; 6], network: bool, rssi: i8) -> Option<&mut Device> {
        if network {
            // One that was taken for a device needs a place among these. Else
            // it counts for neither, and the list can grow without an end.
            self.seen.retain(|d| d.mac != mac || d.network);
        }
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
                side: 0,
                rssi,
                at: now,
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
        if rssi != FAR {
            // One odd frame hardly moves it, but somebody can walk around.
            let old = d.rssi == FAR || now.wrapping_sub(d.at) > OLD;
            d.rssi = if old { rssi } else { ((i32::from(d.rssi) * 3 + i32::from(rssi)) / 4) as i8 };
            d.at = now;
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

    /// Forgets what is gone, and puts the rest in order now and then.
    fn tidy(&mut self, now: u32) {
        let look = self.look;
        self.seen.retain(|d| now.wrapping_sub(d.last) < GONE || d.mac == look);
        if now.wrapping_sub(self.sorted) > ORDER {
            self.sorted = now;
            for at in 1..self.seen.len() {
                self.settle(at);
            }
        }
    }

    /// What is there now, or `None` without the memory to tell it.
    pub fn rows(&mut self, now: u32) -> Option<Vec<Device>> {
        self.tidy(now);
        let mut rows = Vec::new();
        rows.try_reserve_exact(self.seen.len()).ok()?;
        let ago = |then: u32| now.wrapping_sub(then) / 1000;
        rows.extend(self.seen.iter().map(|d| Device { first: ago(d.first), last: ago(d.last), ..*d }));
        Some(rows)
    }

    /// The same for the signal scan.
    pub fn signal(&mut self, now: u32, listening: bool) -> Option<Signal> {
        self.tidy(now);
        let ago = |then: u32| (now.wrapping_sub(then) / 100).min(255) as u8;
        let networks = || self.seen.iter().filter(|d| d.network);
        let mut points = Vec::new();
        points.try_reserve_exact(networks().count()).ok()?;
        points.extend(networks().map(|d| Point {
            mac: d.mac,
            name: d.name,
            channel: d.channel,
            side: d.side,
            rssi: d.rssi,
            ago: if d.rssi == FAR { 255 } else { ago(d.at) },
            clients: self.seen.iter().filter(|of| !of.network && of.of == d.mac).count() as u8,
        }));
        let (sum, count) = core::mem::take(&mut self.levels);
        let level = if count > 0 { (sum / count) as i8 } else { FAR };
        let channels = self.channels.map(|(channel, at)| Channel { ago: ago(at), ..channel });
        Some(Signal { watch: self.watch.unwrap_or(Watch::All), now, listening, channels, points, level })
    }

    /// A frame of Wi-Fi, without the four bytes at its end. Nothing is in it
    /// when the radio only saw that it went by.
    pub fn frame(&mut self, now: u32, sign: &Sign, body: &[u8]) {
        let Sign { channel, rssi, .. } = *sign;
        let (before, lasts) = sign.lasts();
        if channel == self.here {
            if self.band != Band::Mesh {
                self.count(rssi, before + lasts);
            }
            // The highest bit is for a number that is not a time.
            let takes = match body {
                [_, _, low, high @ ..0x80, ..] => u16::from_le_bytes([*low, *high]).into(),
                _ => 0,
            };
            let macs = body.get(4..).unwrap_or_default().as_chunks::<6>().0;
            let macs = &macs[..macs.len().min(3)];
            // With only one in it, that is for whom it is.
            let ours = macs.contains(&self.look).then_some(true).or((macs.len() > 1).then_some(false));
            match body.first() {
                // It asks for the channel. Without an answer it does not get
                // that, and the answer says again for how long.
                Some(0xb4) => self.meter.add(sign, takes.min(ANSWER), ours),
                _ => self.meter.add(sign, takes, ours),
            }
            if body.first() == Some(&0xe4) {
                self.meter.free();
            }
        }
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
        if self.band == Band::Mesh {
            if !mesh {
                return;
            }
            if channel == self.here {
                self.count(rssi, before + lasts);
            }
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
        // The other frames of a network can be sent with less power than a
        // beacon, and one that is heard from the channel next to its own
        // sounds weaker than it is.
        let level = match () {
            () if tells => own_channel(body).is_none_or(|own| own == channel),
            () => !self.seen.iter().any(|d| d.mac == from && d.network && d.rssi != FAR),
        };
        if tells && level && from == self.look {
            self.levels = (self.levels.0 + i32::from(rssi), self.levels.1 + 1);
        }
        let Some(d) = self.note(now, from, tells || way == 2, if level { rssi } else { FAR }) else { return };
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
        self.told(now, [a, b, c, d, e, f], address & 1 > 0, data, rssi as i8);
    }

    /// The same, already taken apart. The address has its last byte first.
    pub fn told(&mut self, now: u32, mut mac: [u8; 6], random: bool, data: &[u8], rssi: i8) {
        mac.reverse();
        let rssi = rssi.min(0);
        if !matches!(self.part, Some(Focus::Device(one)) if one != mac) {
            // Every byte takes 8 microseconds, and there are 16 around it.
            self.count(rssi, 8 * (16 + data.len() as u32));
        }
        let Some(d) = self.note(now, mac, false, rssi) else { return };
        d.random = random;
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

/// A part of the time, of 1000. What was there at all is never nothing.
fn share(time: u32, passed: u32) -> u16 {
    (u64::from(time) * 1000).div_ceil(passed.max(1).into()).min(1000) as u16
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

/// The channel that a beacon says it is on.
fn own_channel(body: &[u8]) -> Option<u8> {
    parts(body.get(12..)?, false).find_map(|part| match part {
        (3, &[channel]) | (61, &[channel, ..]) => Some(channel),
        _ => None,
    })
}

/// What a network tells of itself: its name, its channel and how it is closed.
fn beacon(d: &mut Device, body: &[u8]) {
    let Some((fixed, rest)) = body.split_first_chunk::<12>() else { return };
    let mut keys = 0;
    d.side = 0;
    for (sort, part) in parts(rest, false) {
        if let (61, &[_, more, ..]) = (sort, part) {
            d.side = [0, 1, 0, -1][usize::from(more & 3)];
        }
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
