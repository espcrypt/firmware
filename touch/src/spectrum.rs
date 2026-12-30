//! The spectrogram of the listening tools: what is on the air, over time. Of
//! all channels it shows how busy each of them is, and of one channel how
//! strong the things are that send there. Bluetooth goes by device: the radio
//! does not tell on which channel it heard something.

use alloc::{boxed::Box, format, string::String, vec::Vec};

use crate::{
    TICKS,
    board::*,
    canvas::*,
    font::*,
    kit::*,
    pages::{address, low, nothing},
    text::Text,
};

/// How many steps of time there are at most: the width of the screen.
const KEPT: usize = 144;
/// Milliseconds for a step, and points across. All channels together take a
/// second.
const STEP: (u32, i32) = (250, 2);
const ROUND: (u32, i32) = (1_000, 4);
/// The board counts until somebody asks. After more steps than this without
/// that nobody knows when it was.
const LATE: u32 = 6;
/// Without an answer for so many ticks nothing is of now any more.
const SILENCE: u32 = 3 * TICKS;
/// The room for the numbers before it.
const AXIS: i32 = 28;
const CHANNELS: u8 = 13;
/// One line of the text under it.
const LINE_HIGH: i32 = 19;

pub struct Spectrum {
    pub band: Band,
    part: Focus,
    /// Steps of time one after another, each with how much there was at every
    /// strength or on every channel, from 0 to 15. The new takes the place of
    /// the oldest.
    all: Vec<[u8; STEPS]>,
    /// The number of the newest step.
    last: u32,
    /// What was heard last, of 1000.
    shares: [u16; STEPS],
    channel: Channel,
    devices: Vec<Device>,
    /// Ticks since the last answer, or `None` before the first.
    waited: Option<u32>,
    listening: bool,
}

/// Also something that is only there for a moment can be seen: twice as much
/// is one more or two.
fn level(share: u16) -> u8 {
    let bits = u16::BITS - share.leading_zeros();
    if share == 0 { 0 } else { (3 + bits * 6 / 5).min(15) as u8 }
}

fn heat(v: &View, level: u8) -> Tone {
    let level = u32::from(level);
    if level <= 9 { v.mixed(ACCENT, SURFACE, 1 + level * 14 / 9) } else { v.mixed(INK, ACCENT, (level - 9) * 5 / 2) }
}

impl Spectrum {
    /// `None` without the memory for it.
    pub fn new(band: Band, part: Focus) -> Option<Box<Self>> {
        let mut all = Vec::new();
        all.try_reserve_exact(KEPT).ok()?;
        all.resize(KEPT, [0; STEPS]);
        // Without room for a box the board would stop.
        Vec::<Self>::new().try_reserve_exact(1).ok()?;
        Some(Box::new(Self {
            band,
            part,
            all,
            last: 0,
            shares: [0; STEPS],
            channel: Channel::default(),
            devices: Vec::new(),
            waited: None,
            listening: true,
        }))
    }

    pub fn job(&self) -> Job {
        Job::Spectrum(self.band, self.part)
    }

    /// The channels are the lines of it, and not how strong something is.
    fn sweeps(&self) -> bool {
        self.part == Focus::All && self.band != Band::Bluetooth
    }

    fn step(&self) -> (u32, i32) {
        if self.sweeps() { ROUND } else { STEP }
    }

    /// So many steps before the newest.
    fn at(&self, back: usize) -> &[u8; STEPS] {
        &self.all[(self.last as usize).wrapping_sub(back) % KEPT]
    }

    /// Takes what the board heard.
    pub fn hear(&mut self, slice: Slice) {
        // What was asked for another part is of no use here.
        if (slice.band, slice.part) != (self.band, self.part) {
            return;
        }
        // Not from 0, so that there are steps before the first too.
        let step = slice.now / self.step().0 + KEPT as u32;
        let new = step.wrapping_sub(self.last);
        let levels = slice.shares.map(level);
        // What was heard is of all the time since the last answer.
        let known = self.waited.is_some() && new <= LATE;
        for back in 0..new.min(KEPT as u32) {
            let at = step.wrapping_sub(back) as usize % KEPT;
            self.all[at] = if known || back == 0 { levels } else { [0; STEPS] };
        }
        if new == 0 {
            let sweeps = self.sweeps();
            for (old, new) in self.all[step as usize % KEPT].iter_mut().zip(levels) {
                *old = if sweeps { new } else { new.max(*old) };
            }
        }
        (self.last, self.waited, self.listening) = (step, Some(0), slice.listening);
        let mut devices = slice.devices;
        if let Focus::Device(_) = self.part {
            // They keep their order, so that down and then up is the same one
            // again.
            let place = |d: &Device| self.devices.iter().position(|old| old.mac == d.mac).unwrap_or(usize::MAX);
            devices.sort_unstable_by_key(|d| (place(d), d.mac));
        }
        (self.shares, self.channel, self.devices) = (slice.shares, slice.channel, devices);
    }

    /// Another tick without an answer of the board. True when that changes
    /// what is on the screen.
    pub fn tick(&mut self) -> bool {
        let Some(waited) = &mut self.waited else { return false };
        *waited += 1;
        let late = *waited >= SILENCE;
        if late {
            self.forget();
        }
        late
    }

    fn forget(&mut self) {
        (self.shares, self.channel, self.waited) = ([0; STEPS], Channel::default(), None);
        self.all.fill([0; STEPS]);
        // The devices are also the way from one to the next.
        if self.band != Band::Bluetooth {
            self.devices.clear();
        }
    }

    fn go(&mut self, part: Focus) {
        if self.part != part {
            self.part = part;
            self.forget();
        }
    }

    pub fn act(&mut self, act: Act) {
        match act {
            Act::Less(_) => self.turn(false),
            Act::More(_) => self.turn(true),
            Act::Say(Text::AllChannels | Text::AllDevices) => self.go(Focus::All),
            Act::Pick(i) if self.band == Band::Bluetooth => {
                if let Some(d) = self.devices.get(usize::from(i)) {
                    self.go(Focus::Device(d.mac));
                }
            }
            Act::Pick(i @ 1..=13) => self.go(Focus::Channel(i as u8)),
            _ => {}
        }
    }

    /// The next channel up or down, or the device above or under this one.
    /// All of them are between the last and the first.
    fn turn(&mut self, up: bool) {
        let part = if self.band == Band::Bluetooth {
            let count = self.devices.len() + 1;
            let now = match self.part {
                Focus::Device(mac) => self.devices.iter().position(|d| d.mac == mac).map_or(0, |at| at + 1),
                _ => 0,
            };
            let next = (now + if up { count - 1 } else { 1 }) % count;
            next.checked_sub(1).and_then(|at| self.devices.get(at)).map_or(Focus::All, |d| Focus::Device(d.mac))
        } else {
            let now = if let Focus::Channel(channel) = self.part { channel } else { 0 };
            match (now + if up { 1 } else { CHANNELS }) % (CHANNELS + 1) {
                0 => Focus::All,
                channel => Focus::Channel(channel),
            }
        };
        self.go(part);
    }

    pub fn view(&self, v: &mut View, status: &Status) {
        v.head(v.say(Text::Spectrum), None);
        if !self.listening {
            nothing(v, Some(Icon::Wifi), Text::WirelessOffFirst);
            if status.lock == Lock::Open {
                v.button(low(v), Act::Say(Text::Wireless), Look::Main, Text::Wireless);
            }
            return;
        }
        self.chosen(v);
        let (top, high) = if v.wide() { (84, 6) } else { (88, 10) };
        let foot = top + STEPS as i32 * high;
        self.picture(v, top, high);
        let (step, each) = self.step();
        let past = format!("-{} s", ((v.w - AXIS - EDGE) / each) as u32 * step / 1000);
        v.text(AXIS, foot + 2, &TINY, MUTE, &past);
        let now = v.say(Text::Now);
        v.text(v.w - EDGE - TINY.width(now), foot + 2, &TINY, MUTE, now);
        self.about(v, foot + 18);
    }

    /// What it is of, between down and up.
    fn chosen(&self, v: &mut View) {
        let (y, high, wide) = (HEAD - 2, 40, if v.wide() { 56 } else { 46 });
        v.icon_button(rect(EDGE, y, wide, high), Act::Less(0), Icon::Down, Look::Plain);
        v.icon_button(rect(v.w - EDGE - wide, y, wide, high), Act::More(0), Icon::Up, Look::Plain);
        let at = rect(EDGE + wide + GAP, y, v.w - 2 * (EDGE + wide + GAP), high);
        let every = if self.band == Band::Bluetooth { Text::AllDevices } else { Text::AllChannels };
        // A touch goes back to all of them.
        if self.part != Focus::All && v.touch(at, Act::Say(every)) {
            v.round(at, 8, RAISED);
        }
        let (title, detail) = match self.part {
            Focus::Channel(channel) => (v.say(Text::OneChannel).replace('#', &format!("{channel}")), format!("{} MHz", 2407 + 5 * u32::from(channel))),
            Focus::Device(mac) => match self.devices.iter().find(|d| d.mac == mac) {
                Some(d) => (d.title(v.language), d.level()),
                None => (address(&mac), "–".into()),
            },
            Focus::All if self.band == Band::Bluetooth => (v.say(every).into(), format!("{}", self.devices.len())),
            Focus::All => (v.say(every).into(), "2412–2472 MHz".into()),
        };
        v.middle(rect(at.x, y, at.w, 22), &BODY, INK, &title);
        v.middle(rect(at.x, y + 21, at.w, 18), &SMALL, MUTE, &detail);
    }

    /// Time goes to the right. The strongest, or the highest channel, is at
    /// the top.
    fn picture(&self, v: &mut View, top: i32, high: i32) {
        let sweeps = self.sweeps();
        let rows = if sweeps { i32::from(CHANNELS) } else { STEPS as i32 };
        // The same place for both.
        let top = top + (STEPS as i32 - rows) * high;
        let (_, each) = self.step();
        let count = ((v.w - AXIS - EDGE) / each) as usize;
        let wide = count as i32 * each;
        v.fill(rect(AXIS, top, wide, rows * high), SURFACE);
        for row in 0..rows {
            let y = top + (rows - 1 - row) * high;
            let place = rect(AXIS, y, wide, high);
            if sweeps && v.touch(rect(0, y, v.w, high), Act::Pick(row as u16 + 1)) {
                v.fill(place, PRESSED);
            }
            if !v.sees(place) {
                continue;
            }
            // Steps that are the same go together.
            let now = |i: usize| self.at(count - 1 - i)[row as usize];
            let mut from = 0;
            for i in 1..=count {
                let level = now(from);
                if i == count || now(i) != level {
                    if level > 0 {
                        let at = rect(AXIS + from as i32 * each, y, (i - from) as i32 * each, high - i32::from(sweeps));
                        v.fill(at, heat(v, level));
                    }
                    from = i;
                }
            }
        }
        // As many numbers as there is room for.
        if sweeps {
            let apart = if high < 8 { 3 } else { 2 };
            for channel in (1..=rows).step_by(apart) {
                self.number(v, top + (rows - channel) * high + high / 2, &format!("{channel}"));
            }
        } else {
            for level in [-40, -60, -80] {
                let y = top + (i32::from(WEAKEST) + 5 * rows - level) * high / 5;
                self.number(v, y, &format!("{level}"));
            }
        }
        v.fill(rect(AXIS, top + rows * high, wide, 1), RIM);
        if self.waited.is_none() {
            v.center(top + rows * high / 2 - 10, &BODY, MUTE, v.say(Text::Listening));
        }
    }

    fn number(&self, v: &mut View, middle: i32, text: &str) {
        v.text(AXIS - 4 - TINY.width(text), middle - 8, &TINY, MUTE, text);
    }

    /// What it means, and who is there, for as far as there is room.
    fn about(&self, v: &mut View, top: i32) {
        let (left, wide) = (EDGE + 2, v.w - 2 * EDGE - 4);
        let first = rect(left, top, wide, LINE_HIGH);
        match self.part {
            Focus::Channel(_) => {
                let there = self.channel.turn > 0;
                let busy = if there { format!("{} {}%", v.say(Text::Busy), self.channel.busy) } else { String::new() };
                v.line(first, &SMALL, TEXT, &busy);
                if let Some(noise) = self.channel.noise.filter(|_| there) {
                    end(v, first, TEXT, &format!("{} {noise} dBm", v.say(Text::Noise)));
                }
            }
            Focus::Device(mac) => {
                if let Some(d) = self.devices.iter().find(|d| d.mac == mac) {
                    let wide = end(v, first, TEXT, d.sort(v.language));
                    v.line(rect(left, top, first.w - wide - 6, LINE_HIGH), &SMALL, TEXT, &address(&mac));
                }
                let _under = v.block(left, top + LINE_HIGH, wide, &SMALL, MUTE, v.say(Text::MoreColour));
                return;
            }
            Focus::All => v.line(first, &SMALL, MUTE, v.say(if self.band == Band::Bluetooth { Text::GoesByDevice } else { Text::MoreColour })),
        }
        let rows = ((v.h - top - 2) / LINE_HIGH - 1) as usize;
        let row = |i: usize| rect(left, top + (i as i32 + 1) * LINE_HIGH, wide, LINE_HIGH);
        if self.sweeps() {
            // The busiest.
            let mut all: [(u16, u8); 13] = core::array::from_fn(|i| (self.shares[i], i as u8 + 1));
            all.sort_unstable_by_key(|(share, channel)| (core::cmp::Reverse(*share), *channel));
            for (i, (share, channel)) in all.into_iter().take(rows).filter(|(share, _)| *share > 0).enumerate() {
                let name = v.say(Text::OneChannel).replace('#', &format!("{channel}"));
                let tone = if v.touch(row(i), Act::Pick(channel.into())) { ACCENT } else { INK };
                // One that says it is there is less than a whole part.
                let value = if share < 10 { "<1%".into() } else { format!("{}%", share / 10) };
                pair(v, row(i), tone, &name, &value);
            }
            return;
        }
        for (i, d) in self.devices.iter().take(rows).enumerate() {
            let down = self.band == Band::Bluetooth && v.touch(row(i), Act::Pick(i as u16));
            pair(v, row(i), if down { ACCENT } else { INK }, &d.title(v.language), &d.level());
        }
        if self.devices.is_empty() && self.waited.is_some() {
            v.line(row(0), &SMALL, MUTE, v.say(if self.band == Band::Wifi { Text::NobodyHere } else { Text::NoDevices }));
        }
    }
}

/// At the end of a line. Gives how wide that is.
fn end(v: &mut View, at: Rect, tone: Tone, text: &str) -> i32 {
    let wide = SMALL.width(text).min(at.w);
    v.line(rect(at.right() - wide, at.y, wide, at.h), &SMALL, tone, text);
    wide
}

fn pair(v: &mut View, at: Rect, tone: Tone, name: &str, value: &str) {
    let wide = end(v, at, MUTE, value);
    v.line(rect(at.x, at.y, at.w - wide - 6, at.h), &SMALL, tone, name);
}
