//! The signal scan of the listening tools, for somebody who wants to know why
//! the Wi-Fi is bad: every channel with its noise and how busy it is, one
//! network while they walk around with the board, and what is wrong there.

use alloc::{boxed::Box, format, string::String, vec::Vec};

use crate::{
    TICKS,
    board::{Channel, FAR, Lock, Point, Signal, Status, Watch},
    canvas::*,
    font::*,
    kit::*,
    pages::{Place, low, nothing},
    text::Text,
    verdict::{BUSY, Load, Said, Verdict, judge},
};

/// The picture is made in strips of this many lines, and only those that
/// changed are made again. What is tall is cut there, so that another top
/// changes nothing under it.
const STRIP: i32 = 20;
/// Milliseconds for every point across in what goes over time, and the most
/// that is kept of that.
const STEP: u32 = 400;
const MOST: usize = 288;
const MINUTE: u32 = 60_000 / STEP;
/// Tenths of a second. All channels take less than three seconds, so what is
/// older than the first of these is not there now. Where the radio stays it
/// is the second, and only what is newer than the third is a point of a line.
const OLD: u8 = 60;
const STALE: u8 = 30;
const FRESH: u8 = 6;
/// Another access point of the same network has to be this much stronger to
/// tell about it, in dB.
const STRONGER: i32 = 6;
/// Times that the radio was on a channel before it can be compared.
const ENOUGH: u8 = 3;
/// For so many milliseconds the network of the board can still turn up.
const FIRST: u32 = 4_000;
/// Without an answer for so many ticks the numbers are not of now any more.
const SILENCE: u32 = 3 * TICKS;
/// The room for the numbers before a graph.
const AXIS: i32 = 26;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Channels,
    Network,
    Verdict,
}

const TABS: [(Tab, Text); 3] = [(Tab::Channels, Text::Channels), (Tab::Network, Text::Network), (Tab::Verdict, Text::Verdict)];

/// What was measured in one step of time.
#[derive(Clone, Copy)]
struct Sample {
    /// In dBm, or `FAR`.
    noise: i8,
    /// Of 100, or `NEVER`.
    busy: u8,
    /// How strong the networks are, in dBm, or `FAR`.
    levels: [i8; 3],
}

const NEVER: u8 = u8::MAX;
const EMPTY: Sample = Sample { noise: FAR, busy: NEVER, levels: [FAR; 3] };

/// What was measured over time. The new takes the place of the oldest.
struct Past {
    all: Vec<Sample>,
    /// The number of the newest step.
    last: u32,
    /// What it is of.
    of: Watch,
}

impl Past {
    fn new() -> Option<Self> {
        let mut all = Vec::new();
        all.try_reserve_exact(MOST).ok()?;
        all.resize(MOST, EMPTY);
        Some(Self { all, last: MOST as u32, of: Watch::All })
    }

    fn place(&self, back: u32) -> usize {
        (self.last - back) as usize % MOST
    }

    /// So many steps before the newest.
    fn at(&self, back: u32) -> Sample {
        if back < MOST as u32 { self.all[self.place(back)] } else { EMPTY }
    }

    /// Goes on to this time. What was not measured stays empty.
    fn go(&mut self, now: u32) {
        // Not from 0, so that there are steps before the first too.
        let step = now / STEP + MOST as u32;
        let new = step.wrapping_sub(self.last).min(MOST as u32);
        self.last = step;
        for back in 0..new {
            let at = self.place(back);
            self.all[at] = EMPTY;
        }
    }

    /// Takes what was measured now. More of that in one step counts together.
    fn take(&mut self, channel: &Channel, levels: [i8; 3]) {
        let at = self.place(0);
        let mix = |old: i32, new: i32| (old + new) / 2;
        let now = &mut self.all[at];
        if channel.turn > 0 && channel.ago < FRESH {
            if let Some(noise) = channel.noise {
                now.noise = known(now.noise).map_or(noise, |old| mix(old, noise.into()) as i8);
            }
            now.busy = if now.busy == NEVER { channel.busy } else { mix(now.busy.into(), channel.busy.into()) as u8 };
        }
        for (line, new) in levels.into_iter().enumerate().filter(|(_, new)| *new != FAR) {
            let old = &mut self.all[at].levels[line];
            *old = known(*old).map_or(new, |old| mix(old, new.into()) as i8);
            self.join(line);
        }
    }

    /// Now and then nothing comes through for a moment: that is no gap.
    fn join(&mut self, line: usize) {
        const SHORT: u32 = 3;
        let now = i32::from(self.at(0).levels[line]);
        let Some((before, was)) = (1..=SHORT).find_map(|back| Some((back, level(self.at(back), line)?))) else { return };
        for back in 1..before {
            let at = self.place(back);
            self.all[at].levels[line] = (now + (was - now) * back as i32 / before as i32) as i8;
        }
    }

    /// In quarters, and a little smoother than it was measured.
    fn smooth(&self, back: u32, get: impl Fn(Sample) -> Option<i32>) -> Option<i32> {
        let now = get(self.at(back))?;
        let beside = |back: u32| get(self.at(back)).unwrap_or(now);
        Some(beside(back + 1) + 2 * now + back.checked_sub(1).map_or(now, beside))
    }

    /// The average of the last so many steps.
    fn mean(&self, steps: u32, get: impl Fn(Sample) -> Option<i32>) -> Option<i32> {
        let all = (0..steps).filter_map(|back| get(self.at(back)));
        let (sum, count) = all.fold((0, 0), |(sum, count), value| (sum + value, count + 1));
        (count > 0).then(|| (2 * sum + count).div_euclid(2 * count))
    }
}

fn known(level: i8) -> Option<i32> {
    Some(i32::from(level)).filter(|_| level != FAR)
}

fn level(sample: Sample, line: usize) -> Option<i32> {
    known(sample.levels[line])
}

fn noise(sample: Sample) -> Option<i32> {
    known(sample.noise)
}

fn busy(sample: Sample) -> Option<i32> {
    Some(i32::from(sample.busy)).filter(|_| sample.busy != NEVER)
}

/// The average of a channel over the last times that the radio was there, in
/// 16ths.
#[derive(Clone, Copy, Default)]
struct Mean {
    turn: u8,
    times: u8,
    busy: i32,
    own: i32,
    noise: Option<i32>,
}

impl Mean {
    fn add(&mut self, channel: &Channel) {
        if channel.turn == self.turn || channel.ago > OLD {
            return;
        }
        (self.turn, self.times) = (channel.turn, self.times.saturating_add(1));
        // From the fourth on, a new one counts for a quarter.
        let part = i32::from(self.times.min(4));
        let mix = |old: i32, new: i32| old + (16 * new - old) / part;
        self.busy = mix(self.busy, channel.busy.into());
        self.own = mix(self.own, channel.own.into());
        self.noise = channel.noise.map(|noise| mix(self.noise.unwrap_or(16 * i32::from(noise)), noise.into()));
    }

    fn load(&self, beside: usize) -> Load {
        let whole = |value: i32| (value + 8).div_euclid(16);
        Load {
            noise: self.noise.map(|noise| whole(noise) as i8),
            busy: whole(self.busy) as u8,
            own: whole(self.own) as u8,
            beside: beside as u8,
        }
    }
}

pub struct Scan {
    tab: Tab,
    /// The channel that is open.
    channel: Option<u8>,
    /// Another network is chosen.
    chooses: bool,
    pub place: Place,
    /// The names of the networks that the board goes to, when they are known.
    own: Option<[String; 2]>,
    /// The access point that is watched, as it was last heard.
    target: Option<Point>,
    heard: Option<Signal>,
    /// Ticks since then.
    waited: u32,
    /// The first time that something was heard.
    since: Option<u32>,
    past: Past,
    /// Which networks have the lines on the page of a channel.
    lines: [Option<[u8; 6]>; 3],
    /// Of the network, in dBm: now, and the worst and the best of the last
    /// minute.
    now: Option<i32>,
    range: Option<(i32, i32)>,
    /// How strong it was where somebody put a mark.
    mark: Option<i32>,
    /// Another access point of the network that is a lot stronger here.
    rival: Option<Point>,
    /// Channel 1, 6 and 11, and that of the network.
    means: [Mean; 4],
    said: Option<Said>,
    /// What would be said now, and since when.
    next: Option<(Said, u32)>,
}

impl Scan {
    /// For all channels, or for this access point. `None` without the memory
    /// for it. It is in a box because every page takes as much as the largest.
    pub fn new(target: Option<Point>) -> Option<Box<Self>> {
        let past = Past::new()?;
        // Without room for a box the board would stop.
        Vec::<Self>::new().try_reserve_exact(1).ok()?;
        Some(Box::new(Self {
            tab: if target.is_some() { Tab::Network } else { Tab::Channels },
            channel: None,
            chooses: false,
            place: Place::default(),
            own: None,
            target,
            heard: None,
            waited: 0,
            since: None,
            past,
            lines: [None; 3],
            now: None,
            range: None,
            mark: None,
            rival: None,
            means: [Mean::default(); 4],
            said: None,
            next: None,
        }))
    }

    /// Where the radio has to be for what is on the screen.
    pub fn watch(&self) -> Watch {
        match (self.channel, self.target.filter(|_| !self.chooses), self.tab) {
            (Some(channel), ..) => Watch::One(channel),
            (_, Some(point), Tab::Network) => Watch::Point(point.mac),
            (_, Some(point), Tab::Verdict) => Watch::Compare(point.mac),
            _ => Watch::All,
        }
    }

    /// The names of the networks of the board still have to be asked: that is
    /// once.
    pub fn asks(&mut self) -> bool {
        let asks = self.own.is_none();
        self.own.get_or_insert_default();
        asks
    }

    pub fn known(&mut self, names: [String; 2]) {
        self.own = Some(names);
    }

    fn points(&self) -> &[Point] {
        self.heard.as_ref().map_or(&[], |heard| &heard.points)
    }

    /// Whether it is of the network that is watched, or of the board.
    fn ours(&self, point: &Point) -> bool {
        let name = point.name.text();
        let same = |target: &Point| target.mac == point.mac || !name.is_empty() && target.name.text() == name;
        match &self.target {
            Some(target) => same(target),
            None => !name.is_empty() && self.own.iter().flatten().any(|own| own == name),
        }
    }

    /// Takes what the board measured.
    pub fn hear(&mut self, signal: Signal, wide: bool) {
        // What was asked before another page came is of no use here.
        if signal.watch != self.watch() {
            return;
        }
        let now = signal.now;
        let since = *self.since.get_or_insert(now);
        let nothing = Channel::default();
        let channel = |number: u8| signal.channels.get(usize::from(number).wrapping_sub(1)).unwrap_or(&nothing);
        // Verdict and network are about the same.
        let of = match signal.watch {
            Watch::Compare(mac) => Watch::Point(mac),
            watch => watch,
        };
        if self.past.of != of && of != Watch::All {
            (self.past.of, self.lines, self.now, self.range) = (of, [None; 3], None, None);
            self.past.all.fill(EMPTY);
        }
        // It can go to another channel or away, also behind another page.
        if let Some(target) = &mut self.target {
            match signal.points.iter().find(|point| point.mac == target.mac) {
                Some(point) => {
                    if point.channel != target.channel {
                        (self.means[3], self.said) = (Mean::default(), None);
                    }
                    *target = *point;
                }
                None => target.ago = NEVER,
            }
        }
        self.past.go(now);
        match of {
            Watch::One(number) => {
                let levels = self.choose_lines(&signal.points, number);
                self.past.take(channel(number), levels);
            }
            Watch::Point(_) => {
                let target = self.target.map_or(0, |target| target.channel);
                self.past.take(channel(target), [signal.level, FAR, FAR]);
                self.now = self.past.mean(4, |sample| level(sample, 0));
                let last = (0..MINUTE).filter_map(|back| self.past.smooth(back, |sample| level(sample, 0)));
                self.range = last.fold(None, |range, level| {
                    let (worst, best) = range.unwrap_or((level, level));
                    Some((worst.min(level), best.max(level)))
                });
                self.compare_points(&signal.points);
                if signal.watch != of {
                    for (mean, number) in self.means.iter_mut().zip([1, 6, 11, target]) {
                        mean.add(channel(number));
                    }
                    self.judge(&signal.points, now);
                }
            }
            _ => {
                // The one of the board, or else its second.
                let early = self.tab == Tab::Channels || now.wrapping_sub(since) < FIRST;
                for name in self.own.iter().flatten().filter(|name| early && !name.is_empty()) {
                    let all = signal.points.iter().filter(|point| point.name.text() == name && point.ago < OLD);
                    self.target = self.target.or(all.max_by_key(|point| point.rssi).copied());
                }
            }
        }
        (self.heard, self.waited) = (Some(signal), 0);
        let count = self.count();
        self.place.all(count, self.fit(wide));
    }

    /// The three strongest networks of a channel have a line. One keeps the
    /// same line as long as another is not a lot stronger. Gives how strong
    /// they are.
    fn choose_lines(&mut self, points: &[Point], channel: u8) -> [i8; 3] {
        let there = |mac: Option<[u8; 6]>| points.iter().find(|point| Some(point.mac) == mac && point.ago < STALE);
        for point in points.iter().filter(|point| point.channel == channel && point.ago < STALE) {
            if self.lines.contains(&Some(point.mac)) {
                continue;
            }
            let strength = |line: &usize| there(self.lines[*line]).map_or(-200, |point| i32::from(point.rssi));
            if let Some(line) = (0..3).min_by_key(strength).filter(|line| strength(line) + STRONGER < point.rssi.into()) {
                self.lines[line] = Some(point.mac);
                self.past.all.iter_mut().for_each(|sample| sample.levels[line] = FAR);
            }
        }
        self.lines.map(|mac| there(mac).filter(|point| point.ago < FRESH).map_or(FAR, |point| point.rssi))
    }

    /// Whether another access point of the same network is better here.
    fn compare_points(&mut self, points: &[Point]) {
        let Some(target) = self.target else { return };
        let here = self.now.unwrap_or(-100);
        let by = |point: &Point| i32::from(point.rssi) - here;
        let other = |point: &&Point| point.mac != target.mac && point.ago < OLD && self.ours(point);
        let best = points.iter().filter(other).max_by_key(|point| point.rssi);
        // It does not come and go all the time.
        let least = if self.rival.is_some() { STRONGER / 2 } else { STRONGER };
        self.rival = best.filter(|point| by(point) >= least).copied();
    }

    /// Only says something else when it is so for a while.
    fn judge(&mut self, points: &[Point], now: u32) {
        const WHILE: u32 = 2_000;
        let Some(target) = self.target.filter(|_| self.enough()) else { return };
        let load = |mean: &Mean, channel: u8| {
            let strong = |point: &&Point| point.channel != channel && i32::from(point.rssi) >= -75 && point.ago < NEVER;
            mean.load(points.iter().filter(strong).filter(|point| reaches(point, channel) && !self.ours(point)).count())
        };
        let [one, six, eleven, own] = &self.means;
        let loads = [load(one, 1), load(six, 6), load(eleven, 11)];
        let level = self.past.mean(8, |sample| level(sample, 0)).map(|level| level as i8);
        let new = judge(level, load(own, target.channel), loads, self.said);
        let since = self.next.filter(|(next, _)| *next == new).map_or(now, |(_, since)| since);
        self.next = Some((new, since));
        if self.said.is_none() || now.wrapping_sub(since) >= WHILE {
            self.said = Some(new);
        }
    }

    /// The channels were heard often enough to compare them.
    fn enough(&self) -> bool {
        self.means.iter().all(|mean| mean.times >= ENOUGH)
    }

    /// Another tick without an answer of the board. True when that changes
    /// what is on the screen.
    pub fn tick(&mut self) -> bool {
        self.waited = self.waited.saturating_add(1);
        let late = self.waited == SILENCE && self.heard.take().is_some();
        if late {
            self.forget();
            // That time goes by in the graphs too.
            self.past.go((self.past.last - MOST as u32) * STEP + SILENCE * 1000 / TICKS);
        }
        late
    }

    /// What was measured for the page of before is not of now.
    fn forget(&mut self) {
        (self.now, self.rival) = (None, None);
        (self.means, self.said, self.next) = ([Mean::default(); 4], None, None);
    }

    pub fn act(&mut self, act: Act) {
        let before = self.watch();
        self.does(act);
        if self.watch() != before {
            self.forget();
        }
    }

    fn does(&mut self, act: Act) {
        match act {
            Act::Say(Text::ChooseNetwork) => self.chooses = true,
            Act::Say(Text::MarkHere) => return self.mark = self.past.mean(5, |sample| level(sample, 0)).or(self.mark),
            Act::Say(text) => match TABS.iter().find(|(_, name)| *name == text) {
                Some((tab, _)) => self.tab = *tab,
                None => return,
            },
            // The channel before this one, or after it.
            Act::Less(_) => self.channel = self.channel.map(|channel| (channel + 11) % 13 + 1),
            Act::More(_) => self.channel = self.channel.map(|channel| channel % 13 + 1),
            Act::Yes => {
                let rival = self.rival.take();
                self.watches(rival);
            }
            Act::Pick(i) if self.lists() => {
                let point = self.points().get(usize::from(i)).copied();
                self.watches(point);
            }
            Act::Pick(i) => self.channel = Some(i as u8).filter(|channel| (1..=13).contains(channel)),
            _ => return,
        }
        self.place = Place::default();
    }

    fn watches(&mut self, point: Option<Point>) {
        let Some(point) = point else { return };
        // The mark and the line of before are of another one.
        if self.target.is_none_or(|target| target.mac != point.mac) {
            (self.target, self.mark, self.rival) = (Some(point), None, None);
        }
        self.chooses = false;
    }

    /// Something is open that Back closes first.
    pub fn inside(&self) -> bool {
        self.chooses || self.channel.is_some()
    }

    pub fn back(&mut self) {
        (self.chooses, self.channel, self.place) = (false, None, Place::default());
        self.forget();
    }

    /// The list of networks is on the screen.
    fn lists(&self) -> bool {
        self.channel.is_none() && (self.chooses || self.tab != Tab::Channels && self.target.is_none())
    }

    fn count(&self) -> usize {
        match self.channel {
            Some(channel) => self.on(channel).count(),
            None if self.lists() && !self.waits() => self.points().len(),
            None => 0,
        }
    }

    /// How many rows of its list are on the screen.
    pub fn fit(&self, wide: bool) -> usize {
        match self.channel {
            Some(channel) if wide && self.on(channel).count() > 4 => 2,
            Some(_) => 4,
            // The choice at the top takes the place of a row.
            None => fit(wide) - usize::from(!self.chooses),
        }
    }

    /// Its own network can still turn up.
    fn waits(&self) -> bool {
        let own = self.own.iter().flatten().any(|name| !name.is_empty());
        let passed = self.heard.as_ref().zip(self.since).map(|(heard, since)| heard.now.wrapping_sub(since));
        !self.chooses && passed.is_none_or(|passed| own && passed < FIRST)
    }

    /// Who is on a channel now, while the radio stays there.
    fn on(&self, channel: u8) -> impl Iterator<Item = &Point> {
        self.points().iter().filter(move |point| point.channel == channel && point.ago < STALE)
    }
}

/// Whether a network also disturbs this channel: it takes four of them, and
/// some take the four next to that as well.
fn reaches(point: &Point, channel: u8) -> bool {
    let near = |from: i32| (i32::from(channel) - from).abs() < 4;
    let own = i32::from(point.channel);
    near(own) || point.side != 0 && near(own + 4 * i32::from(point.side))
}

/// Puts what is known in the places for it in a text.
fn filled(text: &str, parts: &[&str]) -> String {
    let mut all = String::new();
    let mut parts = parts.iter();
    for (i, piece) in text.split('#').enumerate() {
        if i > 0 {
            all.push_str(parts.next().copied().unwrap_or_default());
        }
        all.push_str(piece);
    }
    all
}

/// The end of an address: enough to tell the access points of one network
/// apart.
fn end(point: &Point) -> String {
    let [.., a, b] = point.mac;
    format!("{a:02X}:{b:02X}")
}

/// What a difference with the mark is about as much as. Three more or less
/// also happens to somebody who stands still.
fn meaning(by: i32) -> Text {
    match by {
        4.. => Text::StrongerHere,
        -3..=3 => Text::HardlyLess,
        -5..=-4 => Text::LikeDoor,
        -10..=-6 => Text::LikeWall,
        -15..=-11 => Text::LikeThickWall,
        _ => Text::LikeConcrete,
    }
}

/// Where a graph is, and in it what is measured in dBm: -30 is at the top and
/// -100 at the foot.
#[derive(Clone, Copy)]
struct Graph {
    left: i32,
    right: i32,
    top: i32,
    foot: i32,
}

impl Graph {
    /// In 16ths of a point, from quarters of a dB.
    fn fine(&self, quarters: i32) -> i32 {
        let under = (-120 - quarters).clamp(0, 280);
        16 * self.top + 16 * (self.foot - self.top) * under / 280
    }

    fn y(&self, level: i32) -> i32 {
        self.fine(4 * level) / 16
    }

    fn lines(&self, v: &mut View) {
        for level in LEVELS {
            v.fill(rect(self.left, self.y(level), self.right - self.left, 1), LINE);
        }
    }

    fn levels(&self, v: &mut View) {
        for level in LEVELS {
            self.number(v, self.y(level), &format!("{level}"));
        }
    }

    /// A number before it.
    fn number(&self, v: &mut View, y: i32, text: &str) {
        v.text(self.left - 4 - TINY.width(text), y - 8, &TINY, MUTE, text);
    }

    /// The noise over time, or how busy it was: what is under the line.
    fn area(&self, v: &mut View, wide: i32, tone: impl Fn(i32) -> Tone, height: impl Fn(i32) -> Option<i32>) {
        for i in 0..wide {
            if let Some(y) = height(i) {
                v.fill(rect(self.left + i, y / 16, 1, self.foot - y / 16), tone(i));
            }
        }
        curve(v, self.left, wide, MUTE, BG, height);
    }
}

const LEVELS: [i32; 3] = [-40, -60, -80];

/// A column with a round top.
fn column(v: &mut View, (x, w): (i32, i32), top: i32, foot: i32, radius: i32, tone: Tone) {
    let radius = radius.min((foot - top) / 2).min(w / 2).max(0);
    v.round(rect(x, top, w, 2 * radius), radius, tone);
    let mut y = top + radius;
    while y < foot {
        let next = ((y / STRIP + 1) * STRIP).min(foot);
        v.fill(rect(x, y, w, next - y), tone);
        y = next;
    }
}

/// A line of two points thick with soft edges, over something of the colour
/// `under`. The heights are in 16ths of a point, for every point across;
/// where there is none the line has a gap.
fn curve(v: &mut View, x: i32, wide: i32, tone: Tone, under: Tone, height: impl Fn(i32) -> Option<i32>) {
    let mut last = None;
    let mut now = height(0);
    for i in 0..wide {
        let next = height(i + 1).filter(|_| i + 1 < wide);
        if let Some(here) = now {
            let half = |other: Option<i32>| (here + other.unwrap_or(here)) / 2;
            let (a, b) = (half(last), half(next));
            let (top, foot) = (here.min(a).min(b) - 16, here.max(a).max(b) + 16);
            let (first, end) = (top.div_euclid(16), foot.div_euclid(16));
            let (above, below) = (16 - top.rem_euclid(16), foot.rem_euclid(16));
            let edge = |v: &View, part: i32| v.mixed(tone, under, part as u32 * 15 / 16);
            let (above, below) = (edge(v, above), edge(v, below));
            v.fill(rect(x + i, first, 1, 1), above);
            v.fill(rect(x + i, first + 1, 1, end - first - 1), tone);
            if foot.rem_euclid(16) > 0 {
                v.fill(rect(x + i, end, 1, 1), below);
            }
        }
        (last, now) = (now, next);
    }
}

/// A strength in the letters that only have digits, so its minus is made
/// here. `foot` is where the digits end. Gives where it ends.
fn large(v: &mut View, x: i32, foot: i32, font: &Font, tone: Tone, level: Option<i32>) -> i32 {
    let step = font.step('8');
    let (above, tall) = if step > 20 { (11, 28) } else { (7, 21) };
    let (wide, thick) = (step * 3 / 5, tall / 7);
    let minus = rect(x, foot - (tall + thick) / 2, wide, thick);
    let Some(level) = level else {
        v.fill(minus, FAINT);
        return minus.right();
    };
    v.fill(minus, tone);
    let (text, x) = (format!("{}", level.abs()), minus.right() + step / 6);
    v.text(x, foot - above - tall, font, tone, &text);
    x + font.width(&text)
}

/// One line of text, in the first of these letters in which it fits.
fn line(v: &mut View, at: Rect, fonts: &[&'static Font], tone: Tone, text: &str) {
    let font = fonts.iter().copied().find(|font| font.width(text) <= at.w).unwrap_or(&TINY);
    v.line(at, font, tone, text);
}

/// The number of a line in a graph, so that nobody needs its colour to know
/// which one it is.
fn badge(v: &mut View, x: i32, middle: i32, line: usize, tone: Tone) {
    let at = rect(x, middle - 7, 14, 14);
    v.round(at, 5, tone);
    v.middle(at, &TINY, if tone == ACCENT { ON_ACCENT } else { BG }, ["1", "2", "3"][line.min(2)]);
}

impl Scan {
    pub fn view(&self, v: &mut View, status: &Status) {
        if self.heard.as_ref().is_some_and(|heard| !heard.listening) {
            v.head(v.say(Text::SignalScan), None);
            nothing(v, Some(Icon::Wifi), Text::WirelessOffFirst);
            if status.lock == Lock::Open {
                v.button(low(v), Act::Say(Text::Wireless), Look::Main, Text::Wireless);
            }
            return;
        }
        if let Some(channel) = self.channel {
            return self.one_channel(v, channel);
        }
        if self.chooses {
            v.head(v.say(Text::ChooseNetwork), None);
            return self.networks(v, HEAD);
        }
        v.head(v.say(Text::ScanTitle), None);
        // A longer word gets more of it than a short one.
        let words = TABS.map(|(_, text)| BODY.width(v.say(text)));
        let left = v.w - 2 * EDGE - 2 * GAP - words.iter().sum::<i32>();
        let mut x = EDGE;
        for ((tab, text), word) in TABS.into_iter().zip(words) {
            let look = if tab == self.tab { Look::Main } else { Look::Plain };
            v.button(rect(x, HEAD - 2, word + left / 3, 32), Act::Say(text), look, text);
            x += word + left / 3 + GAP;
        }
        match (self.tab, &self.target) {
            (Tab::Channels, _) => self.channels(v),
            (_, None) => self.networks(v, HEAD + 36),
            (Tab::Network, Some(target)) => self.network(v, target),
            (Tab::Verdict, Some(target)) => self.verdict(v, target),
        }
    }

    /// The networks to choose from.
    fn networks(&self, v: &mut View, y: i32) {
        let points = self.points();
        if self.waits() || points.is_empty() {
            v.center(y + 40, &BODY, MUTE, v.say(if self.waits() { Text::Listening } else { Text::NoNetworks }));
            return;
        }
        let fit = self.fit(v.wide());
        v.list(y, self.place.fits(fit));
        for (i, point) in self.place.shown(points, fit) {
            let detail = format!("{} {} · {}", v.say(Text::Channel), point.channel, end(point));
            let here = point.ago < OLD;
            let value = if here { format!("{} dBm", point.rssi) } else { "–".into() };
            let row = Row { icon: Some(Icon::Wifi), dim: !here, title: title(v, point), detail: &detail, value: &value, ..Row::default() };
            v.row(i, Act::Pick((self.place.top + i) as u16), Row { lit: self.ours(point), next: true, ..row });
        }
        v.arrows((v.w - 2 * EDGE - GAP) / 2, self.place.scroll(fit));
    }

    /// Every channel: how strong the networks and the noise are, and how busy
    /// it is.
    fn channels(&self, v: &mut View) {
        let (each, middle, foot) = if v.wide() { (22, 160, 220) } else { (16, 200, 280) };
        let graph = Graph { left: AXIS, right: AXIS + 13 * each, top: 80, foot: middle };
        let left = |channel: i32| AXIS + (channel - 1) * each;
        let nothing = [Channel::default(); 13];
        let all = self.heard.as_ref().map_or(&nothing, |heard| &heard.channels);
        let there = |channel: &&Channel| channel.turn > 0 && channel.ago < OLD;
        // Where the radio was just before.
        let last = (1..).zip(all).filter(|(_, channel)| there(channel)).min_by_key(|(_, channel)| channel.ago).map(|(i, _)| i);
        let own = self.target.map(|target| i32::from(target.channel));
        graph.lines(v);
        for channel in 1..=13 {
            // All of it can be touched.
            let down = v.touch(rect(left(channel), graph.top - 2, each, v.h - graph.top + 2), Act::Pick(channel as u16));
            let at = rect(left(channel), foot + 3, each, 16);
            if down || Some(channel) == own {
                v.round(at, 5, if down { PRESSED } else { ACCENT });
            }
            let tone = if down || Some(channel) == last { INK } else { MUTE };
            v.middle(at, &SMALL, if !down && Some(channel) == own { ON_ACCENT } else { tone }, &format!("{channel}"));
        }
        self.hills(v, graph, each);
        // What stands out of it on both sides.
        for (x, w) in [(0, AXIS), (graph.right, v.w - graph.right)] {
            v.fill(rect(x, graph.top - 2, w, middle - graph.top + 2), BG);
        }
        graph.levels(v);
        let mut without = false;
        let part = |busy: i32| foot - (foot - middle - 24) * busy / 100;
        for busy in [50, 100] {
            v.fill(rect(AXIS, part(busy), graph.right - AXIS, 1), LINE);
            graph.number(v, part(busy), &format!("{busy}"));
        }
        for (channel, measured) in (1..).zip(all).filter(|(_, channel)| there(channel)) {
            let x = left(channel);
            match measured.noise {
                Some(noise) => {
                    let y = graph.y(noise.into()).min(middle - 3);
                    v.fill(rect(x, y, each, middle - y), PRESSED);
                    v.fill(rect(x, y, each, 2), MUTE);
                }
                None => {
                    without = true;
                    v.middle(rect(x, middle - 15, each, 15), &TINY, MUTE, "–");
                }
            }
            column(v, (x + 3, each - 6), part(measured.busy.min(100).into()).min(foot - 1), foot, 3, if measured.busy >= BUSY { BAD } else { MUTE });
        }
        v.fill(rect(AXIS, foot, graph.right - AXIS, 1), RIM);
        v.fill(rect(AXIS, middle, graph.right - AXIS, 1), RIM);
        self.names(v, graph, each);
        // What the two grey things are, between them.
        let noise = v.say(Text::Noise);
        let noise = if without { format!("{noise} – {}", v.say(Text::NoReading)) } else { noise.into() };
        let y = middle + 3;
        v.fill(rect(AXIS, y + 3, 10, 9), PRESSED);
        v.fill(rect(AXIS, y + 3, 10, 2), MUTE);
        v.text(AXIS + 14, y, &TINY, TEXT, &noise);
        let busy = v.say(if without { Text::Busy } else { Text::BusyTime });
        let x = graph.right - TINY.width(busy);
        column(v, (x - 11, 7), y + 3, y + 12, 2, MUTE);
        v.text(x, y, &TINY, TEXT, busy);
        if !v.wide() {
            v.center(v.h - 19, &SMALL, MUTE, v.say(Text::TapChannel));
        }
    }

    /// The strongest network on every channel, and the ones of somebody. The
    /// strongest of them first.
    fn strongest(&self) -> [Option<&Point>; 16] {
        let mut all = [None::<&Point>; 16];
        let there = || self.points().iter().filter(|point| point.ago < OLD && (1..=13).contains(&point.channel));
        for point in there() {
            let at = &mut all[usize::from(point.channel) - 1];
            if at.is_none_or(|other| other.rssi < point.rssi) {
                *at = Some(point);
            }
        }
        for point in there().filter(|point| self.ours(point)) {
            if !all.iter().flatten().any(|other| other.mac == point.mac)
                && let Some(free) = all[13..].iter_mut().find(|free| free.is_none())
            {
                *free = Some(point);
            }
        }
        all.sort_unstable_by_key(|point| point.map_or(i32::MAX, |point| -i32::from(point.rssi)));
        all
    }

    /// A network takes the channels beside its own as well. The weak ones are
    /// in front, or they would not be seen.
    fn hills(&self, v: &mut View, graph: Graph, each: i32) {
        if !v.sees(rect(0, graph.top, v.w, graph.foot - graph.top)) {
            return;
        }
        for point in self.strongest().into_iter().flatten() {
            let (line, inside) = if self.ours(point) { (ACCENT, SOFT) } else { (FAINT, SURFACE) };
            let (x, wide) = place(point, graph, each);
            let top = graph.y(point.rssi.into()).min(graph.foot - 4);
            column(v, (x, wide), top, graph.foot, 12, line);
            column(v, (x + 2, wide - 4), top + 2, graph.foot, 10, inside);
        }
    }

    /// What they are called where there is room for it: first those of
    /// somebody, and then the strongest.
    fn names(&self, v: &mut View, graph: Graph, each: i32) {
        if !v.sees(rect(0, graph.top, v.w, graph.foot - graph.top)) {
            return;
        }
        let all = self.strongest();
        let hill = |point: &Point| {
            let ((x, w), top) = (place(point, graph, each), graph.y(point.rssi.into()));
            rect(x, top, w, graph.foot - top)
        };
        let mut taken = [rect(0, 0, 0, 0); 16];
        let mut count = 0;
        for ours in [true, false] {
            for point in all.iter().flatten().filter(|point| self.ours(point) == ours && !point.name.text().is_empty()) {
                let (name, own) = (point.name.text(), hill(point));
                let wide = TINY.width(name).min(5 * each);
                let x = (own.x + (own.w - wide) / 2).clamp(graph.left + 2, graph.right - wide);
                // Over it or in it, where it is not over another one and no
                // line goes through it.
                let there = [own.y - 14, own.y + 2].map(|y| rect(x, y, wide, TINY.line()));
                let free = |at: &&Rect| {
                    let within = at.y >= graph.top && at.bottom() < graph.foot - 8;
                    within && taken[..count].iter().all(|other| apart(at, other))
                };
                let clear = |at: &&Rect| {
                    let line = |other: Rect| {
                        let side = |x: i32| rect(x, other.y, 2, other.h);
                        [rect(other.x, other.y, other.w, 2), side(other.x), side(other.right() - 2)]
                    };
                    let others = all.iter().flatten().filter(|other| other.mac != point.mac);
                    others.flat_map(|other| line(hill(other))).all(|line| apart(&at.smaller(2), &line))
                };
                let best = there.iter().filter(free).find(clear);
                if let Some(at) = best.or(there.iter().find(free).filter(|_| ours)) {
                    v.line(*at, &TINY, if ours { INK } else { TEXT }, name);
                    taken[count] = *at;
                    count += 1;
                }
            }
        }
    }

    /// One channel over time, with who is on it.
    fn one_channel(&self, v: &mut View, channel: u8) {
        let wide = v.wide();
        for (x, act, icon) in [(EDGE + 74, Act::Less(0), Icon::Back), (EDGE + 34, Act::More(0), Icon::Chevron)] {
            v.icon_button(rect(v.w - x, 4, 34, 34), act, icon, Look::Plain);
        }
        v.title(&filled(v.say(Text::OneChannel), &[&format!("{channel}")]), v.w - EDGE - 80);
        let (noise_now, busy_now) = (self.past.mean(5, noise), self.past.mean(5, busy));
        let count = self.on(channel).count();
        let facts = [
            (Text::Noise, noise_now.map_or(v.say(Text::NoReading).into(), |noise| format!("{noise} dBm"))),
            (Text::Busy, busy_now.map_or("–".into(), |busy| format!("{busy}%"))),
            (Text::Networks, if self.heard.is_some() { format!("{count}") } else { "–".into() }),
        ];
        // The first is the longest, when there is no reading.
        let part = v.w / 8;
        for ((x, w), (name, value)) in [(0, 3 * part), (3 * part, 2 * part), (5 * part, 3 * part)].into_iter().zip(&facts) {
            v.middle(rect(x + 2, 41, w - 4, 15), &TINY, MUTE, v.say(*name));
            v.middle(rect(x + 2, 56, w - 4, 20), &BODY, INK, value);
        }
        let (middle, foot) = if wide { (160, 200) } else { (180, 220) };
        let graph = Graph { left: AXIS, right: v.w - 22, top: 80, foot: middle };
        let across = graph.right - graph.left;
        let back = |i: i32| (across - 1 - i) as u32;
        graph.lines(v);
        graph.area(v, across, |_| RAISED, |i| self.past.smooth(back(i), noise).map(|level| graph.fine(level)));
        let points = self.points();
        let mut ends = [None; 3];
        for (line, mac) in self.lines.iter().enumerate().rev() {
            let ours = points.iter().any(|point| Some(point.mac) == *mac && self.ours(point));
            let tone = if ours { ACCENT } else { TONES[line] };
            let height = |i: i32| self.past.smooth(back(i), |sample| level(sample, line)).map(|level| graph.fine(level));
            curve(v, graph.left, across, tone, BG, height);
            ends[line] = self.past.mean(3, |sample| level(sample, line)).map(|level| (graph.y(level), line, tone));
        }
        // Their numbers at the end, not over each other, and with room for
        // those that still come under it.
        ends.sort_unstable_by_key(|end| end.map_or(i32::MAX, |(y, ..)| y));
        let mut above = graph.top - 8;
        let mut under = 15 * ends.iter().flatten().count() as i32;
        for (y, line, tone) in ends.into_iter().flatten() {
            under -= 15;
            above = y.clamp(above + 15, graph.foot - 7 - under);
            badge(v, graph.right + 3, above, line, tone);
        }
        graph.levels(v);
        v.fill(rect(graph.left, middle, across, 1), RIM);
        let low = Graph { top: middle + 6, foot, ..graph };
        let part = |busy: i32| 16 * low.foot - 16 * (low.foot - low.top) * busy / 400;
        let tone = |i: i32| if busy(self.past.at(back(i))).is_some_and(|busy| busy >= BUSY.into()) { BAD_SOFT } else { RAISED };
        low.area(v, across, tone, |i| self.past.smooth(back(i), busy).map(part));
        low.number(v, low.top + 4, "100");
        v.text(low.left + 3, low.top - 3, &TINY, MUTE, v.say(Text::BusyTime));
        v.fill(rect(low.left, foot, across, 1), RIM);
        self.members(v, channel, count, foot + 2);
    }

    /// Who is on a channel, on small rows.
    fn members(&self, v: &mut View, channel: u8, count: usize, top: i32) {
        if count == 0 {
            v.center(top + 12, &SMALL, MUTE, v.say(if self.heard.is_some() { Text::NobodyHere } else { Text::Listening }));
            return;
        }
        let (wide, fit) = (v.wide(), self.fit(v.wide()));
        let high = if wide { 19 } else { 24 };
        let more = count > fit;
        let mut end = v.w - EDGE;
        if more {
            // More of them: up and down at the end.
            let scroll = self.place.scroll(fit);
            let both = [(scroll.0, Act::Up, Icon::Up), (scroll.1, Act::Down, Icon::Down)];
            for (i, (there, act, icon)) in (0..).zip(both) {
                let at = if wide { rect(end - 78 + 41 * i, top, 37, 34) } else { rect(end - 38, top + 48 * i, 38, 44) };
                if there {
                    v.icon_button(at, act, icon, Look::Plain);
                } else {
                    v.edged(at, 8, SURFACE, LINE);
                    v.icon(at, icon, FAINT);
                }
            }
            end -= if wide { 84 } else { 44 };
        }
        // On its side there is room for two next to each other.
        let half = wide && !more;
        for (i, point) in (0..).zip(self.on(channel).skip(self.place.top).take(fit)) {
            let (x, y, end) = match (half, i % 2) {
                (false, _) => (EDGE, top + i * high, end),
                (true, 0) => (EDGE, top + i / 2 * high, v.w / 2 - 4),
                (true, _) => (v.w / 2 + 4, top + i / 2 * high, end),
            };
            let line = self.lines.iter().position(|mac| *mac == Some(point.mac));
            if let Some(line) = line {
                badge(v, x, y + high / 2, line, if self.ours(point) { ACCENT } else { TONES[line] });
            }
            let level = format!("{} dBm", point.rssi);
            let level_wide = SMALL.width(&level);
            v.line(rect(end - level_wide, y, level_wide, high), &SMALL, MUTE, &level);
            let left = x + 20;
            v.line(rect(left, y, end - level_wide - 6 - left, high), &SMALL, INK, title(v, point));
        }
    }

    /// Which network this is about. A touch is for another one.
    fn which(&self, v: &mut View, target: &Point, value: &str) {
        let at = rect(0, HEAD + 34, v.w, if v.wide() { 26 } else { 32 });
        if v.touch(at, Act::Say(Text::ChooseNetwork)) {
            v.fill(at, RAISED);
        }
        for y in [at.y, at.bottom() - 1] {
            v.fill(rect(0, y, v.w, 1), LINE);
        }
        v.icon(rect(EDGE, at.y, 20, at.h), Icon::Wifi, if target.ago < OLD { ACCENT } else { MUTE });
        v.icon(rect(v.w - EDGE - 14, at.y, 20, at.h), Icon::Chevron, FAINT);
        let (left, wide) = (EDGE + 26, SMALL.width(value));
        let end = v.w - EDGE - 16 - wide;
        v.line(rect(end, at.y, wide, at.h), &SMALL, MUTE, value);
        line(v, rect(left, at.y, end - 8 - left, at.h), &[&BODY, &SMALL], INK, title(v, target));
    }

    /// One network while somebody walks around.
    fn network(&self, v: &mut View, target: &Point) {
        let wide = v.wide();
        self.which(v, target, &format!("{} {} · {}", v.say(Text::Channel), target.channel, end(target)));
        // Everything has another place when the picture is on its side.
        let (labels, foot) = if wide { (104, 149) } else { (110, 156) };
        let more = if wide { [(EDGE, 155, 192), (EDGE + 58, 155, 192)] } else { [(126, labels, foot), (184, labels, foot)] };
        v.text(EDGE, labels, &TINY, MUTE, v.say(Text::Now));
        let after = large(v, EDGE, foot, &DIGITS, INK, self.now);
        if self.now.is_some_and(|now| now > -100) {
            v.text(after + 6, foot - 16, &BODY, MUTE, "dBm");
        }
        let (worst, best) = self.range.map_or((None, None), |(worst, best)| (Some(worst / 4), Some(best / 4)));
        for ((x, labels, foot), (text, level)) in more.into_iter().zip([(Text::Best, best), (Text::Worst, worst)]) {
            let name = v.say(text);
            v.text(x.min(v.w - EDGE - TINY.width(name)), labels, &TINY, MUTE, name);
            large(v, x, foot, &NUMBERS, TEXT, level);
        }
        let (left, top, foot) = if wide { (126 + AXIS, 120, 200) } else { (AXIS, 180, 260) };
        let graph = Graph { left, right: v.w - EDGE, top, foot };
        let about = if wide { rect(128, 103, v.w - 128 - EDGE, 16) } else { rect(EDGE, 158, v.w - 2 * EDGE, 20) };
        let noise_now = self.past.mean(8, noise);
        let text = match (self.now, noise_now) {
            (Some(now), Some(noise)) => filled(v.say(Text::AboveNoise), &[&format!("{}", now - noise), &format!("{noise}")]),
            (Some(_), None) => format!("{}: {}", v.say(Text::Noise), v.say(Text::NoReading)),
            _ => String::new(),
        };
        line(v, about, &[&BODY, &SMALL][usize::from(wide)..], TEXT, &text);
        self.minute(v, graph);
        self.marked(v, target);
    }

    /// How strong it was over the last minute, with the mark.
    fn minute(&self, v: &mut View, mut graph: Graph) {
        let across = graph.right - graph.left;
        if let Some(rival) = self.rival {
            // This takes the place of the lowest strip.
            graph.foot -= STRIP;
            let at = rect(graph.left - AXIS + EDGE, graph.foot + 2, across + AXIS - EDGE, STRIP - 3);
            let down = v.touch(at, Act::Yes);
            v.round(at, 6, if down { PRESSED } else { SOFT });
            let text = filled(v.say(Text::OtherStronger), &[&end(&rival), &format!("{}", rival.rssi)]);
            line(v, rect(at.x + 6, at.y, at.w - 26, at.h), &[&SMALL], INK, &text);
            v.icon(rect(at.right() - 18, at.y, 18, at.h), Icon::Chevron, ACCENT);
        }
        let back = |i: i32| (across - 1 - i) as u32;
        graph.lines(v);
        graph.area(v, across, |_| RAISED, |i| self.past.smooth(back(i), noise).map(|level| graph.fine(level)));
        if let Some(mark) = self.mark {
            let y = graph.y(mark);
            for x in (graph.left..graph.right - 3).step_by(8) {
                v.fill(rect(x, y, 4, 1), TEXT);
            }
            v.text(graph.left + 3, if y - 15 < graph.top { y + 1 } else { y - 15 }, &TINY, TEXT, v.say(Text::Mark));
        }
        curve(v, graph.left, across, ACCENT, BG, |i| self.past.smooth(back(i), |sample| level(sample, 0)).map(|level| graph.fine(level)));
        graph.levels(v);
        v.fill(rect(graph.left, graph.foot, across, 1), RIM);
    }

    /// To compare two places: what is different from where the mark was put.
    fn marked(&self, v: &mut View, target: &Point) {
        let (button, at) = match v.wide() {
            true => (rect(EDGE, 204, 112, 32), rect(128, 202, 184, 36)),
            false => (rect(EDGE, 267, 92, 46), rect(110, 264, 122, 54)),
        };
        if self.now.is_none() && target.ago >= OLD {
            let text = format!("{}. {}", v.say(Text::Silent), v.say(Text::SilentWhy));
            v.block(EDGE, at.y + 2, v.w - 2 * EDGE, &SMALL, TEXT, &text);
            return;
        }
        if self.now.is_none() {
            v.block(EDGE, at.y + 2, v.w - 2 * EDGE, &SMALL, MUTE, v.say(Text::Listening));
            return;
        }
        v.button(button, Act::Say(Text::MarkHere), if self.mark.is_some() { Look::Plain } else { Look::Main }, Text::MarkHere);
        let Some((mark, now)) = self.mark.zip(self.now) else {
            v.block(at.x, at.y + 2, at.w, &SMALL, MUTE, v.say(Text::MarkRule));
            return;
        };
        let by = now - mark;
        let text = format!("{}{} dB", if by > 0 { "+" } else { "" }, by);
        v.text(at.x, at.y, &TITLE, INK, &text);
        let words = v.say(meaning(by));
        if v.wide() {
            v.block(at.x + 68, at.y + 2, at.w - 68, &SMALL, TEXT, words);
        } else {
            v.block(at.x, at.y + 22, at.w, &SMALL, TEXT, words);
        }
    }

    /// What is wrong, in words.
    fn verdict(&self, v: &mut View, target: &Point) {
        let level = self.now.map_or("–".into(), |now| format!("{now} dBm"));
        self.which(v, target, &format!("{} {} · {level}", v.say(Text::Channel), target.channel));
        let (left, wide) = (EDGE + 2, v.w - 2 * EDGE - 4);
        let y = HEAD + if v.wide() { 62 } else { 70 };
        if let Some((first, second)) = self.said {
            let (icon, tone, text) = match first {
                Verdict::Good => (Icon::Check, ACCENT, Text::Good),
                Verdict::Fair => (Icon::Info, ACCENT, Text::Fair),
                Verdict::Silent => (Icon::WifiOff, BAD_INK, Text::Silent),
                Verdict::Noise => (Icon::Warning, BAD_INK, Text::Disturbed),
                Verdict::Weak => (Icon::Warning, BAD_INK, Text::Weak),
                Verdict::Own | Verdict::Busy(_) => (Icon::Warning, BAD_INK, Text::BusyChannel),
            };
            v.icon(rect(left, y, 20, 24), icon, tone);
            line(v, rect(left + 28, y, wide - 28, 24), &[&TITLE, &BODY], INK, v.say(text));
            let end = v.block(left, y + 26, wide, &SMALL, TEXT, &self.why(v, target, first));
            let also = match second {
                Some(Verdict::Weak) => v.say(Text::AlsoWeak).into(),
                Some(Verdict::Own) => v.say(Text::AlsoOwn).into(),
                Some(Verdict::Busy(Some(channel))) => filled(v.say(Text::AlsoBusy), &[&format!("{channel}")]),
                Some(Verdict::Busy(None)) => v.say(Text::AlsoBusyAll).into(),
                _ => String::new(),
            };
            v.block(left, end + 3, wide, &SMALL, TEXT, &also);
        } else {
            let end = v.center(y + 20, &BODY, MUTE, v.say(Text::Comparing));
            let least = self.means.iter().map(|mean| mean.times.min(ENOUGH)).min().unwrap_or(0);
            v.bar(rect(v.w / 4, end + 8, v.w / 2, 6), 100 * least / ENOUGH, ACCENT);
        }
        self.compared(v, target);
    }

    fn why(&self, v: &View, target: &Point, what: Verdict) -> String {
        let here = format!("{}", target.channel);
        let busy = format!("{}", self.means[3].load(0).busy);
        let (text, best) = match what {
            Verdict::Silent => (Text::SilentWhy, None),
            Verdict::Noise => (Text::DisturbedWhy, None),
            Verdict::Weak => (Text::WeakWhy, None),
            Verdict::Fair => (Text::FairWhy, None),
            Verdict::Own => (Text::BusyOwnWhy, None),
            Verdict::Busy(None) => (Text::BusyAllWhy, None),
            Verdict::Busy(best) => (Text::BusyWhy, best),
            Verdict::Good => (Text::GoodWhy, None),
        };
        filled(v.say(text), &[&here, &busy, &format!("{}", best.unwrap_or(0))])
    }

    /// How busy the channels are that do not disturb each other, and the one
    /// of the network.
    fn compared(&self, v: &mut View, target: &Point) {
        let y = if v.wide() { 200 } else { 262 };
        let mut all = [(1, self.means[0]), (6, self.means[1]), (11, self.means[2]), (target.channel, self.means[3])];
        let count = if [1, 6, 11].contains(&target.channel) { 3 } else { 4 };
        all[..count].sort_unstable_by_key(|(channel, _)| *channel);
        let each = (v.w - 2 * EDGE - (count as i32 - 1) * GAP) / count as i32;
        v.text(EDGE + 2, y - 14, &TINY, MUTE, v.say(Text::BusyTime));
        for (i, (channel, mean)) in (0..).zip(&all[..count]) {
            let (x, busy) = (EDGE + i * (each + GAP), mean.load(0).busy.min(100));
            let text = if mean.times == 0 { format!("{channel}: –") } else { format!("{channel}: {busy}%") };
            v.middle(rect(x, y, each, 16), &SMALL, TEXT, &text);
            v.bar(rect(x, y + 17, each, 6), busy, if busy >= BUSY { BAD } else if *channel == target.channel { ACCENT } else { MUTE });
        }
        v.center(v.h - 16, &TINY, MUTE, v.say(Text::Only24));
    }
}

fn apart(a: &Rect, b: &Rect) -> bool {
    a.right() <= b.x || b.right() <= a.x || a.bottom() <= b.y || b.bottom() <= a.y
}

/// The lines of one channel, when they are not of the network of somebody.
const TONES: [Tone; 3] = [INK, MUTE, FAINT];

fn title<'t>(v: &View, point: &'t Point) -> &'t str {
    match point.name.text() {
        "" => v.say(Text::HiddenName),
        name => name,
    }
}

/// Where a network is among the channels, and how wide: it takes two of them
/// on each side, and some four more.
fn place(point: &Point, graph: Graph, each: i32) -> (i32, i32) {
    let (own, more) = (i32::from(point.channel), 4 * i32::from(point.side));
    let from = own.min(own + more) - 2;
    (graph.left + (2 * from - 1) * each / 2, (4 + more.abs()) * each)
}
