//! How long a frame of Wi-Fi is on the air, and which part of the time
//! something is. The radio only tells how a frame was sent and how long it is;
//! the rest is arithmetic from the standard.

/// What the radio tells of a frame, besides what is in it.
#[derive(Clone, Copy, Default)]
pub struct Sign {
    /// When it came, in microseconds, on the clock of the radio.
    pub time: u32,
    pub channel: u8,
    /// How strong it came in, in dBm.
    pub rssi: i8,
    /// In bytes, with the four at its end.
    pub long: u16,
    /// The number that the radio has for the speed of 802.11b and g.
    pub rate: u8,
    /// The one of 802.11n, for a frame that was sent that way.
    pub mcs: Option<u8>,
    /// It takes two channels of 20 MHz.
    pub wide: bool,
    /// With short pauses between its steps.
    pub short: bool,
    /// One of more that go after one preamble.
    pub bundled: bool,
}

/// After a frame in steps the air is quiet for so long, for old devices.
const QUIET: u32 = 6;
/// The standard lets nobody send for longer at once with 802.11n.
const LONGEST: u32 = 5_484;

impl Sign {
    /// In microseconds: what goes before it, and the frame.
    pub fn lasts(&self) -> (u32, u32) {
        let bits = 8 * u32::from(self.long);
        // Steps of 4 microseconds, for the frame and 22 bits around it.
        let steps = |each: u32| (22 + bits).div_ceil(each);
        if let Some(mcs) = self.mcs {
            const NARROW: [u32; 8] = [26, 52, 78, 104, 156, 208, 234, 260];
            const WIDE: [u32; 8] = [54, 108, 162, 216, 324, 432, 486, 540];
            let (speed, streams) = (usize::from(mcs & 7), usize::from(mcs >> 3 & 3));
            let steps = steps(if self.wide { WIDE } else { NARROW }[speed] * (streams as u32 + 1));
            // With short pauses ten steps take the time of nine.
            let steps = if self.short { (steps * 9).div_ceil(10) } else { steps };
            return (32 + [4, 8, 16, 16][streams] + QUIET, (4 * steps).min(LONGEST));
        }
        match self.rate & 15 {
            // 802.11b, from 5 on with the short preamble.
            rate @ 0..=7 => {
                let speed = [10, 20, 55, 110][usize::from(rate & 3)];
                (if rate > 4 { 96 } else { 192 }, (10 * bits).div_ceil(speed))
            }
            rate => {
                const SPEEDS: [u32; 8] = [48, 24, 12, 6, 54, 36, 18, 9];
                (20 + QUIET, 4 * steps(4 * SPEEDS[usize::from(rate & 7)]))
            }
        }
    }
}

/// How busy a channel is, since the radio came there. A frame also says how
/// long the channel stays taken after it, for the answer or for a whole
/// exchange. That counts too: what goes on then can be of a sort that this
/// radio cannot read, and nobody else can send.
pub struct Meter {
    busy: u32,
    /// The part of that by the network that is watched.
    own: u32,
    /// What went by just now, when it did not say of which network it is.
    loose: u32,
    /// When the last frame was over, and for how long after that the channel
    /// is taken.
    over: Option<u32>,
    taken: u32,
    /// The network that is watched took it.
    ours: bool,
    bundled: bool,
}

/// Frames that go after one preamble are not further apart than this.
const TOGETHER: i32 = 10;
/// An answer comes this soon.
const ANSWER: u32 = 40;

impl Meter {
    pub const fn new() -> Self {
        Self { busy: 0, own: 0, loose: 0, over: None, taken: 0, ours: false, bundled: false }
    }

    /// `takes` is for how long the channel is taken after it, and `ours`
    /// whether it is of the network that is watched, when it says that.
    pub fn add(&mut self, sign: &Sign, takes: u32, ours: Option<bool>) {
        let apart = self.over.map(|over| sign.time.wrapping_sub(over) as i32);
        let joins = sign.bundled && self.bundled && apart.is_some_and(|apart| apart < TOGETHER);
        let (before, frame) = sign.lasts();
        let lasts = if joins { frame } else { before + frame };
        // All of one bundle have the time of its start.
        let start = self.over.filter(|_| joins).unwrap_or(sign.time);
        let silent = apart.unwrap_or(0).max(0) as u32;
        // Within the time that somebody took, it belongs to that.
        let ours = ours.or((silent < self.taken).then_some(self.ours));
        if silent > ANSWER {
            self.loose = 0;
        }
        let silent = silent.min(self.taken);
        self.busy = self.busy.saturating_add(silent + lasts);
        if self.ours {
            self.own = self.own.saturating_add(silent);
        }
        match ours {
            // Also what this is the answer to.
            Some(true) => self.own = self.own.saturating_add(lasts).saturating_add(core::mem::take(&mut self.loose)),
            Some(false) => self.loose = 0,
            None => self.loose = self.loose.saturating_add(lasts),
        }
        let left = (self.taken - silent).saturating_sub(lasts);
        if takes > left {
            (self.taken, self.ours) = (takes, ours == Some(true));
        } else {
            self.taken = left;
        }
        self.over = Some(start.wrapping_add(lasts));
        self.bundled = sign.bundled;
    }

    /// Somebody gives back the time that is left.
    pub fn free(&mut self) {
        self.taken = 0;
    }

    /// Of 100, when the radio was there for so many microseconds: all of it,
    /// and the part of the network that is watched. What is still taken after
    /// the last frame is left out: that can go on after the radio went away.
    pub fn share(&self, passed: u32) -> (u8, u8) {
        let part = |time: u32| (u64::from(time) * 100).div_ceil(u64::from(passed.max(1))).min(100) as u8;
        (part(self.busy), part(self.own))
    }
}
