//! What the battery has left, and whether it charges. The charger tells the
//! chip nothing, so both come from the voltage of the battery. That makes a
//! step when the cable goes in or out. And without a cable it drops a little
//! when the light of the screen goes on; with one it does not notice.
//!
//! Voltages are in tenths of a millivolt.

use crate::board::{Battery, Charge};

/// So many measurements in a second.
pub const RATE: usize = 10;

/// Milliamperes: what the charger gives, and what the board takes.
const CHARGER: i32 = 300;
const BOARD: i32 = 50;
const LIGHT: i32 = 42;
const RADIO: i32 = 80;
/// Milliohms of a battery with its wires and its protection.
const OHM: i32 = 180;

/// The step when the cable goes in. Without a cable the light and the radio
/// make smaller ones.
const IN: i32 = 300;
/// With a cable nothing else makes a step, and a full battery a small one.
const OUT: i32 = 120;
/// While the radio of the chip sends or listens it measures 22 millivolts too
/// little, and it takes a lot more now and then. It is often quiet for a
/// moment, but not always.
const IN_RADIO: i32 = 450;
const OUT_RADIO: i32 = 350;
/// The voltage never drops so much with a cable, or rises so much without one.
/// So when a step was missed it shows after a while.
const DRIFT: i32 = 600;
/// The light has to make a difference that can be measured.
const FELT: i32 = 40;

const SURE: u8 = 3;

/// Without a battery the charger fills and empties a capacitor all the time,
/// between 4.05 and 4.2 volts. A battery never makes so many jumps.
const JUMP: i32 = 500;
/// So much for every jump, and one less for every measurement. Above `NOISE`
/// there is no battery, until it was quiet for a long time: a percentage that
/// comes and goes helps nobody.
const EVERY: u16 = 40;
const NOISE: u16 = 130;
const MOST_NOISE: u16 = 90 * RATE as u16;
const LOW: i32 = 36_500;
/// Under this the battery suffers and the board stops.
const EMPTY: i32 = 33_000;

/// A charger that is ready keeps the voltage where it is.
const ALMOST: i32 = 41_000;
const SAME: i32 = 30;
const FULL_AFTER: u32 = 15 * 60 * RATE as u32;

/// The percentage goes one step in this time, so it never jumps.
const PACE: u32 = 10 * RATE as u32;
/// So far off, it may also go up without a cable or down with one.
const WRONG: u8 = 4;

/// What a lithium battery has left when it rests at this many millivolts.
const LEFT: [(i32, i32); 21] = [
    (3270, 0),
    (3610, 5),
    (3690, 10),
    (3710, 15),
    (3730, 20),
    (3750, 25),
    (3770, 30),
    (3790, 35),
    (3800, 40),
    (3820, 45),
    (3840, 50),
    (3850, 55),
    (3870, 60),
    (3910, 65),
    (3950, 70),
    (3980, 75),
    (4020, 80),
    (4080, 85),
    (4110, 90),
    (4150, 95),
    (4200, 100),
];

/// Three seconds.
const PAST: usize = 3 * RATE;
const NOW: usize = RATE / 2;
/// A second is measured, after what is left of the change is gone.
const SETTLE: usize = RATE + 3;

pub struct Gauge {
    /// The oldest first.
    past: [i32; PAST],
    known: usize,
    /// What the board takes, and the voltage before that changed.
    load: i32,
    radio: bool,
    before: Option<(i32, i32)>,
    /// The voltage has to settle for so many measurements.
    settling: usize,
    /// How much it jumps, and whether that is because there is no battery.
    noise: u16,
    absent: bool,
    cable: bool,
    /// How often in a row the light has to say something else before that is
    /// believed. A step says it more clearly.
    sure: u8,
    /// The voltage without what flows in or out.
    rest: Option<i32>,
    shown: Option<u8>,
    since: u32,
    /// Where the voltage stays, and for how long.
    level: (i32, u32),
    /// The highest with this cable, or the lowest without one.
    most: Option<i32>,
}

fn mean(part: &[i32]) -> i32 {
    part.iter().sum::<i32>() / part.len().max(1) as i32
}

fn percent(rest: i32) -> u8 {
    let next = LEFT.iter().position(|(millivolts, _)| rest < millivolts * 10).unwrap_or(LEFT.len());
    match next {
        0 => 0,
        next if next == LEFT.len() => 100,
        next => {
            let ((from, less), (to, more)) = (LEFT[next - 1], LEFT[next]);
            (less + (more - less) * (rest - from * 10) / ((to - from) * 10)) as u8
        }
    }
}

impl Default for Gauge {
    fn default() -> Self {
        Self {
            past: [0; PAST],
            known: 0,
            load: BOARD,
            radio: false,
            before: None,
            settling: 0,
            // It has to be quiet for a moment first.
            noise: 5 * RATE as u16,
            absent: true,
            cable: false,
            sure: 1,
            rest: None,
            shown: None,
            since: 0,
            level: (0, 0),
            most: None,
        }
    }
}

impl Gauge {
    /// The voltage without the light and right after it went on completely.
    pub fn start(&mut self, dark: i32, lit: i32) {
        self.turn(200 * (dark - lit) < LIGHT * OHM, true);
    }

    /// A measurement. `light` is in percent; `computer` when one talks over the
    /// cable.
    pub fn feed(&mut self, voltage: i32, light: u8, radio: bool, computer: bool) {
        let load = BOARD + LIGHT * i32::from(light) / 100 + if radio { RADIO } else { 0 };
        if load != self.load {
            // The radio does not take the same all the time.
            let only_light = radio == self.radio && self.known >= NOW && self.settling == 0;
            self.before = only_light.then(|| (self.now(), self.load));
            (self.load, self.radio) = (load, radio);
            self.settling = SETTLE;
        }
        let jump = self.known > 0 && (voltage - self.past[PAST - 1]).abs() > JUMP;
        self.noise = self.noise.saturating_sub(1);
        if jump {
            self.noise = (self.noise + EVERY).min(MOST_NOISE);
        }
        self.absent = self.noise > NOISE || self.absent && self.noise > 0;
        self.past.rotate_left(1);
        self.past[PAST - 1] = voltage;
        self.known = (self.known + 1).min(PAST);

        if computer && !self.cable {
            // It was there all the time, or the step was missed.
            return self.turn(true, true);
        }
        if self.settling > 0 {
            self.settling -= 1;
            if self.settling == 0 {
                self.known = NOW;
                self.settled(computer);
            }
            return;
        }
        if self.known == PAST {
            let step = self.now() - self.over(&self.past[..RATE]);
            let (into, out) = if radio { (IN_RADIO, OUT_RADIO) } else { (IN, OUT) };
            if self.cable && step <= -out && !computer {
                return self.turn(false, false);
            }
            if !self.cable && step >= into {
                return self.turn(true, false);
            }
        }
        if self.known > NOW {
            self.count();
        }
        if let Some(rest) = self.rest {
            let most = self.most.map_or(rest, |most| if self.cable { most.max(rest) } else { most.min(rest) });
            self.most = Some(most);
            if (rest - most).abs() > DRIFT * 16 && !computer {
                self.turn(!self.cable, true);
            }
        }
    }

    fn now(&self) -> i32 {
        self.over(&self.past[PAST - if self.radio { RATE } else { NOW }..])
    }

    fn over(&self, part: &[i32]) -> i32 {
        if self.radio { part.iter().copied().max().unwrap_or(0) } else { mean(part) }
    }

    /// The light went on, off, or to another level a second ago.
    fn settled(&mut self, computer: bool) {
        let Some((before, load)) = self.before.take() else {
            return;
        };
        let expected = (self.load - load) * OHM / 100;
        if expected.abs() < FELT || computer || self.radio {
            return;
        }
        let dropped = (before - self.now()) * expected.signum();
        let cable = 2 * dropped < expected.abs();
        self.sure = if cable == self.cable { SURE } else { self.sure - 1 };
        if self.sure == 0 {
            self.turn(cable, true);
        }
    }

    /// `wrong` when the percentage was made with the wrong idea of the cable.
    fn turn(&mut self, cable: bool, wrong: bool) {
        self.cable = cable;
        self.sure = SURE;
        self.known = 0;
        self.before = None;
        self.settling = SETTLE;
        self.rest = None;
        self.level = (0, 0);
        self.most = None;
        if wrong {
            self.shown = None;
        }
    }

    fn count(&mut self) {
        let now = self.now();
        let flows = if self.cable { -CHARGER } else { self.load };
        let rest = now + flows * OHM / 100;
        let rest = self.rest.map_or(rest * 16, |before| before + (rest * 16 - before) / 100);
        self.rest = Some(rest);
        if self.cable && now >= ALMOST && (now - self.level.0).abs() < SAME {
            self.level.1 += 1;
        } else {
            self.level = (now, 0);
        }
        let full = self.level.1 >= FULL_AFTER || self.cable && self.shown == Some(100);
        let aim = if full { 100 } else { percent(rest / 16) };
        self.since += 1;
        let Some(shown) = self.shown else {
            self.shown = Some(aim);
            return;
        };
        if self.since < PACE {
            return;
        }
        self.since = 0;
        if aim > shown && (self.cable || aim - shown > WRONG) {
            self.shown = Some(shown + 1);
        } else if aim < shown && (!self.cable || shown - aim > WRONG) {
            self.shown = Some(shown - 1);
        }
    }

    pub fn battery(&self) -> Option<Battery> {
        let percent = self.shown.filter(|_| !self.absent)?;
        let now = self.now();
        let charge = match now {
            _ if self.cable => Charge::Fine,
            ..EMPTY => Charge::Empty,
            EMPTY..LOW => Charge::Low,
            _ => Charge::Fine,
        };
        Some(Battery { percent, millivolts: (now / 100 * 10) as u16, charge, cable: self.cable })
    }
}
