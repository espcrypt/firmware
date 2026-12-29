//! From what the touch panel measures to a place on the screen.

/// The middle one of a few measurements, as the panel gives them: 0 to 4095.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Raw {
    pub x: u16,
    pub y: u16,
}

/// A finger that comes or goes gives a few wrong places: a touch only counts
/// when two measurements in a row are close to each other, and the last one
/// before the finger went does not count.
#[derive(Default)]
pub struct Pen {
    seen: [Option<Raw>; 3],
    down: bool,
}

/// Further apart than a finger moves between two measurements.
const JUMP: u16 = 500;

impl Pen {
    /// Takes a measurement, None without a touch, and gives where the finger
    /// is.
    pub fn feed(&mut self, raw: Option<Raw>) -> Option<Raw> {
        self.seen = [raw, self.seen[0], self.seen[1]];
        let near = |a: Raw, b: Raw| a.x.abs_diff(b.x) < JUMP && a.y.abs_diff(b.y) < JUMP;
        match self.seen {
            [Some(a), Some(b), _] if near(a, b) => {
                self.down = true;
                // One measurement behind, so that the last is never used.
                Some(b)
            }
            // One measurement without a touch happens while a finger is down.
            [None, Some(last), before] | [Some(_), Some(last), before] if self.down => {
                Some(before.filter(|b| near(*b, last)).unwrap_or(last))
            }
            [Some(_), None, Some(before)] if self.down => Some(before),
            _ => {
                self.down = false;
                None
            }
        }
    }
}

/// How a measurement becomes a place on the glass: x = (a·X + b·Y + c) / 65536
/// and the same for y. It also covers a panel that is mirrored or on its side.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Calibration([i32; 6]);

/// Measured on a board. The others of its kind are close enough to it to use
/// at once; whoever wants it to be exact touches the crosses.
impl Default for Calibration {
    fn default() -> Self {
        Self([-19, -4327, 17_009_012, 5371, 104, -744_980])
    }
}

/// Where the crosses are, and one in the middle to check with.
pub const CROSSES: [(i32, i32); 5] = [(28, 28), (211, 28), (211, 291), (28, 291), (120, 160)];
const CORNERS: usize = 4;
/// How far off the check may be.
const NEAR: i32 = 14;

impl Calibration {
    /// From the measurements on the crosses; None when they do not fit.
    pub fn new(seen: &[Raw; CROSSES.len()]) -> Option<Calibration> {
        let corners = || seen.iter().zip(CROSSES).take(CORNERS);
        // Four times the distance to the middle, so that it stays whole.
        let middle_x: i64 = corners().map(|(r, _)| i64::from(r.x)).sum();
        let middle_y: i64 = corners().map(|(r, _)| i64::from(r.y)).sum();
        let (mut xx, mut yy, mut xy) = (0i64, 0i64, 0i64);
        let mut to = [[0i64; 3]; 2];
        for (raw, (px, py)) in corners() {
            let (x, y) = (4 * i64::from(raw.x) - middle_x, 4 * i64::from(raw.y) - middle_y);
            xx += x * x;
            yy += y * y;
            xy += x * y;
            for (sums, place) in to.iter_mut().zip([px, py]) {
                sums[0] += x * i64::from(place);
                sums[1] += y * i64::from(place);
                sums[2] += i64::from(place);
            }
        }
        let size = i128::from(xx) * i128::from(yy) - i128::from(xy) * i128::from(xy);
        if size == 0 {
            return None;
        }
        let mut out = [0i32; 6];
        for (part, sums) in out.chunks_exact_mut(3).zip(to) {
            let [x, y, sum] = sums.map(i128::from);
            let a = ((x * i128::from(yy) - y * i128::from(xy)) << 18) / size;
            let b = ((y * i128::from(xx) - x * i128::from(xy)) << 18) / size;
            let c = ((sum << 16) - a * i128::from(middle_x) - b * i128::from(middle_y)) / 4;
            for (to, value) in part.iter_mut().zip([a, b, c]) {
                *to = value.try_into().ok()?;
            }
        }
        let made = Calibration(out);
        let good = seen.iter().zip(CROSSES).all(|(raw, (x, y))| {
            let at = made.place(*raw);
            (at.0 - x).abs() <= NEAR && (at.1 - y).abs() <= NEAR
        });
        good.then_some(made)
    }

    pub fn place(&self, raw: Raw) -> (i32, i32) {
        let one = |c: &[i32]| {
            let sum = i64::from(c[0]) * i64::from(raw.x) + i64::from(c[1]) * i64::from(raw.y) + i64::from(c[2]);
            (sum >> 16) as i32
        };
        (one(&self.0[..3]), one(&self.0[3..]))
    }

    /// The same for a picture that is upside down.
    pub fn turned(&self) -> Calibration {
        let [a, b, c, d, e, f] = self.0;
        Calibration([-a, -b, (239 << 16) - c, -d, -e, (319 << 16) - f])
    }

    pub fn to_bytes(&self) -> [u8; 24] {
        let mut out = [0; 24];
        for (to, value) in out.chunks_exact_mut(4).zip(self.0) {
            to.copy_from_slice(&value.to_le_bytes());
        }
        out
    }

    pub fn from_bytes(b: &[u8]) -> Option<Calibration> {
        let (parts, _) = b.get(..24)?.as_chunks::<4>();
        let mut out = [0; 6];
        for (to, part) in out.iter_mut().zip(parts) {
            *to = i32::from_le_bytes(*part);
        }
        Some(Calibration(out))
    }
}
