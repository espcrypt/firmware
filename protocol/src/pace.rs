pub const POWERS: [i8; 4] = [34, 52, 66, 80];
pub const WHOLE: usize = 3072;
pub const LATE_MS: u64 = 1500;
const SMALLEST: usize = 192;
const QUICK_MS: u64 = 300;
const HOLD_MS: u64 = 30_000;
const EASE_MS: u64 = 600_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pace {
    piece: usize,
    level: usize,
    lates: u32,
    hold_until: u64,
    ease_at: u64,
    eased: bool,
    relapses: u32,
}

impl Default for Pace {
    fn default() -> Self {
        Self::new()
    }
}

impl Pace {
    pub const fn new() -> Self {
        Self {
            piece: SMALLEST,
            level: 0,
            lates: 0,
            hold_until: 0,
            ease_at: 0,
            eased: false,
            relapses: 0,
        }
    }

    pub fn piece(&self) -> usize {
        self.piece
    }

    pub fn power(&self) -> i8 {
        POWERS[self.level]
    }

    pub fn joined(&mut self) {
        *self = Self { level: self.level, ..Self::new() };
    }

    pub fn heard(&mut self, rssi: i32) {
        if self.lates == 0 {
            self.level = self.level.max(needed(rssi));
        }
    }

    /// Back to less power, one step per ten minutes in which every reply
    /// arrived. When a step back was too much, the next one takes longer.
    pub fn ease(&mut self, rssi: i32, now_ms: u64) {
        if self.level <= needed(rssi) || self.ease_at == 0 {
            self.ease_at = now_ms + EASE_MS;
        } else if now_ms >= self.ease_at {
            self.level -= 1;
            self.eased = true;
            self.ease_at = now_ms + EASE_MS;
        }
    }

    pub fn refused(&mut self) {
        self.level = (self.level + 1) % POWERS.len();
    }

    pub fn arrived(&mut self, bytes: usize, took_ms: u64, now_ms: u64) {
        if took_ms > QUICK_MS || bytes < self.piece || now_ms < self.hold_until {
            return;
        }
        if self.piece >= WHOLE {
            self.lates = 0;
        } else {
            self.piece = (self.piece * 2).min(WHOLE);
        }
    }

    pub fn late(&mut self, bytes: usize, now_ms: u64) {
        if self.level + 1 < POWERS.len() {
            self.level += 1;
        } else if bytes <= SMALLEST {
            self.level = 0;
        }
        self.piece = SMALLEST;
        self.hold_until = now_ms + (HOLD_MS << self.lates.min(6));
        self.lates += 1;
        if core::mem::replace(&mut self.eased, false) {
            self.relapses += 1;
        }
        self.ease_at = now_ms + (EASE_MS << self.relapses.min(6));
    }
}

/// The lowest power that will do with this much signal.
fn needed(rssi: i32) -> usize {
    match rssi {
        -69..=0 => 0,
        -77..=-70 => 1,
        _ => 2,
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;

    fn send(pace: &mut Pace, now: &mut u64, reply: usize, largest: usize) -> bool {
        let mut left = reply;
        while left > 0 {
            let piece = if pace.piece() >= WHOLE { left } else { left.min(pace.piece()) };
            if piece.min(1400) > largest {
                *now += LATE_MS;
                pace.late(piece, *now);
                return false;
            }
            *now += 60;
            pace.arrived(piece, 60, *now);
            left -= piece;
        }
        true
    }

    #[test]
    fn good_link_soon_sends_whole_replies() {
        let (mut pace, mut now) = (Pace::new(), 0);
        assert!(send(&mut pace, &mut now, 1750, 1400) && send(&mut pace, &mut now, 1750, 1400));
        assert!(pace.piece() >= 1536 && pace.power() == POWERS[0]);
        assert!(send(&mut pace, &mut now, 20_000, 1400));
        assert_eq!(pace.piece(), WHOLE);
    }

    #[test]
    fn link_that_loses_large_pieces_still_answers() {
        let (mut pace, mut now, mut failed, mut sent) = (Pace::new(), 0, 0, 0);
        while now < 3_600_000 {
            if !send(&mut pace, &mut now, 1750, 300) {
                failed += 1;
                assert!(send(&mut pace, &mut now, 1750, 300));
            }
            sent += 1;
            now += 5000;
        }
        assert!(sent > 600 && failed <= 8, "{failed} of {sent}");
    }

    #[test]
    fn power_follows_the_need() {
        let mut pace = Pace::new();
        pace.heard(-55);
        assert_eq!(pace.power(), POWERS[0]);
        pace.heard(-72);
        assert_eq!(pace.power(), POWERS[1]);
        for _ in 0..POWERS.len() {
            pace.late(1400, 0);
        }
        assert_eq!(pace.power(), POWERS[3]);
        pace.late(SMALLEST, 0);
        assert_eq!(pace.power(), POWERS[0]);
        pace.heard(-90);
        assert_eq!(pace.power(), POWERS[0]);
        pace.joined();
        pace.heard(-90);
        assert_eq!(pace.power(), POWERS[2]);
    }
}
