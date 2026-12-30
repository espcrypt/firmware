//! Unpacks LZMA without its header, packed with lc, lp and pb at 0: the
//! recovery that the firmware carries along, and updates that come without a
//! cable. Nothing has to be kept but the window and what it learned of the
//! bytes before, under 4 KB.

use alloc::{boxed::Box, vec, vec::Vec};

/// Where each group of odds starts, after those of the 12 states.
const REP: usize = 12;
const REP0: usize = 24;
const REP1: usize = 36;
const REP2: usize = 48;
const SHORT: usize = 60;
const PLACE: usize = 72;
const NEAR: usize = PLACE + 4 * 64;
const ALIGN: usize = NEAR + 115;
const MATCH: usize = ALIGN + 16;
const AGAIN: usize = MATCH + LENGTHS;
const LITERAL: usize = AGAIN + LENGTHS;
const ALL: usize = LITERAL + 0x300;
/// Two choices, 8 low ones, 8 in the middle and 256 high ones.
const LENGTHS: usize = 2 + 8 + 8 + 256;

/// One byte takes no more than this of the packed ones.
const MOST: usize = 20;

pub struct Unpack {
    /// Packed bytes that were not used yet, from `used` on.
    packed: Vec<u8>,
    used: usize,
    odds: Box<[u16; ALL]>,
    /// As large as the packer was told, a power of two.
    window: Vec<u8>,
    /// How many bytes came out.
    count: usize,
    wide: u32,
    value: u32,
    state: usize,
    /// How far back the last four copies were, less one.
    back: [u32; 4],
    /// What is left of a copy.
    left: usize,
}

impl Unpack {
    pub fn new(window: usize) -> Option<Self> {
        let odds = vec![1024u16; ALL].into_boxed_slice().try_into().ok()?;
        Some(Unpack {
            packed: Vec::new(),
            used: 0,
            odds,
            window: vec![0; window],
            count: 0,
            wide: 0,
            value: 0,
            state: 0,
            back: [0; 4],
            left: 0,
        })
    }

    /// Fills `out`. `more` adds packed bytes, or nothing when there are no
    /// more. None at the end, and when it is not packed right.
    pub fn read(&mut self, out: &mut [u8], mut more: impl FnMut(&mut Vec<u8>) -> Option<()>) -> Option<()> {
        for byte in out {
            if self.packed.len() - self.used < MOST {
                self.packed.drain(..self.used);
                self.used = 0;
                more(&mut self.packed)?;
            }
            if self.wide == 0 {
                // The first byte is always 0.
                self.next()?;
                for _ in 0..4 {
                    self.value = self.value << 8 | self.next()?;
                }
                self.wide = u32::MAX;
            }
            *byte = self.byte()?;
        }
        Some(())
    }

    fn next(&mut self) -> Option<u32> {
        let byte = *self.packed.get(self.used)?;
        self.used += 1;
        Some(byte.into())
    }

    fn even(&mut self) -> Option<()> {
        if self.wide < 1 << 24 {
            self.wide <<= 8;
            self.value = self.value << 8 | self.next()?;
        }
        Some(())
    }

    fn bit(&mut self, at: usize) -> Option<usize> {
        self.even()?;
        let odds = u32::from(self.odds[at]);
        let part = (self.wide >> 11) * odds;
        Some(if self.value < part {
            self.wide = part;
            self.odds[at] = (odds + ((2048 - odds) >> 5)) as u16;
            0
        } else {
            self.value -= part;
            self.wide -= part;
            self.odds[at] = (odds - (odds >> 5)) as u16;
            1
        })
    }

    /// Bits that are not worth learning.
    fn plain(&mut self, count: u32) -> Option<u32> {
        let mut out = 0;
        for _ in 0..count {
            self.even()?;
            self.wide >>= 1;
            let one = self.value >= self.wide;
            if one {
                self.value -= self.wide;
            }
            out = out << 1 | u32::from(one);
        }
        Some(out)
    }

    fn tree(&mut self, at: usize, bits: u32) -> Option<usize> {
        let mut node = 1;
        for _ in 0..bits {
            node = node << 1 | self.bit(at + node)?;
        }
        Some(node - (1 << bits))
    }

    /// The lowest bit first.
    fn turned(&mut self, at: usize, bits: u32) -> Option<u32> {
        let (mut node, mut out) = (1, 0);
        for i in 0..bits {
            let bit = self.bit(at + node)?;
            node = node << 1 | bit;
            out |= (bit as u32) << i;
        }
        Some(out)
    }

    fn length(&mut self, at: usize) -> Option<usize> {
        Some(2 + if self.bit(at)? == 0 {
            self.tree(at + 2, 3)?
        } else if self.bit(at + 1)? == 0 {
            8 + self.tree(at + 10, 3)?
        } else {
            16 + self.tree(at + 18, 8)?
        })
    }

    fn far(&mut self, length: usize) -> Option<u32> {
        let place = self.tree(PLACE + 64 * (length - 2).min(3), 6)? as u32;
        if place < 4 {
            return Some(place);
        }
        let bits = (place >> 1) - 1;
        let far = (2 | place & 1) << bits;
        Some(if place < 14 {
            far + self.turned(NEAR + (far - place) as usize, bits)?
        } else {
            far.wrapping_add(self.plain(bits - 4)? << 4).wrapping_add(self.turned(ALIGN, 4)?)
        })
    }

    fn before(&self) -> Option<u8> {
        let back = self.back[0] as usize;
        (back < self.count.min(self.window.len())).then(|| self.window[(self.count - back - 1) & (self.window.len() - 1)])
    }

    fn put(&mut self, byte: u8) -> Option<u8> {
        let at = self.count & (self.window.len() - 1);
        self.window[at] = byte;
        self.count += 1;
        Some(byte)
    }

    fn byte(&mut self) -> Option<u8> {
        if self.left == 0 {
            if self.bit(self.state)? == 0 {
                let mut node = 1;
                if self.state >= 7 {
                    let mut like = usize::from(self.before()?);
                    while node < 0x100 {
                        like <<= 1;
                        let bit = self.bit(LITERAL + (1 + (like >> 8 & 1)) * 0x100 + node)?;
                        node = node << 1 | bit;
                        if like >> 8 & 1 != bit {
                            break;
                        }
                    }
                }
                while node < 0x100 {
                    node = node << 1 | self.bit(LITERAL + node)?;
                }
                self.state = [0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 4, 5][self.state];
                return self.put(node as u8);
            }
            self.copy()?;
        }
        self.left -= 1;
        let byte = self.before()?;
        self.put(byte)
    }

    fn copy(&mut self) -> Option<()> {
        let early = self.state < 7;
        if self.bit(REP + self.state)? == 0 {
            self.left = self.length(MATCH)?;
            let far = self.far(self.left)?;
            self.back = [far, self.back[0], self.back[1], self.back[2]];
            self.state = if early { 7 } else { 10 };
            return Some(());
        }
        if self.bit(REP0 + self.state)? == 0 {
            if self.bit(SHORT + self.state)? == 0 {
                self.left = 1;
                self.state = if early { 9 } else { 11 };
                return Some(());
            }
        } else {
            let which = if self.bit(REP1 + self.state)? == 0 { 1 } else { 2 + self.bit(REP2 + self.state)? };
            self.back[..=which].rotate_right(1);
        }
        self.left = self.length(AGAIN)?;
        self.state = if early { 8 } else { 11 };
        Some(())
    }
}
