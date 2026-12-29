//! Lines in pieces, for a cable with a serial chip in between: nothing holds
//! the computer back there, so what comes in while the board is at work can
//! get lost. Every piece has a number and a checksum, and the computer waits
//! until the board has it.
//!
//! A piece is `~`, a digit that says if it is the first (1) and the last (2)
//! of a line, its number and the CRC-32 of the rest in hex, and the rest. The
//! answer is `~+` with the number, or `~-` when it has to come again. A line
//! that starts with `{` is a whole one, and all else is a piece without its
//! start.

use heapless::Vec;

pub const PIECE: usize = 1024;
const HEAD: usize = 12;

#[derive(Default)]
pub struct Pieces {
    line: Vec<u8, { HEAD + PIECE }>,
    /// Inside a line, and whether that is a piece.
    inside: bool,
    piece: bool,
    too_long: bool,
    /// The line that the pieces make has no end yet.
    open: bool,
    /// What came last: it can come twice, when the answer to it got lost.
    last: Option<(u8, u32)>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Got<'a> {
    Nothing,
    /// Of a whole line. `cut` when a line before it never ended.
    Byte { byte: u8, cut: bool },
    /// Say that this one is there. Nothing in it when it is there twice.
    Piece { number: u8, text: &'a [u8], cut: bool, end: bool },
    /// Say that it has to come again.
    Bad,
}

pub fn crc(bytes: &[u8]) -> u32 {
    !bytes.iter().fold(!0u32, |crc, byte| {
        (0..8).fold(crc ^ u32::from(*byte), |crc, _| if crc & 1 != 0 { crc >> 1 ^ 0xedb8_8320 } else { crc >> 1 })
    })
}

fn hex(digits: &[u8]) -> Option<u32> {
    digits.iter().try_fold(0, |number, digit| Some(number << 4 | char::from(*digit).to_digit(16)?))
}

impl Pieces {
    pub const fn new() -> Self {
        Self { line: Vec::new(), inside: false, piece: false, too_long: false, open: false, last: None }
    }

    pub fn push(&mut self, byte: u8) -> Got<'_> {
        if !self.inside {
            if matches!(byte, b'\r' | b'\n') {
                return Got::Nothing;
            }
            (self.inside, self.piece, self.too_long) = (true, byte != b'{', false);
            self.line.fill(0);
            self.line.clear();
            if !self.piece {
                self.last = None;
                return Got::Byte { byte, cut: core::mem::take(&mut self.open) };
            }
        }
        if !self.piece {
            self.inside = byte != b'\n';
            return Got::Byte { byte, cut: false };
        }
        if byte != b'\n' {
            self.too_long |= self.line.push(byte).is_err();
            return Got::Nothing;
        }
        self.inside = false;
        self.whole()
    }

    fn whole(&mut self) -> Got<'_> {
        let Some((head, text)) = self.line.split_at_checked(HEAD).filter(|_| !self.too_long) else {
            return Got::Bad;
        };
        let (b'~', Some(kind), Some(number), Some(sum)) = (head[0], hex(&head[1..2]), hex(&head[2..4]), hex(&head[4..])) else {
            return Got::Bad;
        };
        let (number, first, end) = (number as u8, kind & 1 != 0, kind & 2 != 0);
        // The head is not in the sum, so a wrong digit there shows here.
        if crc(text) ^ (kind << 8 | u32::from(number)) != sum {
            return Got::Bad;
        }
        if self.last == Some((number, sum)) {
            return Got::Piece { number, text: &[], cut: false, end: false };
        }
        let follows = self.last.is_some_and(|(last, _)| last.wrapping_add(1) == number);
        if !first && !(self.open && follows) {
            // The board does not know the start of this line any more.
            return Got::Bad;
        }
        let cut = first && self.open;
        self.last = Some((number, sum));
        self.open = !end;
        Got::Piece { number, text, cut, end }
    }
}
