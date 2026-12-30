//! Photos from the memory card. There is no memory for a whole picture, so a
//! JPEG is made smaller while it is read, and goes to the screen in bands.
//!
//! Of a large photo only the middle value of every 8 by 8 points is used,
//! which is how cameras store it. A progressive photo has those first, so of
//! that sort nothing else is read.

use alloc::{vec, vec::Vec};

use crate::canvas::{Rect, rect};

/// Where the bytes come from; no bytes is the end.
pub trait Source {
    type Error;
    fn read(&mut self, out: &mut [u8]) -> Result<usize, Self::Error>;
}

#[derive(Debug, PartialEq, Eq)]
pub enum Wrong<E> {
    /// No photo, or of a sort that this cannot read.
    Unknown,
    Damaged,
    /// There is not enough memory for it now.
    Memory,
    Source(E),
}

/// A part of the picture, and where it goes.
pub struct Band {
    pub at: Rect,
    pub points: Vec<u16>,
}

const ORDER: [u8; 64] = [
    0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5, 12, 19, 26, 33, 40, 48, 41, 34, 27, 20, 13, 6, 7, 14, 21, 28, 35,
    42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51, 58, 59, 52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63,
];

/// How long a code can be to be found at once.
const FAST: u32 = 8;

struct Table {
    /// The length and the value of what starts with these bits.
    fast: [u16; 1 << FAST],
    /// For every length: the first code, the place of its value and how many
    /// there are.
    longer: [(u32, u16, u16); 17],
    values: Vec<u8>,
}

impl Table {
    fn new(counts: &[u8; 16], values: Vec<u8>) -> Option<Self> {
        let mut table = Table { fast: [0; 1 << FAST], longer: [(0, 0, 0); 17], values };
        let (mut code, mut place) = (0u32, 0u16);
        for length in 1..=16u32 {
            let count = u16::from(counts[length as usize - 1]);
            table.longer[length as usize] = (code, place, count);
            for _ in 0..count {
                if length <= FAST {
                    let from = (code << (FAST - length)) as usize;
                    let value = u16::from(*table.values.get(usize::from(place))?);
                    table.fast.get_mut(from..from + (1 << (FAST - length)))?.fill((length as u16) << 8 | value);
                }
                (code, place) = (code + 1, place + 1);
            }
            if code > 1 << length {
                return None;
            }
            code <<= 1;
        }
        Some(table)
    }
}

/// The bytes of the file, and the bits of the picture in it.
struct Bits<S: Source> {
    source: S,
    kept: Vec<u8>,
    count: usize,
    at: usize,
    bits: u32,
    have: u32,
    /// The picture stops here, for a while or for good.
    marker: Option<u8>,
    /// Bits that were made up after that.
    lacks: u32,
}

impl<S: Source> Bits<S> {
    fn next(&mut self) -> Result<Option<u8>, Wrong<S::Error>> {
        if self.at == self.count {
            self.count = self.source.read(&mut self.kept).map_err(Wrong::Source)?;
            self.at = 0;
            if self.count == 0 {
                return Ok(None);
            }
        }
        self.at += 1;
        Ok(Some(self.kept[self.at - 1]))
    }

    fn byte(&mut self) -> Result<u8, Wrong<S::Error>> {
        self.next()?.ok_or(Wrong::Damaged)
    }

    fn two(&mut self) -> Result<usize, Wrong<S::Error>> {
        Ok(usize::from(self.byte()?) << 8 | usize::from(self.byte()?))
    }

    fn fill(&mut self) -> Result<(), Wrong<S::Error>> {
        while self.have <= 24 {
            let mut byte = 0;
            if self.marker.is_none() {
                byte = self.byte()?;
                if byte == 0xff {
                    let mut next = self.byte()?;
                    while next == 0xff {
                        next = self.byte()?;
                    }
                    if next != 0 {
                        (self.marker, byte) = (Some(next), 0);
                    }
                }
            }
            if self.marker.is_some() {
                self.lacks += 8;
                if self.lacks > 64 {
                    return Err(Wrong::Damaged);
                }
            }
            self.bits |= u32::from(byte) << (24 - self.have);
            self.have += 8;
        }
        Ok(())
    }

    fn take(&mut self, count: u32) -> u32 {
        let taken = self.bits >> 1 >> (31 - count);
        self.bits <<= count;
        self.have -= count;
        taken
    }

    fn value(&mut self, table: &Table) -> Result<u8, Wrong<S::Error>> {
        self.fill()?;
        let fast = table.fast[(self.bits >> (32 - FAST)) as usize];
        if fast > 0 {
            self.take(u32::from(fast >> 8));
            return Ok(fast as u8);
        }
        for length in FAST + 1..=16 {
            let (first, place, count) = table.longer[length as usize];
            let code = (self.bits >> (32 - length)).wrapping_sub(first);
            if code < u32::from(count) {
                self.take(length);
                return table.values.get(usize::from(place) + code as usize).copied().ok_or(Wrong::Damaged);
            }
        }
        Err(Wrong::Damaged)
    }

    /// A number of this many bits; the lower half is negative.
    fn number(&mut self, size: u32) -> Result<i32, Wrong<S::Error>> {
        if size == 0 {
            return Ok(0);
        }
        if size > 15 {
            return Err(Wrong::Damaged);
        }
        self.fill()?;
        let number = self.take(size) as i32;
        Ok(if number < 1 << (size - 1) { number - (1 << size) + 1 } else { number })
    }

    /// The picture goes on after the marker that is here.
    fn again(&mut self) -> Result<(), Wrong<S::Error>> {
        while self.marker.is_none() {
            if self.byte()? == 0xff {
                let next = self.byte()?;
                self.marker = Some(next).filter(|next| !matches!(next, 0 | 0xff));
            }
        }
        if !matches!(self.marker.take(), Some(0xd0..=0xd7)) {
            return Err(Wrong::Damaged);
        }
        (self.bits, self.have, self.lacks) = (0, 0, 0);
        Ok(())
    }
}

/// The light, or one of the two that make it a colour.
struct Part {
    id: u8,
    /// Blocks next to each other and under each other in a tile.
    wide: usize,
    high: usize,
    steps: usize,
    dc: usize,
    ac: usize,
    last: i32,
    points: Vec<u8>,
}

/// How the points of the photo become those of the screen.
enum Way {
    /// The nearest one: for every column of the screen the one it takes.
    Near(Vec<u16>),
    /// The mean of all that fall in it: for every column of the photo the one
    /// it goes to, and the sums of three colours.
    Mean(Vec<u16>, Vec<[u16; 3]>),
}

pub struct Photo<S: Source> {
    bits: Bits<S>,
    tables: [Option<alloc::boxed::Box<Table>>; 8],
    steps: [[u16; 64]; 4],
    parts: Vec<Part>,
    /// Points of a block, 8 or 1.
    block: usize,
    progressive: bool,
    /// The lowest bits come later in a progressive photo.
    shift: u32,
    restart: usize,
    until: usize,
    /// The size of a tile, and how many there are.
    tile: (usize, usize),
    tiles: (usize, usize),
    row: usize,
    from: (usize, usize),
    to: (usize, usize),
    way: Way,
    /// The rows of the screen that are done.
    done: usize,
    /// How the camera was held, as cameras count that.
    turned: u8,
    room: (i32, i32),
}

/// So many of these; without memory for it the board goes on.
fn some<T: Clone, E>(count: usize, value: T) -> Result<Vec<T>, Wrong<E>> {
    let mut all = Vec::new();
    all.try_reserve_exact(count).map_err(|_| Wrong::Memory)?;
    all.resize(count, value);
    Ok(all)
}

/// How many of `from` points become this one of `to`.
fn count(at: usize, from: usize, to: usize) -> usize {
    ((at + 1) * from).div_ceil(to) - (at * from).div_ceil(to)
}

/// Where the middle of this column or row comes from.
fn near(at: usize, from: usize, to: usize) -> usize {
    (2 * at + 1) * from / (2 * to)
}

fn color(y: i32, cb: i32, cr: i32) -> u16 {
    let (cb, cr) = (cb - 128, cr - 128);
    let [r, g, b] = [y + (359 * cr >> 8), y - (88 * cb + 183 * cr >> 8), y + (454 * cb >> 8)].map(|c| c.clamp(0, 255) as u16);
    (r & 0xf8) << 8 | (g & 0xfc) << 3 | b >> 3
}

/// A stored value in its full size.
fn whole(value: i32, step: u16) -> i32 {
    (value.clamp(-8191, 8191) * i32::from(step)).clamp(-8191, 8191)
}

/// The points of a block, from what the camera made of them.
fn points(block: &mut [i32; 64], out: &mut [u8], wide: usize) {
    fn wave(s: [i32; 8], round: i32) -> [i32; 8] {
        let mid = (s[2] + s[6]) * 2217;
        let (t2, t3) = (mid - s[6] * 7567, mid + s[2] * 3135);
        let (t0, t1) = ((s[0] + s[4]) * 4096 + round, (s[0] - s[4]) * 4096 + round);
        let (x0, x3, x1, x2) = (t0 + t3, t0 - t3, t1 + t2, t1 - t2);
        let (p3, p4, p1, p2) = (s[7] + s[3], s[5] + s[1], s[7] + s[1], s[5] + s[3]);
        let p5 = (p3 + p4) * 4816;
        let (p1, p2, p3, p4) = (p5 - p1 * 3685, p5 - p2 * 10497, -p3 * 8034, -p4 * 1597);
        let y3 = s[1] * 6149 + p1 + p4;
        let y2 = s[3] * 12586 + p2 + p3;
        let y1 = s[5] * 8410 + p2 + p4;
        let y0 = s[7] * 1223 + p1 + p3;
        [x0 + y3, x1 + y2, x2 + y1, x3 + y0, x3 - y0, x2 - y1, x1 - y2, x0 - y3]
    }
    for x in 0..8 {
        let column = core::array::from_fn(|y| block[y * 8 + x]);
        for (y, value) in wave(column, 512).into_iter().enumerate() {
            // More is not in a good photo, and the sums below have no room.
            block[y * 8 + x] = (value >> 10).clamp(-16_383, 16_383);
        }
    }
    for (y, row) in block.chunks_exact(8).enumerate() {
        let row = wave(core::array::from_fn(|x| row[x]), 65_536 + (128 << 17));
        for (out, value) in out[y * wide..].iter_mut().zip(row) {
            *out = (value >> 17).clamp(0, 255) as u8;
        }
    }
}

/// How the camera was held.
fn turned(exif: &[u8]) -> Option<u8> {
    let tiff = exif.strip_prefix(b"Exif\0\0")?;
    let large = tiff.starts_with(b"MM");
    let two = |at: usize| -> Option<u16> {
        let pair = [*tiff.get(at)?, *tiff.get(at + 1)?];
        Some(if large { u16::from_be_bytes(pair) } else { u16::from_le_bytes(pair) })
    };
    let [a, b] = [two(4)?, two(6)?].map(usize::from);
    let first = if large { a << 16 | b } else { b << 16 | a };
    let count = usize::from(two(first)?);
    let entry = (0..count).map(|entry| first + 2 + entry * 12).find(|at| two(*at) == Some(0x0112))?;
    two(entry + 8).map(|way| way as u8).filter(|way| (1..=8).contains(way))
}

impl<S: Source> Photo<S> {
    /// Reads up to where the picture starts. `room` is the size of the screen.
    pub fn open(source: S, room: (i32, i32)) -> Result<Self, Wrong<S::Error>> {
        let kept = vec![0; 1024];
        let bits = Bits { source, kept, count: 0, at: 0, bits: 0, have: 0, marker: None, lacks: 0 };
        let mut photo = Photo {
            bits,
            tables: Default::default(),
            steps: [[0; 64]; 4],
            parts: Vec::new(),
            block: 8,
            progressive: false,
            shift: 0,
            restart: 0,
            until: 0,
            tile: (0, 0),
            tiles: (0, 0),
            row: 0,
            from: (0, 0),
            to: (0, 0),
            way: Way::Near(Vec::new()),
            done: 0,
            turned: 1,
            room,
        };
        if photo.bits.two().ok() != Some(0xffd8) {
            return Err(Wrong::Unknown);
        }
        loop {
            while photo.bits.byte()? != 0xff {}
            let mut marker = photo.bits.byte()?;
            while marker == 0xff {
                marker = photo.bits.byte()?;
            }
            if matches!(marker, 0x00 | 0x01 | 0xd0..=0xd8) {
                continue;
            }
            let left = photo.bits.two()?.checked_sub(2).ok_or(Wrong::Damaged)?;
            match marker {
                0xc0..=0xc2 => photo.size(marker == 0xc2)?,
                0xc4 => photo.codes(left)?,
                0xdb => photo.steps(left)?,
                0xdd => photo.restart = photo.bits.two()?,
                0xda => {
                    photo.begin()?;
                    return Ok(photo);
                }
                // Other ways to store a picture, and the end.
                0xc3 | 0xc5..=0xc7 | 0xc9..=0xcb | 0xcd..=0xcf | 0xd9 => return Err(Wrong::Unknown),
                _ => {
                    let mut start = Vec::new();
                    for _ in 0..left {
                        let byte = photo.bits.byte()?;
                        if marker == 0xe1 && start.len() < 1024 {
                            start.push(byte);
                        }
                    }
                    photo.turned = turned(&start).unwrap_or(photo.turned);
                }
            }
        }
    }

    fn size(&mut self, progressive: bool) -> Result<(), Wrong<S::Error>> {
        if self.bits.byte()? != 8 || !self.parts.is_empty() {
            return Err(Wrong::Unknown);
        }
        let (high, wide) = (self.bits.two()?, self.bits.two()?);
        let count = self.bits.byte()?;
        if !matches!(count, 1 | 3) || wide == 0 || high == 0 {
            return Err(Wrong::Unknown);
        }
        (self.from, self.progressive) = ((wide, high), progressive);
        for _ in 0..count {
            let (id, ways, steps) = (self.bits.byte()?, self.bits.byte()?, self.bits.byte()?);
            let (wide, high) = (usize::from(ways >> 4), usize::from(ways & 15));
            if !matches!((wide, high), (1 | 2 | 4, 1 | 2 | 4)) || wide * high > 4 || steps > 3 {
                return Err(Wrong::Unknown);
            }
            let steps = steps.into();
            self.parts.push(Part { id, wide, high, steps, dc: 0, ac: 0, last: 0, points: Vec::new() });
        }
        Ok(())
    }

    fn codes(&mut self, mut left: usize) -> Result<(), Wrong<S::Error>> {
        while left > 17 {
            let which = self.bits.byte()?;
            let mut counts = [0; 16];
            for count in &mut counts {
                *count = self.bits.byte()?;
            }
            let count: usize = counts.iter().map(|count| usize::from(*count)).sum();
            if which & 0xec != 0 || count > 256 || left < 17 + count {
                return Err(Wrong::Damaged);
            }
            let mut values = Vec::with_capacity(count);
            for _ in 0..count {
                values.push(self.bits.byte()?);
            }
            let table = Table::new(&counts, values).ok_or(Wrong::Damaged)?;
            self.tables[usize::from(which >> 2 & 4 | which & 3)] = Some(alloc::boxed::Box::new(table));
            left -= 17 + count;
        }
        Ok(())
    }

    fn steps(&mut self, mut left: usize) -> Result<(), Wrong<S::Error>> {
        while left > 64 {
            let which = self.bits.byte()?;
            let wide = which >> 4 != 0;
            for place in ORDER {
                let step = if wide { self.bits.two()? as u16 } else { self.bits.byte()?.into() };
                self.steps[usize::from(which & 3)][usize::from(place)] = step;
            }
            left = left.saturating_sub(if wide { 129 } else { 65 });
        }
        Ok(())
    }

    /// The picture itself starts: how it will look is known now.
    fn begin(&mut self) -> Result<(), Wrong<S::Error>> {
        let count = usize::from(self.bits.byte()?);
        if self.parts.is_empty() {
            return Err(Wrong::Damaged);
        }
        if count != self.parts.len() {
            // Only the light comes first: that will do.
            self.parts.truncate(1);
            (self.parts[0].wide, self.parts[0].high) = (1, 1);
        }
        for index in 0..count {
            let (id, tables) = (self.bits.byte()?, self.bits.byte()?);
            if index < self.parts.len() {
                let part = &mut self.parts[index];
                if part.id != id || tables & 0xcc != 0 {
                    return Err(Wrong::Unknown);
                }
                (part.dc, part.ac) = (usize::from(tables >> 4), usize::from(tables & 3) + 4);
            }
        }
        let (first, _, shift) = (self.bits.byte()?, self.bits.byte()?, self.bits.byte()?);
        if self.progressive && (first != 0 || shift > 13) {
            return Err(Wrong::Unknown);
        }
        self.shift = if self.progressive { shift.into() } else { 0 };
        let known = |part: &Part| self.tables[part.dc].is_some() && (self.progressive || self.tables[part.ac].is_some());
        if !self.parts.iter().all(known) {
            return Err(Wrong::Damaged);
        }
        let (wide, high) = self.from;
        let (room_wide, room_high) = if self.turned > 4 { (self.room.1, self.room.0) } else { self.room };
        let (room_wide, room_high) = ((room_wide as usize).min(wide), (room_high as usize).min(high));
        self.to = if wide * room_high > high * room_wide {
            (room_wide, (high * room_wide / wide).max(1))
        } else {
            ((wide * room_high / high).max(1), room_high)
        };
        if self.progressive || wide.div_ceil(8) >= self.to.0 && high.div_ceil(8) >= self.to.1 {
            self.block = 1;
            self.from = (wide.div_ceil(8), high.div_ceil(8));
        }
        let most = |of: fn(&Part) -> usize| self.parts.iter().map(of).max().unwrap_or(1);
        self.tile = (most(|part| part.wide) * self.block, most(|part| part.high) * self.block);
        self.tiles = (self.from.0.div_ceil(self.tile.0), self.from.1.div_ceil(self.tile.1));
        for part in &mut self.parts {
            part.points = vec![0; part.wide * part.high * self.block * self.block];
        }
        let (from, to) = (self.from, self.to);
        // More than this does not fit in the sums.
        if from.0.div_ceil(to.0) > 15 || from.1.div_ceil(to.1) > 15 {
            return Err(Wrong::Unknown);
        }
        self.way = if from.0 >= 2 * to.0 && from.1 >= 2 * to.1 {
            let mut columns = some(from.0, 0)?;
            columns.iter_mut().enumerate().for_each(|(x, column)| *column = (x * to.0 / from.0) as u16);
            Way::Mean(columns, some((self.tile.1 * to.1 / from.1 + 2) * to.0, [0; 3])?)
        } else {
            Way::Near((0..to.0).map(|x| near(x, from.0, to.0) as u16).collect())
        };
        self.until = self.restart;
        Ok(())
    }

    fn tile(&mut self) -> Result<(), Wrong<S::Error>> {
        if self.restart > 0 {
            if self.until == 0 {
                self.bits.again()?;
                self.parts.iter_mut().for_each(|part| part.last = 0);
                self.until = self.restart;
            }
            self.until -= 1;
        }
        let size = self.block;
        for part in &mut self.parts {
            let steps = &self.steps[part.steps];
            let [Some(dc), ac] = [&self.tables[part.dc], &self.tables[part.ac]] else {
                return Err(Wrong::Damaged);
            };
            for index in 0..part.wide * part.high {
                let length = self.bits.value(dc)?;
                part.last = (part.last + self.bits.number(length.into())?).clamp(-32_768, 32_767);
                let light = whole(part.last << self.shift, steps[0]);
                let mut block = [0i32; 64];
                block[0] = light;
                let mut place = 1;
                while let Some(ac) = ac.as_ref().filter(|_| !self.progressive && place < 64) {
                    let value = self.bits.value(ac)?;
                    let (skip, length) = (usize::from(value >> 4), u32::from(value & 15));
                    if length == 0 && skip < 15 {
                        break;
                    }
                    place += skip;
                    let number = self.bits.number(length)?;
                    let at = usize::from(*ORDER.get(place).ok_or(Wrong::Damaged)?);
                    block[at] = whole(number, steps[at]);
                    place += 1;
                }
                let start = (index / part.wide * part.wide * size + index % part.wide) * size;
                if size == 1 {
                    part.points[start] = ((light + 4 >> 3) + 128).clamp(0, 255) as u8;
                } else {
                    points(&mut block, &mut part.points[start..], part.wide * size);
                }
            }
        }
        Ok(())
    }

    /// The three values at this place of the tile.
    fn at(&self, x: usize, y: usize) -> [u8; 3] {
        let mut out = [128; 3];
        for (out, part) in out.iter_mut().zip(&self.parts) {
            let wide = part.wide * self.block;
            let (x, y) = (x * wide / self.tile.0, y * part.high * self.block / self.tile.1);
            *out = part.points[y * wide + x];
        }
        out
    }

    /// The next part of the picture, that can be empty; nothing after the last.
    pub fn band(&mut self) -> Result<Option<Band>, Wrong<S::Error>> {
        if self.row == self.tiles.1 {
            return Ok(None);
        }
        let (from, to, first) = (self.from, self.to, self.done);
        let top = self.row * self.tile.1;
        let end = (top + self.tile.1).min(from.1);
        let until = if end == from.1 {
            to.1
        } else if matches!(self.way, Way::Mean(..)) {
            end * to.1 / from.1
        } else {
            (first..to.1).find(|y| near(*y, from.1, to.1) >= end).unwrap_or(to.1)
        };
        let mut out = some((until - first) * to.0, 0u16)?;
        let mut column = 0;
        let mut way = core::mem::replace(&mut self.way, Way::Near(Vec::new()));
        for tile in 0..self.tiles.0 {
            self.tile()?;
            let left = tile * self.tile.0;
            let right = (left + self.tile.0).min(from.0);
            match &mut way {
                Way::Near(columns) => {
                    while let Some(x) = columns.get(column).map(|x| usize::from(*x)).filter(|x| *x < right) {
                        for y in first..until {
                            let [light, cb, cr] = self.at(x - left, near(y, from.1, to.1) - top).map(i32::from);
                            out[(y - first) * to.0 + column] = color(light, cb, cr);
                        }
                        column += 1;
                    }
                }
                Way::Mean(columns, sums) => {
                    for y in top..end {
                        let row = (y * to.1 / from.1 - first) * to.0;
                        for x in left..right {
                            let sum = &mut sums[row + usize::from(columns[x])];
                            for (sum, value) in sum.iter_mut().zip(self.at(x - left, y - top)) {
                                *sum += u16::from(value);
                            }
                        }
                    }
                }
            }
        }
        if let Way::Mean(_, sums) = &mut way {
            for (place, (out, sum)) in out.iter_mut().zip(sums.iter()).enumerate() {
                let count = count(place % to.0, from.0, to.0) * count(first + place / to.0, from.1, to.1);
                let [light, cb, cr] = sum.map(|sum| i32::from(sum) / count.max(1) as i32);
                *out = color(light, cb, cr);
            }
            // The last row can get more from the next tiles.
            let count = out.len();
            sums.copy_within(count.., 0);
            let rest = sums.len() - count;
            sums[rest..].fill([0; 3]);
        }
        (self.way, self.done, self.row) = (way, until, self.row + 1);
        self.placed(first, out).map(Some)
    }

    /// Where these rows go, the way the camera was held.
    fn placed(&self, first: usize, points: Vec<u16>) -> Result<Band, Wrong<S::Error>> {
        let (wide, high) = self.to;
        let rows = points.len() / wide;
        let (across, down) = if self.turned > 4 { (high, wide) } else { (wide, high) };
        let (left, top) = ((self.room.0 - across as i32) / 2, (self.room.1 - down as i32) / 2);
        // In a row the other way, and from below.
        let mirrored = matches!(self.turned, 2 | 3 | 7 | 8);
        let below = matches!(self.turned, 3 | 4 | 6 | 7);
        let start = (if below { high - first - rows } else { first }) as i32;
        if self.turned == 1 {
            return Ok(Band { at: rect(left, top + start, wide as i32, rows as i32), points });
        }
        let mut turned = some(0, 0)?;
        turned.try_reserve_exact(points.len()).map_err(|_| Wrong::Memory)?;
        let place = |x: usize, y: usize| {
            let x = if mirrored { wide - 1 - x } else { x };
            let y = if below { rows - 1 - y } else { y };
            points[y * wide + x]
        };
        if self.turned < 5 {
            turned.extend((0..points.len()).map(|at| place(at % wide, at / wide)));
            return Ok(Band { at: rect(left, top + start, wide as i32, rows as i32), points: turned });
        }
        turned.extend((0..points.len()).map(|at| place(at / rows, at % rows)));
        Ok(Band { at: rect(left + start, top, rows as i32, wide as i32), points: turned })
    }

    /// How far the picture is, in percent.
    pub fn part(&self) -> u8 {
        (self.row * 100 / self.tiles.1.max(1)) as u8
    }
}
