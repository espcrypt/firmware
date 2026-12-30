//! The letters and signs: pictures made by glyphs/make.py. Those of a few
//! sizes are packed, because together they are large; the ones that most of a
//! page is made of are not, as unpacking them takes longer than drawing them.
//! Text is in Inter, which looks like the letters of the app. Secrets and codes
//! are in IBM Plex Mono: there every sign can be told from the others.

pub struct Font(&'static [u8]);

pub static TINY: Font = Font(include_bytes!("../glyphs/tiny.bin"));
pub static SMALL: Font = Font(include_bytes!("../glyphs/small.bin"));
pub static BODY: Font = Font(include_bytes!("../glyphs/body.bin"));
pub static TITLE: Font = Font(include_bytes!("../glyphs/title.bin"));
/// These two have letters that are all equally wide.
pub static MONO: Font = Font(include_bytes!("../glyphs/mono.bin"));
pub static LARGE: Font = Font(include_bytes!("../glyphs/large.bin"));
/// Digits on large keys.
pub static NUMBERS: Font = Font(include_bytes!("../glyphs/pad.bin"));
/// Only digits, a colon and a percent sign.
pub static DIGITS: Font = Font(include_bytes!("../glyphs/digits.bin"));
/// The icons and the mark of the app, and those that are used larger.
pub static ICONS: Font = Font(include_bytes!("../glyphs/icons.bin"));
pub static LARGE_ICONS: Font = Font(include_bytes!("../glyphs/large_icons.bin"));

/// How likely the answer to a question about a point is no, of 256. There are
/// `QUESTIONS` for each of what can be left of it and above it.
static ODDS: &[u8; 64 * QUESTIONS] = include_bytes!("../glyphs/odds.bin");
const QUESTIONS: usize = 17;
/// No glyph is wider than this.
const WIDEST: usize = 96;

const HEAD: usize = 4;
const ENTRY: usize = 10;
/// A letter may begin a little before its place.
const BEFORE: i32 = 2;

/// The part of a letter with something on it.
pub struct Glyph {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
    /// How far the next letter is.
    pub step: i32,
    /// Two points in a byte, and not packed.
    plain: bool,
    points: &'static [u8],
}

/// Unpacks points: an arithmetic decoder.
struct Unpacker {
    bytes: core::slice::Iter<'static, u8>,
    value: u32,
    wide: u32,
}

impl Unpacker {
    fn more(&mut self) {
        self.value = self.value << 8 | u32::from(self.bytes.next().copied().unwrap_or(0));
    }

    fn answer(&mut self, odds: u8) -> bool {
        let part = (self.wide >> 8) * u32::from(odds);
        let yes = self.value >= part;
        if yes {
            self.value -= part;
            self.wide -= part;
        } else {
            self.wide = part;
        }
        while self.wide < 1 << 24 {
            self.more();
            self.wide <<= 8;
        }
        yes
    }

    fn point(&mut self, odds: &[u8]) -> u8 {
        if !self.answer(odds[0]) {
            return 0;
        }
        if self.answer(odds[1]) {
            return 15;
        }
        let mut node = 1;
        while node < 16 {
            node = node * 2 | usize::from(self.answer(odds[1 + node]));
        }
        node as u8 & 15
    }
}

impl Glyph {
    /// Gives how much ink there is on the points of these lines, 1 to 15; not
    /// those without any.
    pub fn points(&self, lines: core::ops::Range<i32>, mut put: impl FnMut(i32, i32, u32)) {
        if self.plain {
            let bytes = (self.w as usize).div_ceil(2);
            for y in lines.start.max(0)..self.h.min(lines.end) {
                let row = self.points.get(y as usize * bytes..).unwrap_or_default();
                for (i, both) in row.iter().take(bytes).enumerate() {
                    for (x, ink) in [(2 * i, both >> 4), (2 * i + 1, both & 15)] {
                        if ink > 0 {
                            put(x as i32, y, ink.into());
                        }
                    }
                }
            }
            return;
        }
        let mut from = Unpacker { bytes: self.points.iter(), value: 0, wide: u32::MAX };
        (0..4).for_each(|_| from.more());
        let level = |ink: u8| match ink {
            0 => 0,
            1..8 => 1,
            8..15 => 2,
            _ => 3,
        };
        // How full the line above is, and now this one. One more at the end.
        let mut row = [0u8; WIDEST + 1];
        let wide = (self.w as usize).min(WIDEST);
        for y in 0..self.h.min(lines.end) {
            let mut left = 0;
            for x in 0..wide {
                let place = usize::from(left * 16 + row[x] * 4 + row[x + 1]);
                let ink = from.point(&ODDS[place * QUESTIONS..][..QUESTIONS]);
                left = level(ink);
                row[x] = left;
                if ink > 0 && y >= lines.start {
                    put(x as i32, y, ink.into());
                }
            }
        }
    }
}

impl Font {
    pub fn line(&self) -> i32 {
        i32::from(self.0[0])
    }

    pub fn width(&self, text: &str) -> i32 {
        text.chars().map(|letter| self.step(letter)).sum()
    }

    pub fn step(&self, letter: char) -> i32 {
        self.glyph(letter).map_or(0, |glyph| glyph.step)
    }

    /// How much of the start of a text fits in this width, in bytes.
    pub fn fit(&self, text: &str, wide: i32) -> usize {
        let mut left = wide;
        let end = text.char_indices().find(|(_, letter)| {
            left -= self.step(*letter);
            left < 0
        });
        end.map_or(text.len(), |(at, _)| at)
    }

    /// A letter this font does not have is shown as a question mark.
    pub fn glyph(&self, letter: char) -> Option<Glyph> {
        self.find(letter as u32).or_else(|| self.find(u32::from('?')))
    }

    fn find(&self, code: u32) -> Option<Glyph> {
        let data = self.0;
        let count = usize::from(u16::from_le_bytes([data[2], data[3]]));
        let (table, points) = data[HEAD..].split_at(count * ENTRY);
        let (entries, _) = table.as_chunks::<ENTRY>();
        let place = |entry: &[u8; ENTRY]| u32::from(u16::from_le_bytes([entry[0], entry[1]]));
        // Most of them are in their place, counted from the first.
        let near = code.wrapping_sub(place(entries.first()?)) as usize;
        let at = match entries.get(near).filter(|entry| place(entry) == code) {
            Some(at) => at,
            None => &entries[entries.binary_search_by_key(&code, place).ok()?],
        };
        let start = usize::from(u16::from_le_bytes([at[8], at[9]]));
        Some(Glyph {
            x: i32::from(at[2]) - BEFORE,
            y: at[3].into(),
            w: at[4].into(),
            h: at[5].into(),
            step: at[6].into(),
            plain: data[1] == 1,
            points: &points[start..],
        })
    }
}
