//! The letters and signs: pictures made by glyphs/make.py, 4 bits for a point.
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
/// Of the first page.
pub static HUGE_ICONS: Font = Font(include_bytes!("../glyphs/huge_icons.bin"));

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
    points: &'static [u8],
}

impl Glyph {
    /// How much ink there is on a point, 0 to 15.
    pub fn at(&self, x: i32, y: i32) -> u32 {
        let index = (y * ((self.w + 1) / 2) + x / 2) as usize;
        let two = self.points.get(index).copied().unwrap_or(0);
        u32::from(if x % 2 == 0 { two >> 4 } else { two & 15 })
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
        let at = &entries[entries.binary_search_by_key(&code, place).ok()?];
        let start = usize::from(u16::from_le_bytes([at[8], at[9]]));
        Some(Glyph {
            x: i32::from(at[2]) - BEFORE,
            y: at[3].into(),
            w: at[4].into(),
            h: at[5].into(),
            step: at[6].into(),
            points: &points[start..],
        })
    }
}
