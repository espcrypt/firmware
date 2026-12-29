//! The letters and icons: pictures made by glyphs/make.py, IBM Plex Mono like
//! the app, 4 bits for a point.

pub struct Font(&'static [u8]);

pub static SMALL: Font = Font(include_bytes!("../glyphs/small.bin"));
pub static BODY: Font = Font(include_bytes!("../glyphs/body.bin"));
pub static TITLE: Font = Font(include_bytes!("../glyphs/title.bin"));
pub static LARGE: Font = Font(include_bytes!("../glyphs/large.bin"));
/// Only digits, a colon and a percent sign.
pub static DIGITS: Font = Font(include_bytes!("../glyphs/digits.bin"));
pub static ICONS: Font = Font(include_bytes!("../glyphs/icons.bin"));
/// The same icons, larger.
pub static BIG: Font = Font(include_bytes!("../glyphs/big.bin"));

const HEAD: usize = 4;
const ENTRY: usize = 8;

/// The part of a letter with something on it.
pub struct Glyph {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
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
    /// How far the next letter is: the same for all of them.
    pub fn step(&self) -> i32 {
        i32::from(self.0[0])
    }

    pub fn line(&self) -> i32 {
        i32::from(self.0[1])
    }

    pub fn width(&self, text: &str) -> i32 {
        text.chars().count() as i32 * self.step()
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
        let start = usize::from(u16::from_le_bytes([at[6], at[7]]));
        Some(Glyph {
            x: at[2].into(),
            y: at[3].into(),
            w: at[4].into(),
            h: at[5].into(),
            points: &points[start..],
        })
    }
}
