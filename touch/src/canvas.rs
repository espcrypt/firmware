//! What a page is drawn on, and the part of the screen that is made at once.
//! There is no memory for a whole picture: it is made in strips, each of them
//! complete before it goes to the screen, so nothing flickers.

use core::ops::Range;

use crate::font::{Font, Glyph};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

pub const fn rect(x: i32, y: i32, w: i32, h: i32) -> Rect {
    Rect { x, y, w, h }
}

impl Rect {
    pub fn right(&self) -> i32 {
        self.x + self.w
    }

    pub fn bottom(&self) -> i32 {
        self.y + self.h
    }

    /// How far a point is outside, 0 when it is inside.
    pub fn away(&self, x: i32, y: i32) -> i32 {
        let across = (self.x - x).max(x - self.right() + 1).max(0);
        let down = (self.y - y).max(y - self.bottom() + 1).max(0);
        across.max(down)
    }

    pub fn smaller(&self, by: i32) -> Rect {
        rect(self.x + by, self.y + by, self.w - 2 * by, self.h - 2 * by)
    }
}

/// 5 bits of red, 6 of green and 5 of blue, as the screen takes them.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Color(pub u16);

pub const fn rgb(c: u32) -> Color {
    Color((c >> 8 & 0xf800 | c >> 5 & 0x07e0 | c >> 3 & 0x001f) as u16)
}

/// A colour by what it is for. What it looks like depends on whether the
/// screen is dark or light.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tone {
    Known(u8),
    Own(Color),
}

impl Tone {
    pub fn color(self, light: bool) -> Color {
        match self {
            Tone::Known(i) => TONES[usize::from(i)][usize::from(light)],
            Tone::Own(color) => color,
        }
    }
}

macro_rules! tones {
    ($($name:ident $dark:literal $light:literal)*) => {
        #[allow(non_camel_case_types, clippy::upper_case_acronyms)]
        enum Which { $($name),* }
        $(pub const $name: Tone = Tone::Known(Which::$name as u8);)*
        const TONES: &[[Color; 2]] = &[$([rgb($dark), rgb($light)]),*];
    };
}

// Dark is the app, light is the website: the same colours by day, only softer,
// because pure white glares on this screen. A grey ends in 7 or f there: the
// screen has a bit more of green, and others get a pink shine.
tones! {
    BG 0x131318 0xefefef
    SURFACE 0x1b1b22 0xf7f7f7
    RAISED 0x26262f 0xdfdfe7
    PRESSED 0x3a3a46 0xcfcfd7
    KEY 0x26262f 0xf7f7f7
    FIELD 0x0f0f13 0xf7f7f7
    LINE 0x2c2c34 0xd7d7df
    RIM 0x3c3c45 0xbfbfc7
    INK 0xf4f4f7 0x18181d
    TEXT 0xd0d0d8 0x44444f
    MUTE 0x9696a3 0x5e5e6a
    FAINT 0x6b6b78 0x8a8a97
    ACCENT 0xb4a0ff 0x6446d6
    ACCENT_HI 0xc6b7ff 0x5437c4
    SOFT 0x2d2a3e 0xddd6f6
    ON_ACCENT 0x1c1336 0xffffff
    BAD 0xee6262 0xb82f2f
    BAD_SOFT 0x341f25 0xf5d9d9
    BAD_INK 0xff8a8a 0xb02c2c
    ON_BAD 0xffffff 0xffffff
}

impl Color {
    /// `part` of 15 of this colour over another one.
    #[inline(always)]
    pub fn over(self, under: Color, part: u32) -> Color {
        let mix = |shift: u32, mask: u32| {
            let (a, b) = (u32::from(self.0) >> shift & mask, u32::from(under.0) >> shift & mask);
            ((a * part + b * (15 - part) + 7) / 15) << shift
        };
        Color((mix(11, 31) | mix(5, 63) | mix(0, 31)) as u16)
    }
}

pub trait Canvas {
    /// The lines that it takes: what is on others does not have to be drawn.
    fn lines(&self) -> Range<i32> {
        i32::MIN..i32::MAX
    }
    fn fill(&mut self, at: Rect, color: Color);
    /// A rectangle with round corners.
    fn round(&mut self, at: Rect, radius: i32, color: Color);
    /// One line of text; x and y are its upper left corner.
    fn text(&mut self, x: i32, y: i32, font: &Font, color: Color, text: &str);
}

/// A number of rows of the screen, over its whole width.
pub struct Strip<'a> {
    pub top: i32,
    pub width: i32,
    pub points: &'a mut [u16],
}

impl Strip<'_> {
    fn rows(&self) -> i32 {
        self.points.len() as i32 / self.width
    }

    #[inline(always)]
    fn blend(&mut self, x: i32, y: i32, color: Color, part: u32) {
        if part > 0 && x >= 0 && x < self.width {
            let point = &mut self.points[((y - self.top) * self.width + x) as usize];
            *point = if part >= 15 { color.0 } else { color.over(Color(*point), part).0 };
        }
    }

    fn glyph(&mut self, left: i32, top: i32, glyph: &Glyph, color: Color) {
        let lines = self.top - top..self.top + self.rows() - top;
        if lines.end > 0 && lines.start < glyph.h {
            glyph.points(lines, |x, y, ink| self.blend(left + x, top + y, color, ink));
        }
    }
}

impl Canvas for Strip<'_> {
    fn lines(&self) -> Range<i32> {
        self.top..self.top + self.rows()
    }

    fn fill(&mut self, at: Rect, color: Color) {
        let (left, right) = (at.x.max(0), at.right().min(self.width));
        if left >= right {
            return;
        }
        for y in at.y.max(self.top)..at.bottom().min(self.top + self.rows()) {
            let row = ((y - self.top) * self.width) as usize;
            self.points[row + left as usize..row + right as usize].fill(color.0);
        }
    }

    fn round(&mut self, at: Rect, radius: i32, color: Color) {
        let radius = radius.min(at.w / 2).min(at.h / 2);
        self.fill(rect(at.x, at.y + radius, at.w, at.h - 2 * radius), color);
        for row in 0..radius {
            for y in [at.y + row, at.bottom() - 1 - row] {
                if y < self.top || y >= self.top + self.rows() {
                    continue;
                }
                self.fill(rect(at.x + radius, y, at.w - 2 * radius, 1), color);
                // How far the middle of a point is from the middle of the
                // corner, in 16ths.
                let up = (radius - row) * 16 - 8;
                for column in 0..radius {
                    let side = (radius - column) * 16 - 8;
                    let far = ((up * up + side * side) as u32).isqrt() as i32;
                    let part = (radius * 16 + 8 - far).clamp(0, 15) as u32;
                    self.blend(at.x + column, y, color, part);
                    self.blend(at.right() - 1 - column, y, color, part);
                }
            }
        }
    }

    fn text(&mut self, x: i32, y: i32, font: &Font, color: Color, text: &str) {
        // An icon can be higher than a line of its font.
        let above = text.len() > 4 && y + font.line() <= self.top;
        if above || y >= self.top + self.rows() {
            return;
        }
        let mut left = x;
        for letter in text.chars() {
            if let Some(glyph) = font.glyph(letter) {
                self.glyph(left + glyph.x, y + glyph.y, &glyph, color);
                left += glyph.step;
            }
        }
    }
}

/// Draws nothing: it makes a sum of what would be on every strip, to know
/// which of them have to be made again. That is a lot faster than making them.
pub struct Sums<'a> {
    pub lines: i32,
    pub width: i32,
    pub sums: &'a mut [u32],
}

impl Sums<'_> {
    fn add(&mut self, y: i32, h: i32, parts: impl Iterator<Item = u32> + Clone) {
        let (first, last) = (y.max(0) / self.lines, (y + h - 1) / self.lines);
        if h <= 0 || y + h <= 0 {
            return;
        }
        for sum in self.sums.iter_mut().take(last as usize + 1).skip(first as usize) {
            *sum = parts.clone().fold(*sum, |sum, part| (sum.rotate_left(5) ^ part).wrapping_mul(0x9e37_79b1));
        }
    }

    fn shape(&mut self, at: Rect, more: u32) {
        if at.w > 0 && at.x < self.width && at.right() > 0 {
            let parts = [at.x as u32, at.y as u32, at.w as u32, at.h as u32, more];
            self.add(at.y, at.h, parts.into_iter());
        }
    }
}

impl Canvas for Sums<'_> {
    fn fill(&mut self, at: Rect, color: Color) {
        self.shape(at, color.0.into());
    }

    fn round(&mut self, at: Rect, radius: i32, color: Color) {
        self.shape(at, u32::from(color.0) | (radius as u32 + 1) << 16);
    }

    fn text(&mut self, x: i32, y: i32, font: &Font, color: Color, text: &str) {
        let start = [x as u32, y as u32, core::ptr::from_ref(font) as usize as u32, color.0.into()];
        // An icon can be higher than a line of its font.
        let icon = text.chars().next().filter(|_| text.len() <= 4).and_then(|letter| font.glyph(letter));
        let high = icon.map_or(0, |icon| icon.y + icon.h).max(font.line());
        self.add(y, high, start.into_iter().chain(text.bytes().map(u32::from)));
    }
}
