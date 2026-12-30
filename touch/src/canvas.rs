//! What a page is drawn on, and the part of the screen that is made at once.
//! There is no memory for a whole picture: it is made in strips, each of them
//! complete before it goes to the screen, so nothing flickers.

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

    pub fn has(&self, x: i32, y: i32) -> bool {
        x >= self.x && x < self.right() && y >= self.y && y < self.bottom()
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

// Dark is the app, light is the website: the same colours by day.
tones! {
    BG 0x131318 0xf7f7fa
    SURFACE 0x1b1b22 0xffffff
    RAISED 0x26262f 0xececf2
    PRESSED 0x3a3a46 0xd6d6e0
    KEY 0x26262f 0xffffff
    FIELD 0x0f0f13 0xffffff
    LINE 0x2c2c34 0xe3e3ea
    RIM 0x3c3c45 0xc9c9d3
    INK 0xf4f4f7 0x18181d
    TEXT 0xd0d0d8 0x44444f
    MUTE 0x9696a3 0x666672
    FAINT 0x6b6b78 0x9696a3
    ACCENT 0xb4a0ff 0x6446d6
    ACCENT_HI 0xc6b7ff 0x5437c4
    SOFT 0x2d2a3e 0xe6e0fb
    ON_ACCENT 0x1c1336 0xffffff
    BAD 0xee6262 0xc43434
    BAD_SOFT 0x341f25 0xfbe4e4
    BAD_INK 0xff8a8a 0xc43434
    ON_BAD 0xffffff 0xffffff
}

impl Color {
    /// `part` of 15 of this colour over another one.
    pub fn over(self, under: Color, part: u32) -> Color {
        let mix = |shift: u32, mask: u32| {
            let (a, b) = (u32::from(self.0) >> shift & mask, u32::from(under.0) >> shift & mask);
            ((a * part + b * (15 - part) + 7) / 15) << shift
        };
        Color((mix(11, 31) | mix(5, 63) | mix(0, 31)) as u16)
    }
}

pub trait Canvas {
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

    fn blend(&mut self, x: i32, y: i32, color: Color, part: u32) {
        if part > 0 && x >= 0 && x < self.width {
            let point = &mut self.points[((y - self.top) * self.width + x) as usize];
            *point = if part >= 15 { color.0 } else { color.over(Color(*point), part).0 };
        }
    }

    fn glyph(&mut self, left: i32, top: i32, glyph: &Glyph, color: Color) {
        let first = (self.top - top).max(0);
        let last = (self.top + self.rows() - top).min(glyph.h);
        for y in first..last {
            for x in 0..glyph.w {
                self.blend(left + x, top + y, color, glyph.at(x, y));
            }
        }
    }
}

impl Canvas for Strip<'_> {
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
        if y >= self.top + self.rows() {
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
