//! The parts that pages are made of. A page is one function that lays out
//! what is on it; it runs for a strip of the picture as well as to find out
//! what is under a finger, so the two are always the same.

use alloc::string::String;

use crate::{
    board::{Battery, Charge, Language, Radio, Status},
    canvas::*,
    font::*,
    text::{Text, say},
};

/// What a touch does. The page that is open knows what its own mean.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Act {
    Back,
    Pick(u16),
    Less(u16),
    More(u16),
    Up,
    Down,
    Find,
    Add,
    Yes,
    Longer,
    No,
    /// Has to be held down.
    Hold,
    Key(char),
    Erase,
    Shift,
    Layer(Layer),
    Show,
    Pad,
    Turn,
    Enter,
}

/// Which signs are on the keys.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Layer {
    Letters,
    Signs,
    MoreSigns,
    Accents,
}

#[repr(u32)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Icon {
    Back = 0xE000,
    Lock,
    Key,
    Clock,
    File,
    Shield,
    Settings,
    Wifi,
    Bluetooth,
    Search,
    Plus,
    Up,
    Down,
    Check,
    Eye,
    Hidden,
    Erase,
    Shift,
    Trash,
    Edit,
    Power,
    Warning,
    Computer,
    Again,
    Chevron,
    Password,
    Keyboard,
    Pad,
    Language,
    Light,
    Storage,
    Person,
    Logo = 0xE100,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Look {
    Plain,
    Main,
    Danger,
}

/// The space at the sides, and between things.
pub const EDGE: i32 = 10;
pub const GAP: i32 = 8;
pub const HEAD: i32 = 40;
pub const ROW: i32 = 46;
pub const BUTTON: i32 = 46;
/// The room for `tools` next to a list.
pub const TOOLS: i32 = 54;
/// The width of the mark of the app.
const LOGO: i32 = 75;

pub struct View<'a> {
    canvas: Option<&'a mut dyn Canvas>,
    finger: (i32, i32),
    found: Option<Act>,
    pub pressed: Option<Act>,
    pub language: Language,
    pub w: i32,
    pub h: i32,
    /// Where the page ends, when there are buttons next to it.
    pub right: i32,
    /// How high the rows of a list are.
    pub row: i32,
}

impl<'a> View<'a> {
    pub fn draw(canvas: &'a mut dyn Canvas, size: (i32, i32), language: Language, pressed: Option<Act>) -> Self {
        Self { canvas: Some(canvas), finger: (0, 0), found: None, pressed, language, w: size.0, h: size.1, right: size.0, row: ROW }
    }

    /// To find what is under a finger.
    pub fn search(finger: (i32, i32), size: (i32, i32), language: Language) -> Self {
        Self { canvas: None, finger, found: None, pressed: None, language, w: size.0, h: size.1, right: size.0, row: ROW }
    }

    pub fn found(&self) -> Option<Act> {
        self.found
    }

    /// The picture is on its side.
    pub fn wide(&self) -> bool {
        self.w > self.h
    }

    /// Leaves room for buttons next to the page, where there is none under it.
    pub fn beside(&mut self, wide: i32) {
        if self.wide() {
            self.right = self.w - wide;
        }
    }

    pub fn say(&self, text: Text) -> &'static str {
        say(self.language, text)
    }

    pub fn fill(&mut self, at: Rect, color: Color) {
        if let Some(canvas) = &mut self.canvas {
            canvas.fill(at, color);
        }
    }

    pub fn round(&mut self, at: Rect, radius: i32, color: Color) {
        if let Some(canvas) = &mut self.canvas {
            canvas.round(at, radius, color);
        }
    }

    pub fn text(&mut self, x: i32, y: i32, font: &Font, color: Color, text: &str) {
        if let Some(canvas) = &mut self.canvas {
            canvas.text(x, y, font, color, text);
        }
    }

    pub fn icon(&mut self, x: i32, y: i32, icon: Icon, color: Color) {
        if let Some(letter) = char::from_u32(icon as u32) {
            self.text(x, y, &ICONS, color, letter.encode_utf8(&mut [0; 4]));
        }
    }

    pub fn logo(&mut self, y: i32) {
        self.icon((self.w - LOGO) / 2, y, Icon::Logo, ACCENT);
    }

    /// A line of text that is cut off when it is too long.
    pub fn line(&mut self, at: Rect, font: &Font, color: Color, text: &str) {
        let y = at.y + (at.h - font.line()) / 2;
        let most = (at.w / font.step()).max(1) as usize;
        if text.chars().count() <= most {
            return self.text(at.x, y, font, color, text);
        }
        let end = text.char_indices().nth(most - 1).map_or(text.len(), |(i, _)| i);
        self.text(at.x, y, font, color, &text[..end]);
        self.text(at.x + (most as i32 - 1) * font.step(), y, font, color, "…");
    }

    /// In the middle, in a smaller letter when it does not fit.
    pub fn middle(&mut self, at: Rect, font: &Font, color: Color, text: &str) {
        let font = if font.width(text) > at.w { &SMALL } else { font };
        let wide = font.width(text).min(at.w);
        self.line(rect(at.x + (at.w - wide) / 2, at.y, wide, at.h), font, color, text);
    }

    /// Text over more lines, broken between words. Gives where it ends.
    pub fn block(&mut self, x: i32, mut y: i32, w: i32, font: &Font, color: Color, text: &str) -> i32 {
        for line in lines(text, (w / font.step()).max(1) as usize) {
            self.text(x, y, font, color, line);
            y += font.line();
        }
        y
    }

    /// The same, every line in the middle.
    pub fn center(&mut self, y: i32, font: &Font, color: Color, text: &str) -> i32 {
        let (left, w) = (EDGE, self.right - 2 * EDGE);
        let mut y = y;
        for line in lines(text, (w / font.step()).max(1) as usize) {
            self.text(left + (w - font.width(line)) / 2, y, font, color, line);
            y += font.line();
        }
        y
    }

    /// Makes a place react to a finger, and says if it is held down there.
    pub fn touch(&mut self, at: Rect, act: Act) -> bool {
        if self.canvas.is_none() && at.has(self.finger.0, self.finger.1) {
            self.found = Some(act);
        }
        self.pressed == Some(act)
    }

    pub fn button(&mut self, at: Rect, act: Act, look: Look, text: Text) {
        let down = self.touch(at, act);
        let (under, ink) = match look {
            Look::Plain if down => (PRESSED, INK),
            Look::Plain => (CARD, INK),
            Look::Main if down => (ACCENT_HI, ON_ACCENT),
            Look::Main => (ACCENT, ON_ACCENT),
            Look::Danger if down => (BAD_HI, ON_ACCENT),
            Look::Danger => (BAD, ON_ACCENT),
        };
        self.round(at, 8, under);
        self.middle(at.smaller(4), &BODY, ink, self.say(text));
    }

    pub fn icon_button(&mut self, at: Rect, act: Act, icon: Icon, color: Color) {
        let down = self.touch(at, act);
        self.round(at, 8, if down { PRESSED } else { CARD });
        self.icon(at.x + (at.w - 22) / 2, at.y + (at.h - 22) / 2, icon, color);
    }

    /// A button that fills up while it is held down; `part` of 100.
    pub fn hold_button(&mut self, at: Rect, part: u8, text: Text) {
        self.touch(at, Act::Hold);
        self.round(at, 8, CARD);
        if part > 0 {
            self.round(rect(at.x, at.y, (at.w * i32::from(part) / 100).max(16), at.h), 8, BAD);
        }
        self.middle(at.smaller(4), &BODY, if part > 0 { INK } else { BAD_HI }, self.say(text));
    }

    pub fn bar(&mut self, at: Rect, part: u8, color: Color) {
        self.round(at, at.h / 2, CARD);
        if part > 0 {
            let wide = (at.w * i32::from(part.min(100)) / 100).max(at.h);
            self.round(rect(at.x, at.y, wide, at.h), at.h / 2, color);
        }
    }

    /// The top of a page: the way back and what the page is.
    pub fn head(&mut self, title: &str, battery: Option<Battery>) {
        let right = if battery.is_some() { 36 } else { EDGE };
        self.title(title, right);
        if let Some(battery) = battery {
            self.battery(self.w - 32, 15, battery);
        }
    }

    /// The same, with `right` points left for something else.
    pub fn title(&mut self, title: &str, right: i32) {
        let back = rect(0, 0, 44, HEAD);
        let down = self.touch(back, Act::Back);
        self.fill(rect(0, HEAD - 1, self.w, 1), LINE);
        self.icon(10, 9, Icon::Back, if down { ACCENT } else { TEXT });
        let w = self.w - 42 - right;
        let font = if TITLE.width(title) <= w { &TITLE } else { &SMALL };
        self.line(rect(42, 0, w, HEAD), font, INK, title);
    }

    pub fn battery(&mut self, x: i32, y: i32, battery: Battery) {
        let color = match battery.charge {
            Charge::Fine => TEXT,
            Charge::Low => WARN,
            Charge::Empty => BAD,
        };
        self.round(rect(x, y, 21, 11), 3, color);
        self.fill(rect(x + 21, y + 3, 2, 5), color);
        self.fill(rect(x + 2, y + 2, 17, 7), BG);
        let wide = (i32::from(battery.percent.min(100)) * 15 + 99) / 100;
        self.fill(rect(x + 3, y + 3, wide, 5), color);
    }

    /// The line at the top of the first page and of the lock: battery and
    /// wireless.
    pub fn state(&mut self, status: &Status) {
        let mut x = self.w - EDGE;
        if let Some(battery) = status.battery {
            let mut text = String::new();
            let _ = core::fmt::write(&mut text, format_args!("{}%", battery.percent));
            x -= SMALL.width(&text);
            self.text(x, 12, &SMALL, MUTE, &text);
            x -= 28;
            self.battery(x, 15, battery);
        }
        let icon = match status.radio {
            Radio::Off => return,
            Radio::Wifi => Icon::Wifi,
            Radio::Bluetooth => Icon::Bluetooth,
        };
        self.icon(x - 30, 9, icon, if status.linked { ACCENT } else { MUTE });
    }

    /// One of a list of things to choose from.
    pub fn row(&mut self, y: i32, act: Act, icon: Option<Icon>, title: &str, detail: &str) {
        let (at, high) = (rect(0, y, self.right, self.row), self.row);
        if self.touch(at, act) {
            self.fill(at, CARD);
        }
        let mut x = EDGE;
        if let Some(icon) = icon {
            self.icon(x, y + (high - 22) / 2, icon, ACCENT);
            x += 32;
        }
        let w = self.right - x - 26;
        if detail.is_empty() {
            self.line(rect(x, y, w, high), &BODY, INK, title);
        } else {
            self.line(rect(x, y + high / 2 - 18, w, 19), &BODY, INK, title);
            self.line(rect(x, y + high / 2 + 1, w, 16), &SMALL, MUTE, detail);
        }
        self.icon(self.right - 24, y + (high - 22) / 2, Icon::Chevron, MUTE);
        self.fill(rect(EDGE, y + high - 1, self.right - 2 * EDGE, 1), LINE);
    }

    /// One of a few choices, with a mark on the one that is taken.
    pub fn choice(&mut self, y: i32, act: Act, title: &str, detail: &str, chosen: bool) {
        let (at, high) = (rect(0, y, self.right, self.row), self.row);
        if self.touch(at, act) {
            self.fill(at, CARD);
        }
        let w = self.right - EDGE - 40;
        if detail.is_empty() {
            self.line(rect(EDGE, y, w, high), &BODY, INK, title);
        } else {
            self.line(rect(EDGE, y + high / 2 - 18, w, 19), &BODY, INK, title);
            self.line(rect(EDGE, y + high / 2 + 1, w, 16), &SMALL, MUTE, detail);
        }
        if chosen {
            self.icon(self.right - 32, y + (high - 22) / 2, Icon::Check, ACCENT);
        }
        self.fill(rect(EDGE, y + high - 1, self.right - 2 * EDGE, 1), LINE);
    }

    /// A value between a minus and a plus. `place` gives where it starts and
    /// how wide it is.
    pub fn steps(&mut self, place: (i32, i32, i32), which: u16, title: Text, value: &str) {
        let (left, y, w) = place;
        self.line(rect(left, y, w, 18), &SMALL, MUTE, self.say(title));
        let y = y + 19;
        let button = if w < 200 { 40 } else { 56 };
        for (x, act, sign) in [(left, Act::Less(which), "–"), (left + w - button, Act::More(which), "+")] {
            let at = rect(x, y, button, 38);
            let down = self.touch(at, act);
            self.round(at, 8, if down { PRESSED } else { CARD });
            self.middle(at, &LARGE, INK, sign);
        }
        self.middle(rect(left + button + 2, y, w - 2 * button - 4, 38), &BODY, INK, value);
    }

    /// The buttons under a list, or next to it. Each has its place, also when
    /// it does nothing.
    pub fn tools(&mut self, buttons: &[Option<(Act, Icon)>]) {
        let count = buttons.len() as i32;
        if self.wide() {
            let high = (self.h - HEAD - 2) / 4;
            for (i, button) in buttons.iter().enumerate() {
                if let Some((act, icon)) = button {
                    let y = self.h - (count - i as i32) * high;
                    self.icon_button(rect(self.w - TOOLS + 2, y, TOOLS - 6, high - 4), *act, *icon, INK);
                }
            }
            return;
        }
        let wide = (self.w - 2 * EDGE - (count - 1) * GAP) / count;
        for (i, button) in buttons.iter().enumerate() {
            if let Some((act, icon)) = button {
                let at = rect(EDGE + i as i32 * (wide + GAP), self.h - 44, wide, 40);
                self.icon_button(at, *act, *icon, INK);
            }
        }
    }
}

/// Breaks text between words, or inside a word that is longer than a line.
pub fn lines(text: &str, most: usize) -> impl Iterator<Item = &str> {
    let mut rest = Some(text);
    core::iter::from_fn(move || {
        let text = rest?;
        let mut space = None;
        for (count, (at, letter)) in text.char_indices().enumerate() {
            if letter == '\n' {
                rest = Some(&text[at + 1..]);
                return Some(&text[..at]);
            }
            if count == most {
                let end = if letter == ' ' { at } else { space.unwrap_or(at) };
                rest = Some(text[end..].trim_start_matches(' '));
                return Some(&text[..end]);
            }
            if letter == ' ' {
                space = Some(at);
            }
        }
        rest = None;
        Some(text)
    })
}
