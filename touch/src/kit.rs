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
    /// Starts to choose more things at once, and what to do with them.
    Choose,
    Copy,
    Move,
    Delete,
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
    Language,
    Light,
    Chip,
    Finger,
    Vault,
    Open,
    Extension,
    Action,
    Card,
    Folder,
    Copy,
    Move,
    Cancel,
    Choose,
    Keep,
    Logo = 0xE100,
}

impl Icon {
    /// Things of one group have one colour.
    pub fn color(self) -> Color {
        match self {
            Icon::Clock | Icon::Language | Icon::Wifi | Icon::Bluetooth | Icon::Computer => BLUE,
            Icon::Key | Icon::Shield | Icon::Light | Icon::Folder => AMBER,
            Icon::Finger | Icon::Open | Icon::Power => GOOD,
            Icon::Vault | Icon::Extension => PINK,
            Icon::Trash | Icon::Warning => BAD_HI,
            _ => ACCENT,
        }
    }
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
const ICON: i32 = 24;
const BIG_ICON: i32 = 36;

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

    pub fn big_icon(&mut self, x: i32, y: i32, icon: Icon, color: Color) {
        if let Some(letter) = char::from_u32(icon as u32) {
            self.text(x, y, &BIG, color, letter.encode_utf8(&mut [0; 4]));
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
        self.icon(at.x + (at.w - ICON) / 2, at.y + (at.h - ICON) / 2, icon, color);
    }

    /// The same with its text next to the icon.
    pub fn wide_button(&mut self, at: Rect, act: Act, icon: Icon, text: Text) {
        let down = self.touch(at, act);
        self.round(at, 8, if down { PRESSED } else { CARD });
        let text = self.say(text);
        let x = at.x + (at.w - ICON - 8 - BODY.width(text)) / 2;
        self.icon(x, at.y + (at.h - ICON) / 2, icon, TEXT);
        self.text(x + ICON + 8, at.y + (at.h - BODY.line()) / 2, &BODY, INK, text);
    }

    /// Things to do, or groups to open, side by side in `at`.
    pub fn tiles(&mut self, at: Rect, across: i32, tiles: &[(Act, Icon, Text)]) {
        let down = (tiles.len() as i32 + across - 1) / across;
        let wide = (at.w - (across - 1) * GAP) / across;
        let high = ((at.h - (down - 1) * GAP) / down).min(92);
        for (i, (act, icon, text)) in tiles.iter().enumerate() {
            let (column, row) = (i as i32 % across, i as i32 / across);
            let place = rect(at.x + column * (wide + GAP), at.y + row * (high + GAP), wide, high);
            let down = self.touch(place, *act);
            let color = icon.color();
            self.round(place, 12, if down { PRESSED } else { CARD });
            let top = place.y + (high - BIG_ICON - 20) / 2;
            self.big_icon(place.x + (wide - BIG_ICON) / 2, top, *icon, color);
            self.middle(rect(place.x + 1, top + BIG_ICON + 1, wide - 2, 20), &BODY, INK, self.say(*text));
        }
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
        let right = if battery.is_some() { 38 } else { EDGE };
        self.title(title, right);
        if let Some(battery) = battery {
            self.battery(self.w - 34, 15, battery);
        }
    }

    /// The same, with `right` points left for something else.
    pub fn title(&mut self, title: &str, right: i32) {
        let back = rect(0, 0, 44, HEAD);
        let down = self.touch(back, Act::Back);
        self.fill(rect(0, HEAD - 1, self.w, 1), LINE);
        self.icon(10, 8, Icon::Back, if down { ACCENT } else { TEXT });
        let w = self.w - 42 - right;
        let font = if TITLE.width(title) <= w { &TITLE } else { &SMALL };
        self.line(rect(42, 0, w, HEAD), font, INK, title);
    }

    pub fn battery(&mut self, x: i32, y: i32, battery: Battery) {
        let color = match battery.charge {
            _ if battery.cable => GOOD,
            Charge::Fine => TEXT,
            Charge::Low => WARN,
            Charge::Empty => BAD,
        };
        self.round(rect(x, y, 21, 11), 3, color);
        self.fill(rect(x + 21, y + 3, 2, 5), color);
        self.fill(rect(x + 2, y + 2, 17, 7), BG);
        let wide = (i32::from(battery.percent.min(100)) * 15 + 99) / 100;
        self.fill(rect(x + 3, y + 3, wide, 5), color);
        if battery.cable {
            // A flash of lightning, with an edge around it.
            const FLASH: [(i32, i32); 11] =
                [(7, 2), (6, 3), (5, 3), (4, 3), (3, 7), (3, 7), (5, 3), (4, 3), (4, 2), (3, 2), (3, 1)];
            for (edge, color) in [(1, BG), (0, INK)] {
                for (row, (from, wide)) in FLASH.iter().enumerate() {
                    self.fill(rect(x + 4 + from - edge, y + row as i32, wide + 2 * edge, 1), color);
                }
            }
        }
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
        self.icon(x - 30, 8, icon, if status.linked { ACCENT } else { MUTE });
    }

    /// One of a list of things to choose from.
    pub fn row(&mut self, y: i32, act: Act, icon: Icon, title: &str, detail: &str) {
        self.marked_row(y, act, icon, (title, detail), None);
    }

    /// The same, with a mark when more of them can be chosen.
    pub fn marked_row(&mut self, y: i32, act: Act, icon: Icon, text: (&str, &str), chosen: Option<bool>) {
        let (at, high) = (rect(0, y, self.right, self.row), self.row);
        let down = self.touch(at, act);
        if down {
            self.fill(at, CARD);
        }
        let badge = rect(EDGE - 2, y + (high - 36) / 2, 34, 34);
        self.round(badge, 9, icon.color().over(BG, 2));
        self.icon(badge.x + 5, badge.y + 5, icon, icon.color());
        let (title, detail) = text;
        let x = EDGE + 42;
        let w = self.right - x - 28;
        if detail.is_empty() {
            self.line(rect(x, y, w, high), &BODY, INK, title);
        } else {
            self.line(rect(x, y + high / 2 - 18, w, 19), &BODY, INK, title);
            self.line(rect(x, y + high / 2 + 1, w, 16), &SMALL, MUTE, detail);
        }
        match chosen {
            None => self.icon(self.right - 26, y + (high - ICON) / 2, Icon::Chevron, MUTE),
            Some(on) => {
                let mark = rect(self.right - 28, y + (high - 22) / 2, 22, 22);
                self.round(mark, 6, if on { ACCENT } else { MUTE });
                if on {
                    self.icon(mark.x - 1, mark.y - 1, Icon::Check, ON_ACCENT);
                } else {
                    self.round(mark.smaller(2), 5, if down { CARD } else { BG });
                }
            }
        }
        self.fill(rect(x, y + high - 1, self.right - x - EDGE, 1), LINE);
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
            self.icon(self.right - 34, y + (high - ICON) / 2, Icon::Check, ACCENT);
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
            let high = (self.h - HEAD - 2) / count.max(4);
            for (i, button) in buttons.iter().enumerate() {
                if let Some((act, icon)) = button {
                    let y = self.h - (count - i as i32) * high;
                    self.icon_button(rect(self.w - TOOLS + 2, y, TOOLS - 6, high - 4), *act, *icon, tint(*icon));
                }
            }
            return;
        }
        let wide = (self.w - 2 * EDGE - (count - 1) * GAP) / count;
        for (i, button) in buttons.iter().enumerate() {
            if let Some((act, icon)) = button {
                let at = rect(EDGE + i as i32 * (wide + GAP), self.h - 44, wide, 40);
                self.icon_button(at, *act, *icon, tint(*icon));
            }
        }
    }
}

fn tint(icon: Icon) -> Color {
    if icon == Icon::Trash { icon.color() } else { INK }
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
