//! The parts that pages are made of, in the look of the app: rows on cards,
//! the same buttons, colours and icons. A page is one function that lays out
//! what is on it; it runs for a strip of the picture as well as to find out
//! what is under a finger, so the two are always the same.

use alloc::string::String;
use core::ops::Range;

use crate::{
    board::{Battery, Charge, Language, Lock, Radio, Status},
    canvas::*,
    font::*,
    text::{Text, say},
};

/// What a touch does. The page that is open knows what its own mean.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Act {
    /// It only tells something.
    Nothing,
    Back,
    /// What stands on it.
    Say(Text),
    Pick(u16),
    Less(u16),
    More(u16),
    Up,
    Down,
    Yes,
    Longer,
    No,
    /// Has to be held down.
    Hold,
    Key(char),
    /// A key with more signs: tapping it again gives the next one.
    Tap(u8),
    /// The sign of such a key is right, and the same key begins again.
    Next,
    Erase,
    Shift,
    Layer(Layer),
    Show,
    Enter,
}

/// Which signs are on the keys.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Layer {
    Letters,
    /// Only on the keys of a telephone.
    Digits,
    Signs,
    MoreSigns,
    Accents,
}

/// In the order of glyphs/make.py.
#[repr(u32)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Icon {
    Erase = 0xE000,
    Shift,
    Down,
    More,
    Chevron,
    Back,
    Sliders,
    Lock,
    Unlock,
    Clock,
    Code,
    Terminal,
    Machine,
    Key,
    Chip,
    Shield,
    Sync,
    Wifi,
    Bluetooth,
    List,
    Copy,
    Check,
    Cross,
    Plus,
    Trash,
    Edit,
    Download,
    Upload,
    Up,
    Folder,
    File,
    EyeOff,
    Eye,
    Power,
    Bolt,
    Warning,
    Info,
    Password,
    Disk,
    Server,
    Search,
    Card,
    WifiOff,
    Logo = 0xE100,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Look {
    Plain,
    Main,
    Danger,
    /// All red: the button that turns the board off.
    Off,
}

/// The space at the sides, and between things.
pub const EDGE: i32 = 8;
pub const GAP: i32 = 6;
/// The room inside a card.
pub const PAD: i32 = 10;
pub const HEAD: i32 = 42;
pub const BUTTON: i32 = 44;
/// The strip above the first page.
pub const TOP: i32 = 28;

/// A square button under a list.
pub const TOOL: i32 = 38;

/// So many rows of a list are on the screen.
pub const fn fit(wide: bool) -> usize {
    if wide { 4 } else { 5 }
}


/// What is on a row of a list.
#[derive(Clone, Copy, Default)]
pub struct Row<'t> {
    pub icon: Option<Icon>,
    /// The icon is of something that is off or closed.
    pub dim: bool,
    pub title: &'t str,
    pub detail: &'t str,
    /// At the end, such as the value of a setting.
    pub value: &'t str,
    /// Under that value.
    pub below: &'t str,
    /// That value stands out.
    pub lit: bool,
    /// Whether it is chosen, where more of them can be.
    pub mark: Option<bool>,
    /// It opens a page.
    pub next: bool,
    /// It takes something away.
    pub danger: bool,
}

/// So far beside a button is still on it.
const REACH: i32 = 16;

pub struct View<'a> {
    canvas: Option<&'a mut dyn Canvas>,
    /// The lines that are drawn now, none while it looks for a finger. A page
    /// is laid out for every strip, and most of that is measuring text.
    lines: Range<i32>,
    finger: (i32, i32),
    found: Option<Act>,
    /// How far the finger is from that, and whether it is a row of a list.
    away: i32,
    on_row: bool,
    pub pressed: Option<Act>,
    pub language: Language,
    light: bool,
    pub w: i32,
    pub h: i32,
    /// Where the rows of the list begin, and how high they are.
    first: i32,
    high: i32,
    /// Nobody waits long enough yet to say so.
    pub soon: bool,
}

impl<'a> View<'a> {
    pub fn draw(
        canvas: &'a mut dyn Canvas,
        size: (i32, i32),
        language: Language,
        light: bool,
        pressed: Option<Act>,
    ) -> Self {
        Self { lines: canvas.lines(), canvas: Some(canvas), light, pressed, ..View::search((0, 0), size, language) }
    }

    /// To find what is under a finger.
    pub fn search(finger: (i32, i32), (w, h): (i32, i32), language: Language) -> Self {
        Self { canvas: None, lines: 0..0, finger, found: None, away: REACH, on_row: false, pressed: None, language, light: false, w, h, first: HEAD, high: if w > h { 38 } else { 46 }, soon: false }
    }

    pub fn found(&self) -> Option<Act> {
        self.found
    }

    /// Whether something of this place is drawn now. Letters can be a little
    /// higher than their place.
    pub fn sees(&self, at: Rect) -> bool {
        const MORE: i32 = 8;
        at.y - MORE < self.lines.end && at.bottom() + MORE > self.lines.start
    }

    pub fn on_row(&self) -> bool {
        self.on_row
    }

    /// The picture is on its side.
    pub fn wide(&self) -> bool {
        self.w > self.h
    }

    pub fn fit(&self) -> usize {
        fit(self.wide())
    }

    /// How high the rows of a list are.
    pub fn row_high(&self) -> i32 {
        self.high
    }

    /// The same as `list`, right under the state at the top of the first page.
    pub fn list_at_top(&mut self, rows: usize) {
        self.high = 41;
        self.list(TOP, rows);
    }

    pub fn say(&self, text: Text) -> &'static str {
        say(self.language, text)
    }

    pub fn fill(&mut self, at: Rect, tone: Tone) {
        if let Some(canvas) = &mut self.canvas {
            canvas.fill(at, tone.color(self.light));
        }
    }

    pub fn round(&mut self, at: Rect, radius: i32, tone: Tone) {
        if let Some(canvas) = &mut self.canvas {
            canvas.round(at, radius, tone.color(self.light));
        }
    }

    /// `part` of 15 of a tone over another one.
    pub fn mixed(&self, tone: Tone, under: Tone, part: u32) -> Tone {
        Tone::Own(tone.color(self.light).over(under.color(self.light), part))
    }

    /// With a thin line around it.
    pub fn edged(&mut self, at: Rect, radius: i32, tone: Tone, edge: Tone) {
        self.round(at, radius, edge);
        self.round(at.smaller(1), radius - 1, tone);
    }

    /// What rows and text stand on.
    pub fn card(&mut self, at: Rect) {
        self.edged(at, 10, SURFACE, LINE);
    }

    pub fn text(&mut self, x: i32, y: i32, font: &Font, tone: Tone, text: &str) {
        if let Some(canvas) = &mut self.canvas {
            canvas.text(x, y, font, tone.color(self.light), text);
        }
    }

    fn sign(&mut self, at: Rect, font: &Font, icon: Icon, tone: Tone) {
        if let Some(letter) = char::from_u32(icon as u32) {
            let (x, y) = (at.x + (at.w - font.step(letter)) / 2, at.y + (at.h - font.line()) / 2);
            self.text(x, y, font, tone, letter.encode_utf8(&mut [0; 4]));
        }
    }

    /// An icon in the middle of a place.
    pub fn icon(&mut self, at: Rect, icon: Icon, tone: Tone) {
        self.sign(at, &ICONS, icon, tone);
    }

    pub fn large_icon(&mut self, at: Rect, icon: Icon, tone: Tone) {
        self.sign(at, &LARGE_ICONS, icon, tone);
    }

    pub fn logo(&mut self, y: i32) {
        // The line of its font is lower than the mark.
        if let Some(letter) = char::from_u32(Icon::Logo as u32) {
            let x = (self.w - LARGE_ICONS.step(letter)) / 2;
            self.text(x, y, &LARGE_ICONS, ACCENT, letter.encode_utf8(&mut [0; 4]));
        }
    }

    /// A line of text that is cut off when it is too long.
    pub fn line(&mut self, at: Rect, font: &Font, tone: Tone, text: &str) {
        if !self.sees(at) {
            return;
        }
        let y = at.y + (at.h - font.line()) / 2;
        if font.fit(text, at.w) == text.len() {
            return self.text(at.x, y, font, tone, text);
        }
        let end = text[..font.fit(text, at.w - font.step('…'))].trim_end();
        self.text(at.x, y, font, tone, end);
        self.text(at.x + font.width(end), y, font, tone, "…");
    }

    /// In the middle, in a smaller letter when it does not fit.
    pub fn middle(&mut self, at: Rect, font: &'static Font, tone: Tone, text: &str) {
        if !self.sees(at) {
            return;
        }
        let font = [font, &BODY, &SMALL].into_iter().find(|font| font.width(text) <= at.w).unwrap_or(&TINY);
        let wide = font.width(text).min(at.w);
        self.line(rect(at.x + (at.w - wide) / 2, at.y, wide, at.h), font, tone, text);
    }

    /// Text over more lines, broken between words. Gives where it ends.
    pub fn block(&mut self, x: i32, mut y: i32, w: i32, font: &'static Font, tone: Tone, text: &str) -> i32 {
        for line in lines(text, font, w) {
            self.text(x, y, font, tone, line);
            y += font.line();
        }
        y
    }

    /// The same, every line in the middle.
    pub fn center(&mut self, y: i32, font: &'static Font, tone: Tone, text: &str) -> i32 {
        let (left, w) = (EDGE + 4, self.w - 2 * EDGE - 8);
        let mut y = y;
        for line in lines(text, font, w) {
            if self.sees(rect(left, y, w, font.line())) {
                self.text(left + (w - font.width(line)) / 2, y, font, tone, line);
            }
            y += font.line();
        }
        y
    }

    /// Makes a place react to a finger, and says if it is held down there.
    pub fn touch(&mut self, at: Rect, act: Act) -> bool {
        if self.canvas.is_none() {
            // A finger is wide: beside a button counts too, for the nearest.
            // What lies on top of something else comes later.
            let away = at.away(self.finger.0, self.finger.1);
            if away == 0 || away < self.away {
                (self.found, self.away, self.on_row) = (Some(act), away, false);
            }
        }
        self.pressed == Some(act)
    }

    /// What a button stands on. Gives the colour of what is on it.
    fn plate(&mut self, at: Rect, look: Look, down: bool) -> Tone {
        let (under, edge, ink) = match look {
            Look::Plain if down => (PRESSED, PRESSED, INK),
            Look::Plain => (RAISED, LINE, INK),
            Look::Main if down => (ACCENT_HI, ACCENT_HI, ON_ACCENT),
            Look::Main => (ACCENT, ACCENT, ON_ACCENT),
            Look::Danger if down => (BAD, BAD, ON_BAD),
            Look::Off if down => (BAD_INK, BAD_INK, ON_BAD),
            Look::Off => (BAD, BAD, ON_BAD),
            Look::Danger => (BAD_SOFT, BAD_SOFT, BAD_INK),
        };
        self.edged(at, 8, under, edge);
        ink
    }

    pub fn button(&mut self, at: Rect, act: Act, look: Look, text: Text) {
        let down = self.touch(at, act);
        let ink = self.plate(at, look, down);
        self.words(at.smaller(4), ink, self.say(text));
    }

    /// One text in the middle of a place, on two lines when it needs them.
    fn words(&mut self, at: Rect, tone: Tone, text: &str) {
        if !self.sees(at) {
            return;
        }
        if SMALL.width(text) <= at.w || !text.contains(' ') || at.h < 2 * SMALL.line() {
            return self.middle(at, &BODY, tone, text);
        }
        let mut y = at.y + (at.h - lines(text, &SMALL, at.w).count().min(2) as i32 * SMALL.line()) / 2;
        for line in lines(text, &SMALL, at.w).take(2) {
            self.middle(rect(at.x, y, at.w, SMALL.line()), &SMALL, tone, line);
            y += SMALL.line();
        }
    }

    pub fn icon_button(&mut self, at: Rect, act: Act, icon: Icon, look: Look) {
        let down = self.touch(at, act);
        let ink = self.plate(at, look, down);
        self.icon(at, icon, ink);
    }

    /// The place of a square button under a list, counted from the left.
    pub fn tool(&self, number: i32) -> Rect {
        rect(EDGE + number * (TOOL + GAP), self.h - TOOL - 5, TOOL, TOOL)
    }

    /// Up and down through a list, at the right end, when there is more of it.
    pub fn arrows(&mut self, wide: i32, scroll: (bool, bool)) {
        if !scroll.0 && !scroll.1 {
            return;
        }
        let left = self.w - EDGE - 2 * wide - GAP;
        let both = [(scroll.0, Act::Up, Icon::Up), (scroll.1, Act::Down, Icon::Down)];
        for (i, (there, act, icon)) in both.into_iter().enumerate() {
            let at = rect(left + i as i32 * (wide + GAP), self.h - TOOL - 5, wide, TOOL);
            if there {
                self.icon_button(at, act, icon, Look::Plain);
            } else {
                self.edged(at, 8, SURFACE, LINE);
                self.icon(at, icon, FAINT);
            }
        }
    }

    /// Things to do, side by side in `at`: an icon with its name under it.
    pub fn cells(&mut self, at: Rect, across: i32, cells: &[(Text, Icon, Look)]) {
        let down = (cells.len() as i32 + across - 1) / across;
        let wide = (at.w - (across - 1) * GAP) / across;
        let high = (at.h - (down - 1) * GAP) / down;
        let large = high >= 70;
        let tall = if large { 32 } else { 20 };
        for (i, (text, icon, look)) in cells.iter().enumerate() {
            let (column, row) = (i as i32 % across, i as i32 / across);
            let left = at.x + column * (wide + GAP);
            // The last one takes what is left of its row.
            let wide = if i + 1 == cells.len() { at.right() - left } else { wide };
            let place = rect(left, at.y + row * (high + GAP), wide, high);
            let down = self.touch(place, Act::Say(*text));
            let ink = self.plate(place, *look, down);
            let top = place.y + (high - tall - 4 - BODY.line()) / 2;
            self.sign(rect(left, top, wide, tall), if large { &LARGE_ICONS } else { &ICONS }, *icon, ink);
            self.middle(rect(left + 4, top + tall + 4, wide - 8, BODY.line()), &BODY, ink, self.say(*text));
        }
    }

    /// A button that fills up while it is held down; `part` of 100.
    pub fn hold_button(&mut self, at: Rect, part: u8, text: Text) {
        self.touch(at, Act::Hold);
        self.round(at, 8, BAD_SOFT);
        if part > 0 {
            self.round(rect(at.x, at.y, (at.w * i32::from(part) / 100).max(16), at.h), 8, BAD);
        }
        self.words(at.smaller(3), if part > 40 { ON_BAD } else { BAD_INK }, self.say(text));
    }

    pub fn bar(&mut self, at: Rect, part: u8, tone: Tone) {
        self.round(at, at.h / 2, RAISED);
        if part > 0 {
            let wide = (at.w * i32::from(part.min(100)) / 100).max(at.h);
            self.round(rect(at.x, at.y, wide, at.h), at.h / 2, tone);
        }
    }

    /// The top of a page: the way back, what the page is, and sometimes
    /// something to do.
    pub fn head(&mut self, title: &str, more: Option<Text>) {
        let end = match more {
            Some(more) => self.action(Act::Say(more), more),
            None => self.w - EDGE,
        };
        self.title(title, end);
    }

    /// Something to do at the end of the title. Gives where the room before it
    /// ends.
    pub fn action(&mut self, act: Act, text: Text) -> i32 {
        let icon = match text {
            Text::New => Some(Icon::Plus),
            Text::More => Some(Icon::More),
            Text::Delete => Some(Icon::Trash),
            Text::Hide => Some(Icon::EyeOff),
            Text::Cancel => Some(Icon::Cross),
            _ => None,
        };
        let name = self.say(text);
        let wide = if icon.is_some() { 34 } else { SMALL.width(name) + 16 };
        let at = rect(self.w - EDGE - wide, 4, wide, 34);
        let down = self.touch(rect(at.x - 6, 0, wide + 6 + EDGE, HEAD), act);
        let look = match text {
            Text::New => Look::Main,
            Text::Delete => Look::Danger,
            _ => Look::Plain,
        };
        let ink = self.plate(at, look, down);
        match icon {
            Some(icon) => self.icon(at, icon, ink),
            None => self.middle(at, &SMALL, ink, name),
        }
        at.x - 6
    }

    /// The title takes the room until `end`.
    pub fn title(&mut self, title: &str, end: i32) {
        let down = self.touch(rect(0, 0, 64, HEAD), Act::Back);
        if !self.sees(rect(0, 0, self.w, HEAD)) {
            return;
        }
        self.icon(rect(6, 0, 24, HEAD), Icon::Back, if down { ACCENT } else { TEXT });
        let w = end - 36;
        let font = [&TITLE, &BODY].into_iter().find(|font| font.width(title) <= w).unwrap_or(&SMALL);
        // In the middle of the screen, or as near to that as there is room.
        let wide = font.width(title).min(w);
        let x = ((self.w - wide) / 2).clamp(36, 36 + w - wide);
        self.line(rect(x, 0, wide, HEAD), font, INK, title);
    }

    /// 23 wide and 11 high.
    fn battery(&mut self, x: i32, y: i32, battery: Battery) {
        let part = |x1: i32, y1: i32, w: i32, h: i32| rect(x + x1, y + y1, w, h);
        let tone = if battery.cable || battery.charge == Charge::Fine { TEXT } else { BAD_INK };
        self.round(part(0, 0, 21, 11), 3, tone);
        self.fill(part(21, 3, 2, 5), tone);
        self.fill(part(2, 2, 17, 7), BG);
        let wide = (i32::from(battery.percent.min(100)) * 15 + 99) / 100;
        self.fill(part(3, 3, wide, 5), if battery.cable { ACCENT } else { tone });
        if battery.cable {
            // A flash of lightning, with an edge around it.
            const FLASH: [(i32, i32); 11] =
                [(7, 2), (6, 3), (5, 3), (4, 3), (3, 7), (3, 7), (5, 3), (4, 3), (4, 2), (3, 2), (3, 1)];
            for (edge, tone) in [(1, BG), (0, INK)] {
                for (row, (from, wide)) in FLASH.iter().enumerate() {
                    self.fill(part(4 + from - edge, row as i32, wide + 2 * edge, 1), tone);
                }
            }
        }
    }

    /// Wireless and the battery, at the end of the top.
    pub fn state(&mut self, status: &Status, high: i32) {
        if self.canvas.is_some() && !self.sees(rect(0, 0, self.w, high)) {
            return;
        }
        let mut x = self.w - EDGE;
        if let Some(battery) = status.battery {
            let mut text = String::new();
            let _ = core::fmt::write(&mut text, format_args!("{}%", battery.percent));
            x -= SMALL.width(&text);
            self.text(x, (high - SMALL.line()) / 2, &SMALL, TEXT, &text);
            x -= 28;
            self.battery(x, high / 2 - 5, battery);
            x -= 6;
        }
        let (icon, tone) = match status.radio {
            Radio::Off => (Icon::WifiOff, FAINT),
            Radio::Bluetooth => (Icon::Bluetooth, if status.linked { ACCENT } else { MUTE }),
            Radio::Wifi => (if status.linked { Icon::Wifi } else { Icon::WifiOff }, if status.linked { ACCENT } else { MUTE }),
        };
        let at = rect(x - 20, 0, 20, high);
        self.icon(at, icon, tone);
        if status.lock == Lock::Open {
            self.touch(rect(at.x - 12, 0, 40, high), Act::Say(Text::Wireless));
        }
    }

    /// The place for a number of rows; `row` counts from its top. They go from
    /// one side of the screen to the other, with only a line between them.
    pub fn list(&mut self, y: i32, rows: usize) {
        self.first = y;
        if rows > 0 {
            for i in 0..=rows as i32 {
                self.fill(rect(0, y + i * self.row_high(), self.w, 1), LINE);
            }
        }
    }

    /// One of a list of things to choose from.
    pub fn row(&mut self, i: usize, act: Act, row: Row) {
        let high = self.row_high();
        let at = rect(0, self.first + i as i32 * high, self.w, high);
        let before = self.found;
        if act != Act::Nothing && self.touch(at, act) {
            self.fill(rect(0, at.y + 1, at.w, high - 1), RAISED);
        }
        self.on_row |= self.found != before;
        if !self.sees(at) {
            return;
        }
        let mut left = at.x + PAD;
        let mut end = at.right() - PAD;
        if let Some(on) = row.mark {
            let tick = rect(left - 2, at.y + (high - 24) / 2, 24, 24);
            if on {
                self.round(tick, 6, ACCENT);
                self.icon(tick, Icon::Check, ON_ACCENT);
            } else {
                self.edged(tick, 6, FIELD, FAINT);
            }
            left += 20 + PAD;
        } else if let Some(icon) = row.icon {
            let tone = if row.danger { BAD_INK } else if row.dim { MUTE } else { ACCENT };
            self.icon(rect(left, at.y, 20, high), icon, tone);
            left += 20 + PAD;
        }
        if row.next {
            self.icon(rect(end - 14, at.y, 20, high), Icon::Chevron, FAINT);
            end -= 16;
        }
        if !row.value.is_empty() {
            // The title is what matters most, so it keeps its half when it
            // needs that.
            let most = ((end - left) / 2).max(end - left - 8 - BODY.width(row.title).max(SMALL.width(row.detail)));
            let wide = SMALL.width(row.value).min(most);
            let mut line = rect(end - wide, at.y, wide, high);
            let under = SMALL.width(row.below).min(most);
            if under > 0 {
                self.line(rect(end - under, at.y + high / 2 + 2, under, 16), &SMALL, MUTE, row.below);
                line = rect(line.x, at.y + high / 2 - 18, wide, 20);
            }
            self.line(line, &SMALL, if row.lit { ACCENT } else { MUTE }, row.value);
            end -= wide.max(under) + 8;
        }
        let w = end - left;
        let ink = if row.danger { BAD_INK } else { INK };
        let font = [&BODY, &SMALL, &TINY].into_iter().find(|font| font.width(row.title) <= w).unwrap_or(&SMALL);
        if row.detail.is_empty() {
            self.line(rect(left, at.y, w, high), font, ink, row.title);
        } else {
            self.line(rect(left, at.y + high / 2 - 18, w, 20), font, ink, row.title);
            self.line(rect(left, at.y + high / 2 + 2, w, 16), &SMALL, MUTE, row.detail);
        }
    }

    /// One of a few choices, with a check on the one that is taken.
    pub fn choice(&mut self, i: usize, title: &str, detail: &str, chosen: bool) {
        self.row(i, Act::Pick(i as u16), Row { title, detail, ..Row::default() });
        if chosen {
            let high = self.row_high();
            let at = rect(self.w - PAD - 20, self.first + i as i32 * high, 20, high);
            self.icon(at, Icon::Check, ACCENT);
        }
    }

    /// A value between a minus and a plus. `place` gives where it starts and
    /// how wide it is.
    pub fn steps(&mut self, place: (i32, i32, i32), which: u16, title: Text, value: &str) {
        let (left, y, w) = place;
        self.line(rect(left + 2, y, w - 2, 18), &SMALL, MUTE, self.say(title));
        let y = y + 20;
        let button = 40;
        self.card(rect(left, y, w, 40));
        for (x, act, sign) in [(left, Act::Less(which), "–"), (left + w - button, Act::More(which), "+")] {
            let at = rect(x, y, button, 40);
            let down = self.touch(at, act);
            let ink = self.plate(at, Look::Plain, down);
            self.middle(at, &TITLE, ink, sign);
        }
        let at = rect(left + button + 2, y, w - 2 * button - 4, 40);
        if BODY.width(value) <= at.w { self.middle(at, &BODY, INK, value) } else { self.words(at, INK, value) }
    }

    /// What something is called, and what it is; `icon` does something with
    /// it.
    pub fn pair(&mut self, at: Rect, name: &str, value: &str, icon: Option<(Act, Icon)>) {
        let mut w = at.w;
        if let Some((act, icon)) = icon {
            let place = rect(at.right() - 30, at.y, 30, at.h);
            let down = self.touch(rect(at.x, at.y, at.w, at.h), act);
            self.icon(place, icon, if down { ACCENT } else { MUTE });
            w -= 34;
        }
        if !self.sees(at) {
            return;
        }
        let top = at.y + (at.h - 36) / 2;
        self.line(rect(at.x, top, w, 16), &SMALL, MUTE, name);
        let font = if BODY.width(value) <= w { &BODY } else { &SMALL };
        self.line(rect(at.x, top + 16, w, 20), font, INK, value);
    }

    /// The buttons under a list; the arrows are there when it goes on above or
    /// below the screen. Words without enough room are only an icon.
    pub fn tools(&mut self, words: &[(Text, Look)], scroll: (bool, bool)) {
        let y = self.h - TOOL - 5;
        if self.canvas.is_some() && !self.sees(rect(0, y, self.w, TOOL)) {
            return;
        }
        let mut room = self.w - 2 * EDGE;
        let count = words.len() as i32;
        if scroll.0 || scroll.1 {
            // Without other buttons they take all of it.
            let half = if count > 0 { TOOL } else { (room - GAP) / 2 };
            self.arrows(half, scroll);
            room -= 2 * half + 2 * GAP;
        }
        if count > 0 {
            // A longer word gets more of it than a short one.
            let language = self.language;
            let need = |text: Text| SMALL.width(say(language, text)) + 12;
            let left = |name: fn(Text) -> Text| room - (count - 1) * GAP - words.iter().map(|(text, _)| need(name(*text))).sum::<i32>();
            let name: fn(Text) -> Text = if left(|text| text) >= 0 { |text| text } else { brief };
            let left = left(name);
            let fits = left >= 0;
            let mut x = EDGE;
            for (text, look) in words {
                let wide = if fits { need(name(*text)) + left / count } else { (room - (count - 1) * GAP) / count };
                let at = rect(x, y, wide, 38);
                x += wide + GAP;
                if fits {
                    self.button(at, Act::Say(*text), *look, name(*text));
                } else {
                    self.icon_button(at, Act::Say(*text), icon(*text), *look);
                }
            }
        }
    }
}

/// A shorter word for the same.
fn brief(text: Text) -> Text {
    match text {
        Text::SignalScan => Text::ScanShort,
        Text::Spectrum => Text::SpectrumShort,
        text => text,
    }
}

/// What belongs to these words.
pub fn icon(text: Text) -> Icon {
    match text {
        Text::Logins | Text::Passwords | Text::ToLogins | Text::Password | Text::TypeText => Icon::Password,
        Text::Codes | Text::Time | Text::SetTime | Text::ByDate => Icon::Clock,
        Text::Passkeys => Icon::Key,
        Text::WipeCode => Icon::Trash,
        Text::Keys | Text::ChangePassphrase | Text::MakePassword | Text::LockAfter => Icon::Shield,
        Text::SshKeys => Icon::Terminal,
        Text::Static => Icon::Code,
        Text::Vaults | Text::BySize => Icon::Disk,
        Text::Keyfiles => Icon::File,
        Text::Machines | Text::Screen | Text::Computers => Icon::Machine,
        Text::Servers | Text::Inside => Icon::Server,
        Text::Card => Icon::Card,
        Text::NewFolder | Text::Move => Icon::Folder,
        Text::Settings | Text::Direction | Text::SetUpPanel | Text::Filter => Icon::Sliders,
        Text::Lock | Text::LockWith | Text::Seal | Text::CloseThem => Icon::Lock,
        Text::Unseal | Text::Restore => Icon::Unlock,
        Text::LockAndPower | Text::TurnOff => Icon::Power,
        Text::Wireless | Text::ChooseNetwork | Text::Tools | Text::SignalScan => Icon::Wifi,
        Text::Tailnet => Icon::Sync,
        Text::Language | Text::Sort | Text::ByName | Text::Everything => Icon::List,
        Text::Delete | Text::EraseAll | Text::Format | Text::Remove => Icon::Trash,
        Text::ToCard => Icon::Download,
        Text::Firmware => Icon::Chip,
        Text::Backup => Icon::Sync,
        Text::Copy => Icon::Copy,
        Text::Look | Text::Colour => Icon::Eye,
        Text::Find => Icon::Search,
        Text::Select => Icon::Check,
        Text::Actions => Icon::More,
        Text::ChangeName
        | Text::Name
        | Text::Username
        | Text::Email
        | Text::Website
        | Text::CodeSecret
        | Text::Tag
        | Text::Notes
        | Text::Rename
        | Text::RenameFolder => Icon::Edit,
        _ => Icon::Info,
    }
}

/// Breaks text between words, after a hyphen, or inside a word that is longer than a line.
pub fn lines<'t>(text: &'t str, font: &'static Font, wide: i32) -> impl Iterator<Item = &'t str> {
    let mut rest = Some(text);
    core::iter::from_fn(move || {
        let text = rest?;
        let (mut space, mut left) = (None, wide);
        for (at, letter) in text.char_indices() {
            if letter == '\n' {
                rest = Some(&text[at + 1..]);
                return Some(&text[..at]);
            }
            left -= font.step(letter);
            // One letter always fits, or this would never end.
            if left < 0 && at > 0 {
                let end = if letter == ' ' { at } else { space.unwrap_or(at) };
                rest = Some(text[end..].trim_start_matches(' '));
                return Some(&text[..end]);
            }
            if at > 0 && matches!(letter, ' ' | '-') {
                space = Some(at + usize::from(letter == '-'));
            }
        }
        rest = None;
        Some(text)
    })
}
