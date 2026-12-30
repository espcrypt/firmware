//! The parts that pages are made of, in the look of the app: rows on cards,
//! the same buttons, colours and icons. A page is one function that lays out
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
    Logo = 0xE100,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Look {
    Plain,
    Main,
    Danger,
}

/// The space at the sides, and between things.
pub const EDGE: i32 = 8;
pub const GAP: i32 = 6;
/// The room inside a card.
pub const PAD: i32 = 10;
pub const HEAD: i32 = 42;
pub const BUTTON: i32 = 44;
/// So many rows of a list are on the screen, upright and sideways.
pub const FIT: usize = 5;
/// The room for `tools` next to a list.
pub const TOOLS: i32 = 90;
/// The square with an icon in it.
const MARK: i32 = 34;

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
    /// That value stands out.
    pub lit: bool,
    /// Whether it is chosen, where more of them can be.
    pub mark: Option<bool>,
    /// It opens a page.
    pub next: bool,
    /// It takes something away.
    pub danger: bool,
}

pub struct View<'a> {
    canvas: Option<&'a mut dyn Canvas>,
    finger: (i32, i32),
    found: Option<Act>,
    pub pressed: Option<Act>,
    pub language: Language,
    light: bool,
    pub w: i32,
    pub h: i32,
    /// Where the page ends, when there are buttons next to it.
    pub right: i32,
    /// Where the rows of the list begin.
    first: i32,
}

impl<'a> View<'a> {
    pub fn draw(
        canvas: &'a mut dyn Canvas,
        size: (i32, i32),
        language: Language,
        light: bool,
        pressed: Option<Act>,
    ) -> Self {
        Self { canvas: Some(canvas), light, pressed, ..View::search((0, 0), size, language) }
    }

    /// To find what is under a finger.
    pub fn search(finger: (i32, i32), (w, h): (i32, i32), language: Language) -> Self {
        Self { canvas: None, finger, found: None, pressed: None, language, light: false, w, h, right: w, first: HEAD }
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

    /// How high the rows of a list are.
    pub fn row_high(&self) -> i32 {
        if self.wide() { 38 } else { 46 }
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

    /// The square with an icon in it, as in the app.
    pub fn mark(&mut self, at: Rect, icon: Icon, dim: bool) {
        self.round(at, 8, if dim { RAISED } else { SOFT });
        self.icon(at, icon, if dim { MUTE } else { ACCENT });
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
        let (left, w) = (EDGE + 4, self.right - 2 * EDGE - 8);
        let mut y = y;
        for line in lines(text, font, w) {
            self.text(left + (w - font.width(line)) / 2, y, font, tone, line);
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

    /// What a button stands on. Gives the colour of what is on it.
    fn plate(&mut self, at: Rect, look: Look, down: bool) -> Tone {
        let (under, edge, ink) = match look {
            Look::Plain if down => (PRESSED, PRESSED, INK),
            Look::Plain => (RAISED, LINE, INK),
            Look::Main if down => (ACCENT_HI, ACCENT_HI, ON_ACCENT),
            Look::Main => (ACCENT, ACCENT, ON_ACCENT),
            Look::Danger if down => (BAD, BAD, ON_BAD),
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

    /// The first page: only icons, that fill the screen. The last place tells
    /// how the board is.
    pub fn tiles(&mut self, tiles: &[(Text, Icon); 11], status: &Status) {
        const TILE: i32 = 80;
        let across = self.w / TILE;
        let place = |i: usize| rect(i as i32 % across * TILE, i as i32 / across * TILE, TILE, TILE);
        for (i, (text, icon)) in tiles.iter().enumerate() {
            let held = self.touch(place(i), Act::Say(*text));
            let (under, ink) = match (*text == Text::Lock, held) {
                (true, false) => (ACCENT, ON_ACCENT),
                (true, true) => (ACCENT_HI, ON_ACCENT),
                (false, false) => (SOFT, ACCENT),
                (false, true) => (PRESSED, INK),
            };
            self.round(place(i).smaller(4), 16, under);
            self.sign(place(i), &HUGE_ICONS, *icon, ink);
        }
        let place = place(tiles.len());
        let held = self.touch(place, Act::Say(Text::LockAndPower));
        self.edged(place.smaller(4), 16, if held { PRESSED } else { SURFACE }, LINE);
        let radio = match status.radio {
            Radio::Off => None,
            Radio::Wifi => Some(Icon::Wifi),
            Radio::Bluetooth => Some(Icon::Bluetooth),
        };
        let ink = if status.linked { ACCENT } else { FAINT };
        match (status.battery, radio) {
            (Some(battery), None) => self.battery(place.x + 17, place.y + 29, 2, battery),
            (Some(battery), Some(icon)) => {
                self.battery(place.x + 17, place.y + 12, 2, battery);
                self.large_icon(rect(place.x, place.y + 38, TILE, 32), icon, ink);
            }
            (None, icon) => self.sign(place, &HUGE_ICONS, icon.unwrap_or(Icon::Power), if icon.is_some() { ink } else { MUTE }),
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
        let wide = if icon.is_some() { 42 } else { SMALL.width(name) + 16 };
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
        self.icon(rect(6, 0, 24, HEAD), Icon::Back, if down { ACCENT } else { TEXT });
        let w = end - 36;
        let font = [&TITLE, &BODY].into_iter().find(|font| font.width(title) <= w).unwrap_or(&SMALL);
        self.line(rect(36, 0, w, HEAD), font, INK, title);
    }

    /// 23 wide and 11 high, or `times` that.
    fn battery(&mut self, x: i32, y: i32, times: i32, battery: Battery) {
        let part = |x1: i32, y1: i32, w: i32, h: i32| rect(x + x1 * times, y + y1 * times, w * times, h * times);
        let tone = if battery.cable || battery.charge == Charge::Fine { TEXT } else { BAD_INK };
        self.round(part(0, 0, 21, 11), 3 * times, tone);
        self.fill(part(21, 3, 2, 5), tone);
        self.fill(part(2, 2, 17, 7), BG);
        let wide = (i32::from(battery.percent.min(100)) * 15 * times + 99) / 100;
        self.fill(Rect { w: wide, ..part(3, 3, 0, 5) }, if battery.cable { ACCENT } else { tone });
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
    pub fn state(&mut self, status: &Status) {
        let mut x = self.w - EDGE;
        if let Some(battery) = status.battery {
            let mut text = String::new();
            let _ = core::fmt::write(&mut text, format_args!("{}%", battery.percent));
            x -= SMALL.width(&text);
            self.text(x, (HEAD - SMALL.line()) / 2, &SMALL, MUTE, &text);
            x -= 28;
            self.battery(x, HEAD / 2 - 5, 1, battery);
            x -= 6;
        }
        let icon = match status.radio {
            Radio::Off => return,
            Radio::Wifi => Icon::Wifi,
            Radio::Bluetooth => Icon::Bluetooth,
        };
        self.icon(rect(x - 20, 0, 20, HEAD), icon, if status.linked { ACCENT } else { MUTE });
    }

    /// The card for a number of rows; `row` counts from its top.
    pub fn list(&mut self, y: i32, rows: usize) {
        self.first = y;
        if rows > 0 {
            self.card(rect(EDGE, y, self.right - 2 * EDGE, rows as i32 * self.row_high() + 1));
        }
    }

    /// One of a list of things to choose from.
    pub fn row(&mut self, i: usize, act: Act, row: Row) {
        let high = self.row_high();
        let at = rect(EDGE, self.first + i as i32 * high, self.right - 2 * EDGE, high);
        if i > 0 {
            self.fill(rect(at.x + 1, at.y, at.w - 2, 1), LINE);
        }
        if self.touch(at, act) {
            self.round(rect(at.x + 2, at.y + 2, at.w - 4, high - 3), 8, RAISED);
        }
        let mut left = at.x + PAD;
        let mut end = at.right() - PAD;
        if let Some(on) = row.mark {
            let tick = rect(left + (MARK - 24) / 2, at.y + (high - 24) / 2, 24, 24);
            if on {
                self.round(tick, 6, ACCENT);
                self.icon(tick, Icon::Check, ON_ACCENT);
            } else {
                self.edged(tick, 6, FIELD, FAINT);
            }
            left += MARK + PAD;
        } else if let Some(icon) = row.icon {
            let side = MARK.min(high - 6);
            let place = rect(left, at.y + (high - side) / 2, side, side);
            if row.danger {
                self.round(place, 8, BAD_SOFT);
                self.icon(place, icon, BAD_INK);
            } else {
                self.mark(place, icon, row.dim);
            }
            left += MARK + PAD;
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
            let line = rect(end - wide, at.y, wide, high);
            self.line(line, &SMALL, if row.lit { ACCENT } else { MUTE }, row.value);
            end -= wide + 8;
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
            let at = rect(self.right - EDGE - PAD - 20, self.first + i as i32 * high, 20, high);
            self.icon(at, Icon::Check, ACCENT);
        }
    }

    /// A value between a minus and a plus. `place` gives where it starts and
    /// how wide it is.
    pub fn steps(&mut self, place: (i32, i32, i32), which: u16, title: Text, value: &str) {
        let (left, y, w) = place;
        self.line(rect(left + 2, y, w - 2, 18), &SMALL, MUTE, self.say(title));
        let y = y + 20;
        let button = if w < 200 { 42 } else { 56 };
        self.card(rect(left, y, w, 40));
        for (x, act, sign) in [(left, Act::Less(which), "–"), (left + w - button, Act::More(which), "+")] {
            let at = rect(x, y, button, 40);
            let down = self.touch(at, act);
            let ink = self.plate(at, Look::Plain, down);
            self.middle(at, &TITLE, ink, sign);
        }
        self.middle(rect(left + button + 2, y, w - 2 * button - 4, 40), &BODY, INK, value);
    }

    /// What something is called, and what it is; `icon` does something with
    /// it.
    pub fn pair(&mut self, at: Rect, name: Text, value: &str, icon: Option<(Act, Icon)>) {
        let mut w = at.w;
        if let Some((act, icon)) = icon {
            let place = rect(at.right() - 30, at.y, 30, at.h);
            let down = self.touch(rect(at.x, at.y, at.w, at.h), act);
            self.icon(place, icon, if down { ACCENT } else { MUTE });
            w -= 34;
        }
        let top = at.y + (at.h - 36) / 2;
        self.line(rect(at.x, top, w, 16), &SMALL, MUTE, self.say(name));
        let font = if BODY.width(value) <= w { &BODY } else { &SMALL };
        self.line(rect(at.x, top + 16, w, 20), font, INK, value);
    }

    /// The buttons under a list, or next to it; the arrows are there when it
    /// goes on above or below the screen.
    pub fn tools(&mut self, words: &[(Text, Look)], scroll: (bool, bool)) {
        let arrows = scroll.0 || scroll.1;
        let count = words.len() as i32;
        let up_down = [(scroll.0, Act::Up, Icon::Up), (scroll.1, Act::Down, Icon::Down)];
        if self.wide() {
            let left = self.w - TOOLS + 2;
            let wide = self.w - EDGE - left;
            for (i, (text, look)) in words.iter().enumerate() {
                let at = rect(left, HEAD + i as i32 * (BUTTON + GAP), wide, BUTTON);
                self.button(at, Act::Say(*text), *look, *text);
            }
            for (i, (there, act, icon)) in up_down.into_iter().enumerate() {
                if there {
                    let half = (wide - GAP) / 2;
                    let at = rect(left + i as i32 * (half + GAP), self.h - 40 - 7, half, 40);
                    self.icon_button(at, act, icon, Look::Plain);
                }
            }
            return;
        }
        let y = self.h - 43;
        let mut room = self.w - 2 * EDGE;
        if arrows {
            for (i, (there, act, icon)) in up_down.into_iter().enumerate() {
                if there {
                    self.icon_button(rect(self.w - EDGE - 82 + i as i32 * 43, y, 39, 38), act, icon, Look::Plain);
                }
            }
            room -= 82 + GAP;
        }
        if count > 0 {
            let wide = (room - (count - 1) * GAP) / count;
            for (i, (text, look)) in words.iter().enumerate() {
                self.button(rect(EDGE + i as i32 * (wide + GAP), y, wide, 38), Act::Say(*text), *look, *text);
            }
        }
    }
}

/// Breaks text between words, or inside a word that is longer than a line.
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
            if letter == ' ' && at > 0 {
                space = Some(at);
            }
        }
        rest = None;
        Some(text)
    })
}
