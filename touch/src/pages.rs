//! What the pages look like.

use alloc::{format, string::String, vec::Vec};

use crate::{
    board::*,
    canvas::*,
    font::*,
    keys::Typing,
    kit::*,
    pen::{CROSSES, Raw},
    text::Text,
    time,
    ui::{Goal, Ui},
};

/// How many rows of a list there are at once.
pub fn rows(wide: bool) -> usize {
    if wide { 4 } else { 5 }
}

pub enum Page {
    Languages,
    /// Are the colours right? Every short touch tries another way.
    Colours,
    /// The crosses that were touched, and where the finger is now.
    Cross(Vec<Raw>, Option<Raw>),
    /// The start, the lock, or what is in the vault.
    Home,
    Type(Typing<Goal>),
    List(List),
    Item(ItemPage),
    Add,
    Made(Made),
    Menu(usize),
    Screen,
    Direction,
    Power,
    Wireless,
    /// What was found, and the first one on the screen.
    Networks(Option<Vec<Network>>, usize),
    Computers(Option<Vec<Computer>>, usize),
    PairCode(Secret),
    Time,
    About(Option<About>),
    Sure(Sure),
}

pub struct List {
    pub group: Group,
    pub find: String,
    pub top: usize,
    pub rows: Vec<Item>,
    pub total: usize,
    pub ready: bool,
    /// The rows are of another place in the list.
    pub stale: bool,
}

impl List {
    pub fn new(group: Group) -> Self {
        Self { group, find: String::new(), top: 0, rows: Vec::new(), total: 0, ready: false, stale: false }
    }
}

pub struct ItemPage {
    pub item: Item,
    /// What is in it, while it is shown.
    pub open: Option<Reply>,
    /// Ticks since it was opened.
    pub age: u32,
    /// The first line of a long text.
    pub top: usize,
}

/// A password that the board makes.
pub struct Made {
    pub text: Secret,
    pub length: usize,
    signs: usize,
}

const SIGNS: [(&[u8], Text); 3] = [
    (b"abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!#%&*+-=?@_", Text::AllSigns),
    (b"abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789", Text::LettersAndDigits),
    (b"0123456789", Text::OnlyDigits),
];

impl Made {
    pub fn new(board: &mut dyn Board) -> Self {
        let mut made = Self { text: Secret::default(), length: 20, signs: 0 };
        made.fill(board);
        made
    }

    pub fn fill(&mut self, board: &mut dyn Board) {
        let signs = SIGNS[self.signs].0;
        self.text = Secret::new(String::with_capacity(self.length));
        // A number that would make the first signs more likely is left out.
        let most = 256 - 256 % signs.len();
        let mut one = [0];
        while self.text.len() < self.length {
            board.random(&mut one);
            if usize::from(one[0]) < most {
                self.text.push(signs[usize::from(one[0]) % signs.len()].into());
            }
        }
    }

    pub fn resize(&mut self, by: isize, board: &mut dyn Board) {
        self.length = self.length.saturating_add_signed(by).clamp(4, 64);
        self.fill(board);
    }

    pub fn other(&mut self, by: usize, board: &mut dyn Board) {
        self.signs = (self.signs + by) % SIGNS.len();
        self.fill(board);
    }
}

/// Asks once more, before something is done.
pub struct Sure {
    /// The name of what it is about.
    pub about: String,
    pub then: Then,
}

pub enum Then {
    Delete(i64, Kind),
    Unpair([u8; 8]),
    Radio(Radio, Option<(String, Secret)>),
    Erase,
}

/// The settings, and whether they are only there while the vault is open.
pub const MENU: [(Icon, Text, bool); 9] = [
    (Icon::Light, Text::Screen, false),
    (Icon::Language, Text::Language, false),
    (Icon::Power, Text::LockAndPower, false),
    (Icon::Storage, Text::About, false),
    (Icon::Trash, Text::EraseAll, false),
    (Icon::Wifi, Text::Wireless, true),
    (Icon::Computer, Text::Computers, true),
    (Icon::Clock, Text::Time, true),
    (Icon::Password, Text::ChangePassphrase, true),
];

/// The ways the picture can be: whether it is on its side, and upside down.
pub const DIRECTIONS: [(Text, bool, bool); 4] = [
    (Text::Upright, false, false),
    (Text::Sideways, true, false),
    (Text::Upright, false, true),
    (Text::Sideways, true, true),
];

fn direction(settings: &Settings) -> usize {
    usize::from(settings.wide) | usize::from(settings.panel & panel::TURNED != 0) << 1
}

impl Page {
    pub fn view(&self, v: &mut View, ui: &Ui) {
        let battery = ui.status.battery;
        let fit = rows(v.wide());
        match self {
            Page::Languages => {
                v.head(v.say(Text::Language), battery);
                for (i, (language, name)) in LANGUAGES.iter().enumerate() {
                    let chosen = *language == ui.settings.language;
                    v.choice(HEAD + i as i32 * ROW, Act::Pick(i as u16), name, "", chosen);
                }
            }
            Page::Colours => colours(v, ui.take_part()),
            Page::Cross(seen, now) => cross(v, seen.len(), now.is_some()),
            Page::Home => home(v, &ui.status),
            Page::Type(typing) => typing.view(v),
            Page::List(list) => list.view(v, battery),
            Page::Item(page) => page.view(v, battery),
            Page::Add => {
                v.head(v.say(Text::Add), battery);
                for (i, (icon, title, detail)) in
                    [(Icon::Edit, Text::TypeText, Text::TypeTextMore), (Icon::Password, Text::MakePassword, Text::MakePasswordMore)]
                        .into_iter()
                        .enumerate()
                {
                    v.row(HEAD + i as i32 * ROW, Act::Pick(i as u16), Some(icon), v.say(title), v.say(detail));
                }
            }
            Page::Made(made) => made.view(v, battery),
            Page::Menu(top) => {
                v.head(v.say(Text::Settings), battery);
                v.beside(TOOLS);
                let open = ui.status.lock == Lock::Open;
                let shown = || MENU.iter().enumerate().filter(|(_, (_, _, vault))| open || !vault);
                for (row, (i, (icon, title, _))) in shown().skip(*top).take(fit).enumerate() {
                    v.row(HEAD + row as i32 * ROW, Act::Pick(i as u16), Some(*icon), v.say(*title), "");
                }
                v.tools(&scroll(*top, shown().count(), fit));
            }
            Page::Screen => screen(v, &ui.settings, battery),
            Page::Direction => {
                v.head(v.say(Text::Direction), battery);
                let now = direction(&ui.settings);
                for (i, (name, _, turned)) in DIRECTIONS.into_iter().enumerate() {
                    let detail = if turned { v.say(Text::UpsideDown) } else { "" };
                    v.choice(HEAD + i as i32 * ROW, Act::Pick(i as u16), v.say(name), detail, i == now);
                }
            }
            Page::Power => power(v, &ui.settings, battery),
            Page::Wireless => wireless(v, &ui.status),
            Page::Networks(networks, top) => {
                v.head(v.say(Text::Networks), battery);
                v.beside(TOOLS);
                for (i, network) in networks.iter().flatten().skip(*top).take(fit).enumerate() {
                    let detail = v.say(if network.open { Text::OpenNetwork } else { signal(network.bars) });
                    v.row(HEAD + i as i32 * ROW, Act::Pick(i as u16), Some(Icon::Wifi), &network.name, detail);
                }
                match networks {
                    None => nothing(v, Text::Searching),
                    Some(n) if n.is_empty() => nothing(v, Text::NoNetworks),
                    _ => {}
                }
                let [up, down] = scroll(*top, networks.as_ref().map_or(0, Vec::len), fit);
                let again = networks.is_some().then_some((Act::Find, Icon::Again));
                v.tools(&[up, down, again, Some((Act::Add, Icon::Edit))]);
            }
            Page::Computers(computers, top) => {
                v.head(v.say(Text::Computers), battery);
                v.beside(TOOLS);
                for (i, computer) in computers.iter().flatten().skip(*top).take(fit).enumerate() {
                    v.row(HEAD + i as i32 * ROW, Act::Pick(i as u16), Some(Icon::Computer), &computer.label, "");
                }
                if computers.as_ref().is_some_and(Vec::is_empty) {
                    nothing(v, Text::NoComputers);
                }
                let [up, down] = scroll(*top, computers.as_ref().map_or(0, Vec::len), fit);
                v.tools(&[up, down, None, computers.is_some().then_some((Act::Add, Icon::Plus))]);
            }
            Page::PairCode(code) => {
                v.head(v.say(Text::Code), battery);
                let y = v.block(EDGE, HEAD + 10, v.w - 2 * EDGE, &BODY, TEXT, v.say(Text::PairRule)) + 8;
                // In groups of four signs, two groups on a line or all on one.
                let across = if v.wide() { 5 } else { 2 };
                let groups = (code.len() as i32 + 3) / 4;
                let high = (groups + across - 1) / across * LARGE.line() + 20;
                v.round(rect(EDGE, y, v.w - 2 * EDGE, high), 8, FIELD);
                let left = (v.w - (5 * across - 1) * LARGE.step()) / 2;
                for (i, group) in split(code, 4).enumerate() {
                    let i = i as i32;
                    let (x, y) = (left + i % across * 5 * LARGE.step(), y + 10 + i / across * LARGE.line());
                    v.text(x, y, &LARGE, INK, group);
                }
                v.button(low(v), Act::Yes, Look::Main, Text::Ready);
            }
            Page::Time => clock(v, ui),
            Page::About(about) => about_page(v, about.as_ref(), battery),
            Page::Sure(sure) => sure.view(v, ui),
        }
    }
}

/// The place of the one button at the bottom of a page.
fn low(v: &View) -> Rect {
    rect(EDGE, v.h - EDGE - BUTTON, v.w - 2 * EDGE, BUTTON)
}

/// Where to say no, and where to hold a finger to say yes.
fn hold_places(v: &View) -> (Rect, Rect) {
    if v.wide() {
        return halves(v);
    }
    let low = low(v);
    (low, rect(low.x, low.y - GAP - 52, low.w, 52))
}

/// The two halves of that place.
fn halves(v: &View) -> (Rect, Rect) {
    let wide = (v.w - 2 * EDGE - GAP) / 2;
    let y = v.h - EDGE - BUTTON;
    (rect(EDGE, y, wide, BUTTON), rect(EDGE + wide + GAP, y, wide, BUTTON))
}

/// The places of two values under each other, or next to each other when the
/// picture is on its side.
fn two(v: &View, y: i32) -> [(i32, i32, i32); 2] {
    let wide = v.w - 2 * EDGE;
    if v.wide() {
        let half = (wide - GAP) / 2;
        [(EDGE, y, half), (EDGE + half + GAP, y, half)]
    } else {
        [(EDGE, y, wide), (EDGE, y + 62, wide)]
    }
}

/// The buttons to go through a list that is longer than the screen.
fn scroll(top: usize, count: usize, fit: usize) -> [Option<(Act, Icon)>; 2] {
    [(top > 0).then_some((Act::Up, Icon::Up)), (top + fit < count).then_some((Act::Down, Icon::Down))]
}

fn nothing(v: &mut View, text: Text) {
    v.center(HEAD + 60, &BODY, MUTE, v.say(text));
}

/// A secret, broken wherever the line is full: every sign counts.
fn split(text: &str, most: usize) -> impl Iterator<Item = &str> {
    let mut rest = text;
    core::iter::from_fn(move || {
        let end = rest.char_indices().take_while(|(_, c)| *c != '\n').nth(most).map(|(i, _)| i);
        let end = end.or_else(|| rest.find('\n')).unwrap_or(rest.len());
        let line = &rest[..end];
        rest = rest[end..].strip_prefix('\n').unwrap_or(&rest[end..]);
        (!line.is_empty() || !rest.is_empty()).then_some(line)
    })
}

fn colours(v: &mut View, held: u8) {
    v.center(14, &TITLE, INK, v.say(Text::Colours));
    let wide = (v.w - 2 * EDGE - 2 * GAP) / 3;
    let three = [(0xff0000, Text::Red), (0x00ff00, Text::Green), (0x0000ff, Text::Blue)];
    for (i, (color, name)) in three.into_iter().enumerate() {
        let at = rect(EDGE + i as i32 * (wide + GAP), 50, wide, 56);
        v.round(at, 8, rgb(color));
        v.middle(rect(at.x, 110, wide, 20), &BODY, TEXT, v.say(name));
    }
    let y = v.center(146, &BODY, TEXT, v.say(Text::ColoursRule));
    v.center(y + 10, &BODY, ACCENT, v.say(Text::ColoursTake));
    v.bar(rect(EDGE, v.h - 24, v.w - 2 * EDGE, 12), held, ACCENT);
}

fn cross(v: &mut View, done: usize, down: bool) {
    v.center(100, &BODY, TEXT, v.say(Text::CrossRule));
    if let Some((x, y)) = CROSSES.get(done) {
        let color = if down { GOOD } else { ACCENT };
        v.fill(rect(x - 12, *y, 25, 1), color);
        v.fill(rect(*x, y - 12, 1, 25), color);
        v.round(rect(x - 3, y - 3, 7, 7), 3, color);
    }
}

fn home(v: &mut View, status: &Status) {
    v.state(status);
    if status.lock == Lock::Open {
        v.text(EDGE, 10, &TITLE, INK, "espcrypt");
        let tiles = [
            (Icon::Password, Text::Texts),
            (Icon::Clock, Text::Codes),
            (Icon::Key, Text::Keys),
            (Icon::Person, Text::Passkeys),
            (Icon::Settings, Text::Settings),
            (Icon::Lock, Text::Lock),
        ];
        let across = if v.wide() { 3 } else { 2 };
        let down = tiles.len() as i32 / across;
        let wide = (v.w - 2 * EDGE - (across - 1) * GAP) / across;
        let high = (v.h - HEAD - EDGE - (down - 1) * GAP) / down;
        for (i, (icon, text)) in tiles.into_iter().enumerate() {
            let (column, row) = (i as i32 % across, i as i32 / across);
            let at = rect(EDGE + column * (wide + GAP), HEAD + row * (high + GAP), wide, high);
            let down = v.touch(at, Act::Pick(i as u16));
            v.round(at, 10, if down { PRESSED } else { CARD });
            v.icon(at.x + (wide - 22) / 2, at.y + high / 2 - 24, icon, ACCENT);
            v.middle(rect(at.x + 1, at.y + high / 2 + 4, wide - 2, 20), &BODY, INK, v.say(text));
        }
        return;
    }
    let new = status.lock == Lock::New;
    let (logo, name, button) = if v.wide() { (12, 68, 122) } else { (64, 126, 206) };
    v.logo(logo);
    v.center(name, &TITLE, INK, "espcrypt");
    v.center(name + 24, &BODY, MUTE, v.say(if new { Text::Welcome } else { Text::Locked }));
    let at = rect(EDGE, button, v.w - 2 * EDGE, 52);
    v.button(at, Act::Yes, Look::Main, if new { Text::Start } else { Text::Unlock });
    let (left, right) = halves(v);
    v.icon_button(left, Act::Pick(0), Icon::Settings, TEXT);
    v.icon_button(right, Act::Pick(1), Icon::Power, TEXT);
}

impl List {
    fn view(&self, v: &mut View, battery: Option<Battery>) {
        let title = v.say(match self.group {
            Group::Texts => Text::Texts,
            Group::Codes => Text::Codes,
            Group::Keys => Text::Keys,
            Group::Passkeys => Text::Passkeys,
        });
        if self.find.is_empty() {
            v.head(title, battery);
        } else {
            v.head(&format!("“{}”", self.find), battery);
        }
        v.beside(TOOLS);
        for (i, item) in self.rows.iter().enumerate() {
            let icon = match item.kind {
                Kind::Text => Icon::File,
                Kind::Code => Icon::Clock,
                Kind::Ssh => Icon::Key,
                Kind::Key => Icon::Shield,
                Kind::Passkey => Icon::Person,
            };
            v.row(HEAD + i as i32 * ROW, Act::Pick(i as u16), Some(icon), &item.label, &item.detail);
        }
        if self.ready && self.rows.is_empty() {
            nothing(v, match self.group {
                _ if !self.find.is_empty() => Text::NotFound,
                Group::Passkeys => Text::NoPasskeys,
                _ => Text::Nothing,
            });
        }
        let fit = rows(v.wide());
        let [up, down] = scroll(self.top, self.total, fit);
        let find = self.total > fit || !self.find.is_empty();
        v.tools(&[
            up,
            down,
            find.then_some((Act::Find, Icon::Search)),
            (self.group != Group::Passkeys).then_some((Act::Add, Icon::Plus)),
        ]);
    }
}

impl ItemPage {
    fn view(&self, v: &mut View, battery: Option<Battery>) {
        let kind = match self.item.kind {
            Kind::Text => Text::Secret,
            Kind::Code => Text::Code,
            Kind::Ssh => Text::SshKey,
            Kind::Key => Text::OtherKey,
            Kind::Passkey => Text::Passkey,
        };
        v.head(v.say(kind), battery);
        // The buttons are under it, or next to it.
        let (mut left, mut right) = halves(v);
        let mut end = left.y - GAP;
        if v.wide() {
            v.beside(right.w - 40 + GAP);
            end = v.h - EDGE;
            right = rect(v.right, end - BUTTON, right.w - 40, BUTTON);
            left = rect(right.x, right.y - GAP - BUTTON, right.w, BUTTON);
        }
        let wide = v.right - 2 * EDGE;
        v.line(rect(EDGE, HEAD + 6, wide, 22), &TITLE, INK, &self.item.label);
        v.line(rect(EDGE, HEAD + 28, wide, 18), &SMALL, MUTE, &self.item.detail);
        let top = HEAD + 54;
        match &self.open {
            Some(Reply::Text(text)) => self.long(v, rect(EDGE, top, wide, end - top), &BODY, text, true),
            Some(Reply::Public(text)) => self.long(v, rect(EDGE, top, wide, end - top), &SMALL, text, false),
            Some(Reply::Code { digits, left, period }) => {
                let left = u32::from(*left).saturating_sub(self.age / crate::TICKS);
                v.middle(rect(0, top + 20, v.right, 44), &DIGITS, INK, digits);
                let part = (left * 100 / u32::from((*period).max(1))) as u8;
                v.bar(rect(EDGE, top + 78, wide, 10), part, if left <= 5 { WARN } else { ACCENT });
                v.center(top + 98, &BODY, MUTE, &format!("{left} s"));
            }
            Some(_) => {
                let y = v.center(top + 6, &BODY, TEXT, v.say(Text::NoTime));
                v.button(rect(EDGE, y + 12, wide, BUTTON), Act::Yes, Look::Main, Text::SetTime);
            }
            None if self.item.kind == Kind::Text => {
                let top = if v.wide() { top + 8 } else { top + 30 };
                v.button(rect(EDGE, top, wide, 52), Act::Show, Look::Main, Text::Show);
                v.center(top + 66, &SMALL, MUTE, v.say(Text::ShowRule));
            }
            None => {}
        }
        v.button(left, Act::Pick(0), Look::Plain, Text::Rename);
        v.button(right, Act::Pick(1), Look::Danger, Text::Delete);
    }

    /// Text in a frame, with buttons when there is more of it.
    fn long(&self, v: &mut View, at: Rect, font: &Font, text: &str, hide: bool) {
        let most = ((at.w - 12) / font.step()) as usize;
        let count = split(text, most).count();
        let tools = hide || count as i32 * font.line() > at.h - 12;
        let frame = rect(at.x, at.y, at.w, if tools { at.h - 48 } else { at.h });
        v.round(frame, 8, FIELD);
        let fit = ((frame.h - 12) / font.line()) as usize;
        let top = self.top.min(count.saturating_sub(fit));
        for (i, line) in split(text, most).skip(top).take(fit).enumerate() {
            v.text(frame.x + 6, frame.y + 6 + i as i32 * font.line(), font, INK, line);
        }
        if tools {
            let wide = (at.w - 2 * GAP) / 3;
            let place = |i: i32| rect(at.x + i * (wide + GAP), at.bottom() - 40, wide, 40);
            if top > 0 {
                v.icon_button(place(0), Act::Up, Icon::Up, INK);
            }
            if top + fit < count {
                v.icon_button(place(1), Act::Down, Icon::Down, INK);
            }
            if hide {
                v.icon_button(place(2), Act::Show, Icon::Hidden, INK);
            }
        }
    }
}

impl Made {
    fn view(&self, v: &mut View, battery: Option<Battery>) {
        v.head(v.say(Text::Password), battery);
        let wide = v.w - 2 * EDGE;
        let high = if v.wide() { 56 } else { 84 };
        v.round(rect(EDGE, HEAD + 6, wide, high), 8, FIELD);
        for (i, line) in split(&self.text, ((wide - 16) / BODY.step()) as usize).enumerate() {
            v.text(EDGE + 8, HEAD + 14 + i as i32 * 20, &BODY, INK, line);
        }
        let [length, signs] = two(v, HEAD + high + 12);
        v.steps(length, 0, Text::Length, &format!("{}", self.length));
        v.steps(signs, 1, Text::Signs, v.say(SIGNS[self.signs].1));
        let (left, right) = halves(v);
        v.button(left, Act::Find, Look::Plain, Text::Another);
        v.button(right, Act::Yes, Look::Main, Text::Keep);
    }
}

/// "30 s", "5 min" or "4 h".
fn span(v: &View, seconds: u32) -> String {
    match seconds {
        0 => v.say(Text::Never).into(),
        1..60 => format!("{seconds} s"),
        60..3600 => format!("{} min", seconds / 60),
        _ => format!("{} {}", seconds / 3600, v.say(Text::Hours)),
    }
}

fn screen(v: &mut View, settings: &Settings, battery: Option<Battery>) {
    v.head(v.say(Text::Screen), battery);
    let [light, after] = two(v, HEAD + 6);
    v.steps(light, 0, Text::Light, &format!("{}%", u32::from(settings.light) * 10));
    let dark = span(v, settings.dark_after.into());
    v.steps(after, 1, Text::DarkAfter, &dark);
    let y = after.1 + 66;
    let now = v.say(DIRECTIONS[direction(settings)].0);
    v.row(y, Act::Pick(0), Some(Icon::Again), v.say(Text::Direction), now);
    v.row(y + ROW, Act::Pick(1), Some(Icon::Light), v.say(Text::SetUpPanel), v.say(Text::SetUpPanelMore));
}

fn power(v: &mut View, settings: &Settings, battery: Option<Battery>) {
    v.head(v.say(Text::LockAndPower), battery);
    let (lock, off) = (span(v, u32::from(settings.lock_after) * 60), span(v, u32::from(settings.off_after) * 60));
    let [first, second] = two(v, HEAD + 6);
    v.steps(first, 0, Text::LockAfter, &lock);
    v.steps(second, 1, Text::OffAfter, &off);
    let y = second.1 + 66;
    v.center(y + 6, &SMALL, MUTE, v.say(Text::OffRule));
    let state = match battery {
        Some(b) => format!("{}%   {}.{:02} V", b.percent, b.millivolts / 1000, b.millivolts % 1000 / 10),
        None => v.say(Text::NoBattery).into(),
    };
    v.middle(rect(EDGE, y + if v.wide() { 46 } else { 60 }, v.w - 2 * EDGE, 20), &BODY, TEXT, &state);
    v.button(low(v), Act::Yes, Look::Plain, Text::TurnOff);
}

fn wireless(v: &mut View, status: &Status) {
    v.head(v.say(Text::Wireless), status.battery);
    let ways = [
        (Radio::Off, v.say(Text::Off), v.say(Text::OffMore)),
        (Radio::Wifi, "Wi-Fi", v.say(Text::WifiMore)),
        (Radio::Bluetooth, "Bluetooth", v.say(Text::BluetoothMore)),
    ];
    if v.wide() {
        // So that the rule fits too.
        v.row = 40;
    }
    let row = v.row;
    for (i, (radio, title, detail)) in ways.into_iter().enumerate() {
        v.choice(HEAD + i as i32 * row, Act::Pick(i as u16), title, detail, status.radio == radio);
    }
    v.row(HEAD + 3 * row, Act::Pick(3), Some(Icon::Search), v.say(Text::ChooseNetwork), "");
    v.block(EDGE, HEAD + 4 * row + if v.wide() { 4 } else { 12 }, v.w - 2 * EDGE, &SMALL, MUTE, v.say(Text::WirelessRule));
}

fn signal(bars: u8) -> Text {
    match bars {
        0 | 1 => Text::Weak,
        2 => Text::Fair,
        _ => Text::Strong,
    }
}

fn clock(v: &mut View, ui: &Ui) {
    v.head(v.say(Text::Time), ui.status.battery);
    // The zone is under the time, or next to it.
    let (mut place, mut rule) = ((EDGE, HEAD + 96, v.w - 2 * EDGE), HEAD + 166);
    if v.wide() {
        v.beside(170);
        (place, rule) = ((v.right, HEAD + 12, 170 - EDGE), HEAD + 90);
    }
    match ui.status.time {
        Some(unix) => {
            let (date, clock) = time::show(unix, ui.settings.zone);
            v.middle(rect(0, HEAD + 14, v.right, 44), &DIGITS, INK, &clock);
            v.center(HEAD + 62, &BODY, MUTE, &date);
        }
        None => {
            v.center(HEAD + 24, &BODY, MUTE, v.say(Text::NoTime));
        }
    }
    let (sign, zone) = (if ui.settings.zone < 0 { '–' } else { '+' }, ui.settings.zone.unsigned_abs());
    let zone = format!("UTC{sign}{}:{:02}", zone / 4, zone % 4 * 15);
    v.steps(place, 0, Text::Zone, &zone);
    v.block(EDGE, rule, v.w - 2 * EDGE, &SMALL, MUTE, v.say(Text::TimeRule));
    v.button(low(v), Act::Yes, Look::Main, Text::SetTime);
}

fn about_page(v: &mut View, about: Option<&About>, battery: Option<Battery>) {
    v.head(v.say(Text::About), battery);
    let Some(about) = about else {
        return nothing(v, Text::Searching);
    };
    let kilobytes = |bytes: usize| bytes / 1024;
    let lines = [
        (Text::Version, about.version.clone()),
        (Text::Serial, about.serial.clone()),
        (Text::Items, format!("{}", about.items)),
        (Text::StorageUse, format!("{} / {} KB", kilobytes(about.used), kilobytes(about.total))),
        (Text::Network, about.network.clone()),
        (Text::Address, about.address.clone()),
        (Text::Memory, format!("{} KB", kilobytes(about.memory))),
    ];
    let across = if v.wide() { 2 } else { 1 };
    let wide = (v.w - 2 * EDGE - (across - 1) * GAP) / across;
    for (i, (name, value)) in lines.into_iter().filter(|(_, value)| !value.is_empty()).enumerate() {
        let i = i as i32;
        let (x, y) = (EDGE + i % across * (wide + GAP), HEAD + 8 + i / across * 38);
        v.text(x, y, &SMALL, MUTE, v.say(name));
        v.line(rect(x, y + 15, wide, 18), &BODY, INK, &value);
    }
}

impl Sure {
    fn view(&self, v: &mut View, ui: &Ui) {
        let (title, text, yes) = match &self.then {
            Then::Delete(..) => (Text::Delete, Text::DeleteRule, Text::Delete),
            Then::Unpair(_) => (Text::Remove, Text::UnpairRule, Text::Remove),
            Then::Radio(..) => (Text::Wireless, Text::RadioRule, Text::Change),
            Then::Erase => (Text::EraseAll, Text::EraseRule, Text::HoldToErase),
        };
        v.head(v.say(title), ui.status.battery);
        let mut y = HEAD + 14;
        if !self.about.is_empty() {
            v.line(rect(EDGE, y, v.w - 2 * EDGE, 22), &TITLE, INK, &self.about);
            y += 32;
        }
        v.block(EDGE, y, v.w - 2 * EDGE, &BODY, TEXT, v.say(text));
        if matches!(self.then, Then::Erase) {
            let (no, hold) = hold_places(v);
            v.hold_button(hold, ui.hold_part(), yes);
            v.button(no, Act::No, Look::Plain, Text::Cancel);
        } else {
            let (left, right) = halves(v);
            v.button(left, Act::No, Look::Plain, Text::Cancel);
            let look = if matches!(self.then, Then::Radio(..)) { Look::Main } else { Look::Danger };
            v.button(right, Act::Yes, look, yes);
        }
    }
}

/// What a computer wants, and who asks.
pub fn question(v: &mut View, question: &Question, held: u8) {
    let (title, text) = match question.ask {
        Ask::Sign => (Text::AskSign, Text::AskSignMore),
        Ask::PasskeyMake => (Text::AskPasskeyMake, Text::AskPasskeyMakeMore),
        Ask::PasskeyUse => (Text::AskPasskeyUse, Text::AskPasskeyUseMore),
        Ask::Export => (Text::AskExport, Text::AskExportMore),
        Ask::Danger => (Text::AskDanger, Text::AskDangerMore),
        Ask::Pair => (Text::AskPair, Text::AskPairMore),
        Ask::PasskeysErase => (Text::AskPasskeysErase, Text::EraseRule),
        Ask::EraseAll => (Text::EraseAll, Text::EraseRule),
    };
    v.fill(rect(0, 0, v.w, 4), if question.ask.hold() { BAD } else { ACCENT });
    let wide = v.w - 2 * EDGE;
    let start = if v.wide() { 10 } else { 14 };
    let mut y = v.block(EDGE, start, wide - 40, &TITLE, INK, v.say(title));
    v.text(v.w - EDGE - 32, start + 2, &SMALL, MUTE, &format!("{:>2} s", question.left));
    if !question.about.is_empty() {
        v.round(rect(EDGE, y + 6, wide, 46), 8, FIELD);
        // The end of a website tells whose it is, so it is never cut off.
        let font = if BODY.width(&question.about) > wide - 16 { &SMALL } else { &BODY };
        let lines = split(&question.about, ((wide - 16) / font.step()) as usize);
        let count = lines.count().min(2) as i32;
        let start = y + 6 + (46 - count * font.line()) / 2;
        for (i, line) in split(&question.about, ((wide - 16) / font.step()) as usize).take(2).enumerate() {
            v.text(EDGE + 8, start + i as i32 * font.line(), font, INK, line);
        }
        y += 56;
    }
    let (icon, name) = match &question.from {
        From::Cable => (Icon::Computer, v.say(Text::ByCable)),
        From::Wifi(name) => (Icon::Wifi, name.as_str()),
        From::Bluetooth(name) => (Icon::Bluetooth, name.as_str()),
    };
    v.icon(EDGE, y + 6, icon, ACCENT);
    v.line(rect(EDGE + 30, y + 6, wide - 30, 22), &BODY, INK, name);
    y += if v.wide() { 30 } else { 38 };
    if question.ask.hold() {
        v.block(EDGE, y, wide, &SMALL, MUTE, v.say(text));
        let (no, hold) = hold_places(v);
        v.hold_button(hold, held, Text::HoldToErase);
        return v.button(no, Act::No, Look::Plain, Text::Refuse);
    }
    let (left, right) = halves(v);
    v.button(left, Act::No, Look::Plain, Text::Refuse);
    v.button(right, Act::Yes, Look::Main, Text::Allow);
    // The third button is above the others, or next to the text.
    let mut room = wide;
    if question.ask == Ask::Sign {
        let mut above = rect(EDGE, left.y - BUTTON - GAP, wide, BUTTON);
        if v.wide() {
            above = rect(right.x - 6, above.y, right.w + 6, above.h);
            room = above.x - GAP - EDGE;
        }
        v.button(above, Act::Longer, Look::Plain, Text::AllowLonger);
    }
    v.block(EDGE, y, room, &SMALL, MUTE, v.say(text));
}

pub fn busy(v: &mut View, text: Text, status: &Status) {
    let top = if v.wide() { 40 } else { 80 };
    v.logo(top);
    v.center(top + 70, &TITLE, INK, v.say(text));
    if status.wait > 0 {
        let y = v.center(top + 104, &BODY, WARN, v.say(Text::WaitRule));
        v.center(y + 6, &BODY, WARN, &format!("{} s", status.wait));
    } else if let Some(part) = status.progress {
        v.bar(rect(30, top + 110, v.w - 60, 12), part, ACCENT);
    }
}

pub fn empty(v: &mut View) {
    let top = if v.wide() { 60 } else { 100 };
    v.icon((v.w - 22) / 2, top, Icon::Warning, BAD);
    let y = v.center(top + 34, &TITLE, INK, v.say(Text::BatteryEmpty));
    v.center(y + 8, &BODY, TEXT, v.say(Text::BatteryEmptyMore));
}

/// A line over the bottom of the page.
pub fn message(v: &mut View, text: Text, good: bool) {
    let text = v.say(text);
    let count = lines(text, ((v.w - 48) / BODY.step()) as usize).count() as i32;
    let high = count * BODY.line() + 20;
    let at = rect(EDGE, v.h - high - 6, v.w - 2 * EDGE, high);
    v.round(at, 8, if good { GOOD } else { WARN });
    v.block(at.x + 14, at.y + 10, at.w - 28, &BODY, ON_ACCENT, text);
}
