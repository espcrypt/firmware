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
    /// What the computers told, and the first one on the screen.
    Vaults(Option<Vec<Vault>>, Vec<String>, usize),
    Vault(Vault),
    NewVault(NewVault),
    Card(CardPage),
    /// More to do with the card, and how much is free.
    CardMenu(String, Option<(u32, u32)>),
    /// Something on the card, with the folder it is in.
    File(String, File),
    /// The text of a file, and its first line on the screen.
    Reading(String, Option<Secret>, usize),
    ToCard(Vec<(i64, Kind)>),
}

/// Where a list is that comes from the board in parts.
#[derive(Default)]
pub struct Place {
    pub top: usize,
    pub total: usize,
    pub ready: bool,
    /// The rows are of another place in the list.
    pub stale: bool,
}

pub struct List {
    pub group: Group,
    pub find: String,
    pub place: Place,
    pub rows: Vec<Item>,
    /// While somebody chooses more items at once.
    pub chosen: Option<Vec<(i64, Kind)>>,
}

impl List {
    pub fn new(group: Group) -> Self {
        Self { group, find: String::new(), place: Place::default(), rows: Vec::new(), chosen: None }
    }
}

impl Place {
    /// The rows are there; a list that became shorter goes back to its end.
    pub fn found(&mut self, total: usize, fit: usize) {
        (self.total, self.ready) = (total, true);
        let last = total.saturating_sub(fit);
        if self.top > last {
            (self.top, self.stale) = (last, true);
        }
    }
}

/// A folder of the memory card.
pub struct CardPage {
    /// "" is the card itself; others start with a /.
    pub folder: String,
    pub place: Place,
    pub rows: Vec<File>,
    /// Names in this folder, while somebody chooses more of them at once.
    pub chosen: Option<Vec<String>>,
    /// What will be copied to the folder that somebody opens now, or moved
    /// when the last is false.
    pub carry: Option<(Vec<String>, bool)>,
}

impl CardPage {
    pub fn new(folder: String) -> Self {
        Self { folder, place: Place::default(), rows: Vec::new(), chosen: None, carry: None }
    }

    pub fn open(&mut self, folder: String) {
        *self = Self { carry: self.carry.take(), ..Self::new(folder) };
    }
}

/// A vault that a computer will make.
pub struct NewVault {
    pub name: String,
    pub computers: Vec<String>,
    pub computer: usize,
    pub size: usize,
}

/// In megabytes.
pub const SIZES: [u32; 10] = [100, 500, 1_000, 2_000, 5_000, 10_000, 25_000, 50_000, 100_000, 250_000];

/// The files that the vault of a board can be read from.
pub const SEALED: &str = ".espcrypt";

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
    /// How many pages go with them.
    Delete(Vec<(i64, Kind)>, usize),
    DeleteFiles(Vec<String>, usize),
    Unpair([u8; 8]),
    Radio(Radio, Option<(String, Secret)>),
    Backup,
    Format,
    Erase,
}

impl Then {
    /// These need a button that is held down.
    fn hold(&self) -> bool {
        matches!(self, Then::Erase | Then::Format)
    }
}

/// The settings, and whether they are only there while the vault is open.
pub const MENU: [(Icon, Text, bool); 9] = [
    (Icon::Light, Text::Screen, false),
    (Icon::Language, Text::Language, false),
    (Icon::Power, Text::LockAndPower, false),
    (Icon::Chip, Text::About, false),
    (Icon::Trash, Text::EraseAll, false),
    (Icon::Wifi, Text::Wireless, true),
    (Icon::Computer, Text::Computers, true),
    (Icon::Clock, Text::Time, true),
    (Icon::Lock, Text::ChangePassphrase, true),
];

/// The ways the picture can be: whether it is on its side, and upside down.
/// The glass is upside down in the board when its USB connector is below, so
/// there `panel::TURNED` is the usual way.
pub const DIRECTIONS: [(Text, bool, bool); 4] = [
    (Text::Upright, false, false),
    (Text::Sideways, true, false),
    (Text::Upright, false, true),
    (Text::Sideways, true, true),
];

fn direction(settings: &Settings) -> usize {
    usize::from(settings.wide) | usize::from(settings.panel & panel::TURNED == 0) << 1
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
                    v.row(HEAD + i as i32 * ROW, Act::Pick(i as u16), icon, v.say(title), v.say(detail));
                }
            }
            Page::Made(made) => made.view(v, battery),
            Page::Menu(top) => {
                v.head(v.say(Text::Settings), battery);
                v.beside(TOOLS);
                let open = ui.status.lock == Lock::Open;
                let shown = || MENU.iter().enumerate().filter(|(_, (_, _, vault))| open || !vault);
                for (row, (i, (icon, title, _))) in shown().skip(*top).take(fit).enumerate() {
                    v.row(HEAD + row as i32 * ROW, Act::Pick(i as u16), *icon, v.say(*title), "");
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
                    v.row(HEAD + i as i32 * ROW, Act::Pick(i as u16), Icon::Wifi, &network.name, detail);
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
                    v.row(HEAD + i as i32 * ROW, Act::Pick(i as u16), Icon::Computer, &computer.label, "");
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
            Page::Vaults(rows, computers, top) => vaults(v, rows.as_deref(), !computers.is_empty(), *top, battery),
            Page::Vault(vault) => vault_page(v, vault, battery),
            Page::NewVault(new) => new.view(v, battery),
            Page::Card(page) => page.view(v, battery),
            Page::CardMenu(folder, space) => {
                v.head(v.say(Text::Card), battery);
                let last = if folder.is_empty() {
                    (Icon::Trash, Text::Format, v.say(Text::FormatMore))
                } else {
                    (Icon::Edit, Text::RenameFolder, "")
                };
                let rows =
                    [(Icon::Folder, Text::NewFolder, ""), (Icon::Keep, Text::Backup, v.say(Text::BackupMore)), last];
                for (i, (icon, title, detail)) in rows.into_iter().enumerate() {
                    v.row(HEAD + i as i32 * ROW, Act::Pick(i as u16), icon, v.say(title), detail);
                }
                if let Some((free, total)) = *space {
                    let y = HEAD + 3 * ROW + 14;
                    let used = 100 - (u64::from(free) * 100 / u64::from(total.max(1))) as u8;
                    v.bar(rect(EDGE, y, v.w - 2 * EDGE, 10), used, ACCENT);
                    let text = format!("{}: {} / {}", v.say(Text::Free), size(free.into(), 2), size(total.into(), 2));
                    v.text(EDGE, y + 16, &SMALL, MUTE, &text);
                }
            }
            Page::File(_, file) => file_page(v, file, battery),
            Page::Reading(name, text, top) => {
                v.head(name, battery);
                if let Some(text) = text {
                    let at = rect(EDGE, HEAD + 8, v.w - 2 * EDGE, v.h - HEAD - 8 - EDGE);
                    long(v, at, &BODY, text, *top, false);
                }
            }
            Page::ToCard(items) => {
                v.head(v.say(Text::ToCard), battery);
                let count = format!("{} {}", items.len(), v.say(Text::Chosen));
                v.line(rect(EDGE, HEAD + 10, v.w - 2 * EDGE, 22), &TITLE, INK, &count);
                v.block(EDGE, HEAD + 40, v.w - 2 * EDGE, &BODY, TEXT, v.say(Text::ToCardRule));
                let (left, right) = halves(v);
                v.button(left, Act::Move, Look::Plain, Text::Move);
                v.button(right, Act::Copy, Look::Main, Text::Copy);
            }
        }
    }
}

/// "3 B", "12 KB", "4 GB"; `unit` 0 is bytes, 1 kilobytes and 2 megabytes.
fn size(mut count: u64, mut unit: usize) -> String {
    let units = ["B", "KB", "MB", "GB", "TB"];
    let mut tenth = 0;
    while count >= 1000 && unit + 1 < units.len() {
        tenth = count % 1000 / 100;
        count /= 1000;
        unit += 1;
    }
    if tenth > 0 && count < 10 { format!("{count}.{tenth} {}", units[unit]) } else { format!("{count} {}", units[unit]) }
}

fn state(state: VaultState) -> (Text, Color) {
    match state {
        VaultState::Closed => (Text::VaultClosed, MUTE),
        VaultState::Open => (Text::VaultOpen, GOOD),
        VaultState::Busy => (Text::VaultBusy, WARN),
        VaultState::Failed => (Text::VaultFailed, BAD_HI),
    }
}

fn vaults(v: &mut View, rows: Option<&[Vault]>, make: bool, top: usize, battery: Option<Battery>) {
    v.head(v.say(Text::Vaults), battery);
    v.beside(TOOLS);
    let (fit, all) = (self::rows(v.wide()), rows.unwrap_or_default());
    for (i, vault) in all.iter().skip(top).take(fit).enumerate() {
        let icon = if vault.state == VaultState::Open { Icon::Open } else { Icon::Vault };
        let detail = format!("{} · {}", v.say(state(vault.state).0), vault.computer);
        v.row(HEAD + i as i32 * ROW, Act::Pick(i as u16), icon, &vault.name, &detail);
    }
    if all.is_empty() && rows.is_some() {
        nothing(v, if make { Text::Nothing } else { Text::NoVaults });
    }
    let [up, down] = scroll(top, all.len(), fit);
    let open = all.iter().any(|vault| vault.state == VaultState::Open);
    v.tools(&[up, down, open.then_some((Act::No, Icon::Lock)), make.then_some((Act::Add, Icon::Plus))]);
}

fn vault_page(v: &mut View, vault: &Vault, battery: Option<Battery>) {
    v.head(&vault.name, battery);
    let (text, color) = state(vault.state);
    let open = vault.state == VaultState::Open;
    let top = if v.wide() { HEAD + 14 } else { HEAD + 40 };
    v.round(rect((v.w - 64) / 2, top, 64, 64), 16, color.over(BG, 2));
    v.big_icon((v.w - 36) / 2, top + 14, if open { Icon::Open } else { Icon::Vault }, color);
    v.center(top + 74, &TITLE, color, v.say(text));
    v.middle(rect(EDGE, top + 98, v.w - 2 * EDGE, 20), &BODY, MUTE, &vault.computer);
    if vault.state != VaultState::Busy {
        let (act, text) = if open { (Act::No, Text::CloseIt) } else { (Act::Yes, Text::OpenIt) };
        v.button(low(v), act, Look::Main, text);
    }
}

impl NewVault {
    fn view(&self, v: &mut View, battery: Option<Battery>) {
        v.head(v.say(Text::NewVault), battery);
        v.line(rect(EDGE, HEAD + 8, v.w - 2 * EDGE, 22), &TITLE, INK, &self.name);
        let [first, second] = two(v, HEAD + 38);
        v.steps(first, 0, Text::Size, &size(SIZES[self.size].into(), 2));
        let computer = &self.computers[self.computer];
        let mut y = first.1 + 68;
        if self.computers.len() > 1 {
            v.steps(second, 1, Text::Computer, computer);
            y = second.1 + 68;
        } else {
            v.icon(second.0, second.1 + 26, Icon::Computer, BLUE);
            v.line(rect(second.0 + 32, second.1 + 26, second.2 - 32, 24), &BODY, INK, computer);
            y = y.max(second.1 + 62);
        }
        v.block(EDGE, y, v.w - 2 * EDGE, &SMALL, MUTE, v.say(Text::MakeVaultRule));
        v.button(low(v), Act::Yes, Look::Main, Text::Make);
    }
}

impl CardPage {
    fn view(&self, v: &mut View, battery: Option<Battery>) {
        let name = self.folder.rsplit('/').next().unwrap_or_default();
        match (&self.chosen, &self.carry) {
            (Some(chosen), _) => v.head(&format!("{} {}", chosen.len(), v.say(Text::Chosen)), battery),
            (None, Some((_, keep))) => v.head(v.say(if *keep { Text::CopyHere } else { Text::MoveHere }), battery),
            (None, None) if name.is_empty() => v.head(v.say(Text::Card), battery),
            (None, None) => v.head(name, battery),
        }
        v.beside(TOOLS);
        for (i, file) in self.rows.iter().enumerate() {
            let icon = match file.name.ends_with(SEALED) {
                _ if file.folder => Icon::Folder,
                true => Icon::Lock,
                false => Icon::File,
            };
            let detail = if file.folder { v.say(Text::Folder).into() } else { size(file.bytes.into(), 0) };
            let chosen = self.chosen.as_ref().map(|c| c.contains(&file.name));
            v.marked_row(HEAD + i as i32 * ROW, Act::Pick(i as u16), icon, (&file.name, &detail), chosen);
        }
        if self.place.ready && self.rows.is_empty() {
            nothing(v, Text::CardEmpty);
        }
        let [up, down] = scroll(self.place.top, self.place.total, rows(v.wide()));
        let some = !self.rows.is_empty();
        if let Some(chosen) = &self.chosen {
            let on = |act, icon| (!chosen.is_empty()).then_some((act, icon));
            let [copy, carry, delete] =
                [on(Act::Copy, Icon::Copy), on(Act::Move, Icon::Move), on(Act::Delete, Icon::Trash)];
            v.tools(&[up, down, copy, carry, delete]);
        } else if self.carry.is_some() {
            v.tools(&[up, down, Some((Act::No, Icon::Cancel)), Some((Act::Yes, Icon::Check))]);
        } else {
            let more = self.place.ready.then_some((Act::Add, Icon::Plus));
            v.tools(&[up, down, some.then_some((Act::Choose, Icon::Choose)), more]);
        }
    }
}

fn file_page(v: &mut View, file: &File, battery: Option<Battery>) {
    v.head(v.say(if file.folder { Text::Folder } else { Text::Card }), battery);
    let wide = v.w - 2 * EDGE;
    v.line(rect(EDGE, HEAD + 6, wide, 22), &TITLE, INK, &file.name);
    if !file.folder {
        v.line(rect(EDGE, HEAD + 28, wide, 18), &SMALL, MUTE, &size(file.bytes.into(), 0));
    }
    let first = if file.name.ends_with(SEALED) { None } else { Some((Act::Show, Icon::Eye, Text::Look)) };
    let into = Some((Act::Yes, Icon::Keep, Text::IntoVault));
    let rest = [
        Some((Act::Copy, Icon::Copy, Text::Copy)),
        Some((Act::Move, Icon::Move, Text::Move)),
        Some((Act::Pick(0), Icon::Edit, Text::Rename)),
        Some((Act::Delete, Icon::Trash, Text::Delete)),
    ];
    let tiles: Vec<_> = [first, into].into_iter().chain(rest).flatten().collect();
    let at = rect(EDGE, HEAD + 52, wide, v.h - HEAD - 52 - EDGE);
    v.tiles(at, if v.wide() { 3 } else { 2 }, &tiles);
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
            (Act::Pick(0), Icon::Password, Text::Texts),
            (Act::Pick(1), Icon::Clock, Text::Codes),
            (Act::Pick(2), Icon::Key, Text::Keys),
            (Act::Pick(3), Icon::Finger, Text::Passkeys),
            (Act::Pick(4), Icon::Vault, Text::Vaults),
            (Act::Pick(5), Icon::Card, Text::Card),
        ];
        let wide = v.w - 2 * EDGE;
        let high = v.h - HEAD - EDGE - GAP - BUTTON;
        v.tiles(rect(EDGE, HEAD, wide, high), if v.wide() { 3 } else { 2 }, &tiles);
        let y = HEAD + high + GAP;
        v.icon_button(rect(EDGE, y, 56, BUTTON), Act::Pick(6), Icon::Settings, TEXT);
        v.wide_button(rect(EDGE + 56 + GAP, y, wide - 56 - GAP, BUTTON), Act::Pick(7), Icon::Lock, Text::Lock);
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
        match &self.chosen {
            Some(chosen) => v.head(&format!("{} {}", chosen.len(), v.say(Text::Chosen)), battery),
            None if self.find.is_empty() => v.head(title, battery),
            None => v.head(&format!("“{}”", self.find), battery),
        }
        v.beside(TOOLS);
        for (i, item) in self.rows.iter().enumerate() {
            let icon = match item.kind {
                Kind::Text => Icon::Password,
                Kind::Code => Icon::Clock,
                Kind::Ssh => Icon::Key,
                Kind::Key => Icon::Shield,
                Kind::Passkey => Icon::Finger,
            };
            let chosen = self.chosen.as_ref().map(|c| c.contains(&(item.id, item.kind)));
            v.marked_row(HEAD + i as i32 * ROW, Act::Pick(i as u16), icon, (&item.label, &item.detail), chosen);
        }
        if self.place.ready && self.rows.is_empty() {
            nothing(v, match self.group {
                _ if !self.find.is_empty() => Text::NotFound,
                Group::Passkeys => Text::NoPasskeys,
                _ => Text::Nothing,
            });
        }
        let fit = rows(v.wide());
        let [up, down] = scroll(self.place.top, self.place.total, fit);
        if let Some(chosen) = &self.chosen {
            let some = !chosen.is_empty();
            // Passkeys only leave the board in a backup of everything.
            let card = some && self.group != Group::Passkeys;
            let card = card.then_some((Act::Copy, Icon::Card));
            return v.tools(&[up, down, card, some.then_some((Act::Delete, Icon::Trash))]);
        }
        let find = self.place.total > fit || !self.find.is_empty();
        v.tools(&[
            up,
            down,
            find.then_some((Act::Find, Icon::Search)),
            (!self.rows.is_empty()).then_some((Act::Choose, Icon::Choose)),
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
        // Passkeys only leave the board in a backup of everything.
        let card = (self.item.kind != Kind::Passkey).then_some((Act::Copy, Icon::Card));
        v.beside(TOOLS);
        v.tools(&[Some((Act::Pick(0), Icon::Edit)), card, Some((Act::Pick(1), Icon::Trash))]);
        let end = v.h - if v.wide() { EDGE } else { 52 };
        let wide = v.right - 2 * EDGE;
        v.line(rect(EDGE, HEAD + 6, wide, 22), &TITLE, INK, &self.item.label);
        v.line(rect(EDGE, HEAD + 28, wide, 18), &SMALL, MUTE, &self.item.detail);
        let top = HEAD + 54;
        match &self.open {
            Some(Reply::Text(text)) => long(v, rect(EDGE, top, wide, end - top), &BODY, text, self.top, true),
            Some(Reply::Public(text)) => long(v, rect(EDGE, top, wide, end - top), &SMALL, text, self.top, false),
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
    }
}

/// Text in a frame, with buttons when there is more of it.
fn long(v: &mut View, at: Rect, font: &Font, text: &str, top: usize, hide: bool) {
    let most = ((at.w - 12) / font.step()) as usize;
    let count = split(text, most).count();
    let tools = hide || count as i32 * font.line() > at.h - 12;
    let frame = rect(at.x, at.y, at.w, if tools { at.h - 48 } else { at.h });
    v.round(frame, 8, FIELD);
    let fit = ((frame.h - 12) / font.line()) as usize;
    let top = top.min(count.saturating_sub(fit));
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
    v.row(y, Act::Pick(0), Icon::Again, v.say(Text::Direction), now);
    v.row(y + ROW, Act::Pick(1), Icon::Edit, v.say(Text::SetUpPanel), v.say(Text::SetUpPanelMore));
}

fn power(v: &mut View, settings: &Settings, battery: Option<Battery>) {
    v.head(v.say(Text::LockAndPower), battery);
    let (lock, off) = (span(v, u32::from(settings.lock_after) * 60), span(v, u32::from(settings.off_after) * 60));
    let [first, second] = two(v, HEAD + 6);
    v.steps(first, 0, Text::LockAfter, &lock);
    v.steps(second, 1, Text::OffAfter, &off);
    let y = second.1 + 66;
    let rule = match battery {
        None => Text::StaysOn,
        Some(b) if b.cable => Text::OnCable,
        _ => Text::OffRule,
    };
    v.center(y + 6, &SMALL, MUTE, v.say(rule));
    if let Some(b) = battery {
        let mut state = format!("{}%   {}.{:02} V", b.percent, b.millivolts / 1000, b.millivolts % 1000 / 10);
        if b.cable {
            state = format!("{state}   {}", v.say(if b.percent == 100 { Text::Charged } else { Text::Charging }));
        }
        let line = rect(EDGE, y + if v.wide() { 46 } else { 60 }, v.w - 2 * EDGE, 20);
        v.middle(line, &BODY, if b.cable { GOOD } else { TEXT }, &state);
    }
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
    v.row(HEAD + 3 * row, Act::Pick(3), Icon::Search, v.say(Text::ChooseNetwork), "");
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
            Then::Delete(..) | Then::DeleteFiles(..) => (Text::Delete, Text::DeleteRule, Text::Delete),
            Then::Unpair(_) => (Text::Remove, Text::UnpairRule, Text::Remove),
            Then::Radio(..) => (Text::Wireless, Text::RadioRule, Text::Change),
            Then::Backup => (Text::Backup, Text::BackupRule, Text::Make),
            Then::Format => (Text::Format, Text::FormatRule, Text::HoldToErase),
            Then::Erase => (Text::EraseAll, Text::EraseRule, Text::HoldToErase),
        };
        v.head(v.say(title), ui.status.battery);
        let mut y = HEAD + 14;
        if !self.about.is_empty() {
            v.line(rect(EDGE, y, v.w - 2 * EDGE, 22), &TITLE, INK, &self.about);
            y += 32;
        }
        v.block(EDGE, y, v.w - 2 * EDGE, &BODY, TEXT, v.say(text));
        if self.then.hold() {
            let (no, hold) = hold_places(v);
            v.hold_button(hold, ui.hold_part(), yes);
            v.button(no, Act::No, Look::Plain, Text::Cancel);
        } else {
            let (left, right) = halves(v);
            v.button(left, Act::No, Look::Plain, Text::Cancel);
            let good = matches!(self.then, Then::Radio(..) | Then::Backup);
            let look = if good { Look::Main } else { Look::Danger };
            v.button(right, Act::Yes, look, yes);
        }
    }
}

/// What a computer wants, and who asks.
pub fn question(v: &mut View, question: &Question, held: u8) {
    let (picture, title, text) = match question.ask {
        Ask::Sign => (Icon::Key, Text::AskSign, Text::AskSignMore),
        Ask::PasskeyMake => (Icon::Finger, Text::AskPasskeyMake, Text::AskPasskeyMakeMore),
        Ask::PasskeyUse => (Icon::Finger, Text::AskPasskeyUse, Text::AskPasskeyUseMore),
        Ask::Export => (Icon::Key, Text::AskExport, Text::AskExportMore),
        Ask::Danger => (Icon::Warning, Text::AskDanger, Text::AskDangerMore),
        Ask::Pair => (Icon::Computer, Text::AskPair, Text::AskPairMore),
        Ask::Extension => (Icon::Extension, Text::AskExtension, Text::AskExtensionMore),
        Ask::Fill => (Icon::Password, Text::AskFill, Text::AskFillMore),
        Ask::VaultOpen => (Icon::Vault, Text::AskVaultOpen, Text::AskVaultOpenMore),
        Ask::VaultMake => (Icon::Vault, Text::AskVaultMake, Text::AskVaultMakeMore),
        Ask::VaultDelete => (Icon::Trash, Text::AskVaultDelete, Text::AskVaultDeleteMore),
        Ask::Update => (Icon::Computer, Text::AskUpdate, Text::AskUpdateMore),
        Ask::Action => (Icon::Action, Text::AskAction, Text::AskActionMore),
        Ask::PasskeysErase => (Icon::Trash, Text::AskPasskeysErase, Text::AskPasskeysEraseMore),
        Ask::EraseAll => (Icon::Trash, Text::AskEraseAll, Text::AskEraseAllMore),
    };
    let color = if question.ask.hold() { BAD } else { picture.color() };
    v.fill(rect(0, 0, v.w, 4), color);
    let wide = v.w - 2 * EDGE;
    let start = 12;
    v.round(rect(EDGE, start, 44, 44), 12, color.over(BG, 3));
    v.big_icon(EDGE + 4, start + 4, picture, color);
    let least = start + 48;
    // One line stands next to the middle of the icon.
    let text_wide = wide - 52 - 32;
    let count = lines(v.say(title), (text_wide / TITLE.step()) as usize).count() as i32;
    let first = start + (44 - count.min(2) * TITLE.line()) / 2;
    let mut y = v.block(EDGE + 52, first, text_wide, &TITLE, INK, v.say(title)).max(least);
    v.text(v.w - EDGE - 28, start, &SMALL, MUTE, &format!("{:>2} s", question.left));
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
    // This one is too long for one line.
    if text == Text::Updating {
        v.center(top + 70, &BODY, INK, v.say(text));
        return;
    }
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
    v.big_icon((v.w - 36) / 2, top - 10, Icon::Warning, BAD);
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
