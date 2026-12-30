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
    ui::{Goal, SHOWN, Ui},
};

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
    /// A secret in large letters, until it goes away by itself.
    Secret(Shown),
    /// Whether to type a password or to have one made, and what it is for.
    New(For),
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
    Remotes(Remotes),
    Remote(Remote),
    /// The listening tools: what is in the air around the board.
    Tools(Tools),
    NewVault(NewVault),
    Card(CardPage),
    /// Something on the card, with the folder it is in.
    File(String, File),
    /// The text of a file or a note, and its first line on the screen.
    Reading(String, Option<Secret>, usize),
    ToCard(Vec<(i64, Kind)>),
    /// What can be done on the page under this one.
    Actions(Actions),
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

impl Place {
    /// The rows are there; a list that became shorter goes back to its end.
    pub fn found(&mut self, total: usize) {
        (self.total, self.ready) = (total, true);
        let last = total.saturating_sub(FIT);
        if self.top > last {
            (self.top, self.stale) = (last, true);
        }
    }

    fn scroll(&self) -> (bool, bool) {
        scroll(self.top, self.total)
    }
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

/// The vaults, machines or servers of the computers.
pub struct Remotes {
    pub sort: Sort,
    pub rows: Option<Vec<Remote>>,
    pub top: usize,
    /// The computers that can make a vault.
    pub able: Vec<String>,
    /// There is a computer that tells about these.
    pub heard: bool,
}

/// The listening tools: the devices in the air, by their strength.
pub struct Tools {
    pub band: Band,
    pub devices: Option<Vec<Device>>,
    pub attacks: u32,
    /// False when wireless is on and the radio cannot listen.
    pub listening: bool,
    pub top: usize,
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
    /// What is in it, once the board gave that.
    pub open: Option<Reply>,
    /// Ticks since then.
    pub age: u32,
    /// The first line of a long text.
    pub top: usize,
}

impl ItemPage {
    pub fn new(item: Item) -> Self {
        Self { item, open: None, age: 0, top: 0 }
    }

    /// The seconds that the code on this page is still good for.
    pub fn code_left(&self) -> Option<u32> {
        let left = match &self.open {
            Some(Reply::Code { left, .. }) => *left,
            Some(Reply::Login(Login { code: Some((_, left, _)), .. })) => *left,
            _ => return None,
        };
        Some(u32::from(left).saturating_sub(self.age / crate::TICKS))
    }
}

pub struct Shown {
    pub title: String,
    pub text: Option<Secret>,
    pub age: u32,
    pub top: usize,
}

/// What a new password is for.
#[derive(Clone)]
pub enum For {
    Login { title: String, username: String },
    Static(String),
    /// One that is there already.
    Change(i64),
}

/// A password that the board makes.
pub struct Made {
    pub what: For,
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
    pub fn new(what: For, board: &mut dyn Board) -> Self {
        let mut made = Self { what, text: Secret::default(), length: 20, signs: 0 };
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
    DeleteRemote(Remote),
    Unpair([u8; 8]),
    Radio(Radio, Option<(String, Secret)>),
    Backup,
    Format,
    Erase,
}

impl Then {
    /// These need a button that is held down.
    fn hold(&self) -> bool {
        matches!(self, Then::Erase | Then::Format | Then::DeleteRemote(_))
    }
}

/// Every one of them is a text that the page below knows.
pub struct Actions {
    pub title: String,
    pub rows: Vec<Text>,
    /// How much is free on the card, and of how much, once that is known.
    pub space: Option<(u32, u32)>,
}

/// The settings, and whether they are only there while the vault is open.
const MENU: [(Text, bool); 11] = [
    (Text::Screen, false),
    (Text::LockAndPower, false),
    (Text::Wireless, true),
    (Text::Computers, true),
    (Text::Inside, true),
    (Text::Tools, false),
    (Text::Time, true),
    (Text::ChangePassphrase, true),
    (Text::Language, false),
    (Text::About, false),
    (Text::EraseAll, false),
];

pub fn menu(open: bool) -> impl Iterator<Item = Text> {
    MENU.into_iter().filter(move |(_, vault)| open || !vault).map(|(text, _)| text)
}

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
    /// It goes away with the light of the screen: what somebody typed or
    /// looked at does not come back with a touch.
    pub fn private(&self) -> bool {
        match self {
            Page::Type(typing) => typing.secret,
            Page::Made(_) | Page::PairCode(_) | Page::Reading(..) | Page::Secret(_) => true,
            _ => false,
        }
    }

    pub fn view(&self, v: &mut View, ui: &Ui) {
        match self {
            Page::Languages => {
                v.head(v.say(Text::Language), None);
                v.list(HEAD, LANGUAGES.len());
                for (i, (language, name)) in LANGUAGES.iter().enumerate() {
                    v.choice(i, name, "", *language == ui.settings.language);
                }
            }
            Page::Colours => colours(v, ui.take_part()),
            Page::Cross(seen, now) => cross(v, seen.len(), now.is_some()),
            Page::Home => home(v, &ui.status),
            Page::Type(typing) => typing.view(v),
            Page::List(list) => list.view(v),
            Page::Item(page) => page.view(v),
            Page::Secret(shown) => shown.view(v),
            Page::New(_) => {
                v.head(v.say(Text::Password), None);
                v.list(HEAD, 2);
                for (i, text) in [Text::TypeText, Text::MakePassword].into_iter().enumerate() {
                    v.row(i, Act::Say(text), entry(v, text));
                }
            }
            Page::Made(made) => made.view(v),
            Page::Menu(top) => menu_page(v, ui, *top),
            Page::Screen => screen(v, &ui.settings),
            Page::Direction => {
                v.head(v.say(Text::Direction), None);
                let now = direction(&ui.settings);
                v.list(HEAD, DIRECTIONS.len());
                for (i, (name, _, turned)) in DIRECTIONS.into_iter().enumerate() {
                    let detail = if turned { v.say(Text::UpsideDown) } else { "" };
                    v.choice(i, v.say(name), detail, i == now);
                }
            }
            Page::Power => power(v, &ui.settings, ui.status.battery),
            Page::Wireless => wireless(v, &ui.status),
            Page::Networks(networks, top) => {
                v.head(v.say(Text::Networks), None);
                v.beside(TOOLS);
                let found = networks.as_deref().unwrap_or_default();
                v.list(HEAD, found.iter().skip(*top).take(FIT).count());
                for (i, network) in found.iter().skip(*top).take(FIT).enumerate() {
                    let detail = v.say(if network.open { Text::OpenNetwork } else { signal(network.bars) });
                    let row = Row { icon: Some(Icon::Wifi), title: &network.name, detail, next: true, ..Row::default() };
                    v.row(i, Act::Pick(i as u16), row);
                }
                match networks {
                    None => nothing(v, None, Text::Searching),
                    Some(n) if n.is_empty() => nothing(v, Some(Icon::Wifi), Text::NoNetworks),
                    _ => {}
                }
                let tools = [(Text::Find, Look::Plain), (Text::TypeName, Look::Plain)];
                let tools = if networks.is_some() { &tools[..] } else { &tools[1..] };
                v.tools(tools, scroll(*top, networks.as_ref().map_or(0, Vec::len)));
            }
            Page::Computers(computers, top) => {
                v.head(v.say(Text::Computers), computers.is_some().then_some(Text::New));
                let count = computers.as_ref().map_or(0, Vec::len);
                if count > FIT {
                    v.beside(TOOLS);
                }
                let known = computers.as_deref().unwrap_or_default();
                v.list(HEAD, known.iter().skip(*top).take(FIT).count());
                for (i, computer) in known.iter().skip(*top).take(FIT).enumerate() {
                    let row = Row { icon: Some(Icon::Machine), title: &computer.label, next: true, ..Row::default() };
                    v.row(i, Act::Pick(i as u16), row);
                }
                if computers.is_none() {
                    nothing(v, None, Text::Searching);
                } else if known.is_empty() {
                    nothing(v, Some(Icon::Machine), Text::NoComputers);
                }
                v.tools(&[], scroll(*top, count));
            }
            Page::PairCode(code) => pair_code(v, code),
            Page::Time => clock(v, ui),
            Page::About(about) => about_page(v, about.as_ref()),
            Page::Sure(sure) => sure.view(v, ui),
            Page::Remotes(page) => page.view(v),
            Page::Tools(page) => page.view(v),
            Page::Remote(remote) => remote_page(v, remote),
            Page::NewVault(new) => new.view(v),
            Page::Card(page) => page.view(v),
            Page::File(_, file) => file_page(v, file),
            Page::Reading(name, text, top) => {
                v.head(name, None);
                match text {
                    Some(text) => long(v, under_head(v), &BODY, text, *top, true),
                    None => nothing(v, None, Text::Searching),
                }
            }
            Page::ToCard(items) => {
                v.head(v.say(Text::ToCard), None);
                let count = format!("{} {}", items.len(), v.say(Text::Chosen));
                let y = about(v, Icon::Download, &count, false);
                v.block(EDGE + 2, y, v.w - 2 * EDGE - 4, &BODY, TEXT, v.say(Text::ToCardRule));
                let (left, right) = halves(v);
                v.button(left, Act::Say(Text::Move), Look::Plain, Text::Move);
                v.button(right, Act::Say(Text::Copy), Look::Main, Text::Copy);
            }
            Page::Actions(page) => page.view(v),
        }
    }
}

/// All of the page under its title.
fn under_head(v: &View) -> Rect {
    rect(EDGE, HEAD, v.w - 2 * EDGE, v.h - HEAD - EDGE)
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

/// What belongs to these words.
fn icon(text: Text) -> Icon {
    match text {
        Text::Logins | Text::ToLogins | Text::ChangePassword | Text::TypeText => Icon::Password,
        Text::Codes | Text::Time | Text::SetTime => Icon::Clock,
        Text::Passkeys => Icon::Key,
        Text::Keys | Text::ChangePassphrase | Text::MakePassword => Icon::Shield,
        Text::Static => Icon::Code,
        Text::Vaults => Icon::Disk,
        Text::Machines | Text::Screen | Text::Computers => Icon::Machine,
        Text::Servers | Text::Inside => Icon::Server,
        Text::Card | Text::NewFolder | Text::Move => Icon::Folder,
        Text::Settings | Text::Direction | Text::SetUpPanel => Icon::Sliders,
        Text::Lock | Text::IntoVault => Icon::Lock,
        Text::LockAndPower | Text::TurnOff => Icon::Power,
        Text::Wireless | Text::ChooseNetwork => Icon::Wifi,
        Text::Language => Icon::List,
        Text::Delete | Text::EraseAll | Text::Format => Icon::Trash,
        Text::ToCard => Icon::Download,
        Text::Backup => Icon::Sync,
        Text::Copy => Icon::Copy,
        Text::Look | Text::Colour => Icon::Eye,
        Text::ChangeName | Text::ChangeUsername | Text::Rename | Text::RenameFolder => Icon::Edit,
        _ => Icon::Info,
    }
}

/// A row that says what a touch on it does.
fn entry(v: &View, text: Text) -> Row<'static> {
    let danger = matches!(text, Text::Delete | Text::EraseAll | Text::Format);
    Row { icon: Some(icon(text)), title: v.say(text), next: !danger, danger, ..Row::default() }
}

/// What a page is about, with its icon. Gives where the text under it goes.
fn about(v: &mut View, icon: Icon, name: &str, danger: bool) -> i32 {
    let at = rect(EDGE, HEAD, 38, 38);
    v.round(at, 9, if danger { BAD_SOFT } else { SOFT });
    v.icon(at, icon, if danger { BAD_INK } else { ACCENT });
    let font = if TITLE.width(name) <= v.w - 2 * EDGE - 48 { &TITLE } else { &BODY };
    v.line(rect(EDGE + 48, HEAD, v.w - 2 * EDGE - 48, 38), font, INK, name);
    HEAD + 46
}

impl Actions {
    fn view(&self, v: &mut View) {
        v.head(&self.title, None);
        v.list(HEAD, self.rows.len());
        for (i, text) in self.rows.iter().enumerate() {
            v.row(i, Act::Say(*text), entry(v, *text));
        }
        if let Some((free, total)) = self.space {
            let y = HEAD + self.rows.len() as i32 * v.row_high() + 16;
            let used = 100 - (u64::from(free) * 100 / u64::from(total.max(1))).min(100) as u8;
            v.bar(rect(EDGE + 2, y, v.w - 2 * EDGE - 4, 6), used, ACCENT);
            let text = format!("{}: {} / {}", v.say(Text::Free), size(free.into(), 2), size(total.into(), 2));
            v.text(EDGE + 2, y + 12, &SMALL, MUTE, &text);
        }
    }
}

/// How it is with a vault, a machine or a server, and whether that is good to
/// see at once.
fn state(remote: &Remote) -> (Text, bool) {
    let machine = remote.sort == Sort::Machine;
    let text = match (remote.busy, remote.sort, remote.state) {
        (Some(Wish::Open), ..) if machine => Text::Starting,
        (Some(Wish::Open), ..) => Text::Opening,
        (Some(Wish::Close), ..) if machine => Text::Stopping,
        (Some(Wish::Close), ..) => Text::Closing,
        (Some(Wish::Delete), ..) => Text::Removing,
        (Some(Wish::Check), ..) => Text::Checking,
        (None, _, State::Unknown) => Text::Unknown,
        (None, Sort::Vault, State::On) => Text::VaultOpen,
        (None, Sort::Vault, State::Off) => Text::VaultClosed,
        (None, Sort::Machine, State::On) => Text::On,
        (None, Sort::Machine, State::Off) => Text::Stopped,
        (None, Sort::Server, State::On) => Text::Online,
        (None, Sort::Server, State::Off) => Text::Offline,
    };
    (text, remote.busy.is_some() || remote.state == State::On)
}

fn remote_icon(remote: &Remote) -> Icon {
    match remote.sort {
        Sort::Vault if remote.state == State::On => Icon::Unlock,
        Sort::Vault => Icon::Disk,
        Sort::Machine => Icon::Machine,
        Sort::Server => Icon::Server,
    }
}

/// Where it is, on one line.
fn whereabouts(remote: &Remote) -> String {
    if remote.at.is_empty() { remote.computer.clone() } else { format!("{} · {}", remote.at, remote.computer) }
}

impl Remotes {
    fn view(&self, v: &mut View) {
        let title = match self.sort {
            Sort::Vault => Text::Vaults,
            Sort::Machine => Text::Machines,
            Sort::Server => Text::Servers,
        };
        let make = self.sort == Sort::Vault && !self.able.is_empty();
        v.head(v.say(title), make.then_some(Text::New));
        let all = self.rows.as_deref().unwrap_or_default();
        let open = self.sort == Sort::Vault && all.iter().any(|row| row.state == State::On);
        let tools = [(Text::CloseThem, Look::Plain)];
        let tools = if open { &tools[..] } else { &[] };
        if open || all.len() > FIT {
            v.beside(TOOLS);
        }
        v.list(HEAD, all.iter().skip(self.top).take(FIT).count());
        for (i, remote) in all.iter().skip(self.top).take(FIT).enumerate() {
            let (text, lit) = state(remote);
            let value = v.say(text);
            let detail = whereabouts(remote);
            let icon = Some(remote_icon(remote));
            let row = Row { icon, dim: !lit, title: &remote.name, detail: &detail, value, lit, ..Row::default() };
            v.row(i, Act::Pick(i as u16), row);
        }
        let none = match self.sort {
            Sort::Vault => Icon::Disk,
            Sort::Machine => Icon::Machine,
            Sort::Server => Icon::Server,
        };
        if self.rows.is_none() {
            nothing(v, None, Text::Searching);
        } else if all.is_empty() {
            nothing(v, Some(none), match (self.heard, self.sort) {
                (true, _) => Text::NoneThere,
                (false, Sort::Vault) => Text::NoRemotes,
                (false, _) if self.able.is_empty() => Text::NoRemotes,
                (false, _) => Text::OldApp,
            });
        }
        v.tools(tools, scroll(self.top, all.len()));
    }
}

/// A readable address: the last three bytes, which are of the maker, in the
/// way people know them.
fn mac_tail(mac: &[u8; 6]) -> String {
    format!("{:02X}:{:02X}:{:02X}", mac[3], mac[4], mac[5])
}

impl Tools {
    fn view(&self, v: &mut View) {
        v.head(v.say(Text::Tools), None);
        let wifi = self.band == Band::Wifi;
        let tools = [
            (Text::Wifi, if wifi { Look::Main } else { Look::Plain }),
            (Text::Mesh, if wifi { Look::Plain } else { Look::Main }),
        ];
        let all = self.devices.as_deref().unwrap_or_default();
        v.beside(TOOLS);
        let mut y = HEAD;
        if self.attacks > 0 {
            let narrow = if v.wide() { TOOLS } else { 0 };
            let at = rect(EDGE, y, v.w - 2 * EDGE - narrow, 30);
            v.round(at, 9, BAD_SOFT);
            let text = format!("{} ({})", v.say(Text::UnderAttack), self.attacks);
            v.line(at.smaller(8), &SMALL, BAD_INK, &text);
            y += 36;
        }
        v.list(y, all.iter().skip(self.top).take(FIT).count());
        for (i, d) in all.iter().skip(self.top).take(FIT).enumerate() {
            let icon = Some(if d.mesh { Icon::Chip } else if d.access { Icon::Wifi } else { Icon::Machine });
            let title = mac_tail(&d.mac);
            let detail = format!("{} {} · {}", v.say(Text::Channel), d.channel, d.packets);
            let value = format!("{} dBm", d.rssi);
            let strong = d.bar >= 50;
            let row = Row { icon, dim: !strong, title: &title, detail: &detail, value: &value, lit: strong, danger: d.attacks > 0, ..Row::default() };
            v.row(i, Act::Pick(i as u16), row);
        }
        if !self.listening {
            nothing(v, Some(Icon::Wifi), Text::WirelessOffFirst);
        } else if self.devices.is_none() || all.is_empty() {
            nothing(v, Some(Icon::Wifi), if self.devices.is_none() { Text::Listening } else { Text::NoDevices });
        }
        v.tools(&tools, scroll(self.top, all.len()));
    }
}

fn remote_page(v: &mut View, remote: &Remote) {
    let delete = remote.sort == Sort::Vault && remote.busy.is_none() && remote.state == State::Off;
    v.head(&remote.name, delete.then_some(Text::Delete));
    let (text, lit) = state(remote);
    // The icon with how it is under it, or next to it.
    let (mark, x, mut y) = match v.wide() {
        true => (rect(EDGE + 6, HEAD + 6, 72, 72), EDGE + 94, HEAD + 10),
        false => (rect((v.w - 72) / 2, HEAD + 16, 72, 72), EDGE, HEAD + 96),
    };
    let wide = v.w - EDGE - x;
    let write = |v: &mut View, y: i32, font: &'static Font, tone: Tone, text: &str| {
        let left = if v.wide() { x } else { x + (wide - font.width(text)).max(0) / 2 };
        v.line(rect(left, y, wide, font.line()), font, tone, text);
        y + font.line()
    };
    v.round(mark, 18, if lit { SOFT } else { RAISED });
    v.large_icon(mark, remote_icon(remote), if lit { ACCENT } else { MUTE });
    y = write(v, y, &TITLE, if lit { ACCENT } else { INK }, v.say(text)) + 2;
    y = write(v, y, &BODY, MUTE, &whereabouts(remote)) + 4;
    if remote.busy.is_some() {
        return;
    }
    let low = low(v);
    let room = (low.y - y) / SMALL.line();
    for line in lines(&remote.why, &SMALL, wide).take(room.max(0) as usize) {
        y = write(v, y, &SMALL, BAD_INK, line);
    }
    // One that could not be made is not there.
    if remote.id.is_empty() {
        return;
    }
    let text = match (remote.sort, remote.state) {
        (Sort::Server, _) => Text::CheckIt,
        (Sort::Vault, State::On) => Text::CloseIt,
        (Sort::Vault, _) => Text::OpenIt,
        (Sort::Machine, State::On) => Text::StopIt,
        (Sort::Machine, _) => Text::StartIt,
    };
    v.button(low, Act::Yes, Look::Main, text);
}

impl NewVault {
    fn view(&self, v: &mut View) {
        v.head(v.say(Text::NewVault), None);
        let y = about(v, Icon::Disk, &self.name, false);
        let [first, second] = two(v, y - 2);
        v.steps(first, 0, Text::Size, &size(SIZES[self.size].into(), 2));
        let computer = &self.computers[self.computer];
        let y;
        if self.computers.len() > 1 {
            v.steps(second, 1, Text::Computer, computer);
            y = second.1 + 66;
        } else {
            v.pair(rect(second.0 + 2, second.1, second.2 - 2, 36), Text::Computer, computer, None);
            y = second.1 + if v.wide() { 66 } else { 44 };
        }
        v.block(EDGE + 2, y, v.w - 2 * EDGE - 4, &SMALL, MUTE, v.say(Text::MakeVaultRule));
        v.button(low(v), Act::Yes, Look::Main, Text::Make);
    }
}

impl CardPage {
    fn view(&self, v: &mut View) {
        let name = self.folder.rsplit('/').next().unwrap_or_default();
        let more = self.place.ready.then_some(Text::More);
        match (&self.chosen, &self.carry) {
            (Some(chosen), _) => v.head(&format!("{} {}", chosen.len(), v.say(Text::Chosen)), None),
            (None, Some((_, keep))) => {
                v.head(v.say(if *keep { Text::Copy } else { Text::Move }), Some(Text::Cancel));
            }
            (None, None) if name.is_empty() => v.head(v.say(Text::Card), more),
            (None, None) => v.head(name, more),
        }
        v.beside(TOOLS);
        v.list(HEAD, self.rows.len());
        for (i, file) in self.rows.iter().enumerate() {
            let value = if file.folder { String::new() } else { size(file.bytes.into(), 0) };
            let mark = self.chosen.as_ref().map(|c| c.contains(&file.name));
            let (icon, next) = (Some(if file.folder { Icon::Folder } else { Icon::File }), file.folder);
            let row = Row { icon, dim: !file.folder, title: &file.name, value: &value, mark, next, ..Row::default() };
            v.row(i, Act::Pick(i as u16), row);
        }
        if !self.place.ready {
            nothing(v, None, Text::Searching);
        } else if self.rows.is_empty() {
            nothing(v, Some(Icon::Folder), Text::FolderEmpty);
        }
        let scroll = self.place.scroll();
        if let Some(chosen) = &self.chosen {
            let tools = [(Text::Actions, Look::Main)];
            v.tools(if chosen.is_empty() { &[] } else { &tools }, scroll);
        } else if self.carry.is_some() {
            v.tools(&[(Text::Here, Look::Main)], scroll);
        } else {
            v.tools(if self.rows.is_empty() { &[] } else { &[(Text::Select, Look::Plain)] }, scroll);
        }
    }
}

fn file_page(v: &mut View, file: &File) {
    v.head(&file.name, None);
    v.line(rect(EDGE + 2, HEAD - 4, v.w - 2 * EDGE, 18), &SMALL, MUTE, &size(file.bytes.into(), 0));
    let sealed = file.name.ends_with(SEALED);
    let first = (!sealed).then_some((Text::Look, Look::Main));
    let into = Some((Text::IntoVault, if sealed { Look::Main } else { Look::Plain }));
    let rest = [
        Some((Text::Copy, Look::Plain)),
        Some((Text::Move, Look::Plain)),
        Some((Text::Rename, Look::Plain)),
        Some((Text::Delete, Look::Danger)),
    ];
    let all = [first, into].into_iter().chain(rest).flatten();
    let cells: Vec<_> = all.map(|(text, look)| (text, icon(text), look)).collect();
    let at = rect(EDGE, HEAD + 20, v.w - 2 * EDGE, v.h - HEAD - 20 - EDGE);
    v.cells(at, if v.wide() { 3 } else { 2 }, &cells);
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
        let half = (wide - 3 * GAP) / 2;
        [(EDGE, y, half), (EDGE + half + 3 * GAP, y, half)]
    } else {
        [(EDGE, y, wide), (EDGE, y + 66, wide)]
    }
}

/// Whether a list goes on above and below the screen.
fn scroll(top: usize, count: usize) -> (bool, bool) {
    (top > 0, top + FIT < count)
}

/// A page with nothing on it, or nothing yet.
fn nothing(v: &mut View, icon: Option<Icon>, text: Text) {
    let mut y = HEAD + if v.wide() { 6 } else { 40 };
    if let Some(icon) = icon {
        let at = rect((v.right - 64) / 2, y, 64, 64);
        v.round(at, 16, SOFT);
        v.large_icon(at, icon, ACCENT);
        y += 76;
    }
    v.center(y, &BODY, MUTE, v.say(text));
}

/// A secret, broken wherever the line is full: every sign counts.
fn split<'t>(text: &'t str, font: &'static Font, wide: i32) -> impl Iterator<Item = &'t str> {
    let mut rest = text;
    core::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        let whole = rest.find('\n').unwrap_or(rest.len());
        let end = font.fit(&rest[..whole], wide);
        let line = &rest[..end];
        rest = rest[end..].strip_prefix('\n').unwrap_or(&rest[end..]);
        Some(line)
    })
}

fn colours(v: &mut View, held: u8) {
    v.center(14, &TITLE, INK, v.say(Text::Colours));
    let wide = (v.w - 2 * EDGE - 2 * GAP) / 3;
    let three = [(0xff0000, Text::Red), (0x00ff00, Text::Green), (0x0000ff, Text::Blue)];
    for (i, (color, name)) in three.into_iter().enumerate() {
        let at = rect(EDGE + i as i32 * (wide + GAP), 50, wide, 56);
        v.round(at, 8, Tone::Own(rgb(color)));
        v.middle(rect(at.x, 110, wide, 20), &BODY, TEXT, v.say(name));
    }
    let y = v.center(146, &BODY, TEXT, v.say(Text::ColoursRule));
    v.center(y + 10, &BODY, ACCENT, v.say(Text::ColoursTake));
    v.bar(rect(EDGE, v.h - 24, v.w - 2 * EDGE, 12), held, ACCENT);
}

fn cross(v: &mut View, done: usize, down: bool) {
    v.center(100, &BODY, TEXT, v.say(Text::CrossRule));
    if let Some((x, y)) = CROSSES.get(done) {
        let color = if down { INK } else { ACCENT };
        v.fill(rect(x - 12, *y, 25, 1), color);
        v.fill(rect(*x, y - 12, 1, 25), color);
        v.round(rect(x - 3, y - 3, 7, 7), 3, color);
    }
}

fn home(v: &mut View, status: &Status) {
    if status.lock == Lock::Open {
        let tiles = [
            Text::Logins,
            Text::Codes,
            Text::Passkeys,
            Text::Static,
            Text::Keys,
            Text::Vaults,
            Text::Machines,
            Text::Servers,
            Text::Card,
            Text::Settings,
            Text::Lock,
        ];
        return v.tiles(&tiles.map(|text| (text, icon(text))), status);
    }
    v.state(status);
    let new = status.lock == Lock::New;
    let (logo, name) = if v.wide() { (14, 78) } else { (58, 130) };
    v.logo(logo);
    v.center(name, &TITLE, INK, "espcrypt");
    v.center(name + 26, &BODY, MUTE, v.say(if new { Text::Welcome } else { Text::Locked }));
    let (left, right) = halves(v);
    let main = rect(EDGE, left.y - GAP - 48, v.w - 2 * EDGE, 48);
    v.button(main, Act::Yes, Look::Main, if new { Text::Start } else { Text::Unlock });
    v.button(left, Act::Say(Text::Settings), Look::Plain, Text::Settings);
    v.button(right, Act::Say(Text::TurnOff), Look::Plain, Text::TurnOff);
}

/// These leave the board only in a backup of everything.
pub fn list_only(group: Group) -> bool {
    matches!(group, Group::Logins | Group::Passkeys)
}

fn item_icon(kind: Kind) -> Icon {
    match kind {
        Kind::Login => Icon::Password,
        Kind::Code => Icon::Clock,
        Kind::Passkey => Icon::Key,
        Kind::Ssh => Icon::Terminal,
        Kind::Key => Icon::Shield,
        Kind::File => Icon::File,
        Kind::Static => Icon::Code,
    }
}

pub fn title(group: Group) -> Text {
    match group {
        Group::Logins => Text::Logins,
        Group::Codes => Text::Codes,
        Group::Passkeys => Text::Passkeys,
        Group::Keys => Text::Keys,
        Group::Static => Text::Static,
    }
}

impl List {
    fn view(&self, v: &mut View) {
        // Passkeys are made in the browser.
        let new = (self.group != Group::Passkeys).then_some(Text::New);
        match &self.chosen {
            Some(chosen) => v.head(&format!("{} {}", chosen.len(), v.say(Text::Chosen)), None),
            None if self.find.is_empty() => v.head(v.say(title(self.group)), new),
            None => v.head(&format!("“{}”", self.find), new),
        }
        v.beside(TOOLS);
        v.list(HEAD, self.rows.len());
        for (i, item) in self.rows.iter().enumerate() {
            let mark = self.chosen.as_ref().map(|c| c.contains(&(item.id, item.kind)));
            let detail = if item.kind == Kind::File { v.say(Text::Keyfile) } else { &item.detail };
            let icon = Some(item_icon(item.kind));
            v.row(i, Act::Pick(i as u16), Row { icon, title: &item.label, detail, mark, ..Row::default() });
        }
        if self.place.ready && self.rows.is_empty() {
            nothing(v, Some(icon(title(self.group))), match self.group {
                _ if !self.find.is_empty() => Text::NotFound,
                Group::Passkeys => Text::NoPasskeys,
                _ => Text::Nothing,
            });
        } else if !self.place.ready {
            nothing(v, None, Text::Searching);
        }
        let scroll = self.place.scroll();
        if let Some(chosen) = &self.chosen {
            let tools = [if list_only(self.group) { (Text::Delete, Look::Danger) } else { (Text::Actions, Look::Main) }];
            return v.tools(if chosen.is_empty() { &[] } else { &tools }, scroll);
        }
        let tools = [(Text::Select, Look::Plain), (Text::Find, Look::Plain)];
        let find = self.place.total > FIT || !self.find.is_empty();
        let from = usize::from(self.rows.is_empty());
        v.tools(&tools[from..if find { 2 } else { 1 }], scroll);
    }
}

/// "123 456": groups are easier to type over.
fn code_bar(v: &mut View, at: Rect, left: u32, period: u8) {
    let part = (left * 100 / u32::from(period.max(1))) as u8;
    v.bar(at, part, if left <= 5 { BAD } else { ACCENT });
}

impl ItemPage {
    fn view(&self, v: &mut View) {
        v.head(&self.item.label, Some(Text::More));
        let wide = v.w - 2 * EDGE;
        let left = self.code_left().unwrap_or(0);
        let kind = item_icon(self.item.kind);
        match &self.open {
            Some(Reply::Login(login)) => self.login(v, login, left),
            Some(Reply::Public(text)) => long(v, under_head(v), &MONO, text, self.top, false),
            Some(Reply::Code { digits, period, .. }) => {
                let high = if v.wide() { 130 } else { 150 };
                v.card(rect(EDGE, HEAD, wide, high));
                v.middle(rect(EDGE, HEAD + high / 2 - 50, wide, 50), &DIGITS, INK, digits);
                code_bar(v, rect(EDGE + 16, HEAD + high / 2 + 14, wide - 32, 6), left, *period);
                v.center(HEAD + high / 2 + 32, &BODY, MUTE, &format!("{left} s"));
            }
            Some(_) => {
                nothing(v, Some(Icon::Clock), Text::NoTime);
                v.button(low(v), Act::Say(Text::SetTime), Look::Main, Text::SetTime);
            }
            None => match self.item.kind {
                Kind::Static => {
                    nothing(v, Some(kind), Text::StaticRule);
                    v.button(low(v), Act::Show, Look::Main, Text::Show);
                }
                Kind::File => nothing(v, Some(kind), Text::KeyfileRule),
                Kind::Passkey => {
                    v.card(rect(EDGE, HEAD, wide, 93));
                    v.pair(rect(EDGE + PAD, HEAD, wide - 2 * PAD, 46), Text::Website, &self.item.label, None);
                    v.fill(rect(EDGE + 1, HEAD + 46, wide - 2, 1), LINE);
                    v.pair(rect(EDGE + PAD, HEAD + 47, wide - 2 * PAD, 46), Text::Username, &self.item.detail, None);
                }
                _ => nothing(v, None, Text::Searching),
            },
        }
    }

    fn login(&self, v: &mut View, login: &Login, left: u32) {
        let code = login.code.as_ref();
        let first = login.notes.lines().next().unwrap_or_default();
        let fields = [
            (!login.username.is_empty()).then_some((Text::Username, login.username.as_str(), None)),
            (!login.password.is_empty()).then_some((Text::Password, "••••••••••", Some((Act::Show, Icon::Eye)))),
            code.map(|(digits, ..)| (Text::Code, digits.as_str(), None)),
            (!login.site.is_empty()).then_some((Text::Website, login.site.as_str(), None)),
            (!login.notes.is_empty()).then_some((Text::Notes, first, Some((Act::Say(Text::Notes), Icon::Eye)))),
        ];
        let (high, wide) = (v.row_high(), v.w - 2 * EDGE);
        v.list(HEAD, fields.iter().flatten().count());
        for (i, (name, value, act)) in fields.into_iter().flatten().enumerate() {
            let at = rect(EDGE + PAD, HEAD + i as i32 * high, wide - 2 * PAD, high);
            if i > 0 {
                v.fill(rect(EDGE + 1, at.y, wide - 2, 1), LINE);
            }
            v.pair(at, name, value, act);
            if let (Text::Code, Some((_, _, period))) = (name, code) {
                let seconds = format!("{left} s");
                v.text(at.right() - SMALL.width(&seconds), at.y + high / 2 - 16, &SMALL, MUTE, &seconds);
                code_bar(v, rect(at.right() - 60, at.y + high / 2 + 6, 60, 4), left, *period);
            }
        }
    }
}

impl Shown {
    fn view(&self, v: &mut View) {
        v.head(&self.title, Some(Text::Hide));
        let Some(text) = &self.text else {
            return nothing(v, None, Text::Searching);
        };
        let all = under_head(v);
        long(v, rect(all.x, all.y, all.w, all.h - 20), &LARGE, text, self.top, false);
        let left = SHOWN.saturating_sub(self.age);
        let count = format!("{} {} s", v.say(Text::Hidden), left / crate::TICKS);
        v.center(all.bottom() - 14, &SMALL, MUTE, &count);
    }
}

/// Text in a frame, with arrows when there is more of it. With `words` a line
/// ends between them; without, every sign counts.
fn long(v: &mut View, at: Rect, font: &'static Font, text: &str, top: usize, words: bool) {
    let wide = at.w - 2 * PAD;
    let rows: Vec<&str> = if words { lines(text, font, wide).collect() } else { split(text, font, wide).collect() };
    let tools = rows.len() as i32 * font.line() > at.h - 2 * PAD;
    let frame = rect(at.x, at.y, at.w, if tools { at.h - 46 } else { at.h });
    v.card(frame);
    let fit = ((frame.h - 2 * PAD) / font.line()) as usize;
    let top = top.min(rows.len().saturating_sub(fit));
    for (i, line) in rows.iter().skip(top).take(fit).enumerate() {
        v.text(frame.x + PAD, frame.y + PAD + i as i32 * font.line(), font, INK, line);
    }
    if tools {
        let wide = (at.w - GAP) / 2;
        let place = |i: i32| rect(at.x + i * (wide + GAP), at.bottom() - 40, wide, 40);
        if top > 0 {
            v.icon_button(place(0), Act::Up, Icon::Up, Look::Plain);
        }
        if top + fit < rows.len() {
            v.icon_button(place(1), Act::Down, Icon::Down, Look::Plain);
        }
    }
}

impl Made {
    fn view(&self, v: &mut View) {
        v.head(v.say(Text::Password), None);
        let wide = v.w - 2 * EDGE;
        let high = if v.wide() { 56 } else { 74 };
        v.edged(rect(EDGE, HEAD, wide, high), 8, FIELD, RIM);
        for (i, line) in split(&self.text, &MONO, wide - 2 * PAD).enumerate() {
            v.text(EDGE + PAD, HEAD + 9 + i as i32 * 19, &MONO, INK, line);
        }
        let [length, signs] = two(v, HEAD + high + 5);
        v.steps(length, 0, Text::Length, &format!("{}", self.length));
        v.steps(signs, 1, Text::Signs, v.say(SIGNS[self.signs].1));
        let (left, right) = halves(v);
        v.button(left, Act::Say(Text::Another), Look::Plain, Text::Another);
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

fn menu_page(v: &mut View, ui: &Ui, top: usize) {
    v.head(v.say(Text::Settings), None);
    let open = ui.status.lock == Lock::Open;
    let count = menu(open).count();
    if count > FIT {
        v.beside(TOOLS);
    }
    v.list(HEAD, menu(open).skip(top).take(FIT).count());
    for (i, text) in menu(open).skip(top).take(FIT).enumerate() {
        let value = match text {
            Text::Wireless => match ui.status.radio {
                Radio::Off => v.say(Text::Off),
                Radio::Wifi => "Wi-Fi",
                Radio::Bluetooth => "Bluetooth",
            }
            .into(),
            Text::Inside => v.say(if ui.settings.ask_inside { Text::Asks } else { Text::AsksNot }).into(),
            Text::Language => LANGUAGES[ui.settings.language as usize].1.into(),
            Text::Time => ui.status.time.map(|unix| time::show(unix, ui.settings.zone).1).unwrap_or_default(),
            _ => String::new(),
        };
        v.row(i, Act::Say(text), Row { value: &value, next: text != Text::Inside && entry(v, text).next, ..entry(v, text) });
    }
    v.tools(&[], scroll(top, count));
}

fn screen(v: &mut View, settings: &Settings) {
    v.head(v.say(Text::Screen), None);
    let [light, after] = two(v, HEAD - 6);
    v.steps(light, 0, Text::Light, &format!("{}%", u32::from(settings.light) * 10));
    let dark = span(v, settings.dark_after.into());
    v.steps(after, 1, Text::DarkAfter, &dark);
    let rows = [
        (Text::Colour, v.say(if settings.day { Text::Day } else { Text::Dark })),
        (Text::Direction, v.say(DIRECTIONS[direction(settings)].0)),
        (Text::SetUpPanel, ""),
    ];
    v.list(after.1 + 68, rows.len());
    for (i, (text, value)) in rows.into_iter().enumerate() {
        let row = entry(v, text);
        v.row(i, Act::Say(text), Row { value, next: text != Text::Colour, ..row });
    }
}

fn power(v: &mut View, settings: &Settings, battery: Option<Battery>) {
    v.head(v.say(Text::LockAndPower), None);
    let (lock, off) = (span(v, u32::from(settings.lock_after) * 60), span(v, u32::from(settings.off_after) * 60));
    let [first, second] = two(v, HEAD - 6);
    v.steps(first, 0, Text::LockAfter, &lock);
    v.steps(second, 1, Text::OffAfter, &off);
    let mut y = second.1 + 68;
    if let Some(b) = battery {
        let mut state = format!("{}%   {}.{:02} V", b.percent, b.millivolts / 1000, b.millivolts % 1000 / 10);
        if b.cable {
            state = format!("{state}   {}", v.say(if b.percent == 100 { Text::Charged } else { Text::Charging }));
        }
        v.middle(rect(EDGE, y, v.w - 2 * EDGE, 20), &BODY, INK, &state);
        y += 24;
    }
    let rule = match battery {
        None => Text::StaysOn,
        Some(b) if b.cable => Text::OnCable,
        _ => Text::OffRule,
    };
    v.center(y, &SMALL, MUTE, v.say(rule));
    v.button(low(v), Act::Yes, Look::Plain, Text::TurnOff);
}

fn wireless(v: &mut View, status: &Status) {
    v.head(v.say(Text::Wireless), None);
    let ways = [(Radio::Off, v.say(Text::Off)), (Radio::Wifi, "Wi-Fi"), (Radio::Bluetooth, "Bluetooth")];
    v.list(HEAD, 4);
    for (i, (radio, title)) in ways.into_iter().enumerate() {
        v.choice(i, title, "", status.radio == radio);
    }
    let title = v.say(Text::ChooseNetwork);
    v.row(3, Act::Say(Text::ChooseNetwork), Row { title, next: true, ..Row::default() });
    let y = HEAD + 4 * v.row_high() + if v.wide() { 4 } else { 12 };
    v.block(EDGE + 2, y, v.w - 2 * EDGE - 4, &SMALL, MUTE, v.say(Text::WirelessRule));
}

fn signal(bars: u8) -> Text {
    match bars {
        0 | 1 => Text::Weak,
        2 => Text::Fair,
        _ => Text::Strong,
    }
}

fn pair_code(v: &mut View, code: &str) {
    v.head(v.say(Text::Code), None);
    let y = v.block(EDGE + 2, HEAD, v.w - 2 * EDGE - 4, &BODY, TEXT, v.say(Text::PairRule)) + 8;
    // In groups of four signs, two groups on a line or all on one.
    let across = if v.wide() { 5 } else { 2 };
    let step = LARGE.step('0');
    let groups = (code.len() as i32 + 3) / 4;
    let high = (groups + across - 1) / across * LARGE.line() + 20;
    v.edged(rect(EDGE, y, v.w - 2 * EDGE, high), 8, FIELD, RIM);
    let left = (v.w - (5 * across - 1) * step) / 2;
    for (i, group) in split(code, &LARGE, 4 * step).enumerate() {
        let i = i as i32;
        let (x, y) = (left + i % across * 5 * step, y + 10 + i / across * LARGE.line());
        v.text(x, y, &LARGE, INK, group);
    }
    v.button(low(v), Act::Yes, Look::Main, Text::Ready);
}

fn clock(v: &mut View, ui: &Ui) {
    v.head(v.say(Text::Time), None);
    // The zone is under the time, or next to it.
    let (mut place, mut rule) = ((EDGE, HEAD + 84, v.w - 2 * EDGE), HEAD + 156);
    if v.wide() {
        v.beside(170);
        (place, rule) = ((v.right, HEAD + 6, 170 - EDGE), HEAD + 86);
    }
    match ui.status.time {
        Some(unix) => {
            let (date, clock) = time::show(unix, ui.settings.zone);
            v.middle(rect(0, HEAD + 2, v.right, 48), &DIGITS, INK, &clock);
            v.center(HEAD + 52, &BODY, MUTE, &date);
        }
        None => {
            v.center(HEAD + 24, &BODY, MUTE, v.say(Text::NoTime));
        }
    }
    let (sign, zone) = (if ui.settings.zone < 0 { '–' } else { '+' }, ui.settings.zone.unsigned_abs());
    let zone = format!("UTC{sign}{}:{:02}", zone / 4, zone % 4 * 15);
    v.steps(place, 0, Text::Zone, &zone);
    v.block(EDGE + 2, rule, v.w - 2 * EDGE - 4, &SMALL, MUTE, v.say(Text::TimeRule));
    v.button(low(v), Act::Say(Text::SetTime), Look::Main, Text::SetTime);
}

fn about_page(v: &mut View, about: Option<&About>) {
    v.head(v.say(Text::About), None);
    let Some(about) = about else {
        return nothing(v, None, Text::Searching);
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
    let wide = (v.w - 2 * EDGE - 2 * PAD - (across - 1) * GAP) / across;
    let lines = lines.into_iter().filter(|(_, value)| !value.is_empty());
    let high = if v.wide() { 44 } else { 38 };
    let down = (lines.clone().count() as i32 + across - 1) / across;
    v.card(rect(EDGE, HEAD - 2, v.w - 2 * EDGE, down * high + 2));
    for (i, (name, value)) in lines.enumerate() {
        let i = i as i32;
        let at = rect(EDGE + PAD + i % across * (wide + GAP), HEAD - 1 + i / across * high, wide, high);
        v.pair(at, name, &value, None);
    }
}

impl Sure {
    fn view(&self, v: &mut View, ui: &Ui) {
        let (title, text, yes) = match &self.then {
            Then::Delete(items, _) if items.iter().any(|(_, kind)| *kind == Kind::File) => {
                (Text::Delete, Text::DeleteKeyfile, Text::Delete)
            }
            Then::Delete(..) | Then::DeleteFiles(..) => (Text::Delete, Text::DeleteRule, Text::Delete),
            Then::DeleteRemote(_) => (Text::Delete, Text::DeleteVault, Text::HoldToDelete),
            Then::Unpair(_) => (Text::Remove, Text::UnpairRule, Text::Remove),
            Then::Radio(..) => (Text::Wireless, Text::RadioRule, Text::Change),
            Then::Backup => (Text::Backup, Text::BackupRule, Text::Make),
            Then::Format => (Text::Format, Text::FormatRule, Text::HoldToErase),
            Then::Erase => (Text::EraseAll, Text::EraseRule, Text::HoldToErase),
        };
        v.head(v.say(title), None);
        let good = matches!(self.then, Then::Radio(..) | Then::Backup);
        let sign = match &self.then {
            Then::Radio(Radio::Bluetooth, _) => Icon::Bluetooth,
            Then::Radio(..) => Icon::Wifi,
            Then::Backup => Icon::Sync,
            Then::Unpair(_) => Icon::Machine,
            Then::DeleteRemote(_) => Icon::Disk,
            _ => Icon::Trash,
        };
        let name = if self.about.is_empty() { v.say(title) } else { &self.about };
        let y = about(v, sign, name, !good);
        v.block(EDGE + 2, y, v.w - 2 * EDGE - 4, &BODY, TEXT, v.say(text));
        if self.then.hold() {
            let (no, hold) = hold_places(v);
            v.hold_button(hold, ui.hold_part(), yes);
            v.button(no, Act::No, Look::Plain, Text::Cancel);
        } else {
            let (left, right) = halves(v);
            v.button(left, Act::No, Look::Plain, Text::Cancel);
            v.button(right, Act::Yes, if good { Look::Main } else { Look::Danger }, yes);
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
        Ask::Extension => (Text::AskExtension, Text::AskExtensionMore),
        Ask::Fill => (Text::AskFill, Text::AskFillMore),
        Ask::VaultOpen => (Text::AskVaultOpen, Text::AskVaultOpenMore),
        Ask::VaultMake => (Text::AskVaultMake, Text::AskVaultMakeMore),
        Ask::VaultDelete => (Text::AskVaultDelete, Text::AskVaultDeleteMore),
        Ask::Update => (Text::AskUpdate, Text::AskUpdateMore),
        Ask::Action => (Text::AskAction, Text::AskActionMore),
        Ask::PasskeysErase => (Text::AskPasskeysErase, Text::AskPasskeysEraseMore),
        Ask::EraseAll => (Text::AskEraseAll, Text::AskEraseAllMore),
    };
    let wide = v.w - 2 * EDGE;
    let left = format!("{} s", question.left);
    v.text(v.w - EDGE - SMALL.width(&left), 12, &SMALL, MUTE, &left);
    let sign = match question.ask {
        Ask::PasskeyMake | Ask::PasskeyUse => Icon::Key,
        Ask::Sign => Icon::Edit,
        Ask::Pair => Icon::Machine,
        Ask::Extension | Ask::Fill => Icon::Password,
        Ask::VaultOpen => Icon::Unlock,
        Ask::VaultMake => Icon::Disk,
        Ask::Update => Icon::Chip,
        Ask::Export => Icon::Upload,
        Ask::VaultDelete | Ask::PasskeysErase | Ask::EraseAll => Icon::Trash,
        Ask::Danger => Icon::Warning,
        Ask::Action => Icon::Bolt,
    };
    let danger = matches!(question.ask, Ask::Danger | Ask::VaultDelete | Ask::PasskeysErase | Ask::EraseAll);
    let mark = rect(EDGE, 10, 36, 36);
    v.round(mark, 9, if danger { BAD_SOFT } else { SOFT });
    v.icon(mark, sign, if danger { BAD_INK } else { ACCENT });
    let (x, room) = (EDGE + 46, wide - 46 - 34);
    let title = v.say(title);
    let count = lines(title, &TITLE, room).count() as i32;
    let end = v.block(x, if count > 1 { 6 } else { 17 }, room, &TITLE, INK, title);
    let mut y = end.max(46) + 6;
    let name = match &question.from {
        From::Cable => v.say(Text::ByCable),
        From::Wifi(name) | From::Bluetooth(name) => name.as_str(),
    };
    v.line(rect(EDGE + 2, y, wide, 18), &BODY, ACCENT, name);
    y += 22;
    if !question.about.is_empty() {
        // The end of a website tells whose it is, so it is never cut off.
        let inside = wide - 2 * PAD;
        let font = if BODY.width(&question.about) > inside { &SMALL } else { &BODY };
        let count = split(&question.about, font, inside).count().min(2) as i32;
        v.edged(rect(EDGE, y, wide, 42), 8, FIELD, RIM);
        for (i, line) in split(&question.about, font, inside).take(2).enumerate() {
            v.text(EDGE + PAD, y + (42 - count * font.line()) / 2 + i as i32 * font.line(), font, INK, line);
        }
        y += 48;
    }
    v.block(EDGE + 2, y, wide - 4, &SMALL, MUTE, v.say(text));
    if question.ask.hold() {
        let (no, hold) = hold_places(v);
        v.hold_button(hold, held, Text::HoldToErase);
        return v.button(no, Act::No, Look::Plain, Text::Refuse);
    }
    let (left, right) = halves(v);
    if question.ask != Ask::Sign {
        v.button(left, Act::No, Look::Plain, Text::Refuse);
        return v.button(right, Act::Yes, Look::Main, Text::Allow);
    }
    // The third button is above the others, or between them.
    if v.wide() {
        let third = (wide - 2 * GAP) / 3;
        let place = |i: i32| rect(EDGE + i * (third + GAP), left.y, third, BUTTON);
        v.button(place(0), Act::No, Look::Plain, Text::Refuse);
        v.button(place(1), Act::Longer, Look::Plain, Text::AllowLonger);
        return v.button(place(2), Act::Yes, Look::Main, Text::Allow);
    }
    v.button(rect(EDGE, left.y - BUTTON - GAP, wide, BUTTON), Act::Longer, Look::Plain, Text::AllowLonger);
    v.button(left, Act::No, Look::Plain, Text::Refuse);
    v.button(right, Act::Yes, Look::Main, Text::Allow);
}

/// `stop` when somebody can end it here.
pub fn busy(v: &mut View, text: Text, status: &Status, stop: bool) {
    let top = if v.wide() { 30 } else { 80 };
    v.logo(top);
    // This one is too long for one line.
    if text == Text::Updating {
        v.center(top + 70, &BODY, INK, v.say(text));
        return;
    }
    v.center(top + 70, &TITLE, INK, v.say(text));
    if status.wait > 0 {
        let y = v.center(top + 100, &BODY, MUTE, v.say(Text::WaitRule));
        v.center(y + 6, &BODY, INK, &format!("{} s", status.wait));
    } else if let Some(part) = status.progress {
        v.bar(rect(30, top + 104, v.w - 60, 10), part, ACCENT);
    }
    if stop {
        v.button(low(v), Act::No, Look::Plain, Text::Halt);
    }
}

pub fn empty(v: &mut View) {
    let top = if v.wide() { 80 } else { 110 };
    let y = v.center(top, &TITLE, INK, v.say(Text::BatteryEmpty));
    v.center(y + 8, &BODY, TEXT, v.say(Text::BatteryEmptyMore));
}

/// What went wrong, over the bottom of the page.
pub fn message(v: &mut View, text: Text) {
    let text = v.say(text);
    let wide = v.w - 2 * EDGE - 2 * PAD - 24;
    let high = lines(text, &BODY, wide).count() as i32 * BODY.line() + 20;
    let at = rect(EDGE, v.h - high - 6, v.w - 2 * EDGE, high);
    v.edged(at, 10, RAISED, RIM);
    v.icon(rect(at.x + PAD, at.y, 16, high), Icon::Warning, BAD);
    v.block(at.x + PAD + 24, at.y + 10, wide, &BODY, INK, text);
}
