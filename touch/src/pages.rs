//! What the pages look like.

use alloc::{boxed::Box, format, string::String, vec::Vec};

use crate::{
    board::*,
    canvas::*,
    firmware::{self, FirmwarePage, newer},
    font::*,
    keys::Typing,
    kit::*,
    pen::{CROSSES, Raw},
    scan::Scan,
    spectrum::Spectrum,
    text::{Text, say},
    time,
    ui::{Goal, SHOWN, Ui, problem_text},
};

pub enum Page {
    Languages,
    /// Are the colours right? Every short touch tries another way.
    Colours,
    /// The crosses that were touched, and where the finger is now.
    Cross(Vec<Raw>, Option<Raw>),
    /// The start, the lock, or what is in the vault.
    Home(Place),
    Type(Typing<Goal>),
    List(List),
    Item(ItemPage),
    /// A secret in large letters, until it goes away by itself.
    Secret(Shown),
    /// Whether to type a password or to have one made, and what it is for.
    New(For),
    Made(Made),
    Menu(Place),
    Screen,
    Direction,
    Power,
    /// Whether the button of the board can be reached, before it does what a
    /// touch did.
    Button,
    /// The names of the first network and the one for when that is not there.
    Wireless(Option<(String, String)>, Place),
    /// What was found, and whether it is for that second one.
    Networks(Option<Vec<Network>>, Place, bool),
    Computers(Option<Vec<Computer>>, Place),
    Computer(Computer),
    /// The way to what is not on this network.
    Tailnet(Option<Tailnet>, Place),
    PairCode(Secret),
    Time,
    /// The code that has the board erase itself.
    WipeCode,
    About(Option<About>),
    Firmware(FirmwarePage),
    /// The firmware on the memory card.
    FirmwareFiles(Vec<FirmwareFile>, Place),
    Sure(Sure),
    Remotes(Remotes),
    /// With where a vault can be made.
    Remote(Remote, Vec<Spot>),
    /// The listening tools: what is in the air around the board.
    Tools(Tools),
    /// Why the Wi-Fi is bad, over that.
    Scan(Box<Scan>),
    /// What is on the air over time, over that as well.
    Spectrum(Box<Spectrum>),
    NewVault(NewVault),
    Card(CardPage),
    /// Something on the card.
    File(File),
    /// The text of a file or a note, and its first line on the screen.
    Reading(String, Option<Secret>, usize),
    Photo(PhotoPage),
    ToCard(Vec<(i64, Kind)>),
    /// What can be done on the page under this one.
    Actions(Actions),
    /// Which logins the list under this one shows; the tags come from the
    /// board.
    Filter(Option<Vec<String>>, Place, Only),
    /// The sorts of keys, for a new one with this name.
    KeySorts(String, bool),
}

/// Where a list is that comes from the board in parts: more rows than are on
/// the screen, so that it moves along with a finger.
#[derive(Default)]
pub struct Place {
    pub top: usize,
    pub total: usize,
    pub ready: bool,
    /// Other rows are needed, now or soon.
    pub stale: bool,
    /// The rows that are here: the place of the first, and how many.
    from: usize,
    count: usize,
}

/// So many rows come at once.
pub const PART: usize = 20;

impl Place {
    /// The first row to ask for: as many before what is on the screen as
    /// behind it.
    pub fn first(&self, fit: usize) -> usize {
        self.top.min(self.total.saturating_sub(fit)).saturating_sub((PART - fit) / 2)
    }

    /// The rows are there; a list that became shorter goes back to its end.
    pub fn found(&mut self, total: usize, first: usize, count: usize, fit: usize) {
        (self.total, self.ready, self.from, self.count) = (total, true, first, count);
        self.go(self.top, fit);
    }

    /// The same for a list that is here as a whole.
    pub fn all(&mut self, total: usize, fit: usize) {
        self.found(total, 0, total, fit);
    }

    /// A new one, at its start.
    pub fn whole(total: usize) -> Self {
        Self { total, ready: true, count: total, ..Self::default() }
    }

    pub fn go(&mut self, top: usize, fit: usize) {
        const SOON: usize = 3;
        self.top = top.min(self.total.saturating_sub(fit));
        let end = self.from + self.count;
        self.stale = self.from > 0 && self.top < self.from + SOON
            || end < self.total && self.top + fit + SOON > end && self.count > 0;
    }

    /// The row at this place on the screen.
    pub fn at<'t, T>(&self, rows: &'t [T], i: usize) -> Option<&'t T> {
        rows.get((self.top + i).checked_sub(self.from)?)
    }

    pub fn shown<'t, T>(&self, rows: &'t [T], fit: usize) -> impl Iterator<Item = (usize, &'t T)> {
        (0..fit).filter_map(move |i| Some((i, self.at(rows, i)?)))
    }

    /// How many rows are on the screen.
    pub fn fits(&self, fit: usize) -> usize {
        self.total.saturating_sub(self.top).min(fit)
    }

    pub fn scroll(&self, fit: usize) -> (bool, bool) {
        (self.top > 0, self.top + fit < self.total)
    }
}

pub struct List {
    pub group: Group,
    pub only: Only,
    pub find: String,
    pub place: Place,
    pub rows: Vec<Item>,
    /// Ticks since the rows are here.
    pub age: u32,
    /// While somebody chooses more items at once.
    pub chosen: Option<Vec<(i64, Kind)>>,
}

impl List {
    pub fn new(group: Group) -> Self {
        Self {
            group,
            only: Only::All,
            find: String::new(),
            place: Place::default(),
            rows: Vec::new(),
            age: 0,
            chosen: None,
        }
    }

    /// Shows other rows, from the first one.
    pub fn again(&mut self) {
        (self.place, self.rows) = (Place::default(), Vec::new());
    }

    /// One of the codes in it is not good any more.
    pub fn old(&self) -> bool {
        let left = self.rows.iter().filter_map(|item| item.code.as_ref()).map(|code| u32::from(code.1)).min();
        left.is_some_and(|left| self.age >= left * crate::TICKS)
    }
}

/// A folder of the memory card.
pub struct CardPage {
    /// "" is the card itself; others start with a /.
    pub folder: String,
    pub place: Place,
    pub rows: Vec<File>,
    /// Then the rows are also from the folders in this one.
    pub find: String,
    pub order: Order,
    /// While somebody chooses more of them at once.
    pub chosen: Option<Vec<String>>,
    /// What will be copied to the folder that somebody opens now, or moved
    /// when the last is false.
    pub carry: Option<(Vec<String>, bool)>,
    /// There is no card, or not one that the board can read.
    pub wrong: Option<Problem>,
}

impl CardPage {
    pub fn new(folder: String) -> Self {
        Self {
            folder,
            place: Place::default(),
            rows: Vec::new(),
            find: String::new(),
            order: Order::Name,
            chosen: None,
            carry: None,
            wrong: None,
        }
    }

    pub fn open(&mut self, folder: String) {
        *self = Self { carry: self.carry.take(), order: self.order, ..Self::new(folder) };
    }
}

impl File {
    pub fn path(&self) -> String {
        format!("{}/{}", self.place, self.name)
    }

    /// The name without the end that an encrypted file has.
    fn plain_name(&self) -> &str {
        let end = self.name.len().saturating_sub(ENCRYPTED.len());
        match self.name.get(end..) {
            Some(last) if last.eq_ignore_ascii_case(ENCRYPTED) => &self.name[..end],
            _ => &self.name,
        }
    }

    pub fn encrypted(&self) -> bool {
        self.plain_name().len() < self.name.len()
    }

    pub fn photo(&self) -> bool {
        let name = self.plain_name().to_lowercase();
        name.ends_with(".jpg") || name.ends_with(".jpeg")
    }
}

/// A photo that fills the screen. The board puts it there itself, because
/// there is no memory for all of it.
pub struct PhotoPage {
    pub file: String,
    /// To the next one of the folder, or the one before.
    pub step: i8,
    /// The board was asked for it, and nothing was over it since.
    pub asked: bool,
}

/// The vaults, machines or servers of the computers.
pub struct Remotes {
    pub sort: Sort,
    pub rows: Option<Vec<Remote>>,
    pub place: Place,
    pub find: String,
    /// Where a vault can be made.
    pub able: Vec<Spot>,
    /// There is a computer that tells about these.
    pub heard: bool,
}

/// The listening tools: the networks and devices in the air, by their strength.
pub struct Tools {
    pub band: Band,
    pub devices: Option<Vec<Device>>,
    pub attacks: u32,
    /// False when the connection of the board has to make room first.
    pub listening: bool,
    pub place: Place,
    /// What somebody looks at, and on top of that a device of that network.
    pub open: Vec<([u8; 6], Place)>,
}

/// What is on a row of the listening tools.
enum Air {
    Fact(Text),
    /// The number of a network or a device.
    Seen(usize),
}

/// A vault that a computer will make.
pub struct NewVault {
    pub name: String,
    pub spots: Vec<Spot>,
    pub spot: usize,
    pub size: usize,
}

/// In megabytes.
pub const SIZES: [u32; 10] = [100, 500, 1_000, 2_000, 5_000, 10_000, 25_000, 50_000, 100_000, 250_000];

/// The files that the vault of a board can be read from.
pub const SEALED: &str = ".espcrypt";
/// What the app makes of a file that it encrypts.
const ENCRYPTED: &str = ".ef32";

pub struct ItemPage {
    pub item: Item,
    /// What is in it, once the board gave that.
    pub open: Option<Reply>,
    /// Ticks since then.
    pub age: u32,
    /// The first line of a long text.
    pub top: usize,
    /// Of what is in a login.
    pub place: Place,
}

/// What is on a row of a login, and what a touch on it does.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Field {
    Change(Part),
    /// The password, or what somebody added in the app.
    Secret,
    Own(usize),
    Code,
    Notes,
}

impl Login {
    /// What is in it, with its name and as it can be seen.
    pub fn rows(&self, language: Language) -> Vec<(Field, &str, &str)> {
        const DOTS: &str = "••••••••••";
        let mut rows = Vec::with_capacity(8);
        let mut add = |field, name, value| rows.push((field, say(language, name), value));
        if !self.username.is_empty() {
            add(Field::Change(Part::Username), Text::Username, self.username.as_str());
        }
        if !self.email.is_empty() {
            add(Field::Change(Part::Email), Text::Email, &self.email);
        }
        if !self.password.is_empty() {
            add(Field::Secret, Text::Password, DOTS);
        }
        if let Some((digits, ..)) = &self.code {
            add(Field::Code, Text::Code, digits);
        } else if self.needs_time {
            add(Field::Code, Text::Code, say(language, Text::NoTime));
        }
        for (i, site) in self.sites.iter().enumerate() {
            // Only the first one can be changed here.
            add(if i == 0 { Field::Change(Part::Site) } else { Field::Code }, Text::Website, site);
        }
        if !self.tag.is_empty() {
            add(Field::Change(Part::Tag), Text::Tag, &self.tag);
        }
        if !self.notes.is_empty() {
            add(Field::Notes, Text::Notes, self.notes.lines().next().unwrap_or_default());
        }
        rows.extend(self.fields.iter().enumerate().map(|(i, (name, _))| (Field::Own(i), name.as_str(), DOTS)));
        rows
    }
}

impl ItemPage {
    pub fn new(item: Item) -> Self {
        Self { item, open: None, age: 0, top: 0, place: Place::default() }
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
    /// The network for when the first one is not there.
    Spare(Option<(String, Secret)>),
    Seal(Vec<String>, usize),
    Backup,
    Format,
    /// Firmware from the card, or without a name straight from the internet.
    Install(Option<String>),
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
    pub place: Place,
    /// How much is free on the card, and of how much, once that is known.
    pub space: Option<(u32, u32)>,
}

/// The settings, and whether they are only there while the vault is open.
const MENU: [(Text, bool); 15] = [
    (Text::Screen, false),
    (Text::LockAndPower, false),
    (Text::LockWith, true),
    (Text::Wireless, true),
    (Text::Computers, true),
    (Text::Tailnet, true),
    (Text::Inside, true),
    (Text::Tools, false),
    (Text::Time, true),
    (Text::ChangePassphrase, true),
    (Text::WipeCode, true),
    (Text::Language, false),
    (Text::Firmware, true),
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
            Page::Photo(photo) => photo.file.to_lowercase().ends_with(ENCRYPTED),
            _ => false,
        }
    }

    /// How many rows of its list are on the screen: one more when there is
    /// nothing under it.
    pub fn fit(&self, wide: bool) -> usize {
        const ALONE: usize = 5;
        let all = match self {
            Page::Menu(place)
            | Page::Computers(_, place)
            | Page::FirmwareFiles(_, place)
            | Page::Tailnet(_, place)
            | Page::Wireless(_, place)
            | Page::Filter(_, place, _)
            | Page::Actions(Actions { place, .. })
            | Page::Item(ItemPage { place, .. }) => place.total,
            Page::Tools(tools) => return tools.fit(wide),
            Page::Scan(scan) => return scan.fit(wide),
            Page::Home(_) => return fit(wide) + usize::from(!wide),
            _ => usize::MAX,
        };
        if all <= ALONE { ALONE } else { fit(wide) }
    }

    /// Where the list of this page is.
    pub fn place(&mut self) -> Option<&mut Place> {
        match self {
            // There is none on it while the vault is locked.
            Page::Home(place) => Some(place).filter(|place| place.total > 0),
            Page::List(List { place, .. })
            | Page::Card(CardPage { place, .. })
            | Page::Menu(place)
            | Page::Wireless(_, place)
            | Page::Networks(_, place, _)
            | Page::Computers(_, place)
            | Page::FirmwareFiles(_, place)
            | Page::Tailnet(_, place)
            | Page::Filter(_, place, _)
            | Page::Actions(Actions { place, .. })
            | Page::Remotes(Remotes { place, .. }) => Some(place),
            Page::Tools(tools) => Some(tools.open.last_mut().map_or(&mut tools.place, |(_, place)| place)),
            Page::Scan(scan) => Some(&mut scan.place),
            Page::Item(ItemPage { place, open: Some(Reply::Login(_)), .. }) => Some(place),
            _ => None,
        }
    }

    pub fn view(&self, v: &mut View, ui: &Ui) {
        let fit = self.fit(v.wide());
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
            Page::Home(place) => home(v, ui, place, fit),
            Page::Type(typing) => typing.view(v),
            Page::List(list) => list.view(v),
            Page::Item(page) => page.view(v, fit),
            Page::Secret(shown) => shown.view(v),
            Page::New(_) => {
                v.head(v.say(Text::Password), None);
                v.list(HEAD, 2);
                for (i, text) in [Text::TypeText, Text::MakePassword].into_iter().enumerate() {
                    v.row(i, Act::Say(text), entry(v, text));
                }
            }
            Page::Made(made) => made.view(v),
            Page::Menu(place) => menu_page(v, ui, place, fit),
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
            Page::Button => button(v),
            Page::Wireless(known, place) => wireless(v, &ui.status, known.as_ref(), place, fit),
            Page::Networks(networks, place, _) => {
                v.head(v.say(Text::Networks), None);
                v.list(HEAD, place.fits(fit));
                for (i, network) in place.shown(networks.as_deref().unwrap_or_default(), fit) {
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
                v.tools(if networks.is_some() { &tools[..] } else { &tools[1..] }, place.scroll(fit));
            }
            Page::Computers(computers, place) => {
                v.head(v.say(Text::Computers), computers.is_some().then_some(Text::New));
                v.list(HEAD, place.fits(fit));
                for (i, computer) in place.shown(computers.as_deref().unwrap_or_default(), fit) {
                    let title = if computer.label.is_empty() { "?" } else { &computer.label };
                    let detail = v.say(match computer.id {
                        None => Text::OnCableNow,
                        _ if computer.here => Text::ConnectedNow,
                        _ => Text::AwayNow,
                    });
                    let row = Row { icon: Some(Icon::Machine), dim: !computer.here, title, detail, ..Row::default() };
                    v.row(i, Act::Pick(i as u16), Row { next: true, ..row });
                }
                match computers {
                    None => nothing(v, None, Text::Searching),
                    Some(c) if c.is_empty() => nothing(v, Some(Icon::Machine), Text::NoComputers),
                    _ => {}
                }
                v.tools(&[], place.scroll(fit));
            }
            Page::Computer(computer) => {
                v.head(&computer.label, None);
                let text = if computer.here { Text::ConnectedNow } else { Text::AwayNow };
                let mut y = stand(v, Icon::Machine, computer.here, text, "");
                for (name, value) in [(Text::App, &computer.app), (Text::Extension, &computer.browsers)] {
                    if !value.is_empty() {
                        y = v.center(y, &SMALL, MUTE, &format!("{}: {value}", v.say(name)));
                    }
                }
                if !computer.here {
                    v.center(y, &SMALL, MUTE, v.say(Text::NeedsApp));
                }
                if computer.id.is_some() {
                    v.button(low(v), Act::No, Look::Danger, Text::Remove);
                }
            }
            Page::Tailnet(tailnet, place) => tailnet_page(v, tailnet.as_ref(), place, fit),
            Page::PairCode(code) => pair_code(v, code),
            Page::Time => clock(v, ui),
            Page::WipeCode => wipe_code(v, ui.status.wipes),
            Page::About(about) => about_page(v, about.as_ref()),
            Page::Firmware(page) => page.view(v, &ui.status, ui.settings.daily),
            Page::FirmwareFiles(files, place) => firmware::files_page(v, files, ui.status.firmware.own, place, fit),
            Page::Sure(sure) => sure.view(v, ui),
            Page::Remotes(page) => page.view(v),
            Page::Tools(page) => page.view(v),
            Page::Scan(page) => page.view(v),
            Page::Spectrum(page) => page.view(v),
            Page::Remote(remote, able) => remote_page(v, remote, able),
            Page::NewVault(new) => new.view(v),
            Page::Card(page) => page.view(v),
            Page::File(file) => file_page(v, file),
            Page::Reading(name, text, top) => {
                v.head(name, None);
                match text {
                    Some(text) => long(v, under_head(v), &BODY, text, *top, true),
                    None => nothing(v, None, Text::Searching),
                }
            }
            Page::Photo(_) => {
                v.fill(rect(0, 0, v.w, v.h), Tone::Own(Color(0)));
                let side = v.w / 3;
                v.touch(rect(0, 0, side, v.h), Act::Less(0));
                v.touch(rect(side, 0, v.w - 2 * side, v.h), Act::Back);
                v.touch(rect(v.w - side, 0, side, v.h), Act::More(0));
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
            Page::Actions(page) => page.view(v, fit),
            Page::Filter(tags, place, only) => {
                v.head(v.say(Text::Filter), None);
                v.list(HEAD, place.fits(fit));
                let tags = tags.as_deref().unwrap_or_default();
                for i in 0..place.fits(fit) {
                    let (title, chosen) = match place.top + i {
                        0 => (v.say(Text::Everything), *only == Only::All),
                        1 => (v.say(Text::Codes), *only == Only::Codes),
                        n => {
                            let tag = tags.get(n - 2).map(String::as_str).unwrap_or_default();
                            (tag, matches!(only, Only::Tag(now) if now == tag))
                        }
                    };
                    let detail = if place.top + i > 1 { v.say(Text::Tag) } else { "" };
                    v.choice(i, title, detail, chosen);
                }
                v.tools(&[], place.scroll(fit));
            }
            Page::KeySorts(..) => {
                v.head(v.say(Text::KeySort), None);
                v.list(HEAD, KEY_SORTS.len());
                for (i, (_, title)) in KEY_SORTS.iter().enumerate() {
                    v.row(i, Act::Pick(i as u16), Row { icon: Some(Icon::Shield), title, next: true, ..Row::default() });
                }
            }
        }
    }
}

/// All of the page under its title.
fn under_head(v: &View) -> Rect {
    rect(EDGE, HEAD, v.w - 2 * EDGE, v.h - HEAD - EDGE)
}

/// "3 B", "12 KB", "4 GB"; `unit` 0 is bytes, 1 kilobytes and 2 megabytes.
pub fn size(mut count: u64, mut unit: usize) -> String {
    let units = ["B", "KB", "MB", "GB", "TB"];
    let mut tenth = 0;
    while count >= 1000 && unit + 1 < units.len() {
        tenth = count % 1000 / 100;
        count /= 1000;
        unit += 1;
    }
    if tenth > 0 && count < 10 { format!("{count}.{tenth} {}", units[unit]) } else { format!("{count} {}", units[unit]) }
}

/// A row that says what a touch on it does.
fn entry(v: &View, text: Text) -> Row<'static> {
    let danger = matches!(text, Text::Delete | Text::EraseAll | Text::Format | Text::Remove);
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
    pub fn new(title: String, rows: Vec<Text>) -> Self {
        let place = Place::whole(rows.len());
        Self { title, rows, place, space: None }
    }

    fn view(&self, v: &mut View, fit: usize) {
        v.head(&self.title, None);
        v.list(HEAD, self.place.fits(fit));
        for (i, text) in self.place.shown(&self.rows, fit) {
            v.row(i, Act::Say(*text), entry(v, *text));
        }
        v.tools(&[], self.place.scroll(fit));
        if let Some((free, total)) = self.space {
            let y = HEAD + self.rows.len() as i32 * v.row_high() + if v.wide() { 8 } else { 16 };
            let used = 100 - (u64::from(free) * 100 / u64::from(total.max(1))).min(100) as u8;
            v.bar(rect(EDGE + 2, y, v.w - 2 * EDGE - 4, 6), used, ACCENT);
            let text = format!("{}: {} / {}", v.say(Text::Free), size(free.into(), 2), size(total.into(), 2));
            v.text(EDGE + 2, y + 12, &SMALL, MUTE, &text);
        }
    }
}

/// What a computer is doing with it.
fn work(sort: Sort, wish: Wish) -> Text {
    match (wish, sort) {
        (Wish::Make, _) => Text::Making,
        (Wish::Open, Sort::Machine) => Text::Starting,
        (Wish::Open, _) => Text::Opening,
        (Wish::Close, Sort::Machine) => Text::Stopping,
        (Wish::Close, _) => Text::Closing,
        (Wish::Delete, _) => Text::Removing,
        (Wish::Check, _) => Text::Checking,
    }
}

/// What it is once that is done.
pub fn worked(doing: &Doing) -> Option<Text> {
    Some(match (doing.wish, doing.sort) {
        (Wish::Make, _) => Text::MadeIt,
        (Wish::Open, Sort::Machine) => Text::On,
        (Wish::Open, _) => Text::VaultOpen,
        (Wish::Close, Sort::Machine) => Text::Stopped,
        (Wish::Close, _) => Text::VaultClosed,
        (Wish::Delete, _) => Text::Removed,
        (Wish::Check, _) => return None,
    })
}

/// Minutes and seconds.
fn passed(time: u16) -> String {
    format!("{}:{:02}", time / 60, time % 60)
}

/// How it is with a vault, a machine or a server, and whether that is good to
/// see at once.
fn state(remote: &Remote) -> (Text, bool) {
    let text = match (remote.busy, remote.sort, remote.state) {
        (Some(wish), sort, _) => work(sort, wish),
        _ if remote.id.is_empty() && !remote.computer.is_empty() => Text::NotMade,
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
    match (remote.at.is_empty(), remote.computer.is_empty()) {
        (true, _) => remote.computer.clone(),
        (_, true) => remote.at.clone(),
        // A server is the same one through every computer.
        _ if remote.sort == Sort::Server => remote.at.clone(),
        _ => format!("{} · {}", remote.at, remote.computer),
    }
}

impl Remotes {
    fn view(&self, v: &mut View) {
        let title = match self.sort {
            Sort::Vault => Text::Vaults,
            Sort::Machine => Text::Machines,
            Sort::Server => Text::Servers,
        };
        let make = self.sort == Sort::Vault && !self.able.is_empty();
        if self.find.is_empty() {
            v.head(v.say(title), make.then_some(Text::New));
        } else {
            v.head(&format!("“{}”", self.find), make.then_some(Text::New));
        }
        let all = self.rows.as_deref().unwrap_or_default();
        let fit = v.fit();
        let mut tools = Vec::with_capacity(3);
        if self.sort == Sort::Vault {
            tools.push((Text::Keyfiles, Look::Plain));
            if all.iter().any(|row| row.state == State::On) {
                tools.push((Text::CloseThem, Look::Plain));
            }
        }
        if all.len() > fit || !self.find.is_empty() {
            tools.push((Text::Find, Look::Plain));
        }
        v.list(HEAD, self.place.fits(fit));
        for (i, remote) in self.place.shown(all, fit) {
            let (text, lit) = state(remote);
            let value = match remote.busy {
                Some(_) => match part(&remote.note).1 {
                    Some(part) => format!("{} {part}%", v.say(text)),
                    None => format!("{} {}", v.say(text), passed(remote.time)),
                },
                None if remote.computer.is_empty() => String::new(),
                None => v.say(text).into(),
            };
            let detail = whereabouts(remote);
            let icon = Some(remote_icon(remote));
            let row = Row { icon, dim: !lit, title: &remote.name, detail: &detail, value: &value, lit, ..Row::default() };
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
                _ if !self.find.is_empty() => Text::NotFound,
                (_, Sort::Server) => Text::NoServers,
                (true, _) => Text::NoneThere,
                (false, Sort::Vault) => Text::NoRemotes,
                (false, _) if self.able.is_empty() => Text::NoRemotes,
                (false, _) => Text::OldApp,
            });
        }
        v.tools(&tools, self.place.scroll(fit));
    }
}

pub fn address(mac: &[u8; 6]) -> String {
    let [a, b, c, d, e, f] = mac;
    format!("{a:02X}:{b:02X}:{c:02X}:{d:02X}:{e:02X}:{f:02X}")
}

impl Device {
    /// Its own name: what a device on Wi-Fi looks for is not that.
    fn own_name(&self) -> &str {
        if self.network || self.channel == 0 { self.name.text() } else { "" }
    }

    /// What to call it.
    pub fn title(&self, language: Language) -> String {
        match self.own_name() {
            "" if self.network => say(language, Text::HiddenName).into(),
            "" if self.label.is_empty() => {
                address(&self.mac)
            }
            "" => self.label.into(),
            name => name.into(),
        }
    }

    /// What it is, or else who made it; or how a network is closed.
    pub fn sort(&self, language: Language) -> &'static str {
        self.kind.map_or(self.label, |kind| say(language, kind))
    }

    /// From 0 to 60: -90 dBm or weaker is nothing, -30 or stronger is all.
    fn strength(&self) -> i32 {
        (i32::from(self.rssi) + 90).clamp(0, 60)
    }

    pub fn level(&self) -> String {
        if self.rssi == FAR { "–".into() } else { format!("{} dBm", self.rssi) }
    }

    fn on_channel(&self, language: Language) -> String {
        if self.channel == 0 { String::new() } else { format!("{} {}", say(language, Text::Channel), self.channel) }
    }
}

/// Two texts with a dot between them, when there are two.
fn both(first: String, second: &str) -> String {
    if first.is_empty() || second.is_empty() { first + second } else { format!("{first} · {second}") }
}

impl Tools {
    pub fn new(band: Band) -> Self {
        Self { band, devices: None, attacks: 0, listening: true, place: Place::default(), open: Vec::new() }
    }

    fn at(&self, mac: [u8; 6]) -> Option<&Device> {
        self.devices.as_deref().unwrap_or_default().iter().find(|d| d.mac == mac)
    }

    /// What somebody looks at, or zeros.
    pub fn look(&self) -> [u8; 6] {
        self.open.last().map_or([0; 6], |(mac, _)| *mac)
    }

    /// The network that is open, for the signal scan.
    pub fn network(&self) -> Option<Point> {
        let d = self.at(self.look()).filter(|d| d.network)?;
        let ago = (d.last * 10).min(255) as u8;
        Some(Point { mac: d.mac, name: d.name, channel: d.channel, side: d.side, rssi: d.rssi, ago, clients: 0 })
    }

    /// Which part of the air what is open is on, for the spectrogram.
    pub fn part(&self) -> Focus {
        match self.at(self.look()) {
            Some(d) if self.band == Band::Bluetooth => Focus::Device(d.mac),
            Some(d) if (1..=13).contains(&d.channel) => Focus::Channel(d.channel),
            _ => Focus::All,
        }
    }

    /// The rows of the page that is open now.
    fn rows(&self) -> Vec<Air> {
        const FACTS: [Text; 11] = [
            Text::Name,
            Text::Signal,
            Text::Closed,
            Text::Maker,
            Text::WhatKind,
            Text::Network,
            Text::LooksFor,
            Text::Address,
            Text::RandomAddress,
            Text::Attacks,
            Text::FirstLast,
        ];
        let open = self.at(self.look());
        let mut rows = Vec::new();
        if let Some(d) = open {
            rows.extend(FACTS.into_iter().filter(|fact| !self.fact(d, *fact, Language::English).is_empty()).map(Air::Fact));
        }
        for (i, d) in self.devices.as_deref().unwrap_or_default().iter().enumerate() {
            // What talks to a network is on the page of that one.
            let of = self.at(d.of).filter(|of| of.network && !d.network).map(|of| of.mac);
            if if self.open.is_empty() { of.is_none() } else { of.is_some() && of == open.map(|d| d.mac) } {
                rows.push(Air::Seen(i));
            }
        }
        rows
    }

    /// What is known of it, or nothing.
    fn fact(&self, d: &Device, what: Text, language: Language) -> String {
        match what {
            // Too long for the top of the page.
            Text::Name if d.own_name().len() > 24 => d.own_name().into(),
            Text::Signal => both(d.level(), &d.on_channel(language)),
            Text::Closed if d.network => d.sort(language).into(),
            Text::Maker if !d.network => d.label.into(),
            Text::WhatKind if !d.network && d.kind.is_some() => d.sort(language).into(),
            Text::Network => self.at(d.of).map(|of| of.title(language)).unwrap_or_default(),
            Text::LooksFor if d.own_name().is_empty() => d.name.text().into(),
            Text::Address | Text::RandomAddress if (d.random && !d.network) == (what == Text::RandomAddress) => address(&d.mac),
            Text::Attacks if d.attacks > 0 => format!("{}", d.attacks),
            Text::FirstLast => {
                let (before, after) = say(language, Text::Ago).split_once('#').unwrap_or_default();
                format!("{before}{}, {}{after}", brief(d.first), brief(d.last))
            }
            _ => String::new(),
        }
    }

    /// How many rows there are; the page has another place for each that is
    /// open.
    pub fn count(&self) -> usize {
        self.rows().len()
    }

    /// Opens what is on a row.
    pub fn pick(&mut self, i: u16) {
        if let Some(d) = self.devices.as_deref().unwrap_or_default().get(usize::from(i)) {
            self.open.push((d.mac, Place::default()));
            let place = Place::whole(self.count());
            if let Some((_, now)) = self.open.last_mut() {
                *now = place;
            }
        }
    }

    fn bands(&self, v: &mut View) {
        // The longest word gets more of it.
        let wide = (v.w - 2 * EDGE - 2 * GAP - 28) / 3;
        let mut x = EDGE;
        for (band, text, more) in [(Band::Wifi, Text::Wifi, 0), (Band::Bluetooth, Text::Bluetooth, 28), (Band::Mesh, Text::Mesh, 0)] {
            let look = if band == self.band { Look::Main } else { Look::Plain };
            v.button(rect(x, HEAD - 2, wide + more, 32), Act::Say(text), look, text);
            x += wide + more + GAP;
        }
    }

    fn view(&self, v: &mut View) {
        let look = self.open.last().map(|(mac, _)| *mac);
        let place = self.open.last().map_or(&self.place, |(_, place)| place);
        let (rows, fit, high) = (self.rows(), self.fit(v.wide()), v.row_high());
        let mut y = HEAD;
        if !self.listening {
            v.head(v.say(Text::Tools), None);
            self.bands(v);
            return makes_room(v, self.band, HEAD + 36);
        }
        if let Some(mac) = look {
            v.head(&self.at(mac).map(|d| d.title(v.language)).unwrap_or_default(), None);
        } else {
            v.head(v.say(Text::Tools), None);
            self.bands(v);
            y += 36;
            if self.attacks >= ATTACK {
                let at = rect(EDGE, y - 2, v.w - 2 * EDGE, 30);
                v.round(at, 9, BAD_SOFT);
                let text = format!("{} ({})", v.say(Text::UnderAttack), self.attacks);
                v.line(at.smaller(8), &SMALL, BAD_INK, &text);
                y += 32;
            }
        }
        v.list(y, place.fits(fit));
        for (i, row) in place.shown(&rows, fit) {
            let top = y + i as i32 * high;
            let d = match row {
                Air::Fact(_) => look.and_then(|mac| self.at(mac)),
                Air::Seen(number) => self.devices.as_deref().unwrap_or_default().get(*number),
            };
            let Some(d) = d else { continue };
            match row {
                Air::Fact(what) => v.pair(rect(PAD, top, v.w - 2 * PAD, high), v.say(*what), &self.fact(d, *what, v.language), None),
                Air::Seen(number) => self.row(v, i, *number as u16, d),
            }
            if !matches!(row, Air::Fact(what) if *what != Text::Signal) {
                v.fill(rect(0, top + high - 1, v.w * d.strength() / 60, 2), ACCENT);
            }
        }
        if rows.is_empty() {
            v.center(y + 40, &BODY, MUTE, v.say(if self.devices.is_none() { Text::Listening } else { Text::NoDevices }));
        }
        let more = [(Text::SignalScan, Look::Plain), (Text::Spectrum, Look::Plain)];
        let scans = self.band == Band::Wifi && (look.is_none() || self.network().is_some());
        v.tools(&more[usize::from(!scans)..], place.scroll(fit));
    }

    fn row(&self, v: &mut View, place: usize, i: u16, d: &Device) {
        let title = d.title(v.language);
        let sort = d.sort(v.language);
        let detail = both(d.on_channel(v.language), if sort == title { "" } else { sort });
        let all = self.devices.as_deref().unwrap_or_default();
        let below = match all.iter().filter(|of| !of.network && of.of == d.mac).count() {
            // How strong it is tells that it is there now.
            0 if d.last > 2 => brief(d.last),
            0 => String::new(),
            count => format!("{count} {}", v.say(Text::Clients)),
        };
        let icon = match d {
            Device { network: true, .. } => Icon::Wifi,
            Device { mesh: true, .. } => Icon::Chip,
            Device { channel: 0, .. } => Icon::Bluetooth,
            _ => Icon::Machine,
        };
        let (strong, weak) = (d.strength() >= 30, d.strength() < 15);
        let row = Row { icon: Some(icon), dim: weak, title: &title, detail: &detail, value: &d.level(), below: &below, lit: strong, ..Row::default() };
        v.row(place, Act::Pick(i), Row { danger: d.attacks >= ATTACK, ..row });
    }

    /// The choice at the top takes the place of a row, and so does the warning
    /// of an attack.
    pub fn fit(&self, wide: bool) -> usize {
        fit(wide) - if self.open.is_empty() { 1 + usize::from(self.attacks >= ATTACK) } else { 0 }
    }
}

/// "12 s", or "3 min".
fn brief(seconds: u32) -> String {
    if seconds < 60 { format!("{seconds} s") } else { format!("{} min", seconds / 60) }
}

/// Something with its icon and how it is, in the middle of the page. Gives
/// where the rest goes.
fn stand(v: &mut View, icon: Icon, lit: bool, text: Text, about: &str) -> i32 {
    let (top, side) = if v.wide() { (HEAD, 48) } else { (HEAD + 12, 72) };
    let mark = rect((v.w - side) / 2, top, side, side);
    v.round(mark, side / 4, if lit { SOFT } else { RAISED });
    v.large_icon(mark, icon, if lit { ACCENT } else { MUTE });
    let y = v.center(top + side + 6, &TITLE, if lit { ACCENT } else { INK }, v.say(text)) + 2;
    if about.is_empty() { y } else { v.center(y, &BODY, MUTE, about) + 4 }
}

fn remote_page(v: &mut View, remote: &Remote, able: &[Spot]) {
    let more = match remote.sort {
        _ if remote.busy.is_some() || remote.id.is_empty() => None,
        Sort::Vault if remote.state == State::Off => Some(Text::Delete),
        // A vault on it.
        Sort::Server if able.iter().any(|spot| spot.server == remote.id) => Some(Text::New),
        _ => None,
    };
    v.head(&remote.name, more);
    let (text, lit) = state(remote);
    let known = remote.computer.is_empty();
    let y = stand(v, remote_icon(remote), lit, if known { Text::Offline } else { text }, &whereabouts(remote));
    if remote.busy.is_some() {
        // It can take a while, and the computer knows best with what.
        let time = passed(remote.time);
        let (note, part) = part(&remote.note);
        let mut y = v.center(y + 4, &LARGE, INK, &part.map_or_else(|| time.clone(), |part| format!("{part}%")));
        if let Some(part) = part {
            v.bar(rect(30, y + 4, v.w - 60, 10), part, ACCENT);
            y += 16;
        }
        y = v.center(y + 4, &SMALL, MUTE, if note.is_empty() { v.say(Text::ComputerBusy) } else { note });
        if part.is_some() {
            v.center(y + 2, &SMALL, MUTE, &time);
        }
        return;
    }
    let mut low = low(v);
    if known {
        v.center(y, &SMALL, MUTE, v.say(Text::NeedsApp));
        return;
    }
    let mut end = low.y;
    if !remote.others.is_empty() && remote.sort != Sort::Server && remote.state != State::On {
        // Which computer opens it.
        let mut at = low;
        if v.wide() {
            (at, low) = halves(v);
        }
        end = at.y - if v.wide() { 22 } else { 70 };
        v.steps((at.x, end, at.w), 0, Text::Place, &remote.computer);
    }
    let room = (end - y) / SMALL.line();
    let mut y = y;
    for line in lines(&remote.why, &SMALL, v.w - 2 * EDGE - 8).take(room.max(0) as usize) {
        y = v.center(y, &SMALL, BAD_INK, line);
    }
    // One that could not be made is not there.
    if remote.id.is_empty() {
        return;
    }
    let text = match (remote.sort, remote.state) {
        (Sort::Server, _) => {
            let (left, right) = halves(v);
            v.button(left, Act::Say(Text::Vaults), Look::Plain, Text::Vaults);
            return v.button(right, Act::Yes, Look::Main, Text::CheckIt);
        }
        (Sort::Vault, State::On) => Text::CloseIt,
        (Sort::Vault, _) => Text::OpenIt,
        (Sort::Machine, State::On) => Text::StopIt,
        (Sort::Machine, _) => Text::StartIt,
    };
    v.button(low, Act::Yes, Look::Main, text);
}

/// On a computer, or on a server through that computer.
fn spot_name(spot: &Spot) -> String {
    if spot.server.is_empty() { spot.computer.clone() } else { format!("{} · {}", spot.name, spot.computer) }
}

impl NewVault {
    fn view(&self, v: &mut View) {
        v.head(v.say(Text::NewVault), None);
        let y = about(v, Icon::Disk, &self.name, false);
        let [first, second] = two(v, y - 2);
        v.steps(first, 0, Text::Size, &size(SIZES[self.size].into(), 2));
        let spot = spot_name(&self.spots[self.spot]);
        let y;
        if self.spots.len() > 1 {
            v.steps(second, 1, Text::Place, &spot);
            y = second.1 + 66;
        } else {
            v.pair(rect(second.0 + 2, second.1, second.2 - 2, 36), v.say(Text::Place), &spot, None);
            y = second.1 + if v.wide() { 66 } else { 44 };
        }
        v.block(EDGE + 2, y, v.w - 2 * EDGE - 4, &SMALL, MUTE, v.say(Text::MakeVaultRule));
        v.button(low(v), Act::Yes, Look::Main, Text::Make);
    }
}

impl CardPage {
    fn view(&self, v: &mut View) {
        if let Some(problem) = self.wrong {
            v.head(v.say(Text::Card), None);
            if problem == Problem::NoCard {
                let y = nothing_yet(v, Some(Icon::Card), Text::NoCard);
                v.center(y + 6, &SMALL, MUTE, v.say(Text::PutIn));
            } else {
                nothing(v, Some(Icon::Card), Text::OtherCard);
                v.button(low(v), Act::Say(Text::Format), Look::Danger, Text::Format);
            }
            return;
        }
        let name = self.folder.rsplit('/').next().unwrap_or_default();
        let more = self.place.ready.then_some(Text::More);
        match (&self.chosen, &self.carry) {
            (Some(chosen), _) => v.head(&format!("{} {}", chosen.len(), v.say(Text::Chosen)), None),
            (None, Some((_, keep))) => {
                v.head(v.say(if *keep { Text::Copy } else { Text::Move }), Some(Text::Cancel));
            }
            (None, None) if !self.find.is_empty() => v.head(&format!("“{}”", self.find), None),
            (None, None) if name.is_empty() => v.head(v.say(Text::Card), more),
            (None, None) => v.head(name, more),
        }
        let fit = v.fit();
        v.list(HEAD, self.place.fits(fit));
        for (i, file) in self.place.shown(&self.rows, fit) {
            let value = match self.order {
                // One that was found needs the room for its name and place.
                _ if file.folder || !self.find.is_empty() => String::new(),
                Order::New => day(file.changed),
                _ => size(file.bytes.into(), 0),
            };
            let mark = self.chosen.as_ref().map(|c| c.contains(&file.path()));
            let icon = match () {
                () if file.folder => Icon::Folder,
                () if file.encrypted() => Icon::Lock,
                () if file.photo() => Icon::Eye,
                () => Icon::File,
            };
            let detail = if file.place == self.folder { "" } else { &file.place };
            let row = Row { icon: Some(icon), dim: !file.folder, title: &file.name, detail, value: &value, mark, ..Row::default() };
            v.row(i, Act::Pick(i as u16), Row { next: file.folder, ..row });
        }
        if !self.place.ready {
            nothing(v, None, Text::Searching);
        } else if self.place.total == 0 {
            nothing(v, Some(Icon::Folder), if self.find.is_empty() { Text::FolderEmpty } else { Text::NotFound });
        }
        let scroll = self.place.scroll(fit);
        if let Some(chosen) = &self.chosen {
            let tools = [(Text::Actions, Look::Main)];
            v.tools(if chosen.is_empty() { &[] } else { &tools }, scroll);
        } else if self.carry.is_some() {
            v.tools(&[(Text::Here, Look::Main)], scroll);
        } else {
            let tools = [(Text::Select, Look::Plain), (Text::Find, Look::Plain)];
            let from = if self.place.ready { usize::from(self.place.total == 0) } else { 2 };
            v.tools(&tools[from..], scroll);
        }
    }
}

/// The day that something on the card changed, or nothing when the board or
/// camera did not know that.
fn day(changed: u32) -> String {
    let (year, month, day) = (1980 + (changed >> 25), changed >> 21 & 15, changed >> 16 & 31);
    if year == 1980 { String::new() } else { format!("{day}-{month}-{year}") }
}

fn file_page(v: &mut View, file: &File) {
    v.head(&file.name, None);
    let mut line = size(file.bytes.into(), 0);
    let day = day(file.changed);
    if !day.is_empty() {
        let (hour, minute) = (file.changed >> 11 & 31, file.changed >> 5 & 63);
        line = format!("{line}, {day} {hour}:{minute:02}");
    }
    v.line(rect(EDGE + 2, HEAD - 4, v.w - 2 * EDGE, 18), &SMALL, MUTE, &line);
    let sealed = file.name.ends_with(SEALED);
    let first = (!sealed).then_some((Text::Look, Look::Main));
    let into = sealed.then_some((Text::Restore, Look::Main));
    let rest = [
        (!sealed).then_some((if file.encrypted() { Text::Unseal } else { Text::Seal }, Look::Plain)),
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
pub fn low(v: &View) -> Rect {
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
pub fn halves(v: &View) -> (Rect, Rect) {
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

/// A page with nothing on it, or nothing yet.
pub fn nothing(v: &mut View, icon: Option<Icon>, text: Text) {
    if text == Text::Searching && v.soon {
        return;
    }
    nothing_yet(v, icon, text);
}

/// The radio is busy with the connection of the board, and the page wants it
/// for this.
pub fn makes_room(v: &mut View, band: Band, y: i32) {
    let (icon, why) = if band == Band::Bluetooth { (Icon::Wifi, Text::PauseWifi) } else { (Icon::Bluetooth, Text::PauseBluetooth) };
    let mut y = y + if v.wide() { 2 } else { 12 };
    if !v.wide() {
        let at = rect((v.w - 64) / 2, y, 64, 64);
        v.round(at, 16, SOFT);
        v.large_icon(at, icon, ACCENT);
        y += 76;
    }
    v.center(y, &BODY, MUTE, v.say(why));
    v.button(low(v), Act::Say(Text::Pause), Look::Main, Text::Pause);
}

/// The same, for something under it.
fn nothing_yet(v: &mut View, icon: Option<Icon>, text: Text) -> i32 {
    let mut y = HEAD + if v.wide() { 6 } else { 40 };
    if let Some(icon) = icon {
        let at = rect((v.w - 64) / 2, y, 64, 64);
        v.round(at, 16, SOFT);
        v.large_icon(at, icon, ACCENT);
        y += 76;
    }
    v.center(y, &BODY, MUTE, v.say(text))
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

/// The first page of an open vault.
pub const HOME: [Text; 10] = [
    Text::Logins,
    Text::Passkeys,
    Text::Static,
    Text::SshKeys,
    Text::Keys,
    Text::Vaults,
    Text::Servers,
    Text::Machines,
    Text::Card,
    Text::Settings,
];

fn home(v: &mut View, ui: &Ui, place: &Place, fit: usize) {
    let status = &ui.status;
    if status.lock == Lock::Open {
        if let Some(doing) = status.doing.as_ref().filter(|doing| doing.end.is_none()) {
            let time = doing.part.map_or_else(|| passed(doing.time), |part| format!("{part}%"));
            let room = v.w - 2 * EDGE - 96;
            let wide = SMALL.width(&time);
            let what = format!("{}: {}", doing.name, v.say(work(doing.sort, doing.wish)));
            v.text(EDGE, (TOP - SMALL.line()) / 2, &SMALL, ACCENT, &time);
            v.line(rect(EDGE + wide + 6, 0, room - wide - 6, TOP), &SMALL, INK, &what);
        } else {
            v.text(PAD, (TOP - BODY.line()) / 2, &BODY, INK, "espcrypt");
            if let Some(unix) = status.time {
                let (_, now) = time::show(unix, ui.settings.zone);
                v.text(PAD + BODY.width("espcrypt") + 8, (TOP - SMALL.line()) / 2, &SMALL, MUTE, &now);
            }
        }
        v.state(status, TOP);
        v.list_at_top(place.fits(fit));
        for (i, text) in place.shown(&HOME, fit) {
            v.row(i, Act::Say(*text), Row { icon: Some(icon(*text)), title: v.say(*text), next: true, ..Row::default() });
        }
        v.icon_button(v.tool(0), Act::Say(Text::Lock), Icon::Lock, Look::Main);
        v.icon_button(v.tool(1), Act::Say(Text::TurnOff), Icon::Power, Look::Off);
        return v.arrows(TOOL, place.scroll(fit));
    }
    v.state(status, HEAD);
    let new = status.lock == Lock::New;
    let (logo, name) = if v.wide() { (4, 66) } else { (54, 126) };
    v.logo(logo);
    v.center(name, &TITLE, INK, "espcrypt");
    let y = v.center(name + 24, &BODY, MUTE, v.say(if new { Text::Welcome } else { Text::Locked }));
    if !new {
        let why = locked_why(v, &status.why);
        v.middle(rect(EDGE, y + 2, v.w - 2 * EDGE, SMALL.line()), &SMALL, FAINT, &why);
    }
    let (left, right) = halves(v);
    let main = rect(EDGE, left.y - GAP - 48, v.w - 2 * EDGE, 48);
    v.button(main, Act::Yes, Look::Main, if new { Text::Start } else { Text::Unlock });
    // Without a battery the cable is what turns it off.
    if status.battery.is_none() {
        return v.button(low(v), Act::Say(Text::Settings), Look::Plain, Text::Settings);
    }
    v.button(left, Act::Say(Text::Settings), Look::Plain, Text::Settings);
    v.button(right, Act::Say(Text::TurnOff), Look::Plain, Text::TurnOff);
}

fn locked_why(v: &View, why: &Why) -> String {
    let (text, what) = match why {
        Why::On => (Text::WhyOn, ""),
        Why::Quiet(minutes) => (Text::WhyQuiet, &*format!("{minutes}")),
        Why::Here => (Text::WhyHere, ""),
        Why::Computer(name) if name.is_empty() => (Text::WhyCable, ""),
        Why::Computer(name) => (Text::WhyComputer, name.as_str()),
        Why::Updated => (Text::WhyUpdated, ""),
        Why::Crashed => (Text::WhyCrashed, ""),
        Why::Again => (Text::WhyAgain, ""),
    };
    v.say(text).replace('#', what)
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
        Group::Logins => Text::Passwords,
        Group::Passkeys => Text::Passkeys,
        Group::Static => Text::Static,
        Group::Ssh => Text::SshKeys,
        Group::Keys => Text::Keys,
        Group::Files => Text::Keyfiles,
    }
}

impl List {
    fn view(&self, v: &mut View) {
        // Passkeys are made in the browser.
        let new = (self.group != Group::Passkeys).then_some(Text::New);
        match &self.chosen {
            Some(chosen) => v.head(&format!("{} {}", chosen.len(), v.say(Text::Chosen)), None),
            None if !self.find.is_empty() => v.head(&format!("“{}”", self.find), new),
            None => match &self.only {
                Only::All => v.head(v.say(title(self.group)), new),
                Only::Codes => v.head("2FA", new),
                Only::Tag(tag) => v.head(tag, new),
            },
        }
        let fit = v.fit();
        v.list(HEAD, self.place.fits(fit));
        for (i, item) in self.place.shown(&self.rows, fit) {
            let mark = self.chosen.as_ref().map(|c| c.contains(&(item.id, item.kind)));
            let value = item.code.as_ref().map(|code| code.0.as_str()).unwrap_or_default();
            let icon = Some(item_icon(item.kind));
            v.row(i, Act::Pick(i as u16), Row { icon, title: &item.label, detail: &item.detail, value, lit: true, mark, ..Row::default() });
        }
        if self.place.ready && self.place.total == 0 {
            nothing(v, Some(icon(title(self.group))), match self.group {
                _ if !self.find.is_empty() || self.only != Only::All => Text::NotFound,
                Group::Passkeys => Text::NoPasskeys,
                _ => Text::Nothing,
            });
        } else if !self.place.ready {
            nothing(v, None, Text::Searching);
        }
        let scroll = self.place.scroll(fit);
        if let Some(chosen) = &self.chosen {
            let tools = [if list_only(self.group) { (Text::Delete, Look::Danger) } else { (Text::Actions, Look::Main) }];
            return v.tools(if chosen.is_empty() { &[] } else { &tools }, scroll);
        }
        let mut tools = Vec::with_capacity(3);
        if self.place.total > 0 {
            tools.push((Text::Select, Look::Plain));
        }
        if self.place.total > fit || !self.find.is_empty() {
            tools.push((Text::Find, Look::Plain));
        }
        if self.group == Group::Logins && (self.place.total > 0 || self.only != Only::All) {
            tools.push((Text::Filter, if self.only == Only::All { Look::Plain } else { Look::Main }));
        }
        v.tools(&tools, scroll);
    }
}

/// "123 456": groups are easier to type over.
fn code_bar(v: &mut View, at: Rect, left: u32, period: u8) {
    let part = (left * 100 / u32::from(period.max(1))) as u8;
    v.bar(at, part, if left <= 5 { BAD } else { ACCENT });
}

impl ItemPage {
    fn view(&self, v: &mut View, fit: usize) {
        v.head(&self.item.label, Some(Text::More));
        let wide = v.w - 2 * EDGE;
        let left = self.code_left().unwrap_or(0);
        let kind = item_icon(self.item.kind);
        match &self.open {
            Some(Reply::Login(login)) => self.login(v, login, left, fit),
            Some(Reply::Public(text)) => long(v, under_head(v), &MONO, text, self.top, false),
            Some(Reply::Code { digits, period, .. }) => {
                let high = if v.wide() { 130 } else { 150 };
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
                    v.list(HEAD, 2);
                    let (high, wide) = (v.row_high(), v.w - 2 * PAD);
                    v.pair(rect(PAD, HEAD, wide, high), v.say(Text::Website), &self.item.label, None);
                    v.pair(rect(PAD, HEAD + high, wide, high), v.say(Text::Username), &self.item.detail, None);
                }
                _ => nothing(v, None, Text::Searching),
            },
        }
    }

    fn login(&self, v: &mut View, login: &Login, left: u32, fit: usize) {
        let rows = login.rows(v.language);
        let high = v.row_high();
        v.list(HEAD, self.place.fits(fit));
        for (i, (field, name, value)) in self.place.shown(&rows, fit) {
            let at = rect(PAD, HEAD + i as i32 * high, v.w - 2 * PAD, high);
            let icon = match field {
                Field::Change(_) => Some(Icon::Edit),
                Field::Code => None,
                _ => Some(Icon::Eye),
            };
            v.pair(at, name, value, icon.map(|icon| (Act::Pick(i as u16), icon)));
            if let (Field::Code, Some((digits, _, period))) = (field, &login.code)
                && *value == digits.as_str()
            {
                let seconds = format!("{left} s");
                v.text(at.right() - SMALL.width(&seconds), at.y + high / 2 - 16, &SMALL, MUTE, &seconds);
                code_bar(v, rect(at.right() - 60, at.y + high / 2 + 6, 60, 4), left, *period);
            }
        }
        if rows.is_empty() {
            nothing(v, Some(Icon::Password), Text::Nothing);
        }
        v.tools(&[], self.place.scroll(fit));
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

fn menu_page(v: &mut View, ui: &Ui, place: &Place, fit: usize) {
    v.head(v.say(Text::Settings), None);
    let open = ui.status.lock == Lock::Open;
    v.list(HEAD, place.fits(fit));
    for (i, mut text) in menu(open).skip(place.top).take(fit).enumerate() {
        // Without a battery there is only the lock.
        if text == Text::LockAndPower && ui.status.battery.is_none() {
            text = Text::LockAfter;
        }
        let value = match text {
            Text::Wireless => match ui.status.radio {
                Radio::Off => v.say(Text::Off),
                Radio::Wifi => "Wi-Fi",
                Radio::Bluetooth => "Bluetooth",
            }
            .into(),
            Text::Inside => v.say(if ui.settings.ask_inside { Text::Asks } else { Text::AsksNot }).into(),
            Text::LockAfter => span(v, u32::from(ui.settings.lock_after) * 60),
            Text::LockWith => v.say(if ui.settings.button { Text::BootButton } else { Text::Touching }).into(),
            Text::Language => LANGUAGES[ui.settings.language as usize].1.into(),
            Text::Time => ui.status.time.map(|unix| time::show(unix, ui.settings.zone).1).unwrap_or_default(),
            Text::Firmware => match (ui.status.firmware.step, newer(&ui.status.firmware)) {
                (Step::Fetches(part), _) => format!("{part}%"),
                (_, Some((version, _))) => format!("→ {version}"),
                _ => String::new(),
            },
            _ => String::new(),
        };
        let lit = text == Text::Firmware;
        v.row(i, Act::Say(text), Row { value: &value, lit, next: !matches!(text, Text::Inside | Text::LockWith) && entry(v, text).next, ..entry(v, text) });
    }
    v.tools(&[], place.scroll(fit));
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
    let (lock, off) = (span(v, u32::from(settings.lock_after) * 60), span(v, u32::from(settings.off_after) * 60));
    let [first, second] = two(v, HEAD - 6);
    let Some(b) = battery else {
        v.head(v.say(Text::LockAfter), None);
        return v.steps((EDGE, HEAD, v.w - 2 * EDGE), 0, Text::LockAfter, &lock);
    };
    v.head(v.say(Text::LockAndPower), None);
    v.steps(first, 0, Text::LockAfter, &lock);
    v.steps(second, 1, Text::OffAfter, &off);
    let y = second.1 + 68;
    let mut state = format!("{}%   {}.{:02} V", b.percent, b.millivolts / 1000, b.millivolts % 1000 / 10);
    if b.cable {
        state = format!("{state}   {}", v.say(if b.percent == 100 { Text::Charged } else { Text::Charging }));
    }
    v.middle(rect(EDGE, y, v.w - 2 * EDGE, 20), &BODY, INK, &state);
    v.center(y + 24, &SMALL, MUTE, v.say(if b.cable { Text::OnCable } else if settings.button { Text::OffRuleBoot } else { Text::OffRule }));
    v.button(low(v), Act::Yes, Look::Plain, Text::TurnOff);
}

fn button(v: &mut View) {
    v.head(v.say(Text::LockWith), None);
    let y = about(v, Icon::Power, v.say(Text::BootButton), false);
    let y = v.block(EDGE + 2, y, v.w - 2 * EDGE - 4, &BODY, TEXT, v.say(Text::ButtonRule));
    v.block(EDGE + 2, y + 10, v.w - 2 * EDGE - 4, &BODY, ACCENT, v.say(Text::ButtonNow));
}

fn wipe_code(v: &mut View, on: bool) {
    v.head(v.say(Text::WipeCode), None);
    let y = about(v, Icon::Trash, v.say(if on { Text::Enabled } else { Text::Off }), false);
    v.block(EDGE + 2, y, v.w - 2 * EDGE - 4, &BODY, TEXT, v.say(Text::WipeCodeRule));
    if on {
        let (left, right) = halves(v);
        v.button(left, Act::No, Look::Plain, Text::SwitchOff);
        v.button(right, Act::Yes, Look::Plain, Text::Change);
    } else {
        v.button(low(v), Act::Yes, Look::Main, Text::SetCode);
    }
}

fn wireless(v: &mut View, status: &Status, known: Option<&(String, String)>, place: &Place, fit: usize) {
    v.head(v.say(Text::Wireless), None);
    let radios = [(Radio::Off, v.say(Text::Off)), (Radio::Wifi, "Wi-Fi"), (Radio::Bluetooth, "Bluetooth")];
    v.list(HEAD, place.fits(fit));
    for i in 0..place.fits(fit) {
        let which = place.top + i;
        if let Some((radio, title)) = radios.get(which) {
            v.choice(i, title, "", status.radio == *radio);
            continue;
        }
        let (text, name) = match known {
            Some((first, _)) if which == 3 => (Text::MainNetwork, first.as_str()),
            Some((_, spare)) => (Text::SpareNetwork, spare.as_str()),
            None => (if which == 3 { Text::MainNetwork } else { Text::SpareNetwork }, ""),
        };
        let value = if name.is_empty() && known.is_some() { v.say(Text::None) } else { name };
        v.row(i, Act::Pick(i as u16), Row { title: v.say(text), value, next: true, ..Row::default() });
    }
    v.tools(&[], place.scroll(fit));
    if !v.wide() {
        let y = HEAD + place.fits(fit) as i32 * v.row_high() + 10;
        v.center(y, &SMALL, MUTE, v.say(Text::WirelessRule));
    }
}

/// How many rows this page has before the computers and servers.
pub const WAY_ROWS: usize = 2;

fn tailnet_page(v: &mut View, tailnet: Option<&Tailnet>, place: &Place, fit: usize) {
    v.head(v.say(Text::Tailnet), None);
    let Some(t) = tailnet else {
        return nothing(v, None, Text::Searching);
    };
    if !t.helper.is_empty() {
        let y = nothing_yet(v, Some(Icon::Machine), Text::WizardOpen);
        v.center(y + 4, &TITLE, INK, &t.helper);
        return v.button(low(v), Act::No, Look::Main, Text::Ready);
    }
    if t.through.is_empty() {
        nothing_yet(v, Some(Icon::Server), Text::TailnetRule);
        return v.button(low(v), Act::Yes, Look::Main, Text::StartWizard);
    }
    v.list(HEAD, place.fits(fit));
    for i in 0..place.fits(fit) {
        let which = place.top + i;
        let ms;
        let (row, act) = match which {
            0 => {
                let value = v.say(if t.on { Text::SwitchedOn } else { Text::Off });
                (Row { icon: Some(Icon::Power), title: v.say(Text::Tailnet), value, ..Row::default() }, Act::More(0))
            }
            1 => {
                let detail = match t.way {
                    Way::Off | Way::Open(_) => Text::TheWay,
                    Way::NoWifi => Text::WantsWifi,
                    Way::Calling => Text::Calling,
                    Way::Gone => Text::NoAnswer,
                    Way::Other => Text::OtherServer,
                    Way::NoKey => Text::NotKnown,
                    Way::Memory => Text::TooLittleMemory,
                };
                ms = if let Way::Open(ms) = t.way { format!("{ms} ms") } else { String::new() };
                let row = Row { icon: Some(Icon::Server), dim: ms.is_empty(), title: &t.through, detail: v.say(detail), ..Row::default() };
                (Row { value: &ms, ..row }, Act::Nothing)
            }
            _ => {
                let Some(reach) = t.rows.get(which - WAY_ROWS) else { break };
                let open = matches!(t.way, Way::Open(_));
                ms = match reach.there {
                    There::Yes(ms) if open => format!("{ms} ms"),
                    There::Unknown if open => "…".into(),
                    _ => String::new(),
                };
                let detail = match reach.there {
                    _ if reach.uses => v.say(Text::UsesBoard),
                    There::No if open => v.say(Text::NoAnswer),
                    There::Forbidden if open => v.say(Text::NotAllowed),
                    _ => "",
                };
                let icon = if reach.computer { Icon::Machine } else { Icon::Server };
                let there = open && matches!(reach.there, There::Yes(_));
                (Row { icon: Some(icon), dim: !there, title: &reach.name, detail, value: &ms, lit: reach.uses, ..Row::default() }, Act::Nothing)
            }
        };
        v.row(i, act, row);
    }
    v.tools(&[(Text::Wizard, Look::Plain)], place.scroll(fit));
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
    let ((left, wide), place, rule) = if v.wide() {
        let half = (v.w - 2 * EDGE - 2 * GAP) / 2;
        ((EDGE, half), (EDGE + half + 2 * GAP, HEAD + 6, half), HEAD + 90)
    } else {
        ((EDGE, v.w - 2 * EDGE), (EDGE, HEAD + 84, v.w - 2 * EDGE), HEAD + 156)
    };
    match ui.status.time {
        Some(unix) => {
            let (date, clock) = time::show(unix, ui.settings.zone);
            v.middle(rect(left, HEAD + 2, wide, 48), &DIGITS, INK, &clock);
            v.middle(rect(left, HEAD + 52, wide, 20), &BODY, MUTE, &date);
        }
        None => {
            let mut y = HEAD + 14;
            for line in lines(v.say(Text::NoTime), &BODY, wide) {
                v.middle(rect(left, y, wide, BODY.line()), &BODY, MUTE, line);
                y += BODY.line();
            }
        }
    }
    let (sign, zone) = (if ui.settings.zone < 0 { '–' } else { '+' }, ui.settings.zone.unsigned_abs());
    let zone = format!("UTC{sign}{}:{:02}", zone / 4, zone % 4 * 15);
    v.steps(place, 0, Text::Zone, &zone);
    v.center(rule, &SMALL, MUTE, v.say(Text::TimeRule));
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
    let wide = (v.w - 2 * PAD - (across - 1) * GAP) / across;
    let lines = lines.into_iter().filter(|(_, value)| !value.is_empty());
    let high = if v.wide() { 44 } else { 38 };
    v.fill(rect(0, HEAD, v.w, 1), LINE);
    for (i, (name, value)) in lines.enumerate() {
        let i = i as i32;
        let at = rect(PAD + i % across * (wide + GAP), HEAD + 1 + i / across * high, wide, high);
        v.pair(at, v.say(name), &value, None);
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
            Then::Spare(Some(_)) => (Text::SpareNetwork, Text::SpareRule, Text::Keep),
            Then::Spare(None) => (Text::SpareNetwork, Text::RadioRule, Text::Remove),
            Then::Seal(..) => (Text::Seal, Text::SealRule, Text::Seal),
            Then::Backup => (Text::Backup, Text::BackupRule, Text::Make),
            Then::Format => (Text::Format, Text::FormatRule, Text::HoldToErase),
            Then::Install(_) => (Text::Firmware, Text::InstallRule, Text::Install),
            Then::Erase => (Text::EraseAll, Text::EraseRule, Text::HoldToErase),
        };
        v.head(v.say(title), None);
        let good = matches!(self.then, Then::Radio(..) | Then::Spare(Some(_)) | Then::Backup | Then::Seal(..) | Then::Install(_));
        let sign = match &self.then {
            Then::Radio(Radio::Bluetooth, _) => Icon::Bluetooth,
            Then::Radio(..) | Then::Spare(_) => Icon::Wifi,
            Then::Backup => Icon::Sync,
            Then::Seal(..) => Icon::Lock,
            Then::Unpair(_) => Icon::Machine,
            Then::Install(_) => Icon::Chip,
            Then::DeleteRemote(_) => Icon::Disk,
            _ => Icon::Trash,
        };
        let name = if self.about.is_empty() { v.say(title) } else { &self.about };
        let y = about(v, sign, name, !good);
        let text = v.say(text).replace('#', &format!("{}", ui.status.firmware.own));
        v.block(EDGE + 2, y, v.w - 2 * EDGE - 4, &BODY, TEXT, &text);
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
        Ask::Tailnet => (Text::AskTailnet, Text::AskTailnetMore),
        Ask::Update => (Text::AskUpdate, Text::AskUpdateMore),
        Ask::Action => (Text::AskAction, Text::AskActionMore),
        Ask::PasskeysErase => (Text::AskPasskeysErase, Text::AskPasskeysEraseMore),
        Ask::WipeCode => (Text::AskWipeCode, Text::WipeCodeRule),
        Ask::EraseAll => (Text::AskEraseAll, Text::AskEraseAllMore),
    };
    let wide = v.w - 2 * EDGE;
    let left = format!("{} s", question.left);
    v.text(v.w - EDGE - SMALL.width(&left), 12, &SMALL, MUTE, &left);
    let sign = match question.ask {
        Ask::PasskeyMake | Ask::PasskeyUse => Icon::Key,
        Ask::Sign => Icon::Edit,
        Ask::Pair => Icon::Machine,
        Ask::Tailnet => Icon::Server,
        Ask::WipeCode => Icon::Trash,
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
    let top = match (v.wide(), status.update.is_some() && stop) {
        (false, _) => 80,
        (true, false) => 30,
        // The button needs its place too.
        (true, true) => 8,
    };
    v.logo(top);
    // This one is too long for one line.
    if text == Text::Updating {
        v.center(top + 70, &BODY, INK, v.say(text));
        return;
    }
    v.center(top + 70, &TITLE, INK, v.say(text));
    if let Some(part) = status.update {
        v.bar(rect(30, top + 104, v.w - 60, 10), part, ACCENT);
        let y = v.center(top + 124, &BODY, INK, &format!("{part}%"));
        let more = match (text, status.firmware.wrong) {
            (Text::Receiving, _) => Text::ReceivingMore,
            // It waits for the network, and tries again.
            (_, Some(problem)) => problem_text(problem),
            _ => Text::InstallingMore,
        };
        v.center(y + 4, &SMALL, MUTE, v.say(more));
        if stop {
            v.button(low(v), Act::No, Look::Plain, Text::Halt);
        }
        return;
    }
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

/// What went wrong, or where something is now, over the bottom of the page.
pub fn message(v: &mut View, text: &str, wrong: bool) {
    let wide = v.w - 2 * EDGE - 2 * PAD - 24;
    let high = lines(text, &BODY, wide).count() as i32 * BODY.line() + 20;
    let at = rect(EDGE, v.h - high - 6, v.w - 2 * EDGE, high);
    v.edged(at, 10, RAISED, RIM);
    let (icon, tone) = if wrong { (Icon::Warning, BAD) } else { (Icon::Check, ACCENT) };
    v.icon(rect(at.x + PAD, at.y, 16, high), icon, tone);
    v.block(at.x + PAD + 24, at.y + 10, wide, &BODY, INK, text);
}
