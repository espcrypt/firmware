//! What is on the screen, and what a touch does to it.

use alloc::{format, string::String, vec::Vec};

use crate::{
    board::*,
    canvas::*,
    keys::{Shift, Typing},
    kit::*,
    pages::{self, *},
    pen::{CROSSES, Calibration, Pen, Raw},
    text::Text,
    time,
};

/// How often `tick` runs in a second.
pub const TICKS: u32 = 10;
/// A finger has to be this long on the colours to take them.
const TAKE: u32 = 2 * TICKS;
/// How long a button for something dangerous has to be held down.
const HOLD: u32 = 5 * TICKS;
/// A question that comes up under a finger must not be answered by it.
const QUESTION_WAIT: u32 = 6;
/// A secret goes away by itself.
const SHOWN: u32 = 20 * TICKS;
/// Minutes. A locked board has nothing to stay on for.
const LOCKED_OFF: u16 = 2;
/// How far a finger moves before it scrolls.
const DRAG: i32 = 14;
/// A finger that stays this long on a minus, a plus or the erase key repeats it.
const REPEAT: u32 = 6;
/// More things at once than this take too much memory.
const MOST_CHOSEN: usize = 64;

/// The values of the settings with a minus and a plus; 0 is never.
const DARK: [u16; 6] = [15, 30, 60, 120, 300, 0];
const LOCK: [u16; 7] = [1, 2, 5, 10, 30, 60, 0];
const OFF: [u16; 7] = [2, 5, 10, 30, 60, 240, 0];

/// What is typed is for this.
pub enum Goal {
    Setup,
    SetupAgain(Secret),
    Unlock,
    Old,
    New(Secret),
    NewAgain(Secret, Secret),
    Find,
    /// The text that gets this name, when it was made already.
    TextName(Option<Secret>),
    Text(String),
    CodeName,
    Code(String),
    SshName,
    Rename(i64, Kind),
    WifiName,
    WifiPassword(String),
    PairName,
    VaultName(Vec<String>),
    /// The folder it comes in.
    Folder(String),
    /// The place of what gets another name, and whether its page is open.
    FileName(String, bool),
    /// The file that opens with it.
    FilePassphrase(String),
    Date,
    Clock(u64),
}

pub struct Ui {
    pub settings: Settings,
    pub(crate) status: Status,
    pages: Vec<Page>,
    pen: Pen,
    /// Where the finger came down.
    start: Option<(i32, i32)>,
    pressed: Option<Act>,
    /// What was under the finger at first.
    first: Option<Act>,
    /// How long it is held down there.
    held: u32,
    /// The rest of this touch does nothing.
    ignore: bool,
    /// The first row of the list when the finger came down.
    drag: Option<usize>,
    idle: u32,
    /// How long there is no power on the cable.
    loose: u32,
    dark: bool,
    /// The board is at work, with what to say meanwhile. Without a text the
    /// page stays as it is.
    work: Option<Option<Text>>,
    /// Waits until the work before it is done.
    next: Option<(Job, Option<Text>)>,
    message: Option<(Text, bool, u32)>,
    /// The question that is open and for how long.
    question: (u32, u32),
    answered: Option<u32>,
    told_low: bool,
    empty: u32,
    changed: bool,
}

impl Ui {
    /// Without settings the board is new. `held` when a finger was on the
    /// screen while the board started: then the colours and the touch panel
    /// are set up again.
    pub fn new(settings: Option<Settings>, held: bool) -> Ui {
        let mut pages = Vec::from([Page::Home]);
        if settings.is_none() {
            pages.push(Page::Languages);
        }
        if held {
            pages.extend([Page::Cross(Vec::new(), None), Page::Colours]);
        }
        Ui {
            settings: settings.unwrap_or_default(),
            status: Status::default(),
            pages,
            pen: Pen::default(),
            start: None,
            pressed: None,
            first: None,
            held: 0,
            ignore: held,
            drag: None,
            idle: 0,
            loose: 0,
            dark: false,
            work: None,
            next: None,
            message: None,
            question: (0, 0),
            answered: None,
            told_low: false,
            empty: 0,
            changed: true,
        }
    }

    /// 1 to 10, or 0 when the screen is off.
    pub fn light(&self) -> u8 {
        if self.dark { 0 } else { self.settings.light }
    }

    /// Whether the picture is on its side.
    pub fn on_side(&self) -> bool {
        match self.pages.last() {
            _ if self.covered() => self.settings.wide,
            // These find out how the panel is, before it is turned.
            Some(Page::Cross(..) | Page::Colours) => false,
            Some(Page::Type(typing)) if !typing.digits => self.settings.wide || self.settings.wide_keys,
            _ => self.settings.wide,
        }
    }

    fn rows(&self) -> usize {
        rows(self.settings.wide)
    }

    pub fn size(&self) -> (i32, i32) {
        if self.on_side() { (320, 240) } else { (240, 320) }
    }

    /// Whether there is something new to draw, once.
    pub fn changed(&mut self) -> bool {
        core::mem::take(&mut self.changed)
    }

    pub fn draw(&self, canvas: &mut dyn Canvas) {
        let size = self.size();
        // A screen that is off still remembers its picture.
        canvas.fill(rect(0, 0, size.0, size.1), if self.dark { Color(0) } else { BG });
        if !self.dark {
            self.view(&mut View::draw(canvas, size, self.settings.language, self.pressed));
        }
    }

    /// Something lies over the page.
    fn covered(&self) -> bool {
        self.empty > 0 || self.open_question().is_some() || self.busy().is_some()
    }

    fn open_question(&self) -> Option<&Question> {
        self.status.question.as_ref().filter(|q| Some(q.id) != self.answered)
    }

    fn busy(&self) -> Option<Text> {
        match self.status.going {
            Going::No => {}
            Going::Restart => return Some(Text::Restarting),
            Going::Update => return Some(Text::Updating),
        }
        self.work.flatten()
    }

    fn view(&self, v: &mut View) {
        if self.empty > 0 {
            return pages::empty(v);
        }
        if let Some(question) = self.open_question() {
            return pages::question(v, question, self.hold_part());
        }
        if let Some(text) = self.busy() {
            return pages::busy(v, text, &self.status);
        }
        if let Some(page) = self.pages.last() {
            page.view(v, self);
        }
        if let Some((text, good, _)) = self.message {
            pages::message(v, text, good);
        }
    }

    pub(crate) fn hold_part(&self) -> u8 {
        if self.pressed == Some(Act::Hold) { (self.held * 100 / HOLD).min(100) as u8 } else { 0 }
    }

    pub(crate) fn take_part(&self) -> u8 {
        if self.start.is_some() { (self.held * 100 / TAKE).min(100) as u8 } else { 0 }
    }

    /// A measurement of the touch panel, or none when nothing touches it.
    /// Some fifty times a second.
    pub fn touch(&mut self, raw: Option<Raw>, board: &mut dyn Board) {
        let there = raw.is_some();
        if let Some(raw) = self.pen.feed(raw) {
            self.idle = 0;
            if self.dark {
                // The first touch only wakes the screen.
                self.dark = false;
                self.ignore = true;
                self.changed = true;
            }
            if !self.ignore {
                self.finger(raw);
            }
            return;
        }
        if !self.ignore && self.start.is_some() {
            self.gone(board);
        }
        // One measurement is not a touch yet, but the finger is not gone.
        self.ignore &= there;
        self.start = None;
        self.drag = None;
        self.first = None;
        self.held = 0;
        if self.pressed.take().is_some() {
            self.changed = true;
        }
    }

    fn finger(&mut self, raw: Raw) {
        if !self.covered()
            && let Some(Page::Cross(_, now)) = self.pages.last_mut()
        {
            *now = Some(raw);
            self.start = Some((0, 0));
            return;
        }
        let at = self.place(raw);
        let under = self.under(at);
        let Some(start) = self.start else {
            self.start = Some(at);
            self.first = under;
            self.pressed = under;
            self.drag = self.list().map(|place| place.top);
            self.changed = true;
            return;
        };
        if let Some(top) = self.drag
            && (self.first.is_none() || (at.1 - start.1).abs() > DRAG)
        {
            // The list goes along with the finger.
            self.first = None;
            if self.pressed.take().is_some() {
                self.changed = true;
            }
            self.scroll_to(top as i32 + (start.1 - at.1) / (ROW / 2));
            return;
        }
        // On the keyboard a finger can move to the right key; another button
        // only counts when the finger stays on it.
        let now = under.filter(|_| self.typing() || under == self.first);
        if now != self.pressed {
            self.pressed = now;
            self.held = 0;
            self.changed = true;
        }
    }

    /// The finger went away.
    fn gone(&mut self, board: &mut dyn Board) {
        if !self.covered() {
            match self.pages.last_mut() {
                Some(Page::Cross(seen, now)) => {
                    seen.extend(now.take());
                    self.changed = true;
                    return self.crossed(board);
                }
                Some(Page::Colours) => {
                    if self.held >= TAKE {
                        board.save(&self.settings);
                        self.pages.pop();
                    } else {
                        // Four ways the colours can be, straight and mirrored.
                        let ways = panel::BGR | panel::INVERT | panel::MIRROR;
                        self.settings.panel = self.settings.panel & !ways | (self.settings.panel + 1) & ways;
                    }
                    self.changed = true;
                    return;
                }
                _ => {}
            }
        }
        if let Some(act) = self.pressed.take() {
            self.changed = true;
            if act != Act::Hold && !self.repeats(act) {
                self.act(act, board);
            }
        }
    }

    /// An act that goes on while the finger stays, and did so already.
    fn repeats(&self, act: Act) -> bool {
        self.held >= REPEAT && matches!(act, Act::Erase | Act::Less(_) | Act::More(_) | Act::Up | Act::Down)
    }

    fn typing(&self) -> bool {
        !self.covered() && matches!(self.pages.last(), Some(Page::Type(_)))
    }

    fn place(&self, raw: Raw) -> (i32, i32) {
        let (x, y) = self.settings.calibration.place(raw);
        let (mut x, mut y) = (x.clamp(0, 239), y.clamp(0, 319));
        if self.settings.panel & panel::TURNED != 0 {
            (x, y) = (239 - x, 319 - y);
        }
        if self.on_side() { (y, 239 - x) } else { (x, y) }
    }

    fn under(&self, at: (i32, i32)) -> Option<Act> {
        let mut view = View::search(at, self.size(), self.settings.language);
        self.view(&mut view);
        view.found()
    }

    /// Another cross was touched; after the last one the panel is known.
    fn crossed(&mut self, board: &mut dyn Board) {
        let Some(Page::Cross(seen, _)) = self.pages.last_mut() else {
            return;
        };
        let Ok(all) = <&[Raw; CROSSES.len()]>::try_from(seen.as_slice()) else {
            return;
        };
        let Some(made) = Calibration::new(all) else {
            seen.clear();
            return self.tell(Text::TouchAgain, false);
        };
        // It is kept for a picture that is not upside down.
        let turned = self.settings.panel & panel::TURNED != 0;
        self.settings.calibration = if turned { made.turned() } else { made };
        board.save(&self.settings);
        self.pages.pop();
        self.tell(Text::TouchReady, true);
    }

    /// Ten times a second.
    pub fn tick(&mut self, board: &mut dyn Board) {
        let status = board.status();
        if status != self.status {
            let relocked = status.lock != self.status.lock;
            self.status = status;
            self.changed = true;
            if self.status.going != Going::No {
                self.dark = false;
            }
            if relocked {
                self.idle = 0;
                self.relock();
            }
        }
        while let Some(reply) = board.reply() {
            let quiet = self.work.take() == Some(None);
            if let Some((job, text)) = self.next.take() {
                self.run(job, text, board);
                // The answer for a list that was scrolled on.
                if quiet {
                    continue;
                }
            }
            self.changed = true;
            self.answer(reply, board);
        }
        self.question_tick(board);
        self.finger_tick(board);
        self.page_tick(board);
        if let Some((_, _, left)) = &mut self.message {
            *left -= 1;
            if *left == 0 {
                self.message = None;
                self.changed = true;
            }
        }
        self.power(board);
    }

    /// The vault was opened or locked: the pages of before are gone, and with
    /// them what was typed or shown. Setting up the panel goes on.
    fn relock(&mut self) {
        if !self.setting_up() {
            self.pages.clear();
            self.pages.push(Page::Home);
            self.pressed = None;
            self.next = None;
            self.ignore = self.start.is_some();
        }
    }

    fn setting_up(&self) -> bool {
        matches!(self.pages.last(), Some(Page::Colours | Page::Cross(..)))
    }

    fn question_tick(&mut self, board: &mut dyn Board) {
        let Some((id, left)) = self.open_question().map(|q| (q.id, q.left)) else {
            return;
        };
        if self.question.0 != id || self.question.1 == 0 {
            self.question = (id, 0);
            self.dark = false;
            self.pressed = None;
            // The finger that is down was meant for something else.
            self.ignore = self.start.is_some();
            self.changed = true;
        }
        self.question.1 += 1;
        if left == 0 {
            self.answer_question(id, Answer::No, board);
        }
    }

    fn answer_question(&mut self, id: u32, answer: Answer, board: &mut dyn Board) {
        self.answered = Some(id);
        self.question.1 = 0;
        self.changed = true;
        board.answer(id, answer);
    }

    fn finger_tick(&mut self, board: &mut dyn Board) {
        if self.start.is_none() || self.ignore {
            return;
        }
        self.held += 1;
        match self.pressed {
            Some(Act::Hold) => {
                self.changed = true;
                if self.held >= HOLD {
                    self.pressed = None;
                    self.ignore = true;
                    self.act(Act::Hold, board);
                }
            }
            Some(act) if self.repeats(act) => self.act(act, board),
            _ => self.changed |= matches!(self.pages.last(), Some(Page::Colours)),
        }
    }

    fn page_tick(&mut self, board: &mut dyn Board) {
        match self.pages.last_mut() {
            Some(Page::Type(typing)) => self.changed |= typing.tick(),
            Some(Page::Item(page)) => {
                page.age += 1;
                match page.open {
                    Some(Reply::Text(_)) if page.age > SHOWN => {
                        page.open = None;
                        self.changed = true;
                    }
                    Some(Reply::Code { left, .. }) if page.age.is_multiple_of(TICKS) => {
                        self.changed = true;
                        if page.age / TICKS >= left.into() && self.work.is_none() {
                            self.open_item(board);
                        }
                    }
                    _ => {}
                }
            }
            Some(Page::List(List { place, .. }) | Page::Card(CardPage { place, .. }))
                if place.stale && self.next.is_none() =>
            {
                self.load_list(board);
            }
            // A computer may have done by now what was asked.
            Some(Page::Vaults(..) | Page::Vault(_)) if self.idle.is_multiple_of(TICKS) && self.work.is_none() => {
                self.load(Job::Vaults, board);
            }
            _ => {}
        }
    }

    /// Screen off, lock and deep sleep.
    fn power(&mut self, board: &mut dyn Board) {
        self.idle += 1;
        let cable = self.status.battery.is_some_and(|b| b.cable);
        self.loose = if cable { 0 } else { self.loose.saturating_add(1) };
        match self.status.battery.map(|b| b.charge) {
            Some(Charge::Empty) => {
                self.empty += 1;
                self.dark = false;
                self.changed = true;
                if self.empty > 4 * TICKS {
                    board.turn_off();
                }
                return;
            }
            Some(Charge::Low) if !self.told_low => {
                self.told_low = true;
                self.tell(Text::BatteryLow, false);
            }
            Some(Charge::Fine) => self.told_low = false,
            _ => {}
        }
        if core::mem::take(&mut self.empty) > 0 {
            self.changed = true;
        }
        if self.covered() {
            self.idle = 0;
            return;
        }
        let idle = self.idle;
        let passed = |time: u16, unit: u32| time > 0 && idle >= u32::from(time) * unit * TICKS;
        let open = self.status.lock == Lock::Open;
        let off = if open { self.settings.off_after } else { self.settings.off_after.min(LOCKED_OFF) };
        let done = passed(off, 60) && !self.status.talking && self.status.battery.is_some();
        // On the cable it stays on, so that a computer finds it, and only locks.
        if done && self.loose >= u32::from(off) * 60 * TICKS {
            return board.turn_off();
        }
        if open && (done && cable || passed(self.settings.lock_after, 60)) && !self.status.working && self.work.is_none() {
            self.run(Job::Lock, None, board);
        }
        if !self.dark && !self.setting_up() && passed(self.settings.dark_after, 1) {
            self.dark = true;
            self.changed = true;
            // What somebody typed or looked at does not come back with a touch.
            match self.pages.last_mut() {
                Some(Page::Type(typing)) if typing.secret => drop(self.pages.pop()),
                Some(Page::Made(_) | Page::PairCode(_) | Page::Reading(..)) => drop(self.pages.pop()),
                Some(Page::Item(page)) if matches!(page.open, Some(Reply::Text(_))) => page.open = None,
                _ => {}
            }
        }
    }

    pub(crate) fn tell(&mut self, text: Text, good: bool) {
        self.message = Some((text, good, 3 * TICKS));
        self.changed = true;
    }

    fn run(&mut self, job: Job, text: Option<Text>, board: &mut dyn Board) {
        if self.work.is_some() {
            self.next = Some((job, text));
            board.hurry();
        } else {
            self.work = Some(text);
            board.start(job);
        }
    }

    /// Work that the page waits for.
    fn wait(&mut self, job: Job, text: Text, board: &mut dyn Board) {
        self.run(job, Some(text), board);
    }

    /// Work that fills the page.
    fn load(&mut self, job: Job, board: &mut dyn Board) {
        self.run(job, None, board);
    }

    fn open_page(&mut self, page: Page) {
        self.pages.push(page);
    }

    /// The list that goes along with a finger.
    fn list(&mut self) -> Option<&mut Place> {
        if self.covered() {
            return None;
        }
        match self.pages.last_mut() {
            Some(Page::List(List { place, .. }) | Page::Card(CardPage { place, .. })) => Some(place),
            _ => None,
        }
    }

    fn scroll_to(&mut self, top: i32) {
        let rows = self.rows();
        if let Some(place) = self.list() {
            let top = (top.max(0) as usize).min(place.total.saturating_sub(rows));
            if top != place.top {
                place.top = top;
                place.stale = true;
                self.changed = true;
            }
        }
    }

    fn act(&mut self, act: Act, board: &mut dyn Board) {
        self.changed = true;
        if let Some(id) = self.open_question().map(|q| q.id) {
            let answer = match act {
                Act::Yes | Act::Hold => Answer::Yes,
                Act::Longer => Answer::Longer,
                _ => Answer::No,
            };
            if self.question.1 >= QUESTION_WAIT {
                self.answer_question(id, answer, board);
            }
            return;
        }
        if self.covered() {
            return;
        }
        self.message = None;
        let rows = self.rows();
        if act == Act::Back {
            if self.back_inside(board) {
                return;
            }
            if self.pages.len() > 1 {
                self.pages.pop();
                self.refresh(board);
            }
            return;
        }
        let Some(page) = self.pages.last_mut() else {
            return;
        };
        match page {
            Page::Type(_) => self.type_act(act, board),
            Page::Home => self.home_act(act, board),
            Page::List(_) => self.list_act(act, board),
            Page::Item(_) => self.item_act(act, board),
            Page::Languages => {
                if let Act::Pick(i) = act
                    && let Some((language, _)) = LANGUAGES.get(usize::from(i))
                {
                    self.settings.language = *language;
                    board.save(&self.settings);
                    self.pages.pop();
                }
            }
            Page::Add => match act {
                Act::Pick(0) => self.type_name(Goal::TextName(None), Text::Name),
                Act::Pick(1) => {
                    let made = Made::new(board);
                    self.open_page(Page::Made(made));
                }
                _ => {}
            },
            Page::Made(made) => match act {
                Act::Less(0) => made.resize(-1, board),
                Act::More(0) => made.resize(1, board),
                Act::Less(_) => made.other(2, board),
                Act::More(_) => made.other(1, board),
                Act::Find => made.fill(board),
                Act::Yes => {
                    let text = core::mem::take(&mut made.text);
                    self.pages.pop();
                    self.type_name(Goal::TextName(Some(text)), Text::Name);
                }
                _ => {}
            },
            Page::Menu(top) => match act {
                Act::Up => *top = top.saturating_sub(rows),
                Act::Down => *top += rows,
                Act::Pick(i) => self.menu_act(usize::from(i), board),
                _ => {}
            },
            Page::Screen => self.screen_act(act, board),
            Page::Direction => {
                if let Act::Pick(i) = act
                    && let Some((_, wide, turned)) = DIRECTIONS.get(usize::from(i))
                {
                    self.settings.wide = *wide;
                    self.settings.panel = self.settings.panel & !panel::TURNED | if *turned { 0 } else { panel::TURNED };
                    board.save(&self.settings);
                }
            }
            Page::Power => {
                match act {
                    Act::Less(0) => self.settings.lock_after = step(&LOCK, self.settings.lock_after, false),
                    Act::More(0) => self.settings.lock_after = step(&LOCK, self.settings.lock_after, true),
                    Act::Less(_) => self.settings.off_after = step(&OFF, self.settings.off_after, false),
                    Act::More(_) => self.settings.off_after = step(&OFF, self.settings.off_after, true),
                    Act::Yes => return board.turn_off(),
                    _ => return,
                }
                board.save(&self.settings);
            }
            Page::Wireless => self.wireless_act(act, board),
            Page::Networks(networks, top) => match act {
                Act::Up => *top = top.saturating_sub(rows),
                Act::Down => *top += rows,
                Act::Pick(i) => {
                    if let Some(network) = networks.as_ref().and_then(|n| n.get(*top + usize::from(i))).cloned() {
                        if network.open {
                            self.sure_radio(Radio::Wifi, Some((network.name, Secret::default())));
                        } else {
                            self.type_wifi_password(network.name);
                        }
                    }
                }
                Act::Add => self.type_page(Typing::new(Goal::WifiName, Text::NetworkName, 1, 32)),
                Act::Find => {
                    (*networks, *top) = (None, 0);
                    self.load(Job::Networks, board);
                }
                _ => {}
            },
            Page::Computers(computers, top) => match act {
                Act::Up => *top = top.saturating_sub(rows),
                Act::Down => *top += rows,
                Act::Pick(i) => {
                    if let Some(computer) = computers.as_ref().and_then(|c| c.get(*top + usize::from(i))) {
                        let sure = Sure { about: computer.label.clone(), then: Then::Unpair(computer.id) };
                        self.open_page(Page::Sure(sure));
                    }
                }
                Act::Add => self.type_name(Goal::PairName, Text::ComputerName),
                _ => {}
            },
            Page::PairCode(_) => {
                if act == Act::Yes {
                    self.pages.pop();
                    self.refresh(board);
                }
            }
            Page::Time => match act {
                Act::Less(_) | Act::More(_) => {
                    let by = if matches!(act, Act::More(_)) { 2 } else { -2 };
                    self.settings.zone = (self.settings.zone + by).clamp(-48, 56);
                    board.save(&self.settings);
                }
                Act::Yes => self.type_page(Typing::number(Goal::Date, Text::Date, Text::DateRule, 8)),
                _ => {}
            },
            Page::Sure(_) => {
                if let Some(Page::Sure(sure)) = self.pages.pop()
                    && matches!(act, Act::Yes | Act::Hold)
                {
                    self.sure(sure.then, board);
                }
            }
            Page::Vaults(rows, computers, top) => match act {
                Act::Up => *top = top.saturating_sub(self::rows(self.settings.wide)),
                Act::Down => *top += self::rows(self.settings.wide),
                Act::Pick(i) => {
                    if let Some(vault) = rows.as_ref().and_then(|v| v.get(*top + usize::from(i))).cloned() {
                        self.open_page(Page::Vault(vault));
                    }
                }
                Act::No => self.wait(Job::CloseVaults, Text::Searching, board),
                Act::Add => {
                    let computers = computers.clone();
                    self.type_name(Goal::VaultName(computers), Text::Name);
                }
                _ => {}
            },
            Page::Vault(vault) => {
                let (computer, id) = (vault.computer.clone(), vault.id.clone());
                let open = act == Act::Yes;
                self.wait(Job::Vault { computer, id, open }, Text::Searching, board);
            }
            Page::NewVault(new) => match act {
                Act::Less(0) => new.size = new.size.saturating_sub(1),
                Act::More(0) => new.size = (new.size + 1).min(SIZES.len() - 1),
                Act::Less(_) => new.computer = new.computer.saturating_sub(1),
                Act::More(_) => new.computer = (new.computer + 1).min(new.computers.len() - 1),
                Act::Yes => {
                    let (computer, name) = (new.computers[new.computer].clone(), new.name.clone());
                    let megabytes = SIZES[new.size];
                    self.pages.pop();
                    self.wait(Job::MakeVault { computer, name, megabytes }, Text::Searching, board);
                }
                _ => {}
            },
            Page::Card(_) => self.card_act(act, board),
            Page::CardMenu(folder, _) => {
                let folder = folder.clone();
                match act {
                    Act::Pick(0) => self.type_name(Goal::Folder(folder), Text::NewFolder),
                    Act::Pick(1) => self.open_page(Page::Sure(Sure { about: String::new(), then: Then::Backup })),
                    Act::Pick(_) if folder.is_empty() => {
                        self.open_page(Page::Sure(Sure { about: String::new(), then: Then::Format }));
                    }
                    Act::Pick(_) => {
                        let typing = Typing::name(Goal::FileName(folder.clone(), false), Text::Name, last(&folder));
                        self.type_page(typing);
                    }
                    _ => {}
                }
            }
            Page::File(..) => self.file_act(act, board),
            Page::Reading(_, text, top) => {
                match act {
                    Act::Up => *top = top.saturating_sub(1),
                    // The page stops at the last line by itself.
                    Act::Down => *top = (*top + 1).min(text.as_ref().map_or(0, |t| t.len())),
                    _ => {}
                }
            }
            Page::ToCard(items) => {
                let items = items.clone();
                let keep = match act {
                    Act::Copy => true,
                    Act::Move => false,
                    _ => return,
                };
                self.pages.pop();
                // The page of an item that leaves the vault goes too.
                if !keep && matches!(self.pages.last(), Some(Page::Item(_))) {
                    self.pages.pop();
                }
                self.stop_choosing();
                self.wait(Job::Export { items, keep }, if keep { Text::Copying } else { Text::Moving }, board);
            }
            Page::About(_) | Page::Colours | Page::Cross(..) => {}
        }
    }

    /// Back first leaves what somebody was choosing, and then the folder.
    fn back_inside(&mut self, board: &mut dyn Board) -> bool {
        match self.pages.last_mut() {
            Some(Page::List(List { chosen, .. })) if chosen.is_some() => *chosen = None,
            Some(Page::Card(card)) if card.chosen.is_some() => card.chosen = None,
            Some(Page::Card(card)) if !card.folder.is_empty() => {
                let up = above(&card.folder).into();
                card.open(up);
                self.load_list(board);
            }
            _ => return false,
        }
        true
    }

    fn stop_choosing(&mut self) {
        match self.pages.last_mut() {
            Some(Page::List(list)) => list.chosen = None,
            Some(Page::Card(card)) => card.chosen = None,
            _ => {}
        }
    }

    fn card_act(&mut self, act: Act, board: &mut dyn Board) {
        let rows = self.rows() as i32;
        let Some(Page::Card(card)) = self.pages.last_mut() else {
            return;
        };
        let top = card.place.top as i32;
        let chosen = || -> Vec<String> {
            card.chosen.iter().flatten().map(|name| format!("{}/{name}", card.folder)).collect()
        };
        match act {
            Act::Up => self.scroll_to(top - rows + 1),
            Act::Down => self.scroll_to(top + rows - 1),
            Act::Choose => card.chosen = Some(Vec::new()),
            Act::Copy | Act::Move => {
                card.carry = Some((chosen(), act == Act::Copy));
                card.chosen = None;
            }
            Act::Delete => {
                let files = chosen();
                let about = if let [one] = files.as_slice() { last(one).into() } else { format!("{}", files.len()) };
                self.open_page(Page::Sure(Sure { about, then: Then::DeleteFiles(files, 0) }));
            }
            Act::No => card.carry = None,
            Act::Yes => {
                if let Some((files, keep)) = card.carry.take() {
                    let to = card.folder.clone();
                    let text = if keep { Text::Copying } else { Text::Moving };
                    self.wait(Job::Carry { files, to, keep }, text, board);
                }
            }
            Act::Add => {
                let folder = card.folder.clone();
                self.open_page(Page::CardMenu(folder, None));
                self.load(Job::Space, board);
            }
            Act::Pick(i) => {
                let Some(file) = card.rows.get(usize::from(i)).filter(|_| !card.place.stale).cloned() else {
                    return;
                };
                if let Some(chosen) = &mut card.chosen {
                    toggle(chosen, file.name);
                } else if file.folder {
                    card.open(format!("{}/{}", card.folder, file.name));
                    self.load_list(board);
                } else if card.carry.is_none() {
                    let folder = card.folder.clone();
                    self.open_page(Page::File(folder, file));
                }
            }
            _ => {}
        }
    }

    fn file_act(&mut self, act: Act, board: &mut dyn Board) {
        let Some(Page::File(folder, file)) = self.pages.last() else {
            return;
        };
        let (path, name) = (format!("{folder}/{}", file.name), file.name.clone());
        match act {
            Act::Show => {
                self.open_page(Page::Reading(name, None, 0));
                self.load(Job::ReadFile(path), board);
            }
            Act::Yes => self.wait(Job::Import { file: path, passphrase: None }, Text::Copying, board),
            Act::Copy | Act::Move => {
                // Then somebody picks the folder.
                self.pages.pop();
                if let Some(Page::Card(card)) = self.pages.last_mut() {
                    card.carry = Some((Vec::from([path]), act == Act::Copy));
                }
            }
            Act::Pick(_) => self.type_page(Typing::name(Goal::FileName(path, true), Text::Name, &name)),
            Act::Delete => {
                self.open_page(Page::Sure(Sure { about: name, then: Then::DeleteFiles(Vec::from([path]), 1) }));
            }
            _ => {}
        }
    }

    fn home_act(&mut self, act: Act, board: &mut dyn Board) {
        match (self.status.lock, act) {
            (Lock::New, Act::Yes) => self.new_passphrase(Goal::Setup, false),
            (Lock::Closed, Act::Yes) => self.type_page(Typing::secret(Goal::Unlock, Text::Unlock)),
            (Lock::New | Lock::Closed, Act::Pick(0)) => self.open_page(Page::Menu(0)),
            (Lock::New | Lock::Closed, Act::Pick(_)) => board.turn_off(),
            (Lock::Open, Act::Pick(i)) => {
                let page = match i {
                    0 => Page::List(List::new(Group::Texts)),
                    1 => Page::List(List::new(Group::Codes)),
                    2 => Page::List(List::new(Group::Keys)),
                    3 => Page::List(List::new(Group::Passkeys)),
                    4 => {
                        self.open_page(Page::Vaults(None, Vec::new(), 0));
                        return self.load(Job::Vaults, board);
                    }
                    5 => Page::Card(CardPage::new(String::new())),
                    6 => return self.open_page(Page::Menu(0)),
                    _ => return self.wait(Job::Lock, Text::Locking, board),
                };
                self.open_page(page);
                self.load_list(board);
            }
            _ => {}
        }
    }

    fn type_page(&mut self, mut typing: Typing<Goal>) {
        typing.turns = !self.settings.wide;
        self.open_page(Page::Type(typing));
    }

    /// `wrong` when the two that were typed are not the same.
    fn new_passphrase(&mut self, goal: Goal, wrong: bool) {
        let mut typing = Typing::secret(goal, Text::NewPassphrase);
        typing.hint = Some(if wrong { Text::NotSame } else { Text::PassphraseRule });
        typing.wrong = wrong;
        self.type_page(typing);
    }

    fn passphrase_again(&mut self, goal: Goal) {
        let mut typing = Typing::secret(goal, Text::Again);
        typing.hint = Some(Text::AgainRule);
        self.type_page(typing);
    }

    fn type_name(&mut self, goal: Goal, title: Text) {
        self.type_page(Typing::name(goal, title, ""));
    }

    fn type_wifi_password(&mut self, name: String) {
        let mut typing = Typing::new(Goal::WifiPassword(name), Text::NetworkPassword, 0, 64);
        typing.secret = true;
        self.type_page(typing);
    }

    fn type_number(&mut self, goal: Goal, wrong: bool) {
        let (title, rule, length) =
            if matches!(goal, Goal::Date) { (Text::Date, Text::DateRule, 8) } else { (Text::Clock, Text::ClockRule, 4) };
        let mut typing = Typing::number(goal, title, rule, length);
        typing.wrong = wrong;
        self.type_page(typing);
    }

    fn type_act(&mut self, act: Act, board: &mut dyn Board) {
        let Some(Page::Type(typing)) = self.pages.last_mut() else {
            return;
        };
        match act {
            Act::Turn => {
                self.settings.wide_keys = !self.settings.wide_keys;
                board.save(&self.settings);
            }
            Act::Enter if typing.enough() => {
                if let Some(Page::Type(typing)) = self.pages.pop() {
                    self.typed(typing, board);
                }
            }
            act => typing.act(act),
        }
    }

    fn typed(&mut self, typing: Typing<Goal>, board: &mut dyn Board) {
        let Typing { goal, text, .. } = typing;
        let name = || String::from(text.trim());
        match goal {
            Goal::Setup => self.passphrase_again(Goal::SetupAgain(text)),
            Goal::SetupAgain(before) if before == text => self.wait(Job::Setup(text), Text::MakingVault, board),
            Goal::SetupAgain(_) => self.new_passphrase(Goal::Setup, true),
            Goal::Unlock => self.wait(Job::Unlock(text), Text::Unlocking, board),
            Goal::Old => self.new_passphrase(Goal::New(text), false),
            Goal::New(old) => self.passphrase_again(Goal::NewAgain(old, text)),
            Goal::NewAgain(old, new) if new == text => self.wait(Job::Change { old, new }, Text::Changing, board),
            Goal::NewAgain(old, _) => self.new_passphrase(Goal::New(old), true),
            Goal::Find => {
                if let Some(Page::List(list)) = self.pages.last_mut() {
                    list.find = name();
                    list.place.top = 0;
                    self.load_list(board);
                }
            }
            Goal::TextName(Some(secret)) => self.wait(Job::AddText { label: name(), text: secret }, Text::Saving, board),
            Goal::TextName(None) => {
                let mut typing = Typing::new(Goal::Text(name()), Text::SecretText, 1, 512);
                typing.secret = true;
                typing.show = true;
                self.type_page(typing);
            }
            Goal::Text(label) => self.wait(Job::AddText { label, text }, Text::Saving, board),
            Goal::CodeName => {
                let mut typing = Typing::new(Goal::Code(name()), Text::CodeSecret, 8, 128);
                typing.hint = Some(Text::CodeRule);
                typing.secret = true;
                typing.show = true;
                self.type_page(typing);
            }
            Goal::Code(label) => self.wait(Job::AddCode { label, secret: text }, Text::Saving, board),
            Goal::SshName => self.wait(Job::AddSsh { label: name() }, Text::MakingKey, board),
            Goal::Rename(id, kind) => {
                if let Some(Page::Item(page)) = self.pages.last_mut() {
                    page.item.label = name();
                }
                self.wait(Job::Rename { id, kind, label: name() }, Text::Saving, board);
            }
            Goal::WifiName => self.type_wifi_password(String::from(text.as_str())),
            Goal::WifiPassword(name) => self.sure_radio(Radio::Wifi, Some((name, text))),
            Goal::PairName => self.wait(Job::Pair { label: name() }, Text::Saving, board),
            Goal::VaultName(computers) => {
                self.open_page(Page::NewVault(NewVault { name: name(), computers, computer: 0, size: 2 }));
            }
            Goal::Folder(folder) => {
                self.pages.pop();
                self.wait(Job::MakeFolder(format!("{folder}/{}", name())), Text::Saving, board);
            }
            Goal::FileName(file, open) => {
                self.pages.pop();
                if !open && let Some(Page::Card(card)) = self.pages.last_mut() {
                    card.open(format!("{}/{}", above(&file), name()));
                }
                self.wait(Job::RenameFile { file, name: name() }, Text::Saving, board);
            }
            Goal::FilePassphrase(file) => {
                self.wait(Job::Import { file, passphrase: Some(text) }, Text::Copying, board);
            }
            Goal::Date => match time::date(&text) {
                Some(days) => self.type_number(Goal::Clock(days), false),
                None => self.type_number(Goal::Date, true),
            },
            Goal::Clock(days) => match time::clock(&text) {
                Some(seconds) => {
                    let here = (days * 86_400 + seconds) as i64;
                    let unix = (here - i64::from(self.settings.zone) * 900) as u64;
                    self.wait(Job::SetTime(unix), Text::Saving, board);
                }
                None => self.type_number(Goal::Clock(days), true),
            },
        }
    }

    fn load_list(&mut self, board: &mut dyn Board) {
        let rows = self.rows();
        let job = match self.pages.last_mut() {
            Some(Page::List(list)) => {
                list.place.stale = false;
                Job::List { group: list.group, find: list.find.clone(), first: list.place.top, count: rows }
            }
            Some(Page::Card(card)) => {
                card.place.stale = false;
                Job::Files { folder: card.folder.clone(), first: card.place.top, count: rows }
            }
            _ => return,
        };
        self.load(job, board);
    }

    /// The page that is open again may show something that changed.
    fn refresh(&mut self, board: &mut dyn Board) {
        match self.pages.last() {
            Some(Page::List(_) | Page::Card(_)) => self.load_list(board),
            Some(Page::Computers(..)) => self.load(Job::Computers, board),
            Some(Page::Vaults(..) | Page::Vault(_)) => self.load(Job::Vaults, board),
            _ => {}
        }
    }

    fn list_act(&mut self, act: Act, board: &mut dyn Board) {
        let rows = self.rows() as i32;
        let Some(Page::List(list)) = self.pages.last_mut() else {
            return;
        };
        let (top, group) = (list.place.top as i32, list.group);
        match act {
            Act::Up => self.scroll_to(top - rows + 1),
            Act::Down => self.scroll_to(top + rows - 1),
            Act::Find => {
                let mut typing = Typing::name(Goal::Find, Text::Find, &list.find);
                typing.least = 0;
                typing.shift = Shift::Off;
                self.type_page(typing);
            }
            Act::Add => match group {
                Group::Texts => self.open_page(Page::Add),
                Group::Codes => self.type_name(Goal::CodeName, Text::Name),
                Group::Keys | Group::Passkeys => self.type_name(Goal::SshName, Text::Name),
            },
            Act::Choose => list.chosen = Some(Vec::new()),
            Act::Copy => {
                let chosen = list.chosen.clone().unwrap_or_default();
                self.open_page(Page::ToCard(chosen));
            }
            Act::Delete => {
                let chosen = list.chosen.clone().unwrap_or_default();
                let about = format!("{}", chosen.len());
                self.open_page(Page::Sure(Sure { about, then: Then::Delete(chosen, 0) }));
            }
            Act::Pick(i) => {
                if let Some(item) = list.rows.get(usize::from(i)).filter(|_| !list.place.stale).cloned() {
                    if let Some(chosen) = &mut list.chosen {
                        return toggle(chosen, (item.id, item.kind));
                    }
                    let look = matches!(item.kind, Kind::Code | Kind::Ssh | Kind::Key);
                    self.open_page(Page::Item(ItemPage { item, open: None, age: 0, top: 0 }));
                    if look {
                        self.open_item(board);
                    }
                }
            }
            _ => {}
        }
    }

    fn open_item(&mut self, board: &mut dyn Board) {
        if let Some(Page::Item(page)) = self.pages.last_mut() {
            page.age = 0;
            let job = Job::Open { id: page.item.id, kind: page.item.kind };
            self.load(job, board);
        }
    }

    fn item_act(&mut self, act: Act, board: &mut dyn Board) {
        let Some(Page::Item(page)) = self.pages.last_mut() else {
            return;
        };
        let (id, kind) = (page.item.id, page.item.kind);
        page.age = 0;
        match act {
            Act::Show if page.open.is_none() => {
                page.top = 0;
                self.open_item(board);
            }
            Act::Show => page.open = None,
            Act::Up => page.top = page.top.saturating_sub(1),
            Act::Down => page.top += 1,
            Act::Pick(0) => {
                let typing = Typing::name(Goal::Rename(id, kind), Text::Name, &page.item.label);
                self.type_page(typing);
            }
            Act::Copy => self.open_page(Page::ToCard(Vec::from([(id, kind)]))),
            Act::Pick(_) => {
                let about = page.item.label.clone();
                self.open_page(Page::Sure(Sure { about, then: Then::Delete(Vec::from([(id, kind)]), 1) }));
            }
            Act::Yes => self.open_page(Page::Time),
            _ => {}
        }
        // Not left open under the page that lies over it.
        let below = self.pages.len().saturating_sub(2);
        if matches!(act, Act::Pick(_) | Act::Copy)
            && let Some(Page::Item(page)) = self.pages.get_mut(below)
            && matches!(page.open, Some(Reply::Text(_)))
        {
            page.open = None;
        }
    }

    fn menu_act(&mut self, which: usize, board: &mut dyn Board) {
        let Some((_, text, _)) = MENU.get(which) else {
            return;
        };
        match text {
            Text::Screen => self.open_page(Page::Screen),
            Text::LockAndPower => self.open_page(Page::Power),
            Text::Wireless => self.open_page(Page::Wireless),
            Text::Computers => {
                self.open_page(Page::Computers(None, 0));
                self.load(Job::Computers, board);
            }
            Text::Language => self.open_page(Page::Languages),
            Text::Time => self.open_page(Page::Time),
            Text::ChangePassphrase => {
                self.type_page(Typing::secret(Goal::Old, Text::OldPassphrase));
            }
            Text::About => {
                self.open_page(Page::About(None));
                self.load(Job::About, board);
            }
            _ => self.open_page(Page::Sure(Sure { about: String::new(), then: Then::Erase })),
        }
    }

    fn screen_act(&mut self, act: Act, board: &mut dyn Board) {
        let settings = &mut self.settings;
        match act {
            Act::Less(0) => settings.light = (settings.light - 1).max(1),
            Act::More(0) => settings.light = (settings.light + 1).min(10),
            Act::Less(_) => settings.dark_after = step(&DARK, settings.dark_after, false),
            Act::More(_) => settings.dark_after = step(&DARK, settings.dark_after, true),
            Act::Pick(0) => return self.open_page(Page::Direction),
            Act::Pick(_) => return self.pages.extend([Page::Cross(Vec::new(), None), Page::Colours]),
            _ => return,
        }
        board.save(&self.settings);
    }

    fn wireless_act(&mut self, act: Act, board: &mut dyn Board) {
        let now = self.status.radio;
        match act {
            Act::Pick(0) if now != Radio::Off => self.sure_radio(Radio::Off, None),
            Act::Pick(1) if now != Radio::Wifi && self.status.network => self.sure_radio(Radio::Wifi, None),
            Act::Pick(2) if now != Radio::Bluetooth => self.sure_radio(Radio::Bluetooth, None),
            Act::Pick(1 | 3) => {
                self.open_page(Page::Networks(None, 0));
                self.load(Job::Networks, board);
            }
            _ => {}
        }
    }

    fn sure_radio(&mut self, radio: Radio, network: Option<(String, Secret)>) {
        let about = network.as_ref().map(|n| n.0.clone()).unwrap_or_default();
        self.open_page(Page::Sure(Sure { about, then: Then::Radio(radio, network) }));
    }

    fn sure(&mut self, then: Then, board: &mut dyn Board) {
        match then {
            // Back to the list: the pages of what is deleted go too.
            Then::Delete(items, pages) => {
                self.pages.truncate(self.pages.len() - pages);
                self.stop_choosing();
                self.wait(Job::Delete(items), Text::Deleting, board);
            }
            Then::DeleteFiles(files, pages) => {
                self.pages.truncate(self.pages.len() - pages);
                self.stop_choosing();
                self.wait(Job::DeleteFiles(files), Text::Deleting, board);
            }
            Then::Backup => {
                self.pages.pop();
                self.wait(Job::Export { items: Vec::new(), keep: true }, Text::Copying, board);
            }
            Then::Format => {
                self.pages.pop();
                self.wait(Job::Format, Text::Formatting, board);
            }
            Then::Unpair(id) => self.wait(Job::Unpair(id), Text::Restarting, board),
            Then::Radio(radio, network) => self.wait(Job::Radio { radio, network }, Text::Restarting, board),
            Then::Erase => self.wait(Job::Erase, Text::Erasing, board),
        }
    }

    /// What the board says about the work it did.
    fn answer(&mut self, reply: Reply, board: &mut dyn Board) {
        let fit = self.rows();
        match (self.pages.last_mut(), reply) {
            (Some(Page::List(list)), Reply::Items { rows, total }) => {
                list.rows = rows;
                list.place.found(total, fit);
            }
            (Some(Page::Card(card)), Reply::Files { rows, total }) => {
                card.rows = rows;
                card.place.found(total, fit);
            }
            (Some(Page::CardMenu(_, space)), Reply::Space { free, total }) => *space = Some((free, total)),
            (Some(Page::Reading(_, shown, _)), Reply::Text(text)) => *shown = Some(text),
            (Some(Page::Vaults(rows, computers, top)), Reply::Vaults { rows: found, computers: able }) => {
                *top = (*top).min(found.len().saturating_sub(1) / fit * fit);
                (*rows, *computers) = (Some(found), able);
            }
            (Some(Page::Vault(vault)), Reply::Vaults { rows, .. }) => {
                match rows.into_iter().find(|v| v.id == vault.id && v.computer == vault.computer) {
                    Some(now) => *vault = now,
                    // Its computer is gone, or the vault is.
                    None => drop(self.pages.pop()),
                }
            }
            (Some(Page::Vaults(..) | Page::Vault(_)), Reply::Done) => {
                self.tell(Text::Asked, true);
                self.refresh(board);
            }
            (Some(Page::Item(page)), open @ (Reply::Text(_) | Reply::Public(_) | Reply::Code { .. })) => {
                page.age = 0;
                page.open = Some(open);
            }
            // The page says it, with a way to set the time.
            (Some(Page::Item(page)), open @ Reply::Failed(Problem::NoTime)) => page.open = Some(open),
            (Some(Page::Networks(networks, _)), Reply::Networks(found)) => *networks = Some(found),
            (Some(Page::Computers(computers, _)), Reply::Computers(found)) => *computers = Some(found),
            (Some(Page::Computers(..)), Reply::PairCode(code)) => self.open_page(Page::PairCode(code)),
            (Some(Page::About(about)), Reply::About(found)) => *about = Some(found),
            (Some(Page::Home), Reply::Done) => {}
            (Some(page), Reply::Done) => {
                if matches!(page, Page::Add) {
                    self.pages.pop();
                }
                self.tell(Text::Done, true);
                self.refresh(board);
            }
            (_, Reply::Failed(problem)) => self.failed(problem, board),
            _ => {}
        }
    }

    fn failed(&mut self, problem: Problem, board: &mut dyn Board) {
        if problem == Problem::WrongPassphrase && self.status.lock == Lock::Closed {
            let mut typing = Typing::secret(Goal::Unlock, Text::Unlock);
            typing.hint = Some(Text::Wrong);
            typing.wrong = true;
            return self.type_page(typing);
        }
        // The file is of another board, or of before the PIN changed.
        if matches!(problem, Problem::WrongPassphrase | Problem::OtherPassphrase)
            && let Some(Page::File(folder, file)) = self.pages.last()
        {
            let path = format!("{folder}/{}", file.name);
            let mut typing = Typing::new(Goal::FilePassphrase(path), Text::BackupPassphrase, 4, 64);
            (typing.secret, typing.show) = (true, true);
            typing.wrong = problem == Problem::WrongPassphrase;
            typing.hint = Some(if typing.wrong { Text::Wrong } else { Text::BackupPassphraseRule });
            return self.type_page(typing);
        }
        let text = match problem {
            Problem::WrongPassphrase | Problem::OtherPassphrase => Text::Wrong,
            Problem::Full => Text::Full,
            Problem::Memory => Text::NoMemory,
            Problem::NotUsable => Text::NotUsable,
            Problem::NoTime => Text::NoTime,
            Problem::NotText => Text::NotText,
            Problem::NoNetwork => Text::NoNetwork,
            Problem::Damaged => Text::Damaged,
            Problem::NoCard => Text::NoCard,
            Problem::OtherCard => Text::OtherCard,
            Problem::Exists => Text::Exists,
            Problem::TooLarge => Text::TooLarge,
            Problem::Other => Text::Failed,
        };
        self.tell(text, false);
        match self.pages.last_mut() {
            Some(Page::Add | Page::Reading(..)) => drop(self.pages.pop()),
            // Without a card there is nothing to load again, but it can be
            // formatted.
            Some(Page::Card(card)) if matches!(problem, Problem::NoCard | Problem::OtherCard) => {
                *card = CardPage::new(String::new());
                card.place.ready = problem == Problem::OtherCard;
                return;
            }
            Some(Page::CardMenu(..)) => return,
            Some(Page::Networks(networks, _)) => *networks = Some(Vec::new()),
            _ => {}
        }
        self.refresh(board);
    }
}

/// The last name of a place on the card.
fn last(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or_default()
}

/// The folder it is in.
fn above(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(folder, _)| folder)
}

fn toggle<T: PartialEq>(chosen: &mut Vec<T>, one: T) {
    if let Some(at) = chosen.iter().position(|c| *c == one) {
        chosen.swap_remove(at);
    } else if chosen.len() < MOST_CHOSEN {
        chosen.push(one);
    }
}

fn step(values: &[u16], now: u16, up: bool) -> u16 {
    let at = values.iter().position(|v| *v == now).unwrap_or(0);
    values[if up { (at + 1).min(values.len() - 1) } else { at.saturating_sub(1) }]
}
