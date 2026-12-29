//! What is on the screen, and what a touch does to it.

use alloc::{string::String, vec::Vec};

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
    /// `held` when a finger was on the screen while the board started: then
    /// the colours and the touch panel are set up again.
    pub fn new(settings: Settings, held: bool) -> Ui {
        let first = settings.calibration.is_none();
        let mut pages = Vec::from([Page::Home]);
        if first {
            pages.push(Page::Languages);
        }
        if first || held {
            pages.extend([Page::Cross(Vec::new(), None), Page::Colours]);
        }
        Ui {
            settings,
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
        self.ignore = false;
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
            self.drag = self.list_top();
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
        let guess = || (i32::from(raw.x) * 240 / 4096, i32::from(raw.y) * 320 / 4096);
        let (x, y) = self.settings.calibration.map_or_else(guess, |c| c.place(raw));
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
        self.settings.calibration = Some(if turned { made.turned() } else { made });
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
        self.settings.calibration.is_none() || matches!(self.pages.last(), Some(Page::Colours | Page::Cross(..)))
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
            Some(Page::List(list)) if list.stale && self.next.is_none() => self.load_list(board),
            _ => {}
        }
    }

    /// Screen off, lock and deep sleep.
    fn power(&mut self, board: &mut dyn Board) {
        self.idle += 1;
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
        let off = self.settings.off_after;
        if passed(if open { off } else { off.min(LOCKED_OFF) }, 60) && !self.status.talking {
            return board.turn_off();
        }
        if open && passed(self.settings.lock_after, 60) && !self.status.working && self.work.is_none() {
            self.run(Job::Lock, None, board);
        }
        if !self.dark && !self.setting_up() && passed(self.settings.dark_after, 1) {
            self.dark = true;
            self.changed = true;
            // What somebody typed or looked at does not come back with a touch.
            match self.pages.last_mut() {
                Some(Page::Type(typing)) if typing.secret => drop(self.pages.pop()),
                Some(Page::Made(_) | Page::PairCode(_)) => drop(self.pages.pop()),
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

    fn list_top(&self) -> Option<usize> {
        match self.pages.last() {
            Some(Page::List(list)) if !self.covered() => Some(list.top),
            _ => None,
        }
    }

    fn scroll_to(&mut self, top: i32) {
        let rows = self.rows();
        if let Some(Page::List(list)) = self.pages.last_mut() {
            let top = (top.max(0) as usize).min(list.total.saturating_sub(rows));
            if top != list.top {
                list.top = top;
                list.stale = true;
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
                    self.settings.panel = self.settings.panel & !panel::TURNED | if *turned { panel::TURNED } else { 0 };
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
                    self.wait(Job::Restart, Text::Restarting, board);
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
            Page::About(_) | Page::Colours | Page::Cross(..) => {}
        }
    }

    fn home_act(&mut self, act: Act, board: &mut dyn Board) {
        let digits = self.settings.digits;
        match (self.status.lock, act) {
            (Lock::New, Act::Yes) => self.new_passphrase(Goal::Setup, digits, false),
            (Lock::Closed, Act::Yes) => self.type_page(Typing::secret(Goal::Unlock, Text::Unlock, digits)),
            (Lock::New | Lock::Closed, Act::Pick(0)) => self.open_page(Page::Menu(0)),
            (Lock::New | Lock::Closed, Act::Pick(_)) => board.turn_off(),
            (Lock::Open, Act::Pick(i)) => {
                let group = match i {
                    0 => Group::Texts,
                    1 => Group::Codes,
                    2 => Group::Keys,
                    3 => Group::Passkeys,
                    4 => return self.open_page(Page::Menu(0)),
                    _ => return self.wait(Job::Lock, Text::Locking, board),
                };
                self.open_page(Page::List(List::new(group)));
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
    fn new_passphrase(&mut self, goal: Goal, digits: bool, wrong: bool) {
        let mut typing = Typing::secret(goal, Text::NewPassphrase, digits);
        typing.hint = Some(if wrong { Text::NotSame } else { Text::PassphraseRule });
        typing.wrong = wrong;
        self.type_page(typing);
    }

    fn passphrase_again(&mut self, goal: Goal, digits: bool) {
        let mut typing = Typing::secret(goal, Text::Again, digits);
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
        let Typing { goal, text, digits, .. } = typing;
        let name = || String::from(text.trim());
        match goal {
            Goal::Setup => self.passphrase_again(Goal::SetupAgain(text), digits),
            Goal::SetupAgain(before) if before == text => {
                self.keep_digits(digits, board);
                self.wait(Job::Setup(text), Text::MakingVault, board);
            }
            Goal::SetupAgain(_) => self.new_passphrase(Goal::Setup, digits, true),
            Goal::Unlock => {
                self.keep_digits(digits, board);
                self.wait(Job::Unlock(text), Text::Unlocking, board);
            }
            Goal::Old => self.new_passphrase(Goal::New(text), digits, false),
            Goal::New(old) => self.passphrase_again(Goal::NewAgain(old, text), digits),
            Goal::NewAgain(old, new) if new == text => {
                self.keep_digits(digits, board);
                self.wait(Job::Change { old, new }, Text::Changing, board);
            }
            Goal::NewAgain(old, _) => self.new_passphrase(Goal::New(old), digits, true),
            Goal::Find => {
                if let Some(Page::List(list)) = self.pages.last_mut() {
                    list.find = name();
                    list.top = 0;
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

    /// The next time a passphrase is asked, it starts the same way.
    fn keep_digits(&mut self, digits: bool, board: &mut dyn Board) {
        if self.settings.digits != digits {
            self.settings.digits = digits;
            board.save(&self.settings);
        }
    }

    fn load_list(&mut self, board: &mut dyn Board) {
        let rows = self.rows();
        if let Some(Page::List(list)) = self.pages.last_mut() {
            list.stale = false;
            let job = Job::List { group: list.group, find: list.find.clone(), first: list.top, count: rows };
            self.load(job, board);
        }
    }

    /// The page that is open again may show something that changed.
    fn refresh(&mut self, board: &mut dyn Board) {
        match self.pages.last() {
            Some(Page::List(_)) => self.load_list(board),
            Some(Page::Computers(..)) => self.load(Job::Computers, board),
            _ => {}
        }
    }

    fn list_act(&mut self, act: Act, board: &mut dyn Board) {
        let rows = self.rows() as i32;
        let Some(Page::List(list)) = self.pages.last_mut() else {
            return;
        };
        let (top, group) = (list.top as i32, list.group);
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
            Act::Pick(i) => {
                if let Some(item) = list.rows.get(usize::from(i)).filter(|_| !list.stale).cloned() {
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
            Act::Pick(_) => {
                let about = page.item.label.clone();
                self.open_page(Page::Sure(Sure { about, then: Then::Delete(id, kind) }));
            }
            Act::Yes => self.open_page(Page::Time),
            _ => {}
        }
        // Not left open under the page that lies over it.
        let below = self.pages.len().saturating_sub(2);
        if matches!(act, Act::Pick(_))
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
                self.type_page(Typing::secret(Goal::Old, Text::OldPassphrase, self.settings.digits));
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
            Then::Delete(id, kind) => {
                // Back to the list: the item will be gone.
                self.pages.pop();
                self.wait(Job::Delete { id, kind }, Text::Deleting, board);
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
                list.total = total;
                list.ready = true;
                let last = total.saturating_sub(fit);
                if list.top > last {
                    list.top = last;
                    list.stale = true;
                }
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
            let mut typing = Typing::secret(Goal::Unlock, Text::Unlock, self.settings.digits);
            typing.hint = Some(Text::Wrong);
            typing.wrong = true;
            return self.type_page(typing);
        }
        let text = match problem {
            Problem::WrongPassphrase => Text::Wrong,
            Problem::Full => Text::Full,
            Problem::Memory => Text::NoMemory,
            Problem::NotUsable => Text::NotUsable,
            Problem::NoTime => Text::NoTime,
            Problem::NotText => Text::NotText,
            Problem::NoNetwork => Text::NoNetwork,
            Problem::Damaged => Text::Damaged,
            Problem::Other => Text::Failed,
        };
        if matches!(self.pages.last(), Some(Page::Add)) {
            self.pages.pop();
        }
        self.tell(text, false);
        self.refresh(board);
    }
}

fn step(values: &[u16], now: u16, up: bool) -> u16 {
    let at = values.iter().position(|v| *v == now).unwrap_or(0);
    values[if up { (at + 1).min(values.len() - 1) } else { at.saturating_sub(1) }]
}
