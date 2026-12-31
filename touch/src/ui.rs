//! What is on the screen, and what a touch does to it.

use alloc::{format, string::String, vec::Vec};

use crate::{
    board::*,
    canvas::*,
    firmware::{FirmwarePage, Offer},
    keys::{Shift, Typing},
    kit::*,
    pages::{self, *},
    pen::{CROSSES, Calibration, Pen, Raw},
    scan::Scan,
    spectrum::Spectrum,
    text::{Text, say},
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
pub const SHOWN: u32 = 20 * TICKS;
/// Minutes. A locked board has nothing to stay on for.
const LOCKED_OFF: u16 = 2;
/// Seconds. The screen stays on for so long during the signal scan.
const WALK: u16 = 300;
/// How far a finger moves before it scrolls: on a row, and on a button, where
/// it more often only rolls.
const DRAG: i32 = 8;
const DRAG_BUTTON: i32 = 24;
/// The list goes on a row for so much.
const ROW: i32 = 22;
/// So far a button stays pressed whatever is under the finger.
const SLIP: i32 = 26;
/// Measurements before a row shows that it is touched: until then it can still
/// be the start of scrolling.
const SETTLED: u32 = 6;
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
    /// The passphrase, before the wipe code changes, or goes when true.
    WipePin(bool),
    Wipe(Secret),
    WipeAgain(Secret, Secret),
    Find,
    /// Something new in this group gets this name.
    Name(Group),
    /// The same for a login that only has a code.
    CodeName,
    /// Who signs in with the new login of this title.
    Username(String),
    Password(For),
    Code(String),
    /// Another name for what is on the page below.
    Rename(i64, Kind),
    Change(i64, Part),
    /// With whether it is the network for when the first is not there.
    WifiName(bool),
    WifiPassword(String, bool),
    PairName,
    /// Where it can be, and what is chosen of that.
    VaultName(Vec<Spot>, usize),
    /// The folder it comes in.
    Folder(String),
    /// The place of what gets another name, and whether its page is open.
    FileName(String, bool),
    /// The file that opens with it.
    FilePassphrase(String),
    Date,
    Clock(u64),
}

/// The pages that lie on each other. Each has a number of its own: what the
/// board says goes to the page that asked for it, and to no other.
struct Pages {
    all: Vec<(u32, Page)>,
    count: u32,
}

impl Pages {
    fn push(&mut self, page: Page) {
        self.count = self.count.wrapping_add(1);
        self.all.push((self.count, page));
    }

    /// The first page always stays.
    fn close(&mut self, count: usize) {
        self.all.truncate(self.all.len().saturating_sub(count).max(1));
    }

    fn pop(&mut self) -> Option<Page> {
        if self.all.len() > 1 { self.all.pop().map(|(_, page)| page) } else { None }
    }

    fn last(&self) -> Option<&Page> {
        self.all.last().map(|(_, page)| page)
    }

    fn last_mut(&mut self) -> Option<&mut Page> {
        self.all.last_mut().map(|(_, page)| page)
    }

    /// The number of the page on top.
    fn top(&self) -> u32 {
        self.all.last().map_or(0, |(id, _)| *id)
    }
}

/// What the board is doing for a page.
struct Work {
    /// What to say meanwhile. Without it the page stays as it is.
    text: Option<Text>,
    page: u32,
    after: After,
    /// Ticks since it began.
    age: u32,
}

/// Work that takes longer than so many ticks says so.
const SLOW: u32 = 4;

/// What happens to the pages when that worked.
#[derive(Default)]
enum After {
    #[default]
    Stay,
    /// So many of them close.
    Close(usize),
    /// The same, and it says where things are now.
    Say(usize, Text),
    /// What the page is about is called this now.
    Name(String),
    /// The same for a folder of the card.
    Folder(String),
    /// The page of what is being made now comes in its place.
    Making(Remote),
}

pub struct Ui {
    pub settings: Settings,
    pub(crate) status: Status,
    pages: Pages,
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
    /// On a list: how far the finger has to go to scroll it.
    drag: Option<i32>,
    /// While it scrolls: where the finger was when the list went on a row.
    scrolls: Option<i32>,
    /// The row under the finger, before it shows that.
    waits: Option<Act>,
    /// How many measurements there were of this finger, and how many in a row
    /// were far enough to scroll.
    seen: u32,
    far: u32,
    idle: u32,
    /// Ticks since somebody used the vault, here or at a computer.
    unused: u32,
    /// How long there is no power on the cable.
    loose: u32,
    dark: bool,
    work: Option<Work>,
    /// Waits until the work before it is done.
    next: Option<(Job, Work)>,
    /// Somebody wants that work to stop.
    halted: bool,
    /// What to say, whether that is something wrong, and for how long.
    message: Option<(String, bool, u32)>,
    /// What a computer did last, that somebody knows of by now.
    told: u32,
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
        let mut pages = Pages { all: Vec::new(), count: 0 };
        pages.push(Page::Home(Place::default()));
        if settings.is_none() {
            pages.push(Page::Languages);
        }
        if held {
            pages.push(Page::Cross(Vec::new(), None));
            pages.push(Page::Colours);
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
            scrolls: None,
            waits: None,
            seen: 0,
            far: 0,
            idle: 0,
            unused: 0,
            loose: 0,
            dark: false,
            work: None,
            next: None,
            halted: false,
            message: None,
            told: 0,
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
            _ => self.settings.wide,
        }
    }

    /// How many rows are on the screen of the list that is open.
    fn fit(&self) -> usize {
        self.pages.last().map_or(1, |page| page.fit(self.settings.wide))
    }

    pub fn size(&self) -> (i32, i32) {
        if self.on_side() { (320, 240) } else { (240, 320) }
    }

    /// Whether there is something new to draw, once.
    pub fn changed(&mut self) -> bool {
        core::mem::take(&mut self.changed)
    }

    /// The page that is new needs something that the board just began with.
    /// That is mostly there at once, and then one picture is enough.
    pub fn fills(&self) -> bool {
        self.changed && self.work.as_ref().is_some_and(|work| work.text.is_none() && work.age == 0)
    }

    pub fn draw(&self, canvas: &mut dyn Canvas) {
        let size = self.size();
        // A screen that is off still remembers its picture.
        canvas.fill(rect(0, 0, size.0, size.1), if self.dark { Color(0) } else { BG.color(self.settings.day) });
        if !self.dark {
            let mut view = View::draw(canvas, size, self.settings.language, self.settings.day, self.pressed);
            view.soon = self.work.as_ref().is_some_and(|work| work.age < SLOW);
            self.view(&mut view);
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
        if self.status.update.is_some() {
            return Some(if self.installs() { Text::Installing } else { Text::Receiving });
        }
        let waits = self.next.as_ref().and_then(|(_, work)| work.text);
        self.work.as_ref().and_then(|work| work.text).or(waits)
    }

    /// New firmware that somebody chose here goes into the storage.
    fn installs(&self) -> bool {
        self.status.going == Going::No && matches!(self.status.firmware.step, Step::Installs(_))
    }

    /// Work with files can take minutes, and can stop halfway.
    fn can_stop(&self) -> bool {
        self.installs() && !self.halted
            || self.status.going == Going::No
            && !self.halted
            && matches!(self.work, Some(Work { text: Some(Text::Copying | Text::Moving | Text::Deleting | Text::Sealing | Text::Unsealing), .. }))
            && self.status.progress.is_some()
    }

    /// The board can put its photo on the screen: nothing lies over it.
    pub fn shows_photo(&self) -> bool {
        !self.covered() && self.message.is_none() && matches!(self.pages.last(), Some(Page::Photo(_)))
    }

    fn view(&self, v: &mut View) {
        if self.empty > 0 {
            return pages::empty(v);
        }
        if let Some(question) = self.open_question() {
            return pages::question(v, question, self.hold_part());
        }
        if let Some(text) = self.busy() {
            return pages::busy(v, text, &self.status, self.can_stop());
        }
        if let Some(page) = self.pages.last() {
            page.view(v, self);
        }
        if let Some((text, wrong, _)) = &self.message {
            pages::message(v, text, *wrong);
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
            if self.dark && self.settings.button {
                // Only the button wakes it, so nothing happens in a pocket.
                self.ignore = true;
                return;
            }
            (self.idle, self.unused) = (0, 0);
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
        self.scrolls = None;
        self.waits = None;
        self.first = None;
        self.held = 0;
        if self.pressed.take().is_some() {
            self.changed = true;
        }
    }

    /// Somebody pressed the button of the board, and let go of it.
    pub fn button(&mut self, board: &mut dyn Board) {
        if !self.dark && !self.covered() && matches!(self.pages.last(), Some(Page::Button)) {
            // That it was pressed also tells that somebody can reach it.
            self.settings.button = true;
            board.save(&self.settings);
            self.pages.pop();
            self.changed = true;
            return;
        }
        if !self.settings.button || self.setting_up() {
            return;
        }
        (self.idle, self.unused) = (0, 0);
        if self.dark {
            // A finger that lies on it already still does nothing.
            self.dark = false;
            self.changed = true;
            return;
        }
        // Somebody has to see how an update goes, and that the battery is empty.
        if self.status.going != Going::No || self.status.update.is_some() || self.empty > 0 {
            return;
        }
        if let Some(id) = self.open_question().map(|q| q.id) {
            self.answer_question(id, Answer::No, board);
        }
        self.go_dark();
        (self.pressed, self.message) = (None, None);
        self.ignore = true;
        if self.status.lock == Lock::Open {
            // Before all else that still waits.
            self.next = None;
            self.wait(Job::Lock(Why::Here), Text::Locking, After::Stay, board);
        }
    }

    fn go_dark(&mut self) {
        self.dark = true;
        self.changed = true;
        while self.pages.last().is_some_and(Page::private) {
            self.pages.pop();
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
        let (under, row) = self.under(at);
        // The first measurement of a finger is often beside it.
        self.seen = if self.start.is_none() { 1 } else { self.seen + 1 };
        let Some(start) = self.start.filter(|_| self.seen > 2) else {
            self.start = Some(at);
            self.first = under;
            self.far = 0;
            self.drag = self.list().map(|_| if under.is_none() || row { DRAG } else { DRAG_BUTTON });
            if row && self.drag.is_some() {
                self.waits = under;
                self.changed |= self.pressed.take().is_some();
            } else {
                self.waits = None;
                self.pressed = under;
                self.changed = true;
            }
            return;
        };
        if let Some(from) = self.scrolls {
            let rows = (from - at.1) / ROW;
            if rows != 0 {
                self.scrolls = Some(from - rows * ROW);
                self.scroll(rows);
            }
            return;
        }
        let moved = (at.0 - start.0).abs().max((at.1 - start.1).abs());
        if let Some(drag) = self.drag {
            // One measurement can be wrong, two in a row are a finger.
            self.far = if (at.1 - start.1).abs() > drag { self.far + 1 } else { 0 };
            if self.far >= 2 {
                // From here on nothing under the finger counts any more.
                // The first row goes sooner, so that a short stroke does it.
                self.scrolls = Some(start.1 + (start.1 - at.1).signum() * DRAG);
                (self.first, self.waits) = (None, None);
                self.changed |= self.pressed.take().is_some();
                return;
            }
            if self.waits.is_some() {
                if self.seen >= SETTLED && self.far == 0 {
                    self.pressed = self.waits.take();
                    self.changed = true;
                }
                return;
            }
        }
        // On the keyboard a finger can move to the right key; another button
        // only counts when the finger stays about there.
        let now = match () {
            () if self.typing() => under,
            () if moved <= SLIP => self.first,
            () => under.filter(|_| under == self.first),
        };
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
        let act = self.pressed.take().or(self.waits.take());
        self.changed |= act.is_some();
        // A quick stroke can end right after it began to scroll.
        if let Some(act) = act.filter(|_| self.far == 0) {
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

    /// What is there, and whether that is a row of a list.
    fn under(&self, at: (i32, i32)) -> (Option<Act>, bool) {
        let mut view = View::search(at, self.size(), self.settings.language);
        self.view(&mut view);
        (view.found(), view.on_row())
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
            return self.tell(Text::TouchAgain);
        };
        // It is kept for a picture that is not upside down.
        let turned = self.settings.panel & panel::TURNED != 0;
        self.settings.calibration = if turned { made.turned() } else { made };
        board.save(&self.settings);
        self.pages.pop();
        self.changed = true;
    }

    /// Takes how the board is now.
    fn see(&mut self, board: &mut dyn Board) {
        let status = board.status();
        if status != self.status {
            let relocked = status.lock != self.status.lock;
            let stopped = self.status.update.is_some() && status.update.is_none() && status.going == Going::No;
            // The page with the firmware says itself how its own work ended.
            let known = self.installs() && matches!(self.pages.last(), Some(Page::Firmware(_)));
            self.status = status;
            self.changed = true;
            if self.status.going != Going::No || self.status.update.is_some() || stopped {
                self.dark = false;
            }
            if stopped && !known {
                self.tell(Text::UpdateStopped);
            }
            if relocked {
                (self.idle, self.unused) = (0, 0);
                self.relock();
                if self.work.as_ref().is_some_and(|work| work.text.is_none()) {
                    // Nobody sees the page that this was for.
                    board.hurry();
                }
            }
        }
    }

    /// Ten times a second.
    pub fn tick(&mut self, board: &mut dyn Board) {
        self.see(board);
        self.hear(board);
        self.tell_done();
        self.question_tick(board);
        self.finger_tick(board);
        self.page_tick(board);
        if let Some(work) = &mut self.work {
            work.age += 1;
            // Only now it says that this takes a moment.
            self.changed |= work.age == SLOW;
        }
        if let Some((.., left)) = &mut self.message {
            *left -= 1;
            if *left == 0 {
                self.message = None;
                self.changed = true;
            }
        }
        self.power(board);
    }

    /// Something that a computer worked on is done, or did not work. Somebody
    /// who went to another page wants to know that as well.
    fn tell_done(&mut self) {
        let Some(doing) = self.status.doing.as_ref().filter(|doing| doing.id != self.told && !self.dark) else {
            return;
        };
        let Some(end) = &doing.end else {
            return;
        };
        self.told = doing.id;
        let (text, wrong) = match (end, pages::worked(doing)) {
            (Err(why), _) => {
                // Without a reason it went away in the middle of it.
                let gone = say(self.settings.language, Text::ComputerGone);
                (format!("{}: {}", doing.name, if why.is_empty() { gone } else { why }), true)
            }
            (Ok(()), Some(text)) => (format!("{}: {}", doing.name, say(self.settings.language, text)), false),
            (Ok(()), None) => return,
        };
        self.message = Some((text, wrong, if wrong { 8 } else { 4 } * TICKS));
        self.changed = true;
    }

    /// Takes what the board found. This can be asked more often than `tick`,
    /// so that a page is there at once.
    pub fn hear(&mut self, board: &mut dyn Board) {
        while let Some(reply) = board.reply() {
            // The work can have opened or locked the vault: without this the
            // page of before is there again for a moment.
            self.see(board);
            let work = self.work.take();
            self.halted = false;
            if let Some((job, next)) = self.next.take()
                && (next.text.is_some() || next.page == self.pages.top())
            {
                self.work = Some(next);
                board.start(job);
            }
            // A page that is gone has no use for it any more.
            if let Some(work) = work
                && work.page == self.pages.top()
            {
                self.changed = true;
                self.answer(reply, work, board);
            }
        }
    }

    /// The vault was opened or locked: the pages of before are gone, and with
    /// them what was typed or shown. Setting up the panel goes on.
    fn relock(&mut self) {
        if !self.setting_up() {
            self.pages.all.clear();
            let open = self.status.lock == Lock::Open;
            self.pages.push(Page::Home(Place::whole(if open { HOME.len() } else { 0 })));
            self.pressed = None;
            self.message = None;
            self.next = None;
            self.ignore |= self.start.is_some();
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
            self.ignore |= self.start.is_some();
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
        let (visible, room) = (self.shows_photo(), self.size());
        if let Some(Page::Photo(photo)) = self.pages.last_mut() {
            photo.asked &= visible;
            if visible && !photo.asked && self.work.is_none() {
                photo.asked = true;
                let job = Job::Photo { file: photo.file.clone(), step: core::mem::take(&mut photo.step), room };
                self.load(job, board);
            }
            return;
        }
        match self.pages.last_mut() {
            Some(Page::Type(typing)) => self.changed |= typing.tick(),
            Some(Page::Secret(shown)) => {
                shown.age += u32::from(shown.text.is_some());
                if shown.age > SHOWN {
                    self.pages.pop();
                    self.changed = true;
                } else if shown.age.is_multiple_of(TICKS) {
                    self.changed = true;
                }
            }
            Some(Page::Item(page)) => {
                page.age += 1;
                if page.age.is_multiple_of(TICKS)
                    && let Some(left) = page.code_left()
                {
                    self.changed = true;
                    if left == 0 && self.work.is_none() {
                        self.open_item(board);
                    }
                }
            }
            Some(Page::List(list)) => {
                list.age += 1;
                if (list.place.stale || self.work.is_none() && list.old()) && self.next.is_none() {
                    self.load_list(board);
                }
            }
            Some(Page::Card(CardPage { place, .. })) if place.stale && self.next.is_none() => self.load_list(board),
            Some(Page::Firmware(page)) if page.was != Some(self.status.firmware.step) && self.work.is_none() => {
                let now = self.status.firmware;
                page.was = Some(now.step);
                if now.step == Step::Rest {
                    page.fetches &= now.wrong.is_none();
                    match page.asks.take().filter(|_| now.wrong.is_none()) {
                        Some((name, version)) => self.sure_install(Some(name), version),
                        None => self.load(Job::FirmwareFiles, board),
                    }
                }
            }
            // A computer may have done by now what was asked.
            Some(Page::Remotes(_) | Page::Remote(..) | Page::Computers(..) | Page::Computer(_) | Page::Tailnet(..)) if self.idle.is_multiple_of(TICKS) && self.work.is_none() => {
                self.look(board);
            }
            // One that goes in or out is on the screen soon.
            Some(Page::Firmware(page)) if self.idle.is_multiple_of(2 * TICKS) && self.work.is_none() && self.status.firmware.step == Step::Rest => {
                let job = if matches!(page.files, Some(Ok(_))) { Job::HasCard } else { Job::FirmwareFiles };
                self.load(job, board);
            }
            Some(Page::Card(card)) if self.idle.is_multiple_of(2 * TICKS) && self.work.is_none() => {
                if card.wrong.is_some() { self.load_list(board) } else { self.load(Job::HasCard, board) }
            }
            // Keep the air readings fresh, and keep the radio listening.
            Some(Page::Tools(page)) if self.idle.is_multiple_of(if page.open.is_empty() { TICKS } else { TICKS / 2 }) && self.message.is_none() => {
                self.relisten(board);
            }
            Some(Page::Scan(page)) => {
                self.changed |= page.tick();
                if self.idle.is_multiple_of(TICKS / 5) && self.message.is_none() {
                    self.rescan(board);
                }
            }
            Some(Page::Spectrum(page)) => {
                self.changed |= page.tick();
                if self.idle.is_multiple_of(TICKS / 5) && self.message.is_none() {
                    self.sweep(board);
                }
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
                self.tell(Text::BatteryLow);
            }
            Some(Charge::Fine) => self.told_low = false,
            _ => {}
        }
        if core::mem::take(&mut self.empty) > 0 {
            self.changed = true;
        }
        // What somebody does with the vault at a computer counts as a touch
        // here. What an app does by itself does not, nor a question that nobody
        // answers.
        let counts = self.status.working || self.open_question().is_none() && self.busy().is_some();
        self.unused = if counts { 0 } else { self.unused.saturating_add(1) };
        if self.covered() {
            self.idle = 0;
            return;
        }
        let passed = |ticks: u32, time: u16, unit: u32| time > 0 && ticks >= u32::from(time) * unit * TICKS;
        let open = self.status.lock == Lock::Open;
        // Somebody walks around with it and only looks.
        let scans = matches!(self.pages.last(), Some(Page::Scan(_) | Page::Spectrum(_)));
        let dark = self.settings.dark_after;
        let dark = if scans && dark > 0 { dark.max(WALK) } else { dark };
        let off = if open || scans { self.settings.off_after } else { self.settings.off_after.min(LOCKED_OFF) };
        // On the cable it stays on, so that a computer finds it.
        if passed(self.idle.min(self.loose), off, 60) && !self.status.talking && self.status.battery.is_some() {
            return board.turn_off();
        }
        let lock = self.settings.lock_after;
        if open && passed(self.unused, lock, 60) && self.work.is_none() {
            self.run(Job::Lock(Why::Quiet(lock)), None, After::Stay, board);
        }
        if !self.dark && !self.setting_up() && passed(self.idle, dark, 1) {
            self.go_dark();
        }
    }

    fn tell(&mut self, text: Text) {
        let text = say(self.settings.language, text);
        // A long one takes longer to read.
        self.message = Some((text.into(), true, if text.len() > 60 { 8 } else { 4 } * TICKS));
        self.changed = true;
    }

    fn run(&mut self, job: Job, text: Option<Text>, after: After, board: &mut dyn Board) {
        let work = Work { text, page: self.pages.top(), after, age: 0 };
        if self.work.is_none() {
            self.work = Some(work);
            board.start(job);
        } else if self.next.as_ref().is_none_or(|(_, next)| next.text.is_none()) {
            // What somebody asked for never makes way for what fills a page.
            self.next = Some((job, work));
            board.hurry();
        }
    }

    /// Work that the page waits for.
    fn wait(&mut self, job: Job, text: Text, after: After, board: &mut dyn Board) {
        self.message = None;
        self.run(job, Some(text), after, board);
    }

    /// Work that fills the page.
    fn load(&mut self, job: Job, board: &mut dyn Board) {
        self.run(job, None, After::Stay, board);
    }

    fn open_page(&mut self, page: Page) {
        self.pages.push(page);
    }

    /// The list that goes along with a finger.
    fn list(&mut self) -> Option<&mut Place> {
        if self.covered() {
            return None;
        }
        self.pages.last_mut()?.place()
    }

    fn scroll(&mut self, rows: i32) {
        let fit = self.fit();
        if let Some(place) = self.list() {
            let before = place.top;
            place.go((before as i32 + rows).max(0) as usize, fit);
            self.changed |= place.top != before;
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
            if act == Act::No && self.can_stop() {
                self.halted = true;
                if self.installs() { self.load(Job::Update(Update::Stop), board) } else { board.hurry() }
            }
            return;
        }
        self.message = None;
        if act == Act::Back {
            if !self.back_inside(board) {
                // Leaving the listening tools: let the radio go. It also stops
                // by itself a few seconds after the page stops asking.
                let leaving_tools = matches!(self.pages.last(), Some(Page::Tools(_)));
                self.pages.pop();
                if leaving_tools {
                    self.run(Job::Hush, None, After::Stay, board);
                }
                self.refresh(board);
            }
            return;
        }
        if matches!(act, Act::Up | Act::Down) && self.list().is_some() {
            let by = self.fit() as i32 - 1;
            return self.scroll(if act == Act::Up { -by } else { by });
        }
        let Some(page) = self.pages.last_mut() else {
            return;
        };
        match page {
            Page::Type(_) => self.type_act(act, board),
            Page::Home(_) => self.home_act(act, board),
            Page::List(_) => self.list_act(act, board),
            Page::Item(_) => self.item_act(act, board),
            Page::Card(_) => self.card_act(act, board),
            Page::Photo(photo) => {
                photo.step = if act == Act::More(0) { 1 } else { -1 };
                photo.asked = false;
                board.hurry();
            }
            Page::File(..) => self.file_act(act, board),
            Page::Languages => {
                if let Act::Pick(i) = act
                    && let Some((language, _)) = LANGUAGES.get(usize::from(i))
                {
                    self.settings.language = *language;
                    board.save(&self.settings);
                    self.pages.pop();
                }
            }
            Page::Secret(shown) => match act {
                Act::Up => shown.top = shown.top.saturating_sub(1),
                Act::Down => shown.top += 1,
                _ => {
                    self.pages.pop();
                }
            },
            Page::New(what) => match act {
                Act::Say(Text::TypeText) => {
                    let what = what.clone();
                    self.type_password(what);
                }
                Act::Say(Text::MakePassword) => {
                    let made = Made::new(what.clone(), board);
                    self.open_page(Page::Made(made));
                }
                _ => {}
            },
            Page::Made(made) => match act {
                Act::Less(0) => made.resize(-1, board),
                Act::More(0) => made.resize(1, board),
                Act::Less(_) => made.other(2, board),
                Act::More(_) => made.other(1, board),
                Act::Say(_) => made.fill(board),
                Act::Yes => {
                    let (what, text) = (made.what.clone(), made.text.clone());
                    self.keep(what, text, board);
                }
                _ => {}
            },
            Page::Tools(_) => self.tools_act(act, board),
            Page::Scan(_) => self.scan_act(act, board),
            Page::Spectrum(_) => self.spectrum_act(act, board),
            Page::Menu(_) => {
                if let Act::Say(text) = act {
                    self.menu_act(text, board);
                }
            }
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
            Page::WipeCode => {
                let off = act == Act::No;
                if off || act == Act::Yes {
                    self.type_page(Typing::secret(Goal::WipePin(off), Text::PinNow));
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
            Page::Wireless(..) => self.wireless_act(act, board),
            Page::Networks(networks, place, spare) => match act {
                Act::Pick(i) => {
                    let spare = *spare;
                    let found = networks.as_ref().and_then(|n| n.get(place.top + usize::from(i))).cloned();
                    if let Some(network) = found {
                        if network.open {
                            self.sure_network(network.name, Secret::default(), spare);
                        } else {
                            self.type_wifi_password(network.name, spare);
                        }
                    }
                }
                Act::Say(Text::TypeName) => {
                    let goal = Goal::WifiName(*spare);
                    self.type_page(Typing::new(goal, Text::NetworkName, 1, 32));
                }
                Act::Say(_) => {
                    (*networks, *place) = (None, Place::default());
                    self.load(Job::Networks, board);
                }
                _ => {}
            },
            Page::Computers(computers, place) => match act {
                Act::Pick(i) => {
                    if let Some(computer) = computers.as_ref().and_then(|c| c.get(place.top + usize::from(i))).cloned() {
                        self.open_page(Page::Computer(computer));
                    }
                }
                Act::Say(_) => self.type_name(Goal::PairName, Text::ComputerName),
                _ => {}
            },
            Page::Tailnet(tailnet, _) => match act {
                Act::Yes | Act::Say(_) => self.run(Job::HelpTailnet, None, After::Stay, board),
                Act::No => tailnet.iter_mut().for_each(|tailnet| tailnet.helper.clear()),
                Act::More(_) => {
                    if let Some(tailnet) = tailnet {
                        // Shown at once; it takes a moment before it is on.
                        tailnet.on = !tailnet.on;
                        tailnet.way = if tailnet.on { Way::Calling } else { Way::Off };
                        let job = Job::SwitchTailnet(tailnet.on);
                        self.run(job, None, After::Stay, board);
                    }
                }
                _ => {}
            },
            Page::Computer(computer) => {
                if let (Act::No, Some(id)) = (act, computer.id) {
                    let sure = Sure { about: computer.label.clone(), then: Then::Unpair(id) };
                    self.open_page(Page::Sure(sure));
                }
            }
            Page::Filter(tags, place, _) => {
                let Act::Pick(i) = act else {
                    return;
                };
                let only = match place.top + usize::from(i) {
                    0 => Only::All,
                    1 => Only::Codes,
                    n => match tags.as_ref().and_then(|tags| tags.get(n - 2)) {
                        Some(tag) => Only::Tag(tag.clone()),
                        None => return,
                    },
                };
                self.pages.pop();
                if let Some(Page::List(list)) = self.pages.last_mut() {
                    list.only = only;
                    list.again();
                    self.load_list(board);
                }
            }
            Page::KeySorts(name, ssh) => {
                if let Act::Pick(i) = act
                    && let Some((sort, _)) = KEY_SORTS.get(usize::from(i))
                {
                    let job = Job::AddKey { label: name.clone(), sort: *sort, ssh: *ssh };
                    self.wait(job, Text::MakingKey, After::Close(1), board);
                }
            }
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
                Act::Say(_) => self.type_number(Goal::Date, false),
                _ => {}
            },
            Page::Sure(_) => match act {
                Act::Yes | Act::Hold => {
                    if let Some(Page::Sure(sure)) = self.pages.pop() {
                        self.sure(sure.then, board);
                    }
                }
                _ => {
                    self.pages.pop();
                    self.refresh(board);
                }
            },
            Page::Firmware(_) => self.firmware_act(act, board),
            Page::FirmwareFiles(files, place) => {
                let Act::Pick(i) = act else { return };
                let Some(file) = place.at(files, i.into()).cloned() else { return };
                match file.version {
                    None => self.tell(Text::OtherBoard),
                    Some(version) if version <= self.status.firmware.own => self.tell(Text::Older),
                    // The page before this one shows what it is busy with.
                    _ if self.status.firmware.step != Step::Rest => {
                        self.pages.pop();
                    }
                    Some(version) => {
                        self.pages.pop();
                        self.check_firmware(file.name, version, board);
                    }
                }
            }
            Page::Remotes(page) => match act {
                Act::Pick(i) => {
                    if let Some(remote) = page.rows.as_ref().and_then(|v| v.get(page.place.top + usize::from(i))).cloned() {
                        let able = page.able.clone();
                        self.open_page(Page::Remote(remote, able));
                    }
                }
                Act::Say(Text::CloseThem) => self.wait(Job::CloseVaults, Text::Searching, After::Stay, board),
                Act::Say(Text::Keyfiles) => {
                    self.open_page(Page::List(List::new(Group::Files)));
                    self.load_list(board);
                }
                Act::Say(Text::Find) => {
                    let find = page.find.clone();
                    self.type_find(&find);
                }
                Act::Say(_) => {
                    let able = page.able.clone();
                    self.type_name(Goal::VaultName(able, 0), Text::Name);
                }
                _ => {}
            },
            Page::Remote(remote, able) => {
                let wish = match (act, remote.sort, remote.state) {
                    (Act::Less(_) | Act::More(_), ..) => return remote.through(""),
                    (Act::Yes, Sort::Server, _) => Wish::Check,
                    (Act::Yes, _, State::On) => Wish::Close,
                    (Act::Yes, ..) => Wish::Open,
                    // The vaults that are on this server.
                    (Act::Say(Text::Vaults), ..) => {
                        let find = remote.name.clone();
                        self.open_page(Page::Remotes(Remotes { find, ..remotes(Sort::Vault) }));
                        return self.look(board);
                    }
                    (Act::Say(Text::New), ..) => {
                        let on = |spot: &Spot| spot.server == remote.id && spot.computer == remote.computer;
                        let (able, spot) = (able.clone(), able.iter().position(on).unwrap_or(0));
                        return self.type_name(Goal::VaultName(able, spot), Text::Name);
                    }
                    (Act::Say(_), ..) => {
                        let (about, remote) = (remote.name.clone(), remote.clone());
                        return self.open_page(Page::Sure(Sure { about, then: Then::DeleteRemote(remote) }));
                    }
                    _ => return,
                };
                let remote = remote.clone();
                self.wish(remote, wish, board);
            }
            Page::NewVault(new) => match act {
                Act::Less(0) => new.size = new.size.saturating_sub(1),
                Act::More(0) => new.size = (new.size + 1).min(SIZES.len() - 1),
                Act::Less(_) => new.spot = new.spot.saturating_sub(1),
                Act::More(_) => new.spot = (new.spot + 1).min(new.spots.len() - 1),
                Act::Yes => {
                    let (spot, name) = (new.spots[new.spot].clone(), new.name.clone());
                    let megabytes = SIZES[new.size];
                    let made = Remote {
                        sort: Sort::Vault,
                        computer: spot.computer.clone(),
                        id: String::new(),
                        others: Vec::new(),
                        name: name.clone(),
                        at: spot.name.clone(),
                        state: State::Off,
                        busy: Some(Wish::Make),
                        time: 0,
                        note: String::new(),
                        why: String::new(),
                    };
                    self.wait(Job::MakeVault { spot, name, megabytes }, Text::Searching, After::Making(made), board);
                }
                _ => {}
            },
            Page::Reading(_, _, top) => match act {
                Act::Up => *top = top.saturating_sub(1),
                Act::Down => *top += 1,
                _ => {}
            },
            Page::ToCard(items) => {
                let items = items.clone();
                let keep = match act {
                    Act::Say(Text::Copy) => true,
                    Act::Say(Text::Move) => false,
                    _ => return,
                };
                // The page of an item that leaves the vault goes too.
                let below = self.pages.all.len().saturating_sub(2);
                let item = matches!(self.pages.all.get(below), Some((_, Page::Item(_))));
                let after = After::Say(if item && !keep { 2 } else { 1 }, Text::NowOnCard);
                self.wait(Job::Export { items, keep }, if keep { Text::Copying } else { Text::Moving }, after, board);
            }
            Page::Actions(_) => {
                // The page under this one knows what it means.
                if matches!(act, Act::Say(_)) {
                    self.pages.pop();
                    self.act(act, board);
                }
            }
            Page::About(_) | Page::Button | Page::Colours | Page::Cross(..) => {}
        }
    }

    /// Back first leaves what somebody was choosing, and then the folder.
    fn back_inside(&mut self, board: &mut dyn Board) -> bool {
        match self.pages.last_mut() {
            Some(Page::List(List { chosen, .. })) if chosen.is_some() => *chosen = None,
            Some(Page::List(list)) if !list.find.is_empty() || list.only != Only::All => {
                (list.find, list.only) = (String::new(), Only::All);
                list.again();
                self.load_list(board);
            }
            Some(Page::Tools(page)) if !page.open.is_empty() => _ = page.open.pop(),
            Some(Page::Scan(page)) if page.inside() => page.back(),
            Some(Page::Card(card)) if card.chosen.is_some() => card.chosen = None,
            Some(Page::Card(card)) if !card.find.is_empty() => {
                card.open(card.folder.clone());
                self.load_list(board);
            }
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
        let Some(Page::Card(card)) = self.pages.last_mut() else {
            return;
        };
        let folder = card.folder.clone();
        let chosen = || card.chosen.clone().unwrap_or_default();
        let sure = |then| Page::Sure(Sure { about: String::new(), then });
        match act {
            Act::Pick(i) => {
                let Some(file) = card.place.at(&card.rows, usize::from(i)).cloned() else {
                    return;
                };
                if let Some(chosen) = &mut card.chosen {
                    toggle(chosen, file.path());
                } else if file.folder {
                    card.open(file.path());
                    self.load_list(board);
                } else if card.carry.is_none() {
                    self.open_page(Page::File(file));
                }
            }
            Act::Say(Text::Select) => card.chosen = Some(Vec::new()),
            Act::Say(Text::Actions) => {
                let title = chosen_text(self.settings.language, card.chosen.as_ref().map_or(0, Vec::len));
                let rows = Vec::from([Text::Copy, Text::Move, Text::Seal, Text::Delete]);
                self.open_page(Page::Actions(Actions::new(title, rows)));
            }
            Act::Say(text @ (Text::Copy | Text::Move)) => {
                let found = !card.find.is_empty();
                card.carry = Some((chosen(), text == Text::Copy));
                card.chosen = None;
                if found {
                    // Then somebody goes to the folder for it.
                    card.open(folder);
                    self.load_list(board);
                }
            }
            Act::Say(Text::Seal) => {
                let files = chosen();
                let about = if let [one] = files.as_slice() { last(one).into() } else { chosen_text(self.settings.language, files.len()) };
                self.open_page(Page::Sure(Sure { about, then: Then::Seal(files, 0) }));
            }
            Act::Say(Text::Find) => {
                let find = card.find.clone();
                self.type_find(&find);
            }
            Act::Say(Text::Sort) => {
                let title = String::from(say(self.settings.language, Text::Sort));
                let rows = Vec::from([Text::ByName, Text::ByDate, Text::BySize]);
                self.open_page(Page::Actions(Actions::new(title, rows)));
            }
            Act::Say(text @ (Text::ByName | Text::ByDate | Text::BySize)) => {
                card.order = match text {
                    Text::ByDate => Order::New,
                    Text::BySize => Order::Large,
                    _ => Order::Name,
                };
                card.open(folder);
                self.load_list(board);
            }
            Act::Say(Text::Delete) => {
                let files = chosen();
                let about = if let [one] = files.as_slice() { last(one).into() } else { chosen_text(self.settings.language, files.len()) };
                self.open_page(Page::Sure(Sure { about, then: Then::DeleteFiles(files, 0) }));
            }
            Act::Say(Text::Cancel) => card.carry = None,
            Act::Say(Text::Here) => {
                if let Some((files, keep)) = card.carry.take() {
                    let text = if keep { Text::Copying } else { Text::Moving };
                    self.wait(Job::Carry { files, to: folder, keep }, text, After::Stay, board);
                }
            }
            Act::Say(Text::More) => {
                let last = if folder.is_empty() { Text::Format } else { Text::RenameFolder };
                let rows = Vec::from([Text::NewFolder, Text::Sort, Text::Backup, last]);
                let title = String::from(say(self.settings.language, Text::Card));
                self.open_page(Page::Actions(Actions::new(title, rows)));
                self.load(Job::Space, board);
            }
            Act::Say(Text::NewFolder) => self.type_name(Goal::Folder(folder), Text::NewFolder),
            Act::Say(Text::RenameFolder) => {
                let typing = Typing::name(Goal::FileName(folder.clone(), false), Text::Name, last(&folder));
                self.type_page(typing);
            }
            Act::Say(Text::Backup) => self.open_page(sure(Then::Backup)),
            Act::Say(Text::Format) => self.open_page(sure(Then::Format)),
            _ => {}
        }
    }

    fn file_act(&mut self, act: Act, board: &mut dyn Board) {
        let Some(Page::File(file)) = self.pages.last() else {
            return;
        };
        let (path, name) = (file.path(), file.name.clone());
        let Act::Say(text) = act else {
            return;
        };
        match text {
            Text::Look if file.photo() => {
                self.open_page(Page::Photo(PhotoPage { file: path, step: 0, asked: false }));
            }
            Text::Seal => self.open_page(Page::Sure(Sure { about: name, then: Then::Seal(Vec::from([path]), 1) })),
            Text::Unseal => {
                self.wait(Job::Unseal(path), Text::Unsealing, After::Say(1, Text::NowReadable), board);
            }
            Text::Look => {
                self.open_page(Page::Reading(name, None, 0));
                self.load(Job::ReadFile(path), board);
            }
            Text::Restore => {
                self.wait(Job::Import { file: path, passphrase: None }, Text::Copying, After::Say(1, Text::NowAll), board);
            }
            Text::Copy | Text::Move => {
                // Then somebody picks the folder.
                self.pages.pop();
                if let Some(Page::Card(card)) = self.pages.last_mut() {
                    card.carry = Some((Vec::from([path]), text == Text::Copy));
                    if !card.find.is_empty() {
                        card.open(card.folder.clone());
                        self.load_list(board);
                    }
                }
            }
            Text::Rename => self.type_page(Typing::name(Goal::FileName(path, true), Text::Name, &name)),
            Text::Delete => {
                self.open_page(Page::Sure(Sure { about: name, then: Then::DeleteFiles(Vec::from([path]), 1) }));
            }
            _ => {}
        }
    }

    fn home_act(&mut self, act: Act, board: &mut dyn Board) {
        let open = self.status.lock == Lock::Open;
        match act {
            Act::Yes if self.status.lock == Lock::New => self.new_passphrase(Goal::Setup, false),
            Act::Yes if !open => self.type_page(Typing::secret(Goal::Unlock, Text::Unlock)),
            Act::Say(Text::Settings) => {
                self.open_page(Page::Menu(Place::whole(menu(open).count())));
            }
            Act::Say(Text::TurnOff) => board.turn_off(),
            Act::Say(Text::Wireless) if open => self.menu_act(Text::Wireless, board),
            Act::Say(text) if open => {
                let page = match text {
                    Text::Logins => Page::List(List::new(Group::Logins)),
                    Text::Passkeys => Page::List(List::new(Group::Passkeys)),
                    Text::Static => Page::List(List::new(Group::Static)),
                    Text::SshKeys => Page::List(List::new(Group::Ssh)),
                    Text::Keys => Page::List(List::new(Group::Keys)),
                    Text::Vaults => Page::Remotes(remotes(Sort::Vault)),
                    Text::Machines => Page::Remotes(remotes(Sort::Machine)),
                    Text::Servers => Page::Remotes(remotes(Sort::Server)),
                    Text::Card => Page::Card(CardPage::new(String::new())),
                    _ => return self.wait(Job::Lock(Why::Here), Text::Locking, After::Stay, board),
                };
                self.open_page(page);
                self.refresh(board);
            }
            _ => {}
        }
    }

    /// Asks a computer to do something with what it has.
    fn wish(&mut self, remote: Remote, wish: Wish, board: &mut dyn Board) {
        let Remote { sort, computer, id, .. } = remote;
        self.wait(Job::Wish { sort, computer, id, wish }, Text::Searching, After::Stay, board);
    }

    fn type_page(&mut self, typing: Typing<Goal>) {
        self.open_page(Page::Type(typing));
    }

    fn type_find(&mut self, now: &str) {
        let mut typing = Typing::name(Goal::Find, Text::Find, now);
        (typing.least, typing.shift) = (0, Shift::Off);
        self.type_page(typing);
    }


    /// `wrong` when the two that were typed are not the same.
    fn new_passphrase(&mut self, goal: Goal, wrong: bool) {
        let mut typing = Typing::secret(goal, Text::NewPassphrase);
        typing.hint = Some(if wrong { Text::NotSame } else { Text::PassphraseRule });
        typing.wrong = wrong;
        self.type_page(typing);
    }

    fn type_wipe_code(&mut self, pin: Secret, wrong: bool) {
        let mut typing = Typing::secret(Goal::Wipe(pin), Text::WipeCode);
        typing.hint = Some(if wrong { Text::NotSame } else { Text::WipeHint });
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

    fn type_password(&mut self, what: For) {
        let mut typing = Typing::new(Goal::Password(what), Text::Password, 1, 512);
        (typing.secret, typing.show) = (true, true);
        self.type_page(typing);
    }

    /// A password that was typed or made goes where it is for.
    fn keep(&mut self, what: For, text: Secret, board: &mut dyn Board) {
        // The page that made it, and the one before that.
        let mut pages = 1;
        if matches!(self.pages.last(), Some(Page::Made(_))) {
            pages = 2;
        }
        let job = match what {
            For::Login { title, username } => Job::AddLogin { title, username, password: text },
            For::Static(label) => Job::AddStatic { label, text },
            For::Change(id) => Job::SetLogin { id, part: Part::Password, text },
        };
        self.wait(job, Text::Saving, After::Close(pages), board);
    }

    fn type_wifi_password(&mut self, name: String, spare: bool) {
        let mut typing = Typing::new(Goal::WifiPassword(name, spare), Text::NetworkPassword, 0, 64);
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
            Act::Enter if typing.enough() => {
                if let Some(Page::Type(typing)) = self.pages.pop() {
                    self.typed(typing, board);
                }
            }
            act => typing.act(act, self.settings.language),
        }
    }

    /// What was typed is enough: the page to type on is gone.
    fn typed(&mut self, typing: Typing<Goal>, board: &mut dyn Board) {
        let Typing { goal, text, .. } = typing;
        let name = || String::from(text.trim());
        match goal {
            Goal::Setup => self.passphrase_again(Goal::SetupAgain(text)),
            Goal::SetupAgain(before) if before == text => {
                self.wait(Job::Setup(text), Text::MakingVault, After::Stay, board);
            }
            Goal::SetupAgain(_) => self.new_passphrase(Goal::Setup, true),
            Goal::Unlock => self.wait(Job::Unlock(text), Text::Unlocking, After::Stay, board),
            Goal::Old => self.new_passphrase(Goal::New(text), false),
            Goal::New(old) => self.passphrase_again(Goal::NewAgain(old, text)),
            Goal::NewAgain(old, new) if new == text => {
                self.wait(Job::Change { old, new }, Text::Changing, After::Stay, board);
            }
            Goal::NewAgain(old, _) => self.new_passphrase(Goal::New(old), true),
            Goal::WipePin(true) => self.wait(Job::WipeCode { pin: text, code: None }, Text::Saving, After::Stay, board),
            Goal::WipePin(false) => self.type_wipe_code(text, false),
            Goal::Wipe(pin) => {
                let mut typing = Typing::secret(Goal::WipeAgain(pin, text), Text::Again);
                typing.hint = Some(Text::AgainCodeRule);
                self.type_page(typing);
            }
            Goal::WipeAgain(pin, code) if code == text => {
                self.wait(Job::WipeCode { pin, code: Some(code) }, Text::Saving, After::Stay, board);
            }
            Goal::WipeAgain(pin, _) => self.type_wipe_code(pin, true),
            Goal::Find => {
                match self.pages.last_mut() {
                    Some(Page::List(list)) => {
                        list.find = name();
                        list.again();
                    }
                    Some(Page::Remotes(page)) => {
                        (page.find, page.rows, page.place) = (name(), None, Place::default());
                        return self.look(board);
                    }
                    Some(Page::Card(card)) => {
                        card.open(card.folder.clone());
                        card.find = name();
                    }
                    _ => {}
                }
                self.load_list(board);
            }
            Goal::Name(Group::Logins) => {
                let mut typing = Typing::new(Goal::Username(name()), Text::Username, 0, 128);
                typing.hint = Some(Text::UsernameRule);
                self.type_page(typing);
            }
            Goal::Username(title) => self.open_page(Page::New(For::Login { title, username: name() })),
            Goal::Name(Group::Static) => self.open_page(Page::New(For::Static(name()))),
            Goal::Password(what) => self.keep(what, text, board),
            Goal::CodeName => {
                let mut typing = Typing::new(Goal::Code(name()), Text::CodeSecret, 8, 128);
                typing.hint = Some(Text::CodeRule);
                (typing.secret, typing.show) = (true, true);
                self.type_page(typing);
            }
            Goal::Code(label) => self.wait(Job::AddCode { label, secret: text }, Text::Saving, After::Stay, board),
            Goal::Name(Group::Files) => {
                self.wait(Job::AddKeyfile { label: name() }, Text::MakingKey, After::Stay, board);
            }
            Goal::Name(group) => self.open_page(Page::KeySorts(name(), group == Group::Ssh)),
            Goal::Rename(id, kind) => {
                self.wait(Job::Rename { id, kind, label: name() }, Text::Saving, After::Name(name()), board);
            }
            Goal::Change(id, part) => {
                let after = if part == Part::Title { After::Name(name()) } else { After::Stay };
                let text = if matches!(part, Part::Notes | Part::Code) { text } else { Secret::new(name()) };
                self.wait(Job::SetLogin { id, part, text }, Text::Saving, after, board);
            }
            Goal::WifiName(spare) => self.type_wifi_password(String::from(text.as_str()), spare),
            Goal::WifiPassword(name, spare) => self.sure_network(name, text, spare),
            Goal::PairName => self.wait(Job::Pair { label: name() }, Text::Saving, After::Stay, board),
            Goal::VaultName(spots, spot) => {
                self.open_page(Page::NewVault(NewVault { name: name(), spots, spot, size: 2 }));
            }
            Goal::Folder(folder) => {
                self.wait(Job::MakeFolder(format!("{folder}/{}", name())), Text::Saving, After::Stay, board);
            }
            Goal::FileName(file, open) => {
                let after =
                    if open { After::Close(1) } else { After::Folder(format!("{}/{}", above(&file), name())) };
                self.wait(Job::RenameFile { file, name: name() }, Text::Saving, after, board);
            }
            Goal::FilePassphrase(file) => {
                let job = Job::Import { file, passphrase: Some(text) };
                self.wait(job, Text::Copying, After::Say(1, Text::NowAll), board);
            }
            Goal::Date => match time::date(&text) {
                Some(days) => self.type_number(Goal::Clock(days), false),
                None => self.type_number(Goal::Date, true),
            },
            Goal::Clock(days) => match time::clock(&text) {
                Some(seconds) => {
                    let here = (days * 86_400 + seconds) as i64;
                    let unix = (here - i64::from(self.settings.zone) * 900) as u64;
                    self.wait(Job::SetTime(unix), Text::Saving, After::Stay, board);
                }
                None => self.type_number(Goal::Clock(days), true),
            },
        }
    }

    fn load_list(&mut self, board: &mut dyn Board) {
        let fit = self.fit();
        let job = match self.pages.last_mut() {
            Some(Page::List(list)) => {
                list.place.stale = false;
                let (group, only, find) = (list.group, list.only.clone(), list.find.clone());
                Job::List { group, only, find, first: list.place.first(fit), count: PART }
            }
            Some(Page::Card(card)) => {
                card.place.stale = false;
                let (folder, find, order) = (card.folder.clone(), card.find.clone(), card.order);
                Job::Files { folder, find, order, first: card.place.first(fit), count: PART }
            }
            _ => return,
        };
        self.load(job, board);
    }

    /// What the computers have, for the page that shows it.
    fn look(&mut self, board: &mut dyn Board) {
        let sort = match self.pages.last() {
            Some(Page::Remotes(page)) => page.sort,
            Some(Page::Remote(remote, _)) => remote.sort,
            Some(Page::Computers(..) | Page::Computer(_)) => return self.load(Job::Computers, board),
            Some(Page::Tailnet(..)) => return self.load(Job::Tailnet, board),
            _ => return,
        };
        self.load(Job::Look(sort), board);
    }

    /// The page that is open again may show something that changed.
    fn refresh(&mut self, board: &mut dyn Board) {
        match self.pages.last() {
            Some(Page::List(_) | Page::Card(_)) => self.load_list(board),
            Some(Page::Item(page)) if tells(page.item.kind) => self.open_item(board),
            Some(Page::Remotes(_) | Page::Remote(..) | Page::Computers(..) | Page::Computer(_) | Page::Tailnet(..)) => self.look(board),
            Some(Page::Wireless(..)) => self.load(Job::Known, board),
            Some(Page::Firmware(_)) => self.load(Job::FirmwareFiles, board),
            Some(Page::Tools(_)) => self.relisten(board),
            Some(Page::Scan(_)) => self.rescan(board),
            Some(Page::Spectrum(_)) => self.sweep(board),
            _ => {}
        }
    }

    fn list_act(&mut self, act: Act, board: &mut dyn Board) {
        let Some(Page::List(list)) = self.pages.last_mut() else {
            return;
        };
        let group = list.group;
        match act {
            Act::Pick(i) => {
                if let Some(item) = list.place.at(&list.rows, usize::from(i)).cloned() {
                    if let Some(chosen) = &mut list.chosen {
                        return toggle(chosen, (item.id, item.kind));
                    }
                    self.open_page(Page::Item(ItemPage::new(item)));
                    self.refresh(board);
                }
            }
            Act::Say(Text::Find) => {
                let find = list.find.clone();
                self.type_find(&find);
            }
            Act::Say(Text::Filter) => {
                let only = list.only.clone();
                self.open_page(Page::Filter(None, Place::whole(2), only));
                self.load(Job::Tags, board);
            }
            Act::Say(Text::New) => {
                let goal = if list.only == Only::Codes { Goal::CodeName } else { Goal::Name(group) };
                self.type_name(goal, Text::Name);
            }
            Act::Say(Text::Select) => list.chosen = Some(Vec::new()),
            Act::Say(Text::Actions) => {
                let title = chosen_text(self.settings.language, list.chosen.as_ref().map_or(0, Vec::len));
                let rows = Vec::from([Text::ToCard, Text::Delete]);
                self.open_page(Page::Actions(Actions::new(title, rows)));
            }
            Act::Say(Text::ToCard) => {
                let chosen = list.chosen.clone().unwrap_or_default();
                self.open_page(Page::ToCard(chosen));
            }
            Act::Say(Text::Delete) => {
                let chosen = list.chosen.clone().unwrap_or_default();
                let about = chosen_text(self.settings.language, chosen.len());
                self.open_page(Page::Sure(Sure { about, then: Then::Delete(chosen, 0) }));
            }
            _ => {}
        }
    }

    fn open_item(&mut self, board: &mut dyn Board) {
        if let Some(Page::Item(page)) = self.pages.last_mut() {
            let job = Job::Open { id: page.item.id, kind: page.item.kind };
            self.load(job, board);
        }
    }

    fn item_act(&mut self, act: Act, board: &mut dyn Board) {
        let Some(Page::Item(page)) = self.pages.last_mut() else {
            return;
        };
        let (id, kind, label) = (page.item.id, page.item.kind, page.item.label.clone());
        let login = if let Some(Reply::Login(login)) = &page.open { Some(login) } else { None };
        let text = match act {
            Act::Up => return page.top = page.top.saturating_sub(1),
            Act::Down => return page.top += 1,
            Act::Show => {
                self.open_page(Page::Secret(Shown { title: label, text: None, age: 0, top: 0 }));
                return self.load(Job::Open { id, kind }, board);
            }
            Act::Pick(i) => {
                let Some(login) = login else {
                    return;
                };
                let rows = login.rows(self.settings.language);
                let secret = |title: &str, text: &Secret| {
                    Page::Secret(Shown { title: title.into(), text: Some(text.clone()), age: 0, top: 0 })
                };
                let open = match rows.get(page.place.top + usize::from(i)) {
                    Some((Field::Change(part), ..)) => {
                        let typing = change(id, *part, Some(login), &label);
                        return self.type_page(typing);
                    }
                    Some((Field::Secret, ..)) => secret(&label, &login.password),
                    Some((Field::Own(which), name, _)) => match login.fields.get(*which) {
                        Some((_, text)) => secret(name, text),
                        None => return,
                    },
                    Some((Field::Notes, ..)) => Page::Reading(label, Some(login.notes.clone()), 0),
                    _ => return,
                };
                return self.open_page(open);
            }
            Act::Say(text) => text,
            _ => return,
        };
        let part = match text {
            Text::SetTime => return self.open_page(Page::Time),
            Text::More => {
                let rows: &[Text] = match kind {
                    Kind::Login => &[
                        Text::Name,
                        Text::Username,
                        Text::Email,
                        Text::Password,
                        Text::Website,
                        Text::CodeSecret,
                        Text::Tag,
                        Text::Notes,
                        Text::Delete,
                    ],
                    Kind::Passkey => &[Text::ChangeName, Text::Delete],
                    Kind::Static => &[Text::ChangeName, Text::ToLogins, Text::ToCard, Text::Delete],
                    _ => &[Text::ChangeName, Text::ToCard, Text::Delete],
                };
                return self.open_page(Page::Actions(Actions::new(label, rows.into())));
            }
            Text::ChangeName => {
                // A passkey has the name of its website; the other one is who.
                let now = if kind == Kind::Passkey { page.item.detail.clone() } else { label };
                return self.type_page(Typing::name(Goal::Rename(id, kind), Text::Name, &now));
            }
            Text::Password => return self.open_page(Page::New(For::Change(id))),
            Text::ToLogins => return self.wait(Job::ToLogins(id), Text::Saving, After::Close(1), board),
            Text::ToCard => return self.open_page(Page::ToCard(Vec::from([(id, kind)]))),
            Text::Delete => {
                let then = Then::Delete(Vec::from([(id, kind)]), 1);
                return self.open_page(Page::Sure(Sure { about: label, then }));
            }
            Text::Name => Part::Title,
            Text::Username => Part::Username,
            Text::Email => Part::Email,
            Text::Website => Part::Site,
            Text::CodeSecret => Part::Code,
            Text::Tag => Part::Tag,
            Text::Notes => Part::Notes,
            _ => return,
        };
        let typing = change(id, part, login, &label);
        self.type_page(typing);
    }

    fn menu_act(&mut self, text: Text, board: &mut dyn Board) {
        match text {
            Text::Screen => self.open_page(Page::Screen),
            Text::LockAndPower | Text::LockAfter => self.open_page(Page::Power),
            Text::LockWith if self.settings.button => {
                self.settings.button = false;
                board.save(&self.settings);
            }
            Text::LockWith => self.open_page(Page::Button),
            Text::Wireless => {
                self.open_page(Page::Wireless(None, Place::whole(5)));
                self.load(Job::Known, board);
            }
            Text::Inside => {
                self.settings.ask_inside = !self.settings.ask_inside;
                board.save(&self.settings);
            }
            Text::Tools => {
                self.open_page(Page::Tools(Tools::new(Band::Wifi)));
                self.relisten(board);
            }
            Text::Computers => {
                self.open_page(Page::Computers(None, Place::default()));
                self.load(Job::Computers, board);
            }
            Text::Tailnet => {
                self.open_page(Page::Tailnet(None, Place::default()));
                self.load(Job::Tailnet, board);
            }
            Text::Language => self.open_page(Page::Languages),
            Text::Time => self.open_page(Page::Time),
            Text::ChangePassphrase => {
                self.type_page(Typing::secret(Goal::Old, Text::OldPassphrase));
            }
            Text::WipeCode => self.open_page(Page::WipeCode),
            Text::Firmware => {
                let was = Some(self.status.firmware.step);
                self.open_page(Page::Firmware(FirmwarePage { was, ..FirmwarePage::default() }));
                self.load(Job::FirmwareFiles, board);
            }
            Text::About => {
                self.open_page(Page::About(None));
                self.load(Job::About, board);
            }
            Text::EraseAll => self.open_page(Page::Sure(Sure { about: String::new(), then: Then::Erase })),
            _ => {}
        }
    }

    fn firmware_act(&mut self, act: Act, board: &mut dyn Board) {
        let Some(Page::Firmware(page)) = self.pages.last() else { return };
        match act {
            Act::Say(Text::Daily) => {
                self.settings.daily = !self.settings.daily;
                board.save(&self.settings);
            }
            Act::Say(Text::Card) => {
                let files = page.files.as_ref().and_then(|files| files.as_ref().ok());
                let files: Vec<_> = files.into_iter().flatten().filter(|file| !file.part).cloned().collect();
                let place = Place::whole(files.len());
                self.open_page(Page::FirmwareFiles(files, place));
            }
            Act::Say(_) => self.update(Update::Look, board),
            Act::Yes | Act::No => match page.offer(&self.status) {
                Offer::Wait => {}
                Offer::Stop => self.update(Update::Stop, board),
                Offer::Wireless => self.menu_act(Text::Wireless, board),
                Offer::Look => self.update(Update::Look, board),
                Offer::Fetch(_) => self.update(Update::Fetch, board),
                Offer::Direct(version) => self.sure_install(None, version),
                Offer::Install(name, version) => self.check_firmware(name, version, board),
            },
            _ => {}
        }
    }

    /// The page finds out itself how that goes.
    fn update(&mut self, update: Update, board: &mut dyn Board) {
        if let Some(Page::Firmware(page)) = self.pages.last_mut() {
            (page.was, page.asks, page.fetches) = (None, None, matches!(update, Update::Fetch));
        }
        self.load(Job::Update(update), board);
    }

    /// The board first reads all of it, and only asks when it is good.
    fn check_firmware(&mut self, name: String, version: Version, board: &mut dyn Board) {
        self.update(Update::Check(name.clone()), board);
        if let Some(Page::Firmware(page)) = self.pages.last_mut() {
            page.asks = Some((name, version));
        }
    }

    fn sure_install(&mut self, name: Option<String>, version: Version) {
        let about = format!("{} → {version}", self.status.firmware.own);
        self.open_page(Page::Sure(Sure { about, then: Then::Install(name) }));
    }

    /// Asks again what is in the air, and keeps the radio listening.
    fn relisten(&mut self, board: &mut dyn Board) {
        if self.work.is_some() || self.next.is_some() {
            return;
        }
        if let Some(Page::Tools(page)) = self.pages.last() {
            let job = Job::Listen(page.band, page.look());
            self.load(job, board);
        }
    }

    /// The connection of the board makes room for what is on the page.
    fn pause(&mut self, board: &mut dyn Board) {
        self.run(Job::Pause, None, After::Stay, board);
    }

    fn tools_act(&mut self, act: Act, board: &mut dyn Board) {
        let Some(Page::Tools(page)) = self.pages.last_mut() else { return };
        let band = match act {
            Act::Say(Text::Wifi) => Band::Wifi,
            Act::Say(Text::Bluetooth) => Band::Bluetooth,
            Act::Say(Text::Mesh) => Band::Mesh,
            Act::Say(Text::SignalScan) => {
                match Scan::new(page.network()) {
                    Some(scan) => self.open_page(Page::Scan(scan)),
                    None => self.tell(Text::NoMemory),
                }
                return self.rescan(board);
            }
            Act::Say(Text::Spectrum) => {
                match Spectrum::new(page.band, page.part()) {
                    Some(spectrum) => self.open_page(Page::Spectrum(spectrum)),
                    None => self.tell(Text::NoMemory),
                }
                return self.sweep(board);
            }
            Act::Say(Text::Pause) => return self.pause(board),
            Act::Pick(i) => return page.pick(i),
            _ => return,
        };
        if page.band != band {
            *page = Tools::new(band);
            self.run(Job::Listen(band, [0; 6]), None, After::Stay, board);
        }
    }

    /// Asks what the signal scan measured. It first wants to know which
    /// networks the board goes to, and that is only told while the vault is
    /// open.
    fn rescan(&mut self, board: &mut dyn Board) {
        if self.work.is_some() || self.next.is_some() {
            return;
        }
        if let Some(Page::Scan(page)) = self.pages.last_mut() {
            let job = if self.status.lock == Lock::Open && page.asks() { Job::Known } else { Job::Scan(page.watch()) };
            self.load(job, board);
        }
    }

    /// Asks what was on the air for the spectrogram.
    fn sweep(&mut self, board: &mut dyn Board) {
        if self.work.is_some() || self.next.is_some() {
            return;
        }
        if let Some(Page::Spectrum(page)) = self.pages.last() {
            let job = page.job();
            self.load(job, board);
        }
    }

    fn spectrum_act(&mut self, act: Act, board: &mut dyn Board) {
        if act == Act::Say(Text::Pause) {
            return self.pause(board);
        }
        if let Some(Page::Spectrum(page)) = self.pages.last_mut() {
            page.act(act);
        }
        self.sweep(board);
    }

    fn scan_act(&mut self, act: Act, board: &mut dyn Board) {
        if act == Act::Say(Text::Pause) {
            return self.pause(board);
        }
        if let Some(Page::Scan(page)) = self.pages.last_mut() {
            page.act(act);
        }
        // What is on the screen now needs something else of the radio.
        self.rescan(board);
    }

    fn screen_act(&mut self, act: Act, board: &mut dyn Board) {
        let settings = &mut self.settings;
        match act {
            Act::Less(0) => settings.light = (settings.light - 1).max(1),
            Act::More(0) => settings.light = (settings.light + 1).min(10),
            Act::Less(_) => settings.dark_after = step(&DARK, settings.dark_after, false),
            Act::More(_) => settings.dark_after = step(&DARK, settings.dark_after, true),
            Act::Say(Text::Colour) => self.settings.day = !self.settings.day,
            Act::Say(Text::Direction) => return self.open_page(Page::Direction),
            Act::Say(_) => {
                self.open_page(Page::Cross(Vec::new(), None));
                return self.open_page(Page::Colours);
            }
            _ => return,
        }
        board.save(&self.settings);
    }

    fn wireless_act(&mut self, act: Act, board: &mut dyn Board) {
        let now = self.status.radio;
        let (which, spare) = match (act, self.pages.last()) {
            (Act::Pick(i), Some(Page::Wireless(known, place))) => {
                (place.top + usize::from(i), known.as_ref().map(|known| known.1.clone()).unwrap_or_default())
            }
            // About the second network: another one, or none.
            (Act::Say(Text::ChooseNetwork), _) => return self.find_networks(true, board),
            (Act::Say(Text::Remove), _) => {
                return self.open_page(Page::Sure(Sure { about: String::new(), then: Then::Spare(None) }));
            }
            _ => return,
        };
        match which {
            0 if now != Radio::Off => self.sure_radio(Radio::Off, None),
            1 if now != Radio::Wifi && self.status.network => self.sure_radio(Radio::Wifi, None),
            2 if now != Radio::Bluetooth => self.sure_radio(Radio::Bluetooth, None),
            0 | 2 => {}
            4 if !spare.is_empty() => {
                self.open_page(Page::Actions(Actions::new(spare, Vec::from([Text::ChooseNetwork, Text::Remove]))));
            }
            which => self.find_networks(which == 4, board),
        }
    }

    fn find_networks(&mut self, spare: bool, board: &mut dyn Board) {
        self.open_page(Page::Networks(None, Place::default(), spare));
        self.load(Job::Networks, board);
    }

    fn sure_radio(&mut self, radio: Radio, network: Option<(String, Secret)>) {
        let about = network.as_ref().map(|n| n.0.clone()).unwrap_or_default();
        self.open_page(Page::Sure(Sure { about, then: Then::Radio(radio, network) }));
    }

    fn sure_network(&mut self, name: String, password: Secret, spare: bool) {
        if spare {
            let about = name.clone();
            return self.open_page(Page::Sure(Sure { about, then: Then::Spare(Some((name, password))) }));
        }
        self.sure_radio(Radio::Wifi, Some((name, password)));
    }

    fn sure(&mut self, then: Then, board: &mut dyn Board) {
        match then {
            // Back to the list: the pages of what is deleted go too.
            Then::Delete(items, pages) => {
                self.wait(Job::Delete(items), Text::Deleting, After::Close(pages), board);
            }
            Then::DeleteFiles(files, pages) => {
                self.wait(Job::DeleteFiles(files), Text::Deleting, After::Close(pages), board);
            }
            Then::Seal(files, pages) => {
                self.wait(Job::Seal(files), Text::Sealing, After::Say(pages, Text::NowSealed), board);
            }
            Then::Spare(network) => {
                // Back to the page about wireless, from the one with networks.
                let after = After::Close(usize::from(network.is_some()));
                self.wait(Job::Spare(network), Text::Saving, after, board);
            }
            Then::DeleteRemote(remote) => self.wish(remote, Wish::Delete, board),
            Then::Backup => {
                let job = Job::Export { items: Vec::new(), keep: true };
                self.wait(job, Text::Copying, After::Say(0, Text::NowOnCard), board);
            }
            Then::Format => self.wait(Job::Format, Text::Formatting, After::Stay, board),
            Then::Install(name) => {
                self.load(Job::Update(name.map_or(Update::Direct, Update::Install)), board);
            }
            Then::Unpair(id) => self.wait(Job::Unpair(id), Text::Restarting, After::Stay, board),
            Then::Radio(radio, network) => {
                self.wait(Job::Radio { radio, network }, Text::Restarting, After::Stay, board);
            }
            Then::Erase => self.wait(Job::Erase, Text::Erasing, After::Stay, board),
        }
    }

    /// What the board says about the work it did for the page that is open.
    fn answer(&mut self, reply: Reply, work: Work, board: &mut dyn Board) {
        let wide = self.settings.wide;
        let fit = self.fit();
        match (self.pages.last_mut(), reply) {
            (Some(Page::List(list)), Reply::Items { rows, total, first }) => {
                list.place.found(total, first, rows.len(), fit);
                (list.rows, list.age) = (rows, 0);
            }
            (Some(Page::Card(card)), Reply::Files { rows, total, first }) => {
                card.place.found(total, first, rows.len(), fit);
                (card.rows, card.wrong) = (rows, None);
            }
            (Some(Page::Filter(tags, place, _)), Reply::Tags(found)) => {
                *place = Place::whole(2 + found.len());
                *tags = Some(found);
            }
            (Some(Page::Wireless(known, _)), Reply::Known { first, spare }) => *known = Some((first, spare)),
            (Some(Page::Photo(page)), Reply::Photo(file)) => page.file = file,
            (Some(Page::Actions(page)), Reply::Space { free, total }) => page.space = Some((free, total)),
            (Some(Page::Reading(_, shown, _)), Reply::Text(text)) => *shown = Some(text),
            (Some(Page::Secret(shown)), Reply::Text(text)) => (shown.text, shown.age) = (Some(text), 0),
            // One that was asked before the switch to the other band is of no use.
            (Some(Page::Tools(page)), Reply::Heard { band, devices, attacks, listening }) if band == page.band => {
                (page.devices, page.attacks, page.listening) = (Some(devices), attacks, listening);
                let (count, fit) = (page.count(), page.fit(wide));
                if let Some(place) = self.pages.last_mut().and_then(Page::place) {
                    place.all(count, fit);
                }
            }
            (Some(Page::Scan(page)), Reply::Signal(signal)) => page.hear(signal, wide),
            (Some(Page::Spectrum(page)), Reply::Slice(slice)) => page.hear(slice),
            (Some(Page::Scan(page)), Reply::Known { first, spare }) => page.known([first, spare]),
            (Some(Page::Remotes(page)), Reply::Remotes { mut rows, able, heard }) => {
                let find = page.find.to_lowercase();
                rows.retain(|row| [&row.name, &row.at, &row.computer].iter().any(|text| text.to_lowercase().contains(&find)));
                page.place.all(rows.len(), fit);
                (page.rows, page.able, page.heard) = (Some(rows), able, heard);
            }
            (Some(Page::Remote(remote, spots)), Reply::Remotes { rows, able, .. }) => {
                *spots = able;
                let now = rows.into_iter().find(|v| v.is(remote)).map(|mut now| {
                    if now.busy.is_none() && now.state != State::On {
                        // The one that somebody chose here.
                        now.through(&remote.computer);
                    }
                    now
                });
                let was = core::mem::replace(&mut remote.busy, None);
                match now {
                    // What was asked is done, so there is nothing more to do here.
                    Some(now) if was.is_some_and(|was| was != Wish::Check) && now.busy.is_none() && now.why.is_empty() => {
                        self.pages.pop();
                        self.refresh(board);
                    }
                    Some(now) => *remote = now,
                    // Its computer is gone, or the vault is.
                    None => {
                        self.pages.pop();
                        self.refresh(board);
                    }
                }
            }
            (
                Some(Page::Item(page)),
                open @ (Reply::Login(_) | Reply::Public(_) | Reply::Code { .. } | Reply::Failed(Problem::NoTime)),
            ) => {
                if let Reply::Login(login) = &open {
                    let count = login.rows(self.settings.language).len();
                    page.place.all(count, if count <= 5 { 5 } else { crate::kit::fit(wide) });
                }
                (page.age, page.open) = (0, Some(open));
            }
            (Some(Page::Secret(shown)), Reply::Login(login)) => (shown.text, shown.age) = (Some(login.password), 0),
            (Some(Page::Networks(networks, place, _)), Reply::Networks(found)) => {
                *place = Place::whole(found.len());
                *networks = Some(found);
            }
            (Some(Page::Computers(computers, place)), Reply::Computers(found)) => {
                place.all(found.len(), if found.len() <= 5 { 5 } else { crate::kit::fit(wide) });
                *computers = Some(found);
            }
            (Some(Page::Computer(computer)), Reply::Computers(found)) => {
                match found.into_iter().find(|c| c.id == computer.id && c.label == computer.label) {
                    Some(now) => *computer = now,
                    None => computer.here = false,
                }
            }
            (Some(Page::Tailnet(tailnet, place)), Reply::Tailnet(mut now)) => {
                if now.helper.is_empty()
                    && let Some(before) = tailnet
                {
                    now.helper = core::mem::take(&mut before.helper);
                }
                let rows = pages::WAY_ROWS + now.rows.len();
                place.all(rows, if rows <= 5 { 5 } else { crate::kit::fit(wide) });
                *tailnet = Some(now);
            }
            (Some(Page::Computers(..)), Reply::PairCode(code)) => self.open_page(Page::PairCode(code)),
            (Some(Page::About(about)), Reply::About(found)) => *about = Some(found),
            (Some(Page::Firmware(page)), Reply::FirmwareFiles(files)) => {
                page.files = Some(Ok(files));
                if core::mem::take(&mut page.fetches)
                    && let Offer::Install(name, version) = page.offer(&self.status)
                {
                    self.sure_install(Some(name), version);
                }
            }
            (Some(Page::Firmware(page)), Reply::Failed(problem)) => page.files = Some(Err(problem)),
            // A page is not filled with that: the card is still in.
            (_, Reply::Done) if work.text.is_none() => {}
            (_, Reply::Done) => self.worked(work.after, board),
            (_, Reply::Stopped) => {
                self.stop_choosing();
                self.refresh(board);
            }
            (_, Reply::Failed(problem)) => self.failed(problem, work.text.is_some(), board),
            _ => {}
        }
    }

    fn worked(&mut self, after: After, board: &mut dyn Board) {
        match (after, self.pages.last_mut()) {
            (After::Close(count), _) => self.pages.close(count),
            (After::Say(count, text), _) => {
                self.pages.close(count);
                self.message = Some((say(self.settings.language, text).into(), false, 4 * TICKS));
            }
            (After::Name(name), Some(Page::Item(page))) if page.item.kind == Kind::Passkey => page.item.detail = name,
            (After::Name(name), Some(Page::Item(page))) => page.item.label = name,
            (After::Folder(folder), Some(Page::Card(card))) => card.open(folder),
            (After::Making(made), Some(page)) => *page = Page::Remote(made, Vec::new()),
            _ => {}
        }
        self.stop_choosing();
        self.refresh(board);
    }

    /// `asked` when somebody waited for it, not when a page was only filled.
    fn failed(&mut self, problem: Problem, asked: bool, board: &mut dyn Board) {
        if problem == Problem::WrongPassphrase && self.status.lock == Lock::Closed {
            let mut typing = Typing::secret(Goal::Unlock, Text::Unlock);
            typing.hint = Some(Text::Wrong);
            typing.wrong = true;
            return self.type_page(typing);
        }
        // The file is of another board, or of before the PIN changed.
        if matches!(problem, Problem::WrongPassphrase | Problem::OtherPassphrase)
            && let Some(Page::File(file)) = self.pages.last()
        {
            let path = file.path();
            let mut typing = Typing::new(Goal::FilePassphrase(path), Text::BackupPassphrase, 4, 64);
            (typing.secret, typing.show) = (true, true);
            typing.wrong = problem == Problem::WrongPassphrase;
            typing.hint = Some(if typing.wrong { Text::Wrong } else { Text::BackupPassphraseRule });
            return self.type_page(typing);
        }
        // The page of the card says it, also when it went out while somebody
        // was on a page over that.
        if matches!(problem, Problem::NoCard | Problem::OtherCard)
            && let Some(over) = self.pages.all.iter().rev().position(|(_, page)| matches!(page, Page::Card(_)))
        {
            self.pages.close(over);
            if let Some(Page::Card(card)) = self.pages.last_mut() {
                (*card, card.wrong) = (CardPage { order: card.order, ..CardPage::new(String::new()) }, Some(problem));
            }
            return;
        }
        self.tell(problem_text(problem));
        match self.pages.last_mut() {
            Some(Page::Reading(..) | Page::Secret(_) | Page::Photo(_)) => {
                self.pages.pop();
            }
            Some(Page::Item(page)) if page.open.is_none() && tells(page.item.kind) => {
                self.pages.pop();
            }
            Some(Page::Networks(networks, ..)) => *networks = Some(Vec::new()),
            Some(Page::Filter(tags, ..)) => *tags = Some(Vec::new()),
            // It is not asked over and over again.
            Some(Page::List(List { place, .. }) | Page::Card(CardPage { place, .. })) if !asked => place.ready = true,
            Some(Page::About(_) | Page::Computers(None, _)) => {
                self.pages.pop();
            }
            _ => {}
        }
        if asked {
            self.refresh(board);
        }
    }
}

pub fn problem_text(problem: Problem) -> Text {
    match problem {
        Problem::WrongPassphrase | Problem::OtherPassphrase => Text::Wrong,
        Problem::TooAlike => Text::TooAlike,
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
        Problem::BadFile => Text::BadFile,
        Problem::NoBackup => Text::NoBackup,
        Problem::HalfBackup => Text::HalfBackup,
        Problem::NotAll => Text::NotAll,
        Problem::OtherKey => Text::OtherVault,
        Problem::NotPhoto => Text::NotPhoto,
        Problem::NoWifi => Text::NoWifi,
        Problem::NoInternet => Text::NoInternet,
        Problem::NoSite => Text::NoSite,
        Problem::NotSigned => Text::NotSigned,
        Problem::OtherBoard => Text::OtherBoard,
        Problem::Older => Text::Older,
        Problem::NoStorage => Text::NoStorage,
        Problem::NoComputer => Text::NeedsApp,
        Problem::Other => Text::Failed,
    }
}

fn chosen_text(language: Language, count: usize) -> String {
    format!("{count} {}", say(language, Text::Chosen))
}

fn remotes(sort: Sort) -> Remotes {
    Remotes { sort, rows: None, place: Place::default(), find: String::new(), able: Vec::new(), heard: true }
}

/// The page to type another text on for a login.
fn change(id: i64, part: Part, login: Option<&Login>, label: &str) -> Typing<Goal> {
    let now = |text: fn(&Login) -> &str| login.map(text).unwrap_or_default();
    let (title, now, most) = match part {
        Part::Title => (Text::Name, label, 64),
        Part::Username => (Text::Username, now(|login| &login.username), 128),
        Part::Email => (Text::Email, now(|login| &login.email), 128),
        Part::Password => (Text::Password, "", 512),
        Part::Site => (Text::Website, now(|login| login.sites.first().map_or("", String::as_str)), 256),
        Part::Tag => (Text::Tag, now(|login| &login.tag), 64),
        Part::Notes => (Text::Notes, now(|login| &login.notes), 1024),
        // What it was is not on the screen for everybody.
        Part::Code => (Text::CodeSecret, "", 256),
    };
    let mut typing = Typing::new(Goal::Change(id, part), title, usize::from(part == Part::Title), most.max(now.len()));
    typing.text.push_str(now);
    if part == Part::Code {
        typing.hint = Some(Text::CodeRule);
        (typing.secret, typing.show) = (true, true);
    }
    typing
}

/// Whether the page of such an item asks the board what is in it. A static
/// key is only read when somebody wants to see it.
fn tells(kind: Kind) -> bool {
    matches!(kind, Kind::Login | Kind::Code | Kind::Ssh | Kind::Key)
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
