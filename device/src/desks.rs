//! The vaults, machines and servers of the computers that use this board. A
//! computer tells what it has and asks what to do with it; only then the board
//! can answer, so what somebody wants on the screen waits here until it does.

use alloc::{string::String, vec::Vec};
use core::cell::RefCell;

use embassy_sync::blocking_mutex::{Mutex, raw::CriticalSectionRawMutex};
use embassy_time::{Duration, Instant};
use espcrypt_touch::board::{Computer, Doing, Remote, Reply, Sort, Spot, State, Wish, part};
use serde::Deserialize;
use serde_json::{Value, json};

/// A computer that said nothing for this long is gone, and with it what it
/// had to do.
const GONE: Duration = Duration::from_secs(45);
/// It says that it is done, also when it did not work. This is for one that
/// forgot what it was asked.
const PATIENCE: Duration = Duration::from_secs(10 * 60);
/// So long the pages can tell how something ended.
const ENDED: Duration = Duration::from_secs(5);
/// How long the screen says why something did not work.
const REGRET: Duration = Duration::from_secs(3 * 60);
/// Somebody looks at them: the computers ask often then.
const LOOKING: Duration = Duration::from_secs(5);
const COMPUTERS: usize = 9;
/// The most of one sort that a computer can tell of.
const MOST: usize = 40;

struct Thing {
    sort: Sort,
    id: String,
    name: String,
    at: String,
    state: State,
    busy: Option<Wish>,
}

struct Desk {
    who: [u8; 8],
    name: String,
    /// It can make a vault.
    make: bool,
    /// It also tells about its machines and servers.
    all: bool,
    things: Vec<Thing>,
    /// The version of its app, and the browsers there that may use the board.
    app: String,
    browsers: String,
    /// The servers where it can make a vault: the id and the name.
    spots: Vec<(String, String)>,
    /// What it does without being asked here.
    works: Vec<Work>,
    heard: Instant,
}

/// Something that a computer is busy with.
struct Work {
    id: u32,
    sort: Sort,
    thing: String,
    name: String,
    wish: Wish,
    since: Instant,
    /// What it says about how far that is.
    note: String,
}

struct Asked {
    id: u32,
    who: [u8; 8],
    sort: Sort,
    /// Empty for a vault that has to be made.
    thing: String,
    wish: Wish,
    what: Value,
    name: String,
    since: Instant,
    note: String,
    /// When the computer last said that it is still busy with it.
    heard: Instant,
    failed: Option<(Instant, String)>,
}

impl Asked {
    fn end(&self, end: Result<(), String>) -> (Instant, Doing) {
        let doing =
            Doing { id: self.id, sort: self.sort, name: self.name.clone(), wish: self.wish, time: seconds(self.since), part: None, end: Some(end) };
        (Instant::now(), doing)
    }
}

fn seconds(since: Instant) -> u16 {
    since.elapsed().as_secs().min(u16::MAX.into()) as u16
}

struct Desks {
    desks: Vec<Desk>,
    asked: Vec<Asked>,
    /// The last thing that was asked and is over now.
    ended: Option<(Instant, Doing)>,
    last: u32,
    looked: Option<Instant>,
}

static DESKS: Mutex<CriticalSectionRawMutex, RefCell<Desks>> =
    Mutex::new(RefCell::new(Desks { desks: Vec::new(), asked: Vec::new(), ended: None, last: 0, looked: None }));

fn with<R>(change: impl FnOnce(&mut Desks) -> R) -> R {
    DESKS.lock(|desks| {
        let mut desks = desks.borrow_mut();
        let Desks { desks: all, asked, ended, .. } = &mut *desks;
        all.retain(|desk| desk.heard.elapsed() < GONE);
        asked.retain(|asked| {
            let there = all.iter().any(|desk| desk.who == asked.who);
            if let Some((at, _)) = &asked.failed {
                return there && at.elapsed() < REGRET;
            }
            if there && asked.heard.elapsed() < PATIENCE {
                return true;
            }
            // The computer went away, so nobody knows how it ended.
            *ended = Some(asked.end(Err(String::new())));
            false
        });
        change(&mut desks)
    })
}

/// A vault as apps up to 0.0.159 tell it.
#[derive(Deserialize)]
struct OldVault {
    id: String,
    name: String,
    open: bool,
}

/// Id, name, where it is or something about it, 0 for unknown, 1 for off and
/// 2 for on, and what the computer is doing with it.
#[derive(Deserialize)]
struct Told(String, String, String, u8, String);

#[derive(Deserialize)]
struct Done {
    id: u32,
    ok: bool,
    #[serde(default)]
    why: String,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Things {
    vault: Vec<Told>,
    /// None: somebody has to allow this in the app first.
    machine: Option<Vec<Told>>,
    server: Option<Vec<Told>>,
}

/// Something a computer is doing now.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Busy {
    /// The number of what was asked here, or 0.
    wish: u32,
    sort: String,
    id: String,
    name: String,
    #[serde(rename = "do")]
    what: String,
    /// For how many seconds.
    secs: u32,
    text: String,
}

/// What a computer says about itself.
#[derive(Default, Deserialize)]
#[serde(default)]
pub struct Report {
    computer: String,
    make: bool,
    done: Vec<Done>,
    vaults: Vec<OldVault>,
    things: Option<Things>,
    /// Its things are as it told before.
    same: bool,
    app: String,
    browsers: Vec<String>,
    /// The servers where it can make a vault.
    spots: Vec<(String, String)>,
    doing: Vec<Busy>,
}

fn short(text: &str, most: usize) -> String {
    text.chars().filter(|sign| !sign.is_control()).take(most).collect()
}

fn wish_of(name: &str) -> Option<Wish> {
    Some(match name {
        "open" => Wish::Open,
        "close" => Wish::Close,
        "delete" => Wish::Delete,
        "check" => Wish::Check,
        "create" => Wish::Make,
        _ => return None,
    })
}

fn verb(wish: Wish) -> &'static str {
    match wish {
        Wish::Open => "open",
        Wish::Close => "close",
        Wish::Delete => "delete",
        Wish::Check => "check",
        Wish::Make => "create",
    }
}

const SORTS: [(Sort, &str); 3] = [(Sort::Vault, "vault"), (Sort::Machine, "machine"), (Sort::Server, "server")];

fn noun(sort: Sort) -> &'static str {
    SORTS.iter().find(|known| known.0 == sort).map_or("", |known| known.1)
}

fn things(report: &mut Report) -> Vec<Thing> {
    let Some(told) = report.things.take() else {
        let old = core::mem::take(&mut report.vaults).into_iter().take(MOST);
        return old
            .map(|vault| Thing {
                sort: Sort::Vault,
                id: vault.id,
                name: short(&vault.name, 48),
                at: String::new(),
                state: if vault.open { State::On } else { State::Off },
                busy: None,
            })
            .collect();
    };
    let sorts = [
        (Sort::Vault, told.vault),
        (Sort::Machine, told.machine.unwrap_or_default()),
        (Sort::Server, told.server.unwrap_or_default()),
    ];
    let all = sorts.into_iter().flat_map(|(sort, told)| {
        told.into_iter().take(MOST).map(move |Told(id, name, at, state, busy)| Thing {
            sort,
            id,
            name: short(&name, 48),
            at: short(&at, 48),
            state: match state {
                1 => State::Off,
                2 => State::On,
                _ => State::Unknown,
            },
            busy: wish_of(&busy),
        })
    });
    all.collect()
}

/// What a computer says about what it has, with what it did; the answer is
/// what it has to do now, and after how many seconds it should ask again.
pub fn report(who: [u8; 8], paired_as: Option<String>, mut told: Report) -> Value {
    let named = short(&told.computer, 32);
    let name = if named.is_empty() { paired_as.unwrap_or_else(|| "?".into()) } else { named };
    let all = told.things.as_ref().is_some_and(|things| things.machine.is_some());
    let same = told.same;
    let things = things(&mut told);
    with(|desks| {
        for done in &told.done {
            desks.over(who, done);
        }
        // Also when it was here another way, such as without the cable.
        let known = desks.desks.iter().position(|desk| desk.who == who || desk.name == name);
        let mut lacks = false;
        match known {
            // One that told only of its vaults before thinks that all is here.
            Some(at) if same => {
                desks.desks[at].heard = Instant::now();
                lacks = !desks.desks[at].all;
            }
            None if same => lacks = true,
            _ => {
                let works = known.map(|at| desks.desks.swap_remove(at).works).unwrap_or_default();
                desks.desks.retain(|desk| desk.who != who && desk.name != name);
                if desks.desks.len() < COMPUTERS {
                    let browsers: Vec<String> = told.browsers.iter().take(6).map(|name| short(name, 24)).collect();
                    let spots = told.spots.iter().take(MOST).map(|(id, name)| (id.clone(), short(name, 48))).collect();
                    desks.desks.push(Desk {
                        who,
                        name,
                        make: told.make,
                        all,
                        things,
                        app: short(&told.app, 24),
                        browsers: browsers.join(", "),
                        spots,
                        works,
                        heard: Instant::now(),
                    });
                }
            }
        }
        desks.busy(who, &told.doing);
        let actions: Vec<Value> = desks
            .asked
            .iter()
            .filter(|asked| asked.who == who && asked.failed.is_none())
            .map(|asked| {
                let mut what = asked.what.clone();
                what["id"] = asked.id.into();
                what
            })
            .collect();
        let looks = desks.looked.is_some_and(|at| at.elapsed() < LOOKING);
        let soon = lacks || looks || !actions.is_empty() || !told.doing.is_empty() || crate::screen::is_lit();
        let mut answer = json!({ "actions": actions, "again": if soon { 1 } else { 4 }, "v": 2 });
        if looks {
            answer["ms"] = 400.into();
        }
        if lacks {
            answer["all"] = true.into();
        }
        answer
    })
}

/// What the computers are doing, for the pages: first what was asked here.
pub fn doing() -> Option<Doing> {
    with(|all| {
        let since = |id, sort, name: &str, wish, since, note: &str| {
            Doing { id, sort, name: name.into(), wish, time: seconds(since), part: part(note).1, end: None }
        };
        if let Some((at, doing)) = &all.ended
            && at.elapsed() < ENDED
        {
            return Some(doing.clone());
        }
        all.ended = None;
        if let Some(asked) = all.asked.iter().rev().find(|asked| asked.failed.is_none()) {
            return Some(since(asked.id, asked.sort, &asked.name, asked.wish, asked.since, &asked.note));
        }
        let works = all.desks.iter().flat_map(|desk| &desk.works);
        works.max_by_key(|work| work.id).map(|work| since(work.id, work.sort, &work.name, work.wish, work.since, &work.note))
    })
}

/// The computers that are here now, with whether they use the board without a
/// cable. `paired` are all that may do so.
pub fn computers(paired: Vec<([u8; 8], String)>) -> Vec<Computer> {
    with(|all| {
        let row = |id, label: &str, desk: Option<&Desk>| Computer {
            id,
            label: label.into(),
            here: desk.is_some(),
            app: desk.map(|desk| desk.app.clone()).unwrap_or_default(),
            browsers: desk.map(|desk| desk.browsers.clone()).unwrap_or_default(),
        };
        let mut rows: Vec<Computer> = Vec::new();
        for desk in all.desks.iter().filter(|desk| paired.iter().all(|(id, _)| *id != desk.who)) {
            rows.push(row(None, &desk.name, Some(desk)));
        }
        for (id, label) in &paired {
            rows.push(row(Some(*id), label, all.desks.iter().find(|desk| desk.who == *id)));
        }
        rows
    })
}

/// For the pages: all of one sort, and who can make a vault.
pub fn look(sort: Sort) -> Reply {
    with(|all| {
        all.looked = Some(Instant::now());
        let mut rows = Vec::new();
        for desk in &all.desks {
            let asked = || all.asked.iter().filter(|asked| asked.who == desk.who && asked.sort == sort);
            let works = || desk.works.iter().filter(|work| work.sort == sort);
            let new = |id: &str, name: &str| Remote {
                sort,
                computer: desk.name.clone(),
                id: id.into(),
                others: Vec::new(),
                name: name.into(),
                at: String::new(),
                state: State::Off,
                busy: None,
                time: 0,
                note: String::new(),
                why: String::new(),
            };
            for thing in desk.things.iter().filter(|thing| thing.sort == sort) {
                let mut row = Remote { at: thing.at.clone(), state: thing.state, busy: thing.busy, ..new(&thing.id, &thing.name) };
                if let Some(work) = works().find(|work| work.thing == thing.id) {
                    (row.busy, row.time, row.note) = (Some(work.wish), seconds(work.since), work.note.clone());
                }
                if let Some(asked) = asked().find(|asked| asked.thing == thing.id) {
                    asked.tell(&mut row);
                }
                rows.push(row);
            }
            // A vault that is being made.
            for asked in asked().filter(|asked| asked.thing.is_empty()) {
                let server = asked.what["server"].as_str().and_then(|id| desk.spots.iter().find(|spot| spot.0 == id));
                let mut row = Remote { at: server.map(|spot| spot.1.clone()).unwrap_or_default(), ..new("", &asked.name) };
                asked.tell(&mut row);
                rows.push(row);
            }
            for work in works().filter(|work| work.thing.is_empty()) {
                rows.push(Remote {
                    busy: Some(work.wish),
                    time: seconds(work.since),
                    note: work.note.clone(),
                    ..new("", &work.name)
                });
            }
        }
        let mut rows = Remote::join(rows);
        rows.sort_by_cached_key(|row| (row.name.to_lowercase(), row.computer.clone()));
        let spot = |computer: &str, (server, name): (&str, &str)| Spot {
            computer: computer.into(),
            server: server.into(),
            name: name.into(),
        };
        let makers = all.desks.iter().filter(|desk| desk.make);
        let able = makers
            .flat_map(|desk| {
                let servers = desk.spots.iter().map(|(id, name)| (id.as_str(), name.as_str()));
                [("", "")].into_iter().chain(servers).map(|at| spot(&desk.name, at))
            })
            .collect();
        let heard = all.desks.iter().any(|desk| desk.all || sort == Sort::Vault);
        Reply::Remotes { rows, able, heard }
    })
}

impl Asked {
    /// On the row of what it is about.
    fn tell(&self, row: &mut Remote) {
        match &self.failed {
            Some((_, why)) => row.why = why.clone(),
            None => (row.busy, row.time, row.note) = (Some(self.wish), seconds(self.since), self.note.clone()),
        }
    }
}

impl Desks {
    fn number(&mut self) -> u32 {
        self.last = self.last.wrapping_add(1).max(1);
        self.last
    }

    fn ask(&mut self, who: [u8; 8], sort: Sort, thing: &str, name: &str, wish: Wish, what: Value) {
        self.asked.retain(|asked| asked.who != who || asked.sort != sort || asked.thing != thing || thing.is_empty());
        let (id, now) = (self.number(), Instant::now());
        self.asked.push(Asked {
            id,
            who,
            sort,
            thing: thing.into(),
            wish,
            what,
            name: name.into(),
            since: now,
            note: String::new(),
            heard: now,
            failed: None,
        });
    }

    /// A computer did what was asked, or could not. What changed is known at
    /// once; the computer tells of it later.
    fn over(&mut self, who: [u8; 8], done: &Done) {
        let Some(at) = self.asked.iter().position(|asked| asked.id == done.id && asked.who == who) else {
            return;
        };
        if self.asked[at].failed.is_some() {
            return;
        }
        if !done.ok {
            let why = short(&done.why, 200);
            self.ended = Some(self.asked[at].end(Err(why.clone())));
            self.asked[at].failed = Some((Instant::now(), why));
            return;
        }
        let asked = self.asked.swap_remove(at);
        self.ended = Some(asked.end(Ok(())));
        for desk in self.desks.iter_mut().filter(|desk| desk.who == who) {
            let is = |thing: &Thing| thing.sort == asked.sort && thing.id == asked.thing;
            match asked.wish {
                Wish::Delete => desk.things.retain(|thing| !is(thing)),
                Wish::Open | Wish::Close => {
                    let state = if asked.wish == Wish::Open { State::On } else { State::Off };
                    desk.things.iter_mut().filter(|thing| is(thing)).for_each(|thing| thing.state = state);
                }
                Wish::Check | Wish::Make => {}
            }
        }
    }

    /// What a computer is doing now, also what nobody asked for here.
    fn busy(&mut self, who: [u8; 8], told: &[Busy]) {
        let Some(at) = self.desks.iter().position(|desk| desk.who == who) else {
            return;
        };
        let mut old = core::mem::take(&mut self.desks[at].works);
        let mut works = Vec::new();
        for busy in told.iter().take(MOST) {
            let Some((sort, _)) = SORTS.iter().find(|known| known.1 == busy.sort) else { continue };
            // The app calls it opening, also when it is not there yet.
            let wish = if busy.id.is_empty() && busy.what == "open" { Some(Wish::Make) } else { wish_of(&busy.what) };
            let Some(wish) = wish else { continue };
            let (name, note) = (short(&busy.name, 48), short(&busy.text, 80));
            let same = |thing: &str, called: &str| thing == busy.id && (!thing.is_empty() || called == name);
            let mine = |asked: &&mut Asked| {
                asked.who == who
                    && asked.failed.is_none()
                    && (asked.id == busy.wish || asked.sort == *sort && same(&asked.thing, &asked.name))
            };
            if let Some(asked) = self.asked.iter_mut().find(mine) {
                (asked.note, asked.heard) = (note, Instant::now());
                continue;
            }
            let known = old.iter().position(|work| work.sort == *sort && work.wish == wish && same(&work.thing, &work.name));
            let mut work = match known {
                Some(at) => old.swap_remove(at),
                None => {
                    let since = Instant::now().checked_sub(Duration::from_secs(busy.secs.into())).unwrap_or(Instant::MIN);
                    Work { id: self.number(), sort: *sort, thing: busy.id.clone(), name, wish, since, note: String::new() }
                }
            };
            work.note = note;
            works.push(work);
        }
        self.desks[at].works = works;
    }

    fn named(&self, computer: &str) -> Option<[u8; 8]> {
        self.desks.iter().find(|desk| desk.name == computer).map(|desk| desk.who)
    }
}

/// False when that computer is not there anymore.
pub fn wish(sort: Sort, computer: &str, id: &str, wish: Wish) -> bool {
    with(|all| {
        let Some(who) = all.named(computer).filter(|_| !id.is_empty()) else {
            return false;
        };
        let things = all.desks.iter().filter(|desk| desk.who == who).flat_map(|desk| &desk.things);
        let name = things.clone().find(|thing| thing.sort == sort && thing.id == id).map(|thing| thing.name.clone());
        let mut what = json!({ "do": verb(wish) });
        what[noun(sort)] = id.into();
        all.ask(who, sort, id, &name.unwrap_or_default(), wish, what);
        true
    })
}

/// Opens the page about the tailnet on a computer. Gives which one, or none
/// when there is no computer.
pub fn help() -> Option<String> {
    with(|all| {
        let desk = all.desks.iter().filter(|desk| desk.all).max_by_key(|desk| desk.heard)?;
        let (who, name) = (desk.who, desk.name.clone());
        all.asked.retain(|asked| asked.who != who || asked.what["do"] != "tailnet");
        all.ask(who, Sort::Server, "", "", Wish::Check, json!({ "do": "tailnet" }));
        Some(name)
    })
}

pub fn close_all() {
    with(|all| {
        let open: Vec<_> = all
            .desks
            .iter()
            .flat_map(|desk| {
                let open = desk.things.iter().filter(|thing| thing.sort == Sort::Vault && thing.state == State::On);
                open.map(|vault| (desk.who, vault.id.clone(), vault.name.clone()))
            })
            .collect();
        for (who, id, name) in open {
            all.ask(who, Sort::Vault, &id, &name, Wish::Close, json!({ "do": "close", "vault": id }));
        }
    });
}

pub fn make(spot: &Spot, name: &str, megabytes: u32) -> bool {
    with(|all| {
        let Some(who) = all.named(&spot.computer) else {
            return false;
        };
        let mut what = json!({ "do": "create", "name": name, "size": megabytes });
        if !spot.server.is_empty() {
            what["server"] = spot.server.as_str().into();
        }
        all.ask(who, Sort::Vault, "", name, Wish::Make, what);
        true
    })
}

/// What a computer calls itself.
pub fn name(who: [u8; 8]) -> Option<String> {
    with(|all| all.desks.iter().find(|desk| desk.who == who).map(|desk| desk.name.clone()))
}

/// The vault of the board is locked: what computers have is not to be seen.
pub fn forget() {
    with(|all| {
        all.desks.clear();
        all.asked.clear();
        all.ended = None;
    });
}
