//! The vaults, machines and servers of the computers that use this board. A
//! computer tells what it has and asks what to do with it; only then the board
//! can answer, so what somebody wants on the screen waits here until it does.

use alloc::{string::{String, ToString}, vec::Vec};
use core::cell::RefCell;

use embassy_sync::blocking_mutex::{Mutex, raw::CriticalSectionRawMutex};
use embassy_time::{Duration, Instant};
use espcrypt_touch::board::{Remote, Reply, Sort, State, Wish};
use serde::Deserialize;
use serde_json::{Value, json};

/// A computer that said nothing for this long is gone, and with it what it
/// had to do.
const GONE: Duration = Duration::from_secs(45);
/// It says that it is done, also when it did not work. This is for one that
/// forgot what it was asked.
const PATIENCE: Duration = Duration::from_secs(10 * 60);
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
    heard: Instant,
}

struct Asked {
    id: u32,
    who: [u8; 8],
    sort: Sort,
    /// Empty for a vault that has to be made.
    thing: String,
    wish: Wish,
    what: Value,
    since: Instant,
    failed: Option<(Instant, String)>,
}

struct Desks {
    desks: Vec<Desk>,
    asked: Vec<Asked>,
    last: u32,
    looked: Option<Instant>,
}

static DESKS: Mutex<CriticalSectionRawMutex, RefCell<Desks>> =
    Mutex::new(RefCell::new(Desks { desks: Vec::new(), asked: Vec::new(), last: 0, looked: None }));

fn with<R>(change: impl FnOnce(&mut Desks) -> R) -> R {
    DESKS.lock(|desks| {
        let mut desks = desks.borrow_mut();
        let Desks { desks: all, asked, .. } = &mut *desks;
        all.retain(|desk| desk.heard.elapsed() < GONE);
        asked.retain(|asked| {
            all.iter().any(|desk| desk.who == asked.who)
                && match &asked.failed {
                    Some((at, _)) => at.elapsed() < REGRET,
                    None => asked.since.elapsed() < PATIENCE,
                }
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
        _ => return None,
    })
}

fn verb(wish: Wish) -> &'static str {
    match wish {
        Wish::Open => "open",
        Wish::Close => "close",
        Wish::Delete => "delete",
        Wish::Check => "check",
    }
}

fn noun(sort: Sort) -> &'static str {
    match sort {
        Sort::Vault => "vault",
        Sort::Machine => "machine",
        Sort::Server => "server",
    }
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
            let mine = |asked: &Asked| asked.id == done.id && asked.who == who;
            if done.ok {
                desks.asked.retain(|asked| !mine(asked));
            } else if let Some(asked) = desks.asked.iter_mut().find(|asked| mine(asked)) {
                asked.failed = Some((Instant::now(), short(&done.why, 200)));
            }
        }
        let known = desks.desks.iter_mut().find(|desk| desk.who == who && desk.name == name);
        let mut lacks = false;
        match known {
            Some(desk) if same => desk.heard = Instant::now(),
            _ if same => lacks = true,
            _ => {
                // Also when it was here another way, such as without the cable.
                desks.desks.retain(|desk| desk.who != who && desk.name != name);
                if desks.desks.len() < COMPUTERS {
                    desks.desks.push(Desk { who, name, make: told.make, all, things, heard: Instant::now() });
                }
            }
        }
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
        let soon = lacks || !actions.is_empty() || desks.looked.is_some_and(|at| at.elapsed() < LOOKING);
        let mut answer = json!({ "actions": actions, "again": if soon { 1 } else { 4 }, "v": 2 });
        if lacks {
            answer["all"] = true.into();
        }
        answer
    })
}

/// For the pages: all of one sort, and who can make a vault.
pub fn look(sort: Sort) -> Reply {
    with(|all| {
        all.looked = Some(Instant::now());
        let mut rows = Vec::new();
        for desk in &all.desks {
            for thing in desk.things.iter().filter(|thing| thing.sort == sort) {
                let asked =
                    all.asked.iter().find(|asked| asked.who == desk.who && asked.sort == sort && asked.thing == thing.id);
                rows.push(Remote {
                    sort,
                    computer: desk.name.clone(),
                    id: thing.id.clone(),
                    name: thing.name.clone(),
                    at: thing.at.clone(),
                    state: thing.state,
                    busy: asked.filter(|asked| asked.failed.is_none()).map(|asked| asked.wish).or(thing.busy),
                    why: asked.and_then(|asked| asked.failed.as_ref()).map(|failed| failed.1.clone()).unwrap_or_default(),
                });
            }
            // A vault that is being made.
            for asked in all.asked.iter().filter(|asked| asked.who == desk.who && asked.sort == sort && asked.thing.is_empty()) {
                rows.push(Remote {
                    sort,
                    computer: desk.name.clone(),
                    id: String::new(),
                    name: asked.what["name"].as_str().unwrap_or("").into(),
                    at: String::new(),
                    state: State::Off,
                    busy: Some(asked.wish).filter(|_| asked.failed.is_none()),
                    why: asked.failed.as_ref().map(|failed| failed.1.clone()).unwrap_or_default(),
                });
            }
        }
        rows.sort_by_cached_key(|row| (row.name.to_lowercase(), row.computer.clone()));
        let able = all.desks.iter().filter(|desk| desk.make).map(|desk| desk.name.clone()).collect();
        let heard = all.desks.iter().any(|desk| desk.all || sort == Sort::Vault);
        Reply::Remotes { rows, able, heard }
    })
}

impl Desks {
    fn ask(&mut self, who: [u8; 8], sort: Sort, thing: &str, wish: Wish, what: Value) {
        self.asked.retain(|asked| asked.who != who || asked.sort != sort || asked.thing != thing || thing.is_empty());
        self.last = self.last.wrapping_add(1).max(1);
        let (id, thing) = (self.last, thing.to_string());
        self.asked.push(Asked { id, who, sort, thing, wish, what, since: Instant::now(), failed: None });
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
        let mut what = json!({ "do": verb(wish) });
        what[noun(sort)] = id.into();
        all.ask(who, sort, id, wish, what);
        true
    })
}

pub fn close_all() {
    with(|all| {
        let open: Vec<_> = all
            .desks
            .iter()
            .flat_map(|desk| {
                let open = desk.things.iter().filter(|thing| thing.sort == Sort::Vault && thing.state == State::On);
                open.map(|vault| (desk.who, vault.id.clone()))
            })
            .collect();
        for (who, id) in open {
            all.ask(who, Sort::Vault, &id, Wish::Close, json!({ "do": "close", "vault": id }));
        }
    });
}

pub fn make(computer: &str, name: &str, megabytes: u32) -> bool {
    with(|all| {
        let Some(who) = all.named(computer) else {
            return false;
        };
        let what = json!({ "do": "create", "name": name, "size": megabytes });
        all.ask(who, Sort::Vault, "", Wish::Open, what);
        true
    })
}

/// The vault of the board is locked: what computers have is not to be seen.
pub fn forget() {
    with(|all| {
        all.desks.clear();
        all.asked.clear();
    });
}
