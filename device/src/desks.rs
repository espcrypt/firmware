//! The vaults on the computers that use this board. A computer tells which it
//! has and asks what to do with them; only then the board can answer, so what
//! somebody wants on the screen waits here until it does.

use alloc::{string::{String, ToString}, vec::Vec};
use core::cell::RefCell;

use embassy_sync::blocking_mutex::{Mutex, raw::CriticalSectionRawMutex};
use embassy_time::{Duration, Instant};
use espcrypt_touch::board::{Vault, VaultState};
use serde_json::{Value, json};

/// A computer that said nothing for this long is gone.
const GONE: Duration = Duration::from_secs(45);
/// So much time it gets for what was asked; opening a vault can mean that
/// somebody has to type its password there.
const PATIENCE: Duration = Duration::from_secs(90);
/// How long the screen says that it did not work.
const REGRET: Duration = Duration::from_secs(8);
/// Somebody looks at the vaults: the computers ask often then.
const LOOKING: Duration = Duration::from_secs(5);
const COMPUTERS: usize = 9;
const VAULTS: usize = 40;

struct Desk {
    who: [u8; 8],
    name: String,
    /// It can make a vault.
    make: bool,
    /// Id, name, and whether it is open.
    vaults: Vec<(String, String, bool)>,
    heard: Instant,
}

struct Wish {
    id: u32,
    who: [u8; 8],
    /// Of a vault that is there already.
    vault: String,
    what: Value,
    since: Instant,
    /// It did not work.
    failed: Option<Instant>,
}

struct Desks {
    desks: Vec<Desk>,
    wishes: Vec<Wish>,
    last: u32,
    looked: Option<Instant>,
}

static DESKS: Mutex<CriticalSectionRawMutex, RefCell<Desks>> =
    Mutex::new(RefCell::new(Desks { desks: Vec::new(), wishes: Vec::new(), last: 0, looked: None }));

fn with<R>(change: impl FnOnce(&mut Desks) -> R) -> R {
    DESKS.lock(|desks| {
        let mut desks = desks.borrow_mut();
        desks.desks.retain(|desk| desk.heard.elapsed() < GONE);
        desks.wishes.retain(|wish| match wish.failed {
            Some(at) => at.elapsed() < REGRET,
            None => wish.since.elapsed() < PATIENCE,
        });
        change(&mut desks)
    })
}

fn text(value: &Value, name: &str, most: usize) -> String {
    let text = value.get(name).and_then(Value::as_str).unwrap_or("");
    text.chars().take(most).collect()
}

/// What a computer says about its vaults, with what it did; the answer is
/// what it has to do now, and after how many seconds it should ask again.
pub fn report(who: [u8; 8], paired_as: Option<String>, told: &Value) -> Value {
    with(|all| {
        for done in told.get("done").and_then(Value::as_array).into_iter().flatten() {
            let id = done.get("id").and_then(Value::as_u64).unwrap_or(0) as u32;
            let worked = done.get("ok").and_then(Value::as_bool) == Some(true);
            let mine = |wish: &Wish| wish.id == id && wish.who == who;
            if worked {
                all.wishes.retain(|wish| !mine(wish));
            } else if let Some(wish) = all.wishes.iter_mut().find(|wish| mine(wish)) {
                wish.failed = Some(Instant::now());
            }
        }
        let vaults = told.get("vaults").and_then(Value::as_array).into_iter().flatten().take(VAULTS);
        let vaults = vaults
            .map(|vault| (text(vault, "id", 64), text(vault, "name", 48), vault.get("open").and_then(Value::as_bool) == Some(true)))
            .collect();
        let named = text(told, "computer", 32);
        let name = if named.is_empty() { paired_as.unwrap_or_else(|| "?".into()) } else { named };
        let make = told.get("make").and_then(Value::as_bool) == Some(true);
        all.desks.retain(|desk| desk.who != who);
        if all.desks.len() < COMPUTERS {
            all.desks.push(Desk { who, name, make, vaults, heard: Instant::now() });
        }
        let actions: Vec<Value> = all
            .wishes
            .iter()
            .filter(|wish| wish.who == who && wish.failed.is_none())
            .map(|wish| {
                let mut what = wish.what.clone();
                what["id"] = wish.id.into();
                what
            })
            .collect();
        let soon = !actions.is_empty() || all.looked.is_some_and(|at| at.elapsed() < LOOKING);
        json!({ "actions": actions, "again": if soon { 1 } else { 4 } })
    })
}

/// For the page with the vaults: all of them, and who can make one.
pub fn vaults() -> (Vec<Vault>, Vec<String>) {
    with(|all| {
        all.looked = Some(Instant::now());
        let mut rows = Vec::new();
        for desk in &all.desks {
            for (id, name, open) in &desk.vaults {
                let wish = all.wishes.iter().find(|wish| wish.who == desk.who && wish.vault == *id);
                let state = match wish {
                    Some(wish) if wish.failed.is_some() => VaultState::Failed,
                    Some(_) => VaultState::Busy,
                    None if *open => VaultState::Open,
                    None => VaultState::Closed,
                };
                rows.push(Vault { computer: desk.name.clone(), id: id.clone(), name: name.clone(), state });
            }
        }
        rows.sort_by(|a, b| (&a.computer, &a.name).cmp(&(&b.computer, &b.name)));
        let able = all.desks.iter().filter(|desk| desk.make).map(|desk| desk.name.clone()).collect();
        (rows, able)
    })
}

impl Desks {
    fn wish(&mut self, who: [u8; 8], vault: &str, what: Value) {
        self.wishes.retain(|wish| wish.who != who || vault.is_empty() || wish.vault != vault);
        self.last = self.last.wrapping_add(1).max(1);
        let (id, vault) = (self.last, vault.to_string());
        self.wishes.push(Wish { id, who, vault, what, since: Instant::now(), failed: None });
    }

    fn named(&self, computer: &str) -> Option<[u8; 8]> {
        self.desks.iter().find(|desk| desk.name == computer).map(|desk| desk.who)
    }
}

/// False when that computer is not there anymore.
pub fn set_open(computer: &str, id: &str, open: bool) -> bool {
    with(|all| {
        let Some(who) = all.named(computer) else {
            return false;
        };
        all.wish(who, id, json!({ "do": if open { "open" } else { "close" }, "vault": id }));
        true
    })
}

pub fn close_all() {
    with(|all| {
        let open: Vec<_> = all
            .desks
            .iter()
            .flat_map(|desk| desk.vaults.iter().filter(|vault| vault.2).map(|vault| (desk.who, vault.0.clone())))
            .collect();
        for (who, id) in open {
            all.wish(who, &id, json!({ "do": "close", "vault": id }));
        }
    });
}

pub fn make(computer: &str, name: &str, megabytes: u32) -> bool {
    with(|all| {
        let Some(who) = all.named(computer) else {
            return false;
        };
        all.wish(who, "", json!({ "do": "create", "name": name, "size": megabytes }));
        true
    })
}

/// The vault of the board is locked: what computers have is not to be seen.
pub fn forget() {
    with(|all| {
        all.desks.clear();
        all.wishes.clear();
    });
}
