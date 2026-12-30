//! Computers and servers that are not on this network. The board signs in with
//! SSH to one server of its owner, which is on their Tailscale network, and
//! reaches the others through it: see the crate `tunnel`. Off until somebody
//! sets it up, and then it takes no memory.

use alloc::{boxed::Box, format, string::String, vec::Vec};
use core::cell::RefCell;

use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::SigningKey;
use embassy_futures::select::{Either, Either3, select, select3};
use embassy_net::{IpEndpoint, Ipv4Address, Stack, tcp::TcpSocket};
use embassy_sync::{
    blocking_mutex::{Mutex, raw::CriticalSectionRawMutex},
    signal::Signal,
};
use embassy_time::{Duration, Instant, Timer, with_timeout};
use embedded_io_async::Write;
use espcrypt_touch::board::{Reach, Tailnet, There, Way};
use espcrypt_tunnel::{self as tunnel, Fail, Peer};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroize;

use crate::commands::SharedDeviceCommands;

type Shared = SharedDeviceCommands<crate::layout::Board>;

const PEERS: usize = 16;
const PLACES: usize = 3;
const NAME: usize = 40;
const ADDRESS: usize = 80;
/// Somebody looks at the page of the board, or of the app.
const LOOKED: Duration = Duration::from_secs(8);
const CONNECT: Duration = Duration::from_secs(6);
/// With less memory than this left there is none for a tunnel.
const ENOUGH: usize = 24 * 1024;
const RECEIVE: usize = 2560;
const SEND: usize = 2048;

/// What is kept, sealed as the password of the Wi-Fi is.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Plan {
    #[serde(default)]
    on: bool,
    /// Only for this, and it never leaves the board.
    #[serde(default)]
    key: String,
    door: Option<Door>,
    #[serde(default)]
    peers: Vec<Far>,
}

/// The server that the board signs in to: its key, and where it can be.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
struct Door {
    name: String,
    user: String,
    host: String,
    at: Vec<String>,
}

/// Name, address, port and whether its app can use this board.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
struct Far(String, String, u16, bool);

/// What a computer wants to change; the rest stays.
#[derive(Default, Deserialize)]
#[serde(default)]
pub struct Change {
    on: Option<bool>,
    door: Option<Door>,
    peers: Option<Vec<Far>>,
}

impl Change {
    pub fn switch(on: bool) -> Self {
        Self { on: Some(on), ..Self::default() }
    }
}

impl Drop for Plan {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

struct Now {
    plan: Option<Plan>,
    way: Way,
    /// Of every machine: how far it is, and whether it uses the board now.
    there: Vec<(There, bool)>,
    looked: Option<Instant>,
}

static NOW: Mutex<CriticalSectionRawMutex, RefCell<Now>> =
    Mutex::new(RefCell::new(Now { plan: None, way: Way::Off, there: Vec::new(), looked: None }));
static CHANGED: Signal<CriticalSectionRawMutex, ()> = Signal::new();

fn with<R>(change: impl FnOnce(&mut Now) -> R) -> R {
    NOW.lock(|now| change(&mut now.borrow_mut()))
}

fn raw(text: &str) -> Option<[u8; 32]> {
    STANDARD.decode(text).ok()?.try_into().ok()
}

impl Plan {
    pub fn read(kept: &[u8]) -> Plan {
        serde_json::from_slice(kept).unwrap_or_default()
    }

    pub fn write(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap_or_default()
    }

    /// Makes the key of this board when it has none.
    pub fn with_key(mut self) -> Plan {
        if raw(&self.key).is_none() {
            let mut seed = [0; 32];
            crate::entropy::random(&mut seed);
            self.key = STANDARD.encode(seed);
            seed.zeroize();
        }
        self
    }

    fn signs(&self) -> Option<SigningKey> {
        let mut seed = raw(&self.key)?;
        let key = SigningKey::from_bytes(&seed);
        seed.zeroize();
        Some(key)
    }

    /// Whether the board would go through another server than before.
    pub fn other_door<'a>(&self, change: &'a Change) -> Option<&'a str> {
        let new = change.door.as_ref()?;
        let same = |old: &Door| old.host == new.host && old.user == new.user;
        (!self.door.as_ref().is_some_and(same)).then_some(new.name.as_str())
    }

    pub fn change(&mut self, change: Change) -> Result<(), &'static str> {
        let fits = |text: &str, most: usize| !text.is_empty() && text.len() <= most && !text.chars().any(char::is_control);
        if let Some(door) = change.door {
            let places = (1..=PLACES).contains(&door.at.len()) && door.at.iter().all(|at| fits(at, ADDRESS) && place(at).is_some());
            if !places || !fits(&door.name, NAME) || !fits(&door.user, NAME) || raw(&door.host).is_none() {
                return Err("these tailnet settings are not right");
            }
            self.door = Some(door);
        }
        if let Some(peers) = change.peers {
            if peers.len() > PEERS || !peers.iter().all(|peer| fits(&peer.0, NAME) && fits(&peer.1, ADDRESS) && peer.2 > 0) {
                return Err("these tailnet settings are not right");
            }
            self.peers = peers;
        }
        if let Some(on) = change.on {
            self.on = on;
        }
        if self.on && self.door.is_none() {
            return Err("these tailnet settings are not right");
        }
        Ok(())
    }

    pub fn is_set(&self) -> bool {
        self.door.is_some()
    }

    fn runs(&self) -> bool {
        self.on && self.door.is_some() && !self.key.is_empty()
    }
}

fn place(at: &str) -> Option<(&str, u16)> {
    let (host, port) = at.rsplit_once(':')?;
    Some((host, port.parse().ok().filter(|port| *port > 0)?)).filter(|(host, _)| !host.is_empty())
}

/// What the board has to do from now on. When this comes in through the tunnel
/// itself, its answer goes out first.
pub fn follow(plan: Plan) {
    with(|now| {
        now.there = plan.peers.iter().map(|_| (There::Unknown, false)).collect();
        now.way = if plan.runs() { Way::Calling } else { Way::Off };
        now.plan = Some(plan);
    });
    CHANGED.signal(());
}

/// For the page: from now on all of them are asked how they are.
pub fn look() -> Tailnet {
    with(|now| {
        now.looked = Some(Instant::now());
        let Some(plan) = &now.plan else { return Tailnet::default() };
        let rows = plan.peers.iter().zip(&now.there).map(|(peer, (there, uses))| Reach {
            name: peer.0.clone(),
            computer: peer.3,
            there: *there,
            uses: *uses,
        });
        Tailnet {
            on: plan.on,
            through: plan.door.as_ref().map(|door| door.name.clone()).unwrap_or_default(),
            way: if now.way == Way::Calling && !crate::wifi::connected() { Way::NoWifi } else { now.way },
            rows: rows.collect(),
            helper: String::new(),
        }
    })
}

/// The same for a computer, with the settings and the public key.
pub fn tell(plan: &Plan, looks: bool) -> Value {
    let (way, there) = with(|now| {
        if looks {
            now.looked = Some(Instant::now());
        }
        (now.way, now.there.clone())
    });
    let (state, ms) = match way {
        _ if !plan.on => ("off", 0),
        Way::Open(ms) => ("open", ms),
        Way::Gone => ("gone", 0),
        Way::Other => ("other", 0),
        Way::NoKey => ("key", 0),
        Way::Memory => ("memory", 0),
        _ if !crate::wifi::connected() => ("wifi", 0),
        _ => ("calling", 0),
    };
    let there = there.iter().map(|(there, uses)| match there {
        There::Unknown => json!([null, uses]),
        There::Yes(ms) => json!([ms, uses]),
        There::Forbidden => json!([-2, uses]),
        There::No => json!([-1, uses]),
    });
    json!({
        "on": plan.on,
        "key": plan.signs().map(|key| STANDARD.encode(key.verifying_key().as_bytes())),
        "door": plan.door,
        "peers": plan.peers,
        "state": state,
        "ms": ms,
        "there": there.collect::<Vec<_>>(),
    })
}

struct House {
    shared: &'static Shared,
}

impl tunnel::Board for House {
    fn looks(&self) -> bool {
        with(|now| now.looked.is_some_and(|at| at.elapsed() < LOOKED))
    }

    fn door(&self, there: tunnel::There) {
        if let tunnel::There::Yes(ms) = there {
            with(|now| now.way = Way::Open(ms));
        }
    }

    fn peer(&self, at: usize, there: tunnel::There) {
        let there = match there {
            tunnel::There::Unknown => There::Unknown,
            tunnel::There::Yes(ms) => There::Yes(ms),
            tunnel::There::Forbidden => There::Forbidden,
            tunnel::There::No => There::No,
        };
        with(|now| now.there.get_mut(at).map(|row| row.0 = there));
    }

    fn call(&self, at: usize, on: bool) {
        with(|now| now.there.get_mut(at).map(|row| row.1 = on));
    }

    async fn serve<W: Write>(&self, mut reader: tunnel::Reader<'_, W>, mut writer: tunnel::Writer<'_, W>) {
        Box::pin(crate::remote::serve(self.shared, &mut reader, &mut writer, crate::remote::TAILNET)).await;
    }
}

#[embassy_executor::task]
pub async fn task(stack: Stack<'static>, shared: &'static Shared, name: String, device_id: String) {
    let mut failed = 0;
    loop {
        CHANGED.reset();
        let Some(plan) = with(|now| now.plan.clone().filter(Plan::runs)) else {
            CHANGED.wait().await;
            continue;
        };
        let began = Instant::now();
        let hello = format!("{}\n", json!({ "hs": "board", "v": 1, "id": device_id, "name": name }));
        let fail = Box::pin(tunnel(stack, shared, plan, hello)).await;
        let Some(fail) = fail else {
            failed = 0;
            continue;
        };
        with(|now| {
            now.there.iter_mut().for_each(|row| *row = (There::Unknown, false));
            now.way = match fail {
                Fail::Gone | Fail::Strange => Way::Gone,
                Fail::Other => Way::Other,
                Fail::Key => Way::NoKey,
                Fail::Memory => Way::Memory,
            };
        });
        failed = if began.elapsed() > Duration::from_secs(120) { 0 } else { failed + 1 };
        // Sooner while somebody looks at the page and waits for it.
        let wait = Duration::from_secs(5 << failed.min(5));
        let since = Instant::now();
        while since.elapsed() < wait && !CHANGED.signaled() {
            let looks = with(|now| now.looked.is_some_and(|at| at.elapsed() < LOOKED));
            if looks && since.elapsed() > Duration::from_secs(8) {
                break;
            }
            Timer::after_millis(500).await;
        }
    }
}

/// Until it ends by itself, or None when something else is wanted.
async fn tunnel(stack: Stack<'static>, shared: &'static Shared, plan: Plan, hello: String) -> Option<Fail> {
    if let Either::Second(()) = select(crate::wifi::config_up(stack), CHANGED.wait()).await {
        return None;
    }
    let address = stack.config_v4()?.address.address();
    let door = plan.door.as_ref()?;
    let (Some(key), Some(host)) = (plan.signs(), raw(&door.host)) else {
        return Some(Fail::Key);
    };
    if esp_alloc::HEAP.free() < ENOUGH {
        return Some(Fail::Memory);
    }
    let peers: Vec<Peer> = plan
        .peers
        .iter()
        .map(|Far(name, address, port, computer)| Peer { name: name.clone(), address: address.clone(), port: *port, computer: *computer })
        .collect();
    with(|now| now.way = Way::Calling);
    let mut fail = Fail::Gone;
    let (mut rx, mut tx) = (alloc::vec![0; RECEIVE], alloc::vec![0; SEND]);
    for at in &door.at {
        let Some((name, port)) = place(at) else { continue };
        let Some(ip) = find(stack, name).await else { continue };
        let mut socket = TcpSocket::new(stack, &mut rx, &mut tx);
        socket.set_timeout(Some(net_time::Duration::from_secs(40)));
        let end = {
            let met = with_timeout(CONNECT, socket.connect(IpEndpoint::new(ip.into(), port))).await;
            if !matches!(met, Ok(Ok(()))) {
                continue;
            }
            let (reader, writer) = socket.split();
            let mut random = [0; 48];
            crate::entropy::random(&mut random);
            let writer = crate::wifi::steady(writer);
            let house = House { shared };
            let run = tunnel::run(reader, writer, &door.user, &host, &key, &mut random, &peers, hello.as_bytes(), &house);
            // The answer to what changed goes out first.
            let changed = async {
                CHANGED.wait().await;
                Timer::after_millis(1500).await;
            };
            select3(run, changed, crate::wifi::address_lost(stack, address)).await
        };
        socket.abort();
        let _ = with_timeout(Duration::from_secs(1), socket.flush()).await;
        let was_open = with(|now| matches!(now.way, Way::Open(_)));
        match end {
            Either3::First(why) => fail = why,
            Either3::Second(()) => return None,
            Either3::Third(()) => return Some(Fail::Gone),
        }
        // It was the right one, so the others are not better.
        if was_open || fail == Fail::Key {
            break;
        }
    }
    Some(fail)
}

/// The address of a name, asked of the router.
async fn find(stack: Stack<'static>, name: &str) -> Option<Ipv4Address> {
    if let Ok(ip) = name.parse() {
        return Some(ip);
    }
    let server = *stack.config_v4()?.dns_servers.first()?;
    crate::mdns::ask(stack, IpEndpoint::new(server.into(), 53), name).await
}
