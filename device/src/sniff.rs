//! Listening tools, for a board on a cable or on a charger: what is in the air
//! around it, without joining anything. For Wi-Fi the radio is put in
//! promiscuous mode and hops through the channels; for Bluetooth see
//! crate::scan. What it hears is read in crate::air. Frames that kick a device
//! off a network are counted, so the board warns when somebody attacks a
//! network near it.
//!
//! Nothing is ever sent: this only watches. It is for the owner to see their
//! own network and to notice an attack, not to disturb anyone.

use core::cell::RefCell;

use embassy_sync::blocking_mutex::{Mutex, raw::CriticalSectionRawMutex};
use embassy_time::{Duration, Instant, Timer};
use esp_wifi::wifi::{PromiscuousPkt, Sniffer};
use espcrypt_touch::board::{Band, Problem, Reply};

use crate::air::Air;

struct Table {
    air: Air,
    running: bool,
    /// There was not enough memory for the radio.
    failed: bool,
    /// When the page last asked for the devices: the radio is let go when
    /// nobody looks any more, whichever way the page closed.
    watched: Option<Instant>,
}

static TABLE: Mutex<CriticalSectionRawMutex, RefCell<Table>> =
    Mutex::new(RefCell::new(Table { air: Air::new(), running: false, failed: false, watched: None }));

fn with<R>(f: impl FnOnce(&mut Table) -> R) -> R {
    TABLE.lock(|t| f(&mut t.borrow_mut()))
}

/// For the times in the list, in milliseconds.
fn now() -> u32 {
    Instant::now().as_millis() as u32
}

fn heard(pkt: PromiscuousPkt<'_>) {
    let rssi = pkt.rx_cntl.rssi.clamp(-110, 0) as i8;
    // The last four bytes only tell whether the rest came over well.
    let Some((body, _)) = pkt.data.split_last_chunk::<4>() else { return };
    with(|t| {
        // Bluetooth may have been chosen just now.
        if t.running && t.air.band != Band::Bluetooth {
            t.air.frame(now(), pkt.rx_cntl.channel as u8, rssi, body);
        }
    });
}

pub fn advert(packet: &[u8]) {
    with(|t| t.air.advert(now(), packet));
}

/// Begins listening, changes what for, or keeps on with it; `look` is the
/// device that somebody looks at. Gives what was heard so far.
pub fn listen(band: Band, look: [u8; 6]) -> Reply {
    let listening = !crate::wifi::active() && !crate::ble::active();
    with(|t| {
        if core::mem::take(&mut t.failed) || (!t.running || t.air.band != band) && !t.air.start(band) {
            t.running = false;
            return Reply::Failed(Problem::Memory);
        }
        (t.running, t.watched, t.air.look) = (true, Some(Instant::now()), look);
        match t.air.rows(now()) {
            Some(devices) => Reply::Heard { band, devices, attacks: t.air.attacks, busy: t.air.busy, listening },
            None => Reply::Failed(Problem::Memory),
        }
    })
}

pub fn end() {
    with(|t| (t.running, t.air) = (false, Air::new()));
}

/// The radio could not start.
pub fn fail() {
    end();
    with(|t| t.failed = true);
}

const ALONE: Duration = Duration::from_secs(3);

/// Whether somebody looks at the page, and with which radio: true for
/// Bluetooth. What was heard is forgotten when nobody does.
pub fn wanted() -> Option<bool> {
    let radio = with(|t| {
        let watched = t.running && t.watched.is_some_and(|at| at.elapsed() < ALONE);
        watched.then_some(t.air.band == Band::Bluetooth)
    });
    if radio.is_none() {
        end();
    }
    radio
}

/// Runs the sniffer: promiscuous mode on, and the channel hops on so every
/// part of the band is heard. Every other time it goes back to the channel of
/// what somebody looks at. Returns when listening is turned off.
pub async fn run(sniffer: &mut Sniffer) {
    sniffer.set_receive_cb(heard);
    if sniffer.set_promiscuous_mode(true).is_err() {
        return;
    }
    let (mut next, mut back) = (1, false);
    while wanted() == Some(false) {
        back = !back;
        let near = with(|t| t.air.near()).filter(|near| back && (1..=13).contains(near));
        let channel = near.unwrap_or(next);
        if near.is_none() {
            next = next % 13 + 1;
        }
        // Safe: only the sniffer uses the radio now.
        let _ = unsafe { esp_wifi_sys::include::esp_wifi_set_channel(channel, 0) };
        Timer::after(Duration::from_millis(250)).await;
        with(|t| t.air.leave(channel));
    }
    let _ = sniffer.set_promiscuous_mode(false);
}
