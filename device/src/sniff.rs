//! Listening tools, for a board on a cable or on a charger: what is in the air
//! around it, without joining anything. For Wi-Fi the radio is put in
//! promiscuous mode and hops through the channels; for Bluetooth see
//! crate::scan. What it hears is read in crate::air. Frames that kick a device
//! off a network are counted, so the board warns when somebody attacks a
//! network near it. The signal scan also measures the noise of a channel and
//! how busy it is.
//!
//! Nothing is ever sent: this only watches. It is for the owner to see their
//! own network and to notice an attack, not to disturb anyone.

use core::cell::RefCell;

use embassy_sync::blocking_mutex::{Mutex, raw::CriticalSectionRawMutex};
use embassy_time::{Duration, Instant, Timer};
use esp_wifi::wifi::{PromiscuousPkt, Sniffer};
use esp_wifi_sys::include::*;
use espcrypt_touch::board::{Band, Focus, Problem, Reply, Watch};

use crate::{air::Air, airtime::Sign};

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
    let how = &pkt.rx_cntl;
    let sign = Sign {
        time: how.timestamp,
        channel: how.channel as u8,
        // The driver gives these 8 bits without what makes them negative.
        rssi: (how.rssi as i8).clamp(-110, 0),
        long: how.sig_len as u16,
        rate: how.rate as u8,
        mcs: (how.sig_mode > 0).then_some(how.mcs as u8),
        wide: how.cwb > 0,
        short: how.sgi > 0,
        bundled: how.aggregation > 0,
    };
    // Of one that this radio cannot read only the fact counts that it went by.
    // The driver too only reads those with one of these two states. The last
    // four bytes only tell whether the rest came over well.
    let whole = pkt.frame_type != wifi_promiscuous_pkt_type_t_WIFI_PKT_MISC && matches!(how.rx_state, 0 | 245);
    let body = pkt.data.split_last_chunk::<4>().filter(|_| whole).map_or(&[][..], |(body, _)| body);
    with(|t| {
        // Bluetooth may have been chosen just now.
        if t.running && t.air.band != Band::Bluetooth {
            t.air.frame(now(), &sign, body);
        }
    });
}

pub fn advert(packet: &[u8]) {
    with(|t| t.air.advert(now(), packet));
}

/// Begins listening, changes what for, or keeps on with it, and gives what
/// was heard so far.
fn keep(band: Band, watch: Option<Watch>, look: [u8; 6], part: Option<Focus>, tell: impl FnOnce(&mut Air, bool) -> Option<Reply>) -> Reply {
    let listening = !crate::wifi::active() && !crate::ble::active();
    with(|t| {
        if core::mem::take(&mut t.failed) || (!t.running || t.air.band != band) && !t.air.start(band) {
            t.running = false;
            return Reply::Failed(Problem::Memory);
        }
        (t.running, t.watched) = (true, Some(Instant::now()));
        t.air.look_at(watch, look);
        t.air.look_into(now(), part);
        tell(&mut t.air, listening).unwrap_or(Reply::Failed(Problem::Memory))
    })
}

/// `look` is the device that somebody looks at.
pub fn listen(band: Band, look: [u8; 6]) -> Reply {
    keep(band, None, look, None, |air, listening| Some(Reply::Heard { band, devices: air.rows(now())?, attacks: air.attacks, listening }))
}

/// For the signal scan.
pub fn scan(watch: Watch) -> Reply {
    let look = match watch {
        Watch::Point(mac) | Watch::Compare(mac) => mac,
        Watch::All | Watch::One(_) => [0; 6],
    };
    keep(Band::Wifi, Some(watch), look, None, |air, listening| Some(Reply::Signal(air.signal(now(), listening)?)))
}

/// For the spectrogram.
pub fn spectrum(band: Band, part: Focus) -> Reply {
    let (watch, look) = match part {
        Focus::All => (Watch::All, [0; 6]),
        Focus::Channel(channel) => (Watch::One(channel), [0; 6]),
        Focus::Device(mac) => (Watch::All, mac),
    };
    keep(band, Some(watch), look, Some(part), |air, listening| Some(Reply::Slice(air.slice(now(), listening)?)))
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

/// The radio is on a channel for so long at a time. A network says ten times a
/// second that it is there, and all channels take two and a half seconds.
const STAY: Duration = Duration::from_millis(190);
/// For the spectrogram of all channels, which goes round in a second.
const GLANCE: Duration = Duration::from_millis(70);

unsafe extern "C" {
    /// In the driver, which does this itself while it is on a network: takes
    /// what the radio measured between the frames since the last time, and
    /// begins again. The first number is not used, and with 0 for the second
    /// the radio goes on as it was.
    fn noise_check_loop(_: i32, set: i32);
    /// What that found, in quarters of a dB.
    static phy_meas_noise_floor: i16;
}

/// How strong the noise is on this channel since the last time that this was
/// asked, in quarters of a dB.
fn noise() -> i16 {
    // Safe: only this uses them now, and the driver cannot come in between.
    critical_section::with(|_| unsafe {
        noise_check_loop(0, 0);
        (&raw const phy_meas_noise_floor).read_volatile()
    })
}

/// Runs the sniffer: promiscuous mode on, and the channel hops on so every
/// part of the band is heard, or stays where somebody looks. Returns when
/// listening is turned off.
pub async fn run(sniffer: &mut Sniffer) {
    // Also what this radio cannot read, for how busy it is. An answer that a
    // frame came over is always in the time that the frame took for it.
    let all = wifi_promiscuous_filter_t {
        filter_mask: WIFI_PROMIS_FILTER_MASK_MGMT | WIFI_PROMIS_FILTER_MASK_CTRL | WIFI_PROMIS_FILTER_MASK_DATA | WIFI_PROMIS_FILTER_MASK_MISC,
    };
    let control = wifi_promiscuous_filter_t { filter_mask: WIFI_PROMIS_CTRL_FILTER_MASK_ALL & !WIFI_PROMIS_CTRL_FILTER_MASK_ACK };
    // Safe: the driver only reads them. Without this it is less precise.
    let _ = unsafe { (esp_wifi_set_promiscuous_filter(&all), esp_wifi_set_promiscuous_ctrl_filter(&control)) };
    sniffer.set_receive_cb(heard);
    if sniffer.set_promiscuous_mode(true).is_err() {
        return;
    }
    let mut last = None;
    // Not a measurement as long as it is the same everywhere.
    let (mut before, mut measures) = (None, false);
    while wanted() == Some(false) {
        let mut channel = with(|t| t.air.next(now()));
        if last != Some(channel) {
            // Safe: only the sniffer uses the radio now.
            let there = unsafe { esp_wifi_set_channel(channel, 0) } == 0;
            last = Some(channel).filter(|_| there);
            // Nothing counts for a channel where the radio did not come.
            channel = last.unwrap_or(0);
            noise();
        }
        let came = Instant::now();
        with(|t| t.air.come(channel));
        Timer::after(if with(|t| t.air.sweeps()) { GLANCE } else { STAY }).await;
        let noise = noise();
        measures |= before.replace(noise).is_some_and(|before| before != noise);
        let noise = i8::try_from((noise + 2) >> 2).ok().filter(|noise| measures && (-110..=-40).contains(noise));
        with(|t| t.air.leave(now(), came.elapsed().as_micros() as u32, noise));
    }
    let _ = sniffer.set_promiscuous_mode(false);
}
