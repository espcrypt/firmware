//! Puts the pages of `espcrypt_touch` on the screen and does their work. The
//! screen never waits for the vault: it goes on while a command runs, and
//! shows the question that the command asks.

use alloc::vec::Vec;
use core::{
    cell::RefCell,
    sync::atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering},
};

use embassy_futures::select::{Either, Either3, select, select3};
use embassy_sync::{
    blocking_mutex::{Mutex, raw::CriticalSectionRawMutex},
    channel::Channel,
    signal::Signal,
};
use embassy_time::{Duration, Instant, Ticker, Timer, with_timeout};
use esp_hal::{
    Blocking,
    analog::adc::{Adc, AdcConfig, AdcPin, Attenuation},
    efuse::{ADC_VREF, Efuse},
    gpio::{Input, InputConfig, Level, Output, OutputConfig, Pull},
    peripherals as chip,
    rtc_cntl::Rtc,
};
use espcrypt_touch::{
    Ui,
    board::{Answer, Battery, Board, Going, Job, Lock, Radio, Reply, Settings, Status, Step, Why, panel},
    gauge::Gauge,
};

use crate::{
    card::BANDS,
    commands::{SharedDeviceCommands, lock_shared},
    panel::{Early, Light, Parts, STEP, Screen, Touch, sleep_until_pressed, sleep_until_touched},
};

type Shared = SharedDeviceCommands<crate::layout::Board>;

static JOBS: Channel<CriticalSectionRawMutex, Job, 1> = Channel::new();
static REPLIES: Channel<CriticalSectionRawMutex, Reply, 1> = Channel::new();
static SAVE: Signal<CriticalSectionRawMutex, Vec<u8>> = Signal::new();
static TURN_OFF: Signal<CriticalSectionRawMutex, ()> = Signal::new();
/// Everything is saved and the vault is locked.
static READY: Signal<CriticalSectionRawMutex, ()> = Signal::new();

static LOCK: AtomicU8 = AtomicU8::new(Lock::Closed as u8);
/// Since the last time that it was open.
static WHY: Mutex<CriticalSectionRawMutex, RefCell<Why>> = Mutex::new(RefCell::new(Why::On));
static NETWORK: AtomicBool = AtomicBool::new(false);
/// In seconds since the start, and 0 for never.
static TALKED: AtomicU32 = AtomicU32::new(0);
static WORKED: AtomicU32 = AtomicU32::new(0);
static BATTERY: AtomicU32 = AtomicU32::new(0);
/// A computer sent a command over the cable since the last look.
static CABLE: AtomicBool = AtomicBool::new(false);
static WAIT_UNTIL: AtomicU32 = AtomicU32::new(0);
/// Somebody looks at the screen.
static LIT: AtomicBool = AtomicBool::new(false);
static HURRY: AtomicBool = AtomicBool::new(false);
static GOING: AtomicU8 = AtomicU8::new(Going::No as u8);
/// How far a long copy is, and one more than that; 0 is nothing.
static COPIED: AtomicU8 = AtomicU8::new(0);
/// The same for new firmware that a computer sends, and when the last of it came.
static UPDATE: AtomicU8 = AtomicU8::new(0);
static UPDATE_AT: AtomicU32 = AtomicU32::new(0);
/// Somebody who used the vault less than so many seconds ago uses it now.
const USES: u32 = 2;
/// A new page waits this long for what is on it, and is drawn without it after.
const FILLS: Duration = Duration::from_millis(60);

/// How long something took the last time and at most, in milliseconds.
struct Took(AtomicU32, AtomicU32);

impl Took {
    fn add(&self, since: Instant) {
        let time = since.elapsed().as_millis() as u32;
        self.0.store(time, Ordering::Relaxed);
        self.1.fetch_max(time, Ordering::Relaxed);
    }

    fn told(&self) -> [u32; 2] {
        [self.0.load(Ordering::Relaxed), self.1.load(Ordering::Relaxed)]
    }
}

static PICTURE: Took = Took(AtomicU32::new(0), AtomicU32::new(0));
static WORK: Took = Took(AtomicU32::new(0), AtomicU32::new(0));

/// For somebody who looks why the screen is slow: a picture, and work for it.
pub fn times() -> [[u32; 2]; 2] {
    [PICTURE.told(), WORK.told()]
}

/// A computer that is quiet for this many seconds is not sending any more.
const SENDS: u32 = 20;
/// How many passphrases the work makes a key of, for the progress of it.
static KEYS: AtomicU32 = AtomicU32::new(1);
static WIPES: AtomicBool = AtomicBool::new(false);

fn seconds() -> u32 {
    Instant::now().as_secs() as u32
}

fn lately(moment: &AtomicU32, span: u32) -> bool {
    let moment = moment.load(Ordering::Relaxed);
    moment > 0 && seconds().saturating_sub(moment) < span
}

/// Whether there is a wipe code.
pub fn set_wipes(on: bool) {
    WIPES.store(on, Ordering::Relaxed);
}

pub fn set_lock(lock: Lock) {
    let before = LOCK.swap(lock as u8, Ordering::Relaxed);
    if before == Lock::Open as u8 && lock != Lock::Open {
        crate::desks::forget();
    }
}

pub fn is_open() -> bool {
    LOCK.load(Ordering::Relaxed) == Lock::Open as u8
}

pub fn set_why(why: Why) {
    WHY.lock(|kept| kept.replace(why));
}

pub fn why() -> Why {
    WHY.lock(|kept| kept.borrow().clone())
}

pub fn set_network(known: bool) {
    NETWORK.store(known, Ordering::Relaxed);
}

/// A computer sent a command.
pub fn heard() {
    TALKED.store(seconds().max(1), Ordering::Relaxed);
}

/// Somebody there did something with the vault.
pub fn used() {
    WORKED.store(seconds().max(1), Ordering::Relaxed);
}

pub fn in_use() -> bool {
    lately(&WORKED, USES)
}

pub fn on_cable() {
    CABLE.store(true, Ordering::Relaxed);
}

/// The next passphrase is tried after so many seconds.
pub fn waits(wait: u64) {
    WAIT_UNTIL.store(seconds() + wait as u32, Ordering::Relaxed);
}

/// The pages say so before the board restarts.
pub fn leaves(going: Going) {
    if going == Going::Update {
        crate::crash::expect_other_firmware();
    }
    GOING.fetch_max(going as u8, Ordering::Relaxed);
}

pub fn is_lit() -> bool {
    LIT.load(Ordering::Relaxed)
}

pub fn in_a_hurry() -> bool {
    HURRY.load(Ordering::Relaxed)
}

pub fn copied(percent: Option<u8>) {
    COPIED.store(percent.map_or(0, |percent| percent.min(100) + 1), Ordering::Relaxed);
}

pub fn receives(percent: Option<u8>) {
    UPDATE_AT.store(seconds(), Ordering::Relaxed);
    UPDATE.store(percent.map_or(0, |percent| percent.min(100) + 1), Ordering::Relaxed);
}

fn update() -> Option<u8> {
    let sends = seconds().saturating_sub(UPDATE_AT.load(Ordering::Relaxed)) < SENDS;
    UPDATE.load(Ordering::Relaxed).checked_sub(1).filter(|_| sends)
}

/// Before work that makes `keys` keys of a passphrase.
pub fn counts(keys: u32) {
    KEYS.store(keys, Ordering::Relaxed);
    espcrypt_vault_core::ROUNDS.store(0, Ordering::Relaxed);
}

fn progress() -> Option<u8> {
    if let Some(percent) = COPIED.load(Ordering::Relaxed).checked_sub(1) {
        return Some(percent);
    }
    let rounds = espcrypt_vault_core::ROUNDS.load(Ordering::Relaxed);
    let all = KEYS.load(Ordering::Relaxed) * espcrypt_vault_core::PBKDF2_ROUNDS;
    (rounds > 0).then(|| (u64::from(rounds) * 100 / u64::from(all)).min(100) as u8)
}

struct Device {
    battery: Option<Battery>,
    off: bool,
}

impl Board for Device {
    fn status(&self) -> Status {
        let lock = match LOCK.load(Ordering::Relaxed) {
            open if open == Lock::Open as u8 => Lock::Open,
            new if new == Lock::New as u8 => Lock::New,
            _ => Lock::Closed,
        };
        let radio = if crate::ble::active() {
            Radio::Bluetooth
        } else if crate::wifi::active() {
            Radio::Wifi
        } else {
            Radio::Off
        };
        let firmware = crate::firmware::state();
        Status {
            lock,
            why: if lock == Lock::Closed { why() } else { Why::On },
            wipes: WIPES.load(Ordering::Relaxed),
            progress: progress(),
            wait: WAIT_UNTIL.load(Ordering::Relaxed).saturating_sub(seconds()) as u8,
            battery: self.battery,
            radio,
            linked: crate::wifi::connected() || crate::ble::connected(),
            time: crate::usage::now(),
            network: NETWORK.load(Ordering::Relaxed),
            talking: lately(&TALKED, 60),
            working: in_use(),
            question: crate::ask::question(),
            going: match GOING.load(Ordering::Relaxed) {
                going if going == Going::Restart as u8 => Going::Restart,
                going if going == Going::Update as u8 => Going::Update,
                _ => Going::No,
            },
            // One that the board gets itself can wait for the network.
            update: update().or(match firmware.step {
                Step::Installs(part) => Some(part),
                _ => None,
            }),
            doing: if lock == Lock::Open { crate::desks::doing() } else { None },
            firmware,
        }
    }

    fn start(&mut self, job: Job) {
        HURRY.store(false, Ordering::Relaxed);
        // Of a photo before this.
        BANDS.clear();
        // There is never a second one before the reply to the first.
        let _ = JOBS.try_send(job);
    }

    fn hurry(&mut self) {
        HURRY.store(true, Ordering::Relaxed);
    }

    fn reply(&mut self) -> Option<Reply> {
        REPLIES.try_receive().ok()
    }

    fn answer(&mut self, question: u32, answer: Answer) {
        crate::ask::answer(question, answer);
    }

    fn save(&mut self, settings: &Settings) {
        SAVE.signal(settings.to_bytes());
    }

    fn random(&mut self, out: &mut [u8]) {
        crate::entropy::random(out);
    }

    fn turn_off(&mut self) {
        self.off = true;
    }
}

/// Does the work, so that the screen does not have to wait for it.
#[embassy_executor::task]
pub async fn work(shared: &'static Shared) {
    loop {
        match select3(JOBS.receive(), SAVE.wait(), TURN_OFF.wait()).await {
            Either3::First(job) => {
                let since = Instant::now();
                let reply = alloc::boxed::Box::pin(crate::commands::do_job(shared, job)).await;
                WORK.add(since);
                copied(None);
                counts(1);
                REPLIES.send(reply).await;
            }
            Either3::Second(settings) => lock_shared(shared).await.save_screen(&settings),
            Either3::Third(()) => {
                let mut commands = lock_shared(shared).await;
                if let Some(settings) = SAVE.try_take() {
                    commands.save_screen(&settings);
                }
                commands.before_sleep();
                drop(commands);
                crate::card::settle().await;
                READY.signal(());
            }
        }
    }
}

/// The voltage of the battery, through two equal resistors.
struct Meter {
    adc: Adc<'static, chip::ADC1<'static>, Blocking>,
    pin: AdcPin<chip::GPIO34<'static>, chip::ADC1<'static>>,
    /// What the ADC of this chip measures against, in millivolts.
    reference: i32,
    gauge: Gauge,
}

impl Meter {
    fn new(adc: chip::ADC1<'static>, pin: chip::GPIO34<'static>) -> Self {
        let mut config = AdcConfig::new();
        let pin = config.enable_pin(pin, Attenuation::_11dB);
        let steps = Efuse::read_field_le::<u8>(ADC_VREF);
        let by = i32::from(steps & 15) * 7;
        let reference = 1100 + if steps & 16 != 0 { -by } else { by };
        let adc = Adc::new(adc, config);
        // The library forgets this for the first of the two ADCs, which then
        // gives a lower number for a higher voltage.
        chip::SENS::regs().sar_read_ctrl().modify(|_, w| w.sar1_data_inv().set_bit());
        Self { adc, pin, reference, gauge: Gauge::default() }
    }

    /// In tenths of a millivolt. The curve is that of Espressif for this range.
    fn measure(&mut self) -> i32 {
        const TIMES: i32 = 32;
        let mut sum = 0;
        for _ in 0..TIMES {
            sum += loop {
                if let Ok(raw) = self.adc.read_oneshot(&mut self.pin) {
                    break i32::from(raw);
                }
            };
        }
        let slope = i64::from(self.reference * 196_602 / 4096);
        let half = ((slope * i64::from(sum) * 10 / i64::from(TIMES)) >> 16) as i32 + 1420;
        2 * half
    }

    async fn average(&mut self) -> i32 {
        let mut sum = 0;
        for _ in 0..8 {
            sum += self.measure();
            Timer::after_millis(4).await;
        }
        sum / 8
    }

    fn feed(&mut self, light: u8) {
        let voltage = self.measure();
        let radio = crate::ble::active() || crate::wifi::active();
        self.gauge.feed(voltage, light, radio, CABLE.swap(false, Ordering::Relaxed));
        let battery = self.gauge.battery();
        BATTERY.store(
            battery.map_or(0, |b| u32::from(b.millivolts) << 16 | u32::from(b.cable) << 8 | u32::from(b.percent)),
            Ordering::Relaxed,
        );
    }
}

/// For the app: what is left in percent, whether there is power on the cable,
/// and the voltage in millivolts.
pub fn battery() -> Option<(u8, bool, u16)> {
    let kept = BATTERY.load(Ordering::Relaxed);
    (kept > 0).then_some((kept as u8, kept & 0x100 != 0, (kept >> 16) as u16))
}

/// The clock of the chip runs on while it sleeps, but not very evenly: after
/// this many seconds it can be too far off for a code.
const TRUSTED: u64 = 2 * 60 * 60;
const YEAR_2020: u64 = 1_600_000_000;

fn keep_time(clock: &Rtc<'static>) {
    if let Some(now) = crate::usage::now() {
        clock.set_current_time_us(now * 1_000_000);
        chip::LPWR::regs().store0().write(|w| unsafe { w.bits(now as u32) });
    }
}

/// The time of before a restart or a sleep that was not long. This is before the
/// radio starts and gives the clock to keep: making another one takes the power
/// from the radio, which then never comes back.
pub fn recall_time(power: chip::LPWR<'static>) -> Rtc<'static> {
    let clock = Rtc::new(power);
    let kept = u64::from(chip::LPWR::regs().store0().read().bits());
    let now = clock.current_time_us() / 1_000_000;
    if kept > YEAR_2020 && now >= kept && now - kept < TRUSTED {
        crate::usage::guess_time(now);
    }
    clock
}

pub struct Hardware {
    pub clock: Rtc<'static>,
    pub picture: Parts,
    pub ledc: chip::LEDC<'static>,
    pub light: chip::GPIO21<'static>,
    pub touch: (chip::GPIO25<'static>, chip::GPIO32<'static>, chip::GPIO33<'static>, chip::GPIO39<'static>, chip::GPIO36<'static>),
    pub adc: chip::ADC1<'static>,
    pub battery: chip::GPIO34<'static>,
    /// The loudspeaker, and the three colours of the LED: all off when high.
    pub quiet: (chip::GPIO4<'static>, chip::GPIO22<'static>, chip::GPIO16<'static>, chip::GPIO17<'static>),
}

static PRESSED: AtomicBool = AtomicBool::new(false);
static DOWN: AtomicBool = AtomicBool::new(false);

/// The BOOT button. On its own, because drawing a page can take longer than a
/// press. The chip of the cable pulls on the same wire: much shorter while a
/// computer opens it, or for as long as that has it open. Neither is a press.
#[embassy_executor::task]
pub async fn button(pin: chip::GPIO0<'static>) {
    const SHORT: Duration = Duration::from_millis(40);
    const LONG: Duration = Duration::from_secs(2);
    let button = Input::new(pin, InputConfig::default().with_pull(Pull::Up));
    // The press that woke the board is not one to turn it off.
    let mut since = None;
    let mut before = true;
    loop {
        let down = button.is_low();
        DOWN.store(down, Ordering::Relaxed);
        match (down, since) {
            (true, None) if !before => since = Some(Instant::now()),
            (false, Some(at)) => {
                if (SHORT..LONG).contains(&Instant::elapsed(&at)) {
                    PRESSED.store(true, Ordering::Relaxed);
                }
                since = None;
            }
            _ => {}
        }
        before = down;
        Timer::after_millis(10).await;
    }
}

#[embassy_executor::task]
pub async fn task(hardware: Hardware, saved: Option<Settings>) {
    let high = |pin: esp_hal::gpio::AnyPin<'static>| Output::new(pin, Level::High, OutputConfig::default());
    let (sound, red, green, blue) = hardware.quiet;
    let _quiet = [high(sound.into()), high(red.into()), high(green.into()), high(blue.into())];
    let mut meter = Meter::new(hardware.adc, hardware.battery);
    let (clock, out, chosen, answer, down) = hardware.touch;
    let mut touch = Touch::new(clock, out, chosen, answer, down);
    // A finger that woke the board is still there; one that was there when it
    // got power wants the colours and the panel set up again.
    let mut waking = touch.is_down();
    let held = waking && crate::crash::reset_reason() == "ChipPowerOn";
    let mut light = Light::new(hardware.ledc, hardware.light);
    let mut ui = Ui::new(saved, held);
    if held {
        ui.settings.panel |= panel::SLOW;
    }
    let slow = ui.settings.panel & panel::SLOW != 0;
    let Some(mut screen) = Screen::new(hardware.picture, slow).await else {
        return;
    };
    let mut board = Device { battery: None, off: false };
    let mut early = Early::new();
    if ui.changed() {
        screen.show(&ui, &mut touch, &mut early).await;
    }
    let dark = meter.average().await;
    light.set(100);
    Timer::after_millis(15).await;
    let lit = meter.average().await;
    light.set(ui.light());
    meter.gauge.start(dark, lit);
    let mut ticker = Ticker::every(STEP);
    let mut round = 0u32;
    // A photo is on the screen, which the pages do not know the points of.
    let mut photo = false;
    loop {
        round = round.wrapping_add(1);
        waking &= touch.is_down();
        ui.touch(if waking && !held { None } else { touch.read().map(|(raw, _)| raw) }, &mut board);
        if PRESSED.swap(false, Ordering::Relaxed) {
            ui.button(&mut board);
        }
        ui.hear(&mut board);
        LIT.store(ui.light() > 0, Ordering::Relaxed);
        if round % 5 == 0 {
            meter.feed(light.percent());
            // Only what differs enough to see, so that the picture is not made
            // again all the time.
            let battery = meter.gauge.battery();
            let same = |a: Battery, b: Battery| Battery { millivolts: 0, ..a } == Battery { millivolts: 0, ..b };
            if !matches!((battery, board.battery), (Some(a), Some(b)) if same(a, b) && a.millivolts.abs_diff(b.millivolts) < 20) {
                board.battery = battery;
            }
            ui.tick(&mut board);
        }
        if round % 1500 == 0 {
            keep_time(&hardware.clock);
        }
        if ui.light() == 0 {
            light.set(0);
        }
        if ui.fills() {
            let _ = with_timeout(FILLS, REPLIES.ready_to_receive()).await;
            ui.hear(&mut board);
        }
        photo &= ui.shows_photo();
        if ui.changed() && !photo {
            early.clear();
            let since = Instant::now();
            screen.show(&ui, &mut touch, &mut early).await;
            PICTURE.add(since);
            for raw in &early {
                ui.touch(raw.filter(|_| !waking || held), &mut board);
            }
            // Not all the rounds that the picture took at once.
            ticker.reset();
        }
        light.set(ui.light());
        if board.off {
            break;
        }
        // A page gets what it waits for as soon as that is there.
        while let Either::Second(band) = select(select(ticker.next(), REPLIES.ready_to_receive()), BANDS.receive()).await {
            if ui.shows_photo() {
                photo = true;
                screen.paint(&band).await;
            } else {
                // Nobody looks at it anymore.
                board.hurry();
            }
        }
    }
    board.hurry();
    light.set(0);
    screen.off().await;
    TURN_OFF.signal(());
    // A command that hangs does not keep the board on. What it did not save is
    // lost, but the storage stays whole.
    let rest = async { loop { BANDS.receive().await; } };
    let _ = with_timeout(Duration::from_secs(20), select(READY.wait(), rest)).await;
    keep_time(&hardware.clock);
    let by_button = ui.settings.button;
    let since = Instant::now();
    while if by_button { DOWN.load(Ordering::Relaxed) && since.elapsed() < Duration::from_secs(5) } else { touch.is_down() } {
        Timer::after_millis(50).await;
    }
    Timer::after_millis(200).await;
    drop(touch);
    esp_hal::rtc_cntl::Rwdt::new().disable();
    if by_button {
        // Safe: nothing reads the button after this.
        unsafe { sleep_until_pressed(chip::LPWR::steal(), chip::GPIO0::steal()) }
    }
    // Safe: nothing uses the pin of the panel after this.
    unsafe { sleep_until_touched(chip::LPWR::steal(), chip::GPIO36::steal()) }
}
