//! The parts of the board with a screen: the picture (ST7789), its light and
//! the touch panel (XPT2046).

use embassy_futures::yield_now;
use embassy_time::{Duration, Instant, Timer};
use esp_hal::{
    Async,
    dma::DmaTxBuf,
    gpio::{Input, InputConfig, Level, Output, OutputConfig, Pull, RtcPinWithResistors},
    ledc::{
        LSGlobalClkSource, Ledc, LowSpeed,
        channel::{self, ChannelIFace},
        timer::{self, TimerIFace},
    },
    peripherals as chip,
    rtc_cntl::{
        Rtc,
        sleep::{Ext0WakeupSource, WakeupLevel},
    },
    spi::{
        Mode,
        master::{Config, Spi, SpiDma},
    },
    time::Rate,
};
use espcrypt_touch::{
    Ui,
    board::panel,
    canvas::{Rect, Strip, Sums},
    pen::Raw,
    photo::Band,
};
use static_cell::StaticCell;

/// The picture is made and sent in strips of this many lines: there is no
/// room for all of it at once.
const LINES: usize = 20;
const STRIPS: usize = 320 / LINES;
const STRIP_BYTES: usize = 320 * LINES * 2;

// Orders for the ST7789.
const RESET: u8 = 0x01;
const SLEEP: u8 = 0x10;
const WAKE: u8 = 0x11;
const NORMAL: u8 = 0x13;
const STRAIGHT: u8 = 0x20;
const INVERTED: u8 = 0x21;
const PICTURE_OFF: u8 = 0x28;
const PICTURE_ON: u8 = 0x29;
const COLUMNS: u8 = 0x2a;
const ROWS: u8 = 0x2b;
const POINTS: u8 = 0x2c;
const DIRECTION: u8 = 0x36;
const FORMAT: u8 = 0x3a;

// How its memory is read, in DIRECTION.
const FLIP_ROWS: u8 = 0x80;
const FLIP_COLUMNS: u8 = 0x40;
const SWAP: u8 = 0x20;
const BLUE_FIRST: u8 = 0x08;

/// The panel is measured this often.
pub const STEP: Duration = Duration::from_millis(20);
/// What it said while a picture was made.
pub type Early = heapless::Vec<Option<Raw>, 32>;

/// What the screen is connected to.
pub struct Parts {
    pub spi: chip::SPI2<'static>,
    pub dma: chip::DMA_SPI2<'static>,
    pub clock: chip::GPIO14<'static>,
    pub out: chip::GPIO13<'static>,
    pub select: chip::GPIO15<'static>,
    pub data: chip::GPIO2<'static>,
}

pub struct Screen {
    bus: Option<SpiDma<'static, Async>>,
    strip: Option<DmaTxBuf>,
    order: Option<DmaTxBuf>,
    /// High for points and values, low for an order.
    data: Output<'static>,
    /// Nothing else is on this bus, but the ST7789 counts bits from here: it
    /// shows nothing at all when it stays selected.
    select: Output<'static>,
    /// On its side, and the bits of the settings.
    way: Option<(bool, u8)>,
    /// A sum of what every strip shows, so that only changes are sent.
    seen: [u32; STRIPS],
}

impl Screen {
    /// None when the memory for it is not usable, which is a mistake in the
    /// firmware and not in the board.
    pub async fn new(parts: Parts, slow: bool) -> Option<Screen> {
        let (_, _, strip, strip_list) = esp_hal::dma_buffers!(0, STRIP_BYTES);
        let (_, _, order, order_list) = esp_hal::dma_buffers!(0, 16);
        // As fast as the maker of the board sends to it.
        let speed = Rate::from_mhz(if slow { 40 } else { 80 });
        let config = Config::default().with_frequency(speed).with_mode(Mode::_0);
        let bus = Spi::new(parts.spi, config).ok()?.with_sck(parts.clock).with_mosi(parts.out).with_dma(parts.dma);
        let mut screen = Screen {
            bus: Some(bus.into_async()),
            strip: Some(DmaTxBuf::new(strip_list, strip).ok()?),
            order: Some(DmaTxBuf::new(order_list, order).ok()?),
            data: Output::new(parts.data, Level::High, OutputConfig::default()),
            select: Output::new(parts.select, Level::High, OutputConfig::default()),
            way: None,
            seen: [0; STRIPS],
        };
        // Its reset pin is that of the chip, so after a sleep it needs this.
        screen.order(RESET, &[]).await;
        Timer::after_millis(150).await;
        screen.order(WAKE, &[]).await;
        Timer::after_millis(120).await;
        // Two bytes for a point.
        screen.order(FORMAT, &[0x55]).await;
        screen.order(NORMAL, &[]).await;
        Some(screen)
    }

    async fn send(&mut self, points: bool, count: usize) {
        let buffer = if points { &mut self.strip } else { &mut self.order };
        let (Some(bus), Some(mut out)) = (self.bus.take(), buffer.take()) else {
            return;
        };
        out.set_length(count);
        self.select.set_low();
        let (bus, out) = match bus.write(count, out) {
            Ok(mut going) => {
                going.wait_for_done().await;
                going.wait()
            }
            Err((_, bus, out)) => (bus, out),
        };
        self.select.set_high();
        self.bus = Some(bus);
        *buffer = Some(out);
    }

    async fn order(&mut self, order: u8, values: &[u8]) {
        for (data, bytes) in [(false, &[order][..]), (true, values)] {
            if bytes.is_empty() {
                continue;
            }
            if let Some(out) = &mut self.order {
                out.as_mut_slice()[..bytes.len()].copy_from_slice(bytes);
            }
            self.data.set_level(data.into());
            self.send(false, bytes.len()).await;
        }
        self.data.set_high();
    }

    async fn turn(&mut self, side: bool, ways: u8) {
        let has = |bit: u8| ways & bit != 0;
        let mut direction = if side { SWAP | FLIP_COLUMNS } else { 0 };
        if has(panel::TURNED) {
            direction ^= FLIP_COLUMNS | FLIP_ROWS;
        }
        if has(panel::MIRROR) {
            direction ^= FLIP_COLUMNS;
        }
        if has(panel::BGR) {
            direction |= BLUE_FIRST;
        }
        self.order(DIRECTION, &[direction]).await;
        self.order(if has(panel::INVERT) { INVERTED } else { STRAIGHT }, &[]).await;
        self.seen = [0; STRIPS];
    }

    /// Sends the strips that are not on the screen yet. A finger can touch the
    /// panel meanwhile: what was measured is kept, or a quick tap gets lost.
    pub async fn show(&mut self, ui: &Ui, touch: &mut Touch, early: &mut Early) {
        let first = self.way.is_none();
        let mut since = Instant::now();
        let way = (ui.on_side(), ui.settings.panel);
        if self.way != Some(way) {
            self.turn(way.0, way.1).await;
            self.way = Some(way);
        }
        let (w, h) = ui.size();
        let last = (w as u16 - 1).to_be_bytes();
        self.order(COLUMNS, &[0, 0, last[0], last[1]]).await;
        // Making a strip takes long, so only the ones that change are made.
        let mut sums = [1; STRIPS];
        ui.draw(&mut Sums { lines: LINES as i32, width: w, sums: &mut sums });
        for i in 0..h as usize / LINES {
            if core::mem::replace(&mut self.seen[i], sums[i]) == sums[i] {
                continue;
            }
            let Some(strip) = &mut self.strip else {
                return;
            };
            // Safe: any two bytes are a point, and the memory is whole words.
            let (_, points, _) = unsafe { strip.as_mut_slice().align_to_mut::<u16>() };
            let points = &mut points[..w as usize * LINES];
            let top = i * LINES;
            ui.draw(&mut Strip { top: top as i32, width: w, points });
            // All else waits while it draws, also what comes in over the cable.
            yield_now().await;
            for point in points.iter_mut() {
                *point = point.to_be();
            }
            let count = size_of_val(points);
            let (from, to) = ((top as u16).to_be_bytes(), ((top + LINES) as u16 - 1).to_be_bytes());
            self.order(ROWS, &[from[0], from[1], to[0], to[1]]).await;
            self.order(POINTS, &[]).await;
            self.send(true, count).await;
            if since.elapsed() >= STEP {
                since += STEP;
                let _ = early.push(touch.read().map(|(raw, _)| raw));
            }
        }
        if first {
            // Not before there is a picture: its memory starts with noise.
            self.order(PICTURE_ON, &[]).await;
        }
    }

    /// Puts a part of a photo on the screen, over the page.
    pub async fn paint(&mut self, band: &Band) {
        self.seen = [0; STRIPS];
        let Rect { x, y, w, h } = band.at;
        if x < 0 || y < 0 || w <= 0 || h <= 0 || w > 320 || h > 320 {
            return;
        }
        let edges = |from: i32, count: i32| {
            let (from, to) = ((from as u16).to_be_bytes(), ((from + count) as u16 - 1).to_be_bytes());
            [from[0], from[1], to[0], to[1]]
        };
        let most = STRIP_BYTES / 2 / w as usize;
        for top in (0..h as usize).step_by(most) {
            let lines = most.min(h as usize - top);
            let count = lines * w as usize;
            let Some(strip) = &mut self.strip else {
                return;
            };
            let from = band.points.get(top * w as usize..).unwrap_or_default();
            for (at, bytes) in strip.as_mut_slice()[..count * 2].chunks_exact_mut(2).enumerate() {
                bytes.copy_from_slice(&from.get(at).map_or([0; 2], |point| point.to_be_bytes()));
            }
            self.order(COLUMNS, &edges(x, w)).await;
            self.order(ROWS, &edges(y + top as i32, lines as i32)).await;
            self.order(POINTS, &[]).await;
            self.send(true, count * 2).await;
        }
    }

    pub async fn off(&mut self) {
        self.order(PICTURE_OFF, &[]).await;
        self.order(SLEEP, &[]).await;
        Timer::after_millis(5).await;
    }
}

/// The light behind the picture.
pub struct Light {
    channel: channel::Channel<'static, LowSpeed>,
    now: u8,
}

/// Steps that look the same size to an eye, in percent. The first is off.
const LIGHT: [u8; 11] = [0, 2, 4, 8, 13, 20, 30, 42, 58, 78, 100];

impl Light {
    pub fn new(ledc: chip::LEDC<'static>, pin: chip::GPIO21<'static>) -> Light {
        static TIMER: StaticCell<timer::Timer<'static, LowSpeed>> = StaticCell::new();
        let mut ledc = Ledc::new(ledc);
        ledc.set_global_slow_clock(LSGlobalClkSource::APBClk);
        let timer = TIMER.init(ledc.timer::<LowSpeed>(timer::Number::Timer0));
        let _ = timer.configure(timer::config::Config {
            duty: timer::config::Duty::Duty10Bit,
            clock_source: timer::LSClockSource::APBClk,
            // Above what anybody hears.
            frequency: Rate::from_khz(25),
        });
        let mut channel = ledc.channel(channel::Number::Channel0, pin);
        let _ = channel.configure(channel::config::Config {
            timer,
            duty_pct: 0,
            pin_config: channel::config::PinConfig::PushPull,
        });
        Light { channel, now: 0 }
    }

    /// 0 to 10.
    pub fn set(&mut self, light: u8) {
        if core::mem::replace(&mut self.now, light) != light {
            let _ = self.channel.set_duty(self.percent());
        }
    }

    pub fn percent(&self) -> u8 {
        LIGHT[usize::from(self.now).min(LIGHT.len() - 1)]
    }
}

/// The touch panel, on pins of its own.
pub struct Touch {
    clock: Output<'static>,
    out: Output<'static>,
    select: Output<'static>,
    answer: Input<'static>,
    /// Low while something touches the panel.
    down: Input<'static>,
}

// What it can measure. It switches itself off after each, so that it can
// tell of a next touch.
const MEASURE_X: u8 = 0x90;
const MEASURE_Y: u8 = 0xd0;
const MEASURE_Z1: u8 = 0xb0;
const MEASURE_Z2: u8 = 0xc0;
/// Lighter than this is a finger that comes or goes, with a place that is
/// not right.
const PRESSED: u16 = 350;
const SAMPLES: usize = 5;

impl Touch {
    pub fn new(
        clock: chip::GPIO25<'static>,
        out: chip::GPIO32<'static>,
        select: chip::GPIO33<'static>,
        answer: chip::GPIO39<'static>,
        down: chip::GPIO36<'static>,
    ) -> Touch {
        let (output, input) = (OutputConfig::default(), InputConfig::default().with_pull(Pull::None));
        let mut touch = Touch {
            clock: Output::new(clock, Level::Low, output),
            out: Output::new(out, Level::Low, output),
            select: Output::new(select, Level::High, output),
            answer: Input::new(answer, input),
            down: Input::new(down, input),
        };
        // Whatever it did before, now it waits for a finger.
        touch.select.set_low();
        touch.measure(MEASURE_X);
        touch.select.set_high();
        touch
    }

    pub fn is_down(&self) -> bool {
        self.down.is_low()
    }

    /// Where a finger is, and how hard it presses.
    pub fn read(&mut self) -> Option<(Raw, u16)> {
        if !self.is_down() {
            return None;
        }
        self.select.set_low();
        let (z1, z2) = (self.measure(MEASURE_Z1), self.measure(MEASURE_Z2));
        let [x, y] = [MEASURE_X, MEASURE_Y].map(|what| {
            // The first one after a change is not steady yet.
            self.measure(what);
            let mut seen = [0; SAMPLES];
            seen.fill_with(|| self.measure(what));
            seen.sort_unstable();
            seen[SAMPLES / 2]
        });
        self.select.set_high();
        let hard = (z1 + 4095).saturating_sub(z2);
        Some((Raw { x, y }, hard)).filter(|_| hard >= PRESSED && z1 > 0)
    }

    fn measure(&mut self, what: u8) -> u16 {
        for bit in (0..8).rev() {
            self.out.set_level((what >> bit & 1 != 0).into());
            self.tick();
        }
        self.out.set_low();
        // One tick of silence, twelve bits, and three that say nothing.
        let mut got = 0;
        for _ in 0..16 {
            got = got << 1 | u16::from(self.tick());
        }
        got >> 3 & 0xfff
    }

    fn tick(&mut self) -> bool {
        // It takes 200 ns for each half.
        let wait = || (0..40).for_each(|_| core::hint::spin_loop());
        wait();
        self.clock.set_high();
        let bit = self.answer.is_high();
        wait();
        self.clock.set_low();
        bit
    }
}

/// Sleeps until something touches the panel; the board starts again then.
pub fn sleep_until_touched(power: chip::LPWR<'static>, down: chip::GPIO36<'static>) -> ! {
    let touched = Ext0WakeupSource::new(down, WakeupLevel::Low);
    Rtc::new(power).sleep_deep(&[&touched])
}

/// The same, for a press on BOOT.
pub fn sleep_until_pressed(power: chip::LPWR<'static>, button: chip::GPIO0<'static>) -> ! {
    button.rtcio_pullup(true);
    let pressed = Ext0WakeupSource::new(button, WakeupLevel::Low);
    Rtc::new(power).sleep_deep(&[&pressed])
}
