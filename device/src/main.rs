#![no_std]
#![no_main]
#![feature(impl_trait_in_assoc_type)]
#![recursion_limit = "256"]

extern crate alloc;

use embassy_executor::Spawner;
use esp_hal::rng::Rng;
use esp_hal::timer::timg::TimerGroup;
use static_cell::StaticCell;

#[cfg(feature = "chip-s3")]
#[unsafe(link_section = ".dram2_uninit")]
static mut S3_RECLAIMED_HEAP: core::mem::MaybeUninit<[u8; 72 * 1024]> =
    core::mem::MaybeUninit::uninit();

/// Here the stack is behind it, see device/ld/esp32.
#[cfg(feature = "chip-esp32")]
#[unsafe(link_section = ".dram2_uninit")]
static mut RECLAIMED_HEAP: core::mem::MaybeUninit<[u8; RECLAIMED]> = core::mem::MaybeUninit::uninit();
#[cfg(feature = "chip-esp32")]
const RECLAIMED: usize = 20 * 1024;

/// The heap of the ESP32 is what is left of the memory, in pieces.
#[cfg(feature = "chip-esp32")]
fn add_heap(heap: &esp_alloc::EspHeap, start: usize, end: usize) {
    // There is no memory outside of the chip. That word is for what lies
    // between the places of Bluetooth: the radio asks for that first.
    let sort = if start == wifi::TAIL.0 {
        esp_alloc::MemoryCapability::External | esp_alloc::MemoryCapability::Internal
    } else {
        esp_alloc::MemoryCapability::Internal.into()
    };
    unsafe {
        heap.add_region(esp_alloc::HeapRegion::new(
            start as *mut u8,
            end - start,
            sort,
        ));
    }
}

#[cfg(feature = "chip-s2")]
#[unsafe(link_section = ".dram2_uninit")]
static mut S2_RECLAIMED_HEAP: core::mem::MaybeUninit<[u8; 128 * 1024]> =
    core::mem::MaybeUninit::uninit();

#[cfg(all(
    feature = "passkey-store",
    any(feature = "chip-s2", feature = "chip-s3", feature = "chip-esp32")
))]
mod cbor;
mod commands;
#[cfg(feature = "chip-esp32")]
mod ask;
#[cfg(feature = "chip-esp32")]
mod inside;
#[cfg(feature = "chip-esp32")]
mod entropy;
#[cfg(feature = "chip-esp32")]
mod panel;
#[cfg(feature = "chip-esp32")]
mod uart;
#[cfg(feature = "chip-esp32")]
mod card;
#[cfg(feature = "chip-esp32")]
mod files;
#[cfg(feature = "chip-esp32")]
mod firmware;
#[cfg(feature = "chip-esp32")]
mod dial;
#[cfg(feature = "chip-esp32")]
mod nettime;
#[cfg(feature = "chip-esp32")]
mod tls;
#[cfg(feature = "chip-esp32")]
mod web;
#[cfg(feature = "chip-esp32")]
mod desks;
#[cfg(feature = "chip-esp32")]
mod screen;
mod crash;
mod diag;
#[cfg(all(
    feature = "passkey-store",
    any(feature = "chip-s2", feature = "chip-s3", feature = "chip-esp32")
))]
mod ctap;
#[cfg(all(
    feature = "passkey-store",
    any(feature = "chip-s2", feature = "chip-s3")
))]
mod ctaphid;
#[cfg(all(
    feature = "passkey-store",
    any(feature = "chip-s2", feature = "chip-s3", feature = "chip-esp32")
))]
mod fido_crypto;
#[cfg(all(
    feature = "passkey-store",
    any(feature = "chip-s2", feature = "chip-s3", feature = "chip-esp32")
))]
mod resident;
mod devkey;
mod layout;
mod settle;
mod harden;
mod rsa_hw;
mod storage;
#[cfg(any(
    feature = "chip-c3",
    feature = "chip-c6",
    all(feature = "chip-s3", not(feature = "passkey-store"))
))]
mod usb_jtag;
mod usage;
mod presence;
#[cfg(any(feature = "chip-s3", feature = "chip-c3"))]
mod sha_hw;
#[cfg(feature = "chip-esp32")]
#[path = "sha_hw_esp32.rs"]
mod sha_hw;
#[cfg(all(
    feature = "passkey-store",
    any(feature = "chip-s2", feature = "chip-s3", feature = "chip-esp32")
))]
// Nothing types on a board with a screen.
#[cfg_attr(feature = "chip-esp32", allow(dead_code))]
mod totp;
mod claim;
#[cfg(feature = "chip-s3")]
mod clock;
mod led_config {
    #[derive(Clone, Copy)]
    pub enum Pattern {
        SlowBlink,
        FastBlink,
        Blink,
        TriplePulse,
        DoublePulse,
        Breathe,
        Pulse,
        FastPulse,
        FastFade,
        SlowFade,
        Solid,
    }

    #[derive(Clone, Copy)]
    pub struct ActionConfig {
        pub color: [u8; 3],
        /// Of every other breath.
        pub second: [u8; 3],
        pub pattern: Pattern,
    }

    include!(concat!(env!("OUT_DIR"), "/led_config.rs"));
}
mod led;
#[cfg(any(
    feature = "chip-s2",
    all(feature = "chip-s3", feature = "passkey-store")
))]
mod usb_cdc;
mod ble;
#[cfg(feature = "chip-esp32")]
mod air;
#[cfg(feature = "chip-esp32")]
mod airtime;
#[cfg(feature = "chip-esp32")]
mod scan;
#[cfg(feature = "chip-esp32")]
mod sniff;
#[cfg(feature = "chip-esp32")]
mod tailnet;
mod wifi;
mod mdns;
mod remote;
mod pwstore;
mod receive;
mod ws;

/// How much of the stack was never used, for `status`. The stack is shared by
/// every task: running past its end silently corrupts what is stored below
/// it, so this shows how close a request came to that.
pub mod stack {
    const PATTERN: u32 = 0xA5A5_A5A5;

    unsafe extern "C" {
        static _stack_end: u32;
    }

    fn bottom() -> *mut u32 {
        // A few words above the end, in case something keeps a guard there.
        unsafe { core::ptr::addr_of!(_stack_end).cast_mut().add(16) }
    }

    /// Fills the unused part of the stack with a pattern. Called first thing
    /// in `main`, when the stack is still shallow.
    #[inline(never)]
    pub fn paint() {
        let marker = 0u32;
        let top = (core::ptr::addr_of!(marker) as usize).saturating_sub(4096) & !3;
        critical_section::with(|_| {
            let mut word = bottom();
            while (word as usize) < top {
                unsafe {
                    word.write_volatile(PATTERN);
                    word = word.add(1);
                }
            }
        });
    }

    /// Bytes at the end of the stack that still hold the pattern.
    pub fn free() -> usize {
        let mut word = bottom();
        let mut free = 0;
        while free < 512 * 1024 && unsafe { word.read_volatile() } == PATTERN {
            free += 4;
            word = unsafe { word.add(1) };
        }
        free
    }
}

pub static HEAP_MIN: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(usize::MAX);

pub fn note_heap(free: usize) {
    if free < HEAP_MIN.load(core::sync::atomic::Ordering::Relaxed) {
        HEAP_MIN.store(free, core::sync::atomic::Ordering::Relaxed);
    }
}

static SHARED_COMMANDS: StaticCell<commands::SharedDeviceCommands<crate::layout::Board>> =
    StaticCell::new();

#[cfg(not(any(
    feature = "chip-c3",
    feature = "chip-s2",
    feature = "chip-s3",
    feature = "chip-c6",
    feature = "chip-esp32"
)))]
compile_error!("select exactly one chip feature: chip-c3, chip-s2, chip-s3, chip-c6, or chip-esp32");

#[cfg(any(
    all(feature = "chip-c3", feature = "chip-s2"),
    all(feature = "chip-c3", feature = "chip-s3"),
    all(feature = "chip-c3", feature = "chip-c6"),
    all(feature = "chip-s2", feature = "chip-s3"),
    all(feature = "chip-s2", feature = "chip-c6"),
    all(feature = "chip-s3", feature = "chip-c6"),
    all(feature = "chip-esp32", any(feature = "chip-c3", feature = "chip-s2", feature = "chip-s3", feature = "chip-c6")),
))]
compile_error!("select exactly one chip feature");

use esp_backtrace as _;

esp_bootloader_esp_idf::esp_app_desc!(
    match option_env!("FIRMWARE_VERSION") {
        Some(version) => version,
        None => env!("CARGO_PKG_VERSION"),
    },
    env!("ESPCRYPT_FIRMWARE_NAME"),
    esp_bootloader_esp_idf::BUILD_TIME,
    esp_bootloader_esp_idf::BUILD_DATE,
    esp_bootloader_esp_idf::ESP_IDF_COMPATIBLE_VERSION,
    esp_bootloader_esp_idf::MMU_PAGE_SIZE,
    0,
    u16::MAX,
    esp_bootloader_esp_idf::SECURE_VERSION
);

#[embassy_executor::task]
async fn watchdog_task(
    shared_commands: &'static commands::SharedDeviceCommands<crate::layout::Board>,
) {
    let mut watchdog = esp_hal::rtc_cntl::Rwdt::new();
    watchdog.set_timeout(
        esp_hal::rtc_cntl::RwdtStage::Stage0,
        esp_hal::time::Duration::from_secs(30),
    );
    watchdog.enable();
    let mut locked_seconds = 0u32;
    loop {
        embassy_time::Timer::after_secs(1).await;
        note_heap(esp_alloc::HEAP.free());
        #[cfg(feature = "chip-esp32")]
        card::tidy();
        if shared_commands.try_lock().is_ok() {
            locked_seconds = 0;
        } else {
            locked_seconds += 1;
        }
        if locked_seconds < 90 {
            watchdog.feed();
        }
    }
}

/// What the radio does. One at a time.
pub(crate) enum RadioMode {
    Wifi(wifi::Settings),
    Bluetooth { name: alloc::string::String, device_id: alloc::string::String },
}

#[embassy_executor::task]
async fn radio_task(
    spawner: Spawner,
    timer_group: esp_hal::peripherals::TIMG1<'static>,
    wifi_radio: esp_hal::peripherals::WIFI<'static>,
    rng: Rng,
    bt: esp_hal::peripherals::BT<'static>,
    mode: RadioMode,
    shared_commands: &'static commands::SharedDeviceCommands<crate::layout::Board>,
) {
    embassy_time::Timer::after_secs(1).await;
    crash::stage(crash::Stage::RadioInit);
    crash::start_radio_log();
    let Some(radio) = wifi::init_radio(TimerGroup::new(timer_group).timer0, rng) else {
        led::set_radio(led::RADIO_OFF);
        #[cfg(feature = "chip-s3")]
        clock::keep_fast(false);
        #[cfg(feature = "chip-esp32")]
        let _ = spawner.spawn(firmware::task(None, shared_commands));
        return;
    };
    match mode {
        RadioMode::Wifi(settings) => {
            crash::stage(crash::Stage::Wifi);
            wifi::start(&spawner, radio, rng, wifi_radio, settings, shared_commands);
        }
        RadioMode::Bluetooth { name, device_id } => {
            let _ = spawner.spawn(ble::ble_task(radio, bt, name, device_id, shared_commands));
        }
    }
    // It is there already when the board has Wi-Fi.
    #[cfg(feature = "chip-esp32")]
    let _ = spawner.spawn(firmware::task(None, shared_commands));
    embassy_time::Timer::after_secs(60).await;
    commands::lock_shared(shared_commands).await.reset_wifi_boots();
    crash::stop_radio_log();
    crash::stage(crash::Stage::Stable);
}

/// On its own: all of a command runs on the stack of the task it comes in on,
/// and what `run` had on it stays there while `run` is not done.
#[cfg(feature = "chip-esp32")]
#[embassy_executor::task]
async fn cable_task(mut handler: commands::SharedDeviceHandler<'static, crate::layout::Board>) {
    remote::serve_cable(&mut uart::Reader::new(), &mut uart::Writer, &mut handler).await;
}

#[esp_hal::main]
fn main() -> ! {
    static EXECUTOR: StaticCell<esp_hal_embassy::Executor> = StaticCell::new();
    let executor = EXECUTOR.init(esp_hal_embassy::Executor::new());
    let begin = |spawner: Spawner| spawner.must_spawn(run(spawner));
    #[cfg(feature = "chip-s3")]
    executor.run_with_callbacks(begin, clock::Idle::new());
    #[cfg(not(feature = "chip-s3"))]
    executor.run(begin)
}

#[embassy_executor::task]
async fn run(spawner: Spawner) {
    stack::paint();
    esp_println::println!("ESPCRYPT_BOOT:main");
    let peripherals =
        esp_hal::init(esp_hal::Config::default().with_cpu_clock(esp_hal::clock::CpuClock::max()));
    esp_println::println!("ESPCRYPT_BOOT:hal");
    #[cfg(any(feature = "chip-s3", feature = "chip-c3"))]
    esp_hal::peripherals::SYSTEM::regs()
        .cpu_per_conf()
        .modify(|_, w| w.cpu_wait_mode_force_on().clear_bit());
    #[cfg(not(feature = "chip-esp32"))]
    let rng = Rng::new(peripherals.RNG);
    #[cfg(feature = "chip-esp32")]
    let mut adc = peripherals.ADC1;
    #[cfg(feature = "chip-esp32")]
    let rng = {
        entropy::fill_pool(peripherals.RNG, adc.reborrow());
        Rng::new(unsafe { esp_hal::peripherals::RNG::steal() })
    };
    #[cfg(any(feature = "chip-s3", feature = "chip-c3", feature = "chip-esp32"))]
    core::mem::forget(esp_hal::sha::Sha::new(peripherals.SHA));
    rsa_hw::install(peripherals.RSA);
    // Before anything else uses SHA: the HMAC peripheral computes with it.
    let chip_key = devkey::derive();
    #[cfg(any(feature = "chip-s3", feature = "chip-c3"))]
    devkey::enable_sha();
    let timers = TimerGroup::new(peripherals.TIMG0);

    #[cfg(feature = "chip-s2")]
    {
        esp_alloc::heap_allocator!(size: 96 * 1024);
        unsafe {
            esp_alloc::HEAP.add_region(esp_alloc::HeapRegion::new(
                core::ptr::addr_of_mut!(S2_RECLAIMED_HEAP).cast::<u8>(),
                128 * 1024,
                esp_alloc::MemoryCapability::Internal.into(),
            ));
        }
    }
    #[cfg(feature = "chip-s3")]
    {
        // The rest goes to the stack, of which about 75 KB is used.
        esp_alloc::heap_allocator!(size: 144 * 1024);
        unsafe {
            esp_alloc::HEAP.add_region(esp_alloc::HeapRegion::new(
                core::ptr::addr_of_mut!(S3_RECLAIMED_HEAP).cast::<u8>(),
                72 * 1024,
                esp_alloc::MemoryCapability::Internal.into(),
            ));
        }
    }
    #[cfg(feature = "chip-esp32")]
    {
        unsafe extern "C" {
            static _heap_start: u8;
            static _heap_end: u8;
        }
        add_heap(&esp_alloc::HEAP, core::ptr::addr_of!(_heap_start) as usize, core::ptr::addr_of!(_heap_end) as usize);
        // Right before this is a stack of the ROM, which has no use for it
        // anymore.
        add_heap(&esp_alloc::HEAP, 0x3FFE_4350, core::ptr::addr_of!(RECLAIMED_HEAP) as usize + RECLAIMED);
    }
    // The rest goes to the stack: making a P-384 key takes about 67 KB of it.
    #[cfg(feature = "chip-c3")]
    esp_alloc::heap_allocator!(size: 144 * 1024);
    #[cfg(feature = "chip-c6")]
    esp_alloc::heap_allocator!(size: 224 * 1024);

    crash::collect();
    crash::collect_log();
    esp_hal_embassy::init(timers.timer0);
    esp_println::println!("ESPCRYPT_BOOT:embassy");

    let mut flash = esp_storage::FlashStorage::new();
    #[cfg(feature = "chip-s3")]
    let flash_capacity = embedded_storage::ReadStorage::capacity(&flash);
    let nvs_size = storage::nvs_region(&mut flash);
    let store = storage::PersistentStore::open(layout::Spread(flash), 0, nvs_size, chip_key).ok();
    esp_println::println!("ESPCRYPT_BOOT:storage");
    #[cfg(not(feature = "chip-esp32"))]
    use esp_hal::gpio::{Input, InputConfig, Pull};
    #[cfg(feature = "chip-s3")]
    let boot_button = Input::new(
        peripherals.GPIO0,
        InputConfig::default().with_pull(Pull::Up),
    );
    #[cfg(feature = "chip-esp32")]
    let boot_button = claim::Boot::new();
    #[cfg(not(any(feature = "chip-s3", feature = "chip-esp32")))]
    let boot_button = Input::new(
        peripherals.GPIO9,
        InputConfig::default().with_pull(Pull::Up),
    );
    #[cfg(all(feature = "passkey-store", not(any(feature = "chip-s3", feature = "chip-esp32"))))]
    let passkey_button = Some(Input::new(
        peripherals.GPIO0,
        InputConfig::default().with_pull(Pull::Up),
    ));
    #[cfg(any(not(feature = "passkey-store"), feature = "chip-s3", feature = "chip-esp32"))]
    let passkey_button = None;
    let mut commands =
        commands::DeviceCommands::new(rng, store, boot_button, passkey_button);
    commands.set_led_from_storage();
    commands.load_led_levels();
    #[cfg(feature = "passkey-store")]
    if commands.initialize_passkeys().is_err() {
        esp_println::println!("ESPCRYPT_BOOT:passkey-store-init-failed");
    }
    let passkey_ready = commands.passkey_ready();
    let radio_mode = commands.radio_mode().filter(|_| commands.radio_permitted());
    // Memory that Bluetooth needs in part, at fixed places, or else the other
    // stack of the ROM. The heap takes no more than three pieces. On Wi-Fi the
    // radio alone has those places: when it makes room, nothing is left there.
    #[cfg(feature = "chip-esp32")]
    if matches!(radio_mode, Some(RadioMode::Wifi(_))) {
        add_heap(&esp_alloc::HEAP, wifi::TAIL.0, wifi::TAIL.1);
        wifi::keep_hole();
        for (start, end) in wifi::PLACES {
            add_heap(&wifi::FIXED, start, end);
        }
        for (start, end) in [(wifi::PLACES[0].1, wifi::PLACES[1].0), (0x3FFE_0440, 0x3FFE_3F20)] {
            add_heap(&wifi::BETWEEN, start, end);
        }
    } else {
        add_heap(&esp_alloc::HEAP, 0x3FFE_0440, 0x3FFE_3F20);
        // Bluetooth runs, or the listening tools can start it at any time. The
        // radio gets what that leaves free there.
        for (start, end) in [(0x3FFB_6388, 0x3FFB_8000), (0x3FFB_9A20, 0x3FFB_DB28), (0x3FFB_DB5C, 0x3FFC_0000)] {
            add_heap(&wifi::BETWEEN, start, end);
        }
    }
    #[cfg(feature = "chip-esp32")]
    let (clock, settings) = {
        let clock = screen::recall_time(peripherals.LPWR);
        commands.note_network();
        // Not before this: opening the storage can restart the board.
        screen::set_why(crash::why_locked());
        commands.start_tailnet();
        (clock, commands.screen_settings())
    };
    let shared_commands: &'static commands::SharedDeviceCommands<crate::layout::Board> =
        SHARED_COMMANDS.init(embassy_sync::mutex::Mutex::new(commands));
    #[cfg(all(
        feature = "passkey-store",
        any(feature = "chip-s2", feature = "chip-s3")
    ))]
    spawner.spawn(totp::trigger_task(shared_commands)).unwrap();
    spawner.spawn(watchdog_task(shared_commands)).unwrap();
    spawner.spawn(receive::task()).unwrap();
    #[cfg(feature = "chip-esp32")]
    {
        let hardware = screen::Hardware {
            clock,
            picture: panel::Parts {
                spi: peripherals.SPI2,
                dma: peripherals.DMA_SPI2,
                clock: peripherals.GPIO14,
                out: peripherals.GPIO13,
                select: peripherals.GPIO15,
                data: peripherals.GPIO2,
            },
            ledc: peripherals.LEDC,
            light: peripherals.GPIO21,
            touch: (peripherals.GPIO25, peripherals.GPIO32, peripherals.GPIO33, peripherals.GPIO39, peripherals.GPIO36),
            adc,
            battery: peripherals.GPIO34,
            quiet: (peripherals.GPIO4, peripherals.GPIO22, peripherals.GPIO16, peripherals.GPIO17),
        };
        card::install(card::Parts {
            spi: peripherals.SPI3,
            clock: peripherals.GPIO18,
            out: peripherals.GPIO23,
            input: peripherals.GPIO19,
            select: peripherals.GPIO5,
        });
        spawner.spawn(screen::task(hardware, settings)).unwrap();
        spawner.spawn(screen::button(peripherals.GPIO0)).unwrap();
        spawner.spawn(screen::work(shared_commands)).unwrap();
        if radio_mode.is_none() {
            spawner.spawn(wifi::sniff_task()).unwrap();
        }
    }
    crash::stage(crash::Stage::Usb);
    led::set_radio(match &radio_mode {
        Some(RadioMode::Wifi(_)) => led::RADIO_WIFI,
        Some(RadioMode::Bluetooth { .. }) => led::RADIO_BLUETOOTH,
        None => led::RADIO_OFF,
    });
    if let Some(radio_mode) = radio_mode {
        spawner
            .spawn(radio_task(
                spawner,
                peripherals.TIMG1,
                peripherals.WIFI,
                rng,
                peripherals.BT,
                radio_mode,
                shared_commands,
            ))
            .unwrap();
    } else {
        #[cfg(not(feature = "chip-esp32"))]
        wifi::keep_off(rng, peripherals.ADC1);
        #[cfg(feature = "chip-s3")]
        clock::keep_fast(false);
        #[cfg(feature = "chip-esp32")]
        let _ = spawner.spawn(firmware::task(None, shared_commands));
    }
    #[cfg(feature = "chip-esp32")]
    let command_handler = commands::SharedDeviceHandler::new(shared_commands, passkey_ready);
    #[cfg(not(feature = "chip-esp32"))]
    let mut command_handler = commands::SharedDeviceHandler::new(shared_commands, passkey_ready);
    #[cfg(all(any(feature = "chip-s2", feature = "chip-s3"), feature = "passkey-store"))]
    let mut ctap_handler = commands::SharedDeviceHandler::new(shared_commands, passkey_ready);

    #[cfg(feature = "chip-c3")]
    if led_config::ENABLED {
        led::set_rgb_present(false);
        led::keep_dark(peripherals.GPIO8, esp_hal::gpio::Level::Low);
    }

    #[cfg(feature = "chip-c6")]
    if led_config::ENABLED {
        spawner.spawn(led::c6_rgb(peripherals.GPIO8, peripherals.RMT)).unwrap();
        led::keep_dark(peripherals.GPIO15, esp_hal::gpio::Level::High);
    }

    #[cfg(feature = "chip-s3")]
    if led_config::ENABLED {
        if flash_capacity > 4 * 1024 * 1024 {
            led::set_rgb_present(false);
            spawner.spawn(led::s3_single(peripherals.GPIO21)).unwrap();
        } else {
            led::set_rgb_present(true);
            spawner.spawn(led::s3_rgb(peripherals.GPIO21, peripherals.RMT)).unwrap();
        }
    }

    #[cfg(any(
        feature = "chip-c3",
        feature = "chip-c6",
        all(feature = "chip-s3", not(feature = "passkey-store"))
    ))]
    {
        use esp_hal::usb_serial_jtag::UsbSerialJtag;
        let (mut rx, _) = UsbSerialJtag::new(peripherals.USB_DEVICE)
            .into_async()
            .split();
        let _ = alloc::boxed::Box::pin(espcrypt_protocol::serve_lines::<12_288, 12_288, _, _, _>(
            &mut rx,
            &mut usb_jtag::Writer,
            &mut command_handler,
        ))
        .await;
    }

    #[cfg(feature = "chip-esp32")]
    {
        uart::start(peripherals.UART0, peripherals.GPIO1, peripherals.GPIO3);
        spawner.spawn(cable_task(command_handler)).unwrap();
    }

    #[cfg(all(feature = "chip-s2", feature = "passkey-store"))]
    alloc::boxed::Box::pin(usb_cdc::serve_composite(
        peripherals.USB0,
        peripherals.GPIO20,
        peripherals.GPIO19,
        &mut command_handler,
        &mut ctap_handler,
    ))
    .await;

    #[cfg(all(feature = "chip-s2", not(feature = "passkey-store")))]
    usb_cdc::serve(
        peripherals.USB0,
        peripherals.GPIO20,
        peripherals.GPIO19,
        &mut command_handler,
    )
    .await;

    #[cfg(all(feature = "chip-s3", feature = "passkey-store"))]
    esp_println::println!("ESPCRYPT_BOOT:usb-composite");

    #[cfg(all(feature = "chip-s3", feature = "passkey-store"))]
    alloc::boxed::Box::pin(usb_cdc::serve_composite(
        peripherals.USB0,
        peripherals.GPIO20,
        peripherals.GPIO19,
        &mut command_handler,
        &mut ctap_handler,
    ))
    .await;

    core::future::pending::<()>().await;
}
