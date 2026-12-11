#![no_std]
#![no_main]
#![feature(impl_trait_in_assoc_type)]

extern crate alloc;

use embassy_executor::Spawner;
use esp_hal::rng::Rng;
use esp_hal::timer::timg::TimerGroup;
use static_cell::StaticCell;

#[cfg(feature = "chip-s3")]
#[unsafe(link_section = ".dram2_uninit")]
static mut S3_RECLAIMED_HEAP: core::mem::MaybeUninit<[u8; 72 * 1024]> =
    core::mem::MaybeUninit::uninit();

#[cfg(feature = "chip-s2")]
#[unsafe(link_section = ".dram2_uninit")]
static mut S2_RECLAIMED_HEAP: core::mem::MaybeUninit<[u8; 128 * 1024]> =
    core::mem::MaybeUninit::uninit();

#[cfg(all(
    feature = "passkey-store",
    any(feature = "chip-s2", feature = "chip-s3")
))]
mod cbor;
mod commands;
mod crash;
mod diag;
#[cfg(all(
    feature = "passkey-store",
    any(feature = "chip-s2", feature = "chip-s3")
))]
mod ctap;
#[cfg(all(
    feature = "passkey-store",
    any(feature = "chip-s2", feature = "chip-s3")
))]
mod ctaphid;
#[cfg(all(
    feature = "passkey-store",
    any(feature = "chip-s2", feature = "chip-s3")
))]
mod fido_crypto;
#[cfg(all(
    feature = "passkey-store",
    any(feature = "chip-s2", feature = "chip-s3")
))]
mod resident;
mod storage;
#[cfg(feature = "chip-s3")]
mod sha_hw;
#[cfg(all(
    feature = "passkey-store",
    any(feature = "chip-s2", feature = "chip-s3")
))]
mod totp;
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
        Solid,
    }

    #[derive(Clone, Copy)]
    pub struct ActionConfig {
        pub color: [u8; 3],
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
mod wifi;
mod mdns;
mod remote;
#[cfg(any(feature = "chip-c3", feature = "chip-c6", feature = "chip-s3"))]
mod ble;

/// How much of the stack was never used, for `status`. The stack is shared by
/// every task: running past its end silently corrupts what is stored below
/// it, so this shows how close a request (over Bluetooth, say) came to that.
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

static SHARED_COMMANDS: StaticCell<commands::SharedDeviceCommands<esp_storage::FlashStorage>> =
    StaticCell::new();

#[cfg(not(any(
    feature = "chip-c3",
    feature = "chip-s2",
    feature = "chip-s3",
    feature = "chip-c6"
)))]
compile_error!("select exactly one chip feature: chip-c3, chip-s2, chip-s3, or chip-c6");

#[cfg(any(
    all(feature = "chip-c3", feature = "chip-s2"),
    all(feature = "chip-c3", feature = "chip-s3"),
    all(feature = "chip-c3", feature = "chip-c6"),
    all(feature = "chip-s2", feature = "chip-s3"),
    all(feature = "chip-s2", feature = "chip-c6"),
    all(feature = "chip-s3", feature = "chip-c6"),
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
    shared_commands: &'static commands::SharedDeviceCommands<esp_storage::FlashStorage>,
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

/// What the radio does: Wi-Fi (mirror and vaults over the network) or
/// Bluetooth LE (vaults for paired computers). One at a time.
enum RadioMode {
    Wifi((alloc::string::String, alloc::string::String, alloc::string::String, alloc::string::String)),
    Ble(alloc::string::String, alloc::string::String),
}

#[embassy_executor::task]
async fn radio_task(
    spawner: Spawner,
    timer_group: esp_hal::peripherals::TIMG1<'static>,
    wifi_radio: esp_hal::peripherals::WIFI<'static>,
    rng: Rng,
    mode: RadioMode,
    bt: esp_hal::peripherals::BT<'static>,
    shared_commands: &'static commands::SharedDeviceCommands<esp_storage::FlashStorage>,
) {
    embassy_time::Timer::after_secs(3).await;
    crash::stage(crash::Stage::RadioInit);
    crash::start_radio_log();
    let Some(radio) = wifi::init_radio(TimerGroup::new(timer_group).timer0, rng) else {
        return;
    };
    match mode {
    RadioMode::Ble(name, device_id) => {
        let _ = wifi_radio;
        crash::stage(crash::Stage::Wifi);
        let started = spawner.spawn(ble::ble_task(radio, bt, name, device_id, shared_commands)).is_ok();
        esp_println::println!("ESPCRYPT_BOOT:ble-{}", if started { "on" } else { "failed" });
    }
    RadioMode::Wifi(wifi_settings) => {
        let _ = bt;
        let (ssid, password, name, device_id) = wifi_settings;
        crash::stage(crash::Stage::Wifi);
        let started = wifi::start(
            &spawner,
            radio,
            rng,
            wifi_radio,
            wifi::Settings {
                ssid,
                password,
                name,
                device_id,
            },
            shared_commands,
        );
        esp_println::println!("ESPCRYPT_BOOT:wifi-{}", if started { "on" } else { "failed" });
    }
    }
    embassy_time::Timer::after_secs(60).await;
    shared_commands.lock().await.reset_wifi_boots();
    crash::stop_radio_log();
    crash::stage(crash::Stage::Stable);
}

#[esp_hal_embassy::main]
async fn main(spawner: Spawner) {
    stack::paint();
    esp_println::println!("ESPCRYPT_BOOT:main");
    let peripherals =
        esp_hal::init(esp_hal::Config::default().with_cpu_clock(esp_hal::clock::CpuClock::max()));
    esp_println::println!("ESPCRYPT_BOOT:hal");
    let rng = Rng::new(peripherals.RNG);
    #[cfg(feature = "chip-s3")]
    core::mem::forget(esp_hal::sha::Sha::new(peripherals.SHA));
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
        // 128 KB rather than 160: the rest goes to the stack, which a request
        // over Bluetooth needs most of (about 55 KB of the 73 KB it had).
        esp_alloc::heap_allocator!(size: 128 * 1024);
        unsafe {
            esp_alloc::HEAP.add_region(esp_alloc::HeapRegion::new(
                core::ptr::addr_of_mut!(S3_RECLAIMED_HEAP).cast::<u8>(),
                72 * 1024,
                esp_alloc::MemoryCapability::Internal.into(),
            ));
        }
    }
    #[cfg(feature = "chip-c3")]
    esp_alloc::heap_allocator!(size: 156 * 1024);
    #[cfg(feature = "chip-c6")]
    esp_alloc::heap_allocator!(size: 224 * 1024);

    crash::collect();
    crash::collect_log();
    esp_hal_embassy::init(timers.timer0);
    esp_println::println!("ESPCRYPT_BOOT:embassy");

    let mut flash = esp_storage::FlashStorage::new();
    #[cfg(feature = "chip-s3")]
    let flash_capacity = embedded_storage::ReadStorage::capacity(&flash);
    let (nvs_offset, nvs_size) = storage::nvs_region(&mut flash);
    let store = storage::PersistentStore::open(flash, nvs_offset, nvs_size).ok();
    esp_println::println!("ESPCRYPT_BOOT:storage");
    use esp_hal::gpio::{Input, InputConfig, Pull};
    #[cfg(feature = "chip-s3")]
    let boot_button = Input::new(
        peripherals.GPIO0,
        InputConfig::default().with_pull(Pull::Up),
    );
    #[cfg(not(feature = "chip-s3"))]
    let boot_button = Input::new(
        peripherals.GPIO9,
        InputConfig::default().with_pull(Pull::Up),
    );
    #[cfg(all(feature = "passkey-store", not(feature = "chip-s3")))]
    let passkey_button = Some(Input::new(
        peripherals.GPIO0,
        InputConfig::default().with_pull(Pull::Up),
    ));
    #[cfg(any(not(feature = "passkey-store"), feature = "chip-s3"))]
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
    let radio_mode = match commands.wifi_settings() {
        Some(wifi) => Some(RadioMode::Wifi(wifi)),
        None => commands.ble_settings().map(|(name, id)| RadioMode::Ble(name, id)),
    };
    let radio_mode = radio_mode.filter(|_| commands.radio_permitted());
    let shared_commands: &'static commands::SharedDeviceCommands<esp_storage::FlashStorage> =
        SHARED_COMMANDS.init(embassy_sync::mutex::Mutex::new(commands));
    #[cfg(all(
        feature = "passkey-store",
        any(feature = "chip-s2", feature = "chip-s3")
    ))]
    spawner.spawn(totp::trigger_task(shared_commands)).unwrap();
    spawner.spawn(watchdog_task(shared_commands)).unwrap();
    crash::stage(crash::Stage::Usb);
    if let Some(radio_mode) = radio_mode {
        spawner
            .spawn(radio_task(
                spawner,
                peripherals.TIMG1,
                peripherals.WIFI,
                rng,
                radio_mode,
                peripherals.BT,
                shared_commands,
            ))
            .unwrap();
    }
    let mut command_handler = commands::SharedDeviceHandler::new(shared_commands, passkey_ready);
    #[cfg(all(any(feature = "chip-s2", feature = "chip-s3"), feature = "passkey-store"))]
    let mut ctap_handler = commands::SharedDeviceHandler::new(shared_commands, passkey_ready);

    #[cfg(feature = "chip-c3")]
    if led_config::ENABLED {
        led::set_rgb_present(false);
        spawner.spawn(led::c3(peripherals.GPIO8)).unwrap();
    }

    #[cfg(feature = "chip-c6")]
    if led_config::ENABLED {
        led::set_rgb_present(true);
        spawner.spawn(led::c6_rgb(peripherals.GPIO8, peripherals.RMT)).unwrap();
        spawner.spawn(led::c6_status(peripherals.GPIO15)).unwrap();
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
        let (mut rx, mut tx) = UsbSerialJtag::new(peripherals.USB_DEVICE)
            .into_async()
            .split();
        let _ = alloc::boxed::Box::pin(espcrypt_protocol::serve_lines::<12_288, 12_288, _, _, _>(
            &mut rx,
            &mut tx,
            &mut command_handler,
        ))
        .await;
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
