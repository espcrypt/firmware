use serde_json::Value;

#[cfg(feature = "chip-s3")]
pub fn chip_temperature() -> Option<f32> {
    const CONTROL: *mut u32 = 0x6000_8850 as *mut u32;
    const CLOCK_GATE: *mut u32 = 0x6000_8904 as *mut u32;
    const READY: u32 = 1 << 8;
    const POWER_UP: u32 = 1 << 22;
    const POWER_UP_FORCE: u32 = 1 << 23;
    const DUMP_OUT: u32 = 1 << 24;

    unsafe {
        CLOCK_GATE.write_volatile(CLOCK_GATE.read_volatile() | 1 << 29);
        CONTROL.write_volatile(CONTROL.read_volatile() | POWER_UP | POWER_UP_FORCE);
        esp_hal::delay::Delay::new().delay_micros(300);
        CONTROL.write_volatile(CONTROL.read_volatile() | DUMP_OUT);
        let mut value = None;
        for _ in 0..1000 {
            let control = CONTROL.read_volatile();
            if control & READY != 0 {
                value = Some(0.4386 * (control & 0xff) as f32 - 20.52);
                break;
            }
            esp_hal::delay::Delay::new().delay_micros(1);
        }
        CONTROL.write_volatile(CONTROL.read_volatile() & !DUMP_OUT);
        value
    }
}

pub fn report() -> Value {
    #[cfg(feature = "chip-s3")]
    {
        let (idle, ticks) = esp_wifi::cpu_load::take();
        serde_json::json!({
            "chipTemp": chip_temperature(),
            "cpuIdlePercent": (ticks > 0).then(|| idle * 100 / ticks),
            "bleSleep": esp_wifi::ble::modem_sleep_stats(),
        })
    }
    #[cfg(feature = "chip-esp32")]
    {
        serde_json::json!({ "pauseRefused": crate::wifi::refused() })
    }
    #[cfg(not(any(feature = "chip-s3", feature = "chip-esp32")))]
    {
        Value::Null
    }
}
