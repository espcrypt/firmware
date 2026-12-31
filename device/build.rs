use std::{collections::BTreeMap, env, fs, path::PathBuf};

fn main() {
    recovery();
    let path = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap())
        .join("../config/firmware.toml");
    println!("cargo:rerun-if-changed={}", path.display());
    println!("cargo:rerun-if-changed=ld");
    let source = fs::read_to_string(path).expect("could not read config/firmware.toml");
    let values = parse(&source);
    let firmware_name = if env::var_os("CARGO_FEATURE_CHIP_ESP32").is_some() {
        format!("{} cyd", get(&values, "firmware.name"))
    } else if env::var_os("CARGO_FEATURE_PASSKEY_STORE").is_some() {
        get(&values, "firmware.name").to_owned()
    } else {
        format!("{} lite", get(&values, "firmware.name"))
    };
    println!("cargo:rustc-env=ESPCRYPT_FIRMWARE_NAME={firmware_name}");
    let enabled = get(&values, "led.enabled");
    let brightness_key = if env::var_os("CARGO_FEATURE_CHIP_S3").is_some() { "led.brightness_esp32s3" } else { "led.brightness_other" };
    let brightness: u8 = get(&values, brightness_key).parse().expect("LED brightness must be between 0 and 255");
    let mut output = format!(
        "pub const ENABLED: bool = {enabled};\npub const BRIGHTNESS: u8 = {brightness};\n"
    );
    let charger: u8 = get(&values, "led.brightness_charger").parse().expect("LED brightness must be between 0 and 255");
    output.push_str(&format!("pub const CHARGER_BRIGHTNESS: u8 = {};\n", charger.min(brightness)));
    for (chip, key) in [
        ("ESP32C3", "led.gpio_esp32c3"),
        ("ESP32C6", "led.gpio_esp32c6"),
        ("ESP32C6_STATUS", "led.gpio_esp32c6_status"),
        ("ESP32S2", "led.gpio_esp32s2"),
        ("ESP32S3", "led.gpio_esp32s3"),
    ] {
        let pin: u8 = get(&values, key).parse().expect("LED GPIO must be between 0 and 255");
        output.push_str(&format!("pub const GPIO_{chip}: u8 = {pin};\n"));
    }
    for (chip, key) in [("ESP32S3", "led.rgb_order_esp32s3"), ("ESP32C6", "led.rgb_order_esp32c6")] {
        let rgb = match get(&values, key) {
            "rgb" => true,
            "grb" => false,
            _ => panic!("{key} must be rgb or grb"),
        };
        output.push_str(&format!("pub const RGB_ORDER_{chip}: bool = {rgb};\n"));
    }
    for action in [
        "locked",
        "unlocked",
        "no_passphrase",
        "unlocking",
        "backup_sync",
        "updating",
        "boot_confirm",
        "wrong_passphrase",
        "wireless",
        "bluetooth",
        "radio_off",
    ] {
        let color = parse_color(get(&values, &format!("led.actions.{action}.color")));
        let second = values.get(&format!("led.actions.{action}.second")).map_or(color, |value| parse_color(value));
        let pattern = get(&values, &format!("led.actions.{action}.pattern"));
        if !["slow_blink", "fast_blink", "blink", "triple_pulse", "double_pulse", "breathe", "pulse", "fast_pulse", "fast_fade", "slow_fade", "solid"].contains(&pattern) {
            panic!("unsupported LED pattern for actions.{action}.pattern");
        }
        let constant = action.to_ascii_uppercase();
        output.push_str(&format!(
            "pub const {constant}: ActionConfig = ActionConfig {{ color: {color:?}, second: {second:?}, pattern: Pattern::{} }};\n",
            pattern_variant(pattern)
        ));
    }
    let out = PathBuf::from(env::var("OUT_DIR").unwrap()).join("led_config.rs");
    fs::write(out, output).expect("could not write generated LED configuration");
}

/// The packed recovery that package.py made; without one the firmware is
/// built without, and does not change where a board keeps things.
fn recovery() {
    println!("cargo:rerun-if-env-changed=ESPCRYPT_RECOVERY");
    let image = env::var_os("ESPCRYPT_RECOVERY").map(|path| {
        println!("cargo:rerun-if-changed={}", PathBuf::from(&path).display());
        fs::read(path).expect("could not read the packed recovery")
    });
    let out = PathBuf::from(env::var("OUT_DIR").unwrap()).join("recovery.bin");
    fs::write(out, image.unwrap_or_default()).expect("could not write the packed recovery");
}

fn parse(source: &str) -> BTreeMap<String, String> {
    let mut section = String::new();
    let mut values = BTreeMap::new();
    for line in source.lines().map(str::trim).filter(|line| !line.is_empty() && !line.starts_with('#')) {
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].to_owned();
            continue;
        }
        let (key, value) = line.split_once('=').expect("invalid LED config entry");
        values.insert(format!("{}.{}", section, key.trim()), value.trim().trim_matches('"').to_owned());
    }
    values
}

fn get<'a>(values: &'a BTreeMap<String, String>, key: &str) -> &'a str {
    values.get(key).unwrap_or_else(|| panic!("missing {key} in config/firmware.toml"))
}

fn parse_color(value: &str) -> [u8; 3] {
    let hex = value.strip_prefix('#').expect("LED color must use #RRGGBB format");
    assert_eq!(hex.len(), 6, "LED color must use #RRGGBB format");
    [
        u8::from_str_radix(&hex[0..2], 16).expect("invalid LED color"),
        u8::from_str_radix(&hex[2..4], 16).expect("invalid LED color"),
        u8::from_str_radix(&hex[4..6], 16).expect("invalid LED color"),
    ]
}

fn pattern_variant(value: &str) -> &'static str {
    match value {
        "slow_blink" => "SlowBlink",
        "fast_blink" => "FastBlink",
        "blink" => "Blink",
        "triple_pulse" => "TriplePulse",
        "double_pulse" => "DoublePulse",
        "breathe" => "Breathe",
        "pulse" => "Pulse",
        "fast_pulse" => "FastPulse",
        "fast_fade" => "FastFade",
        "slow_fade" => "SlowFade",
        "solid" => "Solid",
        _ => unreachable!(),
    }
}
