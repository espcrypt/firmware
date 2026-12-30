//! The Bluetooth side of the listening tools: it hears what devices tell to
//! everybody. The scan is passive, so the board does not ask them for more, and
//! it never connects. It talks to the radio directly: the rest of Bluetooth is
//! for the app, and does not run then.

use embassy_time::Timer;
use embedded_io::Write;
use esp_wifi::{EspWifiController, ble::controller::BleConnector};

/// Start over; tell only of advertisements, twice; scan without asking, all
/// the time; begin, and tell every time that one is heard.
const BEGIN: [&[u8]; 5] = [
    &[1, 0x03, 0x0c, 0],
    &[1, 0x01, 0x0c, 8, 0, 0, 0, 0, 0, 0, 0, 0x20],
    &[1, 0x01, 0x20, 8, 2, 0, 0, 0, 0, 0, 0, 0],
    &[1, 0x0b, 0x20, 7, 0, 0xa0, 0, 0xa0, 0, 0, 0],
    &[1, 0x0c, 0x20, 2, 1, 0],
];
const STOP: &[u8] = &[1, 0x0c, 0x20, 2, 0, 0];
/// The longest packet of the radio.
const PACKET: usize = 260;

/// Sends a command and waits until the radio did it.
async fn tell(radio: &mut BleConnector<'_>, packet: &mut [u8], command: &[u8]) -> bool {
    if radio.write_all(command).is_err() {
        return false;
    }
    for _ in 0..100 {
        while let Ok(long @ 1..) = radio.next(packet) {
            // Command complete: how many more it takes, which one, and how it went.
            if let [4, 0x0e, _, _, low, high, state, ..] = packet[..long]
                && [low, high] == command[1..3]
            {
                return state == 0;
            }
        }
        Timer::after_millis(10).await;
    }
    false
}

/// Listens until nobody looks any more. False when the radio does not start.
pub async fn run(controller: &EspWifiController<'_>) -> bool {
    // Safe: with wireless off nothing else uses it.
    let mut radio = BleConnector::new(controller, unsafe { esp_hal::peripherals::BT::steal() });
    let mut packet = alloc::vec![0; PACKET];
    for command in BEGIN {
        if !tell(&mut radio, &mut packet, command).await {
            return false;
        }
    }
    while crate::sniff::wanted() == Some(true) {
        while let Ok(long @ 1..) = radio.next(&mut packet) {
            crate::sniff::advert(&packet[..long]);
        }
        Timer::after_millis(50).await;
    }
    tell(&mut radio, &mut packet, STOP).await;
    true
}
