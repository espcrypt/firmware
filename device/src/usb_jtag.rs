//! Replies over the chip's own USB serial port. The writer of esp-hal takes an
//! old "buffer empty" interrupt for a new one and then writes into a buffer
//! that is still on its way; those bytes are lost. A reply without its end of
//! line keeps the computer waiting. Here the buffer itself is asked.

use core::convert::Infallible;
use embassy_time::Timer;
use esp_hal::peripherals::USB_DEVICE;

const PACKET: usize = 64;

pub struct Writer;

impl Writer {
    async fn free(&self) {
        let mut tries = 0u32;
        while USB_DEVICE::regs().ep1_conf().read().serial_in_ep_data_free().bit_is_clear() {
            // Taken within microseconds, unless nobody reads.
            tries += 1;
            if tries < 200 {
                embassy_futures::yield_now().await;
            } else {
                Timer::after_millis(1).await;
            }
        }
    }
}

impl embedded_io_async::ErrorType for Writer {
    type Error = Infallible;
}

impl embedded_io_async::Write for Writer {
    async fn write(&mut self, bytes: &[u8]) -> Result<usize, Infallible> {
        let packet = &bytes[..bytes.len().min(PACKET)];
        if packet.is_empty() {
            return Ok(0);
        }
        self.free().await;
        let usb = USB_DEVICE::regs();
        for byte in packet {
            usb.ep1().write(|w| unsafe { w.rdwr_byte().bits(*byte) });
        }
        usb.ep1_conf().modify(|_, w| w.wr_done().set_bit());
        Ok(packet.len())
    }

    async fn flush(&mut self) -> Result<(), Infallible> {
        self.free().await;
        Ok(())
    }
}
