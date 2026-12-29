//! The cable of a board without USB in the chip: another chip on the board
//! makes a serial port of UART0.

use core::{cell::RefCell, convert::Infallible};

use critical_section::Mutex;
use embassy_sync::{blocking_mutex::raw::CriticalSectionRawMutex, pipe::Pipe};
use embassy_time::Timer;
use esp_hal::{
    Blocking, handler, peripherals as chip, ram,
    uart::{Config, RxConfig, Uart, UartInterrupt},
};

/// The app knows the serial chip of these boards, and then talks this fast.
const BAUD: u32 = 460_800;

type Port = Uart<'static, Blocking>;

static PORT: Mutex<RefCell<Option<Port>>> = Mutex::new(RefCell::new(None));
/// What came in. The chip itself keeps no more than 128 bytes.
static INBOX: Pipe<CriticalSectionRawMutex, 4096> = Pipe::new();

pub fn start(uart: chip::UART0<'static>, tx: chip::GPIO1<'static>, rx: chip::GPIO3<'static>) {
    let receive = RxConfig::default().with_fifo_full_threshold(32).with_timeout(4);
    let config = Config::default().with_baudrate(BAUD).with_rx(receive);
    let Ok(port) = Uart::new(uart, config) else {
        return;
    };
    let mut port = port.with_tx(tx).with_rx(rx);
    port.set_interrupt_handler(arrived);
    critical_section::with(|cs| {
        port.listen(UartInterrupt::RxFifoFull | UartInterrupt::RxTimeout);
        PORT.borrow_ref_mut(cs).replace(port);
    });
}

#[handler]
#[ram]
fn arrived() {
    critical_section::with(|cs| {
        let mut port = PORT.borrow_ref_mut(cs);
        let Some(port) = port.as_mut() else {
            return;
        };
        let mut bytes = [0; 64];
        loop {
            match port.read_buffered(&mut bytes) {
                Ok(0) => break,
                // Without room a line is not whole; the app then asks again.
                Ok(count) => drop(INBOX.try_write(&bytes[..count])),
                // Noise on the line, and the error is gone now.
                Err(_) => {}
            }
        }
        bytes.fill(0);
        port.clear_interrupts(UartInterrupt::RxFifoFull | UartInterrupt::RxTimeout);
    });
}

pub fn reader() -> &'static Pipe<CriticalSectionRawMutex, 4096> {
    &INBOX
}

pub struct Writer;

impl embedded_io_async::ErrorType for Writer {
    type Error = Infallible;
}

impl embedded_io_async::Write for Writer {
    async fn write(&mut self, bytes: &[u8]) -> Result<usize, Infallible> {
        loop {
            let sent = critical_section::with(|cs| {
                let mut port = PORT.borrow_ref_mut(cs);
                let Some(port) = port.as_mut() else {
                    return Some(bytes.len());
                };
                if port.write_ready() { port.write(&bytes[..bytes.len().min(64)]).ok() } else { None }
            });
            if let Some(sent) = sent.filter(|sent| *sent > 0 || bytes.is_empty()) {
                return Ok(sent);
            }
            Timer::after_millis(1).await;
        }
    }

    async fn flush(&mut self) -> Result<(), Infallible> {
        Ok(())
    }
}
