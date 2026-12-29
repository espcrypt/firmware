//! The cable of a board without USB in the chip: another chip on the board
//! makes a serial port of UART0.

use core::{cell::RefCell, convert::Infallible};

use alloc::{format, vec::Vec};

use critical_section::Mutex;
use embassy_sync::{blocking_mutex::raw::CriticalSectionRawMutex, pipe::Pipe};
use embassy_time::Timer;
use embedded_io_async::Write;
use esp_hal::{
    Blocking, handler, peripherals as chip, ram,
    uart::{Config, RxConfig, Uart, UartInterrupt},
};
use espcrypt_protocol::frames::{Got, PIECE, Pieces};

/// The app knows the serial chip of these boards, and then talks this fast.
const BAUD: u32 = 460_800;

/// So many looks at the count take longer than it needs to be right again.
const SETTLES: usize = 32;

type Port = Uart<'static, Blocking>;

static PORT: Mutex<RefCell<Option<Port>>> = Mutex::new(RefCell::new(None));
/// How much the chip itself keeps.
const HOLDS: usize = 128;
/// What came in. The chip itself keeps no more than `HOLDS`.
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

/// How much the chip has for us. Its own count is wrong right after a read, a
/// known fault of the ESP32, and then what was read before came in again. The
/// places where it writes and reads are right, but the same when it is full as
/// when it is empty; only a count that stays tells those apart.
fn waiting() -> usize {
    let uart = chip::UART0::regs();
    let between = || {
        let status = uart.mem_rx_status().read();
        usize::from(status.mem_rx_wr_addr().bits().wrapping_sub(status.mem_rx_rd_addr().bits())) % HOLDS
    };
    let full = || uart.status().read().rxfifo_cnt().bits() > 0 && between() == 0;
    if (0..SETTLES).all(|_| full()) { HOLDS } else { between() }
}

/// Without room it is lost, and the app sends that piece again. At its end the
/// inbox takes only what still fits there, and the rest goes to its start.
fn keep(mut bytes: &[u8]) {
    while !bytes.is_empty()
        && let Ok(count) = INBOX.try_write(bytes)
    {
        bytes = &bytes[count..];
    }
}

#[handler]
#[ram]
fn arrived() {
    critical_section::with(|cs| {
        let mut port = PORT.borrow_ref_mut(cs);
        let Some(port) = port.as_mut() else {
            return;
        };
        let mut bytes = [0; HOLDS];
        for _ in 0..2 {
            let count = waiting();
            match port.read_buffered(&mut bytes[..count]) {
                Ok(count) => {
                    // Only once: what comes in meanwhile interrupts again.
                    keep(&bytes[..count]);
                    break;
                }
                // Noise on the line, and the error is gone now.
                Err(_) => {}
            }
        }
        bytes.fill(0);
        port.clear_interrupts(UartInterrupt::RxFifoFull | UartInterrupt::RxTimeout);
    });
}

/// What came in, as whole lines: the app sends long ones in pieces.
pub struct Reader {
    pieces: Pieces,
    input: [u8; 64],
    count: usize,
    at: usize,
    /// What a page of the protocol did not take yet.
    ready: Vec<u8>,
}

impl Reader {
    pub fn new() -> Self {
        Reader { pieces: Pieces::new(), input: [0; 64], count: 0, at: 0, ready: Vec::with_capacity(PIECE + 2) }
    }
}

impl embedded_io_async::ErrorType for Reader {
    type Error = Infallible;
}

impl embedded_io_async::Read for Reader {
    async fn read(&mut self, out: &mut [u8]) -> Result<usize, Infallible> {
        while self.ready.is_empty() {
            if self.at == self.count {
                self.input.fill(0);
                (self.count, self.at) = (INBOX.read(&mut self.input).await, 0);
            }
            while self.at < self.count && self.ready.len() < 64 {
                self.at += 1;
                let say = match self.pieces.push(self.input[self.at - 1]) {
                    Got::Nothing => continue,
                    Got::Byte { byte, cut } => {
                        self.ready.extend(cut.then_some(b'\n'));
                        self.ready.push(byte);
                        continue;
                    }
                    Got::Piece { number, text, cut, end } => {
                        self.ready.extend(cut.then_some(b'\n'));
                        self.ready.extend_from_slice(text);
                        self.ready.extend(end.then_some(b'\n'));
                        format!("~+{number:02x}\n")
                    }
                    Got::Bad => "~-\n".into(),
                };
                let _ = Writer.write_all(say.as_bytes()).await;
            }
        }
        let count = out.len().min(self.ready.len());
        out[..count].copy_from_slice(&self.ready[..count]);
        self.ready[..count].fill(0);
        self.ready.drain(..count);
        Ok(count)
    }
}

pub struct Writer;

impl embedded_io_async::ErrorType for Writer {
    type Error = Infallible;
}

impl Write for Writer {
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
