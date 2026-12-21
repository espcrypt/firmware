#[cfg(feature = "passkey-store")]
use crate::ctaphid;
use embassy_usb::{
    Builder, Config,
    class::cdc_acm::{CdcAcmClass, Receiver, Sender, State},
};
use embedded_io::{ErrorKind, ErrorType};
use embedded_io_async::{Read, Write};
use esp_hal::{
    otg_fs::{Usb, UsbDm, UsbDp, asynch::Driver},
    peripherals::USB0,
};
use espcrypt_protocol::AsyncLineHandler;

/// Tells the LED whether a computer set up the USB connection: a power-only
/// cable or charger never does.
struct DataLink;

impl embassy_usb::Handler for DataLink {
    fn enabled(&mut self, enabled: bool) {
        if !enabled {
            crate::led::set_usb_data(false);
        }
    }

    fn reset(&mut self) {
        crate::led::set_usb_data(false);
    }

    fn configured(&mut self, configured: bool) {
        crate::led::set_usb_data(configured);
    }
}

struct CdcReader<'d, D: embassy_usb::driver::Driver<'d>>(Receiver<'d, D>);
struct CdcWriter<'d, D: embassy_usb::driver::Driver<'d>>(Sender<'d, D>);

impl<'d, D: embassy_usb::driver::Driver<'d>> ErrorType for CdcReader<'d, D> {
    type Error = ErrorKind;
}

impl<'d, D: embassy_usb::driver::Driver<'d>> Read for CdcReader<'d, D> {
    async fn read(&mut self, buffer: &mut [u8]) -> Result<usize, Self::Error> {
        loop {
            match self.0.read_packet(buffer).await {
                Ok(0) => continue,
                Ok(count) => return Ok(count),
                Err(embassy_usb::driver::EndpointError::Disabled) => {
                    self.0.wait_connection().await;
                }
                Err(_) => return Err(ErrorKind::Other),
            }
        }
    }
}

impl<'d, D: embassy_usb::driver::Driver<'d>> ErrorType for CdcWriter<'d, D> {
    type Error = ErrorKind;
}

impl<'d, D: embassy_usb::driver::Driver<'d>> Write for CdcWriter<'d, D> {
    async fn write(&mut self, buffer: &[u8]) -> Result<usize, Self::Error> {
        let count = buffer.len().min(self.0.max_packet_size() as usize);
        self.0
            .write_packet(&buffer[..count])
            .await
            .map_err(|_| ErrorKind::Other)?;
        Ok(count)
    }

    async fn flush(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
}

#[cfg(not(feature = "passkey-store"))]
pub async fn serve<'d, Dp, Dm, H>(peripheral: USB0<'d>, dp: Dp, dm: Dm, handler: &mut H)
where
    Dp: UsbDp + 'd,
    Dm: UsbDm + 'd,
    H: AsyncLineHandler<12_288>,
{
    let mut endpoint_out_buffer = [0u8; 1024];
    let driver = Driver::new(
        Usb::new(peripheral, dp, dm),
        &mut endpoint_out_buffer,
        Default::default(),
    );
    let mut config = Config::new(0x303A, 0x4001);
    config.manufacturer = Some("espcrypt");
    config.product = Some("espcrypt lite");
    config.serial_number = None;
    config.max_power = 100;

    let mut config_descriptor = [0u8; 256];
    let mut bos_descriptor = [0u8; 64];
    let mut msos_descriptor = [0u8; 128];
    let mut control_buffer = [0u8; 64];
    let mut class_state = State::new();
    let mut data_link = DataLink;
    crate::led::set_usb_data(false);
    let mut builder = Builder::new(
        driver,
        config,
        &mut config_descriptor,
        &mut bos_descriptor,
        &mut msos_descriptor,
        &mut control_buffer,
    );
    builder.handler(&mut data_link);
    let class = CdcAcmClass::new(&mut builder, &mut class_state, 64);
    let mut usb = builder.build();
    let (sender, receiver) = class.split();
    let mut reader = CdcReader(receiver);
    let mut writer = CdcWriter(sender);

    let usb_run = usb.run();
    let command_run = espcrypt_protocol::serve_lines::<12_288, 12_288, _, _, _>(
        &mut reader,
        &mut writer,
        handler,
    );
    let _ = embassy_futures::join::join(usb_run, command_run).await;
}

#[cfg(feature = "passkey-store")]
pub trait CtapHandler {
    fn ctap_ready(&self) -> bool;
    fn wink(&self);
    async fn ctap(&mut self, request: &[u8]) -> alloc::vec::Vec<u8>;
}

#[cfg(feature = "passkey-store")]
async fn write_hid<'d, D: embassy_usb::driver::Driver<'d>, const N: usize>(
    writer: &mut embassy_usb::class::hid::HidWriter<'d, D, N>,
    channel: u32,
    command: u8,
    payload: &[u8],
) -> Result<(), ()> {
    let mut reports = [[0u8; ctaphid::PACKET_SIZE]; 36];
    let Some(count) = ctaphid::encode(channel, command, payload, &mut reports) else {
        return Err(());
    };
    for report in &reports[..count] {
        writer.write(report).await.map_err(|_| ())?;
    }
    Ok(())
}

#[cfg(feature = "passkey-store")]
async fn ctap_with_keepalive<'d, D, H>(
    reader: &mut embassy_usb::class::hid::HidReader<'d, D, 64>,
    writer: &mut embassy_usb::class::hid::HidWriter<'d, D, 64>,
    handler: &mut H,
    channel: u32,
    request: &[u8],
) -> alloc::vec::Vec<u8>
where
    D: embassy_usb::driver::Driver<'d>,
    H: CtapHandler,
{
    use embassy_futures::select::{Either, select};
    use embassy_time::Timer;

    let ctap = handler.ctap(request);
    let mut ctap = core::pin::pin!(ctap);
    let mut packet = [0u8; ctaphid::PACKET_SIZE];
    loop {
        match select(
            ctap.as_mut(),
            select(Timer::after_millis(100), reader.read(&mut packet)),
        )
        .await
        {
            Either::First(response) => return response,
            Either::Second(Either::First(())) => {
                if write_hid(writer, channel, ctaphid::KEEPALIVE, &[2])
                    .await
                    .is_err()
                {
                    return alloc::vec![0x7f];
                }
            }
            Either::Second(Either::Second(Ok(count))) => {
                if count >= 5 {
                    let packet_channel =
                        u32::from_be_bytes([packet[0], packet[1], packet[2], packet[3]]);
                    let command = packet[4];
                    if packet_channel == channel && command == ctaphid::CANCEL {
                        packet.fill(0);
                        return alloc::vec![0x2d];
                    }
                    if packet_channel != channel && command & 0x80 != 0 {
                        if write_hid(
                            writer,
                            packet_channel,
                            ctaphid::ERROR,
                            &[ctaphid::HidError::ChannelBusy as u8],
                        )
                        .await
                        .is_err()
                        {
                            return alloc::vec![0x7f];
                        }
                    }
                }
                packet.fill(0);
            }
            Either::Second(Either::Second(Err(_))) => return alloc::vec![0x7f],
        }
    }
}

#[cfg(feature = "passkey-store")]
const FIDO_REPORT_DESCRIPTOR: &[u8] = &[
    0x06, 0xd0, 0xf1, 0x09, 0x01, 0xa1, 0x01, 0x09, 0x20, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08,
    0x95, 0x40, 0x81, 0x02, 0x09, 0x21, 0x95, 0x40, 0x91, 0x02, 0xc0,
];

#[cfg(feature = "passkey-store")]
const KEYBOARD_REPORT_DESCRIPTOR: &[u8] = &[
    0x05, 0x01, 0x09, 0x06, 0xa1, 0x01, 0x05, 0x07, 0x19, 0xe0, 0x29, 0xe7, 0x15, 0x00, 0x25, 0x01,
    0x75, 0x01, 0x95, 0x08, 0x81, 0x02, 0x95, 0x01, 0x75, 0x08, 0x81, 0x01, 0x95, 0x06, 0x75, 0x08,
    0x15, 0x00, 0x25, 0x65, 0x05, 0x07, 0x19, 0x00, 0x29, 0x65, 0x81, 0x00, 0xc0,
];

/// HID modifier byte and usage for one character typed with the US layout.
#[cfg(feature = "passkey-store")]
fn key_usage(byte: u8) -> Option<(u8, u8)> {
    const SHIFT: u8 = 0x02;
    let plain = |usage: u8| Some((0, usage));
    let shifted = |usage: u8| Some((SHIFT, usage));
    match byte {
        b'a'..=b'z' => plain(0x04 + byte - b'a'),
        b'A'..=b'Z' => shifted(0x04 + byte - b'A'),
        b'1'..=b'9' => plain(0x1e + byte - b'1'),
        b'0' => plain(0x27),
        b'\n' => plain(0x28),
        b'\t' => plain(0x2b),
        b' ' => plain(0x2c),
        b'-' => plain(0x2d),
        b'_' => shifted(0x2d),
        b'=' => plain(0x2e),
        b'+' => shifted(0x2e),
        b'[' => plain(0x2f),
        b'{' => shifted(0x2f),
        b']' => plain(0x30),
        b'}' => shifted(0x30),
        b'\\' => plain(0x31),
        b'|' => shifted(0x31),
        b';' => plain(0x33),
        b':' => shifted(0x33),
        b'\'' => plain(0x34),
        b'"' => shifted(0x34),
        b'`' => plain(0x35),
        b'~' => shifted(0x35),
        b',' => plain(0x36),
        b'<' => shifted(0x36),
        b'.' => plain(0x37),
        b'>' => shifted(0x37),
        b'/' => plain(0x38),
        b'?' => shifted(0x38),
        b'!' => shifted(0x1e),
        b'@' => shifted(0x1f),
        b'#' => shifted(0x20),
        b'$' => shifted(0x21),
        b'%' => shifted(0x22),
        b'^' => shifted(0x23),
        b'&' => shifted(0x24),
        b'*' => shifted(0x25),
        b'(' => shifted(0x26),
        b')' => shifted(0x27),
        _ => None,
    }
}

#[cfg(feature = "passkey-store")]
const INSTALL_WINDOWS: &[u8] =
    b"powershell -nop -c irm https://raw.githubusercontent.com/espcrypt/manager/main/scripts/install-windows.ps1|iex
";
#[cfg(feature = "passkey-store")]
const INSTALL_MAC: &[u8] =
    b"curl -fsSL https://raw.githubusercontent.com/espcrypt/manager/main/scripts/install-macos.sh | bash
";

#[cfg(feature = "passkey-store")]
async fn press<'d, D: embassy_usb::driver::Driver<'d>>(
    keyboard: &mut embassy_usb::class::hid::HidWriter<'d, D, 8>,
    modifier: u8,
    usage: u8,
) {
    let _ = keyboard.write(&[modifier, 0, usage, 0, 0, 0, 0, 0]).await;
    embassy_time::Timer::after_millis(30).await;
    let _ = keyboard.write(&[0; 8]).await;
    embassy_time::Timer::after_millis(30).await;
}

#[cfg(feature = "passkey-store")]
async fn type_text<'d, D: embassy_usb::driver::Driver<'d>>(
    keyboard: &mut embassy_usb::class::hid::HidWriter<'d, D, 8>,
    text: &[u8],
) {
    for &byte in text {
        let Some((modifier, usage)) = key_usage(byte) else {
            continue;
        };
        let _ = keyboard.write(&[modifier, 0, usage, 0, 0, 0, 0, 0]).await;
        embassy_time::Timer::after_millis(8).await;
        let _ = keyboard.write(&[0; 8]).await;
        embassy_time::Timer::after_millis(8).await;
    }
}

#[cfg(feature = "passkey-store")]
pub async fn serve_composite<'d, Dp, Dm, H, C>(
    peripheral: USB0<'d>,
    dp: Dp,
    dm: Dm,
    handler: &mut H,
    ctap_handler: &mut C,
) where
    Dp: UsbDp + 'd,
    Dm: UsbDm + 'd,
    H: AsyncLineHandler<12_288>,
    C: CtapHandler,
{
    use embassy_futures::select::{Either, select};
    use embassy_usb::class::hid::{Config as HidConfig, HidReaderWriter, State as HidState};
    use espcrypt_protocol::{LineDecoder, LineEvent};

    let mut endpoint_out_buffer = [0u8; 1024];
    let driver = Driver::new(
        Usb::new(peripheral, dp, dm),
        &mut endpoint_out_buffer,
        Default::default(),
    );
    let product_id = if cfg!(feature = "passkey-only") {
        0x4af1
    } else {
        0x4af2
    };
    let mut config = Config::new(0x303a, product_id);
    let mac = esp_hal::efuse::Efuse::mac_address();
    let usb_serial = alloc::format!(
        "{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        mac[0],
        mac[1],
        mac[2],
        mac[3],
        mac[4],
        mac[5]
    );
    config.manufacturer = Some("espcrypt");
    config.product = Some(if cfg!(feature = "passkey-store") {
        "espcrypt"
    } else {
        "espcrypt lite"
    });
    config.serial_number = Some(&usb_serial);
    config.max_power = 100;

    let mut config_descriptor = [0u8; 256];
    let mut bos_descriptor = [0u8; 64];
    let mut msos_descriptor = [0u8; 128];
    let mut control_buffer = [0u8; 64];
    let mut cdc_state = State::new();
    let mut hid_state = HidState::new();
    let mut keyboard_state = HidState::new();
    let mut data_link = DataLink;
    crate::led::set_usb_data(false);
    let mut builder = Builder::new(
        driver,
        config,
        &mut config_descriptor,
        &mut bos_descriptor,
        &mut msos_descriptor,
        &mut control_buffer,
    );
    builder.handler(&mut data_link);
    let cdc = CdcAcmClass::new(&mut builder, &mut cdc_state, 64);
    let hid = HidReaderWriter::<_, 64, 64>::new(
        &mut builder,
        &mut hid_state,
        HidConfig {
            report_descriptor: FIDO_REPORT_DESCRIPTOR,
            request_handler: None,
            poll_ms: 5,
            max_packet_size: 64,
        },
    );
    let mut keyboard = embassy_usb::class::hid::HidWriter::<_, 8>::new(
        &mut builder,
        &mut keyboard_state,
        HidConfig {
            report_descriptor: KEYBOARD_REPORT_DESCRIPTOR,
            request_handler: None,
            poll_ms: 5,
            max_packet_size: 8,
        },
    );
    let mut usb = builder.build();
    let (sender, receiver) = cdc.split();
    let (mut hid_reader, mut hid_writer) = hid.split();
    let mut reader = CdcReader(receiver);
    let mut writer = CdcWriter(sender);

    let usb_run = usb.run();
    // The serial commands of the app and the security key run side by side:
    // a long command (an unlock derives its key for seconds) must not leave
    // the browser's security-key requests unanswered, or Windows gives up.
    // One USB error (the computer closing the serial port, a suspend, a reset)
    // ends a session of either; it then starts over instead of stopping.
    let cdc_service = async {
        loop {
            let session = async {
                let mut line_decoder = LineDecoder::<12_288>::new();
                let mut cdc_input = [0u8; 128];
                loop {
                    let count = match reader.read(&mut cdc_input).await {
                        Ok(count) => count,
                        Err(_) => return,
                    };
                    {
                        for byte in &cdc_input[..count] {
                            let mut response = match line_decoder.push(*byte) {
                                LineEvent::None => continue,
                                LineEvent::Line(line) => {
                                    crate::totp::note_app();
                                    let result = handler.handle(line).await;
                                    line_decoder.consume_line();
                                    match result {
                                        Ok(response) => response,
                                        Err(_) => return,
                                    }
                                }
                                LineEvent::Error(_) => match handler.too_large() {
                                    Ok(response) => response,
                                    Err(_) => return,
                                },
                            };
                            if writer.write_all(response.as_slice()).await.is_err()
                                || writer.write_all(b"\n").await.is_err()
                            {
                                response.as_mut_slice().fill(0);
                                return;
                            }
                            let flush = writer.flush().await;
                            response.as_mut_slice().fill(0);
                            if flush.is_err() {
                                return;
                            }
                            handler.after_response().await;
                        }
                        cdc_input[..count].fill(0);
                    }
                }
            };
            session.await;
            embassy_time::Timer::after_millis(50).await;
        }
    };
    let hid_service = async {
        let handler = &mut *ctap_handler;
        loop {
            let session = async {
                let mut hid_packet = [0u8; ctaphid::PACKET_SIZE];
                let mut assembler = ctaphid::Reassembler::new();
                let mut latest_channel = 0u32;
                let mut reports = [[0u8; ctaphid::PACKET_SIZE]; 36];
                loop {
                    match hid_reader.read(&mut hid_packet).await {
                        Err(embassy_usb::class::hid::ReadError::Disabled) => {
                            hid_reader.ready().await;
                        }
                        Err(_) => return,
                        Ok(count) => {
                            let result = assembler.push(&hid_packet[..count]);
                            // Keep a request that is still arriving (more packets follow) and one that
                            // another channel interrupted; start over after anything else. Resetting
                            // after the first packet dropped every request longer than one packet:
                            // MakeCredential and GetAssertion never got an answer.
                            let preserve_assembly =
                                matches!(result, Ok(None) | Err(ctaphid::HidError::ChannelBusy));
                            match result {
                                Ok(Some(message)) => {
                                    let cid = message.channel;
                                    let suppress_response = message.command == ctaphid::CANCEL;
                                    let mut response_command = message.command;
                                    let response = if cid == 0
                                        || (cid == ctaphid::BROADCAST_CHANNEL
                                            && message.command != ctaphid::INIT)
                                    {
                                        response_command = ctaphid::ERROR;
                                        alloc::vec![ctaphid::HidError::InvalidChannel as u8]
                                    } else if message.command != ctaphid::INIT
                                        && !handler.ctap_ready()
                                    {
                                        response_command = ctaphid::ERROR;
                                        alloc::vec![ctaphid::HidError::Other as u8]
                                    } else {
                                        match message.command {
                                            ctaphid::INIT => {
                                                if message.payload.len() != 8 {
                                                    response_command = ctaphid::ERROR;
                                                    alloc::vec![
                                                        ctaphid::HidError::InvalidLength as u8
                                                    ]
                                                } else {
                                                    let new_cid = if cid
                                                        == ctaphid::BROADCAST_CHANNEL
                                                    {
                                                        latest_channel =
                                                            ctaphid::next_channel(latest_channel);
                                                        latest_channel
                                                    } else {
                                                        cid
                                                    };
                                                    let mut payload = [0u8; 17];
                                                    if !ctaphid::init_reply(
                                                        message.payload,
                                                        new_cid,
                                                        &mut payload,
                                                    ) {
                                                        response_command = ctaphid::ERROR;
                                                        alloc::vec![ctaphid::HidError::Other as u8]
                                                    } else {
                                                        payload.to_vec()
                                                    }
                                                }
                                            }
                                            ctaphid::PING => message.payload.to_vec(),
                                            ctaphid::WINK => {
                                                handler.wink();
                                                alloc::vec![]
                                            }
                                            ctaphid::CBOR => {
                                                ctap_with_keepalive(
                                                    &mut hid_reader,
                                                    &mut hid_writer,
                                                    handler,
                                                    cid,
                                                    message.payload,
                                                )
                                                .await
                                            }
                                            ctaphid::CANCEL => alloc::vec![],
                                            _ => {
                                                response_command = ctaphid::ERROR;
                                                alloc::vec![ctaphid::HidError::InvalidCommand as u8]
                                            }
                                        }
                                    };
                                    if !suppress_response {
                                        if let Some(report_count) = ctaphid::encode(
                                            cid,
                                            response_command,
                                            &response,
                                            &mut reports,
                                        ) {
                                            for report in &reports[..report_count] {
                                                if hid_writer.write(report).await.is_err() {
                                                    return;
                                                }
                                            }
                                        }
                                    }
                                }
                                Ok(None) => {}
                                Err(error) => {
                                    let cid = if count >= 4 {
                                        u32::from_be_bytes([
                                            hid_packet[0],
                                            hid_packet[1],
                                            hid_packet[2],
                                            hid_packet[3],
                                        ])
                                    } else {
                                        ctaphid::BROADCAST_CHANNEL
                                    };
                                    let payload = [error as u8];
                                    if let Some(count) =
                                        ctaphid::encode(cid, ctaphid::ERROR, &payload, &mut reports)
                                    {
                                        for report in &reports[..count] {
                                            if hid_writer.write(report).await.is_err() {
                                                return;
                                            }
                                        }
                                    }
                                }
                            }
                            if !preserve_assembly {
                                assembler.reset();
                            }
                            hid_packet.fill(0);
                        }
                    }
                }
            };
            session.await;
            embassy_time::Timer::after_millis(50).await;
        }
    };
    let typing = async {
        use crate::totp::Typing;
        const GUI: u8 = 0x08;
        loop {
            match crate::totp::next_typing().await {
                Typing::Text(mut text) => {
                    if keyboard.write(&[0; 8]).await.is_ok() {
                        type_text(&mut keyboard, &text).await;
                    }
                    zeroize::Zeroize::zeroize(text.as_mut_slice());
                }
                // No quotes in these lines: on the US-International layout they
                // are dead keys and would change the next letter.
                Typing::Install { mac: false } => {
                    let _ = keyboard.write(&[0; 8]).await;
                    press(&mut keyboard, GUI, 0x15).await; // Win+R
                    embassy_time::Timer::after_millis(900).await;
                    type_text(&mut keyboard, INSTALL_WINDOWS).await;
                }
                Typing::Install { mac: true } => {
                    let _ = keyboard.write(&[0; 8]).await;
                    press(&mut keyboard, GUI, 0x2c).await; // Cmd+Space: Spotlight
                    embassy_time::Timer::after_millis(900).await;
                    type_text(&mut keyboard, b"terminal
").await;
                    embassy_time::Timer::after_millis(3_500).await;
                    type_text(&mut keyboard, INSTALL_MAC).await;
                }
            }
        }
    };
    let _ = embassy_futures::join::join4(usb_run, cdc_service, hid_service, typing).await;
}
