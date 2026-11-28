use heapless::Vec;

use embedded_io_async::{Read, Write};

use crate::{LineDecoder, LineEvent};

pub trait AsyncLineHandler<const RESPONSE_CAP: usize> {
    type Error;

    async fn handle(&mut self, request: &[u8]) -> Result<Vec<u8, RESPONSE_CAP>, Self::Error>;

    fn too_large(&mut self) -> Result<Vec<u8, RESPONSE_CAP>, Self::Error>;

    async fn after_response(&mut self) {}
}

#[derive(Debug)]
pub enum ServeError<ReadError, WriteError, HandlerError> {
    Read(ReadError),
    Write(WriteError),
    Handler(HandlerError),
}

pub async fn serve_lines<
    const REQUEST_CAP: usize,
    const RESPONSE_CAP: usize,
    Reader,
    Writer,
    Handler,
>(
    reader: &mut Reader,
    writer: &mut Writer,
    handler: &mut Handler,
) -> Result<(), ServeError<Reader::Error, Writer::Error, Handler::Error>>
where
    Reader: Read,
    Writer: Write,
    Handler: AsyncLineHandler<RESPONSE_CAP>,
{
    let mut decoder = LineDecoder::<REQUEST_CAP>::new();
    let mut input = [0u8; 128];
    loop {
        let count = reader.read(&mut input).await.map_err(ServeError::Read)?;
        if count == 0 {
            return Ok(());
        }
        for byte in &input[..count] {
            let mut response = match decoder.push(*byte) {
                LineEvent::None => continue,
                LineEvent::Line(line) => {
                    let response = handler.handle(line).await.map_err(ServeError::Handler)?;
                    decoder.consume_line();
                    response
                }
                LineEvent::Error(_) => handler.too_large().map_err(ServeError::Handler)?,
            };
            if let Err(error) = writer.write_all(&response).await {
                response.as_mut_slice().fill(0);
                return Err(ServeError::Write(error));
            }
            if let Err(error) = writer.write_all(b"\n").await {
                response.as_mut_slice().fill(0);
                return Err(ServeError::Write(error));
            }
            let flush_result = writer.flush().await;
            response.as_mut_slice().fill(0);
            flush_result.map_err(ServeError::Write)?;
            handler.after_response().await;
        }
        input.fill(0);
    }
}
