//! The memory card for a computer: the app shows its files, sends some and
//! fetches some, and uses a file on it as the disk of a vault. Only while the
//! board is open.

use alloc::{boxed::Box, string::ToString};

use embassy_time::{Duration, Instant};
use espcrypt_touch::board::{File as Row, Job, Problem, Reply};

use super::*;
use crate::card::{self, Blocks};

/// What goes over in one go: in the answer it is there a few times.
const PIECE: usize = 4096;
/// A computer that did nothing with its vault for so long can lose it to
/// another one.
const HELD: Duration = Duration::from_secs(60);
/// The board knows of so many at once where they are; more only costs time.
const VAULTS: usize = 4;
/// So much of a list goes in one answer.
const LIST: usize = 4 * 1024;

fn why(problem: Problem) -> &'static str {
    match problem {
        Problem::NoCard => "there is no memory card in the board",
        Problem::OtherCard => "the board cannot read this memory card: it needs FAT32",
        Problem::Exists => "something with this name is on the card already",
        Problem::Full => "the memory card is full",
        Problem::Memory => "not enough free memory; try again",
        Problem::NotUsable => "this name or file cannot be used on the card",
        // Nothing is decrypted here, so it only means the next.
        Problem::OtherKey => "another computer uses this file",
        Problem::Damaged | Problem::BadFile => "this file on the card is not whole",
        _ => "this did not work on the memory card",
    }
}

/// The name, the size or -1 for a folder, and when it was changed.
fn about(row: &Row) -> Value {
    serde_json::json!([row.name, if row.folder { -1 } else { i64::from(row.bytes) }, card::when(row)])
}

/// What a computer sent. Without the memory for it the computer hears that and
/// sends it again.
fn sent(text: &str) -> card::Result<Vec<u8>> {
    let mut bytes = buffer(base64::decoded_len_estimate(text.len()))?;
    let count = STANDARD.decode_slice(text, &mut bytes).map_err(|_| Problem::NotUsable)?;
    bytes.truncate(count);
    Ok(bytes)
}

fn told(bytes: &[u8]) -> card::Result<Value> {
    let mut text = String::new();
    let long = base64::encoded_len(bytes.len(), true).ok_or(Problem::Memory)?;
    text.try_reserve_exact(long).map_err(|_| Problem::Memory)?;
    STANDARD.encode_string(bytes, &mut text);
    Ok(Value::String(text))
}

fn buffer(count: usize) -> card::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(count).map_err(|_| Problem::Memory)?;
    bytes.resize(count, 0);
    Ok(bytes)
}

fn most(wanted: Option<f64>) -> usize {
    wanted.map_or(PIECE, |wanted| (wanted.max(0.0) as usize).min(PIECE))
}

impl<T: esp_nvs::platform::Platform> DeviceCommands<T> {
    pub(super) async fn on_card(&mut self, request: &Request<'_>) -> (bool, Option<&'static str>, Value) {
        match self.do_on_card(request).await {
            Ok(answer) => (true, None, answer),
            Err(problem) => (false, Some(why(problem)), Value::Null),
        }
    }

    async fn do_on_card(&mut self, request: &Request<'_>) -> card::Result<Value> {
        let path = request.app.as_deref().unwrap_or("");
        let at = u32::try_from(request.offset.unwrap_or(0)).map_err(|_| Problem::TooLarge)?;
        let size = request.size;
        let bytes = || sent(request.data.as_deref().unwrap_or(""));
        let job = |job| Box::pin(card::job(job, Default::default()));
        let reply = match request.label.as_deref().unwrap_or("") {
            "space" => {
                let (free, total) = Box::pin(card::room()).await?;
                return Ok(serde_json::json!({ "free": free, "total": total }));
            }
            "list" => {
                let (mut out, mut room) = (Vec::new(), LIST);
                let next = Box::pin(card::show_folder(path, at as usize, |row| {
                    let cost = row.name.len() + 40;
                    let fits = cost <= room;
                    if fits {
                        room -= cost;
                        out.push(about(&row));
                    }
                    fits
                }))
                .await?;
                return Ok(serde_json::json!({ "rows": out, "next": next }));
            }
            "look" => {
                let row = Box::pin(card::look_at(path)).await?;
                return Ok(row.map_or(Value::Null, |row| about(&row)));
            }
            "read" => {
                let (part, size) = Box::pin(card::read_part(path, at, most(size))).await?;
                let part = Zeroizing::new(part);
                return Ok(serde_json::json!({ "data": told(&part)?, "size": size }));
            }
            "write" => {
                Box::pin(card::add_part(path, at, &bytes()?)).await?;
                return Ok(Value::Null);
            }
            "grow" => {
                let size = size.filter(|size| (0.0..=f64::from(u32::MAX)).contains(size)).ok_or(Problem::TooLarge)?;
                let now = Box::pin(card::grow(path, at, size as u32)).await?;
                return Ok(serde_json::json!({ "size": now }));
            }
            // A vault as a disk. With a new sector for its mark it is taken,
            // which a computer that is busy with it does not allow.
            "disk" => {
                let sector = bytes()?;
                if !sector.is_empty() {
                    let file = path.split('?').next().unwrap_or("");
                    let busy = |(blocks, since): &(Blocks, Instant)| blocks.of(file) && !blocks.is(path) && since.elapsed() < HELD;
                    if self.kept.vaults.iter().any(busy) {
                        return Err(Problem::OtherKey);
                    }
                    Box::pin(Blocks::open(file)).await?.write(card::MARK_AT, &sector).await?;
                    self.kept.vaults.retain(|(blocks, _)| !blocks.of(file));
                }
                return Ok(serde_json::json!({ "size": self.blocks(path).await?.bytes }));
            }
            "free" => {
                self.kept.vaults.retain(|(blocks, _)| !blocks.is(path));
                return Ok(Value::Null);
            }
            "get" => {
                // Who reads from the start may find another file with this name.
                if at == 0 && !path.contains('?') {
                    self.kept.blocks = None;
                }
                let blocks = self.blocks(path).await?;
                let mut part = Zeroizing::new(buffer(most(size))?);
                let read = blocks.read(at, &mut part).await;
                self.known(path, read)?;
                return told(&part);
            }
            "put" => {
                let bytes = bytes()?;
                let written = self.blocks(path).await?.write(at, &bytes).await;
                self.known(path, written)?;
                return Ok(Value::Null);
            }
            "folder" => job(Job::MakeFolder(path.into())).await,
            "rename" => {
                let name = request.data.as_deref().unwrap_or("").to_string();
                job(Job::RenameFile { file: path.into(), name }).await
            }
            "move" => {
                let to = request.data.as_deref().unwrap_or("").to_string();
                job(Job::Carry { files: alloc::vec![path.into()], to, keep: false }).await
            }
            "delete" => job(Job::DeleteFiles(alloc::vec![path.into()])).await,
            _ => return Err(Problem::Other),
        };
        match reply {
            Reply::Done => Ok(Value::Null),
            Reply::Failed(problem) => Err(problem),
            _ => Err(Problem::Other),
        }
    }

    async fn blocks(&mut self, path: &str) -> card::Result<&mut Blocks> {
        if path.contains('?') {
            if !self.kept.vaults.iter().any(|(blocks, _)| blocks.is(path)) {
                let blocks = Box::pin(Blocks::open(path)).await?;
                let vaults = &mut self.kept.vaults;
                if vaults.len() >= VAULTS
                    && let Some((oldest, _)) = vaults.iter().enumerate().min_by_key(|(_, (_, since))| *since)
                {
                    vaults.swap_remove(oldest);
                }
                vaults.push((blocks, Instant::now()));
            }
            let (blocks, since) = self.kept.vaults.iter_mut().find(|(blocks, _)| blocks.is(path)).ok_or(Problem::Other)?;
            *since = Instant::now();
            return Ok(blocks);
        }
        if !self.kept.blocks.as_ref().is_some_and(|blocks| blocks.is(path)) {
            self.kept.blocks = Some(Box::pin(Blocks::open(path)).await?);
        }
        self.kept.blocks.as_mut().ok_or(Problem::Other)
    }

    /// After a mistake nothing is sure: it can be another card by now, so the
    /// next question looks for the file, and at its mark, again.
    fn known(&mut self, path: &str, result: card::Result<()>) -> card::Result<()> {
        if result.is_err() {
            if path.contains('?') { self.kept.vaults.retain(|(blocks, _)| !blocks.is(path)) } else { self.kept.blocks = None }
        }
        result
    }
}
