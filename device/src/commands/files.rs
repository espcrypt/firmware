//! The memory card for a computer: the app shows its files, sends some and
//! fetches some, and uses a file on it as the disk of a vault. Only while the
//! board is open.

use alloc::{boxed::Box, string::ToString};

use espcrypt_touch::board::{Job, Problem, Reply};

use super::*;
use crate::card::{self, Blocks};

/// What goes over in one go: in the answer it is there a few times.
const PIECE: usize = 4096;
/// So much of a list fits in an answer.
const LIST: usize = 6 * 1024;

fn why(problem: Problem) -> &'static str {
    match problem {
        Problem::NoCard => "there is no memory card in the board",
        Problem::OtherCard => "the board cannot read this memory card: it needs FAT32",
        Problem::Exists => "something with this name is on the card already",
        Problem::Full => "the memory card is full",
        Problem::Memory => "not enough free memory; try again",
        Problem::NotUsable => "this name or file cannot be used on the card",
        Problem::Damaged | Problem::BadFile => "this file on the card is not whole",
        _ => "this did not work on the memory card",
    }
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
        let bytes = || STANDARD.decode(request.data.as_deref().unwrap_or("")).map_err(|_| Problem::NotUsable);
        let job = |job| Box::pin(card::job(job, Default::default()));
        let reply = match request.label.as_deref().unwrap_or("") {
            "space" => {
                let (free, total) = Box::pin(card::room()).await?;
                return Ok(serde_json::json!({ "free": free, "total": total }));
            }
            "list" => {
                let (rows, total) = Box::pin(card::show_folder(path, at as usize, 60)).await?;
                let (mut out, mut room) = (Vec::new(), LIST);
                for row in &rows {
                    let cost = row.name.len() + 40;
                    if cost > room {
                        break;
                    }
                    room -= cost;
                    out.push(serde_json::json!([row.name, if row.folder { -1 } else { i64::from(row.bytes) }, card::when(row)]));
                }
                return Ok(serde_json::json!({ "rows": out, "total": total }));
            }
            "read" => {
                let (part, size) = Box::pin(card::read_part(path, at, most(size))).await?;
                let part = Zeroizing::new(part);
                return Ok(serde_json::json!({ "data": STANDARD.encode(&*part), "size": size }));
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
            // A file as a disk: the first question finds out where it is.
            "disk" => {
                self.kept.blocks = None;
                let blocks = Box::pin(Blocks::open(path)).await?;
                let answer = serde_json::json!({ "size": blocks.bytes });
                self.kept.blocks = Some(blocks);
                return Ok(answer);
            }
            "get" => {
                let blocks = self.blocks(path).await?;
                let mut part = Zeroizing::new(alloc::vec![0; most(size)]);
                blocks.read(at, &mut part).await?;
                return Ok(Value::String(STANDARD.encode(&*part)));
            }
            "put" => {
                let bytes = bytes()?;
                self.blocks(path).await?.write(at, &bytes).await?;
                return Ok(Value::Null);
            }
            "folder" => job(Job::MakeFolder(path.into())).await,
            "rename" => {
                let name = request.data.as_deref().unwrap_or("").to_string();
                job(Job::RenameFile { file: path.into(), name }).await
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
        if !self.kept.blocks.as_ref().is_some_and(|blocks| blocks.is(path)) {
            self.kept.blocks = Some(Box::pin(Blocks::open(path)).await?);
        }
        self.kept.blocks.as_mut().ok_or(Problem::Other)
    }
}
