//! Items that go to the memory card and come back, in the same file that the
//! app makes a backup in. Such a file is made and read in pieces: there is no
//! room for all of it.

use alloc::{boxed::Box, format, string::ToString};

use embassy_futures::yield_now;
use espcrypt_touch::board::{Kind, Problem, Reply, Secret};
use espcrypt_vault_core::{HEADER_BYTES, NONCE_BYTES, SALT_BYTES, Splitter, Stream, TAG_BYTES, logins, same};

use super::{
    screen::problem,
    *,
};
use crate::{
    card::{self, File, PIECE, Read, Result, Seek, SeekFrom, Write, wrong},
    screen::copied,
};

/// The end of the name of such a file.
const SEALED: &str = ".espcrypt";

/// Base64 that is written in pieces of any size.
struct Coder<'a, 'b> {
    file: &'a mut File<'b>,
    rest: Vec<u8>,
}

impl Coder<'_, '_> {
    fn add(&mut self, bytes: &[u8]) -> card::Result<()> {
        self.rest.extend_from_slice(bytes);
        let whole = self.rest.len() / 3 * 3;
        self.write(whole)
    }

    fn write(&mut self, count: usize) -> Result<()> {
        // In pieces of 3 bytes, so it only ends once.
        for piece in self.rest[..count].chunks(3 * 256) {
            self.file.write_all(STANDARD.encode(piece).as_bytes()).map_err(wrong)?;
        }
        self.rest.drain(..count);
        Ok(())
    }

    fn end(mut self) -> Result<()> {
        self.write(self.rest.len())
    }
}

/// A piece of text in the file: where it starts and how long it is.
#[derive(Clone, Copy, Default)]
struct Span {
    start: u64,
    len: u64,
}

/// What is in a backup, without reading it into memory.
#[derive(Default)]
struct Parts {
    known: bool,
    /// The end of it is there too.
    whole: bool,
    container: Span,
    passkeys: Span,
    passwords: Span,
    password_bytes: usize,
    /// Codes of a board without a screen.
    slots: usize,
}

/// Finds the texts of the backup. They are base64, so nothing in them is
/// written with a backslash.
async fn parts(file: &mut File<'_>) -> Result<Parts> {
    let mut found = Parts::default();
    let mut piece = alloc::vec![0u8; PIECE];
    let (mut place, mut depth) = (0u64, 0);
    let (mut text, mut escaped, mut value) = (false, false, false);
    let mut start = 0;
    // The beginning of the text that is being read, and the name before it.
    let mut word = String::new();
    let mut name = String::new();
    let mut digits = 0usize;
    loop {
        let count = file.read(&mut piece).map_err(wrong)?;
        if count == 0 {
            break;
        }
        for &byte in &piece[..count] {
            if text {
                match byte {
                    _ if escaped => escaped = false,
                    b'\\' => escaped = true,
                    b'"' => {
                        text = false;
                        let span = Span { start, len: place - start };
                        if depth == 1 && !value {
                            name = word.clone();
                        } else if depth == 1 {
                            match name.as_str() {
                                "format" => found.known = word == "espcrypt-backup",
                                "container" => found.container = span,
                                "passkeys" => found.passkeys = span,
                                "passwords" => found.passwords = span,
                                _ => {}
                            }
                        }
                    }
                    _ if word.len() < 32 => word.push(byte.into()),
                    _ => {}
                }
            } else {
                match byte {
                    b'"' => {
                        (text, start) = (true, place + 1);
                        word.clear();
                    }
                    b'{' | b'[' => depth += 1,
                    b':' => (value, digits) = (true, 0),
                    b'0'..=b'9' => digits = digits.saturating_mul(10).saturating_add(usize::from(byte - b'0')),
                    b',' | b'}' | b']' => {
                        if depth == 1 && value {
                            match name.as_str() {
                                "passwordBytes" => found.password_bytes = digits,
                                "slotCount" => found.slots = digits,
                                _ => {}
                            }
                        }
                        value = false;
                        if byte != b',' {
                            depth -= 1;
                            found.whole = depth == 0;
                        }
                    }
                    _ => {}
                }
            }
            place += 1;
        }
        yield_now().await;
    }
    // One without the other is not what was written.
    found.whole &= (found.passwords.len > 0) == (found.password_bytes > 0);
    Ok(found)
}

/// Reads the bytes behind a piece of base64, in order.
struct Decoder<'a, 'b> {
    file: &'a mut File<'b>,
    left: u64,
}

impl<'a, 'b> Decoder<'a, 'b> {
    fn new(file: &'a mut File<'b>, span: Span) -> Result<Self> {
        file.seek(SeekFrom::Start(span.start)).map_err(wrong)?;
        Ok(Self { file, left: span.len })
    }

    /// Up to `most` signs of it, a multiple of four; empty at the end.
    fn next(&mut self, most: usize) -> Result<Vec<u8>> {
        let count = self.left.min(most as u64) as usize;
        let mut signs = alloc::vec![0u8; count];
        self.file.read_exact(&mut signs).map_err(wrong)?;
        self.left -= count as u64;
        STANDARD.decode(&signs).map_err(|_| Problem::BadFile)
    }
}

/// How much of a container goes into memory at once, in base64.
const SIGNS: usize = PIECE / 4 * 4;

/// The container of a backup.
struct Container {
    span: Span,
    salt: [u8; SALT_BYTES],
    nonce: [u8; NONCE_BYTES],
    text: usize,
}

impl Container {
    fn find(file: &mut File<'_>, span: Span) -> Result<Self> {
        let start = Decoder::new(file, span)?.next(HEADER_BYTES.div_ceil(3) * 4)?;
        let head = start.first_chunk::<HEADER_BYTES>().ok_or(Problem::BadFile)?;
        let part = |from: usize| &head[from..];
        let text = u32::from_le_bytes(*part(HEADER_BYTES - 4).first_chunk().ok_or(Problem::BadFile)?);
        let all = (HEADER_BYTES as u64 + u64::from(text) + TAG_BYTES as u64).div_ceil(3) * 4;
        if all != span.len {
            return Err(Problem::BadFile);
        }
        let text = text as usize;
        Ok(Self {
            span,
            salt: *part(0).first_chunk().ok_or(Problem::BadFile)?,
            nonce: *part(SALT_BYTES).first_chunk().ok_or(Problem::BadFile)?,
            text,
        })
    }

    /// Gives the sealed text in pieces, and the tag in the end.
    async fn pieces(&self, file: &mut File<'_>, mut each: impl FnMut(&mut [u8]) -> Result<()>) -> Result<[u8; TAG_BYTES]> {
        let mut from = Decoder::new(file, self.span)?;
        let (mut at, mut tag) = (0, Vec::new());
        loop {
            let mut piece = from.next(SIGNS)?;
            if piece.is_empty() {
                return tag.try_into().map_err(|_| Problem::BadFile);
            }
            // Where the text starts and ends in this piece.
            let [start, end] = [HEADER_BYTES, HEADER_BYTES + self.text].map(|edge| edge.clamp(at, at + piece.len()) - at);
            at += piece.len();
            tag.extend_from_slice(&piece[end..]);
            each(&mut piece[start..end])?;
            yield_now().await;
        }
    }

    /// Whether this key opens it, and nothing of it was changed.
    async fn opens(&self, file: &mut File<'_>, key: &[u8; 32]) -> Result<bool> {
        let mut stream = Stream::new(key, &self.nonce);
        let tag = self
            .pieces(file, |sealed| {
                stream.check(sealed);
                Ok(())
            })
            .await?;
        Ok(same(&tag, &stream.tag()))
    }
}

/// The passwords in a backup, that are read in pieces like the ones on the
/// board.
struct Sealed<'a, 'b> {
    file: &'a mut File<'b>,
    found: &'a Parts,
    key: &'a [u8; 32],
    failed: Option<Problem>,
}

impl Sealed<'_, '_> {
    fn part(&mut self, index: usize) -> Result<Zeroizing<Vec<u8>>> {
        // Every part but the last has the same length, with a comma between.
        const PART: u64 = ((NONCE_BYTES + PW_CHUNK + TAG_BYTES).div_ceil(3) * 4) as u64;
        let from = index as u64 * (PART + 1);
        let len = self.found.passwords.len.saturating_sub(from).min(PART);
        let mut signs = Decoder::new(&mut *self.file, Span { start: self.found.passwords.start + from, len })?;
        let mut sealed = Vec::with_capacity(NONCE_BYTES + PW_CHUNK + TAG_BYTES + 2);
        while signs.left > 0 {
            sealed.extend(signs.next(1024)?);
        }
        let part = espcrypt_vault_core::open_sealed(self.key, &pw_wrap_aad(index), &sealed).map_err(|_| Problem::BadFile)?;
        Ok(Zeroizing::new(part))
    }
}

impl logins::Pieces for Sealed<'_, '_> {
    fn size(&self) -> usize {
        PW_CHUNK
    }

    fn total(&mut self) -> usize {
        self.found.password_bytes
    }

    fn read(&mut self, index: usize) -> core::result::Result<Zeroizing<Vec<u8>>, &'static str> {
        self.part(index).map_err(|problem| {
            self.failed = Some(problem);
            ""
        })
    }

    fn write(&mut self, _: usize, _: Zeroizing<Vec<u8>>) -> core::result::Result<(), &'static str> {
        Err("a backup is only read")
    }
}

/// What an item is, whatever number it has on this board.
fn print_of(row: &Value) -> [u8; 8] {
    let mut hash = Sha256::new();
    for name in ["label", "app", "data", "kind", "priv", "pub"] {
        hash.update(row.get(name).and_then(Value::as_str).unwrap_or(""));
        hash.update([0]);
    }
    let hash = hash.finalize();
    core::array::from_fn(|at| hash[at])
}

impl<T: esp_nvs::platform::Platform> DeviceCommands<T> {
    pub(super) async fn to_card(&mut self, items: Vec<(i64, Kind)>, keep: bool) -> Reply {
        let result = self.export_items(&items).await;
        if let Err(problem) = result {
            return Reply::Failed(problem);
        }
        if !keep {
            // Only now: the file was read back and it opens.
            for (id, kind) in items {
                if let Err(error) = self.remove(id, kind).await {
                    return Reply::Failed(problem(Some(error)));
                }
            }
        }
        Reply::Done
    }

    async fn export_items(&mut self, items: &[(i64, Kind)]) -> Result<()> {
        if !self.vault.is_unlocked() {
            return Err(Problem::Other);
        }
        // Passkeys only go all together, sealed as one, and so do the logins.
        if items.iter().any(|(_, kind)| matches!(kind, Kind::Passkey | Kind::Login)) {
            return Err(Problem::NotUsable);
        }
        let all = items.is_empty();
        let places: Vec<usize> = self
            .vault
            .items()
            .enumerate()
            .filter(|(_, (id, _))| all || items.iter().any(|item| item.0 == i64::from(*id)))
            .map(|(place, _)| place)
            .collect();
        let files = card::open().await?;
        let result = self.write_backup(&files, &places, all).await;
        if let Err((path, _)) = &result {
            let _ = files.root_dir().remove(path);
        }
        let closed = card::close(files);
        result.map_err(|(_, problem)| problem)?;
        closed
    }

    async fn write_backup(&mut self, files: &card::Files, places: &[usize], all: bool) -> core::result::Result<(), (String, Problem)> {
        let day = card::local_time()
            .map(|now| format!("-{}-{:02}-{:02}", now.date.year, now.date.month, now.date.day))
            .unwrap_or_default();
        let sort = if all { "backup-esp32" } else { "items" };
        let path = card::free_name(files, "", &format!("espcrypt-{sort}{day}{SEALED}")).map_err(|p| (String::new(), p))?;
        // It only gets its name when all of it is there: with that name
        // somebody counts on it.
        let half = format!("{path}.part");
        let root = files.root_dir();
        let result = match root.create_file(&half).and_then(|mut file| file.truncate().map(|()| file)) {
            Ok(mut file) => self.fill_backup(&mut file, places, all).await,
            Err(error) => Err(wrong(error)),
        };
        result.and_then(|()| root.rename(&half, &root, &path).map_err(wrong)).map_err(|problem| (half, problem))
    }

    async fn fill_backup(&mut self, file: &mut File<'_>, places: &[usize], all: bool) -> Result<()> {
        fn put(file: &mut File<'_>, text: &str) -> Result<()> {
            file.write_all(text.as_bytes()).map_err(wrong)
        }
        let created = card::local_time()
            .map(|now| {
                let (date, time) = (now.date, now.time);
                format!(
                    "{}-{:02}-{:02}T{:02}:{:02}:{:02}{}",
                    date.year, date.month, date.day, time.hour, time.min, time.sec, card::zone()
                )
            })
            .unwrap_or_default();
        put(
            file,
            &format!(
                "{{\n  \"format\": \"espcrypt-backup\",\n  \"version\": 1,\n  \"chip\": \"ESP32\",\n  \"deviceId\": \"{}\",\n  \"created\": \"{created}\",\n  \"rev\": {},\n  \"container\": \"",
                device_identifier(),
                self.vault.revision()
            ),
        )?;
        let mut coder = Coder { file: &mut *file, rest: Vec::new() };
        let mut failed = None;
        let store = self.store.as_mut().ok_or(Problem::Other)?;
        let packed = self.vault.pack(store, &mut self.rng, places, &mut |bytes| {
            failed = coder.add(bytes).err();
            failed.is_none()
        });
        if let Some(problem) = failed {
            return Err(problem);
        }
        packed.map_err(|error| match error {
            VaultError::DamagedItem => Problem::Damaged,
            VaultError::Memory => Problem::Memory,
            _ => Problem::Other,
        })?;
        coder.end()?;
        put(file, "\"")?;
        copied(Some(40));
        yield_now().await;
        if all {
            let (ok, error, mut passkeys) = self.passkey_export();
            // Nobody ever made one: then there is nothing to export.
            if ok {
                put(file, ",\n  \"passkeys\": \"")?;
                put(file, passkeys.get("data").and_then(Value::as_str).unwrap_or(""))?;
                put(file, &format!("\",\n  \"passkeyRev\": {}", passkeys.get("rev").and_then(Value::as_u64).unwrap_or(0)))?;
            } else if self.passkeys_kept() > 0 {
                return Err(problem(error));
            }
            wipe_value(&mut passkeys);
            let total = self.store.as_mut().map_or(0, crate::pwstore::total);
            for offset in (0..total).step_by(PW_CHUNK) {
                let (ok, error, mut part) = self.pw_read(Some(offset as i64), true);
                if !ok {
                    return Err(problem(error));
                }
                put(file, if offset == 0 { ",\n  \"passwords\": \"" } else { "," })?;
                put(file, part.get("data").and_then(Value::as_str).unwrap_or(""))?;
                wipe_value(&mut part);
                copied(Some((40 + offset * 40 / total) as u8));
                yield_now().await;
            }
            if total > 0 {
                put(file, &format!("\",\n  \"passwordBytes\": {total}"))?;
            }
        }
        put(file, "\n}\n")?;
        file.flush().map_err(wrong)?;
        copied(Some(80));
        // A card that says it wrote something did not always.
        file.seek(SeekFrom::Start(0)).map_err(wrong)?;
        let found = parts(file).await?;
        let container = Container::find(file, found.container)?;
        let key = Zeroizing::new(self.vault.key_for(&container.salt).ok_or(Problem::Damaged)?);
        if found.whole && container.opens(file, &key).await? { Ok(()) } else { Err(Problem::Damaged) }
    }

    fn passkeys_kept(&mut self) -> usize {
        (0..50).filter(|slot| self.passkey(*slot).is_some()).count()
    }

    pub(super) async fn from_card(&mut self, path: &str, passphrase: Option<Secret>) -> Reply {
        if !self.vault.is_unlocked() {
            return Reply::Failed(Problem::Other);
        }
        let files = match card::open().await {
            Ok(files) => files,
            Err(problem) => return Reply::Failed(problem),
        };
        let result = match files.root_dir().open_file(card::inside(path)).map_err(wrong) {
            Ok(mut file) => Box::pin(self.import_backup(&mut file, passphrase)).await,
            Err(problem) => Err(problem),
        };
        let _ = card::close(files);
        result.map_or_else(Reply::Failed, |()| Reply::Done)
    }

    async fn import_backup(&mut self, file: &mut File<'_>, passphrase: Option<Secret>) -> Result<()> {
        let found = parts(file).await?;
        if !found.known {
            return Err(Problem::NoBackup);
        }
        let container = Container::find(file, found.container)?;
        let key = match (self.vault.key_for(&container.salt), &passphrase) {
            (Some(key), _) => Zeroizing::new(key),
            (None, passphrase) => {
                // Without one it can still be of a board that has none.
                let passphrase = passphrase.as_ref().map_or(NO_PASSPHRASE, |text| text.as_bytes());
                crate::screen::counts(2);
                let store = self.store.as_mut().ok_or(Problem::Other)?;
                Zeroizing::new(espcrypt_vault_core::passphrase_key(store, passphrase, &container.salt).await)
            }
        };
        // Nothing of it is used before all of it is known to be good.
        if !container.opens(file, &key).await? {
            return Err(if passphrase.is_some() { Problem::WrongPassphrase } else { Problem::OtherPassphrase });
        }
        let mut here: Vec<[u8; 8]> = Vec::with_capacity(self.vault.count());
        for place in 0..self.vault.count() {
            if let Some(mut row) = self.item(place) {
                here.push(print_of(&row));
                wipe_value(&mut row);
            }
        }
        let mut stream = Stream::new(&key, &container.nonce);
        let mut splitter = Splitter::new();
        let mut opened = 0;
        container
            .pieces(file, |sealed| {
                stream.open(sealed);
                opened += sealed.len();
                for &byte in sealed.iter() {
                    if let Some(row) = splitter.push(byte).map(Zeroizing::new) {
                        self.take_row(&row, &mut here)?;
                        copied(Some((opened * 80 / container.text.max(1)) as u8));
                    }
                }
                sealed.zeroize();
                Ok(())
            })
            .await?;
        copied(Some(85));
        if found.password_bytes > 0 && found.passwords.len > 0 {
            let mut sealed = Sealed { file, found: &found, key: &key, failed: None };
            let written = self.write_logins(|sides, most| logins::join(sides, &mut sealed, most));
            written.map_err(|error| sealed.failed.unwrap_or_else(|| problem(Some(error))))?;
        }
        copied(Some(95));
        // The codes only work on the other board.
        let mut all = found.slots == 0;
        if found.passkeys.len > 0 {
            let sealed = Decoder::new(file, found.passkeys)?.next(64 * 1024)?;
            let state = espcrypt_vault_core::open_sealed(&key, b"PKS1", &sealed).map_err(|_| Problem::BadFile)?;
            let state = Zeroizing::new(state);
            // The first bytes say how many there are; none is nothing to do.
            if state.get(63).is_some_and(|count| *count > 0) {
                let here: Vec<_> = (0..50).filter_map(|slot| self.passkey(slot)).map(|passkey| passkey.credential_id).collect();
                if here.is_empty() {
                    self.import_passkey_state(&state).map_err(|()| Problem::Full)?;
                } else {
                    // They belong to a key of the board that they were made on.
                    all &= state[64..].chunks(396).all(|row| here.iter().any(|id| row.starts_with(id)));
                }
            }
        }
        match (found.whole, all) {
            (false, _) => Err(Problem::HalfBackup),
            (_, false) => Err(Problem::NotAll),
            _ => Ok(()),
        }
    }

    /// Puts one item of the file in the vault, unless it is there already.
    fn take_row(&mut self, row: &[u8], here: &mut Vec<[u8; 8]>) -> Result<()> {
        let mut row: Value = serde_json::from_slice(row).map_err(|_| Problem::BadFile)?;
        let print = print_of(&row);
        if here.contains(&print) {
            wipe_value(&mut row);
            return Ok(());
        }
        let id = self.free_object_id().map_err(|error| problem(Some(error)))?;
        let Some(fields) = row.as_object_mut() else {
            return Err(Problem::BadFile);
        };
        fields.insert("id".to_string(), id.into());
        self.save_row(Edit::Append, &mut row).map_err(|error| problem(Some(error)))?;
        here.push(print);
        Ok(())
    }
}
