use alloc::vec::Vec;

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    container::{ContainerError, HEADER_BYTES, NONCE_BYTES, SALT_BYTES, Stream, TAG_BYTES, header, same},
    derive_key_async,
    items::{Edit, Entry, List, PART_BYTES, Sealed, describe, hash_start, open_item, parts_note, seal_item},
    pbkdf2::YieldOnce,
    rows::{Splitter, classify},
    wipe,
};

const PIN_MIN: usize = 4;
const PIN_MAX: usize = 64;
/// Items sealed anew at a time after the passphrase changed, and how much
/// they may hold together.
const BATCH: usize = 64;
const BATCH_BYTES: usize = 64 * 1024;

pub trait VaultStorage {
    fn sealed(&mut self) -> Result<Option<Vec<u8>>, StoreError>;
    /// Takes the memory of `blob` to seal it once more where that is done.
    fn write_sealed_and_revision(&mut self, blob: Vec<u8>, revision: u32) -> Result<(), StoreError>;
    fn revision(&mut self) -> Result<u32, StoreError>;
    fn pin_failures(&mut self) -> Result<u8, StoreError>;
    fn set_pin_failures(&mut self, failures: u8) -> Result<(), StoreError>;
    /// The largest container this storage takes.
    fn container_limit(&self) -> usize;
    /// The most items this board has the memory for.
    fn item_limit(&self) -> usize;
    /// Room left in flash, in bytes.
    fn room(&mut self) -> usize;
    fn item(&mut self, slot: u16) -> Result<Option<Vec<u8>>, StoreError>;
    fn write_item(&mut self, slot: u16, blob: &[u8]) -> Result<(), StoreError>;
    fn delete_item(&mut self, slot: u16) -> Result<(), StoreError>;
    /// Deletes the items that `keep` does not name.
    fn sweep_items(&mut self, keep: &dyn Fn(u16) -> bool);
    /// The parts of a container that came in; there are two sets of them.
    fn part(&mut self, side: u8, index: usize) -> Result<Option<Vec<u8>>, StoreError>;
    fn write_part(&mut self, side: u8, index: usize, blob: &[u8]) -> Result<(), StoreError>;
    fn delete_parts(&mut self, side: u8);
    /// What is kept of the wipe code, when there is one.
    fn wipe_code(&mut self) -> Option<Vec<u8>>;
    fn keep_wipe_code(&mut self, kept: Option<&[u8]>) -> Result<(), StoreError>;
    fn accelerated_key(
        &mut self,
        _pin: &[u8],
        _salt: &[u8; 16],
    ) -> impl core::future::Future<Output = Option<[u8; 32]>> {
        core::future::ready(None)
    }
}

pub trait RandomSource {
    fn fill_random(&mut self, out: &mut [u8]);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreError {
    Flash,
    Full,
    /// Too little memory to read it; the data itself is fine.
    Memory,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultError {
    InvalidPin,
    /// This is not the passphrase but the wipe code.
    WipeCode,
    /// The passphrase and the wipe code are too much alike.
    TooAlike,
    AlreadyInitialized,
    NotInitialized,
    NotUnlocked,
    InvalidContainer,
    InvalidObjects,
    /// An item in flash is damaged or was changed.
    DamagedItem,
    Memory,
    Storage(StoreError),
    Container(ContainerError),
}

impl From<StoreError> for VaultError {
    fn from(value: StoreError) -> Self {
        match value {
            StoreError::Memory => Self::Memory,
            other => Self::Storage(other),
        }
    }
}

impl From<ContainerError> for VaultError {
    fn from(value: ContainerError) -> Self {
        Self::Container(value)
    }
}

const WRONG_KEY: VaultError = VaultError::Container(ContainerError::Authentication);

/// The key for data that is written now. There is nothing to check it against
/// yet, and a wrong key would lose the data: the accelerator has to give the
/// same key twice, otherwise software makes it.
pub async fn passphrase_key<S: VaultStorage>(store: &mut S, pin: &[u8], salt: &[u8; SALT_BYTES]) -> [u8; 32] {
    let mut first = store.accelerated_key(pin, salt).await;
    let mut second = if first.is_some() { store.accelerated_key(pin, salt).await } else { None };
    let key = if first == second { first } else { None };
    first.zeroize();
    second.zeroize();
    match key {
        Some(key) => key,
        None => derive_key_async(pin, salt).await,
    }
}

async fn unlock_key<S: VaultStorage>(
    store: &mut S,
    kept: &mut Kept,
    pin: &[u8],
    salt: &[u8; SALT_BYTES],
) -> Result<[u8; 32], VaultError> {
    let Some(mut first) = store.accelerated_key(pin, salt).await else {
        return Ok(derive_key_async(pin, salt).await);
    };
    if kept.opens(store, &first)? {
        return Ok(first);
    }
    let mut second = store.accelerated_key(pin, salt).await;
    let repeated = second == Some(first);
    second.zeroize();
    if repeated {
        return Ok(first);
    }
    first.zeroize();
    Ok(derive_key_async(pin, salt).await)
}

/// What is in flash, for opening.
struct Kept {
    blob: Vec<u8>,
    sealed: Sealed,
    size: usize,
    hash: [u8; 8],
    /// The list, once the key opened it; then `blob` is empty.
    list: Option<List>,
}

impl Kept {
    fn load<S: VaultStorage>(store: &mut S) -> Result<Self, VaultError> {
        let blob = store.sealed()?.ok_or(VaultError::NotInitialized)?;
        let about = describe(&blob).ok_or(VaultError::InvalidContainer)?;
        Ok(Self { sealed: about.sealed, size: about.size, hash: about.hash, blob, list: None })
    }

    fn opens<S: VaultStorage>(&mut self, store: &mut S, key: &[u8; 32]) -> Result<bool, VaultError> {
        match self.sealed {
            Sealed::List => {
                self.list = List::open(&mut self.blob, key).ok_or(VaultError::Memory)?;
                Ok(self.list.is_some())
            }
            _ => self.check(store, key),
        }
    }

    /// The next piece of the container of older firmware or a backup.
    fn piece<S: VaultStorage>(&self, store: &mut S, index: usize) -> Result<Option<Vec<u8>>, VaultError> {
        let from = index * PART_BYTES;
        if from >= self.size {
            return Ok(None);
        }
        let len = (self.size - from).min(PART_BYTES);
        let piece = match self.sealed {
            Sealed::Parts { side, .. } => store.part(side, index)?.ok_or(VaultError::InvalidContainer)?,
            _ => self.blob[from..from + len].to_vec(),
        };
        if piece.len() != len {
            return Err(VaultError::InvalidContainer);
        }
        Ok(Some(piece))
    }

    /// Goes over the sealed text of the container; returns its tag.
    fn text<S: VaultStorage>(
        &self,
        store: &mut S,
        mut each: impl FnMut(&mut S, &mut [u8]) -> Result<(), VaultError>,
    ) -> Result<[u8; TAG_BYTES], VaultError> {
        let end = self.size - TAG_BYTES;
        let mut tag = [0u8; TAG_BYTES];
        let mut index = 0;
        while let Some(mut piece) = self.piece(store, index)? {
            let from = index * PART_BYTES;
            for (at, byte) in piece.iter().enumerate().skip(end.saturating_sub(from)) {
                tag[from + at - end] = *byte;
            }
            let start = HEADER_BYTES.saturating_sub(from).min(piece.len());
            let stop = end.saturating_sub(from).min(piece.len());
            if start < stop {
                each(store, &mut piece[start..stop])?;
            }
            index += 1;
        }
        Ok(tag)
    }

    fn nonce(&self) -> [u8; NONCE_BYTES] {
        let mut nonce = [0u8; NONCE_BYTES];
        nonce.copy_from_slice(&self.blob[SALT_BYTES..SALT_BYTES + NONCE_BYTES]);
        nonce
    }

    fn check<S: VaultStorage>(&self, store: &mut S, key: &[u8; 32]) -> Result<bool, VaultError> {
        let mut stream = Stream::new(key, &self.nonce());
        let tag = self.text(store, |_, piece| {
            stream.check(piece);
            Ok(())
        })?;
        Ok(same(&tag, &stream.tag()))
    }
}

fn read_entry<S: VaultStorage>(store: &mut S, list: &List, entry: &Entry) -> Result<Vec<u8>, VaultError> {
    read_with(store, &item_key(list, entry.old)?, entry)
}

fn item_key(list: &List, old: bool) -> Result<Aes256Gcm, VaultError> {
    let key = if old { list.old_key.as_ref() } else { Some(&list.key) };
    Ok(Aes256Gcm::new(key.ok_or(VaultError::DamagedItem)?.into()))
}

fn read_with<S: VaultStorage>(store: &mut S, key: &Aes256Gcm, entry: &Entry) -> Result<Vec<u8>, VaultError> {
    let blob = store.item(entry.slot)?.ok_or(VaultError::DamagedItem)?;
    open_item(key, entry, blob).ok_or(VaultError::DamagedItem)
}

fn write_entry<S: VaultStorage, R: RandomSource>(
    store: &mut S,
    rng: &mut R,
    key: &[u8; 32],
    slot: u16,
    id: u32,
    kind: u8,
    row: &[u8],
) -> Result<Entry, VaultError> {
    let mut nonce = [0u8; NONCE_BYTES];
    rng.fill_random(&mut nonce);
    let (blob, tag) = seal_item(key, slot, &nonce, row).ok_or(VaultError::Memory)?;
    store.write_item(slot, &blob)?;
    Ok(Entry { id, slot, len: row.len() as u32, kind, old: false, tag })
}

/// Gives the text `[item,item]` from `from` to `to`, in order.
fn walk<S: VaultStorage>(
    store: &mut S,
    list: &List,
    from: usize,
    to: usize,
    mut each: impl FnMut(&mut [u8]),
) -> Result<(), VaultError> {
    let mut at = 0;
    // Made once: that is a good part of the work for a small item.
    let mut key: Option<(bool, Aes256Gcm)> = None;
    let mut give = |text: &mut [u8], at: usize| {
        let start = from.saturating_sub(at).min(text.len());
        let stop = to.saturating_sub(at).min(text.len());
        if start < stop {
            each(&mut text[start..stop]);
        }
    };
    for (index, entry) in list.entries.iter().enumerate() {
        give(&mut [if index == 0 { b'[' } else { b',' }], at);
        at += 1;
        let len = entry.len as usize;
        if at < to && at + len > from {
            if key.as_ref().is_none_or(|(old, _)| *old != entry.old) {
                key = Some((entry.old, item_key(list, entry.old)?));
            }
            let Some((_, key)) = key.as_ref() else {
                return Err(VaultError::DamagedItem);
            };
            let mut row = read_with(store, key, entry)?;
            give(&mut row, at);
            row.zeroize();
        }
        at += len;
    }
    if list.entries.is_empty() {
        give(&mut [b'['], at);
        at += 1;
    }
    give(&mut [b']'], at);
    Ok(())
}

/// Works out size and hash of the container that these items make. It reads
/// every item back from flash, so a list is only saved when all of it opens.
fn measure<S: VaultStorage>(
    store: &mut S,
    list: &mut List,
    key: &[u8; 32],
    salt: &[u8; SALT_BYTES],
) -> Result<(), VaultError> {
    let len = list.text_len();
    let mut stream = Stream::new(key, &list.nonce);
    let mut hash = Sha256::new_with_prefix(header(salt, &list.nonce, len));
    walk(store, list, 0, len, |text| {
        stream.seal(text);
        hash.update(text);
    })?;
    hash.update(stream.tag());
    list.size = HEADER_BYTES + len + TAG_BYTES;
    list.hash = hash_start(hash);
    Ok(())
}

pub struct Vault {
    key: [u8; 32],
    salt: [u8; SALT_BYTES],
    list: List,
    /// The container that is going out, up to where it was read.
    export: Option<Stream>,
    revision: u32,
    unlocked: bool,
    /// There is a wipe code, and it goes with the passphrase of now.
    wipes: bool,
}

impl Vault {
    pub const fn new() -> Self {
        Self {
            key: [0; 32],
            salt: [0; SALT_BYTES],
            list: List::empty(),
            export: None,
            revision: 0,
            unlocked: false,
            wipes: false,
        }
    }

    pub const fn is_unlocked(&self) -> bool {
        self.unlocked
    }

    /// Whether there is a wipe code; false while locked.
    pub const fn wipes(&self) -> bool {
        self.wipes
    }

    pub const fn revision(&self) -> u32 {
        self.revision
    }

    /// Size and hash of the container made of the items; None while locked.
    pub fn container(&self) -> Option<(usize, [u8; 8])> {
        self.unlocked.then_some((self.list.size, self.list.hash))
    }

    /// Number of items; 0 while locked.
    pub fn count(&self) -> usize {
        self.list.entries.len()
    }

    /// Id and kind of the items, in order; none while locked.
    pub fn items(&self) -> impl Iterator<Item = (u32, u8)> + '_ {
        self.list.entries.iter().map(|entry| (entry.id, entry.kind))
    }

    /// An item as JSON.
    pub fn row<S: VaultStorage>(&self, store: &mut S, index: usize) -> Result<Vec<u8>, VaultError> {
        if !self.unlocked {
            return Err(VaultError::NotUnlocked);
        }
        let entry = self.list.entries.get(index).ok_or(VaultError::InvalidObjects)?;
        read_entry(store, &self.list, entry)
    }

    pub fn seal_session_payload<R: RandomSource>(
        &self,
        rng: &mut R,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, VaultError> {
        if !self.unlocked {
            return Err(VaultError::NotUnlocked);
        }
        let mut nonce = [0u8; NONCE_BYTES];
        rng.fill_random(&mut nonce);
        let cipher = Aes256Gcm::new_from_slice(&self.key)
            .map_err(|_| VaultError::Container(ContainerError::Crypto))?;
        let mut encrypted = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| VaultError::Container(ContainerError::Crypto))?;
        let mut output = Vec::with_capacity(NONCE_BYTES + encrypted.len());
        output.extend_from_slice(&nonce);
        output.extend_from_slice(&encrypted);
        encrypted.zeroize();
        nonce.zeroize();
        Ok(output)
    }

    pub fn open_session_payload(&self, aad: &[u8], wrapped: &[u8]) -> Result<Vec<u8>, VaultError> {
        if !self.unlocked {
            return Err(VaultError::NotUnlocked);
        }
        open_sealed(&self.key, aad, wrapped)
    }

    pub async fn setup<S: VaultStorage, R: RandomSource>(
        &mut self,
        store: &mut S,
        rng: &mut R,
        pin: &[u8],
    ) -> Result<(), VaultError> {
        validate_pin(pin)?;
        if store.sealed()?.is_some() {
            return Err(VaultError::AlreadyInitialized);
        }
        let mut list = List::empty();
        rng.fill_random(&mut list.key);
        let (mut key, salt) = fresh_key(store, rng, pin).await;
        let saved = save_new(store, rng, &mut list, &key, &salt);
        if let Ok(revision) = saved {
            self.lock();
            self.list = list;
            self.opened(store, &key, &salt, revision);
        }
        key.zeroize();
        saved?;
        store.sweep_items(&|_| false);
        let _ = store.keep_wipe_code(None);
        Ok(())
    }

    pub async fn unlock<S: VaultStorage, R: RandomSource>(
        &mut self,
        store: &mut S,
        rng: &mut R,
        pin: &[u8],
    ) -> Result<(), VaultError> {
        validate_pin(pin)?;
        let mut kept = Kept::load(store)?;
        let mut salt = [0u8; SALT_BYTES];
        salt.copy_from_slice(&kept.blob[..SALT_BYTES]);
        let mut key = unlock_key(store, &mut kept, pin, &salt).await?;
        let result = self.unlock_with(store, rng, kept, &key, &salt).await;
        let mark = Zeroizing::new(wipe::mark(&key));
        key.zeroize();
        match result {
            Ok(()) => {
                let _ = store.set_pin_failures(0);
                Ok(())
            }
            // Only what does not open the vault can be the wipe code.
            Err(WRONG_KEY) => {
                let failures = store.pin_failures()?.saturating_add(1);
                store.set_pin_failures(failures)?;
                let wipes = store.wipe_code().is_some_and(|kept| same(kept.get(..wipe::MARK).unwrap_or_default(), &*mark));
                Err(if wipes { VaultError::WipeCode } else { WRONG_KEY })
            }
            Err(error) => Err(error),
        }
    }

    /// The wipe code, to compare with. None when there is none, or when it was
    /// made for another passphrase, as with a backup of another board.
    fn wipe_text<S: VaultStorage>(&self, store: &mut S) -> Option<Zeroizing<Vec<u8>>> {
        let kept = store.wipe_code()?;
        self.open_session_payload(wipe::AAD, kept.get(wipe::MARK..)?).ok().map(Zeroizing::new)
    }

    /// Sets the wipe code of a vault that is open. `pin` is its passphrase,
    /// that was just tried.
    pub async fn set_wipe_code<S: VaultStorage, R: RandomSource>(
        &mut self,
        store: &mut S,
        rng: &mut R,
        pin: &[u8],
        code: &[u8],
    ) -> Result<(), VaultError> {
        validate_pin(code)?;
        if !self.unlocked {
            return Err(VaultError::NotUnlocked);
        }
        if wipe::too_alike(pin, code) {
            return Err(VaultError::TooAlike);
        }
        self.keep_code(store, rng, code).await
    }

    async fn keep_code<S: VaultStorage, R: RandomSource>(&mut self, store: &mut S, rng: &mut R, code: &[u8]) -> Result<(), VaultError> {
        let key = Zeroizing::new(passphrase_key(store, code, &self.salt).await);
        if same(&*key, &self.key) {
            return Err(VaultError::TooAlike);
        }
        let mut kept = Vec::from(wipe::mark(&key));
        kept.extend_from_slice(&self.seal_session_payload(rng, wipe::AAD, code)?);
        store.keep_wipe_code(Some(&kept))?;
        if store.wipe_code().is_none_or(|now| now != kept) {
            let _ = self.drop_wipe_code(store);
            return Err(VaultError::Storage(StoreError::Flash));
        }
        self.wipes = true;
        Ok(())
    }

    pub fn drop_wipe_code<S: VaultStorage>(&mut self, store: &mut S) -> Result<(), VaultError> {
        store.keep_wipe_code(None)?;
        self.wipes = false;
        Ok(())
    }

    async fn unlock_with<S: VaultStorage, R: RandomSource>(
        &mut self,
        store: &mut S,
        rng: &mut R,
        mut kept: Kept,
        key: &[u8; 32],
        salt: &[u8; SALT_BYTES],
    ) -> Result<(), VaultError> {
        let revision = store.revision()?;
        let list = match kept.sealed {
            Sealed::List => match kept.list.take() {
                Some(list) => list,
                None => List::open(&mut kept.blob, key).ok_or(VaultError::Memory)?.ok_or(WRONG_KEY)?,
            },
            _ => {
                if !kept.check(store, key)? {
                    return Err(WRONG_KEY);
                }
                split(store, rng, kept, key, salt, revision).await?
            }
        };
        self.lock();
        self.key.copy_from_slice(key);
        self.salt.copy_from_slice(salt);
        self.list = list;
        self.revision = revision;
        self.unlocked = true;
        self.wipes = self.wipe_text(store).is_some();
        // What a cut in the power left behind.
        let entries = &self.list.entries;
        store.sweep_items(&|slot| entries.iter().any(|entry| entry.slot == slot));
        store.delete_parts(0);
        store.delete_parts(1);
        let _ = self.reseal_old(store, rng).await;
        Ok(())
    }

    /// Changes one item and saves. The new item is written next to the old
    /// one; saving the list makes it count, and only then the old one goes.
    pub fn change<S: VaultStorage, R: RandomSource>(
        &mut self,
        store: &mut S,
        rng: &mut R,
        edit: Edit,
        row: &[u8],
    ) -> Result<(), VaultError> {
        if !self.unlocked {
            return Err(VaultError::NotUnlocked);
        }
        let list = &mut self.list;
        let gone = match edit {
            Edit::Append => None,
            Edit::Replace(at) | Edit::Remove(at) => {
                Some(*list.entries.get(at).ok_or(VaultError::InvalidObjects)?)
            }
        };
        let mut written = None;
        if let Edit::Remove(at) = edit {
            list.entries.remove(at);
        } else {
            let (id, kind) = classify(row).ok_or(VaultError::InvalidObjects)?;
            let before = match edit {
                Edit::Replace(at) => list.entries[at].len as usize,
                _ => 0,
            };
            if HEADER_BYTES + TAG_BYTES + list.text_len() + 1 + row.len() - before > store.container_limit() {
                return Err(VaultError::Container(ContainerError::TooLarge));
            }
            // The room that stays is for the list: a full flash would not even
            // let items be deleted.
            if store.room() / 2 < row.len() {
                return Err(VaultError::Storage(StoreError::Full));
            }
            let slot = list.free_slot(&[]).ok_or(VaultError::Storage(StoreError::Full))?;
            list.entries.reserve().ok_or(VaultError::Memory)?;
            let entry = write_entry(store, rng, &list.key, slot, id, kind, row).inspect_err(|_| {
                let _ = store.delete_item(slot);
            })?;
            written = Some(slot);
            match edit {
                Edit::Replace(at) => list.entries[at] = entry,
                _ => list.entries.push(entry),
            }
        }
        let before = (list.nonce, list.size, list.hash);
        rng.fill_random(&mut list.nonce);
        let revision = self.revision.wrapping_add(1);
        let saved = measure(store, list, &self.key, &self.salt)
            .and_then(|()| save(store, rng, list, &self.key, &self.salt, revision));
        if let Err(error) = saved {
            // Back to how it was.
            (list.nonce, list.size, list.hash) = before;
            match (edit, gone) {
                (Edit::Replace(at), Some(entry)) => list.entries[at] = entry,
                (Edit::Remove(at), Some(entry)) => list.entries.insert(at, entry),
                _ => {
                    list.entries.pop();
                }
            }
            if let Some(slot) = written {
                let _ = store.delete_item(slot);
            }
            return Err(error);
        }
        self.list.entries.trim();
        self.export = None;
        self.revision = revision;
        if let Some(entry) = gone {
            let _ = store.delete_item(entry.slot);
        }
        Ok(())
    }

    /// Part of the container made of these items, from `offset`; and the
    /// size of all of it.
    pub fn export<S: VaultStorage>(&mut self, store: &mut S, offset: usize) -> Result<(Vec<u8>, usize), VaultError> {
        if !self.unlocked {
            return Err(VaultError::NotUnlocked);
        }
        let len = self.list.text_len();
        let total = HEADER_BYTES + len + TAG_BYTES;
        if offset > total {
            return Err(VaultError::InvalidContainer);
        }
        let stop = (offset + PART_BYTES).min(total);
        let mut out = Vec::new();
        out.try_reserve_exact(stop - offset).map_err(|_| VaultError::Memory)?;
        if offset < HEADER_BYTES {
            let start = header(&self.salt, &self.list.nonce, len);
            out.extend_from_slice(&start[offset..stop.min(HEADER_BYTES)]);
        }
        let from = offset.saturating_sub(HEADER_BYTES).min(len);
        let to = stop.saturating_sub(HEADER_BYTES).min(len);
        let mut stream = match self.export.take() {
            Some(stream) if stream.done() == from => stream,
            _ => {
                let mut stream = Stream::new(&self.key, &self.list.nonce);
                walk(store, &self.list, 0, from, |text| stream.seal(text))?;
                stream
            }
        };
        walk(store, &self.list, from, to, |text| {
            stream.seal(text);
            out.extend_from_slice(text);
        })?;
        if stop > HEADER_BYTES + len {
            let tag = stream.tag();
            let start = offset.saturating_sub(HEADER_BYTES + len);
            out.extend_from_slice(&tag[start..stop - HEADER_BYTES - len]);
        }
        self.export = Some(stream);
        Ok((out, total))
    }

    /// The key of the passphrase, when this container is sealed with it.
    pub fn key_for(&self, salt: &[u8]) -> Option<[u8; 32]> {
        (self.unlocked && self.salt == salt).then_some(self.key)
    }

    /// A container of its own with the items at these places; `out` gets it
    /// in pieces. The passphrase of now opens it.
    pub fn pack<S: VaultStorage, R: RandomSource>(
        &self,
        store: &mut S,
        rng: &mut R,
        places: &[usize],
        out: &mut dyn FnMut(&[u8]) -> bool,
    ) -> Result<bool, VaultError> {
        if !self.unlocked {
            return Err(VaultError::NotUnlocked);
        }
        let entry = |place: &usize| self.list.entries.get(*place).ok_or(VaultError::DamagedItem);
        let mut len = 1 + places.len().max(1);
        for place in places {
            len += entry(place)?.len as usize;
        }
        let mut nonce = [0u8; NONCE_BYTES];
        rng.fill_random(&mut nonce);
        let mut stream = Stream::new(&self.key, &nonce);
        let mut going = out(&header(&self.salt, &nonce, len));
        for (index, place) in places.iter().enumerate() {
            let mut row = read_entry(store, &self.list, entry(place)?)?;
            let mut start = [if index == 0 { b'[' } else { b',' }];
            stream.seal(&mut start);
            stream.seal(&mut row);
            going = going && out(&start) && out(&row);
        }
        let mut end = Vec::from(if places.is_empty() { &b"[]"[..] } else { b"]" });
        stream.seal(&mut end);
        Ok(going && out(&end) && out(&stream.tag()))
    }

    pub async fn change_pin<S: VaultStorage, R: RandomSource>(
        &mut self,
        store: &mut S,
        rng: &mut R,
        new_pin: &[u8],
    ) -> Result<(), VaultError> {
        if !self.unlocked {
            return Err(VaultError::NotUnlocked);
        }
        validate_pin(new_pin)?;
        let code = self.wipe_text(store);
        if code.as_ref().is_some_and(|code| wipe::too_alike(new_pin, code)) {
            return Err(VaultError::TooAlike);
        }
        // Not two changes at once: a list knows one old key.
        self.reseal_old(store, rng).await?;
        let (mut key, salt) = fresh_key(store, rng, new_pin).await;
        // The list is changed where it is, without a break from here on.
        let list = &mut self.list;
        let mut before = (list.key, list.nonce, list.size, list.hash);
        // Who has the old passphrase and an old copy of the flash must not
        // read what comes later: the items get a new key as well.
        if !list.entries.is_empty() {
            list.old_key = Some(list.key);
            for entry in list.entries.iter_mut() {
                entry.old = true;
            }
        }
        rng.fill_random(&mut list.key);
        let saved = save_new(store, rng, list, &key, &salt);
        if saved.is_err() {
            (list.key, list.nonce, list.size, list.hash) = before;
            list.old_key.zeroize();
            list.old_key = None;
            for entry in list.entries.iter_mut() {
                entry.old = false;
            }
        }
        before.0.zeroize();
        if let Ok(revision) = saved {
            self.opened(store, &key, &salt, revision);
        }
        key.zeroize();
        saved?;
        // The code goes with the salt and the key of the passphrase. One that
        // cannot come along is gone, and the settings say so.
        let kept = match &code {
            Some(code) => self.keep_code(store, rng, code).await.is_ok(),
            None => false,
        };
        if !kept {
            let _ = self.drop_wipe_code(store);
        }
        // What does not get done now is done at the next unlock.
        let _ = self.reseal_old(store, rng).await;
        Ok(())
    }

    /// Seals the items that still have the key from before the passphrase
    /// changed with the new one, a few at a time.
    async fn reseal_old<S: VaultStorage, R: RandomSource>(&mut self, store: &mut S, rng: &mut R) -> Result<(), VaultError> {
        while self.list.old_key.is_some() {
            // The list is changed where it is, and good at every moment: the
            // items it had before are only deleted once it is saved.
            let list = &mut self.list;
            let mut gone: Vec<(usize, Entry)> = Vec::new();
            let mut bytes = 0;
            let mut failed = None;
            for index in 0..list.entries.len() {
                let entry = list.entries[index];
                if !entry.old {
                    continue;
                }
                if gone.len() == BATCH || bytes > BATCH_BYTES {
                    break;
                }
                let sealed = read_entry(store, list, &entry).and_then(|mut row| {
                    let sealed = match list.free_slot(&gone) {
                        Some(slot) => write_entry(store, rng, &list.key, slot, entry.id, entry.kind, &row)
                            .inspect_err(|_| {
                                let _ = store.delete_item(slot);
                            }),
                        None => Err(VaultError::Storage(StoreError::Full)),
                    };
                    row.zeroize();
                    sealed
                });
                match sealed {
                    Ok(sealed) => {
                        bytes += entry.len as usize;
                        gone.push((index, entry));
                        list.entries[index] = sealed;
                    }
                    Err(error) => {
                        failed = Some(error);
                        break;
                    }
                }
                YieldOnce(false).await;
            }
            let mut old_key = list.old_key;
            if failed.is_none() {
                if !list.entries.iter().any(|entry| entry.old) {
                    list.old_key.zeroize();
                    list.old_key = None;
                }
                failed = save(store, rng, list, &self.key, &self.salt, self.revision).err();
            }
            if let Some(error) = failed {
                list.old_key = old_key;
                old_key.zeroize();
                for (index, entry) in gone {
                    let fresh = core::mem::replace(&mut list.entries[index], entry);
                    let _ = store.delete_item(fresh.slot);
                }
                return Err(error);
            }
            old_key.zeroize();
            for (_, entry) in gone {
                let _ = store.delete_item(entry.slot);
            }
        }
        Ok(())
    }

    /// Where the parts of a container that comes in go: not over the parts
    /// that are in use. Err when the flash has no room for it.
    pub fn import_begin<S: VaultStorage>(&mut self, store: &mut S, size: usize) -> Result<u8, VaultError> {
        if !(HEADER_BYTES + TAG_BYTES..=store.container_limit()).contains(&size) {
            return Err(VaultError::InvalidContainer);
        }
        let now = store.sealed()?.as_deref().and_then(describe);
        let (side, held) = match now {
            Some(about) => match about.sealed {
                Sealed::Parts { side, size } => (1 - side, size),
                _ => (0, about.size),
            },
            None => (0, 0),
        };
        store.delete_parts(side);
        // First next to what is here now, then split into items without it.
        let room = store.room();
        if room < size + size / 8 || room + held < size * 5 / 2 {
            return Err(VaultError::Storage(StoreError::Full));
        }
        Ok(side)
    }

    /// Takes the container whose parts are in flash in place of the items.
    /// Tells whether it opened with the key of the vault that was open.
    pub async fn import_end<S: VaultStorage, R: RandomSource>(
        &mut self,
        store: &mut S,
        rng: &mut R,
        side: u8,
        size: usize,
        revision: u32,
    ) -> Result<bool, VaultError> {
        let mut start = [0u8; HEADER_BYTES];
        let mut hash = Sha256::new();
        for index in 0..size.div_ceil(PART_BYTES) {
            let part = store.part(side, index)?.ok_or(VaultError::InvalidContainer)?;
            if part.len() != (size - index * PART_BYTES).min(PART_BYTES) {
                return Err(VaultError::InvalidContainer);
            }
            if index == 0 {
                start.copy_from_slice(part.get(..HEADER_BYTES).ok_or(VaultError::InvalidContainer)?);
            }
            hash.update(&part);
        }
        let text = u32::from_le_bytes([start[28], start[29], start[30], start[31]]) as usize;
        if text == 0 || text.checked_add(HEADER_BYTES + TAG_BYTES) != Some(size) {
            return Err(VaultError::InvalidContainer);
        }
        let note = parts_note(&start, size, &hash_start(hash), side);
        write_list(store, note.to_vec(), revision)?;
        let _ = store.set_pin_failures(0);
        store.delete_parts(1 - side);
        store.sweep_items(&|_| false);
        let mut key = self.key;
        let salt = self.salt;
        let same_key = self.unlocked && start[..SALT_BYTES] == salt;
        self.lock();
        self.revision = revision;
        let mut opened = false;
        if same_key {
            let kept = Kept::load(store)?;
            opened = self.unlock_with(store, rng, kept, &key, &salt).await.is_ok();
        }
        key.zeroize();
        // With another passphrase the code can be that one, or look like it.
        if !opened || !self.wipes {
            let _ = store.keep_wipe_code(None);
        }
        Ok(opened)
    }

    pub fn lock(&mut self) {
        self.key.zeroize();
        self.salt.zeroize();
        self.list = List::empty();
        self.export = None;
        self.unlocked = false;
        self.wipes = false;
    }

    /// The list that was just saved with this key is the open one.
    fn opened<S: VaultStorage>(&mut self, store: &mut S, key: &[u8; 32], salt: &[u8; SALT_BYTES], revision: u32) {
        self.key.copy_from_slice(key);
        self.salt.copy_from_slice(salt);
        self.export = None;
        self.revision = revision;
        self.unlocked = true;
        let _ = store.set_pin_failures(0);
    }
}

/// Opens what `seal_session_payload` made, with the key of its passphrase.
pub fn open_sealed(key: &[u8; 32], aad: &[u8], wrapped: &[u8]) -> Result<Vec<u8>, VaultError> {
    if wrapped.len() < NONCE_BYTES + TAG_BYTES {
        return Err(VaultError::InvalidContainer);
    }
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| VaultError::Container(ContainerError::Crypto))?;
    let (nonce, msg) = wrapped.split_at(NONCE_BYTES);
    cipher
        .decrypt(Nonce::from_slice(nonce), Payload { msg, aad })
        .map_err(|_| VaultError::Container(ContainerError::Authentication))
}

/// A key made from `pin` with a new salt.
async fn fresh_key<S: VaultStorage, R: RandomSource>(
    store: &mut S,
    rng: &mut R,
    pin: &[u8],
) -> ([u8; 32], [u8; SALT_BYTES]) {
    let mut salt = [0u8; SALT_BYTES];
    rng.fill_random(&mut salt);
    (passphrase_key(store, pin, &salt).await, salt)
}

/// Saves the list with another key; gives the revision it got.
fn save_new<S: VaultStorage, R: RandomSource>(
    store: &mut S,
    rng: &mut R,
    list: &mut List,
    key: &[u8; 32],
    salt: &[u8; SALT_BYTES],
) -> Result<u32, VaultError> {
    rng.fill_random(&mut list.nonce);
    let revision = store.revision()?.wrapping_add(1);
    measure(store, list, key, salt)?;
    save(store, rng, list, key, salt, revision)?;
    Ok(revision)
}

/// Saves the list. When the flash reports an error the list may be saved
/// all the same: then it counts, or items it names would be deleted.
fn write_list<S: VaultStorage>(store: &mut S, blob: Vec<u8>, revision: u32) -> Result<(), VaultError> {
    let digest = Sha256::digest(&blob);
    match store.write_sealed_and_revision(blob, revision) {
        Ok(()) => Ok(()),
        Err(error) => match store.sealed() {
            Ok(Some(kept)) if Sha256::digest(&kept) == digest => Ok(()),
            // Whether the list counts is not known now, and a wrong guess
            // deletes items. A restart finds out.
            Err(StoreError::Memory) => panic!("no memory to check the saved list"),
            _ => Err(error.into()),
        },
    }
}

fn save<S: VaultStorage, R: RandomSource>(
    store: &mut S,
    rng: &mut R,
    list: &List,
    key: &[u8; 32],
    salt: &[u8; SALT_BYTES],
    revision: u32,
) -> Result<(), VaultError> {
    let mut nonce = [0u8; NONCE_BYTES];
    rng.fill_random(&mut nonce);
    let blob = list.seal(key, salt, &nonce).ok_or(VaultError::Memory)?;
    write_list(store, blob, revision)
}

/// Splits a container (of older firmware, or a backup that came in) into
/// items. The container stays until the items were read back and make the
/// very same container again; when something fails nothing changes.
async fn split<S: VaultStorage, R: RandomSource>(
    store: &mut S,
    rng: &mut R,
    kept: Kept,
    key: &[u8; 32],
    salt: &[u8; SALT_BYTES],
    revision: u32,
) -> Result<List, VaultError> {
    store.sweep_items(&|_| false);
    let mut list = List::empty();
    rng.fill_random(&mut list.key);
    list.nonce = kept.nonce();
    let result = split_rows(store, rng, &kept, key, &mut list).await.and_then(|canonical| {
        measure(store, &mut list, key, salt)?;
        if canonical {
            if list.hash != kept.hash || list.size != kept.size {
                return Err(VaultError::DamagedItem);
            }
        } else {
            // Other text needs another nonce.
            rng.fill_random(&mut list.nonce);
            measure(store, &mut list, key, salt)?;
        }
        save(store, rng, &list, key, salt, revision)
    });
    if let Err(error) = result {
        store.sweep_items(&|_| false);
        return Err(error);
    }
    if let Sealed::Parts { side, .. } = kept.sealed {
        store.delete_parts(side);
    }
    Ok(list)
}

async fn split_rows<S: VaultStorage, R: RandomSource>(
    store: &mut S,
    rng: &mut R,
    kept: &Kept,
    key: &[u8; 32],
    list: &mut List,
) -> Result<bool, VaultError> {
    let mut stream = Stream::new(key, &kept.nonce());
    let mut splitter = Splitter::new();
    let mut index = 0;
    let end = kept.size - TAG_BYTES;
    while let Some(mut piece) = kept.piece(store, index)? {
        let from = index * PART_BYTES;
        let start = HEADER_BYTES.saturating_sub(from).min(piece.len());
        let stop = end.saturating_sub(from).min(piece.len());
        let mut result = Ok(());
        if start < stop {
            stream.open(&mut piece[start..stop]);
            for &byte in &piece[start..stop] {
                let Some(mut row) = splitter.push(byte) else {
                    continue;
                };
                result = classify(&row).ok_or(VaultError::InvalidObjects).and_then(|(id, kind)| {
                    if list.entries.len() >= store.item_limit() {
                        return Err(VaultError::Container(ContainerError::TooLarge));
                    }
                    let slot = list.free_slot(&[]).ok_or(VaultError::Storage(StoreError::Full))?;
                    list.entries.reserve().ok_or(VaultError::Memory)?;
                    let entry = write_entry(store, rng, &list.key, slot, id, kind, &row)?;
                    list.entries.push(entry);
                    Ok(())
                });
                row.zeroize();
                if result.is_err() {
                    break;
                }
                YieldOnce(false).await;
            }
        }
        piece.zeroize();
        result?;
        index += 1;
    }
    if !splitter.complete() {
        return Err(VaultError::InvalidObjects);
    }
    Ok(splitter.canonical)
}

impl Default for Vault {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for Vault {
    fn drop(&mut self) {
        self.lock();
    }
}

fn validate_pin(pin: &[u8]) -> Result<(), VaultError> {
    if (PIN_MIN..=PIN_MAX).contains(&pin.len()) {
        Ok(())
    } else {
        Err(VaultError::InvalidPin)
    }
}
