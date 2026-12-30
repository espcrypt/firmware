#![no_std]

extern crate alloc;

mod container;
mod items;
pub mod logins;
mod pbkdf2;
mod rows;
mod vault;
mod wipe;

pub use container::{ContainerError, HEADER_BYTES, MAX_CONTAINER_BYTES, NONCE_BYTES, SALT_BYTES, Stream, TAG_BYTES, same};
pub use items::{ENTRY_BYTES, Edit, MAX_ITEMS, PART_BYTES, Sealed, describe};
pub use pbkdf2::{PBKDF2_ROUNDS, ROUNDS, derive_key_async, derive_key_rounds_async, note_rounds};
pub use rows::{Splitter, KIND_FILE, KIND_KEY, KIND_SSH, KIND_TOTP, wipe_value};
pub use vault::{RandomSource, StoreError, Vault, VaultError, VaultStorage, open_sealed, passphrase_key};
pub use wipe::too_alike;
