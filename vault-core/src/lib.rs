#![no_std]

extern crate alloc;

mod container;
mod items;
mod pbkdf2;
mod rows;
mod vault;

pub use container::{ContainerError, MAX_CONTAINER_BYTES};
pub use items::{ENTRY_BYTES, Edit, MAX_ITEMS, PART_BYTES, Sealed, describe};
pub use pbkdf2::{PBKDF2_ROUNDS, derive_key_async, derive_key_rounds_async};
pub use rows::{KIND_FILE, KIND_KEY, KIND_SSH, KIND_TOTP, wipe_value};
pub use vault::{RandomSource, StoreError, Vault, VaultError, VaultStorage};
