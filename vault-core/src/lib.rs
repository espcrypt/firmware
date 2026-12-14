#![no_std]

extern crate alloc;

mod container;
mod pbkdf2;
mod vault;

pub use container::{
    ContainerError, MAX_CONTAINER_BYTES, open_container, reseal_container, seal_container,
};
pub use pbkdf2::{PBKDF2_ROUNDS, derive_key_async, derive_key_rounds_async};
pub use vault::{RandomSource, StoreError, Vault, VaultError, VaultStorage, count_objects};
