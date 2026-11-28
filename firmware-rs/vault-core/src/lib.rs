#![no_std]

extern crate alloc;

mod container;
mod pbkdf2;

pub use container::{
    ContainerError, MAX_CONTAINER_BYTES, open_container, reseal_container, seal_container,
};
pub use pbkdf2::{PBKDF2_ROUNDS, derive_key_async};
