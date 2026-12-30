//! The screen of an espcrypt board: what is on it and what a touch does. It
//! knows no pins and no vault, so it also runs on a computer: `Ui` draws on a
//! `Canvas` and asks a `Board` for everything else.

#![no_std]

extern crate alloc;

pub mod board;
pub mod canvas;
pub mod font;
pub mod gauge;
mod firmware;
mod keys;
mod kit;
mod pages;
pub mod pen;
pub mod photo;
mod scan;
mod spectrum;
pub mod text;
mod time;
mod ui;
pub mod verdict;

pub use ui::{TICKS, Ui};
