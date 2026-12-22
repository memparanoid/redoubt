// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
// See LICENSE-MIT and LICENSE-APACHE in the crate root.

//! What Memcheck is told is secret, and what a construction declares public again.
//!
//! Memcheck reports every conditional jump and every address that depends on a byte it was told is undefined, so
//! marking bytes undefined is telling it they are secret. A construction that must branch on one value derived from
//! a secret, the answer it hands back, declares that value public.
//!
//! ## License
//!
//! Licensed under MIT or Apache-2.0, at your option.

#![cfg_attr(not(test), no_std)]
#![warn(missing_docs)]

#[cfg(test)]
mod tests;

mod declassify;

#[cfg(all(feature = "constant-time", target_os = "linux", target_env = "gnu"))]
mod secret;

pub use declassify::declassify;

#[cfg(all(feature = "constant-time", target_os = "linux", target_env = "gnu"))]
pub use secret::mark_as_secret;
