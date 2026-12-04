// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: GPL-3.0-only
// See LICENSE in the repository root for full license text.

//! The contract every AEAD here answers to, the widths they work in, the one
//! error they fail with, the one value they may branch on after a secret, and
//! whether the processor has the AES instructions AEGIS runs on.
//!
//! It allocates nothing and its one dependency is `cpufeatures`, for that last
//! question, so a backend implements these traits without inheriting anybody's
//! idea of where randomness comes from.
//!
//! ## License
//!
//! GPL-3.0-only

#![cfg_attr(not(test), no_std)]
#![warn(missing_docs)]

#[cfg(test)]
extern crate std;

#[cfg(test)]
mod tests;

mod declassify;
mod detection;
mod error;
mod traits;

pub mod consts;

pub use declassify::declassify;
pub use detection::machine_has_aes;
pub use error::AeadCoreError;
pub use traits::{AeadBackend, AeadDecrypt, AeadEncrypt, AeadSizes};
