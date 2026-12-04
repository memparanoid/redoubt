// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: GPL-3.0-only
// See LICENSE in the repository root for full license text.

//! AEGIS-256, the AES round function used as a permutation.
//!
//! One key, one nonce, one message. The state is six blocks of a hundred and
//! twenty-eight bits, and it lives in the vector registers for the length of a
//! call. The tag is the 256-bit one.
//!
//! There is no portable implementation: the build script assembles for every
//! target whose ABI fits and asks nothing about the machine that will run the
//! result. One without AES stops at the first instruction rather than answering
//! wrong, so that question is asked at runtime, where this AEAD is chosen over
//! another. A target whose ABI does not fit gets routines that panic.
//!
//! ## License
//!
//! GPL-3.0-only

#![cfg_attr(not(test), no_std)]
#![warn(missing_docs)]

#[cfg(test)]
extern crate std;

#[cfg(all(test, aegis256_asm))]
mod tests;

mod aegis256;
mod asm;

pub use aegis256::Aegis256;

/// Whether the build script found assembly for this target.
///
/// False means there is nothing to call, and [`Aegis256::new`] answers `None`,
/// as it does on a machine without the AES instructions. It says nothing about
/// whether the machine running the result has them.
pub const HAS_ASM: bool = cfg!(aegis256_asm);
