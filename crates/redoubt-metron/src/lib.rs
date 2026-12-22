// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
// See LICENSE-MIT and LICENSE-APACHE in the crate root.

//! Whether a piece of code runs in constant time on this machine, told by its timings for two classes of input.
//!
//! The method is the leakage detection test of Reparaz, Balasch and Verbauwhede, "Dude, is my code constant
//! time?", DATE 2017 ([ePrint 2016/1123](https://eprint.iacr.org/2016/1123),
//! [PDF](https://eprint.iacr.org/2016/1123.pdf)): an operation is timed on a fixed input and on random ones,
//! interleaved at random, and Welch's t-test says whether the two distributions of its timings differ, over every
//! measurement and over the measurements below each of several percentiles.
//!
//! ## License
//!
//! Licensed under MIT or Apache-2.0, at your option.

#![warn(missing_docs)]

#[cfg(test)]
mod tests;

mod assess;
mod consts;
mod cycles;
mod enums;
mod statistics;
mod structs;

pub use assess::{assess, assess_until_non_constant};
pub use consts::{BATCH, PERCENTILES, THRESHOLD};
pub use enums::{Class, Verdict};
