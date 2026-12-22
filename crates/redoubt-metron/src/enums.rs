// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
// See LICENSE-MIT and LICENSE-APACHE in the crate root.

/// Which of the two inputs a measurement is timed on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// The input that is the same for every measurement of its class.
    Fixed,
    /// An input made anew for each measurement.
    Random,
}

/// What the timings say: the largest |t| over every test, and how many measurements it rests on.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Verdict {
    /// No test told the classes apart. It holds up to these measurements and says nothing of more.
    Constant {
        /// The largest |t|.
        t: f64,
        /// How many were taken.
        measurements: usize,
    },
    /// Some test told the classes apart.
    NonConstant {
        /// The largest |t|.
        t: f64,
        /// How many were taken.
        measurements: usize,
    },
}
