// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
// See LICENSE-MIT and LICENSE-APACHE in the crate root.

/// The |t| past which a test tells the two classes apart: the paper's 4.5.
pub const THRESHOLD: f64 = 4.5;

/// The fractions of the first batch's timings, from the shortest up, at or below which each cropped test keeps a
/// measurement.
pub const PERCENTILES: [f64; 6] = [0.5, 0.75, 0.9, 0.95, 0.99, 0.999];

/// One test per crop, and one over every measurement.
pub(crate) const TESTS: usize = PERCENTILES.len() + 1;

/// How many inputs are prepared before any of them is timed.
pub const BATCH: usize = 10_000;
