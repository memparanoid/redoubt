// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
// See LICENSE-MIT and LICENSE-APACHE in the crate root.

use crate::cycles::cycles;
use crate::enums::{Class, Verdict};
use crate::structs::Assessment;

/// Times `operation` on `measurements` inputs, each made by `prepare` for the class it was given, and says whether
/// the classes take different times. Only `operation` is timed; `prepare` runs before the timing.
pub fn assess<I: Default>(
    measurements: usize,
    prepare: &mut dyn FnMut(Class, &mut I),
    operation: &mut dyn FnMut(&I),
) -> Verdict {
    let mut assessment = Assessment::new(cycles());

    while let Some(count) = assessment.next_batch(measurements) {
        assessment.measure(count, prepare, operation);
    }

    assessment.verdict()
}

/// Times `operation` on inputs made by `prepare`, a batch at a time, until a test tells the classes apart or `cap`
/// measurements are taken. Only `operation` is timed; `prepare` runs before the timing.
pub fn assess_until_non_constant<I: Default>(
    cap: usize,
    prepare: &mut dyn FnMut(Class, &mut I),
    operation: &mut dyn FnMut(&I),
) -> Verdict {
    let mut assessment = Assessment::new(cycles());

    while let Some(count) = assessment.next_batch_until_non_constant(cap) {
        assessment.measure(count, prepare, operation);
    }

    assessment.verdict()
}
