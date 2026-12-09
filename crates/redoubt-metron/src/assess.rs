// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: GPL-3.0-only
// See LICENSE in the repository root for full license text.

use crate::consts::{BATCH, THRESHOLD};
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

    while assessment.measured < measurements {
        let count = BATCH.min(measurements - assessment.measured);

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

    while assessment.measured < cap && assessment.largest_t() <= THRESHOLD {
        let count = BATCH.min(cap - assessment.measured);

        assessment.measure(count, prepare, operation);
    }

    assessment.verdict()
}
