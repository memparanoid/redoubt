// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
// See LICENSE-MIT and LICENSE-APACHE in the crate root.

use core::hint::black_box;
use std::cell::Cell;

use crate::assess::{assess, assess_until_non_constant};
use crate::consts::{BATCH, THRESHOLD};
use crate::enums::{Class, Verdict};

use crate::tests::support::measurements_of;

const SLOW: u64 = 10_000;
const CAP: usize = 100 * BATCH;
const ASKED: usize = 2 * BATCH + 7;

fn prepare_slow_when_fixed(class: Class, rounds: &mut u64) {
    match class {
        Class::Fixed => *rounds = SLOW,
        Class::Random => *rounds = 0,
    }
}

#[inline(never)]
fn spin(rounds: u64) {
    for round in 0..rounds {
        black_box(round);
    }
}

// ============================================================================
// assess
// ============================================================================

#[test]
fn test_assess_measures_nothing_when_asked_for_nothing() {
    let verdict = assess(0, &mut |_, _: &mut u8| {}, &mut |_| {});

    assert_eq!(
        verdict,
        Verdict::Constant {
            t: 0.0,
            measurements: 0
        }
    );
}

#[test]
fn test_assess_prepares_and_times_every_measurement_asked_across_batches() {
    let preparations = Cell::new(0_usize);
    let timings = Cell::new(0_usize);

    let verdict = assess(
        ASKED,
        &mut |_, _: &mut u8| preparations.set(preparations.get() + 1),
        &mut |_| timings.set(timings.get() + 1),
    );

    assert_eq!(measurements_of(&verdict), ASKED);
    assert_eq!((preparations.get(), timings.get()), (ASKED, ASKED));
}

// ============================================================================
// assess_until_non_constant
// ============================================================================

#[test]
fn test_assess_until_non_constant_measures_nothing_under_a_cap_of_nothing() {
    let verdict = assess_until_non_constant(0, &mut |_, _: &mut u8| {}, &mut |_| {});

    assert_eq!(
        verdict,
        Verdict::Constant {
            t: 0.0,
            measurements: 0
        }
    );
}

#[test]
fn test_assess_until_non_constant_stops_at_a_cap_below_a_batch() {
    let preparations = Cell::new(0_usize);
    let timings = Cell::new(0_usize);

    let verdict = assess_until_non_constant(
        3,
        &mut |_, _: &mut u8| preparations.set(preparations.get() + 1),
        &mut |_| timings.set(timings.get() + 1),
    );

    assert_eq!(measurements_of(&verdict), 3);
    assert_eq!((preparations.get(), timings.get()), (3, 3));
}

#[test]
fn test_assess_until_non_constant_stops_at_the_batch_that_tells_the_classes_apart() {
    let verdict = assess_until_non_constant(CAP, &mut prepare_slow_when_fixed, &mut |rounds| {
        spin(*rounds);
    });

    assert!(
        matches!(
            verdict,
            Verdict::NonConstant { t, measurements }
                if t > THRESHOLD && measurements % BATCH == 0 && measurements < CAP
        ),
        "{verdict:?}"
    );
}
