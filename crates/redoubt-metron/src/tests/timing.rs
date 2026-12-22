// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
// See LICENSE-MIT and LICENSE-APACHE in the crate root.

use core::hint::black_box;

use crate::assess::{assess, assess_until_non_constant};
use crate::consts::THRESHOLD;
use crate::enums::{Class, Verdict};

use crate::tests::support::random_bytes;

const SECRET: [u8; 64] = [0xa5; 64];
const MEASUREMENTS: usize = 1_000_000;
const CAP: usize = 10_000_000;

fn prepare_against_the_secret(class: Class, input: &mut Vec<u8>) {
    match class {
        Class::Fixed => *input = SECRET.to_vec(),
        Class::Random => *input = random_bytes(SECRET.len()),
    }
}

fn prepare_a_choice(class: Class, input: &mut u8) {
    match class {
        Class::Fixed => *input = 0,
        Class::Random => *input = random_bytes(1).first().map_or(0, |byte| byte & 1),
    }
}

#[inline(never)]
fn short_circuiting_eq(left: &[u8], right: &[u8]) -> bool {
    for (one, other) in left.iter().zip(right) {
        if one != other {
            return false;
        }
    }

    true
}

#[inline(never)]
fn folding_eq(left: &[u8], right: &[u8]) -> bool {
    let mut differing = 0_u8;

    for (one, other) in left.iter().zip(right) {
        differing |= one ^ other;
    }

    black_box(differing) == 0
}

#[inline(never)]
fn branching_select(bit: u8) -> u64 {
    if black_box(bit) == 1 {
        // Each step through `black_box`: folded at compile time, the product is a constant and this branch costs what
        // the other does.
        return (1..64_u64).fold(1, |product, factor| {
            black_box(product.wrapping_mul(factor | 1))
        });
    }

    0
}

#[inline(never)]
fn masked_select(bit: u8, chosen: u64, other: u64) -> u64 {
    let mask = 0_u64.wrapping_sub(u64::from(black_box(bit)));

    (chosen & mask) | (other & !mask)
}

// ============================================================================
// a comparison against a secret
// ============================================================================

#[test]
#[ignore = "Reads the machine's cycles: run alone, in release, with --run-ignored only."]
fn test_a_comparison_that_stops_at_the_first_difference_is_found_non_constant() {
    let verdict = assess_until_non_constant(CAP, &mut prepare_against_the_secret, &mut |input| {
        black_box(short_circuiting_eq(black_box(input), &SECRET));
    });

    assert!(
        matches!(verdict, Verdict::NonConstant { t, measurements } if t > THRESHOLD && measurements <= CAP),
        "{verdict:?}"
    );
}

#[test]
#[ignore = "Reads the machine's cycles: run alone, in release, with --run-ignored only."]
fn test_a_comparison_that_folds_every_byte_is_found_constant() {
    let verdict = assess(
        MEASUREMENTS,
        &mut prepare_against_the_secret,
        &mut |input| {
            black_box(folding_eq(black_box(input), &SECRET));
        },
    );

    assert!(
        matches!(verdict, Verdict::Constant { t, measurements } if t <= THRESHOLD && measurements == MEASUREMENTS),
        "{verdict:?}"
    );
}

// ============================================================================
// a selection by a secret bit
// ============================================================================

#[test]
#[ignore = "Reads the machine's cycles: run alone, in release, with --run-ignored only."]
fn test_a_selection_that_branches_on_the_bit_is_found_non_constant() {
    let verdict = assess_until_non_constant(CAP, &mut prepare_a_choice, &mut |bit: &u8| {
        black_box(branching_select(*bit));
    });

    assert!(
        matches!(verdict, Verdict::NonConstant { t, measurements } if t > THRESHOLD && measurements <= CAP),
        "{verdict:?}"
    );
}

#[test]
#[ignore = "Reads the machine's cycles: run alone, in release, with --run-ignored only."]
fn test_a_selection_by_mask_is_found_constant() {
    let verdict = assess(MEASUREMENTS, &mut prepare_a_choice, &mut |bit: &u8| {
        black_box(masked_select(*bit, black_box(7), black_box(9)));
    });

    assert!(
        matches!(verdict, Verdict::Constant { t, measurements } if t <= THRESHOLD && measurements == MEASUREMENTS),
        "{verdict:?}"
    );
}
