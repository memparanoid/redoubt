// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: GPL-3.0-only
// See LICENSE in the repository root for full license text.

use core::hint::black_box;

use rstest::rstest;

use redoubt_asm::Backend;
use redoubt_metron::{Class, THRESHOLD, Verdict, assess, assess_until_non_constant};
use redoubt_test_utils::random_bytes;

use crate::eq::constant_time_eq_using;

const WIDTH: usize = 64;
const MEASUREMENTS: usize = 1_000_000;
const CAP: usize = 10_000_000;

/// What every input is compared against.
const SECRET: [u8; WIDTH] = [0x5a; WIDTH];

/// The secret itself in the fixed class and random bytes in the other, so that each class takes
/// one side of the answer.
fn prepare(class: Class, bytes: &mut Vec<u8>) {
    *bytes = match class {
        Class::Fixed => SECRET.to_vec(),
        Class::Random => random_bytes(WIDTH),
    };
}

#[inline(never)]
fn eq_once(backend: Backend, bytes: &[u8]) -> bool {
    constant_time_eq_using(backend, bytes, &SECRET)
}

#[inline(never)]
fn eq_again_on_a_set_bit(backend: Backend, bytes: &[u8]) -> bool {
    let answer = eq_once(backend, bytes);

    if bytes.first().is_some_and(|byte| black_box(*byte) & 1 == 1) {
        return eq_once(backend, bytes);
    }

    answer
}

// ============================================================================
// constant_time_eq
// ============================================================================

#[rstest]
#[ignore = "Reads the machine's cycles: run alone, in release, with --run-ignored only."]
fn test_eq_run_again_on_a_set_bit_is_found_non_constant(
    #[values(Backend::Rust, Backend::Auto)] backend: Backend,
) {
    let verdict = assess_until_non_constant(CAP, &mut prepare, &mut |bytes| {
        black_box(eq_again_on_a_set_bit(backend, black_box(bytes)));
    });

    assert!(
        matches!(verdict, Verdict::NonConstant { t, measurements } if t > THRESHOLD && measurements <= CAP),
        "{verdict:?}"
    );
}

#[rstest]
#[ignore = "Reads the machine's cycles: run alone, in release, with --run-ignored only."]
fn test_eq_is_found_constant(#[values(Backend::Rust, Backend::Auto)] backend: Backend) {
    let verdict = assess(MEASUREMENTS, &mut prepare, &mut |bytes| {
        black_box(eq_once(backend, black_box(bytes)));
    });

    assert!(
        matches!(verdict, Verdict::Constant { t, measurements } if t <= THRESHOLD && measurements == MEASUREMENTS),
        "{verdict:?}"
    );
}
