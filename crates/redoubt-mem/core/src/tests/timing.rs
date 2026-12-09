// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: GPL-3.0-only
// See LICENSE in the repository root for full license text.

use core::cell::RefCell;
use core::hint::black_box;

use rstest::rstest;

use redoubt_asm::Backend;
use redoubt_metron::{Class, THRESHOLD, Verdict, assess, assess_until_non_constant};
use redoubt_test_utils::random_bytes;

use crate::backend::{copy_nonoverlapping, is_zeroized, swap_nonoverlapping, zeroize};

const WIDTH: usize = 64;
const MEASUREMENTS: usize = 1_000_000;
const CAP: usize = 10_000_000;

/// The fixed class's bytes, against random ones in the other.
const FIXED: [u8; WIDTH] = [0x5a; WIDTH];

fn prepare(class: Class, bytes: &mut RefCell<Vec<u8>>) {
    *bytes.get_mut() = match class {
        Class::Fixed => FIXED.to_vec(),
        Class::Random => random_bytes(WIDTH),
    };
}

/// Zeros in the fixed class, so that each class takes one side of the answer.
fn prepare_zeros_against_random(class: Class, bytes: &mut RefCell<Vec<u8>>) {
    *bytes.get_mut() = match class {
        Class::Fixed => vec![0; WIDTH],
        Class::Random => random_bytes(WIDTH),
    };
}

fn it_starts_with_a_set_bit(bytes: &[u8]) -> bool {
    bytes.first().is_some_and(|byte| black_box(*byte) & 1 == 1)
}

#[inline(never)]
fn copy_once(backend: Backend, src: &[u8], dst: &mut [u8; WIDTH]) {
    let bytes = src.len().min(WIDTH);

    // SAFETY: `bytes` is no longer than either, and `dst` is borrowed exclusively, apart from `src`.
    unsafe { copy_nonoverlapping(backend, src.as_ptr(), dst.as_mut_ptr(), bytes) };
}

#[inline(never)]
fn copy_again_on_a_set_bit(backend: Backend, src: &[u8], dst: &mut [u8; WIDTH]) {
    copy_once(backend, src, dst);

    if it_starts_with_a_set_bit(src) {
        copy_once(backend, src, dst);
    }
}

#[inline(never)]
fn swap_once(backend: Backend, a: &mut [u8], b: &mut [u8; WIDTH]) {
    let bytes = a.len().min(WIDTH);

    // SAFETY: `bytes` is no longer than either, and both are borrowed exclusively, apart.
    unsafe { swap_nonoverlapping(backend, a.as_mut_ptr(), b.as_mut_ptr(), bytes) };
}

#[inline(never)]
fn swap_again_on_a_set_bit(backend: Backend, a: &mut [u8], b: &mut [u8; WIDTH]) {
    let set = it_starts_with_a_set_bit(a);

    swap_once(backend, a, b);

    if set {
        swap_once(backend, a, b);
    }
}

#[inline(never)]
fn zeroize_once(backend: Backend, bytes: &mut [u8]) {
    // SAFETY: `bytes` is borrowed exclusively, for its whole length.
    unsafe { zeroize(backend, bytes.as_mut_ptr(), bytes.len()) };
}

#[inline(never)]
fn zeroize_again_on_a_set_bit(backend: Backend, bytes: &mut [u8]) {
    let set = it_starts_with_a_set_bit(bytes);

    zeroize_once(backend, bytes);

    if set {
        zeroize_once(backend, bytes);
    }
}

#[inline(never)]
fn is_zeroized_once(backend: Backend, bytes: &[u8]) -> bool {
    is_zeroized(backend, bytes)
}

#[inline(never)]
fn is_zeroized_again_on_a_set_bit(backend: Backend, bytes: &[u8]) -> bool {
    let answer = is_zeroized_once(backend, bytes);

    if it_starts_with_a_set_bit(bytes) {
        return is_zeroized_once(backend, bytes);
    }

    answer
}

// ============================================================================
// copy_nonoverlapping
// ============================================================================

#[rstest]
#[ignore = "Reads the machine's cycles: run alone, in release, with --run-ignored only."]
fn test_copy_nonoverlapping_run_again_on_a_set_bit_is_found_non_constant(
    #[values(Backend::Rust, Backend::Auto)] backend: Backend,
) {
    let mut dst = [0_u8; WIDTH];

    let verdict = assess_until_non_constant(CAP, &mut prepare, &mut |bytes| {
        copy_again_on_a_set_bit(backend, &black_box(bytes).borrow(), &mut dst);
        black_box(&dst);
    });

    assert!(
        matches!(verdict, Verdict::NonConstant { t, measurements } if t > THRESHOLD && measurements <= CAP),
        "{verdict:?}"
    );
}

#[rstest]
#[ignore = "Reads the machine's cycles: run alone, in release, with --run-ignored only."]
fn test_copy_nonoverlapping_is_found_constant(
    #[values(Backend::Rust, Backend::Auto)] backend: Backend,
) {
    let mut dst = [0_u8; WIDTH];

    let verdict = assess(MEASUREMENTS, &mut prepare, &mut |bytes| {
        copy_once(backend, &black_box(bytes).borrow(), &mut dst);
        black_box(&dst);
    });

    assert!(
        matches!(verdict, Verdict::Constant { t, measurements } if t <= THRESHOLD && measurements == MEASUREMENTS),
        "{verdict:?}"
    );
}

// ============================================================================
// swap_nonoverlapping
// ============================================================================

#[rstest]
#[ignore = "Reads the machine's cycles: run alone, in release, with --run-ignored only."]
fn test_swap_nonoverlapping_run_again_on_a_set_bit_is_found_non_constant(
    #[values(Backend::Rust, Backend::Auto)] backend: Backend,
) {
    let mut other = [0xa5_u8; WIDTH];

    let verdict = assess_until_non_constant(CAP, &mut prepare, &mut |bytes| {
        swap_again_on_a_set_bit(backend, &mut black_box(bytes).borrow_mut(), &mut other);
        black_box(&other);
    });

    assert!(
        matches!(verdict, Verdict::NonConstant { t, measurements } if t > THRESHOLD && measurements <= CAP),
        "{verdict:?}"
    );
}

#[rstest]
#[ignore = "Reads the machine's cycles: run alone, in release, with --run-ignored only."]
fn test_swap_nonoverlapping_is_found_constant(
    #[values(Backend::Rust, Backend::Auto)] backend: Backend,
) {
    let mut other = [0xa5_u8; WIDTH];

    let verdict = assess(MEASUREMENTS, &mut prepare, &mut |bytes| {
        swap_once(backend, &mut black_box(bytes).borrow_mut(), &mut other);
        black_box(&other);
    });

    assert!(
        matches!(verdict, Verdict::Constant { t, measurements } if t <= THRESHOLD && measurements == MEASUREMENTS),
        "{verdict:?}"
    );
}

// ============================================================================
// is_zeroized
// ============================================================================

#[rstest]
#[ignore = "Reads the machine's cycles: run alone, in release, with --run-ignored only."]
fn test_is_zeroized_run_again_on_a_set_bit_is_found_non_constant(
    #[values(Backend::Rust, Backend::Auto)] backend: Backend,
) {
    let verdict = assess_until_non_constant(CAP, &mut prepare_zeros_against_random, &mut |bytes| {
        black_box(is_zeroized_again_on_a_set_bit(
            backend,
            &black_box(bytes).borrow(),
        ));
    });

    assert!(
        matches!(verdict, Verdict::NonConstant { t, measurements } if t > THRESHOLD && measurements <= CAP),
        "{verdict:?}"
    );
}

#[rstest]
#[ignore = "Reads the machine's cycles: run alone, in release, with --run-ignored only."]
fn test_is_zeroized_is_found_constant(#[values(Backend::Rust, Backend::Auto)] backend: Backend) {
    let verdict = assess(
        MEASUREMENTS,
        &mut prepare_zeros_against_random,
        &mut |bytes| {
            black_box(is_zeroized_once(backend, &black_box(bytes).borrow()));
        },
    );

    assert!(
        matches!(verdict, Verdict::Constant { t, measurements } if t <= THRESHOLD && measurements == MEASUREMENTS),
        "{verdict:?}"
    );
}

// ============================================================================
// zeroize
// ============================================================================

#[rstest]
#[ignore = "Reads the machine's cycles: run alone, in release, with --run-ignored only."]
fn test_zeroize_run_again_on_a_set_bit_is_found_non_constant(
    #[values(Backend::Rust, Backend::Auto)] backend: Backend,
) {
    let verdict = assess_until_non_constant(CAP, &mut prepare, &mut |bytes| {
        zeroize_again_on_a_set_bit(backend, &mut black_box(bytes).borrow_mut());
    });

    assert!(
        matches!(verdict, Verdict::NonConstant { t, measurements } if t > THRESHOLD && measurements <= CAP),
        "{verdict:?}"
    );
}

#[rstest]
#[ignore = "Reads the machine's cycles: run alone, in release, with --run-ignored only."]
fn test_zeroize_is_found_constant(#[values(Backend::Rust, Backend::Auto)] backend: Backend) {
    let verdict = assess(MEASUREMENTS, &mut prepare, &mut |bytes| {
        zeroize_once(backend, &mut black_box(bytes).borrow_mut());
    });

    assert!(
        matches!(verdict, Verdict::Constant { t, measurements } if t <= THRESHOLD && measurements == MEASUREMENTS),
        "{verdict:?}"
    );
}
