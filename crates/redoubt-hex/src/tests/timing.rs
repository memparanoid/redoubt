// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: GPL-3.0-only
// See LICENSE in the repository root for full license text.

//! Only `Backend::Auto` is timed: the portable backend promises nothing about time.

use core::hint::black_box;

use redoubt_asm::Backend;
use redoubt_metron::{Class, THRESHOLD, Verdict, assess, assess_until_non_constant};
use redoubt_test_utils::random_bytes;

use crate::backend::{bytes_to_hex, hex_to_bytes};

const BYTES: usize = 32;
const DIGITS: usize = 2 * BYTES;
const MEASUREMENTS: usize = 1_000_000;
const CAP: usize = 10_000_000;

/// The digits of `BYTES` bytes, with the `Default` an array this long does not have.
struct Digits([u8; DIGITS]);

impl Default for Digits {
    fn default() -> Self {
        Self([0; DIGITS])
    }
}

fn prepare_bytes(class: Class, bytes: &mut [u8; BYTES]) {
    match class {
        Class::Fixed => *bytes = [0x5a; BYTES],
        Class::Random => bytes.copy_from_slice(&random_bytes(BYTES)),
    }
}

/// Digits in the fixed class and random bytes, nearly never all digits, in the other: each class
/// takes one side of the refusal.
fn prepare_digits(class: Class, digits: &mut Digits) {
    match class {
        Class::Fixed => digits.0.copy_from_slice(&b"9e41aFfA".repeat(DIGITS / 8)),
        Class::Random => digits.0.copy_from_slice(&random_bytes(DIGITS)),
    }
}

fn it_starts_with_a_set_bit(bytes: &[u8]) -> bool {
    bytes.first().is_some_and(|byte| black_box(*byte) & 1 == 1)
}

#[inline(never)]
fn encode_once(bytes: &[u8; BYTES], digits: &mut [u8; DIGITS]) {
    // SAFETY: `DIGITS` is twice `BYTES`.
    unsafe { bytes_to_hex(Backend::Auto, bytes, digits) };
}

#[inline(never)]
fn encode_again_on_a_set_bit(bytes: &[u8; BYTES], digits: &mut [u8; DIGITS]) {
    encode_once(bytes, digits);

    if it_starts_with_a_set_bit(bytes) {
        encode_once(bytes, digits);
    }
}

#[inline(never)]
fn decode_once(digits: &Digits, bytes: &mut [u8; BYTES]) -> bool {
    // SAFETY: `DIGITS` is even, and twice `BYTES`.
    unsafe { hex_to_bytes(Backend::Auto, &digits.0, bytes) }
}

#[inline(never)]
fn decode_again_on_a_set_bit(digits: &Digits, bytes: &mut [u8; BYTES]) -> bool {
    let accepted = decode_once(digits, bytes);

    if it_starts_with_a_set_bit(&digits.0) {
        return decode_once(digits, bytes);
    }

    accepted
}

// ============================================================================
// bytes_to_hex
// ============================================================================

#[test]
#[ignore = "Reads the machine's cycles: run alone, in release, with --run-ignored only."]
fn test_bytes_to_hex_run_again_on_a_set_bit_is_found_non_constant() {
    let mut digits = [0_u8; DIGITS];

    let verdict = assess_until_non_constant(CAP, &mut prepare_bytes, &mut |bytes| {
        encode_again_on_a_set_bit(black_box(bytes), &mut digits);
        black_box(&digits);
    });

    assert!(
        matches!(verdict, Verdict::NonConstant { t, measurements } if t > THRESHOLD && measurements <= CAP),
        "{verdict:?}"
    );
}

#[test]
#[ignore = "Reads the machine's cycles: run alone, in release, with --run-ignored only."]
fn test_bytes_to_hex_is_found_constant() {
    let mut digits = [0_u8; DIGITS];

    let verdict = assess(MEASUREMENTS, &mut prepare_bytes, &mut |bytes| {
        encode_once(black_box(bytes), &mut digits);
        black_box(&digits);
    });

    assert!(
        matches!(verdict, Verdict::Constant { t, measurements } if t <= THRESHOLD && measurements == MEASUREMENTS),
        "{verdict:?}"
    );
}

// ============================================================================
// hex_to_bytes
// ============================================================================

#[test]
#[ignore = "Reads the machine's cycles: run alone, in release, with --run-ignored only."]
fn test_hex_to_bytes_run_again_on_a_set_bit_is_found_non_constant() {
    let mut bytes = [0_u8; BYTES];

    let verdict = assess_until_non_constant(CAP, &mut prepare_digits, &mut |digits| {
        black_box(decode_again_on_a_set_bit(black_box(digits), &mut bytes));
        black_box(&bytes);
    });

    assert!(
        matches!(verdict, Verdict::NonConstant { t, measurements } if t > THRESHOLD && measurements <= CAP),
        "{verdict:?}"
    );
}

#[test]
#[ignore = "Reads the machine's cycles: run alone, in release, with --run-ignored only."]
fn test_hex_to_bytes_is_found_constant() {
    let mut bytes = [0_u8; BYTES];

    let verdict = assess(MEASUREMENTS, &mut prepare_digits, &mut |digits| {
        black_box(decode_once(black_box(digits), &mut bytes));
        black_box(&bytes);
    });

    assert!(
        matches!(verdict, Verdict::Constant { t, measurements } if t <= THRESHOLD && measurements == MEASUREMENTS),
        "{verdict:?}"
    );
}
