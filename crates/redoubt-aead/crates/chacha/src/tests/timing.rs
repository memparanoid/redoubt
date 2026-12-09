// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: GPL-3.0-only
// See LICENSE in the repository root for full license text.

//! Only `Backend::Auto` is timed: the portable backend promises nothing about time. What varies
//! between the classes is the key.

use core::hint::black_box;

use redoubt_aead_core::consts::chacha::{HNONCE_SIZE, KEY_SIZE, XNONCE_SIZE};
use redoubt_asm::Backend;
use redoubt_metron::{Class, THRESHOLD, Verdict, assess, assess_until_non_constant};
use redoubt_test_utils::random_bytes;

use crate::backend::{subkey, xor, xxor};

const MESSAGE: usize = 200;
const MEASUREMENTS: usize = 1_000_000;
const CAP: usize = 10_000_000;

fn prepare_key(class: Class, key: &mut [u8; KEY_SIZE]) {
    match class {
        Class::Fixed => *key = [0x5a; KEY_SIZE],
        Class::Random => key.copy_from_slice(&random_bytes(KEY_SIZE)),
    }
}

fn it_starts_with_a_set_bit(key: &[u8; KEY_SIZE]) -> bool {
    key.first().is_some_and(|byte| black_box(*byte) & 1 == 1)
}

#[inline(never)]
fn subkey_once(key: &[u8; KEY_SIZE], out: &mut [u8; KEY_SIZE]) {
    subkey(Backend::Auto, out, key, &[0xa5; HNONCE_SIZE]);
}

#[inline(never)]
fn subkey_again_on_a_set_bit(key: &[u8; KEY_SIZE], out: &mut [u8; KEY_SIZE]) {
    subkey_once(key, out);

    if it_starts_with_a_set_bit(key) {
        subkey_once(key, out);
    }
}

#[inline(never)]
fn xor_once(key: &[u8; KEY_SIZE], nonce: &[u8], data: &mut [u8; MESSAGE]) {
    xor(Backend::Auto, key, nonce, 1, data);
}

#[inline(never)]
fn xor_again_on_a_set_bit(key: &[u8; KEY_SIZE], nonce: &[u8], data: &mut [u8; MESSAGE]) {
    xor_once(key, nonce, data);

    if it_starts_with_a_set_bit(key) {
        xor_once(key, nonce, data);
    }
}

#[inline(never)]
fn xxor_once(key: &[u8; KEY_SIZE], data: &mut [u8; MESSAGE]) {
    xxor(Backend::Auto, key, &[0xa5; XNONCE_SIZE], 1, data);
}

#[inline(never)]
fn xxor_again_on_a_set_bit(key: &[u8; KEY_SIZE], data: &mut [u8; MESSAGE]) {
    xxor_once(key, data);

    if it_starts_with_a_set_bit(key) {
        xxor_once(key, data);
    }
}

// ============================================================================
// subkey
// ============================================================================

#[test]
#[ignore = "Reads the machine's cycles: run alone, in release, with --run-ignored only."]
fn test_subkey_run_again_on_a_set_bit_is_found_non_constant() {
    let mut out = [0_u8; KEY_SIZE];

    let verdict = assess_until_non_constant(CAP, &mut prepare_key, &mut |key| {
        subkey_again_on_a_set_bit(black_box(key), &mut out);
        black_box(&out);
    });

    assert!(
        matches!(verdict, Verdict::NonConstant { t, measurements } if t > THRESHOLD && measurements <= CAP),
        "{verdict:?}"
    );
}

#[test]
#[ignore = "Reads the machine's cycles: run alone, in release, with --run-ignored only."]
fn test_subkey_is_found_constant() {
    let mut out = [0_u8; KEY_SIZE];

    let verdict = assess(MEASUREMENTS, &mut prepare_key, &mut |key| {
        subkey_once(black_box(key), &mut out);
        black_box(&out);
    });

    assert!(
        matches!(verdict, Verdict::Constant { t, measurements } if t <= THRESHOLD && measurements == MEASUREMENTS),
        "{verdict:?}"
    );
}

// ============================================================================
// xor
// ============================================================================

#[test]
#[ignore = "Reads the machine's cycles: run alone, in release, with --run-ignored only."]
fn test_xor_run_again_on_a_set_bit_is_found_non_constant() {
    let mut data = [0x3c_u8; MESSAGE];

    let verdict = assess_until_non_constant(CAP, &mut prepare_key, &mut |key| {
        xor_again_on_a_set_bit(black_box(key), &[0xa5; 12], &mut data);
        black_box(&data);
    });

    assert!(
        matches!(verdict, Verdict::NonConstant { t, measurements } if t > THRESHOLD && measurements <= CAP),
        "{verdict:?}"
    );
}

#[test]
#[ignore = "Reads the machine's cycles: run alone, in release, with --run-ignored only."]
fn test_xor_under_a_twelve_byte_nonce_is_found_constant() {
    let mut data = [0x3c_u8; MESSAGE];

    let verdict = assess(MEASUREMENTS, &mut prepare_key, &mut |key| {
        xor_once(black_box(key), &[0xa5; 12], &mut data);
        black_box(&data);
    });

    assert!(
        matches!(verdict, Verdict::Constant { t, measurements } if t <= THRESHOLD && measurements == MEASUREMENTS),
        "{verdict:?}"
    );
}

#[test]
#[ignore = "Reads the machine's cycles: run alone, in release, with --run-ignored only."]
fn test_xor_under_an_eight_byte_nonce_is_found_constant() {
    let mut data = [0x3c_u8; MESSAGE];

    let verdict = assess(MEASUREMENTS, &mut prepare_key, &mut |key| {
        xor_once(black_box(key), &[0xa5; 8], &mut data);
        black_box(&data);
    });

    assert!(
        matches!(verdict, Verdict::Constant { t, measurements } if t <= THRESHOLD && measurements == MEASUREMENTS),
        "{verdict:?}"
    );
}

// ============================================================================
// xxor
// ============================================================================

#[test]
#[ignore = "Reads the machine's cycles: run alone, in release, with --run-ignored only."]
fn test_xxor_run_again_on_a_set_bit_is_found_non_constant() {
    let mut data = [0x3c_u8; MESSAGE];

    let verdict = assess_until_non_constant(CAP, &mut prepare_key, &mut |key| {
        xxor_again_on_a_set_bit(black_box(key), &mut data);
        black_box(&data);
    });

    assert!(
        matches!(verdict, Verdict::NonConstant { t, measurements } if t > THRESHOLD && measurements <= CAP),
        "{verdict:?}"
    );
}

#[test]
#[ignore = "Reads the machine's cycles: run alone, in release, with --run-ignored only."]
fn test_xxor_is_found_constant() {
    let mut data = [0x3c_u8; MESSAGE];

    let verdict = assess(MEASUREMENTS, &mut prepare_key, &mut |key| {
        xxor_once(black_box(key), &mut data);
        black_box(&data);
    });

    assert!(
        matches!(verdict, Verdict::Constant { t, measurements } if t <= THRESHOLD && measurements == MEASUREMENTS),
        "{verdict:?}"
    );
}
