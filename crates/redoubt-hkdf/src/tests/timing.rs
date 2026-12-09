// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: GPL-3.0-only
// See LICENSE in the repository root for full license text.

//! Only `Backend::Auto` is timed: the portable backend promises nothing about time. What varies
//! between the classes is the secret each routine takes: the message hashed, the key of the
//! HMAC, the input keying material of the derivation.

use alloc::vec;
use alloc::vec::Vec;
use core::hint::black_box;

use redoubt_asm::Backend;
use redoubt_metron::{Class, THRESHOLD, Verdict, assess, assess_until_non_constant};
use redoubt_test_utils::random_bytes;

use crate::backend::{hkdf_sha256, hmac_sha256, sha256_hash};
use crate::consts::HASH_SIZE;

const MESSAGE: usize = 200;
const KEY: usize = 32;
const IKM: usize = 64;
const SALT: [u8; 32] = [0xa5; 32];
const INFO: [u8; 40] = [0x3c; 40];
const OKM: usize = 100;
const MEASUREMENTS: usize = 1_000_000;
const CAP: usize = 10_000_000;

fn bytes_of(class: Class, len: usize) -> Vec<u8> {
    match class {
        Class::Fixed => vec![0x5a; len],
        Class::Random => random_bytes(len),
    }
}

fn prepare_message(class: Class, message: &mut Vec<u8>) {
    *message = bytes_of(class, MESSAGE);
}

fn prepare_key(class: Class, key: &mut Vec<u8>) {
    *key = bytes_of(class, KEY);
}

fn prepare_ikm(class: Class, ikm: &mut Vec<u8>) {
    *ikm = bytes_of(class, IKM);
}

fn it_starts_with_a_set_bit(bytes: &[u8]) -> bool {
    bytes.first().is_some_and(|byte| black_box(*byte) & 1 == 1)
}

#[inline(never)]
fn hash_once(message: &[u8], out: &mut [u8; HASH_SIZE]) {
    sha256_hash(Backend::Auto, message, out);
}

#[inline(never)]
fn hash_again_on_a_set_bit(message: &[u8], out: &mut [u8; HASH_SIZE]) {
    hash_once(message, out);

    if it_starts_with_a_set_bit(message) {
        hash_once(message, out);
    }
}

#[inline(never)]
fn hmac_once(key: &[u8], out: &mut [u8; HASH_SIZE]) {
    hmac_sha256(Backend::Auto, key, &[0x3c; MESSAGE], out);
}

#[inline(never)]
fn hmac_again_on_a_set_bit(key: &[u8], out: &mut [u8; HASH_SIZE]) {
    hmac_once(key, out);

    if it_starts_with_a_set_bit(key) {
        hmac_once(key, out);
    }
}

#[inline(never)]
fn hkdf_once(ikm: &[u8], okm: &mut [u8; OKM]) {
    hkdf_sha256(Backend::Auto, &SALT, ikm, &INFO, okm);
}

#[inline(never)]
fn hkdf_again_on_a_set_bit(ikm: &[u8], okm: &mut [u8; OKM]) {
    hkdf_once(ikm, okm);

    if it_starts_with_a_set_bit(ikm) {
        hkdf_once(ikm, okm);
    }
}

// ============================================================================
// sha256_hash
// ============================================================================

#[test]
#[ignore = "Reads the machine's cycles: run alone, in release, with --run-ignored only."]
fn test_sha256_hash_run_again_on_a_set_bit_is_found_non_constant() {
    let mut out = [0_u8; HASH_SIZE];

    let verdict = assess_until_non_constant(CAP, &mut prepare_message, &mut |message| {
        hash_again_on_a_set_bit(black_box(message), &mut out);
        black_box(&out);
    });

    assert!(
        matches!(verdict, Verdict::NonConstant { t, measurements } if t > THRESHOLD && measurements <= CAP),
        "{verdict:?}"
    );
}

#[test]
#[ignore = "Reads the machine's cycles: run alone, in release, with --run-ignored only."]
fn test_sha256_hash_is_found_constant() {
    let mut out = [0_u8; HASH_SIZE];

    let verdict = assess(MEASUREMENTS, &mut prepare_message, &mut |message| {
        hash_once(black_box(message), &mut out);
        black_box(&out);
    });

    assert!(
        matches!(verdict, Verdict::Constant { t, measurements } if t <= THRESHOLD && measurements == MEASUREMENTS),
        "{verdict:?}"
    );
}

// ============================================================================
// hmac_sha256
// ============================================================================

#[test]
#[ignore = "Reads the machine's cycles: run alone, in release, with --run-ignored only."]
fn test_hmac_sha256_run_again_on_a_set_bit_is_found_non_constant() {
    let mut out = [0_u8; HASH_SIZE];

    let verdict = assess_until_non_constant(CAP, &mut prepare_key, &mut |key| {
        hmac_again_on_a_set_bit(black_box(key), &mut out);
        black_box(&out);
    });

    assert!(
        matches!(verdict, Verdict::NonConstant { t, measurements } if t > THRESHOLD && measurements <= CAP),
        "{verdict:?}"
    );
}

#[test]
#[ignore = "Reads the machine's cycles: run alone, in release, with --run-ignored only."]
fn test_hmac_sha256_is_found_constant() {
    let mut out = [0_u8; HASH_SIZE];

    let verdict = assess(MEASUREMENTS, &mut prepare_key, &mut |key| {
        hmac_once(black_box(key), &mut out);
        black_box(&out);
    });

    assert!(
        matches!(verdict, Verdict::Constant { t, measurements } if t <= THRESHOLD && measurements == MEASUREMENTS),
        "{verdict:?}"
    );
}

// ============================================================================
// hkdf_sha256
// ============================================================================

#[test]
#[ignore = "Reads the machine's cycles: run alone, in release, with --run-ignored only."]
fn test_hkdf_sha256_run_again_on_a_set_bit_is_found_non_constant() {
    let mut okm = [0_u8; OKM];

    let verdict = assess_until_non_constant(CAP, &mut prepare_ikm, &mut |ikm| {
        hkdf_again_on_a_set_bit(black_box(ikm), &mut okm);
        black_box(&okm);
    });

    assert!(
        matches!(verdict, Verdict::NonConstant { t, measurements } if t > THRESHOLD && measurements <= CAP),
        "{verdict:?}"
    );
}

#[test]
#[ignore = "Reads the machine's cycles: run alone, in release, with --run-ignored only."]
fn test_hkdf_sha256_is_found_constant() {
    let mut okm = [0_u8; OKM];

    let verdict = assess(MEASUREMENTS, &mut prepare_ikm, &mut |ikm| {
        hkdf_once(black_box(ikm), &mut okm);
        black_box(&okm);
    });

    assert!(
        matches!(verdict, Verdict::Constant { t, measurements } if t <= THRESHOLD && measurements == MEASUREMENTS),
        "{verdict:?}"
    );
}
