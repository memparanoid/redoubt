// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: GPL-3.0-only
// See LICENSE in the repository root for full license text.

//! Only `Backend::Auto` is timed: the portable backend promises nothing about time. What varies
//! between the classes is the key.

use core::hint::black_box;

use redoubt_aead_core::consts::poly1305::{BLOCK_SIZE, KEY_SIZE, TAG_SIZE};
use redoubt_asm::Backend;
use redoubt_metron::{Class, THRESHOLD, Verdict, assess, assess_until_non_constant};
use redoubt_test_utils::random_bytes;

use crate::backend::{finalize, init, update};
use crate::consts::{ACC_WORDS, R_WORDS};

const MESSAGE: [u8; 200] = [0x3c; 200];
/// Where the message is cut between `update` and `finalize`: a partial block is left for each.
const CUT: usize = 77;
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
fn init_once(key: &[u8; KEY_SIZE], r: &mut [u64; R_WORDS], s: &mut [u8; BLOCK_SIZE]) {
    init(Backend::Auto, r, s, key);
}

#[inline(never)]
fn init_again_on_a_set_bit(key: &[u8; KEY_SIZE], r: &mut [u64; R_WORDS], s: &mut [u8; BLOCK_SIZE]) {
    init_once(key, r, s);

    if it_starts_with_a_set_bit(key) {
        init_once(key, r, s);
    }
}

/// A tag over `MESSAGE` from a fresh state, `init`, `update` and `finalize` in turn.
#[inline(never)]
fn tag_once(key: &[u8; KEY_SIZE], tag: &mut [u8; TAG_SIZE]) {
    let mut r = [0_u64; R_WORDS];
    let mut s = [0_u8; BLOCK_SIZE];
    let mut acc = [0_u64; ACC_WORDS];
    let mut block = [0_u8; BLOCK_SIZE];
    let mut filled = 0_usize;
    let (head, tail) = MESSAGE.split_at(CUT);

    init(Backend::Auto, &mut r, &mut s, key);
    update(Backend::Auto, &mut acc, &r, &mut block, &mut filled, head);
    finalize(Backend::Auto, &mut acc, &r, &s, tail, tag);
}

#[inline(never)]
fn tag_again_on_a_set_bit(key: &[u8; KEY_SIZE], tag: &mut [u8; TAG_SIZE]) {
    tag_once(key, tag);

    if it_starts_with_a_set_bit(key) {
        tag_once(key, tag);
    }
}

// ============================================================================
// init
// ============================================================================

#[test]
#[ignore = "Reads the machine's cycles: run alone, in release, with --run-ignored only."]
fn test_init_run_again_on_a_set_bit_is_found_non_constant() {
    let mut r = [0_u64; R_WORDS];
    let mut s = [0_u8; BLOCK_SIZE];

    let verdict = assess_until_non_constant(CAP, &mut prepare_key, &mut |key| {
        init_again_on_a_set_bit(black_box(key), &mut r, &mut s);
        black_box((&r, &s));
    });

    assert!(
        matches!(verdict, Verdict::NonConstant { t, measurements } if t > THRESHOLD && measurements <= CAP),
        "{verdict:?}"
    );
}

#[test]
#[ignore = "Reads the machine's cycles: run alone, in release, with --run-ignored only."]
fn test_init_is_found_constant() {
    let mut r = [0_u64; R_WORDS];
    let mut s = [0_u8; BLOCK_SIZE];

    let verdict = assess(MEASUREMENTS, &mut prepare_key, &mut |key| {
        init_once(black_box(key), &mut r, &mut s);
        black_box((&r, &s));
    });

    assert!(
        matches!(verdict, Verdict::Constant { t, measurements } if t <= THRESHOLD && measurements == MEASUREMENTS),
        "{verdict:?}"
    );
}

// ============================================================================
// update and finalize
// ============================================================================

#[test]
#[ignore = "Reads the machine's cycles: run alone, in release, with --run-ignored only."]
fn test_a_tag_made_again_on_a_set_bit_is_found_non_constant() {
    let mut tag = [0_u8; TAG_SIZE];

    let verdict = assess_until_non_constant(CAP, &mut prepare_key, &mut |key| {
        tag_again_on_a_set_bit(black_box(key), &mut tag);
        black_box(&tag);
    });

    assert!(
        matches!(verdict, Verdict::NonConstant { t, measurements } if t > THRESHOLD && measurements <= CAP),
        "{verdict:?}"
    );
}

#[test]
#[ignore = "Reads the machine's cycles: run alone, in release, with --run-ignored only."]
fn test_update_and_finalize_are_found_constant() {
    let mut tag = [0_u8; TAG_SIZE];

    let verdict = assess(MEASUREMENTS, &mut prepare_key, &mut |key| {
        tag_once(black_box(key), &mut tag);
        black_box(&tag);
    });

    assert!(
        matches!(verdict, Verdict::Constant { t, measurements } if t <= THRESHOLD && measurements == MEASUREMENTS),
        "{verdict:?}"
    );
}
