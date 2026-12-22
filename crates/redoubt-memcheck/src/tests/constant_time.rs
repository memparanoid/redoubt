// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
// See LICENSE-MIT and LICENSE-APACHE in the crate root.

//! Whether a branch on a tag comparison's answer branches on the tags.
//!
//! # How the question is asked
//!
//! Memcheck tracks which bytes are undefined and reports every conditional
//! jump and every memory index that depends on one. Marking a buffer undefined
//! is therefore marking it secret: what comes back is a list of the places the
//! code let its contents decide where to go.
//!
//! # Why the answer is declassified
//!
//! An equality that answers in constant time still has to answer. The `bool`
//! it returns is derived from every byte it read, so a branch on it depends on
//! the secret and always will — that branch is the answer the caller asked
//! for, and declassifying it is what says so out loud.
//!
//! # Nothing here asserts
//!
//! Memcheck is what decides, and it sees the run only when the binary is
//! started under it, which `scripts/constant-time.sh` does. Run one of these
//! by hand and it passes while measuring nothing, which is what the `ignore`
//! keeps it from doing under an ordinary suite.

use crate::{declassify, mark_as_secret};

const TAG: usize = 16;

/// Two tags differing in their last byte.
fn pair() -> ([u8; TAG], [u8; TAG]) {
    let mut a = [0x5A_u8; TAG];
    let b = [0x5A_u8; TAG];

    a[TAG - 1] ^= 0xFF;

    (a, b)
}

fn as_secret(a: &mut [u8], b: &mut [u8]) {
    mark_as_secret(a);
    mark_as_secret(b);
}

/// Whether the two tags hold the same bytes: an or of their xors, which no byte cuts short.
fn constant_time_eq(a: &[u8; TAG], b: &[u8; TAG]) -> bool {
    core::hint::black_box(a)
        .iter()
        .zip(core::hint::black_box(b))
        .fold(0, |differs, (x, y)| differs | (x ^ y))
        == 0
}

#[inline(never)]
fn taken() -> u32 {
    core::hint::black_box(1)
}

#[inline(never)]
fn not_taken() -> u32 {
    core::hint::black_box(2)
}

/// A jump on `answer`, one call on each side so that the optimiser cannot turn
/// it into a select that Memcheck does not see as a branch.
fn branch_on(answer: bool) -> u32 {
    if core::hint::black_box(answer) {
        taken()
    } else {
        not_taken()
    }
}

// ============================================================================
// declassify
// ============================================================================

/// Memcheck has to report this one: the answer of a comparison of secrets is
/// secret until something says otherwise.
///
/// A clean answer here means it is not watching, and then the clean answer
/// below is the instrument standing somewhere else rather than a property of
/// the code.
#[test]
#[ignore = "Memcheck decides; `scripts/constant-time.sh` is what runs it"]
fn test_a_branch_on_the_answer_branches_on_the_secret() {
    let (mut a, mut b) = pair();

    as_secret(&mut a, &mut b);

    let same = constant_time_eq(&a, &b);

    core::hint::black_box(branch_on(same));
}

#[test]
#[ignore = "Memcheck decides; `scripts/constant-time.sh` is what runs it"]
fn test_a_branch_on_the_declassified_answer_branches_on_nothing() {
    let (mut a, mut b) = pair();

    as_secret(&mut a, &mut b);

    let same = declassify(constant_time_eq(&a, &b));

    core::hint::black_box(branch_on(same));
}
