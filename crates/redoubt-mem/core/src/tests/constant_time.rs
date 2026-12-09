// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: GPL-3.0-only
// See LICENSE in the repository root for full license text.

//! Whether the routines branch on the bytes they copy, exchange, empty or read, or index memory by
//! one. Memcheck decides, under `scripts/constant-time.sh`; run by hand, a case panics.

// glibc and not musl: `crabgrind` generates its bindings with `bindgen`, which
// opens libclang with `dlopen`, and a musl build script is a static binary
// where that call fails at run time rather than at link.
#![cfg(all(target_os = "linux", target_env = "gnu"))]

use core::hint::black_box;

use rstest::rstest;

use redoubt_asm::Backend;
use redoubt_memcheck::mark_as_secret;

use crate::backend::{copy_nonoverlapping, is_zeroized, swap_nonoverlapping, zeroize};

const WIDTH: usize = 64;

/// Zeros and a last byte set: the run a check that stops at the first set byte reads to the end.
fn set_at_the_end() -> [u8; WIDTH] {
    let mut bytes = [0_u8; WIDTH];

    if let Some(last) = bytes.last_mut() {
        *last = 1;
    }

    bytes
}

// ============================================================================
// the control
// ============================================================================

/// Whether every byte is zero, answered at the first one that is not.
fn stops_at_the_first_set_byte(bytes: &[u8]) -> bool {
    for byte in bytes {
        if *byte != 0 {
            return false;
        }
    }

    true
}

/// Memcheck has to report this one: a clean answer here is Memcheck not watching, and then every
/// clean answer below is the instrument standing somewhere else.
#[test]
#[ignore = "Memcheck decides; `scripts/constant-time.sh` is what runs it"]
fn test_a_check_that_stops_at_the_first_set_byte_branches_on_the_secret() {
    let mut bytes = set_at_the_end();

    mark_as_secret(&mut bytes);

    black_box(stops_at_the_first_set_byte(black_box(&bytes)));
}

// ============================================================================
// copy_nonoverlapping
// ============================================================================

#[rstest]
#[ignore = "Memcheck decides; `scripts/constant-time.sh` is what runs it"]
fn test_copy_nonoverlapping_branches_on_nothing(
    #[values(Backend::Rust, Backend::Auto)] backend: Backend,
) {
    let mut src = [0x5a_u8; WIDTH];
    let mut dst = [0_u8; WIDTH];

    mark_as_secret(&mut src);

    // SAFETY: both are `WIDTH` bytes, and two arrays never overlap.
    unsafe { copy_nonoverlapping(backend, src.as_ptr(), dst.as_mut_ptr(), WIDTH) };

    black_box(&dst);
}

// ============================================================================
// swap_nonoverlapping
// ============================================================================

#[rstest]
#[ignore = "Memcheck decides; `scripts/constant-time.sh` is what runs it"]
fn test_swap_nonoverlapping_branches_on_nothing(
    #[values(Backend::Rust, Backend::Auto)] backend: Backend,
) {
    let mut a = [0x5a_u8; WIDTH];
    let mut b = [0xa5_u8; WIDTH];

    mark_as_secret(&mut a);
    mark_as_secret(&mut b);

    // SAFETY: both are `WIDTH` bytes, and two arrays never overlap.
    unsafe { swap_nonoverlapping(backend, a.as_mut_ptr(), b.as_mut_ptr(), WIDTH) };

    black_box((&a, &b));
}

// ============================================================================
// is_zeroized
// ============================================================================

#[rstest]
#[ignore = "Memcheck decides; `scripts/constant-time.sh` is what runs it"]
fn test_is_zeroized_branches_on_nothing_but_its_answer(
    #[values(Backend::Rust, Backend::Auto)] backend: Backend,
) {
    let mut bytes = set_at_the_end();

    mark_as_secret(&mut bytes);

    black_box(is_zeroized(backend, black_box(&bytes)));
}

// ============================================================================
// zeroize
// ============================================================================

#[rstest]
#[ignore = "Memcheck decides; `scripts/constant-time.sh` is what runs it"]
fn test_zeroize_branches_on_nothing(#[values(Backend::Rust, Backend::Auto)] backend: Backend) {
    let mut bytes = [0x5a_u8; WIDTH];

    mark_as_secret(&mut bytes);

    // SAFETY: `bytes` is `WIDTH` bytes, borrowed exclusively.
    unsafe { zeroize(backend, bytes.as_mut_ptr(), WIDTH) };

    black_box(&bytes);
}
