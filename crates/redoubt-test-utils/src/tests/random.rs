// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: GPL-3.0-only
// See LICENSE in the repository root for full license text.

use crate::random::random_bytes;

// ============================================================================
// random_bytes
// ============================================================================

#[test]
fn test_random_bytes_returns_as_many_bytes_as_asked() {
    let lengths = [0, 1, 7, 8, 9, 64].map(|len| random_bytes(len).len());

    assert_eq!(lengths, [0, 1, 7, 8, 9, 64]);
}

#[test]
fn test_random_bytes_differ_from_one_call_to_the_next() {
    assert_ne!(random_bytes(64), random_bytes(64));
}
