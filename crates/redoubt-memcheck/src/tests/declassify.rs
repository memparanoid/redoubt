// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
// See LICENSE-MIT and LICENSE-APACHE in the crate root.

use crate::declassify;

// ============================================================================
// declassify
// ============================================================================

#[test]
fn test_declassify_returns_true_as_it_was() {
    assert!(declassify(true));
}

#[test]
fn test_declassify_returns_false_as_it_was() {
    assert!(!declassify(false));
}

#[test]
fn test_declassify_returns_a_mask_as_it_was() {
    assert_eq!(declassify(-1_i32), -1);
    assert_eq!(declassify(0_i32), 0);
}

#[test]
fn test_declassify_returns_an_array_as_it_was() {
    assert_eq!(
        declassify([0x5a_u8, 0xa5, 0x00, 0xff]),
        [0x5a, 0xa5, 0x00, 0xff]
    );
}
