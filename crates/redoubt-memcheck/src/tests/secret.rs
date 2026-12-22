// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
// See LICENSE-MIT and LICENSE-APACHE in the crate root.

use crate::mark_as_secret;

// ============================================================================
// mark_as_secret
// ============================================================================

#[test]
#[should_panic(expected = "the run should be under Valgrind, or nothing here is measured")]
fn test_mark_as_secret_panics_outside_valgrind() {
    let mut secret = [0x5a_u8; 4];

    mark_as_secret(&mut secret);

    unreachable!("bytes were marked with nothing to mark them: {secret:?}");
}
