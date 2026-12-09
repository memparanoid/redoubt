// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: GPL-3.0-only
// See LICENSE in the repository root for full license text.

//! Bytes that differ from one call to the next, for the random class of a timing test.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};

/// `len` bytes, eight from each fresh `RandomState`: unknown to the code under test, never a
/// secret.
pub fn random_bytes(len: usize) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(len);

    while bytes.len() < len {
        let word = RandomState::new().build_hasher().finish();

        bytes.extend_from_slice(&word.to_le_bytes());
    }

    bytes.truncate(len);

    bytes
}
