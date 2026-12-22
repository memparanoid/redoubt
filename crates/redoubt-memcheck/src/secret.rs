// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
// See LICENSE-MIT and LICENSE-APACHE in the crate root.

use crabgrind::memcheck::{MemState, mark_memory};

/// `bytes` told to Memcheck as undefined, which is how it is told they are secret.
///
/// Panics outside Valgrind: a run that marked nothing would read clean while measuring nothing. Borrowed
/// mutably because marking them is writing them, so the caller reads them again rather than the values it knew.
pub fn mark_as_secret(bytes: &mut [u8]) {
    mark_memory(
        bytes.as_mut_ptr().cast_const().cast(),
        bytes.len(),
        MemState::Undefined,
    )
    .expect("the run should be under Valgrind, or nothing here is measured");
}
