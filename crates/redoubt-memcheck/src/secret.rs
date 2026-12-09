// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: GPL-3.0-only
// See LICENSE in the repository root for full license text.

use crabgrind::memcheck::{MemState, mark_memory};

/// `bytes` told to Memcheck as undefined, which is how it is told they are secret.
///
/// Panics outside Valgrind: a run that marked nothing would read clean while measuring nothing.
pub fn mark_as_secret(bytes: &[u8]) {
    mark_memory(bytes.as_ptr().cast(), bytes.len(), MemState::Undefined)
        .expect("the run should be under Valgrind, or nothing here is measured");
}
