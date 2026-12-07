// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: GPL-3.0-only
// See LICENSE in the repository root for full license text.

use crate::machine_has_aes;

// === === === === === === === === === ===
// machine_has_aes
// === === === === === === === === === ===

/// The machines this suite runs on have AES instructions: a red here is a
/// machine without them, or a detection that stopped seeing them.
#[test]
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    not(target_os = "windows")
))]
fn test_machine_has_aes_on_this_machine() {
    assert!(machine_has_aes());
}

#[test]
#[cfg(not(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    not(target_os = "windows")
)))]
fn test_machine_has_aes_never_where_there_is_no_aes_assembly() {
    assert!(!machine_has_aes());
}
