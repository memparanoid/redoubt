// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: GPL-3.0-only
// See LICENSE in the repository root for full license text.

/// Whether the processor running this has AES instructions.
///
/// A question no `cfg` answers: one binary runs on a processor that has them and
/// on one that does not.
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    not(target_os = "windows")
))]
#[must_use]
pub fn machine_has_aes() -> bool {
    cpufeatures::new!(aes_detection, "aes");

    aes_detection::get()
}

/// Whether the processor running this has AES instructions: never, on a
/// target nothing here has AES assembly for.
#[cfg(not(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    not(target_os = "windows")
)))]
#[must_use]
pub fn machine_has_aes() -> bool {
    false
}
