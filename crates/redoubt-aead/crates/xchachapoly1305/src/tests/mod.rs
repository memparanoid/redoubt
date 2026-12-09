// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: GPL-3.0-only
// See LICENSE in the repository root for full license text.

mod support;

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod forensics;

#[cfg(feature = "constant-time")]
mod constant_time;

mod libsodium;
mod rfc;
mod timing;
mod wycheproof;
mod xchachapoly1305;
