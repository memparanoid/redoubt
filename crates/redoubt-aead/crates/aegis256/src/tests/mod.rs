// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: GPL-3.0-only
// See LICENSE in the repository root for full license text.

mod support;

#[cfg(feature = "constant-time")]
mod constant_time;

#[cfg(all(target_os = "linux", aegis256_asm))]
mod forensics;

mod aegis256;
mod libaegis;
mod probes;
mod rfc;
mod timing;
mod wycheproof;
