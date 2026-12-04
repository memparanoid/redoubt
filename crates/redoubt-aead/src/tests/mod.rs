// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: GPL-3.0-only
// See LICENSE in the repository root for full license text.

mod support;

#[cfg(target_os = "linux")]
mod forensics;

mod aead;
mod enums;
mod errors;
mod impls;
mod utils;
