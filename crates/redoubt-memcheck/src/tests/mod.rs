// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: GPL-3.0-only
// See LICENSE in the repository root for full license text.

#[cfg(all(feature = "constant-time", target_os = "linux", target_env = "gnu"))]
mod constant_time;

mod declassify;

#[cfg(all(feature = "constant-time", target_os = "linux", target_env = "gnu"))]
mod secret;
