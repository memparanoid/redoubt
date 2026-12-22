// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
// See LICENSE-MIT and LICENSE-APACHE in the crate root.

#[cfg(all(feature = "constant-time", target_os = "linux", target_env = "gnu"))]
mod constant_time;

mod declassify;

#[cfg(all(feature = "constant-time", target_os = "linux", target_env = "gnu"))]
mod secret;
