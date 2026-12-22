// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
// See LICENSE-MIT and LICENSE-APACHE in the crate root.

/// `answer`, told to Memcheck as public when the `constant-time` feature is on, and handed back unchanged in every
/// build.
#[inline(always)]
#[must_use]
pub fn declassify<T: Copy>(answer: T) -> T {
    #[cfg(all(feature = "constant-time", target_os = "linux", target_env = "gnu"))]
    {
        let held = answer;

        crabgrind::memcheck::mark_memory(
            (&raw const held).cast(),
            core::mem::size_of::<T>(),
            crabgrind::memcheck::MemState::Defined,
        )
        .unwrap_or(());

        // SAFETY: `held` is a live local of this frame, read as the type it is.
        unsafe { core::ptr::read_volatile(&raw const held) }
    }

    #[cfg(not(all(feature = "constant-time", target_os = "linux", target_env = "gnu")))]
    {
        answer
    }
}
