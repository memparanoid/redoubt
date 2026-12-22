// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
// See LICENSE-MIT and LICENSE-APACHE in the crate root.

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!(
    "redoubt-metron reads the cycle counter of x86_64 and aarch64, and this target is neither"
);

#[cfg(target_arch = "x86_64")]
pub(crate) fn cycles() -> u64 {
    let low: u32;
    let high: u32;

    // SAFETY: `lfence` and `rdtsc` touch no memory, and `rdtsc` writes `eax` and `edx` alone, both declared.
    unsafe {
        // `rdtsc` is not ordered against the instructions around it: the fences keep the timed operation on its side
        // of the read. Without `nomem` the block is a barrier the compiler moves no memory access across.
        core::arch::asm!(
            "lfence",
            "rdtsc",
            "lfence",
            out("eax") low,
            out("edx") high,
            options(nostack),
        );
    }

    (u64::from(high) << 32) | u64::from(low)
}

#[cfg(target_arch = "aarch64")]
pub(crate) fn cycles() -> u64 {
    let ticks: u64;

    // SAFETY: `isb` and a read of `cntvct_el0` touch no memory, and the read writes the declared register alone.
    unsafe {
        // `isb` keeps the timed operation on its side of the read, and without `nomem` the block is a barrier the
        // compiler moves no memory access across. `cntvct_el0` counts at the system counter's frequency, not the
        // core's.
        core::arch::asm!(
            "isb",
            "mrs {ticks}, cntvct_el0",
            "isb",
            ticks = out(reg) ticks,
            options(nostack),
        );
    }

    ticks
}
