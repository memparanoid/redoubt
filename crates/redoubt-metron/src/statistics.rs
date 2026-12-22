// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
// See LICENSE-MIT and LICENSE-APACHE in the crate root.

use crate::structs::Moments;

/// Welch's t of the fixed class against the random one: 0 below two measurements in either, and where neither
/// varies, an infinity signed by the difference of the means, or 0 if they are equal.
pub(crate) fn welch_t(fixed: &Moments, random: &Moments) -> f64 {
    if fixed.count() < 2.0 || random.count() < 2.0 {
        return 0.0;
    }

    let difference = fixed.mean() - random.mean();
    let spread = fixed.variance() / fixed.count() + random.variance() / random.count();

    if spread == 0.0 {
        if difference == 0.0 {
            return 0.0;
        }

        return f64::INFINITY.copysign(difference);
    }

    difference / spread.sqrt()
}

/// The value at rank ⌈fraction · n⌉ of `sorted`, so that keeping what is at or below it keeps at least that fraction;
/// `u64::MAX` for nothing measured.
pub(crate) fn threshold_at(sorted: &[u64], fraction: f64) -> u64 {
    let rank = (fraction * sorted.len() as f64).ceil() as usize;

    sorted
        .get(rank.saturating_sub(1))
        .or(sorted.last())
        .copied()
        .unwrap_or(u64::MAX)
}
