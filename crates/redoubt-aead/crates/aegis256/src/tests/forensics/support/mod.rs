// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: GPL-3.0-only
// See LICENSE in the repository root for full license text.

use std::vec;
use std::vec::Vec;

pub(crate) mod needles;

/// A needle, built from its last byte to its first.
///
/// Copied and turned over in place through `redoubt-mem`, which empties the
/// registers it uses: the compiler's own reverse loads the value forwards into
/// a vector register sixteen bytes at a time, and a photograph that spills the
/// registers finds them there.
pub(crate) fn backwards(of: &[u8]) -> Vec<u8> {
    let mut reversed = vec![0_u8; of.len()];

    // SAFETY: `reversed` was made as long as `of`, and the two are different
    // allocations.
    unsafe { redoubt_mem::copy_nonoverlapping(of.as_ptr(), reversed.as_mut_ptr(), of.len()) };

    let half = reversed.len() / 2;
    let (front, back) = reversed.split_at_mut(half);

    for (first, last) in front.iter_mut().zip(back.iter_mut().rev()) {
        redoubt_mem::swap(first, last);
    }

    reversed
}

/// `from` into somewhere the caller owns, through the copy that erases what it
/// used: a compiler move would leave residue the test caused itself.
pub(crate) fn giving(into: &mut [u8], from: &[u8]) {
    assert_eq!(into.len(), from.len(), "a planting of the wrong width");

    // SAFETY: both are as long as each other, checked above, and a constant
    // and a destination the caller owns are different allocations.
    unsafe { redoubt_mem::copy_nonoverlapping(from.as_ptr(), into.as_mut_ptr(), from.len()) };
}
