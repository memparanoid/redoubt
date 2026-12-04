// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: GPL-3.0-only
// See LICENSE in the repository root for full license text.

use alloc::vec;
use alloc::vec::Vec;

/// Past the widest a member takes, so a sweep reaches both sides of each width.
pub(crate) const WIDEST: usize = 48;

/// Every width from nothing up to `WIDEST` that `accepts` takes, each handed in
/// as that many bytes.
pub(crate) fn accepted_widths(accepts: &dyn Fn(&mut [u8]) -> bool) -> Vec<usize> {
    (0..=WIDEST)
        .filter(|width| accepts(&mut vec![0x5a_u8; *width]))
        .collect()
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::accepted_widths;

    // ========================================================================
    // accepted_widths
    // ========================================================================

    #[test]
    fn test_accepted_widths_answers_nothing_for_what_takes_nothing() {
        assert_eq!(accepted_widths(&|_| false), Vec::<usize>::new());
    }

    #[test]
    fn test_accepted_widths_answers_the_one_width_taken() {
        assert_eq!(accepted_widths(&|bytes| bytes.len() == 7), Vec::from([7]));
    }

    #[test]
    fn test_accepted_widths_reaches_nothing_and_the_widest() {
        assert_eq!(
            accepted_widths(&|bytes| bytes.is_empty() || bytes.len() == 48),
            Vec::from([0, 48])
        );
    }

    #[test]
    fn test_accepted_widths_stops_at_the_widest() {
        assert_eq!(accepted_widths(&|bytes| bytes.len() > 47), Vec::from([48]));
    }
}
