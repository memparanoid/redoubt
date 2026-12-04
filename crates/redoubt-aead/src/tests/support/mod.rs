// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: GPL-3.0-only
// See LICENSE in the repository root for full license text.

use alloc::vec;
use alloc::vec::Vec;

use crate::enums::AeadAlgorithm;
use crate::errors::AeadError;

/// Past the widest a member takes, so a sweep reaches both sides of each width.
pub(crate) const WIDEST: usize = 48;

/// Every width from nothing up to `WIDEST` that `accepts` takes, each handed in
/// as that many bytes.
pub(crate) fn accepted_widths(accepts: &dyn Fn(&mut [u8]) -> bool) -> Vec<usize> {
    (0..=WIDEST)
        .filter(|width| accepts(&mut vec![0x5a_u8; *width]))
        .collect()
}

/// Every width from nothing up to `WIDEST` but `right` whose refusal is not the
/// one `expected` names, with what came back instead.
pub(crate) fn unexpected_refusals(
    right: usize,
    refusal: &dyn Fn(usize) -> Option<AeadError>,
    expected: &dyn Fn(usize) -> AeadError,
) -> Vec<(usize, Option<AeadError>)> {
    (0..=WIDEST)
        .filter(|given| *given != right)
        .map(|given| (given, refusal(given)))
        .filter(|(given, refused)| *refused != Some(expected(*given)))
        .collect()
}

/// The refusal of a key of the width given to `algorithm`, which takes
/// `expected`.
pub(crate) fn key_width(algorithm: AeadAlgorithm, expected: usize) -> impl Fn(usize) -> AeadError {
    move |given| AeadError::KeyWidth {
        algorithm,
        expected,
        given,
    }
}

/// The refusal of a nonce of the width given to `algorithm`, which takes
/// `expected`.
pub(crate) fn nonce_width(
    algorithm: AeadAlgorithm,
    expected: usize,
) -> impl Fn(usize) -> AeadError {
    move |given| AeadError::NonceWidth {
        algorithm,
        expected,
        given,
    }
}

/// The refusal of a tag of the width given to `algorithm`, which writes
/// `expected`.
pub(crate) fn tag_width(algorithm: AeadAlgorithm, expected: usize) -> impl Fn(usize) -> AeadError {
    move |given| AeadError::TagWidth {
        algorithm,
        expected,
        given,
    }
}

/// Every item of `items` for which `holds` does not.
pub(crate) fn failing<T: Copy>(items: &[T], holds: &dyn Fn(T) -> bool) -> Vec<T> {
    items.iter().copied().filter(|item| !holds(*item)).collect()
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use crate::enums::AeadAlgorithm;
    use crate::errors::AeadError;

    use super::{accepted_widths, failing, unexpected_refusals};

    fn key_width(given: usize) -> AeadError {
        AeadError::KeyWidth {
            algorithm: AeadAlgorithm::Aegis128L,
            expected: 16,
            given,
        }
    }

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

    // ========================================================================
    // unexpected_refusals
    // ========================================================================

    #[test]
    fn test_unexpected_refusals_answers_nothing_when_every_refusal_is_the_expected() {
        let unexpected = unexpected_refusals(16, &|given| Some(key_width(given)), &key_width);

        assert_eq!(unexpected, Vec::new());
    }

    #[test]
    fn test_unexpected_refusals_never_asks_about_the_right_width() {
        let unexpected = unexpected_refusals(
            16,
            &|given| (given != 16).then(|| key_width(given)),
            &key_width,
        );

        assert_eq!(unexpected, Vec::new());
    }

    #[test]
    fn test_unexpected_refusals_answers_a_width_that_was_taken() {
        let unexpected = unexpected_refusals(
            16,
            &|given| (given != 7).then(|| key_width(given)),
            &key_width,
        );

        assert_eq!(unexpected, Vec::from([(7, None)]));
    }

    #[test]
    fn test_unexpected_refusals_answers_a_refusal_that_named_another_width() {
        let unexpected = unexpected_refusals(
            16,
            &|given| Some(key_width(if given == 9 { 10 } else { given })),
            &key_width,
        );

        assert_eq!(
            unexpected,
            Vec::from([(
                9,
                Some(AeadError::KeyWidth {
                    algorithm: AeadAlgorithm::Aegis128L,
                    expected: 16,
                    given: 10,
                })
            )])
        );
    }

    #[test]
    fn test_unexpected_refusals_reaches_nothing_and_the_widest() {
        let unexpected = unexpected_refusals(
            16,
            &|given| (given != 0 && given != 48).then(|| key_width(given)),
            &key_width,
        );

        assert_eq!(unexpected, Vec::from([(0, None), (48, None)]));
    }

    // ========================================================================
    // failing
    // ========================================================================

    #[test]
    fn test_failing_answers_nothing_when_every_item_holds() {
        assert_eq!(failing(&[1, 2, 3], &|_| true), Vec::<i32>::new());
    }

    #[test]
    fn test_failing_answers_the_items_that_do_not_hold_in_their_order() {
        assert_eq!(
            failing(&[1, 2, 3, 4], &|item| item == 2),
            Vec::from([1, 3, 4])
        );
    }

    #[test]
    fn test_failing_answers_nothing_for_no_items() {
        assert_eq!(failing::<i32>(&[], &|_| false), Vec::new());
    }
}
