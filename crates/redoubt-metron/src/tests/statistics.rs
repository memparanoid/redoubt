// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
// See LICENSE-MIT and LICENSE-APACHE in the crate root.

use proptest::collection::vec;
use proptest::prelude::*;

use crate::consts::THRESHOLD;
use crate::statistics::{threshold_at, welch_t};

use crate::tests::support::{
    affine, are_close, counts_around, it_varies, moments_of, welch_by_formula,
};

// ============================================================================
// welch_t
// ============================================================================

#[test]
fn test_welch_t_returns_zero_below_two_measurements_in_a_class() {
    let t = welch_t(&moments_of(&[1.0]), &moments_of(&[5.0, 9.0]));

    assert_eq!(t, 0.0);

    let t = welch_t(&moments_of(&[5.0, 9.0]), &moments_of(&[1.0]));

    assert_eq!(t, 0.0);
}

#[test]
fn test_welch_t_returns_an_infinity_signed_by_the_difference_when_neither_class_varies() {
    let above = welch_t(&moments_of(&[7.0, 7.0]), &moments_of(&[3.0, 3.0]));
    let below = welch_t(&moments_of(&[3.0, 3.0]), &moments_of(&[7.0, 7.0]));
    let level = welch_t(&moments_of(&[3.0, 3.0]), &moments_of(&[3.0, 3.0]));

    assert_eq!(above, f64::INFINITY);
    assert_eq!(below, f64::NEG_INFINITY);
    assert_eq!(level, 0.0);
}

#[test]
fn test_welch_t_returns_the_t_worked_by_hand() {
    let t = welch_t(&moments_of(&[1.0, 2.0, 3.0]), &moments_of(&[4.0, 5.0, 6.0]));

    assert!(are_close(t, -3.674_234_614_174_767));
}

proptest! {
    #[test]
    fn test_welch_t_agrees_with_the_formula_over_two_passes(
        fixed in vec(0.0_f64..1e6, 2..200),
        random in vec(0.0_f64..1e6, 2..200),
    ) {
        prop_assume!(it_varies(&fixed) && it_varies(&random));

        let t = welch_t(&moments_of(&fixed), &moments_of(&random));

        prop_assert!(are_close(t, welch_by_formula(&fixed, &random)));
    }

    #[test]
    fn test_welch_t_is_zero_for_two_classes_that_hold_the_same_values(
        values in vec(0.0_f64..1e6, 2..200),
    ) {
        let t = welch_t(&moments_of(&values), &moments_of(&values));

        prop_assert_eq!(t, 0.0);
    }

    #[test]
    fn test_welch_t_changes_sign_when_the_classes_swap(
        fixed in vec(0.0_f64..1e6, 2..200),
        random in vec(0.0_f64..1e6, 2..200),
    ) {
        let forward = welch_t(&moments_of(&fixed), &moments_of(&random));
        let backward = welch_t(&moments_of(&random), &moments_of(&fixed));

        prop_assert_eq!(forward, -backward);
    }

    #[test]
    fn test_welch_t_holds_when_both_classes_are_scaled_and_shifted_alike(
        fixed in vec(1.0_f64..1e4, 2..200),
        random in vec(1.0_f64..1e4, 2..200),
        scale in 1.0_f64..1e3,
        shift in 0.0_f64..1e6,
    ) {
        prop_assume!(it_varies(&fixed) && it_varies(&random));

        let t = welch_t(&moments_of(&fixed), &moments_of(&random));
        let moved_t = welch_t(
            &moments_of(&affine(&fixed, scale, shift)),
            &moments_of(&affine(&random, scale, shift)),
        );

        prop_assert!((t - moved_t).abs() <= 1e-6 * t.abs().max(1.0));
    }

    #[test]
    fn test_welch_t_passes_the_threshold_for_a_shift_far_past_the_spread(
        values in vec(100.0_f64..200.0, 50..400),
        shift in 1_000.0_f64..1e6,
    ) {
        let t = welch_t(&moments_of(&affine(&values, 1.0, shift)), &moments_of(&values));

        prop_assert!(t > THRESHOLD);
    }
}

// ============================================================================
// threshold_at
// ============================================================================

#[test]
fn test_threshold_at_returns_no_bound_for_nothing_measured() {
    assert_eq!(threshold_at(&[], 0.5), u64::MAX);
}

#[test]
fn test_threshold_at_returns_the_value_at_each_fraction_of_the_measurements() {
    let sorted = [10, 20, 30, 40];

    assert_eq!(threshold_at(&sorted, 0.0), 10);
    assert_eq!(threshold_at(&sorted, 0.5), 20);
    assert_eq!(threshold_at(&sorted, 0.75), 30);
    assert_eq!(threshold_at(&sorted, 0.999), 40);
    assert_eq!(threshold_at(&sorted, 1.0), 40);
}

proptest! {
    #[test]
    fn test_threshold_at_keeps_the_fraction_asked_and_not_one_value_less(
        mut values in vec(0_u64..10_000, 1..500),
        fraction in 0.001_f64..=1.0,
    ) {
        values.sort_unstable();

        let threshold = threshold_at(&values, fraction);
        let wanted = (fraction * values.len() as f64).ceil() as usize;
        let (kept, below) = counts_around(&values, threshold);

        prop_assert!(kept >= wanted);
        prop_assert!(below < wanted);
    }
}
