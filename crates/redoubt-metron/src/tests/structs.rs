// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
// See LICENSE-MIT and LICENSE-APACHE in the crate root.

use std::cell::RefCell;

use proptest::collection::vec;
use proptest::prelude::*;

use crate::consts::{BATCH, THRESHOLD};
use crate::enums::{Class, Verdict};
use crate::structs::{Assessment, Coin, Moments, Test};

use crate::tests::support::{
    are_close, fixed_among, in_classes, it_varies, moments_of, slow_down, toss, two_pass,
};

const TICKS: [u64; 4] = [100, 103, 101, 107];

// ============================================================================
// Moments
// ============================================================================

#[test]
fn test_moments_give_no_variance_below_two_values() {
    assert_eq!(Moments::default().variance(), 0.0);
    assert_eq!(moments_of(&[4.0]).variance(), 0.0);
}

#[test]
fn test_moments_give_the_mean_and_the_variance_worked_by_hand() {
    let moments = moments_of(&[2.0, 4.0, 4.0, 4.0, 5.0, 5.0, 7.0, 9.0]);

    assert_eq!(moments.count(), 8.0);
    assert!(are_close(moments.mean(), 5.0));
    assert!(are_close(moments.variance(), 32.0 / 7.0));
}

proptest! {
    #[test]
    fn test_moments_agree_with_two_passes(values in vec(0.0_f64..1e9, 2..1_000)) {
        prop_assume!(it_varies(&values));

        let moments = moments_of(&values);
        let (mean, variance) = two_pass(&values);

        prop_assert!(are_close(moments.mean(), mean));
        prop_assert!(are_close(moments.variance(), variance));
    }
}

// ============================================================================
// Coin
// ============================================================================

proptest! {
    #[test]
    fn test_coin_gives_the_same_classes_for_the_same_seed(seed in any::<u64>()) {
        let mut first = Coin::new(seed);
        let mut second = Coin::new(seed);

        prop_assert_eq!(toss(&mut first, 256), toss(&mut second, 256));
    }

    #[test]
    fn test_coin_gives_each_class_close_to_half_the_time(seed in any::<u64>()) {
        let mut coin = Coin::new(seed);

        let fixed = fixed_among(&toss(&mut coin, 10_000));

        prop_assert!((4_500..=5_500).contains(&fixed), "{fixed} of 10000 fixed");
    }
}

// ============================================================================
// Test
// ============================================================================

#[test]
fn test_test_takes_each_measurement_into_its_class() {
    let mut test = Test::default();

    test.push(Class::Fixed, 10);
    test.push(Class::Fixed, 12);
    test.push(Class::Random, 30);
    test.push(Class::Random, 34);

    assert!(are_close(test.t(), -9.391_485_505_499_116));
}

// ============================================================================
// Assessment::next_batch
// ============================================================================

#[test]
fn test_next_batch_returns_none_once_the_measurements_are_taken() {
    let (classes, both) = in_classes(&TICKS, &TICKS);
    let mut assessment = Assessment::new(1);

    assessment.record(&classes, &both);

    assert_eq!(assessment.next_batch(8), None);
    assert_eq!(assessment.next_batch(5), None);
}

#[test]
fn test_next_batch_returns_what_is_left_when_it_is_less_than_a_batch() {
    let (classes, both) = in_classes(&TICKS, &TICKS);
    let mut assessment = Assessment::new(1);

    assessment.record(&classes, &both);

    assert_eq!(assessment.next_batch(11), Some(3));
}

#[test]
fn test_next_batch_returns_a_whole_batch_while_more_is_left() {
    let assessment = Assessment::new(1);

    assert_eq!(assessment.next_batch(3 * BATCH), Some(BATCH));
}

// ============================================================================
// Assessment::next_batch_until_non_constant
// ============================================================================

#[test]
fn test_next_batch_until_non_constant_returns_none_once_the_classes_are_told_apart() {
    let (classes, both) = in_classes(&slow_down(&TICKS, 1_000), &TICKS);
    let mut assessment = Assessment::new(1);

    assessment.record(&classes, &both);

    assert_eq!(assessment.next_batch_until_non_constant(3 * BATCH), None);
}

#[test]
fn test_next_batch_until_non_constant_returns_none_at_the_cap_with_the_classes_never_told_apart() {
    let (classes, both) = in_classes(&TICKS, &TICKS);
    let mut assessment = Assessment::new(1);

    assessment.record(&classes, &both);
    assessment.record(&classes, &both);

    assert_eq!(assessment.next_batch_until_non_constant(16), None);
}

#[test]
fn test_next_batch_until_non_constant_returns_what_is_left_while_the_classes_are_alike() {
    let (classes, both) = in_classes(&TICKS, &TICKS);
    let mut assessment = Assessment::new(1);

    assessment.record(&classes, &both);

    assert_eq!(assessment.next_batch_until_non_constant(20), Some(12));
}

// ============================================================================
// Assessment::record and Assessment::verdict
// ============================================================================

proptest! {
    #[test]
    fn test_verdict_is_constant_when_both_classes_take_the_same_times(
        ticks in vec(100_u64..10_000, 10..2_000),
    ) {
        let (classes, both) = in_classes(&ticks, &ticks);
        let mut assessment = Assessment::new(1);

        assessment.record(&classes, &both);

        prop_assert_eq!(
            assessment.verdict(),
            Verdict::Constant { t: 0.0, measurements: both.len() }
        );
    }

    #[test]
    fn test_verdict_is_non_constant_when_the_fixed_class_takes_far_longer(
        ticks in vec(100_u64..200, 50..2_000),
        delay in 1_000_u64..100_000,
    ) {
        let (classes, both) = in_classes(&slow_down(&ticks, delay), &ticks);
        let mut assessment = Assessment::new(1);

        assessment.record(&classes, &both);

        let verdict = assessment.verdict();

        prop_assert!(
            matches!(
                verdict,
                Verdict::NonConstant { t, measurements } if t > THRESHOLD && measurements == both.len()
            ),
            "{verdict:?}"
        );
    }
}

// ============================================================================
// Assessment::measure
// ============================================================================

#[test]
fn test_measure_times_each_input_once_prepared_for_the_class_the_coin_gave() {
    let mut coin = Coin::new(42);
    let expected: Vec<Option<Class>> = toss(&mut coin, 1_000).into_iter().map(Some).collect();
    let seen = RefCell::new(Vec::new());
    let mut assessment = Assessment::new(42);

    assessment.measure(
        1_000,
        &mut |class, input: &mut Option<Class>| *input = Some(class),
        &mut |input| seen.borrow_mut().push(*input),
    );

    assert_eq!(seen.into_inner(), expected);
    assert_eq!(assessment.measured, 1_000);
}
