// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
// See LICENSE-MIT and LICENSE-APACHE in the crate root.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};

use crate::enums::{Class, Verdict};
use crate::structs::{Coin, Moments};

pub(crate) fn moments_of(values: &[f64]) -> Moments {
    let mut moments = Moments::default();

    for value in values {
        moments.push(*value);
    }

    moments
}

pub(crate) fn it_varies(values: &[f64]) -> bool {
    values.iter().any(|value| Some(value) != values.first())
}

pub(crate) fn affine(values: &[f64], scale: f64, shift: f64) -> Vec<f64> {
    values.iter().map(|value| value * scale + shift).collect()
}

pub(crate) fn random_bytes(len: usize) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(len);

    while bytes.len() < len {
        let word = RandomState::new().build_hasher().finish();

        bytes.extend_from_slice(&word.to_le_bytes());
    }

    bytes.truncate(len);

    bytes
}

pub(crate) fn toss(coin: &mut Coin, count: usize) -> Vec<Class> {
    (0..count).map(|_| coin.class()).collect()
}

pub(crate) fn fixed_among(classes: &[Class]) -> usize {
    classes
        .iter()
        .filter(|class| **class == Class::Fixed)
        .count()
}

/// The classes and the timings of a batch in which every fixed timing comes first.
pub(crate) fn in_classes(fixed: &[u64], random: &[u64]) -> (Vec<Class>, Vec<u64>) {
    let classes = fixed
        .iter()
        .map(|_| Class::Fixed)
        .chain(random.iter().map(|_| Class::Random))
        .collect();

    (classes, [fixed, random].concat())
}

pub(crate) fn slow_down(ticks: &[u64], delay: u64) -> Vec<u64> {
    ticks.iter().map(|tick| tick + delay).collect()
}

pub(crate) fn counts_around(values: &[u64], threshold: u64) -> (usize, usize) {
    let at_or_below = values.iter().filter(|value| **value <= threshold).count();
    let below = values.iter().filter(|value| **value < threshold).count();

    (at_or_below, below)
}

/// The mean and the sample variance, the mean first and then the squares around it.
pub(crate) fn two_pass(values: &[f64]) -> (f64, f64) {
    let count = values.len() as f64;
    let mean = values.iter().sum::<f64>() / count;
    let squares = values
        .iter()
        .map(|value| (value - mean).powi(2))
        .sum::<f64>();

    (mean, squares / (count - 1.0))
}

pub(crate) fn welch_by_formula(fixed: &[f64], random: &[f64]) -> f64 {
    let (fixed_mean, fixed_variance) = two_pass(fixed);
    let (random_mean, random_variance) = two_pass(random);
    let spread = fixed_variance / fixed.len() as f64 + random_variance / random.len() as f64;

    (fixed_mean - random_mean) / spread.sqrt()
}

/// Whether two floats agree within a billionth of the larger, or of 1 near zero.
pub(crate) fn are_close(left: f64, right: f64) -> bool {
    (left - right).abs() <= 1e-9 * left.abs().max(right.abs()).max(1.0)
}

pub(crate) fn measurements_of(verdict: &Verdict) -> usize {
    match verdict {
        Verdict::Constant { t: _, measurements } | Verdict::NonConstant { t: _, measurements } => {
            *measurements
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::enums::{Class, Verdict};
    use crate::structs::Coin;

    use super::{
        affine, are_close, counts_around, fixed_among, in_classes, it_varies, measurements_of,
        moments_of, random_bytes, slow_down, toss, two_pass, welch_by_formula,
    };

    // ========================================================================
    // moments_of
    // ========================================================================

    #[test]
    fn test_moments_of_takes_every_value_in() {
        let moments = moments_of(&[2.0, 4.0, 6.0]);

        assert_eq!((moments.count(), moments.mean()), (3.0, 4.0));
    }

    // ========================================================================
    // it_varies
    // ========================================================================

    #[test]
    fn test_it_varies_answers_whether_two_values_differ() {
        assert!(!it_varies(&[]));
        assert!(!it_varies(&[3.0, 3.0, 3.0]));
        assert!(it_varies(&[3.0, 3.0, 4.0]));
    }

    // ========================================================================
    // affine
    // ========================================================================

    #[test]
    fn test_affine_scales_then_shifts_every_value() {
        assert_eq!(affine(&[1.0, 2.0], 3.0, 10.0), [13.0, 16.0]);
    }

    // ========================================================================
    // random_bytes
    // ========================================================================

    #[test]
    fn test_random_bytes_gives_as_many_bytes_as_asked_and_other_ones_each_time() {
        let first = random_bytes(61);
        let second = random_bytes(61);

        assert_eq!((first.len(), second.len()), (61, 61));
        assert_ne!(first, second);
    }

    // ========================================================================
    // toss
    // ========================================================================

    #[test]
    fn test_toss_takes_as_many_classes_from_the_coin_as_asked() {
        let mut coin = Coin::new(7);
        let mut again = Coin::new(7);

        let classes = toss(&mut coin, 3);

        assert_eq!(classes, [again.class(), again.class(), again.class()]);
    }

    // ========================================================================
    // fixed_among
    // ========================================================================

    #[test]
    fn test_fixed_among_counts_the_fixed_classes_alone() {
        let count = fixed_among(&[Class::Fixed, Class::Random, Class::Fixed]);

        assert_eq!(count, 2);
    }

    // ========================================================================
    // in_classes
    // ========================================================================

    #[test]
    fn test_in_classes_puts_the_fixed_times_first_each_with_its_class() {
        let (classes, ticks) = in_classes(&[1, 2], &[9]);

        assert_eq!(classes, [Class::Fixed, Class::Fixed, Class::Random]);
        assert_eq!(ticks, [1, 2, 9]);
    }

    // ========================================================================
    // slow_down
    // ========================================================================

    #[test]
    fn test_slow_down_adds_the_delay_to_every_time() {
        assert_eq!(slow_down(&[1, 5], 100), [101, 105]);
    }

    // ========================================================================
    // counts_around
    // ========================================================================

    #[test]
    fn test_counts_around_counts_up_to_the_threshold_and_below_it() {
        assert_eq!(counts_around(&[1, 2, 2, 3, 5], 2), (3, 1));
    }

    // ========================================================================
    // two_pass
    // ========================================================================

    #[test]
    fn test_two_pass_returns_the_mean_and_the_sample_variance() {
        let (mean, variance) = two_pass(&[2.0, 4.0, 4.0, 4.0, 5.0, 5.0, 7.0, 9.0]);

        assert_eq!(mean, 5.0);
        assert_eq!(variance, 32.0 / 7.0);
    }

    // ========================================================================
    // welch_by_formula
    // ========================================================================

    #[test]
    fn test_welch_by_formula_returns_the_t_worked_by_hand() {
        let t = welch_by_formula(&[1.0, 2.0, 3.0], &[4.0, 5.0, 6.0]);

        assert!(are_close(t, -3.674_234_614_174_767));
    }

    // ========================================================================
    // are_close
    // ========================================================================

    #[test]
    fn test_are_close_takes_a_difference_within_a_billionth_and_no_wider() {
        assert!(are_close(1_000.0, 1_000.000_000_5));
        assert!(!are_close(1_000.0, 1_000.000_01));
        assert!(are_close(0.0, 1e-10));
        assert!(!are_close(0.0, 1e-8));
    }

    // ========================================================================
    // measurements_of
    // ========================================================================

    #[test]
    fn test_measurements_of_reads_the_count_of_either_verdict() {
        let constant = Verdict::Constant {
            t: 1.0,
            measurements: 7,
        };
        let non_constant = Verdict::NonConstant {
            t: 9.0,
            measurements: 11,
        };

        assert_eq!(measurements_of(&constant), 7);
        assert_eq!(measurements_of(&non_constant), 11);
    }
}
