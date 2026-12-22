// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
// See LICENSE-MIT and LICENSE-APACHE in the crate root.

use crate::consts::{BATCH, PERCENTILES, TESTS, THRESHOLD};
use crate::cycles::cycles;
use crate::enums::{Class, Verdict};
use crate::statistics::{threshold_at, welch_t};

/// The count, the mean and the sum of squared deviations of a run of values, taken one value at a time (Welford).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct Moments {
    count: f64,
    mean: f64,
    m2: f64,
}

impl Moments {
    pub(crate) fn push(&mut self, value: f64) {
        self.count += 1.0;

        let delta = value - self.mean;

        self.mean += delta / self.count;
        self.m2 += delta * (value - self.mean);
    }

    pub(crate) fn count(&self) -> f64 {
        self.count
    }

    pub(crate) fn mean(&self) -> f64 {
        self.mean
    }

    pub(crate) fn variance(&self) -> f64 {
        if self.count < 2.0 {
            return 0.0;
        }

        self.m2 / (self.count - 1.0)
    }
}

/// A xorshift64 generator whose lowest bit picks each measurement's class.
pub(crate) struct Coin {
    state: u64,
}

impl Coin {
    pub(crate) fn new(seed: u64) -> Self {
        // Never zero: xorshift stays at zero once there, and every measurement would be of one class.
        Self { state: seed | 1 }
    }

    pub(crate) fn class(&mut self) -> Class {
        self.state ^= self.state << 13;
        self.state ^= self.state >> 7;
        self.state ^= self.state << 17;

        if self.state & 1 == 0 {
            return Class::Fixed;
        }

        Class::Random
    }
}

/// One Welch t-test: the moments of each class.
#[derive(Default)]
pub(crate) struct Test {
    fixed: Moments,
    random: Moments,
}

impl Test {
    pub(crate) fn push(&mut self, class: Class, ticks: u64) {
        match class {
            Class::Fixed => self.fixed.push(ticks as f64),
            Class::Random => self.random.push(ticks as f64),
        }
    }

    pub(crate) fn t(&self) -> f64 {
        welch_t(&self.fixed, &self.random)
    }
}

/// Every test of one assessment, the crop of each, and how many measurements were taken.
pub(crate) struct Assessment {
    coin: Coin,
    thresholds: Option<[u64; TESTS]>,
    tests: [Test; TESTS],
    pub(crate) measured: usize,
}

impl Assessment {
    fn thresholds_of(ticks: &[u64]) -> [u64; TESTS] {
        let mut sorted = ticks.to_vec();
        let mut thresholds = [u64::MAX; TESTS];

        sorted.sort_unstable();

        for (threshold, fraction) in thresholds.iter_mut().zip(PERCENTILES) {
            *threshold = threshold_at(&sorted, fraction);
        }

        thresholds
    }
}

impl Assessment {
    pub(crate) fn new(seed: u64) -> Self {
        Self {
            coin: Coin::new(seed),
            thresholds: None,
            tests: Default::default(),
            measured: 0,
        }
    }

    /// How many to measure next toward `measurements`, at most a batch; `None` once they are all taken.
    pub(crate) fn next_batch(&self, measurements: usize) -> Option<usize> {
        if self.measured >= measurements {
            return None;
        }

        Some(BATCH.min(measurements - self.measured))
    }

    /// How many to measure next toward `cap`, at most a batch; `None` once a test tells the classes apart or `cap` is
    /// reached.
    pub(crate) fn next_batch_until_non_constant(&self, cap: usize) -> Option<usize> {
        if self.largest_t() > THRESHOLD {
            return None;
        }

        self.next_batch(cap)
    }

    /// Takes a batch in: each measurement goes into every test whose crop keeps it. The crops are fixed by the first
    /// batch recorded.
    pub(crate) fn record(&mut self, classes: &[Class], ticks: &[u64]) {
        let thresholds = *self
            .thresholds
            .get_or_insert_with(|| Self::thresholds_of(ticks));

        for (class, tick) in classes.iter().zip(ticks) {
            for (test, threshold) in self.tests.iter_mut().zip(thresholds) {
                if *tick <= threshold {
                    test.push(*class, *tick);
                }
            }
        }

        self.measured += ticks.len();
    }

    pub(crate) fn measure<I: Default>(
        &mut self,
        count: usize,
        prepare: &mut dyn FnMut(Class, &mut I),
        operation: &mut dyn FnMut(&I),
    ) {
        let classes: Vec<Class> = (0..count).map(|_| self.coin.class()).collect();
        let mut inputs: Vec<I> = (0..count).map(|_| I::default()).collect();
        let mut ticks = vec![0_u64; count];

        for (input, class) in inputs.iter_mut().zip(&classes) {
            prepare(*class, input);
        }

        // CORRECTNESS: every input is prepared before the first one is timed, so nothing `prepare` does runs between
        // two reads of the counter.
        for (tick, input) in ticks.iter_mut().zip(&inputs) {
            let start = cycles();

            operation(input);

            *tick = cycles().wrapping_sub(start);
        }

        self.record(&classes, &ticks);
    }

    pub(crate) fn largest_t(&self) -> f64 {
        self.tests
            .iter()
            .map(|test| test.t().abs())
            .fold(0.0, f64::max)
    }

    pub(crate) fn verdict(&self) -> Verdict {
        let t = self.largest_t();

        if t > THRESHOLD {
            return Verdict::NonConstant {
                t,
                measurements: self.measured,
            };
        }

        Verdict::Constant {
            t,
            measurements: self.measured,
        }
    }
}
