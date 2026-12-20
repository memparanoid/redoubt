// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: GPL-3.0-only
// See LICENSE in the repository root for full license text.

//! The weighing, on bytes alone.
//!
//! Nothing here forks, allocates or reads another process. What is asserted is
//! the arithmetic that decides what a run is worth — which used to be
//! reachable only by photographing a process, and so was never asserted at
//! all.
//!
//! # The oracle
//!
//! Most of what is here is a pure function with no external observable, so
//! the only oracle available is a second formulation — and a second
//! formulation written by reading the first is not one. Numbers copied out of
//! the implementation would be the implementation agreeing with itself.
//!
//! So the oracle is the definition the arithmetic stands for. A run of `w`
//! bytes is a stretch the secret allowed `w - 1` times in a row; if each step
//! is allowed with probability `p`, that happens by chance at a given place
//! with probability `p^(w-1)`, and a sweep of `n` bytes offers `n` places. The
//! surprise of finding one is therefore `-(w - 1)·log2(p) - log2(n)` bits.
//! [`worth`] is that number, and `std`'s `log2` computes the right-hand side
//! without reference to ours.

use proptest::prelude::*;

use crate::analysis::memory::{elsewhere, measure};
use crate::analysis::score::{
    NOISE, Piece, Walk, close, count, density, follows, holds, lg2, piece, runs, settle, stretch,
    table, weigh, worth,
};
use crate::analysis::state::{self, COUNT, FOUND, ForensicState, MOST, NEEDLES, NEXT, SEEN};
use crate::errors::AnyError;

/// Room for one table of successors and one of bytes that appear.
fn tables() -> (Vec<u8>, Vec<u8>) {
    (vec![0_u8; 256 * 32], vec![0_u8; 32])
}

/// Thirty-two distinct bytes, so that a stretch of it is a stretch of it and
/// not a walk that happened to agree.
const SECRET: [u8; 32] = [
    0x9E, 0x41, 0x17, 0xC3, 0x5A, 0xF0, 0x2B, 0x88, 0x6D, 0xB4, 0x0A, 0xE7, 0x39, 0x52, 0xCE, 0x71,
    0x84, 0x1D, 0xA6, 0x3F, 0xD8, 0x60, 0x95, 0x2E, 0xBB, 0x07, 0x4C, 0xE1, 0x76, 0xAF, 0x13, 0xCA,
];

/// A ring of `MOST` bytes with `run` written so that it ends after `through`
/// bytes have gone by, the way the sweep leaves it.
fn ring(run: &[u8], through: usize) -> Vec<u8> {
    let mut tail = vec![0_u8; MOST];

    for (k, &byte) in run.iter().enumerate() {
        tail[(through - run.len() + k) % MOST] = byte;
    }

    tail
}

/// Scratch for verifying against a secret that long.
fn lens(of: usize) -> Vec<u16> {
    vec![0_u16; of]
}

/// What one step costs for a short secret whose bytes are all different: each
/// byte has one successor out of 256, so a whole byte of surprise.
const SPARSE: u64 = 8 * 1024;

/// A few megabytes, which is what a small process sweeps.
const SWEPT: u64 = 1 << 21;

/// The widest run the tally can hold, which is the widest a sweep can report.
const WIDEST: u64 = MOST as u64;

/// The most a step can cost.
///
/// [`density`] answers `8192 + log2(nodes) − log2(edges)` in ten binary
/// places, and a byte with a successor has at least one, so `edges ≥ nodes`
/// and the answer never passes a whole byte. That is the top of the range
/// worth generating; past it is arithmetic nothing can ask for.
const STEEPEST: u64 = 8 * 1024;

/// As much memory as a process is going to have, generously.
const MEMORY: u64 = 1 << 48;

/// The surprise a run of that width stands for, in bits, worked out from what
/// a run *is* rather than from how it is scored.
///
/// `p = 2^(-step/1024)` is not a reading of the implementation either: `step`
/// is defined as `log2(256 / t)` in ten binary places, so `2^(-step/1024)` is
/// `t / 256`, which is the chance a byte of ordinary memory continues a run.
#[allow(clippy::cast_precision_loss)]
fn surprise(width: u64, step: u64, swept: u64) -> f64 {
    (width - 1) as f64 * step as f64 / 1024.0 - (swept as f64).log2()
}

/// How many runs worth `bits` or more a sweep is expected to throw up by
/// chance.
///
/// Every position is treated as able to start a run, which no real secret
/// manages — a byte starts one only if the secret contains it — so this is an
/// upper bound, which is the side worth bounding.
#[allow(clippy::cast_precision_loss)]
fn by_chance(bits: u64, step: u64, swept: u64) -> f64 {
    let extending = 2_f64.powf(-(step as f64) / 1024.0);

    // The narrowest run that clears the bar. Everything wider is rarer, and
    // the widths in between are already counted by it.
    for width in 2..=(MOST as u64) {
        if worth(width, step, swept) >= bits {
            return swept as f64 * extending.powi(width as i32 - 1);
        }
    }

    0.0
}

// ============================================================================
// count
// ============================================================================

/// The needle a caller is holding, in the process it is holding it in.
///
/// Thirty-two bytes, because that is what a run has to be to be one: the whole
/// of what the analyzer weighs is a stretch, and a needle narrow enough to
/// arrive by chance is a needle every sweep finds everywhere.
const HELD: [u8; 32] = [
    0x4E, 0x2B, 0xD7, 0x91, 0x35, 0xAC, 0x68, 0xF0, 0x1D, 0xB4, 0x7F, 0x02, 0xE6, 0x59, 0xA3, 0x18,
    0xCB, 0x74, 0x2D, 0x90, 0x46, 0xEF, 0x83, 0x1A, 0x57, 0xBC, 0x09, 0xD3, 0x6E, 0xF1, 0x24, 0xA7,
];

/// A count photograph says nothing about the numbers the weighing writes.
///
/// One block serves every photograph, and it is the caller's: the words this
/// work never touches survive from one sweep to the next. A caller that weighs
/// and then counts would otherwise read the weighing's score beside the count,
/// as though one sweep had answered both — and neither number would be wrong
/// on its own, which is what makes it silent.
///
/// Through `measure`, where this work's clearing is the only one. The analyst
/// clears the result before it asks the work anything, so the same test through
/// `elsewhere` passes with the line gone.
#[test]
fn test_count_leaves_none_of_the_weighing_that_came_before_it() -> Result<(), AnyError> {
    let held = HELD;

    core::hint::black_box(&held);

    let mut state = ForensicState::default();

    assert!(state.hold(&held, false), "the needle is one it can hold");

    measure(&mut state, runs)?;

    assert_eq!(
        state.read(FOUND),
        1,
        "the process is holding it and the weighing did not find it",
    );

    measure(&mut state, count)?;

    assert_eq!(state.read(COUNT), 1, "the count did not find it");
    assert_eq!(state.read(FOUND), 0, "the weighing's answer came back too");

    Ok(())
}

// ============================================================================
// runs
// ============================================================================

/// A needle held forwards is swept forwards, and found.
///
/// Every photograph a caller takes holds its needle backwards, because writing
/// it forwards in the process being measured is putting the secret there. So
/// the turn this makes on the way in is the one that never runs from outside —
/// and a sweep that turned the needle the wrong way would answer that a
/// process holding the secret holds nothing.
#[test]
fn test_runs_sweeps_a_needle_that_is_already_forwards() -> Result<(), AnyError> {
    let held = HELD;

    core::hint::black_box(&held);

    let mut state = ForensicState::default();

    assert!(state.hold(&held, false), "the needle is one it can hold");

    elsewhere(&mut state, runs)?;

    assert_eq!(
        state.read(FOUND),
        1,
        "the process is holding it and the sweep did not find it",
    );

    Ok(())
}

/// Thirty-two distinct bytes nothing in the process holds.
const ABSENT: [u8; 32] = [
    0x3A, 0xD5, 0x62, 0x0F, 0xB9, 0x47, 0xEC, 0x13, 0x8B, 0x26, 0xF4, 0x5D, 0xA0, 0x79, 0xC2, 0x1E,
    0x97, 0x6B, 0x04, 0xDE, 0x31, 0xAA, 0x58, 0xC7, 0x0B, 0xE3, 0x7C, 0x45, 0x9F, 0x12, 0xB6, 0x6A,
];

#[test]
fn test_runs_answers_for_each_needle_on_its_own() -> Result<(), AnyError> {
    let held = HELD;

    core::hint::black_box(&held);

    let mut state = ForensicState::default();

    assert!(
        state.hold_each(&[&ABSENT, &held, &ABSENT], false),
        "the needles are ones it can hold"
    );

    elsewhere(&mut state, runs)?;

    assert_eq!(state.read_of(0, FOUND), 0, "the first is nowhere");
    assert_eq!(
        state.read_of(1, FOUND),
        1,
        "the process is holding the second and the sweep did not find it",
    );
    assert_eq!(state.read_of(2, FOUND), 0, "the third is nowhere");
    assert_eq!(state.read_of(1, state::WIDEST), 32);

    Ok(())
}

// ============================================================================
// Walk::step
// ============================================================================

/// Every needle walked over the same windows: what each tallied at each width,
/// the widest stretch kept at each place in it, and whether it was there whole.
fn walked(needles: &[&[u8]], windows: &[(&[u8], bool)]) -> Vec<(Vec<u64>, Vec<u64>, bool)> {
    let joined = needles.concat();
    let of: Vec<u64> = needles.iter().map(|needle| needle.len() as u64).collect();

    let mut next = vec![0_u8; needles.len() * NEXT];
    let mut seen = vec![0_u8; needles.len() * SEEN];

    for (one, needle) in needles.iter().enumerate() {
        table(
            needle,
            &mut next[one * NEXT..(one + 1) * NEXT],
            &mut seen[one * SEEN..(one + 1) * SEEN],
        );
    }

    let mut widths = vec![0_u64; joined.len() + needles.len()];
    let mut starts = vec![0_u64; joined.len()];
    let mut tail = vec![0_u8; MOST];
    let mut lens = vec![0_u16; MOST];

    let mut walk = Walk {
        needles: &joined,
        of: &of,
        next: &next,
        seen: &seen,
        widths: &mut widths,
        starts: &mut starts,
        tail: &mut tail,
        lens: &mut lens,
        run: [0; NEEDLES],
        whole: [false; NEEDLES],
        through: 0,
        prev: 0,
    };

    for (window, breaks) in windows {
        walk.step(window, *breaks);
    }

    let whole = walk.whole;
    let (mut at, mut from) = (0, 0);

    needles
        .iter()
        .enumerate()
        .map(|(one, needle)| {
            let tally = widths[from..=from + needle.len()].to_vec();
            let kept = starts[at..at + needle.len()].to_vec();

            at += needle.len();
            from += needle.len() + 1;

            (tally, kept, whole[one])
        })
        .collect()
}

/// The secret whole, pieces of it, a byte of it repeated, a walk through pairs
/// it never makes in that order, and a piece of another needle.
fn memory() -> Vec<u8> {
    let mut bytes = Vec::new();

    bytes.extend_from_slice(&SECRET[3..17]);
    bytes.extend_from_slice(&[0x88; 20]);
    bytes.extend_from_slice(&SECRET[..9]);
    bytes.extend_from_slice(&SECRET[9..]);
    bytes.extend_from_slice(&[0x9E, 0x41, 0x9E, 0x41, 0x17]);
    bytes.extend_from_slice(&SECRET[20..]);
    bytes.extend_from_slice(&SECRET[..6]);
    bytes.extend_from_slice(&HELD[..12]);

    bytes
}

/// The needles walked beside the secret are the ones that could disturb its
/// tally: one sharing all its pairs but one, one that is a stretch of it, and
/// one byte of it repeated.
#[test]
fn test_step_tallies_a_needle_the_same_whatever_needles_walk_beside_it() {
    let rotated: Vec<u8> = SECRET[16..].iter().chain(&SECRET[..16]).copied().collect();
    let inside = &SECRET[5..20];
    let repeated = [0x88_u8; 8];

    let bytes = memory();
    let (first, rest) = bytes.split_at(40);
    let windows: [(&[u8], bool); 3] = [(first, false), (&rest[..30], true), (&rest[30..], true)];

    let alone = walked(&[&SECRET], &windows);
    let beside = walked(&[&rotated, inside, &SECRET, &repeated, &HELD], &windows);

    assert!(alone[0].2, "the memory holds the secret whole");
    assert_eq!(beside[2], alone[0]);

    for (one, needle) in [&rotated[..], inside, &repeated, &HELD]
        .into_iter()
        .enumerate()
    {
        let on_its_own = walked(&[needle], &windows);
        let at = if one < 2 { one } else { one + 1 };

        assert!(
            on_its_own[0].0[3..].iter().any(|count| *count > 0),
            "needle {at} has no run of three or more to compare"
        );
        assert_eq!(
            beside[at], on_its_own[0],
            "needle {at} tallies otherwise beside the rest"
        );
    }
}

#[test]
fn test_step_finds_each_needle_that_is_whole_and_only_those() {
    let inside = &SECRET[5..20];
    let bytes = memory();
    let windows: [(&[u8], bool); 1] = [(&bytes, true)];

    let walked = walked(&[&ABSENT, &SECRET, inside, &HELD], &windows);

    let whole: Vec<bool> = walked.iter().map(|(_, _, whole)| *whole).collect();

    assert_eq!(whole, [false, true, true, false]);
}

/// Twenty copies of one stretch are twenty runs and one stretch: the tally of
/// widths counts each copy, and what is kept where it begins is one width.
#[test]
fn test_step_keeps_one_stretch_copied_twenty_times_at_one_place() {
    let bytes = [&SECRET[8..12], &[0_u8; 4]].concat().repeat(20);
    let windows: [(&[u8], bool); 1] = [(&bytes, true)];

    let walked = walked(&[&SECRET], &windows);

    let mut kept = vec![0_u64; SECRET.len()];
    kept[8] = 4;

    assert_eq!(walked[0].0[4], 20);
    assert_eq!(walked[0].1, kept);
}

#[test]
fn test_step_keeps_two_distinct_stretches_each_where_it_begins() {
    let bytes = [&SECRET[..5], &[0_u8; 4], &SECRET[16..21]].concat();
    let windows: [(&[u8], bool); 1] = [(&bytes, true)];

    let walked = walked(&[&SECRET], &windows);

    let mut kept = vec![0_u64; SECRET.len()];
    kept[0] = 5;
    kept[16] = 5;

    assert_eq!(walked[0].0[5], 2);
    assert_eq!(walked[0].1, kept);
}

/// The whole secret twice is found, and kept once, at its front.
#[test]
fn test_step_finds_a_whole_copy_kept_twice_and_keeps_it_once() {
    let bytes = [&SECRET[..], &[0_u8; 4], &SECRET[..]].concat();
    let windows: [(&[u8], bool); 1] = [(&bytes, true)];

    let walked = walked(&[&SECRET], &windows);

    let mut kept = vec![0_u64; SECRET.len()];
    kept[0] = 32;

    assert!(walked[0].2, "the memory holds the secret whole");
    assert_eq!(walked[0].0[32], 2);
    assert_eq!(walked[0].1, kept);
}

// ============================================================================
// weigh
// ============================================================================

/// Each place is weighed once, at the width kept there: five bytes of a short
/// secret in two megabytes are eleven bits.
#[test]
fn test_weigh_adds_what_each_place_is_worth() {
    let mut starts = vec![0_u64; 32];
    starts[0] = 5;
    starts[16] = 5;

    assert_eq!(weigh(&starts, SPARSE, SWEPT), 22);
}

#[test]
fn test_weigh_is_nothing_for_a_needle_with_nothing_kept() {
    assert_eq!(weigh(&[0; 32], SPARSE, SWEPT), 0);
}

/// Six bytes of a short secret kept anywhere, once or in many places, are past
/// the ceiling on their own, where five are not.
#[test]
fn test_weigh_puts_one_place_of_six_bytes_past_the_ceiling() {
    let mut starts = vec![0_u64; 32];
    starts[8] = 6;

    let weighed = weigh(&starts, SPARSE, SWEPT);

    assert_eq!(weighed, 19);
    assert!(i128::from(weighed) > NOISE);
    assert!(i128::from(worth(5, SPARSE, SWEPT)) <= NOISE);
}

// ============================================================================
// worth
// ============================================================================

/// A run of no bytes, and a run of one, are worth nothing.
///
/// A single byte the secret happens to contain is not a stretch of it: with
/// thirty-two distinct bytes, one byte of ordinary memory is one of them once
/// every eight bytes.
#[test]
fn test_worth_is_nothing_for_a_run_too_short_to_be_one() {
    assert_eq!(worth(0, SPARSE, SWEPT), 0);
    assert_eq!(worth(1, SPARSE, SWEPT), 0);
}

/// When the memory outweighs the run, the run is worth nothing — not a very
/// large number from an underflow.
#[test]
fn test_worth_is_nothing_when_the_memory_outweighs_the_run() {
    assert_eq!(worth(2, SPARSE, u64::MAX), 0);
    assert_eq!(worth(3, 1, u64::MAX), 0);
}

/// A sweep of no memory has nothing to charge against, so the narrowest run
/// there is already counts.
#[test]
fn test_worth_charges_nothing_against_no_memory() {
    assert_eq!(worth(2, SPARSE, 0), SPARSE >> 10);
}

/// A secret whose bytes say nothing about each other makes every run worth
/// nothing, however wide.
#[test]
fn test_worth_is_nothing_when_a_step_says_nothing() {
    for width in [2_u64, 32, 1024] {
        assert_eq!(worth(width, 0, SWEPT), 0);
    }
}

/// Nothing in the whole range of three `u64`s overflows or panics.
#[test]
fn test_worth_answers_for_anything_three_numbers_can_be() {
    for width in [0_u64, 1, 2, MOST as u64, u32::MAX.into(), u64::MAX] {
        for step in [0_u64, 1, SPARSE, u32::MAX.into(), u64::MAX] {
            for swept in [0_u64, 1, SWEPT, u64::MAX] {
                let _ = worth(width, step, swept);
            }
        }
    }
}

proptest! {
    /// Every extra byte is another step the secret had to allow, so a wider
    /// run can never say less.
    #[test]
    fn test_worth_never_falls_as_the_run_widens(
        width in 0..WIDEST,
        step in 0..=STEEPEST,
        swept in 1..=MEMORY,
    ) {
        prop_assert!(worth(width + 1, step, swept) >= worth(width, step, swept));
    }

    /// A sparser secret makes each step more of a surprise, so the same run
    /// says more.
    #[test]
    fn test_worth_never_falls_as_the_secret_gets_sparser(
        width in 0..=WIDEST,
        step in 0..STEEPEST,
        swept in 1..=MEMORY,
    ) {
        prop_assert!(worth(width, step + 1, swept) >= worth(width, step, swept));
    }

    /// More memory is more places for a run to turn up in, so the same run
    /// says less.
    #[test]
    fn test_worth_never_rises_as_more_memory_is_swept(
        width in 0..=WIDEST,
        step in 0..=STEEPEST,
        shift in 1_u32..62,
    ) {
        prop_assert!(worth(width, step, 1 << (shift + 1)) <= worth(width, step, 1 << shift));
    }

    /// Each byte past the first adds one step's worth, which is what a step
    /// is.
    ///
    /// Whole bits, so the fraction each truncation drops shows up as a
    /// difference of one either way.
    #[test]
    fn test_worth_adds_one_step_per_byte_past_the_first(
        width in 2..WIDEST,
        step in 1024..=STEEPEST,
        swept in 1..=MEMORY,
    ) {
        // Only where both widths are past the floor: below it they are both
        // nothing, and nothing minus nothing says nothing about a step.
        prop_assume!(worth(width, step, swept) > 0);

        let grew = worth(width + 1, step, swept) - worth(width, step, swept);

        prop_assert!(
            grew.abs_diff(step / 1024) <= 1,
            "a step of {step} is worth {} a byte, and width {width} grew by {grew}",
            step / 1024,
        );
    }

    /// What it reports is the surprise the run stands for.
    ///
    /// The right-hand side is the definition, computed with `std`'s `log2`.
    /// They agree to within what whole bits can carry: the arithmetic drops
    /// the fraction, and [`lg2`] reads a shade under the true logarithm.
    #[test]
    fn test_worth_agrees_with_the_surprise_a_run_stands_for(
        width in 2..=WIDEST,
        step in 0..=STEEPEST,
        swept in 1..=MEMORY,
    ) {
        let want = surprise(width, step, swept);
        let got = worth(width, step, swept);

        if want <= 0.0 {
            prop_assert_eq!(got, 0);

            return Ok(());
        }

        #[allow(clippy::cast_precision_loss)]
        let got = got as f64;

        prop_assert!(got <= want + 0.1, "said {got}, stands for {want}");
        prop_assert!(got >= want - 1.1, "said {got}, stands for {want}");
    }

    /// And where it disagrees it is always low.
    ///
    /// A score that misses a leak by a hair, never one that invents a leak
    /// out of rounding.
    #[test]
    fn test_worth_never_overstates_a_run(
        width in 0..=WIDEST,
        step in 0..=STEEPEST,
        swept in 1..=MEMORY,
    ) {
        #[allow(clippy::cast_precision_loss)]
        let got = worth(width, step, swept) as f64;

        prop_assert!(got <= surprise(width.max(1), step, swept).max(0.0) + 0.1);
    }
}

// ============================================================================
// NOISE
// ============================================================================

proptest! {
    /// Chance clears the ceiling no more often than the allowance, for every
    /// amount of memory and every secret.
    ///
    /// This is the whole reason the ceiling can be a constant. A run worth
    /// `b` bits or more turns up by chance at most `2⁻ᵇ` times per sweep —
    /// the memory cancels, because [`worth`] charges each run exactly the
    /// `log2` of it that makes the count grow. The factor of two is the slack
    /// a geometric tail and two roundings need.
    #[test]
    fn test_chance_clears_the_ceiling_no_more_than_the_allowance(
        step in 1024..=STEEPEST,
        shift in 8_u32..48,
    ) {
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let ceiling = NOISE as u64;

        #[allow(clippy::cast_precision_loss)]
        let allowed = 2_f64.powi(1 - NOISE as i32);

        let chance = by_chance(ceiling, step, 1 << shift);

        prop_assert!(
            chance <= allowed,
            "a step of {step} over 2^{shift} bytes clears {ceiling} bits {chance} times, \
             and {allowed} is the allowance",
        );
    }

    /// A run of the secret's own width is far past the ceiling, whatever the
    /// secret and whatever the memory.
    ///
    /// The other end of the same bound: a ceiling that is only above the
    /// noise is no use if a whole copy is not well above it.
    #[test]
    fn test_a_whole_secret_is_far_past_the_ceiling(
        of in 16..=4096_u64,
        shift in 8_u32..48,
    ) {
        // What `density` makes of a secret that long, near enough: each byte
        // has about `of / 256` successors once the secret is longer than the
        // alphabet, and one while it is shorter.
        let successors = (of / 256).max(1);
        let step = SPARSE - lg2(successors);

        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let ceiling = NOISE as u64;

        let got = worth(of, step, 1 << shift);

        prop_assert!(
            got >= ceiling * 4,
            "a whole secret of {of} bytes at step {step} over 2^{shift} bytes is worth {got}",
        );
    }

    /// And two bytes of it are not, whatever the secret and whatever the
    /// memory.
    #[test]
    fn test_two_bytes_of_a_secret_never_clear_the_ceiling(
        step in 0..=STEEPEST,
        shift in 8_u32..48,
    ) {
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let ceiling = NOISE as u64;

        let got = worth(2, step, 1 << shift);

        prop_assert!(got < ceiling, "two bytes at step {step} over 2^{shift} are worth {got}");
    }
}

/// The ceiling and a real secret's own density agree: a whole copy of a
/// thirty-two byte secret clears it and a pair of its bytes does not.
///
/// The `step` here is not a number chosen for the test — it is what
/// [`density`] makes of a table built from the secret, so this is the two
/// halves of the arithmetic meeting.
#[test]
fn test_the_ceiling_reads_a_real_secret_the_way_it_should() {
    const SECRET: [u8; 32] = [
        0x9E, 0x41, 0x17, 0xC3, 0x5A, 0xF0, 0x2B, 0x88, 0x6D, 0xB4, 0x0A, 0xE7, 0x39, 0x52, 0xCE,
        0x71, 0x84, 0x1D, 0xA6, 0x3F, 0xD8, 0x60, 0x95, 0x2E, 0xBB, 0x07, 0x4C, 0xE1, 0x76, 0xAF,
        0x13, 0xCA,
    ];

    let (mut next, mut seen) = tables();

    table(&SECRET, &mut next, &mut seen);

    let step = density(&next);

    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let ceiling = NOISE as u64;

    assert!(
        worth(SECRET.len() as u64, step, SWEPT) > ceiling,
        "a whole copy is not evidence"
    );
    assert!(worth(2, step, SWEPT) < ceiling, "two bytes are evidence");
}

// ============================================================================
// table
// ============================================================================

/// The table is about pairs, not places: the same pair anywhere in the secret
/// is the same bit.
#[test]
fn test_table_is_built_fresh_each_time() {
    let (mut next, mut seen) = tables();

    table(b"abcd", &mut next, &mut seen);
    table(b"wxyz", &mut next, &mut seen);

    assert!(
        !follows(&next, b'a', b'b'),
        "the first secret was still in the table"
    );
    assert!(follows(&next, b'w', b'x'));
}

// ============================================================================
// follows
// ============================================================================

/// Every pair that is in the secret is in the table.
#[test]
fn test_follows_accepts_every_pair_the_secret_has() {
    let (mut next, mut seen) = tables();

    table(b"abcd", &mut next, &mut seen);

    assert!(follows(&next, b'a', b'b'));
    assert!(follows(&next, b'b', b'c'));
    assert!(follows(&next, b'c', b'd'));
}

/// A pair the secret does not have is not in it, which is what closes a run.
#[test]
fn test_follows_refuses_a_pair_the_secret_does_not_have() {
    let (mut next, mut seen) = tables();

    table(b"abcd", &mut next, &mut seen);

    assert!(!follows(&next, b'a', b'c'));
    assert!(!follows(&next, b'd', b'a'));
}

/// A byte with two different successors keeps both. This is the case a table
/// of one successor per byte would get wrong, and getting it wrong means
/// closing a run that should have carried on.
#[test]
fn test_follows_keeps_every_successor_a_byte_has() {
    let (mut next, mut seen) = tables();

    table(b"abac", &mut next, &mut seen);

    assert!(follows(&next, b'a', b'b'));
    assert!(follows(&next, b'a', b'c'));
}

/// A secret of one byte has no pairs at all, so nothing can extend and every
/// run is one wide.
///
/// The byte is asked for as well, because `follows` answers no for a table
/// nobody filled: without it the refusal would pass against `table` never
/// having run.
#[test]
fn test_follows_refuses_every_pair_for_a_secret_of_one_byte() {
    let (mut next, mut seen) = tables();

    table(b"a", &mut next, &mut seen);

    assert!(holds(&seen, b'a'), "the table was never built");
    assert!(!follows(&next, b'a', b'a'));
}

// ============================================================================
// holds
// ============================================================================

/// Which bytes are in the secret at all, which is what starts a run.
#[test]
fn test_holds_answers_for_the_bytes_the_secret_has() {
    let (mut next, mut seen) = tables();

    table(b"abcd", &mut next, &mut seen);

    assert!(holds(&seen, b'a'));
    assert!(holds(&seen, b'd'));
    assert!(!holds(&seen, b'e'));
    assert!(!holds(&seen, 0));
}

// ============================================================================
// close
// ============================================================================

/// A run of nothing is not a run.
#[test]
fn test_close_tallies_nothing_for_a_run_of_zero() {
    let mut widths = vec![0_u64; MOST];

    close(0, &mut widths);

    assert!(widths.iter().all(|count| *count == 0));
}

#[test]
fn test_close_tallies_a_run_at_its_width() {
    let mut widths = vec![0_u64; MOST];

    close(5, &mut widths);
    close(5, &mut widths);

    assert_eq!(widths[5], 2);
}

/// A run wider than there is room to say lands in the last slot rather than
/// out of bounds. A sweep that found one this wide has a much larger problem
/// than the tally being off.
#[test]
fn test_close_puts_a_run_wider_than_the_tally_in_the_last_slot() {
    let mut widths = vec![0_u64; MOST];

    close(MOST * 4, &mut widths);

    assert_eq!(widths[MOST - 1], 1);
}

// ============================================================================
// settle
// ============================================================================

/// What is tallied is the width the run reads back to, not the width it
/// walked: sixteen of one byte, with the secret holding two of it, is one
/// more run of two.
#[test]
fn test_settle_tallies_the_width_the_run_reads_back_to() {
    let secret = b"a88b";
    let run = [b'8'; 16];
    let tail = ring(&run, run.len());
    let mut widths = vec![0_u64; MOST];
    let mut starts = vec![0_u64; secret.len()];

    let whole = settle(
        run.len(),
        &tail,
        run.len(),
        secret,
        &mut lens(secret.len()),
        &mut widths,
        &mut starts,
    );

    assert!(!whole);
    assert_eq!(widths[2], 1);
    assert_eq!(widths[16], 0);
}

/// A run that reads back as wide as the secret is the secret.
#[test]
fn test_settle_returns_true_for_a_run_that_is_the_whole_secret() {
    let tail = ring(&SECRET, SECRET.len());
    let mut widths = vec![0_u64; MOST];
    let mut starts = vec![0_u64; SECRET.len()];

    let whole = settle(
        SECRET.len(),
        &tail,
        SECRET.len(),
        &SECRET,
        &mut lens(SECRET.len()),
        &mut widths,
        &mut starts,
    );

    assert!(whole);
    assert_eq!(widths[SECRET.len()], 1);
}

/// What is kept where a stretch begins is the widest read back from there: a
/// narrower one from the same place leaves it, one from elsewhere has its own.
#[test]
fn test_settle_keeps_the_widest_stretch_where_it_begins() {
    let mut widths = vec![0_u64; MOST];
    let mut starts = vec![0_u64; SECRET.len()];

    for run in [&SECRET[8..24], &SECRET[8..12], &SECRET[20..24]] {
        settle(
            run.len(),
            &ring(run, run.len()),
            run.len(),
            &SECRET,
            &mut lens(SECRET.len()),
            &mut widths,
            &mut starts,
        );
    }

    let mut kept = vec![0_u64; SECRET.len()];
    kept[8] = 16;
    kept[20] = 4;

    assert_eq!(starts, kept);
}

/// A run of two bytes or fewer is never read back, so it is kept nowhere.
#[test]
fn test_settle_keeps_nothing_for_a_run_of_two_or_less() {
    let run = &SECRET[3..5];
    let mut widths = vec![0_u64; MOST];
    let mut starts = vec![0_u64; SECRET.len()];

    settle(
        run.len(),
        &ring(run, run.len()),
        run.len(),
        &SECRET,
        &mut lens(SECRET.len()),
        &mut widths,
        &mut starts,
    );

    assert_eq!(widths[2], 1);
    assert_eq!(starts, vec![0_u64; SECRET.len()]);
}

// ============================================================================
// piece
// ============================================================================

/// One byte the secret has, or a pair it has, is a stretch of it by the way a
/// run starts and extends, so nothing is read back.
#[test]
fn test_piece_returns_the_width_for_a_run_of_two_or_less() {
    let tail = vec![0_u8; MOST];

    for run in 0..=2 {
        assert_eq!(
            piece(run, &tail, MOST, &SECRET, &mut lens(SECRET.len())),
            Piece::Unread(run)
        );
    }
}

/// One byte repeated is worth as many of it as the secret has in a row, and
/// no more than the run has.
#[test]
fn test_piece_returns_the_stretch_for_a_run_of_one_repeated_byte() {
    let run = [b'8'; 16];
    let tail = ring(&run, run.len());

    assert_eq!(
        piece(16, &tail, 16, b"a88b", &mut lens(4)),
        Piece::Read { width: 2, start: 1 }
    );
    assert_eq!(
        piece(16, &tail, 16, b"a888b", &mut lens(5)),
        Piece::Read { width: 3, start: 1 }
    );
    assert_eq!(
        piece(3, &tail, 16, b"88888", &mut lens(5)),
        Piece::Read { width: 3, start: 0 }
    );
}

/// A walk that turns where the secret does not is worth the widest stretch
/// of the secret in it: `abcab` walks `abcad`'s pairs and holds `abca`.
#[test]
fn test_piece_returns_the_widest_stretch_of_the_secret_a_walk_holds() {
    let run = b"abcab";
    let tail = ring(run, run.len());

    assert_eq!(
        piece(run.len(), &tail, run.len(), b"abcad", &mut lens(5)),
        Piece::Read { width: 4, start: 0 }
    );
}

/// A cycle through several pairs walks as far as memory repeats it. `the`
/// twice in the sentence, once after a space, is the cycle `t h e ␣`, and a
/// page of `the the the` walks it to its end. The sentence holds ` the ` and
/// no more.
#[test]
fn test_piece_returns_the_widest_stretch_for_a_walk_around_a_cycle_of_words() {
    let secret = b"the quick brown fox jumps over the lazy dog";
    let run = b"the the the the the";
    let tail = ring(run, run.len());

    assert_eq!(
        piece(run.len(), &tail, run.len(), secret, &mut lens(secret.len())),
        Piece::Read {
            width: " the ".len(),
            start: 30
        }
    );
}

/// A run that is a stretch of the secret is worth its whole width.
#[test]
fn test_piece_returns_the_width_of_a_run_that_is_a_stretch_of_the_secret() {
    let run = &SECRET[8..24];
    let tail = ring(run, run.len());

    assert_eq!(
        piece(
            run.len(),
            &tail,
            run.len(),
            &SECRET,
            &mut lens(SECRET.len())
        ),
        Piece::Read {
            width: 16,
            start: 8
        }
    );
}

/// The ring is a ring: a run written across its end reads back whole.
#[test]
fn test_piece_reads_a_run_that_wraps_around_the_ring() {
    let run = &SECRET[8..24];
    let through = MOST + 5;
    let tail = ring(run, through);

    assert_eq!(
        piece(run.len(), &tail, through, &SECRET, &mut lens(SECRET.len())),
        Piece::Read {
            width: 16,
            start: 8
        }
    );
}

/// Only the last `MOST` bytes of a wider run are there to read. The six that
/// begin this one are past the ring, and what is left is the three the
/// alternation holds.
#[test]
fn test_piece_reads_only_the_last_most_bytes_of_a_wider_run() {
    let secret = b"abcdaba";
    let mut run = b"abcdab".to_vec();

    while run.len() < MOST + 6 {
        run.push(if run.len().is_multiple_of(2) {
            b'a'
        } else {
            b'b'
        });
    }

    let tail = ring(&run, run.len());

    assert_eq!(
        piece(run.len(), &tail, run.len(), secret, &mut lens(secret.len())),
        Piece::Read { width: 3, start: 4 }
    );
}

/// The whole secret reads back as the whole secret.
#[test]
fn test_piece_returns_the_whole_width_for_a_run_that_is_the_secret() {
    let tail = ring(&SECRET, SECRET.len());

    assert_eq!(
        piece(
            SECRET.len(),
            &tail,
            SECRET.len(),
            &SECRET,
            &mut lens(SECRET.len())
        ),
        Piece::Read {
            width: SECRET.len(),
            start: 0
        }
    );
}

// ============================================================================
// stretch
// ============================================================================

#[test]
fn test_stretch_returns_nothing_for_a_byte_the_secret_lacks() {
    assert_eq!(stretch(b"a88b888c", b'z'), (0, 0));
}

/// The longest of the stretches, not the first and not their sum.
#[test]
fn test_stretch_returns_the_longest_stretch_of_a_byte() {
    assert_eq!(stretch(b"a88b888c", b'8'), (3, 4));
    assert_eq!(stretch(b"a88b888c", b'a'), (1, 0));
}

// ============================================================================
// density
// ============================================================================

/// A table nothing was built into cannot say anything about a step, so a step
/// is worth a whole byte — the most it can ever be worth, which is the safe
/// direction to be wrong in.
#[test]
fn test_density_is_a_whole_byte_for_an_empty_table() {
    let (next, _) = tables();

    assert_eq!(density(&next), 8 * 1024);
}

/// One successor per byte is one byte of surprise per step.
#[test]
fn test_density_is_a_whole_byte_when_every_byte_has_one_successor() {
    let (mut next, mut seen) = tables();

    table(b"abcd", &mut next, &mut seen);

    assert_eq!(density(&next), 8 * 1024);
}

/// More successors per byte is less surprise per step, which is the whole
/// reason the floor moves by itself: a long secret has a denser table, and its
/// runs have to be longer before they mean anything.
#[test]
fn test_density_falls_as_a_byte_gains_successors() {
    let (mut next, mut seen) = tables();

    table(b"abcd", &mut next, &mut seen);

    let sparse = density(&next);

    table(b"abacadaeafagah", &mut next, &mut seen);

    let dense = density(&next);

    assert!(
        dense < sparse,
        "a denser table was not worth less: {dense} against {sparse}"
    );
}
// ============================================================================
// lg2
// ============================================================================

/// Exact on the powers of two, which is where it has to be exact: those are
/// the anchors the straight line between them is drawn from.
#[test]
fn test_lg2_is_exact_on_the_powers_of_two() {
    assert_eq!(lg2(1), 0);
    assert_eq!(lg2(2), 1024);
    assert_eq!(lg2(256), 8 * 1024);
    assert_eq!(lg2(1 << 30), 30 * 1024);
}

/// Zero has no logarithm and answering one would be worse than answering
/// nothing, so it is floored.
#[test]
fn test_lg2_answers_zero_for_zero() {
    assert_eq!(lg2(0), 0);
}

/// Never falls, which is the only property the score actually leans on: more
/// memory swept can only raise the floor a run has to clear.
#[test]
fn test_lg2_never_falls() {
    let mut last = 0;

    for of in 1..4096_u64 {
        let now = lg2(of);

        assert!(now >= last, "lg2({of}) fell to {now} from {last}");

        last = now;
    }
}

/// It stays within a tenth of a bit of the real thing, which is what makes it
/// usable as a floor: the error is far smaller than a run being one byte
/// wider.
#[test]
fn test_lg2_stays_within_a_tenth_of_a_bit() {
    for of in [3_u64, 7, 100, 1000, 65_535, 1 << 40] {
        #[allow(clippy::cast_precision_loss)]
        let real = (of as f64).log2() * 1024.0;
        let ours = lg2(of) as f64;

        assert!(
            (real - ours).abs() < 103.0,
            "lg2({of}) was {ours}, not {real}"
        );
    }
}
