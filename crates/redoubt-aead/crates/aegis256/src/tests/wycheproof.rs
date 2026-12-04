// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: GPL-3.0-only
// See LICENSE in the repository root for full license text.

//! The published corpus, as far as it reaches a 256-bit tag.
//!
//! # The corpus carries the 128-bit tag, and this crate writes the other
//!
//! So nothing here opens a vector: the tag a decryption is handed cannot be
//! made from the one the corpus prints. What is held is what an encryption
//! writes: the ciphertext, and the tag with its two halves added, which is the
//! 128-bit tag of the same message. Each half on its own is held by the walk
//! against libaegis.

use std::vec::Vec;

use redoubt_aead_core::AeadEncrypt;
use redoubt_aead_core::consts::aegis256::{KEY_SIZE, NONCE_SIZE, TAG_SIZE};
use redoubt_util::hex_to_bytes;

use crate::aegis256::Aegis256;

use super::support::fold;
use super::support::wycheproof::{TestCase, TestResult};
use super::support::wycheproof_vectors::test_vectors;

/// Bytes of the tag the corpus prints.
const SHORT_TAG_SIZE: usize = 16;

/// The key and the nonce at the widths this construction takes, and the tag at
/// the width the corpus prints it.
fn widths(case: &TestCase) -> Option<([u8; KEY_SIZE], [u8; NONCE_SIZE], [u8; SHORT_TAG_SIZE])> {
    let key = hex_to_bytes(&case.key).try_into().ok()?;
    let nonce = hex_to_bytes(&case.iv).try_into().ok()?;
    let tag = hex_to_bytes(&case.tag).try_into().ok()?;

    Some((key, nonce, tag))
}

// ============================================================================
// encrypt
// ============================================================================

/// A vector the corpus refuses is a ciphertext and a tag no encryption of its
/// message gives: a tag that was moved, or a message sealed by the AEGIS of
/// the original paper.
#[test]
fn test_encrypt_does_not_return_what_the_corpus_calls_invalid() {
    let mut aead = Aegis256::new().expect("Infallible: this machine has aes");
    let vectors = test_vectors();

    for case in vectors.iter() {
        if matches!(case.result, TestResult::Valid) {
            continue;
        }

        let Some((key, nonce, published)) = widths(case) else {
            continue;
        };

        let aad = hex_to_bytes(&case.aad);
        let mut data = hex_to_bytes(&case.msg);
        let mut tag = [0u8; TAG_SIZE];

        aead.encrypt(&key, &nonce, &aad, &mut data, &mut tag);

        assert_ne!(
            (data, fold(&tag)),
            (hex_to_bytes(&case.ct), published),
            "vector {} {:?} ({}) is one the corpus calls invalid",
            case.tc_id,
            case.flags,
            case.comment
        );
    }
}

#[test]
fn test_encrypt_returns_the_ciphertext_and_the_folded_tag_the_corpus_publishes() {
    let mut aead = Aegis256::new().expect("Infallible: this machine has aes");
    let vectors = test_vectors();

    for case in vectors.iter() {
        if matches!(case.result, TestResult::Invalid) {
            continue;
        }

        let Some((key, nonce, published)) = widths(case) else {
            continue;
        };

        let aad = hex_to_bytes(&case.aad);
        let mut data = hex_to_bytes(&case.msg);
        let mut tag = [0u8; TAG_SIZE];

        aead.encrypt(&key, &nonce, &aad, &mut data, &mut tag);

        assert_eq!(
            data,
            hex_to_bytes(&case.ct),
            "vector {} {:?} ({}): the ciphertext",
            case.tc_id,
            case.flags,
            case.comment
        );

        assert_eq!(
            fold(&tag),
            published,
            "vector {} {:?} ({}): the tag, folded",
            case.tc_id,
            case.flags,
            case.comment
        );
    }
}

// ============================================================================
// What the corpus holds
// ============================================================================

/// Every `else { continue }` above is unreachable while this holds, so a
/// vector of another width is said here and not counted as passing.
#[test]
fn test_every_vector_has_the_widths_this_file_takes() {
    let vectors = test_vectors();

    let skipped: Vec<usize> = vectors
        .iter()
        .filter(|case| widths(case).is_none())
        .map(|case| case.tc_id)
        .collect();

    assert!(
        skipped.is_empty(),
        "{} of {} vectors have widths this file cannot be handed: {skipped:?}",
        skipped.len(),
        vectors.len(),
    );
}

/// A corpus of one kind alone would leave one of the tests above walking
/// nothing.
#[test]
fn test_the_corpus_has_vectors_to_accept_and_vectors_to_refuse() {
    let vectors = test_vectors();

    let valid = vectors
        .iter()
        .filter(|case| matches!(case.result, TestResult::Valid))
        .count();

    assert!(valid > 0, "no vector to accept");
    assert!(valid < vectors.len(), "no vector to refuse");
}
