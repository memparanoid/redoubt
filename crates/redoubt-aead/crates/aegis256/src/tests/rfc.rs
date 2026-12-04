// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: GPL-3.0-only
// See LICENSE in the repository root for full license text.

//! Every vector draft-irtf-cfrg-aegis-aead publishes for AEGIS-256, with the
//! 256-bit tag, which is the one this crate writes.

use rstest::rstest;

use redoubt_aead_core::consts::aegis256::{KEY_SIZE, NONCE_SIZE, TAG_SIZE};
use redoubt_aead_core::{AeadCoreError, AeadDecrypt, AeadEncrypt};
use redoubt_util::hex_to_bytes;

use crate::aegis256::Aegis256;

/// draft-irtf-cfrg-aegis-aead-18, appendix A.3.
///
/// The draft prints each of these across continuation lines; here every one is
/// a single string, because a byte lost while rewrapping leaves a total that
/// still looks right.
#[rustfmt::skip]
mod published {
    pub(super) const KEY: &str = "1001000000000000000000000000000000000000000000000000000000000000";
    pub(super) const NONCE: &str = "1000020000000000000000000000000000000000000000000000000000000000";

    // A.3.2, test vector 1.
    pub(super) const MSG_1: &str = "00000000000000000000000000000000";
    pub(super) const CT_1: &str = "754fc3d8c973246dcc6d741412a4b236";
    pub(super) const TAG_1: &str = "1181a1d18091082bf0266f66297d167d2e68b845f61a3b0527d31fc7b7b89f13";

    // A.3.3, test vector 2: nothing at all, which still has a tag.
    pub(super) const TAG_2: &str = "6a348c930adbd654896e1666aad67de989ea75ebaa2b82fb588977b1ffec864a";

    // A.3.4, test vector 3.
    pub(super) const AD_3: &str = "0001020304050607";
    pub(super) const MSG_3: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    pub(super) const CT_3: &str = "f373079ed84b2709faee373584585d60accd191db310ef5d8b11833df9dec711";
    pub(super) const TAG_3: &str = "b7d28d0c3c0ebd409fd22b44160503073a547412da0854bfb9723020dab8da1a";

    // A.3.5, test vector 4: a message that stops inside a block. The four
    // rejections below are all this one with something moved.
    pub(super) const MSG_4: &str = "000102030405060708090a0b0c0d";
    pub(super) const CT_4: &str = "f373079ed84b2709faee37358458";
    pub(super) const TAG_4: &str = "8c1cc703c81281bee3f6d9966e14948b4a175b2efbdc31e61a98b4465235c2d9";

    // A.3.6, test vector 5: both the AAD and the message end on a tail.
    pub(super) const AD_5: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20212223242526272829";
    pub(super) const MSG_5: &str = "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f3031323334353637";
    pub(super) const CT_5: &str = "57754a7d09963e7c787583a2e7b859bb24fa1e04d49fd550b2511a358e3bca252a9b1b8b30cc4a67";
    pub(super) const TAG_5: &str = "a3aca270c006094d71c20e6910b5161c0826df233d08919a566ec2c05990f734";

    // A.3.7, test vector 6: vector 4 with the key and the nonce exchanged.
    pub(super) const KEY_6: &str = "1000020000000000000000000000000000000000000000000000000000000000";
    pub(super) const NONCE_6: &str = "1001000000000000000000000000000000000000000000000000000000000000";

    // A.3.8, test vector 7: vector 4 with the last byte of the ciphertext
    // moved from 0x58 to 0x59.
    pub(super) const CT_7: &str = "f373079ed84b2709faee37358459";

    // A.3.9, test vector 8: vector 4 with the last byte of the associated data
    // moved from 0x07 to 0x08.
    pub(super) const AD_8: &str = "0001020304050608";

    // A.3.10, test vector 9: vector 4 with the last byte of the tag moved from
    // 0xd9 to 0xda.
    pub(super) const TAG_9: &str = "8c1cc703c81281bee3f6d9966e14948b4a175b2efbdc31e61a98b4465235c2da";
}

/// A key and a nonce at the widths the construction takes.
fn widths(key: &str, nonce: &str) -> ([u8; KEY_SIZE], [u8; NONCE_SIZE]) {
    let key = hex_to_bytes(key)
        .try_into()
        .expect("a published key should be thirty-two bytes");

    let nonce = hex_to_bytes(nonce)
        .try_into()
        .expect("a published nonce should be thirty-two bytes");

    (key, nonce)
}

/// A tag at the width the construction writes.
fn tag_of(tag: &str) -> [u8; TAG_SIZE] {
    hex_to_bytes(tag)
        .try_into()
        .expect("a published tag should be thirty-two bytes")
}

// ============================================================================
// encrypt
// ============================================================================

#[rstest]
#[case::vector_1("", published::MSG_1, published::CT_1, published::TAG_1)]
#[case::vector_2("", "", "", published::TAG_2)]
#[case::vector_3(published::AD_3, published::MSG_3, published::CT_3, published::TAG_3)]
#[case::vector_4(published::AD_3, published::MSG_4, published::CT_4, published::TAG_4)]
#[case::vector_5(published::AD_5, published::MSG_5, published::CT_5, published::TAG_5)]
fn test_encrypt_returns_the_published_ciphertext_and_tag(
    #[case] ad: &str,
    #[case] msg: &str,
    #[case] ct: &str,
    #[case] expected: &str,
) {
    let mut aead = Aegis256::new().expect("Infallible: this machine has aes");
    let (key, nonce) = widths(published::KEY, published::NONCE);

    let aad = hex_to_bytes(ad);
    let mut data = hex_to_bytes(msg);
    let mut tag = [0u8; TAG_SIZE];

    aead.encrypt(&key, &nonce, &aad, &mut data, &mut tag);

    assert_eq!(data, hex_to_bytes(ct), "the ciphertext");
    assert_eq!(tag.to_vec(), hex_to_bytes(expected), "the tag");
}

// ============================================================================
// decrypt
// ============================================================================

/// The four the draft says MUST come back as a verification failure: what it
/// was keyed with, the ciphertext, the associated data, and the tag.
#[rstest]
#[case::exchanged_key_and_nonce(
    published::KEY_6,
    published::NONCE_6,
    published::AD_3,
    published::CT_4,
    published::TAG_4
)]
#[case::moved_ciphertext(
    published::KEY,
    published::NONCE,
    published::AD_3,
    published::CT_7,
    published::TAG_4
)]
#[case::moved_associated_data(
    published::KEY,
    published::NONCE,
    published::AD_8,
    published::CT_4,
    published::TAG_4
)]
#[case::moved_tag(
    published::KEY,
    published::NONCE,
    published::AD_3,
    published::CT_4,
    published::TAG_9
)]
fn test_decrypt_rejects_what_the_draft_says_it_must(
    #[case] key: &str,
    #[case] nonce: &str,
    #[case] ad: &str,
    #[case] ct: &str,
    #[case] tag: &str,
) {
    let mut aead = Aegis256::new().expect("Infallible: this machine has aes");
    let (key, nonce) = widths(key, nonce);

    let aad = hex_to_bytes(ad);
    let mut data = hex_to_bytes(ct);

    let answer = aead.decrypt(&key, &nonce, &aad, &mut data, &tag_of(tag));

    assert_eq!(
        answer,
        Err(AeadCoreError::AuthenticationFailed),
        "a vector the draft says must be rejected was accepted"
    );
}

#[rstest]
#[case::vector_1("", published::CT_1, published::TAG_1, published::MSG_1)]
#[case::vector_2("", "", published::TAG_2, "")]
#[case::vector_3(published::AD_3, published::CT_3, published::TAG_3, published::MSG_3)]
#[case::vector_4(published::AD_3, published::CT_4, published::TAG_4, published::MSG_4)]
#[case::vector_5(published::AD_5, published::CT_5, published::TAG_5, published::MSG_5)]
fn test_decrypt_returns_the_published_plaintext(
    #[case] ad: &str,
    #[case] ct: &str,
    #[case] tag: &str,
    #[case] expected: &str,
) -> Result<(), AeadCoreError> {
    let mut aead = Aegis256::new().expect("Infallible: this machine has aes");
    let (key, nonce) = widths(published::KEY, published::NONCE);

    let aad = hex_to_bytes(ad);
    let mut data = hex_to_bytes(ct);

    aead.decrypt(&key, &nonce, &aad, &mut data, &tag_of(tag))?;

    assert_eq!(data, hex_to_bytes(expected), "the plaintext");

    Ok(())
}
