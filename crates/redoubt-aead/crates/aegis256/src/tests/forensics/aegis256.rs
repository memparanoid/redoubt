// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: GPL-3.0-only
// See LICENSE in the repository root for full license text.

//! The key is the caller's, read shared, so every test empties its own after
//! the capture.
//!
//! What the Rust holds of its own is the tag `decrypt` computes before
//! comparing it. On a refusal that is the valid tag of a message somebody
//! sent without one, which is what a forgery needs, so it is watched there.

use std::boxed::Box;
use std::vec;
use std::vec::Vec;

use redoubt_aead_core::consts::aegis256::{KEY_SIZE, TAG_SIZE};
use redoubt_aead_core::{AeadCoreError, AeadDecrypt, AeadEncrypt};
use redoubt_forensics::{AnyError, Forensics, Watching, capture, forensics, is_found};
use redoubt_zero::FastZeroizable;

use crate::aegis256::Aegis256;

use crate::tests::forensics::support::needles::{
    AAD, CIPHERTEXT, KEY, NONCE, PLAINTEXT, SEALED_TAG, WRONG,
};
use crate::tests::forensics::support::{backwards, giving};

/// The key in a box, so no stack slot is left holding it.
fn a_key() -> Box<[u8; KEY_SIZE]> {
    let mut key = Box::new([0_u8; KEY_SIZE]);

    giving(&mut *key, &KEY);

    key
}

/// A buffer holding `what`, for an operation to work on where it lies.
fn holding(what: &[u8]) -> Vec<u8> {
    let mut data = vec![0_u8; what.len()];

    giving(&mut data, what);

    data
}

// ============================================================================
// Aegis256::new
// ============================================================================

#[test]
#[ignore = "Reads no secret: it holds nothing."]
fn test_making_one_leaves_nothing() {
    // Intentionally empty.
}

// ============================================================================
// Aegis256::encrypt
// ============================================================================

#[redoubt_forensics::test]
fn test_what_encrypting_wrote_is_found_while_the_buffer_holds_it() -> Result<(), AnyError> {
    let mut watch = Forensics::watching(&backwards(&CIPHERTEXT))?;

    let mut key = a_key();

    forensics!({
        let mut aead = Aegis256::new().expect("Infallible: this machine has aes");
        let mut tag = [0_u8; TAG_SIZE];

        // Leaked and not a local: a local is dropped at the end of the block,
        // and its drop empties or frees what the operation wrote before the
        // photograph.
        let data = holding(&PLAINTEXT).leak();

        capture(|| aead.encrypt(&key, &NONCE, AAD, data, &mut tag));

        key.fast_zeroize();
    });

    is_found(
        &watch.snapshot()?,
        "a message encrypted where it lies, and kept",
    );

    Ok(())
}

#[redoubt_forensics::test]
fn test_the_tag_encrypting_wrote_is_found_while_the_caller_holds_it() -> Result<(), AnyError> {
    let mut watch = Forensics::watching(&backwards(&SEALED_TAG))?;

    let mut key = a_key();
    let mut data = holding(&PLAINTEXT);

    forensics!({
        let mut aead = Aegis256::new().expect("Infallible: this machine has aes");

        // Leaked and not a local: any call after the capture may write over a
        // slot of the stack, and then the sweep genuinely does not find what
        // the operation wrote there.
        let tag = Box::leak(Box::new([0_u8; TAG_SIZE]));

        capture(|| aead.encrypt(&key, &NONCE, AAD, &mut data, tag));

        key.fast_zeroize();
    });

    is_found(
        &watch.snapshot()?,
        "the tag a message was sealed with, and kept",
    );

    Ok(())
}

#[redoubt_forensics::test]
fn test_encrypting_leaves_nothing() -> Result<(), AnyError> {
    let mut watching = Watching::start(&[
        ("key", &backwards(&KEY)),
        ("plaintext", &backwards(&PLAINTEXT)),
    ])?;

    let mut key = a_key();
    let mut data = holding(&PLAINTEXT);

    forensics!({
        let mut aead = Aegis256::new().expect("Infallible: this machine has aes");
        let mut tag = [0_u8; TAG_SIZE];

        capture(|| aead.encrypt(&key, &NONCE, AAD, &mut data, &mut tag));

        // CORRECTNESS: after the capture. A call made before it writes over the
        // stack and the registers the operation left, and then the absence
        // below is about that call and not about the operation.
        key.fast_zeroize();
    });

    watching.none_left("encrypting")?;

    Ok(())
}

// ============================================================================
// Aegis256::decrypt
// ============================================================================

#[redoubt_forensics::test]
fn test_what_decrypting_wrote_is_found_while_the_buffer_holds_it() -> Result<(), AnyError> {
    let mut watch = Forensics::watching(&backwards(&PLAINTEXT))?;

    let mut key = a_key();

    forensics!({
        let mut aead = Aegis256::new().expect("Infallible: this machine has aes");

        // Leaked and not a local: a local is dropped at the end of the block,
        // and its drop empties or frees what the operation wrote before the
        // photograph.
        let data = holding(&CIPHERTEXT).leak();

        capture(|| aead.decrypt(&key, &NONCE, AAD, data, &SEALED_TAG))?;

        key.fast_zeroize();
    });

    is_found(
        &watch.snapshot()?,
        "a message decrypted where it lies, and kept",
    );

    Ok(())
}

#[redoubt_forensics::test]
fn test_decrypting_leaves_nothing() -> Result<(), AnyError> {
    let mut watching = Watching::start(&[
        ("key", &backwards(&KEY)),
        ("plaintext", &backwards(&PLAINTEXT)),
        ("tag", &backwards(&SEALED_TAG)),
    ])?;

    let mut key = a_key();
    let mut data = holding(&CIPHERTEXT);
    let mut given = [0_u8; TAG_SIZE];

    giving(&mut given, &SEALED_TAG);

    forensics!({
        let mut aead = Aegis256::new().expect("Infallible: this machine has aes");

        capture(|| aead.decrypt(&key, &NONCE, AAD, &mut data, &given))?;

        // CORRECTNESS: after the capture. A call made before it writes over the
        // stack and the registers the operation left, and then the absence
        // below is about that call and not about the operation.
        //
        // The plaintext, the key and the tag handed in are the caller's.
        data.fast_zeroize();
        key.fast_zeroize();
        given.fast_zeroize();
    });

    watching.none_left("decrypting")?;

    Ok(())
}

#[redoubt_forensics::test]
fn test_decrypting_under_a_wrong_tag_leaves_nothing() -> Result<(), AnyError> {
    let mut watching = Watching::start(&[
        ("key", &backwards(&KEY)),
        ("plaintext", &backwards(&PLAINTEXT)),
        ("tag", &backwards(&SEALED_TAG)),
    ])?;

    let mut key = a_key();
    let mut data = holding(&CIPHERTEXT);

    forensics!({
        let mut aead = Aegis256::new().expect("Infallible: this machine has aes");

        let refused = capture(|| aead.decrypt(&key, &NONCE, AAD, &mut data, &WRONG));

        assert_eq!(refused, Err(AeadCoreError::AuthenticationFailed));

        // CORRECTNESS: after the capture. A call made before it writes over the
        // stack and the registers the operation left, and then the absence
        // below is about that call and not about the operation.
        //
        // The buffer is not emptied here: that is the refusal's to do, and
        // emptying it here would keep this absence green without it.
        key.fast_zeroize();
    });

    watching.none_left("decrypting under a wrong tag")?;

    Ok(())
}
