// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: GPL-3.0-only
// See LICENSE in the repository root for full license text.

//! What varies between the classes is the key. A decryption is timed where every input is
//! accepted and where every one is refused, never an accepted against a refused: whether the tag
//! matches is the answer the caller is handed.

use core::cell::RefCell;
use core::hint::black_box;

use redoubt_aead_core::consts::chacha::{KEY_SIZE, XNONCE_SIZE};
use redoubt_aead_core::consts::poly1305::TAG_SIZE;
use redoubt_aead_core::{AeadDecrypt, AeadEncrypt};
use redoubt_metron::{Class, THRESHOLD, Verdict, assess, assess_until_non_constant};
use redoubt_test_utils::random_bytes;

use crate::xchachapoly1305::XChaCha20Poly1305;

const MESSAGE: usize = 200;
const NONCE: [u8; XNONCE_SIZE] = [0xa5; XNONCE_SIZE];
const AAD: &[u8] = b"aad";
const MEASUREMENTS: usize = 1_000_000;
const CAP: usize = 10_000_000;

/// A message sealed under a key, with the `Default` an array this long does not have.
struct Sealed {
    key: [u8; KEY_SIZE],
    data: [u8; MESSAGE],
    tag: [u8; TAG_SIZE],
}

impl Default for Sealed {
    fn default() -> Self {
        Self {
            key: [0; KEY_SIZE],
            data: [0; MESSAGE],
            tag: [0; TAG_SIZE],
        }
    }
}

fn key_of(class: Class) -> [u8; KEY_SIZE] {
    let mut key = [0x5a; KEY_SIZE];

    if class == Class::Random {
        key.copy_from_slice(&random_bytes(KEY_SIZE));
    }

    key
}

fn prepare_key(class: Class, key: &mut [u8; KEY_SIZE]) {
    *key = key_of(class);
}

/// Sealed under the class's own key, so that every decryption accepts.
fn prepare_sealed(class: Class, sealed: &mut RefCell<Sealed>) {
    let sealed = sealed.get_mut();

    sealed.key = key_of(class);
    sealed.data = [0x3c; MESSAGE];

    XChaCha20Poly1305::new().encrypt(&sealed.key, &NONCE, AAD, &mut sealed.data, &mut sealed.tag);
}

/// Sealed, and then the tag changed, so that every decryption refuses.
fn prepare_forged(class: Class, sealed: &mut RefCell<Sealed>) {
    prepare_sealed(class, sealed);

    if let Some(byte) = sealed.get_mut().tag.first_mut() {
        *byte ^= 1;
    }
}

fn it_starts_with_a_set_bit(key: &[u8; KEY_SIZE]) -> bool {
    key.first().is_some_and(|byte| black_box(*byte) & 1 == 1)
}

#[inline(never)]
fn encrypt_once(
    cipher: &mut XChaCha20Poly1305,
    key: &[u8; KEY_SIZE],
    data: &mut [u8; MESSAGE],
    tag: &mut [u8; TAG_SIZE],
) {
    cipher.encrypt(key, &NONCE, AAD, data, tag);
}

#[inline(never)]
fn encrypt_again_on_a_set_bit(
    cipher: &mut XChaCha20Poly1305,
    key: &[u8; KEY_SIZE],
    data: &mut [u8; MESSAGE],
    tag: &mut [u8; TAG_SIZE],
) {
    encrypt_once(cipher, key, data, tag);

    if it_starts_with_a_set_bit(key) {
        encrypt_once(cipher, key, data, tag);
    }
}

#[inline(never)]
fn decrypt_once(cipher: &mut XChaCha20Poly1305, sealed: &mut Sealed) -> bool {
    cipher
        .decrypt(&sealed.key, &NONCE, AAD, &mut sealed.data, &sealed.tag)
        .is_ok()
}

#[inline(never)]
fn decrypt_again_on_a_set_bit(cipher: &mut XChaCha20Poly1305, sealed: &mut Sealed) -> bool {
    let accepted = decrypt_once(cipher, sealed);

    if it_starts_with_a_set_bit(&sealed.key) {
        return decrypt_once(cipher, sealed);
    }

    accepted
}

// ============================================================================
// encrypt
// ============================================================================

#[test]
#[ignore = "Reads the machine's cycles: run alone, in release, with --run-ignored only."]
fn test_encrypt_run_again_on_a_set_bit_is_found_non_constant() {
    let mut cipher = XChaCha20Poly1305::new();
    let mut data = [0x3c_u8; MESSAGE];
    let mut tag = [0_u8; TAG_SIZE];

    let verdict = assess_until_non_constant(CAP, &mut prepare_key, &mut |key| {
        encrypt_again_on_a_set_bit(&mut cipher, black_box(key), &mut data, &mut tag);
        black_box((&data, &tag));
    });

    assert!(
        matches!(verdict, Verdict::NonConstant { t, measurements } if t > THRESHOLD && measurements <= CAP),
        "{verdict:?}"
    );
}

#[test]
#[ignore = "Reads the machine's cycles: run alone, in release, with --run-ignored only."]
fn test_encrypt_is_found_constant() {
    let mut cipher = XChaCha20Poly1305::new();
    let mut data = [0x3c_u8; MESSAGE];
    let mut tag = [0_u8; TAG_SIZE];

    let verdict = assess(MEASUREMENTS, &mut prepare_key, &mut |key| {
        encrypt_once(&mut cipher, black_box(key), &mut data, &mut tag);
        black_box((&data, &tag));
    });

    assert!(
        matches!(verdict, Verdict::Constant { t, measurements } if t <= THRESHOLD && measurements == MEASUREMENTS),
        "{verdict:?}"
    );
}

// ============================================================================
// decrypt
// ============================================================================

#[test]
#[ignore = "Reads the machine's cycles: run alone, in release, with --run-ignored only."]
fn test_decrypt_run_again_on_a_set_bit_is_found_non_constant() {
    let mut cipher = XChaCha20Poly1305::new();

    let verdict = assess_until_non_constant(CAP, &mut prepare_sealed, &mut |sealed| {
        black_box(decrypt_again_on_a_set_bit(
            &mut cipher,
            &mut black_box(sealed).borrow_mut(),
        ));
    });

    assert!(
        matches!(verdict, Verdict::NonConstant { t, measurements } if t > THRESHOLD && measurements <= CAP),
        "{verdict:?}"
    );
}

#[test]
#[ignore = "Reads the machine's cycles: run alone, in release, with --run-ignored only."]
fn test_decrypt_is_found_constant_when_every_tag_matches() {
    let mut cipher = XChaCha20Poly1305::new();

    let verdict = assess(MEASUREMENTS, &mut prepare_sealed, &mut |sealed| {
        black_box(decrypt_once(
            &mut cipher,
            &mut black_box(sealed).borrow_mut(),
        ));
    });

    assert!(
        matches!(verdict, Verdict::Constant { t, measurements } if t <= THRESHOLD && measurements == MEASUREMENTS),
        "{verdict:?}"
    );
}

#[test]
#[ignore = "Reads the machine's cycles: run alone, in release, with --run-ignored only."]
fn test_decrypt_is_found_constant_when_no_tag_matches() {
    let mut cipher = XChaCha20Poly1305::new();

    let verdict = assess(MEASUREMENTS, &mut prepare_forged, &mut |sealed| {
        black_box(decrypt_once(
            &mut cipher,
            &mut black_box(sealed).borrow_mut(),
        ));
    });

    assert!(
        matches!(verdict, Verdict::Constant { t, measurements } if t <= THRESHOLD && measurements == MEASUREMENTS),
        "{verdict:?}"
    );
}
