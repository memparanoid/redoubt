// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: GPL-3.0-only
// See LICENSE in the repository root for full license text.

use alloc::boxed::Box;

use core::mem::size_of;

use redoubt_aead_core::AeadCoreError;
use redoubt_aead_xchachapoly1305::XChaCha20Poly1305;
use redoubt_rand::EntropyError;

#[cfg(aes_asm)]
use redoubt_aead_aegis128l::Aegis128L;
#[cfg(aes_asm)]
use redoubt_aead_aegis256::Aegis256;

use crate::aead::AeadVariant;
use crate::enums::AeadAlgorithm;
use crate::errors::AeadError;
use crate::sealed::FixedWidth;
use crate::traits::AeadMember;

use super::{counter_of, filled, refusing};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// The bytes a key, a nonce or a tag of `W` is made from.
fn bytes_of<W>() -> alloc::vec::Vec<u8> {
    filled(size_of::<W>())
}

// === === === === === === === === === ===
// new
// === === === === === === === === === ===

fn new_takes_its_nonces_from_the_system<A: AeadMember>(aead: A) -> TestResult {
    let mut variant = AeadVariant::new(aead);

    let nonce = variant.generate_nonce()?;

    assert_eq!(nonce.as_ref().len(), size_of::<A::Nonce>());

    Ok(())
}

#[test]
fn test_new_takes_its_nonces_from_the_system_for_xchachapoly1305() -> TestResult {
    new_takes_its_nonces_from_the_system(XChaCha20Poly1305::new())
}

#[test]
#[cfg(aes_asm)]
fn test_new_takes_its_nonces_from_the_system_for_aegis128l() -> TestResult {
    new_takes_its_nonces_from_the_system(
        Aegis128L::new().expect("Infallible: this machine has aes"),
    )
}

#[test]
#[cfg(aes_asm)]
fn test_new_takes_its_nonces_from_the_system_for_aegis256() -> TestResult {
    new_takes_its_nonces_from_the_system(Aegis256::new().expect("Infallible: this machine has aes"))
}

// === === === === === === === === === ===
// new_with
// === === === === === === === === === ===

#[test]
fn test_new_with_takes_the_nonces_it_was_handed() {
    let mut variant = AeadVariant::new_with(XChaCha20Poly1305::new(), refusing());

    let result = variant.generate_nonce();

    assert!(
        matches!(result, Err(AeadError::NonceEntropy(EntropyError::Injected))),
        "the nonces handed in were not the ones asked: {result:?}"
    );
}

// === === === === === === === === === ===
// generate_nonce
// === === === === === === === === === ===

fn generate_nonce_propagates_the_entropy_error<A: AeadMember>(aead: A, nonces: A::Nonces) {
    let mut variant = AeadVariant::new_with(aead, nonces);

    let result = variant.generate_nonce();

    assert!(
        matches!(result, Err(AeadError::NonceEntropy(EntropyError::Injected))),
        "a refused nonce came back as {:?}",
        result.map(|nonce| nonce.as_ref().len())
    );
}

fn generate_nonce_answers_the_next_counter_each_time<A: AeadMember>(aead: A) -> TestResult {
    let mut variant = AeadVariant::new(aead);

    let first = counter_of(variant.generate_nonce()?.as_ref());
    let second = counter_of(variant.generate_nonce()?.as_ref());

    assert_eq!(second, first.wrapping_add(1));

    Ok(())
}

#[test]
fn test_generate_nonce_propagates_the_entropy_error_for_xchachapoly1305() {
    generate_nonce_propagates_the_entropy_error(XChaCha20Poly1305::new(), refusing());
}

#[test]
#[cfg(aes_asm)]
fn test_generate_nonce_propagates_the_entropy_error_for_aegis128l() {
    generate_nonce_propagates_the_entropy_error(
        Aegis128L::new().expect("Infallible: this machine has aes"),
        refusing(),
    );
}

#[test]
#[cfg(aes_asm)]
fn test_generate_nonce_propagates_the_entropy_error_for_aegis256() {
    generate_nonce_propagates_the_entropy_error(
        Aegis256::new().expect("Infallible: this machine has aes"),
        refusing(),
    );
}

#[test]
fn test_generate_nonce_answers_the_next_counter_each_time_for_xchachapoly1305() -> TestResult {
    generate_nonce_answers_the_next_counter_each_time(XChaCha20Poly1305::new())
}

#[test]
#[cfg(aes_asm)]
fn test_generate_nonce_answers_the_next_counter_each_time_for_aegis128l() -> TestResult {
    generate_nonce_answers_the_next_counter_each_time(
        Aegis128L::new().expect("Infallible: this machine has aes"),
    )
}

#[test]
#[cfg(aes_asm)]
fn test_generate_nonce_answers_the_next_counter_each_time_for_aegis256() -> TestResult {
    generate_nonce_answers_the_next_counter_each_time(
        Aegis256::new().expect("Infallible: this machine has aes"),
    )
}

// === === === === === === === === === ===
// encrypt_with
// === === === === === === === === === ===

fn encrypt_with_seals_as_the_member_does<A: AeadMember>(aead: A, direct: A) -> TestResult {
    let key_bytes = bytes_of::<A::Key>();
    let nonce_bytes = bytes_of::<A::Nonce>();
    let key = A::Key::from_slice(&key_bytes).ok_or("the key is not the member's width")?;
    let nonce = A::Nonce::from_slice(&nonce_bytes).ok_or("the nonce is not the member's width")?;

    let mut through = filled(96);
    let mut through_tag = bytes_of::<A::Tag>();
    let mut variant = AeadVariant::new(aead);

    variant.encrypt_with(
        key,
        nonce,
        b"aad",
        &mut through,
        A::Tag::from_mut_slice(&mut through_tag).ok_or("the tag is not the member's width")?,
    );

    let mut direct_data = filled(96);
    let mut direct_tag = bytes_of::<A::Tag>();
    let mut direct = direct;

    direct.encrypt(
        key,
        nonce,
        b"aad",
        &mut direct_data,
        A::Tag::from_mut_slice(&mut direct_tag).ok_or("the tag is not the member's width")?,
    );

    assert_eq!(through, direct_data);
    assert_eq!(through_tag, direct_tag);

    Ok(())
}

#[test]
fn test_encrypt_with_seals_as_the_member_does_for_xchachapoly1305() -> TestResult {
    encrypt_with_seals_as_the_member_does(XChaCha20Poly1305::new(), XChaCha20Poly1305::new())
}

#[test]
#[cfg(aes_asm)]
fn test_encrypt_with_seals_as_the_member_does_for_aegis128l() -> TestResult {
    encrypt_with_seals_as_the_member_does(
        Aegis128L::new().expect("Infallible: this machine has aes"),
        Aegis128L::new().expect("Infallible: this machine has aes"),
    )
}

#[test]
#[cfg(aes_asm)]
fn test_encrypt_with_seals_as_the_member_does_for_aegis256() -> TestResult {
    encrypt_with_seals_as_the_member_does(
        Aegis256::new().expect("Infallible: this machine has aes"),
        Aegis256::new().expect("Infallible: this machine has aes"),
    )
}

// === === === === === === === === === ===
// algorithm
// === === === === === === === === === ===

#[test]
fn test_algorithm_names_xchachapoly1305() {
    let variant = AeadVariant::new(XChaCha20Poly1305::new());

    assert_eq!(variant.algorithm(), AeadAlgorithm::XChachaPoly1305);
}

#[test]
#[cfg(aes_asm)]
fn test_algorithm_names_aegis128l() {
    let variant = AeadVariant::new(Aegis128L::new().expect("Infallible: this machine has aes"));

    assert_eq!(variant.algorithm(), AeadAlgorithm::Aegis128L);
}

#[test]
#[cfg(aes_asm)]
fn test_algorithm_names_aegis256() {
    let variant = AeadVariant::new(Aegis256::new().expect("Infallible: this machine has aes"));

    assert_eq!(variant.algorithm(), AeadAlgorithm::Aegis256);
}

// === === === === === === === === === ===
// encrypt
// === === === === === === === === === ===

fn encrypt_propagates_the_entropy_error_and_seals_nothing<A: AeadMember>(
    aead: A,
    nonces: A::Nonces,
) -> TestResult {
    let key_bytes = bytes_of::<A::Key>();
    let key = A::Key::from_slice(&key_bytes).ok_or("the key is not the member's width")?;
    let mut data = filled(96);
    let mut tag_bytes = alloc::vec![0_u8; size_of::<A::Tag>()];
    let mut variant = AeadVariant::new_with(aead, nonces);

    let result = variant.encrypt(
        key,
        b"aad",
        &mut data,
        A::Tag::from_mut_slice(&mut tag_bytes).ok_or("the tag is not the member's width")?,
    );

    assert!(
        matches!(result, Err(AeadError::NonceEntropy(EntropyError::Injected))),
        "a refused nonce came back as {:?}",
        result.map(|nonce| nonce.as_ref().len())
    );
    assert_eq!(data, filled(96));
    assert!(tag_bytes.iter().all(|byte| *byte == 0));

    Ok(())
}

fn encrypt_hands_back_the_nonce_decrypt_opens_with<A: AeadMember>(aead: A) -> TestResult {
    let key_bytes = bytes_of::<A::Key>();
    let key = A::Key::from_slice(&key_bytes).ok_or("the key is not the member's width")?;
    let mut data = filled(96);
    let mut tag_bytes = alloc::vec![0_u8; size_of::<A::Tag>()];
    let mut variant = AeadVariant::new(aead);

    let nonce = variant.encrypt(
        key,
        b"aad",
        &mut data,
        A::Tag::from_mut_slice(&mut tag_bytes).ok_or("the tag is not the member's width")?,
    )?;

    assert_ne!(data, filled(96));

    variant.decrypt(
        key,
        &nonce,
        b"aad",
        &mut data,
        A::Tag::from_slice(&tag_bytes).ok_or("the tag is not the member's width")?,
    )?;

    assert_eq!(data, filled(96));

    Ok(())
}

#[test]
fn test_encrypt_propagates_the_entropy_error_and_seals_nothing_for_xchachapoly1305() -> TestResult {
    encrypt_propagates_the_entropy_error_and_seals_nothing(XChaCha20Poly1305::new(), refusing())
}

#[test]
#[cfg(aes_asm)]
fn test_encrypt_propagates_the_entropy_error_and_seals_nothing_for_aegis128l() -> TestResult {
    encrypt_propagates_the_entropy_error_and_seals_nothing(
        Aegis128L::new().expect("Infallible: this machine has aes"),
        refusing(),
    )
}

#[test]
#[cfg(aes_asm)]
fn test_encrypt_propagates_the_entropy_error_and_seals_nothing_for_aegis256() -> TestResult {
    encrypt_propagates_the_entropy_error_and_seals_nothing(
        Aegis256::new().expect("Infallible: this machine has aes"),
        refusing(),
    )
}

#[test]
fn test_encrypt_hands_back_the_nonce_decrypt_opens_with_for_xchachapoly1305() -> TestResult {
    encrypt_hands_back_the_nonce_decrypt_opens_with(XChaCha20Poly1305::new())
}

#[test]
#[cfg(aes_asm)]
fn test_encrypt_hands_back_the_nonce_decrypt_opens_with_for_aegis128l() -> TestResult {
    encrypt_hands_back_the_nonce_decrypt_opens_with(
        Aegis128L::new().expect("Infallible: this machine has aes"),
    )
}

#[test]
#[cfg(aes_asm)]
fn test_encrypt_hands_back_the_nonce_decrypt_opens_with_for_aegis256() -> TestResult {
    encrypt_hands_back_the_nonce_decrypt_opens_with(
        Aegis256::new().expect("Infallible: this machine has aes"),
    )
}

// === === === === === === === === === ===
// decrypt
// === === === === === === === === === ===

fn decrypt_propagates_a_tag_that_sealed_nothing_and_empties_data<A: AeadMember>(
    aead: A,
) -> TestResult {
    let key_bytes = bytes_of::<A::Key>();
    let nonce_bytes = bytes_of::<A::Nonce>();
    let tag_bytes = bytes_of::<A::Tag>();
    let key = A::Key::from_slice(&key_bytes).ok_or("the key is not the member's width")?;
    let nonce = A::Nonce::from_slice(&nonce_bytes).ok_or("the nonce is not the member's width")?;
    let tag = A::Tag::from_slice(&tag_bytes).ok_or("the tag is not the member's width")?;
    let mut data = filled(96);
    let mut variant = AeadVariant::new(aead);

    let result = variant.decrypt(key, nonce, b"aad", &mut data, tag);

    assert_eq!(result, Err(AeadCoreError::AuthenticationFailed));
    assert!(data.iter().all(|byte| *byte == 0));

    Ok(())
}

#[test]
fn test_decrypt_propagates_a_tag_that_sealed_nothing_and_empties_data_for_xchachapoly1305()
-> TestResult {
    decrypt_propagates_a_tag_that_sealed_nothing_and_empties_data(XChaCha20Poly1305::new())
}

#[test]
#[cfg(aes_asm)]
fn test_decrypt_propagates_a_tag_that_sealed_nothing_and_empties_data_for_aegis128l() -> TestResult
{
    decrypt_propagates_a_tag_that_sealed_nothing_and_empties_data(
        Aegis128L::new().expect("Infallible: this machine has aes"),
    )
}

#[test]
#[cfg(aes_asm)]
fn test_decrypt_propagates_a_tag_that_sealed_nothing_and_empties_data_for_aegis256() -> TestResult {
    decrypt_propagates_a_tag_that_sealed_nothing_and_empties_data(
        Aegis256::new().expect("Infallible: this machine has aes"),
    )
}
