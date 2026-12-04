// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: GPL-3.0-only
// See LICENSE in the repository root for full license text.

use alloc::boxed::Box;
use alloc::vec::Vec;

use core::mem::size_of;

use redoubt_aead_xchachapoly1305::XChaCha20Poly1305;

#[cfg(aes_asm)]
use redoubt_aead_aegis128l::Aegis128L;
#[cfg(aes_asm)]
use redoubt_aead_aegis256::Aegis256;

use crate::aead::AeadVariant;
use crate::enums::AeadAlgorithm;
use crate::sealed::{FixedWidth, Member};
use crate::traits::AeadMember;

use crate::tests::support::accepted_widths;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn filled(width: usize) -> Vec<u8> {
    (0..width).map(|at| (at as u8) ^ 0x5a).collect()
}

// === === === === === === === === === ===
// FixedWidth::from_slice
// === === === === === === === === === ===

#[test]
fn test_from_slice_takes_sixteen_bytes_and_no_other_width() {
    let accepted = accepted_widths(&|bytes| <[u8; 16]>::from_slice(bytes).is_some());

    assert_eq!(accepted, Vec::from([16]));
}

#[test]
fn test_from_slice_takes_twenty_four_bytes_and_no_other_width() {
    let accepted = accepted_widths(&|bytes| <[u8; 24]>::from_slice(bytes).is_some());

    assert_eq!(accepted, Vec::from([24]));
}

#[test]
fn test_from_slice_takes_thirty_two_bytes_and_no_other_width() {
    let accepted = accepted_widths(&|bytes| <[u8; 32]>::from_slice(bytes).is_some());

    assert_eq!(accepted, Vec::from([32]));
}

#[test]
fn test_from_slice_borrows_the_bytes_it_was_handed() -> TestResult {
    let bytes = filled(32);

    let array = <[u8; 32]>::from_slice(&bytes).ok_or("thirty-two bytes were refused")?;

    assert!(core::ptr::eq(array.as_ptr(), bytes.as_ptr()));

    Ok(())
}

// === === === === === === === === === ===
// FixedWidth::from_mut_slice
// === === === === === === === === === ===

#[test]
fn test_from_mut_slice_takes_sixteen_bytes_and_no_other_width() {
    let accepted = accepted_widths(&|bytes| <[u8; 16]>::from_mut_slice(bytes).is_some());

    assert_eq!(accepted, Vec::from([16]));
}

#[test]
fn test_from_mut_slice_takes_twenty_four_bytes_and_no_other_width() {
    let accepted = accepted_widths(&|bytes| <[u8; 24]>::from_mut_slice(bytes).is_some());

    assert_eq!(accepted, Vec::from([24]));
}

#[test]
fn test_from_mut_slice_takes_thirty_two_bytes_and_no_other_width() {
    let accepted = accepted_widths(&|bytes| <[u8; 32]>::from_mut_slice(bytes).is_some());

    assert_eq!(accepted, Vec::from([32]));
}

#[test]
fn test_from_mut_slice_writes_through_to_the_bytes_it_was_handed() -> TestResult {
    let mut bytes = filled(32);

    {
        let array =
            <[u8; 32]>::from_mut_slice(&mut bytes).ok_or("thirty-two bytes were refused")?;

        array.fill(0xc3);
    }

    assert_eq!(bytes, Vec::from([0xc3; 32]));

    Ok(())
}

// === === === === === === === === === ===
// Member::another
// === === === === === === === === === ===

fn another_seals_as_the_one_it_came_from<A: AeadMember>(original: A) -> TestResult {
    let key = filled(size_of::<A::Key>());
    let nonce = filled(size_of::<A::Nonce>());
    let key = A::Key::from_slice(&key).ok_or("the key is not the member's width")?;
    let nonce = A::Nonce::from_slice(&nonce).ok_or("the nonce is not the member's width")?;

    let mut through_another = filled(96);
    let mut another_tag = filled(size_of::<A::Tag>());
    let mut through_original = filled(96);
    let mut original_tag = filled(size_of::<A::Tag>());
    let mut original = original;

    original.another().encrypt(
        key,
        nonce,
        b"aad",
        &mut through_another,
        A::Tag::from_mut_slice(&mut another_tag).ok_or("the tag is not the member's width")?,
    );
    original.encrypt(
        key,
        nonce,
        b"aad",
        &mut through_original,
        A::Tag::from_mut_slice(&mut original_tag).ok_or("the tag is not the member's width")?,
    );

    assert_eq!(through_another, through_original);
    assert_eq!(another_tag, original_tag);

    Ok(())
}

#[test]
fn test_another_seals_as_the_one_it_came_from_for_xchachapoly1305() -> TestResult {
    another_seals_as_the_one_it_came_from(XChaCha20Poly1305::new())
}

#[test]
#[cfg(aes_asm)]
fn test_another_seals_as_the_one_it_came_from_for_aegis128l() -> TestResult {
    another_seals_as_the_one_it_came_from(
        Aegis128L::new().expect("Infallible: this machine has aes"),
    )
}

#[test]
#[cfg(aes_asm)]
fn test_another_seals_as_the_one_it_came_from_for_aegis256() -> TestResult {
    another_seals_as_the_one_it_came_from(
        Aegis256::new().expect("Infallible: this machine has aes"),
    )
}

// === === === === === === === === === ===
// Member::into_kind
// === === === === === === === === === ===

#[test]
fn test_into_kind_is_the_xchachapoly1305_kind() {
    let kind = XChaCha20Poly1305::into_kind(AeadVariant::new(XChaCha20Poly1305::new()));

    assert_eq!(kind.algorithm(), AeadAlgorithm::XChachaPoly1305);
}

#[test]
#[cfg(aes_asm)]
fn test_into_kind_is_the_aegis128l_kind() {
    let kind = Aegis128L::into_kind(AeadVariant::new(
        Aegis128L::new().expect("Infallible: this machine has aes"),
    ));

    assert_eq!(kind.algorithm(), AeadAlgorithm::Aegis128L);
}

#[test]
#[cfg(aes_asm)]
fn test_into_kind_is_the_aegis256_kind() {
    let kind = Aegis256::into_kind(AeadVariant::new(
        Aegis256::new().expect("Infallible: this machine has aes"),
    ));

    assert_eq!(kind.algorithm(), AeadAlgorithm::Aegis256);
}

// === === === === === === === === === ===
// AeadMember::ALGORITHM
// === === === === === === === === === ===

#[test]
fn test_each_member_names_its_own_algorithm() {
    assert_eq!(XChaCha20Poly1305::ALGORITHM, AeadAlgorithm::XChachaPoly1305);
    assert_eq!(
        <redoubt_aead_aegis128l::Aegis128L as AeadMember>::ALGORITHM,
        AeadAlgorithm::Aegis128L
    );
    assert_eq!(
        <redoubt_aead_aegis256::Aegis256 as AeadMember>::ALGORITHM,
        AeadAlgorithm::Aegis256
    );
}
