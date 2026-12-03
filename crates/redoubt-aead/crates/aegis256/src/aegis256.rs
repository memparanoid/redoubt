// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: GPL-3.0-only
// See LICENSE in the repository root for full license text.

//! The seam between the traits and the two routines.

use redoubt_aead_core::consts::aegis256::{KEY_SIZE, NONCE_SIZE, TAG_SIZE};
use redoubt_aead_core::{AeadCoreError, AeadDecrypt, AeadEncrypt, AeadSizes, declassify};
use redoubt_eq::constant_time_eq;
use redoubt_zero::FastZeroizable;

use crate::asm;

/// AEGIS-256: one key, one nonce, one message.
///
/// It holds nothing: the state lives in the vector registers for the length of
/// a call, and the key arrives at each call and leaves with it.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Aegis256;

impl Aegis256 {
    /// One.
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl AeadSizes for Aegis256 {
    type Key = [u8; KEY_SIZE];
    type Nonce = [u8; NONCE_SIZE];
    type Tag = [u8; TAG_SIZE];
}

impl AeadEncrypt for Aegis256 {
    fn encrypt(
        &mut self,
        key: &Self::Key,
        nonce: &Self::Nonce,
        aad: &[u8],
        data: &mut [u8],
        tag: &mut Self::Tag,
    ) {
        asm::encrypt(key, nonce, aad, data, tag);
    }
}

impl AeadDecrypt for Aegis256 {
    /// # Errors
    ///
    /// [`AeadCoreError::AuthenticationFailed`] where the tag is not the one
    /// that sealed this ciphertext, and `data` is emptied before it is
    /// returned: AEGIS is one pass, so the plaintext is in the caller's buffer
    /// before there is a tag to compare.
    fn decrypt(
        &mut self,
        key: &Self::Key,
        nonce: &Self::Nonce,
        aad: &[u8],
        data: &mut [u8],
        tag: &Self::Tag,
    ) -> Result<(), AeadCoreError> {
        let mut expected = [0u8; TAG_SIZE];

        asm::decrypt(key, nonce, aad, data, &mut expected);

        let same = declassify(constant_time_eq(&expected, tag));

        expected.fast_zeroize();

        if !same {
            data.fast_zeroize();

            return Err(AeadCoreError::AuthenticationFailed);
        }

        Ok(())
    }
}
