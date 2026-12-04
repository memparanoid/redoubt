// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: GPL-3.0-only
// See LICENSE in the repository root for full license text.

use redoubt_aead_core::AeadSizes;
use redoubt_rand::EntropyError;

use crate::aead::{AeadKind, AeadVariant};
use crate::traits::AeadMember;

/// An array taken from a slice of exactly its width, borrowed and not copied.
pub trait FixedWidth: AsRef<[u8]> {
    fn from_slice(slice: &[u8]) -> Option<&Self>;

    fn from_mut_slice(slice: &mut [u8]) -> Option<&mut Self>;
}

pub trait Member: AeadSizes<Key: FixedWidth, Nonce: FixedWidth, Tag: FixedWidth> + Sized {
    /// The counter this member's nonces come from.
    type Nonces;

    fn nonces() -> Self::Nonces;

    fn generate_nonce(nonces: &mut Self::Nonces) -> Result<Self::Nonce, EntropyError>;

    /// One more of this member, for a caller that holds it only shared.
    fn another(&self) -> Self;

    fn into_kind(variant: AeadVariant<Self>) -> AeadKind
    where
        Self: AeadMember;
}
