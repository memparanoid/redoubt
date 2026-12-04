// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: GPL-3.0-only
// See LICENSE in the repository root for full license text.

use redoubt_aead_aegis128l::Aegis128L;
use redoubt_aead_aegis256::Aegis256;
use redoubt_aead_core::consts::{aegis128l, aegis256, chacha};
use redoubt_aead_xchachapoly1305::XChaCha20Poly1305;
use redoubt_rand::{EntropyError, NonceGenerator, NonceSessionGenerator, SystemEntropySource};

use crate::aead::{AeadKind, AeadVariant};
use crate::enums::AeadAlgorithm;
use crate::sealed::{FixedWidth, Member};
use crate::traits::AeadMember;

impl<const N: usize> FixedWidth for [u8; N] {
    fn from_slice(slice: &[u8]) -> Option<&Self> {
        <&Self>::try_from(slice).ok()
    }

    fn from_mut_slice(slice: &mut [u8]) -> Option<&mut Self> {
        <&mut Self>::try_from(slice).ok()
    }
}

impl Member for XChaCha20Poly1305 {
    type Nonces = NonceSessionGenerator<SystemEntropySource, { chacha::XNONCE_SIZE }>;

    fn nonces() -> Self::Nonces {
        NonceSessionGenerator::new(SystemEntropySource {})
    }

    fn generate_nonce(nonces: &mut Self::Nonces) -> Result<Self::Nonce, EntropyError> {
        nonces.generate_nonce()
    }

    fn another(&self) -> Self {
        Self::new()
    }

    fn into_kind(variant: AeadVariant<Self>) -> AeadKind {
        AeadKind::XChachaPoly1305(variant)
    }
}

impl AeadMember for XChaCha20Poly1305 {
    const ALGORITHM: AeadAlgorithm = AeadAlgorithm::XChachaPoly1305;
}

impl Member for Aegis128L {
    type Nonces = NonceSessionGenerator<SystemEntropySource, { aegis128l::NONCE_SIZE }>;

    fn nonces() -> Self::Nonces {
        NonceSessionGenerator::new(SystemEntropySource {})
    }

    fn generate_nonce(nonces: &mut Self::Nonces) -> Result<Self::Nonce, EntropyError> {
        nonces.generate_nonce()
    }

    fn another(&self) -> Self {
        *self
    }

    fn into_kind(variant: AeadVariant<Self>) -> AeadKind {
        AeadKind::Aegis128L(variant)
    }
}

impl AeadMember for Aegis128L {
    const ALGORITHM: AeadAlgorithm = AeadAlgorithm::Aegis128L;
}

impl Member for Aegis256 {
    type Nonces = NonceSessionGenerator<SystemEntropySource, { aegis256::NONCE_SIZE }>;

    fn nonces() -> Self::Nonces {
        NonceSessionGenerator::new(SystemEntropySource {})
    }

    fn generate_nonce(nonces: &mut Self::Nonces) -> Result<Self::Nonce, EntropyError> {
        nonces.generate_nonce()
    }

    fn another(&self) -> Self {
        *self
    }

    fn into_kind(variant: AeadVariant<Self>) -> AeadKind {
        AeadKind::Aegis256(variant)
    }
}

impl AeadMember for Aegis256 {
    const ALGORITHM: AeadAlgorithm = AeadAlgorithm::Aegis256;
}
