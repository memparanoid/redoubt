// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: GPL-3.0-only
// See LICENSE in the repository root for full license text.

use redoubt_aead_core::{AeadDecrypt, AeadEncrypt};

use crate::enums::AeadAlgorithm;
use crate::sealed::Member;

/// A cipher an [`AeadVariant`] runs: one of the ones this crate knows, and no
/// other.
///
/// [`AeadVariant`]: crate::AeadVariant
pub trait AeadMember: AeadEncrypt + AeadDecrypt + Member {
    /// Which cipher it is.
    const ALGORITHM: AeadAlgorithm;
}
