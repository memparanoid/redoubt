// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: GPL-3.0-only
// See LICENSE in the repository root for full license text.

use core::marker::PhantomData;

use crate::codec_buffer::RedoubtCodecBuffer;
use crate::error::{DecodeError, EncodeError, OverflowError};
use crate::traits::{BytesRequired, Decode, Encode};

// ============================================================================
// ()
// ============================================================================

#[test]
fn test_unit_encode_bytes_required_returns_nothing() -> Result<(), OverflowError> {
    assert_eq!(().encode_bytes_required()?, 0);

    Ok(())
}

#[test]
fn test_unit_encode_into_writes_nothing() -> Result<(), EncodeError> {
    let mut buf = RedoubtCodecBuffer::with_capacity(0);

    ().encode_into(&mut buf)?;

    assert!(buf.is_empty());

    Ok(())
}

#[test]
fn test_unit_decode_from_takes_nothing() -> Result<(), DecodeError> {
    let mut bytes = [1_u8, 2, 3];
    let mut buf = bytes.as_mut_slice();

    ().decode_from(&mut buf)?;

    assert_eq!(buf, [1, 2, 3]);

    Ok(())
}

// ============================================================================
// PhantomData
// ============================================================================

#[test]
fn test_phantom_data_encode_bytes_required_returns_nothing() -> Result<(), OverflowError> {
    assert_eq!(PhantomData::<[u8; 32]>.encode_bytes_required()?, 0);

    Ok(())
}

#[test]
fn test_phantom_data_encode_into_writes_nothing() -> Result<(), EncodeError> {
    let mut buf = RedoubtCodecBuffer::with_capacity(0);

    PhantomData::<[u8; 32]>.encode_into(&mut buf)?;

    assert!(buf.is_empty());

    Ok(())
}

#[test]
fn test_phantom_data_decode_from_takes_nothing() -> Result<(), DecodeError> {
    let mut bytes = [1_u8, 2, 3];
    let mut buf = bytes.as_mut_slice();

    PhantomData::<[u8; 32]>.decode_from(&mut buf)?;

    assert_eq!(buf, [1, 2, 3]);

    Ok(())
}
