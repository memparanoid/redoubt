// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: GPL-3.0-only
// See LICENSE in the repository root for full license text.

use core::sync::atomic::{Ordering, compiler_fence};

use smallvec::SmallVec;

use redoubt_zero::FastZeroizable;
use redoubt_zero::ZeroizingGuard;

use crate::codec_buffer::RedoubtCodecBuffer;
use crate::error::{DecodeError, EncodeError, OverflowError, RedoubtCodecBufferError};
use crate::traits::{BytesRequired, Decode, DecodeBuffer, DecodeZeroize, Encode, EncodeZeroize};
use crate::types::Len;

pub fn header_size() -> usize {
    2 * size_of::<Len>()
}

#[inline(always)]
pub fn write_header(
    buf: &mut RedoubtCodecBuffer,
    size: &mut usize,
    bytes_required: &mut usize,
) -> Result<(), RedoubtCodecBufferError> {
    buf.write(&mut (*size as Len))?;
    buf.write(&mut (*bytes_required as Len))?;

    Ok(())
}

#[inline(always)]
pub fn process_header(
    buf: &mut &mut [u8],
    output_size: &mut usize,
    payload_len: &mut usize,
) -> Result<(), DecodeError> {
    let header_size = ZeroizingGuard::from_mut(&mut header_size());

    if buf.len() < *header_size {
        return Err(DecodeError::PreconditionViolated);
    }

    // Infallible: precondition ensures buf.len() >= header_size
    // Error branch kept for panic-free guarantees, cannot be tested
    let mut size = ZeroizingGuard::from_mut(&mut Len::default());
    buf.read(&mut *size)?;

    // bytes_required is only used internally for validation
    let mut bytes_required = ZeroizingGuard::from_mut(&mut Len::default());

    // Infallible: precondition ensures buf.len() >= header_size
    // Error branch kept for panic-free guarantees, cannot be tested
    buf.read(&mut *bytes_required)?;

    // Compared as they were written, so nothing has to fit in a `usize` before
    // it has been found to be inside the payload that is here.
    let header_size_on_the_wire = *header_size as Len;

    if header_size_on_the_wire > *bytes_required {
        return Err(DecodeError::PreconditionViolated);
    }

    let expected_len = ZeroizingGuard::from_mut(&mut (*bytes_required - header_size_on_the_wire));

    if (buf.len() as Len) < *expected_len {
        return Err(DecodeError::PreconditionViolated);
    }

    // Uncovered: the `Err`. A `Len` is eight bytes and so is a `usize` on every
    // target this runs on; the branch is what a sixteen-bit one would take.
    *output_size = usize::try_from(*size).map_err(|_| DecodeError::PreconditionViolated)?;

    // Uncovered: the `Err`. It was found above to be no longer than the buffer,
    // whose length is a `usize`.
    *payload_len = usize::try_from(*expected_len).map_err(|_| DecodeError::PreconditionViolated)?;

    Ok(())
}

/// Every type a collection decodes into takes at least one byte on the wire, so
/// no encoding of one has more elements than its payload has bytes.
#[inline(always)]
pub(crate) fn require_elements_within_payload(
    size: usize,
    payload_len: usize,
) -> Result<(), DecodeError> {
    if size > payload_len {
        return Err(DecodeError::PreconditionViolated);
    }

    Ok(())
}

#[inline(always)]
pub(crate) fn require_payload_taken(
    payload_len: usize,
    remaining_at_payload: usize,
    remaining_now: usize,
) -> Result<(), DecodeError> {
    match remaining_at_payload.checked_sub(remaining_now) {
        Some(taken) if taken == payload_len => Ok(()),
        _ => Err(DecodeError::PreconditionViolated),
    }
}

// =============================================================================
// Derive macro helpers
// =============================================================================

/// Convert a reference to `&dyn BytesRequired`.
#[inline(always)]
pub fn to_bytes_required_dyn_ref<T: BytesRequired>(x: &T) -> &dyn BytesRequired {
    x
}

/// Convert a mutable reference to `&mut dyn Encode`.
#[inline(always)]
pub fn to_encode_dyn_mut<T: Encode>(x: &mut T) -> &mut dyn Encode {
    x
}

/// Convert a mutable reference to `&mut dyn Decode`.
#[inline(always)]
pub fn to_decode_dyn_mut<T: Decode>(x: &mut T) -> &mut dyn Decode {
    x
}

/// Convert a mutable reference to `&mut dyn EncodeZeroize`.
#[inline(always)]
pub fn to_encode_zeroize_dyn_mut<T: EncodeZeroize>(x: &mut T) -> &mut dyn EncodeZeroize {
    x
}

/// Convert a mutable reference to `&mut dyn DecodeZeroize`.
#[inline(always)]
pub fn to_decode_zeroize_dyn_mut<T: DecodeZeroize>(x: &mut T) -> &mut dyn DecodeZeroize {
    x
}

#[inline(always)]
pub fn fast_zeroize_decode_zeroize(x: &mut dyn DecodeZeroize) {
    x.fast_zeroize();
}

#[inline(always)]
pub fn fast_zeroize_encode_zeroize(x: &mut dyn EncodeZeroize) {
    x.fast_zeroize();
}

/// Sum bytes required from an iterator of `&dyn BytesRequired`.
#[inline(always)]
pub fn bytes_required_sum<'a>(
    iter: impl Iterator<Item = &'a dyn BytesRequired>,
) -> Result<usize, OverflowError> {
    let mut total = ZeroizingGuard::from_mut(&mut 0usize);

    for elem in iter {
        let new_total =
            ZeroizingGuard::from_mut(&mut total.wrapping_add(elem.encode_bytes_required()?));

        if *new_total < *total {
            return Err(OverflowError {
                reason: "bytes_required_sum overflow".into(),
            });
        }

        *total = *new_total;
    }

    Ok(*total)
}

/// Encode fields from an iterator of `&mut dyn EncodeZeroize`.
/// On error with zeroize feature, zeroizes all fields and the buffer.
#[inline(always)]
pub fn encode_fields<'a>(
    fields: impl Iterator<Item = &'a mut dyn EncodeZeroize>,
    buf: &mut RedoubtCodecBuffer,
) -> Result<(), EncodeError> {
    let mut result = Ok(());

    for field in fields {
        if result.is_err() {
            field.fast_zeroize();
            compiler_fence(Ordering::SeqCst);
            continue;
        }

        if let Err(e) = field.encode_into(buf) {
            result = Err(e);
            {
                field.fast_zeroize();
                compiler_fence(Ordering::SeqCst);
                buf.fast_zeroize();
            }
        }
    }

    result
}

/// Decode fields from an iterator of `&mut dyn DecodeZeroize`.
/// On error with zeroize feature, zeroizes all fields and the buffer.
#[inline(always)]
pub fn decode_fields<'a>(
    fields: impl Iterator<Item = &'a mut dyn DecodeZeroize>,
    buf: &mut &mut [u8],
) -> Result<(), DecodeError> {
    let mut decoded: SmallVec<[&'a mut dyn DecodeZeroize; 32]> = SmallVec::new();
    let mut result = Ok(());

    for field in fields {
        if result.is_err() {
            field.fast_zeroize();
            compiler_fence(Ordering::SeqCst);
            continue;
        }

        if let Err(e) = field.decode_from(buf) {
            result = Err(e);

            {
                field.fast_zeroize();
                compiler_fence(Ordering::SeqCst);

                // Zeroize all previously decoded fields
                for decoded_field in decoded.iter_mut() {
                    decoded_field.fast_zeroize();
                    compiler_fence(Ordering::SeqCst);
                }

                // SAFETY: every byte zero is a `u8`.
                unsafe { redoubt_util::fast_zeroize_slice(buf) };
            }
        } else {
            decoded.push(field);
        }
    }

    result
}
