// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: GPL-3.0-only
// See LICENSE in the repository root for full license text.

use alloc::vec::Vec;

use redoubt_zero::{FastZeroizable, ZeroizeMetadata};

use crate::codec_buffer::RedoubtCodecBuffer;
use crate::error::{DecodeError, EncodeError, OverflowError};
use crate::traits::{
    BytesRequired, Decode, DecodeSlice, Encode, EncodeSlice, PreAlloc, TryDecode, TryEncode,
};
use redoubt_zero::ZeroizingGuard;

use super::helpers::{
    header_size, process_header, require_elements_within_payload, require_payload_taken,
    write_header,
};

/// Cleanup function for encode errors. Marked #[cold] to keep it out of the hot path.
#[cold]
#[inline(never)]
pub(crate) fn cleanup_encode_error<T: FastZeroizable + ZeroizeMetadata>(
    vec: &mut Vec<T>,
    buf: &mut RedoubtCodecBuffer,
) {
    vec.fast_zeroize();
    buf.fast_zeroize();
}

/// Cleanup function for decode errors. Marked #[cold] to keep it out of the hot path.
#[cold]
#[inline(never)]
pub(crate) fn cleanup_decode_error<T: FastZeroizable + ZeroizeMetadata>(
    vec: &mut Vec<T>,
    buf: &mut &mut [u8],
) {
    vec.fast_zeroize();
    buf.fast_zeroize();
}

impl<T> BytesRequired for Vec<T>
where
    T: BytesRequired,
{
    fn encode_bytes_required(&self) -> Result<usize, OverflowError> {
        let mut bytes_required = header_size();

        for elem in self.iter() {
            let new_bytes_required = bytes_required.wrapping_add(elem.encode_bytes_required()?);

            if new_bytes_required < bytes_required {
                return Err(OverflowError {
                    reason: "Vec::encode_bytes_required overflow".into(),
                });
            }

            bytes_required = new_bytes_required;
        }

        Ok(bytes_required)
    }
}

impl<T> TryEncode for Vec<T>
where
    T: EncodeSlice + BytesRequired + FastZeroizable + ZeroizeMetadata,
{
    fn try_encode_into(&mut self, buf: &mut RedoubtCodecBuffer) -> Result<(), EncodeError> {
        let mut size = ZeroizingGuard::from_mut(&mut self.len());
        let mut bytes_required = ZeroizingGuard::from_mut(&mut self.encode_bytes_required()?);

        write_header(buf, &mut size, &mut bytes_required)?;

        T::encode_slice_into(self.as_mut_slice(), buf)
    }
}

impl<T> Encode for Vec<T>
where
    T: EncodeSlice + BytesRequired + FastZeroizable + ZeroizeMetadata,
{
    #[inline(always)]
    fn encode_into(&mut self, buf: &mut RedoubtCodecBuffer) -> Result<(), EncodeError> {
        let result = self.try_encode_into(buf);

        if result.is_err() {
            cleanup_encode_error(self, buf);
        } else {
            self.fast_zeroize();
        }

        result
    }
}

impl<T> EncodeSlice for Vec<T>
where
    T: EncodeSlice + BytesRequired + FastZeroizable + ZeroizeMetadata,
{
    #[inline(always)]
    fn encode_slice_into(
        slice: &mut [Self],
        buf: &mut RedoubtCodecBuffer,
    ) -> Result<(), EncodeError> {
        for elem in slice.iter_mut() {
            elem.encode_into(buf)?;
        }

        Ok(())
    }
}

impl<T> TryDecode for Vec<T>
where
    T: DecodeSlice + PreAlloc + FastZeroizable + ZeroizeMetadata,
{
    #[inline(always)]
    fn try_decode_from(&mut self, buf: &mut &mut [u8]) -> Result<(), DecodeError> {
        let mut size = ZeroizingGuard::from_mut(&mut 0);
        let mut payload_len = ZeroizingGuard::from_mut(&mut 0);

        process_header(buf, &mut size, &mut payload_len)?;
        require_elements_within_payload(*size, *payload_len)?;

        let remaining_at_payload = buf.len();

        self.prealloc(*size);

        T::decode_slice_from(self.as_mut_slice(), buf)?;

        require_payload_taken(*payload_len, remaining_at_payload, buf.len())
    }
}

impl<T> Decode for Vec<T>
where
    T: DecodeSlice + PreAlloc + FastZeroizable + ZeroizeMetadata,
{
    #[inline(always)]
    fn decode_from(&mut self, buf: &mut &mut [u8]) -> Result<(), DecodeError> {
        let result = self.try_decode_from(buf);

        if result.is_err() {
            cleanup_decode_error(self, buf);
        }

        result
    }
}

impl<T> DecodeSlice for Vec<T>
where
    T: DecodeSlice + PreAlloc + FastZeroizable + ZeroizeMetadata,
{
    #[inline(always)]
    fn decode_slice_from(slice: &mut [Self], buf: &mut &mut [u8]) -> Result<(), DecodeError> {
        for elem in slice.iter_mut() {
            elem.decode_from(buf)?;
        }

        Ok(())
    }
}

#[inline(always)]
pub(crate) fn vec_prealloc<T: PreAlloc + FastZeroizable + ZeroizeMetadata>(
    vec: &mut Vec<T>,
    size: usize,
    zero_init: bool,
) {
    // Emptied before the capacity moves: a realloc copies the block and hands
    // the old one back to the allocator as it is.
    vec.fast_zeroize();
    vec.shrink_to_fit();
    vec.reserve_exact(size);

    if zero_init {
        vec.fast_zeroize();

        // SAFETY: `reserve_exact` above is what puts `size` inside the
        // capacity, and `fast_zeroize` wrote zeros over all of it. That
        // all-zeros is a value of `T` is what this branch is chosen by.
        unsafe { vec.set_len(size) };
    } else {
        vec.resize_with(size, Default::default);
        vec.fast_zeroize();
    }
}

impl<T: PreAlloc + FastZeroizable + ZeroizeMetadata> PreAlloc for Vec<T> {
    /// Vec can NEVER be zero-initialized (has ptr/len/capacity).
    const ZERO_INIT: bool = false;

    #[inline(always)]
    fn prealloc(&mut self, size: usize) {
        vec_prealloc(self, size, T::ZERO_INIT);
    }
}
