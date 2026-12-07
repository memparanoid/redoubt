// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: GPL-3.0-only
// See LICENSE in the repository root for full license text.

use alloc::string::String;

use redoubt_zero::FastZeroizable;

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
pub(crate) fn cleanup_encode_error(s: &mut String, buf: &mut RedoubtCodecBuffer) {
    s.fast_zeroize();
    buf.fast_zeroize();
}

/// Cleanup function for decode errors. Marked #[cold] to keep it out of the hot path.
#[cold]
#[inline(never)]
pub(crate) fn cleanup_decode_error(s: &mut String, buf: &mut &mut [u8]) {
    // SAFETY: every byte zero is a `u8`, and zeros are valid UTF-8, so the
    // `String` holds a `str` again as soon as the write ends.
    unsafe {
        redoubt_util::fast_zeroize_slice(s.as_bytes_mut());
    }
    s.clear();
    // SAFETY: every byte zero is a `u8`.
    unsafe { redoubt_util::fast_zeroize_slice(buf) };
}

#[inline(always)]
pub(crate) fn string_bytes_required(len: usize) -> Result<usize, OverflowError> {
    let bytes_required = header_size().wrapping_add(len);

    if bytes_required < header_size() {
        return Err(OverflowError {
            reason: "String bytes_required overflow".into(),
        });
    }

    Ok(bytes_required)
}

impl BytesRequired for String {
    fn encode_bytes_required(&self) -> Result<usize, OverflowError> {
        string_bytes_required(self.len())
    }
}

impl TryEncode for String {
    fn try_encode_into(&mut self, buf: &mut RedoubtCodecBuffer) -> Result<(), EncodeError> {
        let mut bytes_required = ZeroizingGuard::from_mut(&mut self.encode_bytes_required()?);
        let mut size = ZeroizingGuard::from_mut(&mut self.len());

        write_header(buf, &mut size, &mut bytes_required)?;

        // SAFETY: what `as_bytes_mut` asks is that the bytes still spell UTF-8
        // when it is done with them, and the only thing done with them below
        // is a copy out into the buffer. Not one is written back.
        let bytes = unsafe { self.as_bytes_mut() };
        u8::encode_slice_into(bytes, buf)
    }
}

impl Encode for String {
    #[inline(always)]
    fn encode_into(&mut self, buf: &mut RedoubtCodecBuffer) -> Result<(), EncodeError> {
        let result = self.try_encode_into(buf);

        if result.is_err() {
            cleanup_encode_error(self, buf);
        } else {
            self.fast_zeroize();
            self.clear();
        }

        result
    }
}

impl EncodeSlice for String {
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

impl TryDecode for String {
    #[inline(always)]
    fn try_decode_from(&mut self, buf: &mut &mut [u8]) -> Result<(), DecodeError> {
        let mut size = ZeroizingGuard::from_mut(&mut 0usize);
        let mut payload_len = ZeroizingGuard::from_mut(&mut 0usize);

        process_header(buf, &mut size, &mut payload_len)?;
        require_elements_within_payload(*size, *payload_len)?;

        let remaining_at_payload = buf.len();

        self.prealloc(*size);

        // SAFETY: prealloc sets len, we decode into those bytes
        let bytes = unsafe { self.as_bytes_mut() };
        // Note: This error branch is unreachable since process_header already validates
        // buffer length. We use `?` instead of expect/unwrap to keep the code panic-free.
        u8::decode_slice_from(bytes, buf)?;

        require_payload_taken(*payload_len, remaining_at_payload, buf.len())?;

        // Validated by `redoubt_mem` and not by `core::str::from_utf8`, which
        // reads the text through registers it never empties.
        if !redoubt_mem::is_utf8(self.as_bytes()) {
            return Err(DecodeError::PreconditionViolated);
        }

        Ok(())
    }
}

impl Decode for String {
    fn decode_from(&mut self, buf: &mut &mut [u8]) -> Result<(), DecodeError> {
        let result = self.try_decode_from(buf);

        if result.is_err() {
            cleanup_decode_error(self, buf);
        }

        result
    }
}

impl DecodeSlice for String {
    fn decode_slice_from(slice: &mut [Self], buf: &mut &mut [u8]) -> Result<(), DecodeError> {
        for elem in slice.iter_mut() {
            elem.decode_from(buf)?;
        }

        Ok(())
    }
}

impl PreAlloc for String {
    const ZERO_INIT: bool = true;

    fn prealloc(&mut self, size: usize) {
        // Emptied before the capacity moves: a realloc copies the block and
        // hands the old one back to the allocator as it is.
        self.fast_zeroize();
        self.clear();
        self.shrink_to_fit();
        self.reserve_exact(size);

        // SAFETY: every byte zero is a `u8`. `size` is inside the capacity just
        // reserved for it, and the zeros it now spans are valid UTF-8.
        unsafe {
            let vec = self.as_mut_vec();
            redoubt_util::fast_zeroize_vec(vec);
            vec.set_len(size);
        }
    }
}
