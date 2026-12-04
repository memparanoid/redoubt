// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: GPL-3.0-only
// See LICENSE in the repository root for full license text.

use core::mem::size_of;

use redoubt_aead_core::AeadSizes;

use crate::errors::AeadError;
use crate::sealed::FixedWidth;
use crate::traits::AeadMember;

type Key<A> = <A as AeadSizes>::Key;
type Nonce<A> = <A as AeadSizes>::Nonce;
type Tag<A> = <A as AeadSizes>::Tag;

/// What a cipher is handed, borrowed from the caller and in the order it takes
/// them, with a tag it will read.
type Widths<'a, A> = (&'a Key<A>, &'a Nonce<A>, &'a Tag<A>);

/// What a cipher is handed, borrowed from the caller and in the order it takes
/// them, with a tag it will write.
type WidthsMut<'a, A> = (&'a Key<A>, &'a Nonce<A>, &'a mut Tag<A>);

/// Each slice as the array of that width, borrowed rather than copied.
///
/// `<&[u8; N]>::try_from` reads a length and hands back a pointer into the
/// caller's own memory. The owning form copies, and a copy of a key is a second
/// one that nothing here is in a position to empty.
pub(crate) fn widths<'a, A: AeadMember>(
    key: &'a [u8],
    nonce: &'a [u8],
    tag: &'a [u8],
) -> Result<Widths<'a, A>, AeadError> {
    let key_array = Key::<A>::from_slice(key).ok_or(AeadError::KeyWidth {
        algorithm: A::ALGORITHM,
        expected: size_of::<Key<A>>(),
        given: key.len(),
    })?;
    let nonce_array = Nonce::<A>::from_slice(nonce).ok_or(AeadError::NonceWidth {
        algorithm: A::ALGORITHM,
        expected: size_of::<Nonce<A>>(),
        given: nonce.len(),
    })?;
    let tag_array = Tag::<A>::from_slice(tag).ok_or(AeadError::TagWidth {
        algorithm: A::ALGORITHM,
        expected: size_of::<Tag<A>>(),
        given: tag.len(),
    })?;

    Ok((key_array, nonce_array, tag_array))
}

/// Each slice as the array of that width, with the tag borrowed to be written.
///
/// Its length is read before the conversion takes it: the error names what
/// arrived, and by then the slice has been handed over.
pub(crate) fn widths_mut<'a, A: AeadMember>(
    key: &'a [u8],
    nonce: &'a [u8],
    tag: &'a mut [u8],
) -> Result<WidthsMut<'a, A>, AeadError> {
    let key_array = Key::<A>::from_slice(key).ok_or(AeadError::KeyWidth {
        algorithm: A::ALGORITHM,
        expected: size_of::<Key<A>>(),
        given: key.len(),
    })?;
    let nonce_array = Nonce::<A>::from_slice(nonce).ok_or(AeadError::NonceWidth {
        algorithm: A::ALGORITHM,
        expected: size_of::<Nonce<A>>(),
        given: nonce.len(),
    })?;

    let width = tag.len();
    let tag_array = Tag::<A>::from_mut_slice(tag).ok_or(AeadError::TagWidth {
        algorithm: A::ALGORITHM,
        expected: size_of::<Tag<A>>(),
        given: width,
    })?;

    Ok((key_array, nonce_array, tag_array))
}
