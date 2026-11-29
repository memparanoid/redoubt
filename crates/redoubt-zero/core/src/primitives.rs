// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: GPL-3.0-only
// See LICENSE in the repository root for full license text.

//! Trait implementations for primitive types.
//!
//! This module provides `ZeroizationProbe`, `ZeroizeMetadata`, and `FastZeroizable`
//! implementations for all Rust primitive types.

/// Implements ZeroizationProbe for integer and float types, by their bytes.
///
/// A comparison with zero would load the value into registers nothing empties.
/// The bytes are a copy in this frame, so they are emptied before it returns.
macro_rules! impl_zeroization_probe_numeric {
    ($($ty:ty),* $(,)?) => {
        $(
            impl crate::traits::ZeroizationProbe for $ty {
                #[inline(always)]
                fn is_zeroized(&self) -> bool {
                    use crate::traits::FastZeroizable;

                    let mut bytes = self.to_le_bytes();
                    let answer = redoubt_mem::is_zeroized(&bytes);

                    bytes.fast_zeroize();

                    answer
                }
            }
        )*
    };
}

/// Implements ZeroizationProbe for bool (false is zeroized).
impl crate::traits::ZeroizationProbe for bool {
    #[inline(always)]
    fn is_zeroized(&self) -> bool {
        !(*self)
    }
}

/// Implements ZeroizationProbe for char (null char is zeroized).
impl crate::traits::ZeroizationProbe for char {
    #[inline(always)]
    fn is_zeroized(&self) -> bool {
        *self == '\0'
    }
}

impl_zeroization_probe_numeric!(
    u8, u16, u32, u64, u128, usize, i8, i16, i32, i64, i128, isize, f32, f64
);

/// Implements FastZeroizable and ZeroizeMetadata for all primitive types.
macro_rules! impl_fast_zeroize_primitive {
    ($($ty:ty),* $(,)?) => {
        $(
            // SAFETY: every byte zero is `0`, `0.0`, `false` or `'\0'`, each a
            // value of the type it is written into.
            unsafe impl crate::traits::ZeroizeMetadata for $ty {
                const CAN_BE_BULK_ZEROIZED: bool = true;
            }

            impl crate::traits::FastZeroizable for $ty {
                #[inline(always)]
                fn fast_zeroize(&mut self) {
                    redoubt_util::zeroize_primitive(self);
                }
            }
        )*
    };
}

impl_fast_zeroize_primitive!(
    u8, u16, u32, u64, u128, usize, i8, i16, i32, i64, i128, isize, f32, f64, bool, char,
);

/// Unit type is trivially zeroized (no data to zeroize).
impl crate::traits::ZeroizationProbe for () {
    #[inline(always)]
    fn is_zeroized(&self) -> bool {
        true
    }
}

// SAFETY: `()` has no bytes to write.
unsafe impl crate::traits::ZeroizeMetadata for () {
    const CAN_BE_BULK_ZEROIZED: bool = true;
}

impl crate::traits::FastZeroizable for () {
    #[inline(always)]
    fn fast_zeroize(&mut self) {}
}

impl<T: ?Sized> crate::traits::ZeroizationProbe for core::marker::PhantomData<T> {
    #[inline(always)]
    fn is_zeroized(&self) -> bool {
        true
    }
}

// SAFETY: `PhantomData` has no bytes to write.
unsafe impl<T: ?Sized> crate::traits::ZeroizeMetadata for core::marker::PhantomData<T> {
    const CAN_BE_BULK_ZEROIZED: bool = true;
}

impl<T: ?Sized> crate::traits::FastZeroizable for core::marker::PhantomData<T> {
    #[inline(always)]
    fn fast_zeroize(&mut self) {}
}
