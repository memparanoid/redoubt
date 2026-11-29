// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: GPL-3.0-only
// See LICENSE in the repository root for full license text.

use core::marker::PhantomData;

use redoubt_zero_core::{FastZeroizable, ZeroizationProbe, ZeroizeMetadata};
use redoubt_zero_derive::RedoubtZero;

#[derive(RedoubtZero)]
struct Keyed {
    key: [u8; 32],
}

#[derive(RedoubtZero)]
struct Marked<T> {
    key: [u8; 32],
    marker: PhantomData<T>,
}

#[test]
fn test_a_phantom_data_field_changes_nothing_the_derive_does() {
    let mut keyed = Keyed { key: [0x5A; 32] };
    let mut marked = Marked::<[u8; 32]> {
        key: [0x5A; 32],
        marker: PhantomData,
    };

    assert_eq!((keyed.is_zeroized(), marked.is_zeroized()), (false, false));

    keyed.fast_zeroize();
    marked.fast_zeroize();

    assert_eq!((keyed.key, marked.key), ([0; 32], [0; 32]));
    assert_eq!((keyed.is_zeroized(), marked.is_zeroized()), (true, true));
}

#[test]
fn test_a_phantom_data_field_keeps_the_struct_bulk_as_it_was() {
    const {
        assert!(
            <Keyed as ZeroizeMetadata>::CAN_BE_BULK_ZEROIZED
                == <Marked<[u8; 32]> as ZeroizeMetadata>::CAN_BE_BULK_ZEROIZED
        )
    };
}
