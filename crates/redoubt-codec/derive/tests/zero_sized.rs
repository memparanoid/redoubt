// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: GPL-3.0-only
// See LICENSE in the repository root for full license text.

use core::marker::PhantomData;

use redoubt_codec_core::{BytesRequired, Decode, Encode, RedoubtCodecBuffer};
use redoubt_codec_derive::RedoubtCodec;
use redoubt_zero::RedoubtZero;

type Outcome = Result<(), Box<dyn std::error::Error>>;

#[derive(Debug, Default, PartialEq, RedoubtCodec, RedoubtZero)]
struct Keyed {
    id: u64,
    key: [u8; 32],
}

#[derive(Debug, Default, PartialEq, RedoubtCodec, RedoubtZero)]
struct Marked<T> {
    id: u64,
    marker: PhantomData<T>,
    key: [u8; 32],
}

#[derive(Debug, Default, PartialEq, RedoubtCodec, RedoubtZero)]
struct WithUnit {
    id: u64,
    unit: (),
    key: [u8; 32],
}

fn wire_of(
    value: &mut (impl BytesRequired + Encode),
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut buf = RedoubtCodecBuffer::with_capacity(value.encode_bytes_required()?);

    value.encode_into(&mut buf)?;

    Ok(buf.export_as_vec())
}

// ============================================================================
// PhantomData
// ============================================================================

#[test]
fn test_a_phantom_data_field_encodes_as_the_struct_without_it() -> Outcome {
    let mut keyed = Keyed {
        id: 7,
        key: [0x5A; 32],
    };
    let mut marked = Marked::<[u8; 32]> {
        id: 7,
        marker: PhantomData,
        key: [0x5A; 32],
    };

    assert_eq!(wire_of(&mut marked)?, wire_of(&mut keyed)?);

    Ok(())
}

#[test]
fn test_a_phantom_data_field_decodes_as_the_struct_without_it() -> Outcome {
    let mut wire = wire_of(&mut Keyed {
        id: 7,
        key: [0x5A; 32],
    })?;
    let mut marked = Marked::<[u8; 32]>::default();

    marked.decode_from(&mut wire.as_mut_slice())?;

    assert_eq!(
        marked,
        Marked {
            id: 7,
            marker: PhantomData,
            key: [0x5A; 32],
        }
    );

    Ok(())
}

// ============================================================================
// ()
// ============================================================================

#[test]
fn test_a_unit_field_encodes_as_the_struct_without_it() -> Outcome {
    let mut keyed = Keyed {
        id: 7,
        key: [0x5A; 32],
    };
    let mut with_unit = WithUnit {
        id: 7,
        unit: (),
        key: [0x5A; 32],
    };

    assert_eq!(wire_of(&mut with_unit)?, wire_of(&mut keyed)?);

    Ok(())
}

#[test]
fn test_a_unit_field_decodes_as_the_struct_without_it() -> Outcome {
    let mut wire = wire_of(&mut Keyed {
        id: 7,
        key: [0x5A; 32],
    })?;
    let mut with_unit = WithUnit::default();

    with_unit.decode_from(&mut wire.as_mut_slice())?;

    assert_eq!(
        with_unit,
        WithUnit {
            id: 7,
            unit: (),
            key: [0x5A; 32],
        }
    );

    Ok(())
}
