// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: GPL-3.0-only
// See LICENSE in the repository root for full license text.

//! What encoding and decoding an `AllockedVec` leave behind, into an empty one
//! and over one that already holds a secret.

use redoubt_alloc::AllockedVec;
use redoubt_forensics::{AnyError, Forensics, capture, forensics, is_found, leaves_nothing};
use redoubt_zero::FastZeroizable;

use crate::codec_buffer::RedoubtCodecBuffer;
use crate::collections::allocked_vec::{cleanup_decode_error, cleanup_encode_error};
use crate::error::{DecodeError, EncodeError};
use crate::traits::{
    BytesRequired, Decode, DecodeSlice, Encode, EncodeSlice, PreAlloc, TryDecode, TryEncode,
};

use crate::tests::forensics::support::needles::backwards;
use crate::tests::forensics::support::{
    a_buffer_holding, giving, secret_bytes, wire_of_bytes_past_its_elements,
    wire_of_more_elements_than_bytes,
};

type Held = AllockedVec<u8>;

fn hold(of: usize) -> Result<Held, AnyError> {
    let mut source = vec![0_u8; of];

    giving(&mut source);

    let mut held = AllockedVec::with_capacity(of);

    held.drain_from(&mut source)?;

    Ok(held)
}

fn two() -> Result<Box<[Held; 2]>, AnyError> {
    Ok(Box::new([hold(32)?, hold(32)?]))
}

fn wire(of: usize) -> Result<Vec<u8>, AnyError> {
    let mut held = hold(of)?;
    let mut buffer = RedoubtCodecBuffer::with_capacity(held.encode_bytes_required()?);

    held.encode_into(&mut buffer)?;

    Ok(buffer.export_as_vec())
}

fn two_wire() -> Result<Vec<u8>, AnyError> {
    let mut two = two()?;
    let mut buffer = RedoubtCodecBuffer::with_capacity(2 * two[0].encode_bytes_required()?);

    Held::encode_slice_into(&mut *two, &mut buffer)?;

    Ok(buffer.export_as_vec())
}

// ============================================================================
// cleanup_encode_error
// ============================================================================

#[redoubt_forensics::test]
fn test_cleaning_up_a_refused_encode_leaves_nothing() -> Result<(), AnyError> {
    let mut watch = Forensics::watching(&backwards())?;

    let report_before = watch.snapshot()?;

    let mut held = hold(32)?;
    let mut buffer = a_buffer_holding()?;

    forensics!({
        capture(|| cleanup_encode_error(&mut held, &mut buffer));

        // CORRECTNESS: after the capture. A call made before it writes over the
        // stack and the registers the operation left, and then the absence
        // below is about that call and not about the operation.
        //
        // Forgotten and not emptied: emptying them is the operation's.
        core::mem::forget((held, buffer));
    });

    leaves_nothing(
        &report_before,
        &watch.snapshot()?,
        "cleaning up a refused encode",
    );

    Ok(())
}

// ============================================================================
// cleanup_decode_error
// ============================================================================

#[redoubt_forensics::test]
fn test_cleaning_up_a_refused_decode_leaves_nothing() -> Result<(), AnyError> {
    let mut watch = Forensics::watching(&backwards())?;

    let report_before = watch.snapshot()?;

    let mut held = hold(32)?;
    let mut wire = secret_bytes(64);

    forensics!({
        capture(|| cleanup_decode_error(&mut held, &mut wire.as_mut_slice()));

        // CORRECTNESS: after the capture. A call made before it writes over the
        // stack and the registers the operation left, and then the absence
        // below is about that call and not about the operation.
        //
        // Forgotten and not emptied: emptying them is the operation's.
        core::mem::forget((held, wire));
    });

    leaves_nothing(
        &report_before,
        &watch.snapshot()?,
        "cleaning up a refused decode",
    );

    Ok(())
}

// ============================================================================
// AllockedVec::encode_bytes_required
// ============================================================================

#[test]
#[ignore = "Reads no secret: it counts bytes."]
fn test_sizing_an_allocked_vec_leaves_nothing() {
    // Intentionally empty.
}

// ============================================================================
// AllockedVec::try_encode_into
// ============================================================================

#[redoubt_forensics::test]
fn test_what_trying_to_encode_wrote_is_found_while_the_buffer_holds_it() -> Result<(), AnyError> {
    let mut held = hold(32)?;
    let mut watch = Forensics::watching(&backwards())?;

    forensics!({
        // Leaked and not a local: a local is dropped at the end of the block,
        // and its drop empties or frees what the operation wrote before the
        // photograph.
        let buffer = Box::leak(Box::new(RedoubtCodecBuffer::with_capacity(
            held.encode_bytes_required()?,
        )));

        capture(|| held.try_encode_into(buffer))?;

        // Emptied, so what is found can only be what was written.
        held.fast_zeroize();
    });

    is_found(&watch.snapshot()?, "a buffer encoded into, and kept");

    Ok(())
}

#[redoubt_forensics::test]
fn test_trying_to_encode_leaves_nothing() -> Result<(), AnyError> {
    let mut watch = Forensics::watching(&backwards())?;

    let report_before = watch.snapshot()?;

    let mut held = hold(32)?;

    forensics!({
        let mut buffer = RedoubtCodecBuffer::with_capacity(held.encode_bytes_required()?);

        capture(|| held.try_encode_into(&mut buffer))?;

        // CORRECTNESS: after the capture. A call made before it writes over the
        // stack and the registers the operation left, and then the absence
        // below is about that call and not about the operation.
        //
        // The vec is emptied here: trying leaves that to `encode_into`.
        held.fast_zeroize();
        buffer.fast_zeroize();
    });

    leaves_nothing(&report_before, &watch.snapshot()?, "trying to encode");

    Ok(())
}

// ============================================================================
// AllockedVec::encode_into
// ============================================================================

#[redoubt_forensics::test]
fn test_what_encoding_wrote_is_found_while_the_buffer_holds_it() -> Result<(), AnyError> {
    let mut held = hold(32)?;
    let mut watch = Forensics::watching(&backwards())?;

    forensics!({
        // Leaked and not a local: a local is dropped at the end of the block,
        // and its drop empties or frees what the operation wrote before the
        // photograph.
        let buffer = Box::leak(Box::new(RedoubtCodecBuffer::with_capacity(
            held.encode_bytes_required()?,
        )));

        capture(|| held.encode_into(buffer))?;
    });

    is_found(&watch.snapshot()?, "a buffer encoded into, and kept");

    Ok(())
}

#[redoubt_forensics::test]
fn test_encoding_leaves_nothing() -> Result<(), AnyError> {
    let mut watch = Forensics::watching(&backwards())?;

    let report_before = watch.snapshot()?;

    let mut held = hold(32)?;

    forensics!({
        let mut buffer = RedoubtCodecBuffer::with_capacity(held.encode_bytes_required()?);

        capture(|| held.encode_into(&mut buffer))?;

        // CORRECTNESS: after the capture. A call made before it writes over the
        // stack and the registers the operation left, and then the absence
        // below is about that call and not about the operation.
        buffer.fast_zeroize();

        // Forgotten and not emptied: emptying it is the operation's.
        core::mem::forget(held);
    });

    leaves_nothing(&report_before, &watch.snapshot()?, "encoding");

    Ok(())
}

#[redoubt_forensics::test]
fn test_encoding_into_a_buffer_too_small_leaves_nothing() -> Result<(), AnyError> {
    let mut watch = Forensics::watching(&backwards())?;

    let report_before = watch.snapshot()?;

    let mut held = hold(32)?;

    forensics!({
        let mut buffer = RedoubtCodecBuffer::with_capacity(held.encode_bytes_required()? - 1);

        let refused = capture(|| held.encode_into(&mut buffer));

        assert!(
            matches!(refused, Err(EncodeError::RedoubtCodecBufferError(_))),
            "a buffer too small was not refused: {refused:?}"
        );

        // CORRECTNESS: after the capture. A call made before it writes over the
        // stack and the registers the operation left, and then the absence
        // below is about that call and not about the operation.
        //
        // Forgotten and not emptied: emptying them is the operation's.
        core::mem::forget((held, buffer));
    });

    leaves_nothing(
        &report_before,
        &watch.snapshot()?,
        "encoding into a buffer too small",
    );

    Ok(())
}

// ============================================================================
// AllockedVec::encode_slice_into
// ============================================================================

#[redoubt_forensics::test]
fn test_what_encoding_a_slice_wrote_is_found_while_the_buffer_holds_it() -> Result<(), AnyError> {
    let mut two = two()?;
    let mut watch = Forensics::watching(&backwards())?;

    forensics!({
        // Leaked and not a local: a local is dropped at the end of the block,
        // and its drop empties or frees what the operation wrote before the
        // photograph.
        let buffer = Box::leak(Box::new(RedoubtCodecBuffer::with_capacity(
            2 * two[0].encode_bytes_required()?,
        )));

        capture(|| Held::encode_slice_into(&mut *two, buffer))?;
    });

    is_found(&watch.snapshot()?, "a buffer encoded into, and kept");

    Ok(())
}

#[redoubt_forensics::test]
fn test_encoding_a_slice_leaves_nothing() -> Result<(), AnyError> {
    let mut watch = Forensics::watching(&backwards())?;

    let report_before = watch.snapshot()?;

    let mut two = two()?;

    forensics!({
        let mut buffer = RedoubtCodecBuffer::with_capacity(2 * two[0].encode_bytes_required()?);

        capture(|| Held::encode_slice_into(&mut *two, &mut buffer))?;

        // CORRECTNESS: after the capture. A call made before it writes over the
        // stack and the registers the operation left, and then the absence
        // below is about that call and not about the operation.
        buffer.fast_zeroize();

        // Forgotten and not emptied: emptying them is the operation's.
        core::mem::forget(two);
    });

    leaves_nothing(&report_before, &watch.snapshot()?, "encoding a slice");

    Ok(())
}

// ============================================================================
// AllockedVec::try_decode_from
// ============================================================================

#[redoubt_forensics::test]
fn test_what_trying_to_decode_wrote_is_found_while_the_vec_holds_it() -> Result<(), AnyError> {
    let mut wire = wire(32)?;
    let mut watch = Forensics::watching(&backwards())?;

    forensics!({
        // Leaked and not a local: a local is dropped at the end of the block,
        // and its drop empties or frees what the operation wrote before the
        // photograph.
        let back = Box::leak(Box::new(Held::new()));

        capture(|| back.try_decode_from(&mut wire.as_mut_slice()))?;
    });

    is_found(&watch.snapshot()?, "an allocked vec decoded, and kept");

    Ok(())
}

#[redoubt_forensics::test]
fn test_trying_to_decode_leaves_nothing() -> Result<(), AnyError> {
    let mut watch = Forensics::watching(&backwards())?;

    let report_before = watch.snapshot()?;

    let mut wire = wire(32)?;

    forensics!({
        let mut back = Held::new();

        capture(|| back.try_decode_from(&mut wire.as_mut_slice()))?;

        // CORRECTNESS: after the capture. A call made before it writes over the
        // stack and the registers the operation left, and then the absence
        // below is about that call and not about the operation.
        back.fast_zeroize();

        // Forgotten and not emptied: emptying it is the operation's.
        core::mem::forget(wire);
    });

    leaves_nothing(&report_before, &watch.snapshot()?, "trying to decode");

    Ok(())
}

// ============================================================================
// AllockedVec::decode_from
// ============================================================================

#[redoubt_forensics::test]
fn test_what_decoding_wrote_is_found_while_the_vec_holds_it() -> Result<(), AnyError> {
    let mut wire = wire(32)?;
    let mut watch = Forensics::watching(&backwards())?;

    forensics!({
        // Leaked and not a local: a local is dropped at the end of the block,
        // and its drop empties or frees what the operation wrote before the
        // photograph.
        let back = Box::leak(Box::new(Held::new()));

        capture(|| back.decode_from(&mut wire.as_mut_slice()))?;
    });

    is_found(&watch.snapshot()?, "an allocked vec decoded, and kept");

    Ok(())
}

#[redoubt_forensics::test]
fn test_decoding_leaves_nothing() -> Result<(), AnyError> {
    let mut watch = Forensics::watching(&backwards())?;

    let report_before = watch.snapshot()?;

    let mut wire = wire(32)?;

    forensics!({
        let mut back = Held::new();

        capture(|| back.decode_from(&mut wire.as_mut_slice()))?;

        // CORRECTNESS: after the capture. A call made before it writes over the
        // stack and the registers the operation left, and then the absence
        // below is about that call and not about the operation.
        back.fast_zeroize();

        // Forgotten and not emptied: emptying it is the operation's.
        core::mem::forget(wire);
    });

    leaves_nothing(&report_before, &watch.snapshot()?, "decoding");

    Ok(())
}

#[redoubt_forensics::test]
fn test_decoding_less_over_a_vec_that_holds_more_leaves_nothing() -> Result<(), AnyError> {
    let mut watch = Forensics::watching(&backwards())?;

    let report_before = watch.snapshot()?;

    let mut wire = wire(2048)?;
    let mut back = hold(4096)?;

    forensics!({
        capture(|| back.decode_from(&mut wire.as_mut_slice()))?;

        // CORRECTNESS: after the capture. A call made before it writes over the
        // stack and the registers the operation left, and then the absence
        // below is about that call and not about the operation.
        back.fast_zeroize();

        // Forgotten and not emptied: emptying it is the operation's.
        core::mem::forget(wire);
    });

    leaves_nothing(&report_before, &watch.snapshot()?, "decoding less over it");

    Ok(())
}

#[redoubt_forensics::test]
fn test_decoding_out_of_a_wire_cut_short_leaves_nothing() -> Result<(), AnyError> {
    let mut watch = Forensics::watching(&backwards())?;

    let report_before = watch.snapshot()?;

    let mut wire = wire(64)?;

    forensics!({
        let mut back = Held::new();
        let (_, mut cut_short) = wire
            .split_last_mut()
            .ok_or(DecodeError::PreconditionViolated)?;

        let refused = capture(|| back.decode_from(&mut cut_short));

        assert!(
            matches!(refused, Err(DecodeError::PreconditionViolated)),
            "a wire cut short was not refused: {refused:?}"
        );

        // CORRECTNESS: after the capture. A call made before it writes over the
        // stack and the registers the operation left, and then the absence
        // below is about that call and not about the operation.
        //
        // Forgotten and not emptied: emptying what is left of the wire is the
        // operation's, and the byte cut off is one byte, below any run.
        core::mem::forget((back, wire));
    });

    leaves_nothing(
        &report_before,
        &watch.snapshot()?,
        "decoding out of a wire cut short",
    );

    Ok(())
}

#[redoubt_forensics::test]
fn test_decoding_a_wire_of_more_elements_than_bytes_leaves_nothing() -> Result<(), AnyError> {
    let mut watch = Forensics::watching(&backwards())?;

    let report_before = watch.snapshot()?;

    let mut wire = wire_of_more_elements_than_bytes(secret_bytes(64))?;

    forensics!({
        let mut back = Held::new();

        let refused = capture(|| back.decode_from(&mut wire.as_mut_slice()));

        assert!(
            matches!(refused, Err(DecodeError::PreconditionViolated)),
            "a wire of more elements than bytes was not refused: {refused:?}"
        );

        // CORRECTNESS: after the capture. A call made before it writes over the
        // stack and the registers the operation left, and then the absence
        // below is about that call and not about the operation.
        //
        // Forgotten and not emptied: emptying them is the operation's.
        core::mem::forget((back, wire));
    });

    leaves_nothing(
        &report_before,
        &watch.snapshot()?,
        "decoding a wire of more elements than bytes",
    );

    Ok(())
}

#[redoubt_forensics::test]
fn test_decoding_a_wire_of_bytes_past_its_elements_leaves_nothing() -> Result<(), AnyError> {
    let mut watch = Forensics::watching(&backwards())?;

    let report_before = watch.snapshot()?;

    let mut wire = wire_of_bytes_past_its_elements(secret_bytes(64))?;

    forensics!({
        let mut back = Held::new();

        let refused = capture(|| back.decode_from(&mut wire.as_mut_slice()));

        assert!(
            matches!(refused, Err(DecodeError::PreconditionViolated)),
            "a wire of bytes past its elements was not refused: {refused:?}"
        );

        // CORRECTNESS: after the capture. A call made before it writes over the
        // stack and the registers the operation left, and then the absence
        // below is about that call and not about the operation.
        //
        // Forgotten and not emptied: emptying them is the operation's.
        core::mem::forget((back, wire));
    });

    leaves_nothing(
        &report_before,
        &watch.snapshot()?,
        "decoding a wire of bytes past its elements",
    );

    Ok(())
}

// ============================================================================
// AllockedVec::decode_slice_from
// ============================================================================

#[redoubt_forensics::test]
fn test_what_decoding_a_slice_wrote_is_found_while_the_vecs_hold_it() -> Result<(), AnyError> {
    let mut wire = two_wire()?;
    let mut watch = Forensics::watching(&backwards())?;

    forensics!({
        // Leaked and not a local: a local is dropped at the end of the block,
        // and its drop empties or frees what the operation wrote before the
        // photograph.
        let back = Box::leak(Box::new([Held::new(), Held::new()]));

        capture(|| Held::decode_slice_from(back, &mut wire.as_mut_slice()))?;
    });

    is_found(&watch.snapshot()?, "allocked vecs decoded, and kept");

    Ok(())
}

#[redoubt_forensics::test]
fn test_decoding_a_slice_leaves_nothing() -> Result<(), AnyError> {
    let mut watch = Forensics::watching(&backwards())?;

    let report_before = watch.snapshot()?;

    let mut wire = two_wire()?;

    forensics!({
        let mut back = Box::new([Held::new(), Held::new()]);

        capture(|| Held::decode_slice_from(&mut *back, &mut wire.as_mut_slice()))?;

        // CORRECTNESS: after the capture. A call made before it writes over the
        // stack and the registers the operation left, and then the absence
        // below is about that call and not about the operation.
        back.fast_zeroize();

        // Forgotten and not emptied: emptying it is the operation's.
        core::mem::forget(wire);
    });

    leaves_nothing(&report_before, &watch.snapshot()?, "decoding a slice");

    Ok(())
}

// ============================================================================
// AllockedVec::prealloc
// ============================================================================

#[redoubt_forensics::test]
fn test_preallocating_over_a_vec_that_holds_a_secret_leaves_nothing() -> Result<(), AnyError> {
    let mut watch = Forensics::watching(&backwards())?;

    let report_before = watch.snapshot()?;

    let mut back = hold(4096)?;

    forensics!({
        capture(|| back.prealloc(2048));

        // CORRECTNESS: after the capture. A call made before it writes over the
        // stack and the registers the operation left, and then the absence
        // below is about that call and not about the operation.
        //
        // Forgotten and not emptied: emptying it is the operation's.
        core::mem::forget(back);
    });

    leaves_nothing(&report_before, &watch.snapshot()?, "preallocating over it");

    Ok(())
}
