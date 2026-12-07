// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: GPL-3.0-only
// See LICENSE in the repository root for full license text.

use redoubt_zero::ZeroizationProbe;

use crate::codec_buffer::RedoubtCodecBuffer;
use crate::collections::helpers::{
    bytes_required_sum, decode_fields, encode_fields, header_size, process_header,
    require_elements_within_payload, require_payload_taken, to_bytes_required_dyn_ref,
    to_decode_dyn_mut, to_decode_zeroize_dyn_mut, to_encode_dyn_mut, to_encode_zeroize_dyn_mut,
    write_header,
};
use crate::error::{DecodeError, EncodeError, OverflowError, RedoubtCodecBufferError};
use crate::support::test_utils::{RedoubtCodecTestBreaker, RedoubtCodecTestBreakerBehaviour};
use crate::traits::{BytesRequired, Decode, DecodeZeroize, Encode, EncodeZeroize};
use crate::types::Len;
use redoubt_test_utils::{apply_permutation, index_permutations};

// ============================================================================
// header_size
// ============================================================================

#[test]
fn test_header_size() {
    assert_eq!(header_size(), 2 * size_of::<Len>());
}

// ============================================================================
// write_header
// ============================================================================

#[test]
fn test_write_header_ok() {
    let mut size = 42usize;
    let mut bytes_required = 128usize;
    let mut buf = RedoubtCodecBuffer::with_capacity(header_size());

    let result = write_header(&mut buf, &mut size, &mut bytes_required);

    assert!(result.is_ok());
}

#[test]
fn test_write_header_capacity_exceeded_for_size() {
    let mut size = 42usize;
    let mut bytes_required = 128usize;
    let mut buf = RedoubtCodecBuffer::with_capacity(1); // Too small for size

    let result = write_header(&mut buf, &mut size, &mut bytes_required);

    assert!(result.is_err());
    assert!(matches!(
        result,
        Err(RedoubtCodecBufferError::CapacityExceeded)
    ));
}

#[test]
fn test_write_header_capacity_exceeded_for_bytes_required() {
    let mut size = 42usize;
    let mut bytes_required = 128usize;
    let mut buf = RedoubtCodecBuffer::with_capacity(size_of::<Len>()); // Enough for size, too small for bytes_required

    let result = write_header(&mut buf, &mut size, &mut bytes_required);

    assert!(result.is_err());
    assert!(matches!(
        result,
        Err(RedoubtCodecBufferError::CapacityExceeded)
    ));
}

// ============================================================================
// process_header
// ============================================================================

#[test]
fn test_process_header_buffer_too_small_for_header() {
    // First precondition violated: buf.len() < *header_size
    let mut output_size = 0usize;
    let mut buf = [0u8; 1]; // Too small for header

    let result = process_header(&mut buf.as_mut_slice(), &mut output_size, &mut 0);

    assert!(result.is_err());
    assert!(matches!(result, Err(DecodeError::PreconditionViolated)));
}

#[test]
fn test_process_header_buffer_too_small_for_data() -> Result<(), Box<dyn std::error::Error>> {
    // Second precondition violated: buf.len() < *expected_len
    let mut buf = RedoubtCodecBuffer::with_capacity(header_size() + size_of::<u8>()); // only capacity for size.

    let mut size: Len = 20;
    let mut excessive_bytes_required: Len = 1024;
    let mut data: u8 = 1;

    buf.write(&mut size)?;
    buf.write(&mut excessive_bytes_required)?;
    // Write some data
    buf.write(&mut data)?;

    let mut read_buf = buf.as_mut_slice();
    let result = process_header(&mut read_buf, &mut 0, &mut 0);

    assert!(result.is_err());
    assert!(matches!(result, Err(DecodeError::PreconditionViolated)));

    Ok(())
}

#[test]
fn test_process_header_buffer_header_size_gt_bytes_required()
-> Result<(), Box<dyn std::error::Error>> {
    // Third precondition violated: *bytes_required > *header_size
    let mut buf = RedoubtCodecBuffer::with_capacity(header_size() + size_of::<u8>()); // only capacity for size.

    let mut size: Len = 1;
    let mut insufficient_bytes_required = header_size() as Len - 1;
    let mut data: u8 = 1;

    buf.write(&mut size)?;
    buf.write(&mut insufficient_bytes_required)?;
    // Write some data
    buf.write(&mut data)?;

    let mut read_buf = buf.as_mut_slice();
    let result = process_header(&mut read_buf, &mut 0, &mut 0);

    assert!(result.is_err());
    assert!(matches!(result, Err(DecodeError::PreconditionViolated)));

    Ok(())
}

#[test]
fn test_process_header_ok() -> Result<(), Box<dyn std::error::Error>> {
    let mut buf = RedoubtCodecBuffer::with_capacity(header_size() + size_of::<u8>()); // only capacity for size.

    let mut size: Len = 1;
    let mut data: u8 = 1;
    let mut bytes_required = (header_size() + data.to_le_bytes().len()) as Len;

    buf.write(&mut size)?;
    buf.write(&mut bytes_required)?;
    // Write some data
    buf.write(&mut data)?;

    let mut output_size = 0;
    let mut payload_len = 0;
    let mut read_buf = buf.as_mut_slice();
    let result = process_header(&mut read_buf, &mut output_size, &mut payload_len);

    assert!(result.is_ok());
    assert_eq!(output_size, 1);
    assert_eq!(payload_len, 1);

    Ok(())
}

// ============================================================================
// require_elements_within_payload
// ============================================================================

#[test]
fn test_require_elements_within_payload_reports_one_element_past_the_payload() {
    let result = require_elements_within_payload(5, 4);

    assert!(
        matches!(result, Err(DecodeError::PreconditionViolated)),
        "{result:?}"
    );
}

#[test]
fn test_require_elements_within_payload_reports_the_most_elements_a_usize_holds() {
    let result = require_elements_within_payload(usize::MAX, 4);

    assert!(
        matches!(result, Err(DecodeError::PreconditionViolated)),
        "{result:?}"
    );
}

#[test]
fn test_require_elements_within_payload_returns_ok_for_one_element_per_byte() {
    let result = require_elements_within_payload(4, 4);

    assert!(matches!(result, Ok(())), "{result:?}");
}

#[test]
fn test_require_elements_within_payload_returns_ok_for_no_elements_and_no_payload() {
    let result = require_elements_within_payload(0, 0);

    assert!(matches!(result, Ok(())), "{result:?}");
}

// ============================================================================
// require_payload_taken
// ============================================================================

#[test]
fn test_require_payload_taken_reports_a_payload_taken_short() {
    let result = require_payload_taken(4, 10, 7);

    assert!(
        matches!(result, Err(DecodeError::PreconditionViolated)),
        "{result:?}"
    );
}

#[test]
fn test_require_payload_taken_reports_a_payload_taken_past_its_end() {
    let result = require_payload_taken(4, 10, 5);

    assert!(
        matches!(result, Err(DecodeError::PreconditionViolated)),
        "{result:?}"
    );
}

#[test]
fn test_require_payload_taken_reports_a_buffer_that_grew() {
    let result = require_payload_taken(0, 10, 11);

    assert!(
        matches!(result, Err(DecodeError::PreconditionViolated)),
        "{result:?}"
    );
}

#[test]
fn test_require_payload_taken_returns_ok_for_a_payload_taken_whole() {
    let result = require_payload_taken(4, 10, 6);

    assert!(matches!(result, Ok(())), "{result:?}");
}

#[test]
fn test_require_payload_taken_returns_ok_for_an_empty_payload_left_untouched() {
    let result = require_payload_taken(0, 10, 10);

    assert!(matches!(result, Ok(())), "{result:?}");
}

// ============================================================================
// to_bytes_required_dyn_ref
// ============================================================================

#[test]
fn test_to_bytes_required_dyn_ref() -> Result<(), Box<dyn std::error::Error>> {
    let tb = RedoubtCodecTestBreaker::new(RedoubtCodecTestBreakerBehaviour::None, 100);
    let dyn_ref: &dyn BytesRequired = to_bytes_required_dyn_ref(&tb);

    assert_eq!(
        dyn_ref.encode_bytes_required()?,
        tb.encode_bytes_required()?
    );

    Ok(())
}

// ============================================================================
// to_encode_dyn_mut
// ============================================================================

#[test]
fn test_to_encode_dyn_mut() {
    let mut tb = RedoubtCodecTestBreaker::new(RedoubtCodecTestBreakerBehaviour::None, 100);
    let mut buf = RedoubtCodecBuffer::with_capacity(1024);

    let dyn_mut: &mut dyn Encode = to_encode_dyn_mut(&mut tb);
    let result = dyn_mut.encode_into(&mut buf);

    assert!(result.is_ok());
}

// ============================================================================
// to_decode_dyn_mut
// ============================================================================

#[test]
fn test_to_decode_dyn_mut() -> Result<(), Box<dyn std::error::Error>> {
    // First encode
    let mut tb = RedoubtCodecTestBreaker::new(RedoubtCodecTestBreakerBehaviour::None, 100);
    let bytes_required = tb.encode_bytes_required()?;
    let mut buf = RedoubtCodecBuffer::with_capacity(bytes_required);
    tb.encode_into(&mut buf)?;

    // Decode
    {
        let mut decode_buf = buf.export_as_vec();
        let mut decoded = RedoubtCodecTestBreaker::default();
        let dyn_mut: &mut dyn Decode = to_decode_dyn_mut(&mut decoded);
        let result = dyn_mut.decode_from(&mut decode_buf.as_mut_slice());

        assert!(result.is_ok());
        assert_eq!(decoded.number.data, 100);

        // Assert zeroization!
        assert!(buf.is_zeroized());
        assert!(decode_buf.is_zeroized());
    }

    // Assert zeroization!
    assert!(buf.is_zeroized());
    assert!(tb.is_zeroized());

    Ok(())
}

// ============================================================================
// bytes_required_sum
// ============================================================================

#[test]
fn test_bytes_required_sum_ok() {
    let tb1 = RedoubtCodecTestBreaker::new(RedoubtCodecTestBreakerBehaviour::None, 100);
    let tb2 = RedoubtCodecTestBreaker::new(RedoubtCodecTestBreakerBehaviour::None, 200);

    let refs: [&dyn BytesRequired; 2] = [
        to_bytes_required_dyn_ref(&tb1),
        to_bytes_required_dyn_ref(&tb2),
    ];

    let result = bytes_required_sum(refs.into_iter());

    assert!(result.is_ok());
}

#[test]
fn test_bytes_required_sum_element_error() {
    let tb1 = RedoubtCodecTestBreaker::new(RedoubtCodecTestBreakerBehaviour::None, 100);
    let tb2 = RedoubtCodecTestBreaker::new(
        RedoubtCodecTestBreakerBehaviour::ForceBytesRequiredOverflow,
        200,
    );

    let refs: [&dyn BytesRequired; 2] = [
        to_bytes_required_dyn_ref(&tb1),
        to_bytes_required_dyn_ref(&tb2),
    ];

    let result = bytes_required_sum(refs.into_iter());

    assert!(result.is_err());
    assert!(matches!(
        result,
        Err(OverflowError { reason }) if reason == "RedoubtCodecTestBreaker forced overflow"
    ));
}

#[test]
fn test_bytes_required_sum_overflow() {
    let tb1 = RedoubtCodecTestBreaker::new(
        RedoubtCodecTestBreakerBehaviour::BytesRequiredReturn(usize::MAX),
        100,
    );
    let tb2 = RedoubtCodecTestBreaker::new(
        RedoubtCodecTestBreakerBehaviour::BytesRequiredReturn(1),
        200,
    );

    let refs: [&dyn BytesRequired; 2] = [
        to_bytes_required_dyn_ref(&tb1),
        to_bytes_required_dyn_ref(&tb2),
    ];

    let result = bytes_required_sum(refs.into_iter());

    assert!(matches!(
        result,
        Err(OverflowError { reason }) if reason == "bytes_required_sum overflow"
    ));
}

// ============================================================================
// encode_fields
// ============================================================================

#[test]
fn perm_test_encode_fields_propagates_error_at_any_position()
-> Result<(), Box<dyn std::error::Error>> {
    let fields = [
        RedoubtCodecTestBreaker::new(RedoubtCodecTestBreakerBehaviour::None, 1),
        RedoubtCodecTestBreaker::new(RedoubtCodecTestBreakerBehaviour::None, 2),
        RedoubtCodecTestBreaker::new(RedoubtCodecTestBreakerBehaviour::None, 3),
        RedoubtCodecTestBreaker::new(RedoubtCodecTestBreakerBehaviour::None, 4),
        RedoubtCodecTestBreaker::new(RedoubtCodecTestBreakerBehaviour::None, 5),
        RedoubtCodecTestBreaker::new(RedoubtCodecTestBreakerBehaviour::ForceEncodeError, 6),
    ];
    let bytes_required = fields.encode_bytes_required()?;

    index_permutations(fields.len(), |idx_perm| {
        let mut fields_clone = fields;
        apply_permutation(&mut fields_clone, idx_perm);

        let mut buf = RedoubtCodecBuffer::with_capacity(bytes_required);

        let result = encode_fields(
            fields_clone.iter_mut().map(to_encode_zeroize_dyn_mut),
            &mut buf,
        );

        assert!(matches!(result, Err(EncodeError::IntentionalEncodeError)));

        // Assert zeroization!
        assert!(buf.is_zeroized());
        assert!(fields_clone.is_zeroized());
    });

    Ok(())
}

// ============================================================================
// decode_fields
// ============================================================================

#[test]
fn perm_test_decode_fields_propagates_error_at_any_position() {
    let fields = [
        RedoubtCodecTestBreaker::new(RedoubtCodecTestBreakerBehaviour::None, 1),
        RedoubtCodecTestBreaker::new(RedoubtCodecTestBreakerBehaviour::None, 2),
        RedoubtCodecTestBreaker::new(RedoubtCodecTestBreakerBehaviour::None, 3),
        RedoubtCodecTestBreaker::new(RedoubtCodecTestBreakerBehaviour::None, 4),
        RedoubtCodecTestBreaker::new(RedoubtCodecTestBreakerBehaviour::None, 5),
        RedoubtCodecTestBreaker::new(RedoubtCodecTestBreakerBehaviour::None, 6),
    ];

    let bytes_required = fields
        .iter()
        .map(|tb| {
            tb.encode_bytes_required()
                .expect("the encoded size should be known")
        })
        .sum();

    let mut recovered_fields = fields;
    recovered_fields[0].set_behaviour(RedoubtCodecTestBreakerBehaviour::ForceDecodeError);

    index_permutations(fields.len(), |idx_perm| {
        // Encode
        let mut fields_clone = fields;
        apply_permutation(&mut fields_clone, idx_perm);

        let mut buf = RedoubtCodecBuffer::with_capacity(bytes_required);
        encode_fields(
            fields_clone.iter_mut().map(to_encode_zeroize_dyn_mut),
            &mut buf,
        )
        .expect("the encode should succeed");

        // Decode
        {
            let mut recovered_fields_clone = recovered_fields;
            apply_permutation(&mut recovered_fields_clone, idx_perm);

            let mut decode_buf = buf.export_as_vec();
            let result = decode_fields(
                recovered_fields_clone
                    .iter_mut()
                    .map(to_decode_zeroize_dyn_mut),
                &mut decode_buf.as_mut_slice(),
            );

            assert!(matches!(result, Err(DecodeError::IntentionalDecodeError)));

            // Assert zeroization!
            assert!(buf.is_zeroized());
            assert!(decode_buf.is_zeroized());
            assert!(recovered_fields_clone.is_zeroized());
        }

        // Assert zeroization!
        assert!(buf.is_zeroized());
        assert!(fields_clone.is_zeroized());
    });
}

#[test]
fn test_fields_roundtrip_ok() -> Result<(), Box<dyn std::error::Error>> {
    // Encode
    let mut tb1 = RedoubtCodecTestBreaker::new(RedoubtCodecTestBreakerBehaviour::None, 100);
    let mut tb2 = RedoubtCodecTestBreaker::new(RedoubtCodecTestBreakerBehaviour::None, 200);
    let mut buf = RedoubtCodecBuffer::with_capacity(1024);

    let encode_refs: [&mut dyn EncodeZeroize; 2] = [
        to_encode_zeroize_dyn_mut(&mut tb1),
        to_encode_zeroize_dyn_mut(&mut tb2),
    ];
    encode_fields(encode_refs.into_iter(), &mut buf)?;

    // Assert src zeroization after encode!
    assert!(tb1.is_zeroized());
    assert!(tb2.is_zeroized());

    // Decode
    let mut decoded1 = RedoubtCodecTestBreaker::default();
    let mut decoded2 = RedoubtCodecTestBreaker::default();

    let decode_refs: [&mut dyn DecodeZeroize; 2] = [
        to_decode_zeroize_dyn_mut(&mut decoded1),
        to_decode_zeroize_dyn_mut(&mut decoded2),
    ];

    let mut decode_buf = buf.export_as_vec();
    let result = decode_fields(decode_refs.into_iter(), &mut decode_buf.as_mut_slice());

    assert!(result.is_ok());
    assert_eq!(decoded1.number.data, 100);
    assert_eq!(decoded2.number.data, 200);

    // Assert buf zeroization after decode!
    assert!(buf.is_zeroized());
    assert!(decode_buf.is_zeroized());

    Ok(())
}
