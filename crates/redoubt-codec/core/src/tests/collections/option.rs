// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: GPL-3.0-only
// See LICENSE in the repository root for full license text.

use crate::codec_buffer::RedoubtCodecBuffer;
use crate::collections::helpers::header_size;
use crate::error::{DecodeError, EncodeError, OverflowError, RedoubtCodecBufferError};
use crate::support::test_utils::{RedoubtCodecTestBreaker, RedoubtCodecTestBreakerBehaviour};
use crate::traits::{BytesRequired, Decode, Encode};
use crate::types::Len;

use redoubt_zero::ZeroizationProbe;

// Bytes Required

#[test]
fn test_bytes_required_none() -> Result<(), Box<dyn std::error::Error>> {
    let opt: Option<RedoubtCodecTestBreaker> = None;
    let bytes_required = opt.encode_bytes_required()?;
    assert_eq!(bytes_required, 2 * size_of::<Len>());

    Ok(())
}

#[test]
fn test_bytes_required_some() -> Result<(), Box<dyn std::error::Error>> {
    let opt = Some(RedoubtCodecTestBreaker::new(
        RedoubtCodecTestBreakerBehaviour::None,
        42,
    ));
    let bytes_required = opt.encode_bytes_required()?;
    let expected = 2 * size_of::<Len>() + 2 * size_of::<u32>();
    assert_eq!(bytes_required, expected);

    Ok(())
}

#[test]
fn test_bytes_required_propagates_overflow_error() {
    let opt = Some(RedoubtCodecTestBreaker::new(
        RedoubtCodecTestBreakerBehaviour::ForceBytesRequiredOverflow,
        200,
    ));

    let result = opt.encode_bytes_required();

    assert!(result.is_err());
    assert!(matches!(result, Err(OverflowError { .. })));
}

#[test]
fn test_bytes_required_reports_overflow_error() {
    let opt = Some(RedoubtCodecTestBreaker::new(
        RedoubtCodecTestBreakerBehaviour::BytesRequiredReturnMax,
        200,
    ));

    let result = opt.encode_bytes_required();

    assert!(result.is_err());
    assert!(matches!(result, Err(OverflowError { .. })));
}

// Encode

#[test]
fn test_encode_into_propagates_bytes_required_error() {
    let mut opt = Some(RedoubtCodecTestBreaker::new(
        RedoubtCodecTestBreakerBehaviour::ForceBytesRequiredOverflow,
        10,
    ));
    let enough_bytes_required = 1024;
    let mut buf = RedoubtCodecBuffer::with_capacity(enough_bytes_required);

    let result = opt.encode_into(&mut buf);

    assert!(result.is_err());
    assert!(matches!(
        result,
        Err(EncodeError::OverflowError(OverflowError { .. }))
    ));

    // Assert zeroization!
    assert_eq!(opt, None);
    assert!(buf.is_zeroized());
}

#[test]
fn test_encode_propagates_capacity_exceeded_error_none() {
    let mut opt: Option<RedoubtCodecTestBreaker> = None;
    let mut buf = RedoubtCodecBuffer::with_capacity(0);

    let result = opt.encode_into(&mut buf);

    assert!(result.is_err());
    assert!(matches!(
        result,
        Err(EncodeError::RedoubtCodecBufferError(
            RedoubtCodecBufferError::CapacityExceeded
        ))
    ));

    // Assert zeroization!
    assert_eq!(opt, None);
    assert!(buf.is_zeroized());
}

#[test]
fn test_encode_propagates_capacity_exceeded_error_some() {
    let mut opt = Some(RedoubtCodecTestBreaker::new(
        RedoubtCodecTestBreakerBehaviour::None,
        42,
    ));
    let mut buf = RedoubtCodecBuffer::with_capacity(0);

    let result = opt.encode_into(&mut buf);

    assert!(result.is_err());
    assert!(matches!(
        result,
        Err(EncodeError::RedoubtCodecBufferError(
            RedoubtCodecBufferError::CapacityExceeded
        ))
    ));

    // Assert zeroization!
    assert_eq!(opt, None);
    assert!(buf.is_zeroized());
}

// Decode

#[test]
fn test_option_decode_from_propagates_process_header_err() {
    let mut opt: Option<RedoubtCodecTestBreaker> = None;
    let mut buf = RedoubtCodecBuffer::with_capacity(1); // Too small for header

    let mut decode_buf = buf.export_as_vec();
    let result = opt.decode_from(&mut decode_buf.as_mut_slice());

    assert!(result.is_err());
    assert!(matches!(result, Err(DecodeError::PreconditionViolated)));

    // Assert zeroization!
    assert!(buf.is_zeroized());
    assert!(decode_buf.is_zeroized());
    assert_eq!(opt, None);
}

#[test]
fn test_option_decode_from_propagates_invalid_size_value() -> Result<(), Box<dyn std::error::Error>>
{
    let mut opt: Option<RedoubtCodecTestBreaker> = None;

    // Create a buffer with invalid size value (2, should be 0 or 1)
    let mut buf = RedoubtCodecBuffer::with_capacity(1024);
    let mut size: Len = 2;
    let mut bytes_required = 2 * size_of::<Len>() as Len;

    buf.write(&mut size)?;
    buf.write(&mut bytes_required)?;

    let mut decode_buf = buf.export_as_vec();
    let result = opt.decode_from(&mut decode_buf.as_mut_slice());

    assert!(result.is_err());
    assert!(matches!(result, Err(DecodeError::PreconditionViolated)));

    // Assert zeroization!
    assert_eq!(opt, None);
    assert!(decode_buf.is_zeroized());

    Ok(())
}

#[test]
fn test_option_decode_from_propagates_the_inner_decode_error()
-> Result<(), Box<dyn std::error::Error>> {
    let mut original = Some([7_u8; 2]);
    let bytes_required = original.encode_bytes_required()?;
    let mut buf = RedoubtCodecBuffer::with_capacity(bytes_required);

    original.encode_into(&mut buf)?;

    let mut decoded: Option<[u8; 1]> = None;
    let mut decode_buf = buf.export_as_vec();

    let result = decoded.decode_from(&mut decode_buf.as_mut_slice());

    assert!(
        matches!(result, Err(DecodeError::PreconditionViolated)),
        "{result:?}"
    );

    // Assert zeroization!
    assert!(decode_buf.is_zeroized());
    assert_eq!(decoded, None);

    Ok(())
}

#[test]
fn test_option_decode_from_truncated_buffer() -> Result<(), Box<dyn std::error::Error>> {
    let mut original = Some(RedoubtCodecTestBreaker::new(
        RedoubtCodecTestBreakerBehaviour::None,
        99,
    ));

    let bytes_required = original.encode_bytes_required()?;
    let mut buf = RedoubtCodecBuffer::with_capacity(bytes_required);
    original.encode_into(&mut buf)?;

    let mut decoded: Option<RedoubtCodecTestBreaker> = None;
    let mut decode_buf = buf.export_as_vec();
    let (_, mut slice) = decode_buf
        .split_last_mut()
        .ok_or("the wire should hold the encoding")?;
    let result = decoded.decode_from(&mut slice);

    assert!(result.is_err());
    assert!(matches!(result, Err(DecodeError::PreconditionViolated)));

    // Assert zeroization!
    assert_eq!(decoded, None);
    assert!(slice.is_zeroized());

    Ok(())
}

#[test]
fn test_option_decode_from_reports_bytes_required_past_what_none_takes()
-> Result<(), Box<dyn std::error::Error>> {
    let mut size: Len = 0;
    let mut bytes_required = (header_size() + 1) as Len;
    let mut trailing: u8 = 9;
    let mut buf = RedoubtCodecBuffer::with_capacity(header_size() + 1);

    buf.write(&mut size)?;
    buf.write(&mut bytes_required)?;
    buf.write(&mut trailing)?;

    let mut decoded: Option<u8> = None;
    let mut decode_buf = buf.export_as_vec();

    let result = decoded.decode_from(&mut decode_buf.as_mut_slice());

    assert!(
        matches!(result, Err(DecodeError::PreconditionViolated)),
        "{result:?}"
    );

    // Assert zeroization!
    assert!(decode_buf.is_zeroized());
    assert_eq!(decoded, None);

    Ok(())
}

// Roundtrip

#[test]
fn test_option_encode_decode_roundtrip_none() -> Result<(), Box<dyn std::error::Error>> {
    // Encode
    let mut opt: Option<RedoubtCodecTestBreaker> = None;
    let bytes_required = opt.encode_bytes_required()?;
    let mut buf = RedoubtCodecBuffer::with_capacity(bytes_required);

    opt.encode_into(&mut buf)?;

    // Decode
    {
        let mut decode_buf = buf.export_as_vec();
        let mut recovered = Some(RedoubtCodecTestBreaker::new(
            RedoubtCodecTestBreakerBehaviour::None,
            999,
        ));
        let result = recovered.decode_from(&mut decode_buf.as_mut_slice());

        assert!(result.is_ok());
        assert_eq!(recovered, None);

        // Assert zeroization!
        assert!(buf.is_zeroized());
        assert!(decode_buf.is_zeroized());
    }

    // Assert zeroization!
    assert!(buf.is_zeroized());
    assert_eq!(opt, None);

    Ok(())
}

#[test]
fn test_option_encode_decode_roundtrip_some() -> Result<(), Box<dyn std::error::Error>> {
    // Encode
    let mut opt = Some(RedoubtCodecTestBreaker::new(
        RedoubtCodecTestBreakerBehaviour::None,
        42,
    ));
    let bytes_required = opt.encode_bytes_required()?;
    let mut buf = RedoubtCodecBuffer::with_capacity(bytes_required);

    opt.encode_into(&mut buf)?;

    // Decode
    {
        let mut decode_buf = buf.export_as_vec();
        let mut recovered = None;
        let result = recovered.decode_from(&mut decode_buf.as_mut_slice());

        assert!(result.is_ok());
        assert_eq!(
            recovered,
            Some(RedoubtCodecTestBreaker::new(
                RedoubtCodecTestBreakerBehaviour::None,
                42
            ))
        );

        // Assert zeroization!
        assert!(buf.is_zeroized());
        assert!(decode_buf.is_zeroized());
    }

    // Assert zeroization!
    assert!(buf.is_zeroized());
    assert_eq!(opt, None);

    Ok(())
}
