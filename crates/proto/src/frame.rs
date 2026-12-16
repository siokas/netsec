//! Length-prefixed framing: `[u32 big-endian length][payload]`.

use thiserror::Error;

/// Largest payload accepted from either side.
pub const MAX_FRAME_LEN: usize = 1024 * 1024;
/// Size of the length prefix.
pub const HEADER_LEN: usize = 4;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum FrameError {
    #[error("frame of {0} bytes exceeds the {MAX_FRAME_LEN} byte limit")]
    TooLarge(usize),
}

/// Appends one encoded frame to `out`.
pub fn encode_into(payload: &[u8], out: &mut Vec<u8>) -> Result<(), FrameError> {
    if payload.len() > MAX_FRAME_LEN {
        return Err(FrameError::TooLarge(payload.len()));
    }
    out.reserve(HEADER_LEN + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    Ok(())
}

/// Tries to split one complete frame off the front of `buf`.
///
/// Returns `Ok(Some((payload, consumed)))` when a full frame is present,
/// `Ok(None)` when more bytes are needed, and an error for oversized frames
/// (the caller must drop the connection: the stream cannot be resynchronised).
pub fn decode(buf: &[u8]) -> Result<Option<(&[u8], usize)>, FrameError> {
    let Some(header) = buf.get(..HEADER_LEN) else {
        return Ok(None);
    };
    let len = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
    if len > MAX_FRAME_LEN {
        return Err(FrameError::TooLarge(len));
    }
    let end = HEADER_LEN + len;
    Ok(buf.get(HEADER_LEN..end).map(|p| (p, end)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let mut out = Vec::new();
        encode_into(b"hello", &mut out).unwrap();
        encode_into(b"", &mut out).unwrap();
        assert_eq!(&out[..4], &[0, 0, 0, 5]);
        let (p, n) = decode(&out).unwrap().unwrap();
        assert_eq!(p, b"hello");
        let (p2, n2) = decode(&out[n..]).unwrap().unwrap();
        assert_eq!(p2, b"");
        assert_eq!(n + n2, out.len());
    }

    #[test]
    fn partial_frames_need_more() {
        let mut out = Vec::new();
        encode_into(b"hello", &mut out).unwrap();
        for cut in 0..out.len() {
            assert_eq!(decode(&out[..cut]).unwrap(), None, "cut at {cut}");
        }
    }

    #[test]
    fn oversized_is_rejected() {
        let hdr = ((MAX_FRAME_LEN + 1) as u32).to_be_bytes();
        assert_eq!(decode(&hdr), Err(FrameError::TooLarge(MAX_FRAME_LEN + 1)));
        let big = vec![0u8; MAX_FRAME_LEN + 1];
        assert!(encode_into(&big, &mut Vec::new()).is_err());
    }
}
