//! Transport-agnostic binary framing for Synapse Wire v1.
//!
//! Every frame is a 4-byte unsigned big-endian length prefix followed by that
//! many bytes of UTF-8 JSON object payload:
//!
//! ```text
//! +------------------+------------------------+
//! | len: u32 BE (4B) | payload: UTF-8 JSON    |
//! +------------------+------------------------+
//! ```
//!
//! Pre-auth handshake frames are limited to [`MAX_HELLO_BYTES`] (4 KiB).
//! Post-auth frames are limited to [`MAX_FRAME_BYTES`] (16 MiB).

use std::fmt;
use std::io::{self, Read, Write};

use serde::Serialize;
use serde::de::DeserializeOwned;

/// Maximum payload size (in bytes) permitted before authentication completes.
pub const MAX_HELLO_BYTES: usize = 4_096;

/// Maximum payload size (in bytes) permitted after authentication completes.
pub const MAX_FRAME_BYTES: usize = 16_777_216;

/// Errors encountered while encoding or decoding Synapse frames.
#[derive(Debug)]
pub enum FrameError {
    /// A frame declared length `0`.
    EmptyFrame,
    /// A frame declared length larger than the active maximum before allocation.
    FrameTooLarge { len: usize, max_len: usize },
    /// Input ended before a complete frame was available.
    UnexpectedEof,
    /// Underlying I/O error.
    Io(io::Error),
    /// JSON serialization or deserialization failed.
    Json(serde_json::Error),
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyFrame => f.write_str("frame payload length must be non-zero"),
            Self::FrameTooLarge { len, max_len } => {
                write!(f, "frame length {len} exceeds maximum {max_len}")
            }
            Self::UnexpectedEof => f.write_str("unexpected EOF while reading frame"),
            Self::Io(err) => write!(f, "frame I/O error: {err}"),
            Self::Json(err) => write!(f, "frame JSON error: {err}"),
        }
    }
}

impl std::error::Error for FrameError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::Json(err) => Some(err),
            Self::EmptyFrame | Self::FrameTooLarge { .. } | Self::UnexpectedEof => None,
        }
    }
}

impl From<io::Error> for FrameError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<serde_json::Error> for FrameError {
    fn from(err: serde_json::Error) -> Self {
        Self::Json(err)
    }
}

fn validate_len(len: usize, max_len: usize) -> Result<u32, FrameError> {
    if len == 0 {
        return Err(FrameError::EmptyFrame);
    }
    if len > max_len {
        return Err(FrameError::FrameTooLarge { len, max_len });
    }
    u32::try_from(len).map_err(|_| FrameError::FrameTooLarge { len, max_len })
}

/// Encodes a serializable value into a single length-prefixed Synapse frame.
pub fn encode_frame<T: Serialize>(value: &T, max_len: usize) -> Result<Vec<u8>, FrameError> {
    let payload = serde_json::to_vec(value)?;
    let len_u32 = validate_len(payload.len(), max_len)?;
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&len_u32.to_be_bytes());
    out.extend_from_slice(&payload);
    Ok(out)
}

/// Decodes one complete length-prefixed Synapse frame from a byte slice.
///
/// Returns the decoded value and the number of bytes consumed from `input`.
pub fn decode_frame<T: DeserializeOwned>(
    input: &[u8],
    max_len: usize,
) -> Result<(T, usize), FrameError> {
    if input.len() < 4 {
        return Err(FrameError::UnexpectedEof);
    }
    let header: [u8; 4] = [input[0], input[1], input[2], input[3]];
    let len_u32 = u32::from_be_bytes(header);
    let len = usize::try_from(len_u32).map_err(|_| FrameError::FrameTooLarge {
        len: usize::MAX,
        max_len,
    })?;
    let _ = validate_len(len, max_len)?;
    let total = 4usize
        .checked_add(len)
        .ok_or(FrameError::FrameTooLarge { len, max_len })?;
    if input.len() < total {
        return Err(FrameError::UnexpectedEof);
    }
    let value = serde_json::from_slice(&input[4..total])?;
    Ok((value, total))
}

/// Writes a single length-prefixed Synapse frame to a synchronous writer.
pub fn write_frame<W: Write, T: Serialize>(
    writer: &mut W,
    value: &T,
    max_len: usize,
) -> Result<(), FrameError> {
    let bytes = encode_frame(value, max_len)?;
    writer.write_all(&bytes)?;
    Ok(())
}

/// Reads a single length-prefixed Synapse frame from a synchronous reader.
///
/// Validates the 4-byte length prefix **before** allocating the payload buffer.
pub fn read_frame<R: Read, T: DeserializeOwned>(
    reader: &mut R,
    max_len: usize,
) -> Result<T, FrameError> {
    let mut header = [0u8; 4];
    reader.read_exact(&mut header).map_err(|err| {
        if err.kind() == io::ErrorKind::UnexpectedEof {
            FrameError::UnexpectedEof
        } else {
            FrameError::Io(err)
        }
    })?;
    let len_u32 = u32::from_be_bytes(header);
    let len = usize::try_from(len_u32).map_err(|_| FrameError::FrameTooLarge {
        len: usize::MAX,
        max_len,
    })?;
    let _ = validate_len(len, max_len)?;
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).map_err(|err| {
        if err.kind() == io::ErrorKind::UnexpectedEof {
            FrameError::UnexpectedEof
        } else {
            FrameError::Io(err)
        }
    })?;
    Ok(serde_json::from_slice(&payload)?)
}

/// Streaming frame decoder supporting partial reads and coalesced multi-frame buffers.
#[derive(Debug, Clone)]
pub struct FrameDecoder {
    max_len: usize,
    buf: Vec<u8>,
}

impl FrameDecoder {
    /// Creates a new decoder enforcing `max_len` per frame.
    pub fn new(max_len: usize) -> Self {
        Self {
            max_len,
            buf: Vec::new(),
        }
    }

    /// Updates the maximum frame size (for example, after handshake succeeds).
    pub fn set_max_len(&mut self, max_len: usize) {
        self.max_len = max_len;
    }

    /// Returns the currently buffered byte count.
    pub fn buffered_len(&self) -> usize {
        self.buf.len()
    }

    /// Buffers bytes up to the end of the **single** next frame and returns the
    /// unread trailing slice.
    ///
    /// Validates the frame header before copying its payload. Use this during
    /// the pre-auth handshake phase so a coalesced post-auth frame larger than
    /// [`MAX_HELLO_BYTES`] stays unread until the caller consumes `hello` and
    /// switches limits via [`Self::set_max_len`].
    pub fn push_one<'a>(&mut self, bytes: &'a [u8]) -> Result<&'a [u8], FrameError> {
        if self.buf.len() >= 4 {
            let hdr = [self.buf[0], self.buf[1], self.buf[2], self.buf[3]];
            let len = usize::try_from(u32::from_be_bytes(hdr)).map_err(|_| {
                FrameError::FrameTooLarge {
                    len: usize::MAX,
                    max_len: self.max_len,
                }
            })?;
            let _ = validate_len(len, self.max_len)?;
            let total = 4usize.checked_add(len).ok_or(FrameError::FrameTooLarge {
                len,
                max_len: self.max_len,
            })?;
            if self.buf.len() >= total {
                return Ok(bytes);
            }
            let need = total - self.buf.len();
            let take = need.min(bytes.len());
            self.buf.extend_from_slice(&bytes[..take]);
            return Ok(&bytes[take..]);
        }

        let need_hdr = 4 - self.buf.len();
        if bytes.len() < need_hdr {
            self.buf.extend_from_slice(bytes);
            return Ok(&bytes[bytes.len()..]);
        }
        let mut hdr = [0u8; 4];
        let existing = self.buf.len();
        hdr[..existing].copy_from_slice(&self.buf);
        hdr[existing..4].copy_from_slice(&bytes[..need_hdr]);
        let len =
            usize::try_from(u32::from_be_bytes(hdr)).map_err(|_| FrameError::FrameTooLarge {
                len: usize::MAX,
                max_len: self.max_len,
            })?;
        let _ = validate_len(len, self.max_len)?;
        let take_body = len.min(bytes.len() - need_hdr);
        self.buf.extend_from_slice(&bytes[..need_hdr + take_body]);
        Ok(&bytes[need_hdr + take_body..])
    }

    /// Appends raw transport bytes into the decoder buffer.
    ///
    /// Walks every frame header reachable across `self.buf` + `bytes` and
    /// validates its length **before** copying that frame's payload into the buffer.
    pub fn push(&mut self, bytes: &[u8]) -> Result<(), FrameError> {
        let mut cursor = 0usize;
        // First, determine where the currently incomplete frame ends (if a frame is in progress).
        let mut buf_pos = 0usize;
        while self.buf.len().saturating_sub(buf_pos) >= 4 {
            let hdr = [
                self.buf[buf_pos],
                self.buf[buf_pos + 1],
                self.buf[buf_pos + 2],
                self.buf[buf_pos + 3],
            ];
            let len = usize::try_from(u32::from_be_bytes(hdr)).map_err(|_| {
                FrameError::FrameTooLarge {
                    len: usize::MAX,
                    max_len: self.max_len,
                }
            })?;
            let _ = validate_len(len, self.max_len)?;
            let total = 4usize.checked_add(len).ok_or(FrameError::FrameTooLarge {
                len,
                max_len: self.max_len,
            })?;
            let remaining_in_buf = self.buf.len() - buf_pos;
            if remaining_in_buf >= total {
                buf_pos += total;
            } else {
                let need = total - remaining_in_buf;
                let take = need.min(bytes.len() - cursor);
                cursor += take;
                if take < need {
                    self.buf.extend_from_slice(bytes);
                    return Ok(());
                }
                buf_pos = self.buf.len();
                break;
            }
        }

        // If a partial header (< 4 bytes) sits at the tail of self.buf, complete & validate it first.
        let partial = self.buf.len().saturating_sub(buf_pos);
        if partial > 0 && partial < 4 {
            if partial + (bytes.len() - cursor) < 4 {
                self.buf.extend_from_slice(bytes);
                return Ok(());
            }
            let need_hdr = 4 - partial;
            let mut hdr = [0u8; 4];
            hdr[..partial].copy_from_slice(&self.buf[buf_pos..]);
            hdr[partial..4].copy_from_slice(&bytes[cursor..cursor + need_hdr]);
            let len = usize::try_from(u32::from_be_bytes(hdr)).map_err(|_| {
                FrameError::FrameTooLarge {
                    len: usize::MAX,
                    max_len: self.max_len,
                }
            })?;
            let _ = validate_len(len, self.max_len)?;
            let take_body = len.min(bytes.len() - (cursor + need_hdr));
            cursor += need_hdr + take_body;
            if take_body < len {
                self.buf.extend_from_slice(bytes);
                return Ok(());
            }
        }

        // Walk all remaining frames starting inside `bytes`, validating each header before accepting it.
        while bytes.len() - cursor >= 4 {
            let hdr = [
                bytes[cursor],
                bytes[cursor + 1],
                bytes[cursor + 2],
                bytes[cursor + 3],
            ];
            let len = usize::try_from(u32::from_be_bytes(hdr)).map_err(|_| {
                FrameError::FrameTooLarge {
                    len: usize::MAX,
                    max_len: self.max_len,
                }
            })?;
            let _ = validate_len(len, self.max_len)?;
            let total = 4usize.checked_add(len).ok_or(FrameError::FrameTooLarge {
                len,
                max_len: self.max_len,
            })?;
            if bytes.len() - cursor < total {
                break;
            }
            cursor += total;
        }

        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    /// Attempts to decode the next complete frame from the buffer.
    ///
    /// Returns `Ok(None)` when more bytes are needed. Rejects invalid header
    /// lengths before allocating or waiting for the remainder of the frame.
    /// Always drains a complete valid-length frame before returning a JSON
    /// decode error so subsequent valid frames remain readable.
    pub fn try_next<T: DeserializeOwned>(&mut self) -> Result<Option<T>, FrameError> {
        if self.buf.len() < 4 {
            return Ok(None);
        }
        let header: [u8; 4] = [self.buf[0], self.buf[1], self.buf[2], self.buf[3]];
        let len_u32 = u32::from_be_bytes(header);
        let len = usize::try_from(len_u32).map_err(|_| FrameError::FrameTooLarge {
            len: usize::MAX,
            max_len: self.max_len,
        })?;
        let _ = validate_len(len, self.max_len)?;
        let total = 4usize.checked_add(len).ok_or(FrameError::FrameTooLarge {
            len,
            max_len: self.max_len,
        })?;
        if self.buf.len() < total {
            return Ok(None);
        }
        let result = serde_json::from_slice(&self.buf[4..total]);
        self.buf.drain(..total);
        Ok(Some(result?))
    }
}
