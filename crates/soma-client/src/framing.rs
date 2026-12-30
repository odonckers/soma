//! Async Synapse Wire v1 frame reader and writer backed by `synapse::framing::FrameDecoder`.

use serde::Serialize;
use serde::de::DeserializeOwned;
use synapse::framing::{FrameDecoder, FrameError, MAX_HELLO_BYTES, encode_frame};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::ClientError;

const READ_CHUNK_SIZE: usize = 8_192;

/// Async writer for length-prefixed Synapse JSON frames.
pub struct FrameWriter<W> {
    inner: W,
    max_len: usize,
}

impl<W: AsyncWrite + Unpin> FrameWriter<W> {
    /// Creates a new writer enforcing `max_len` per frame.
    pub fn new(inner: W, max_len: usize) -> Self {
        Self { inner, max_len }
    }

    /// Updates the maximum permitted frame size (e.g., after `ServerHello`).
    pub fn set_max_len(&mut self, max_len: usize) {
        self.max_len = max_len;
    }

    /// Encodes and writes a single Synapse frame, then flushes the underlying stream.
    pub async fn send<T: Serialize>(&mut self, value: &T) -> Result<(), ClientError> {
        let bytes = self.encode(value)?;
        self.inner.write_all(&bytes).await?;
        self.inner.flush().await?;
        Ok(())
    }

    /// Encodes a single Synapse frame according to the active `max_len`.
    pub fn encode<T: Serialize>(&self, value: &T) -> Result<Vec<u8>, ClientError> {
        Ok(encode_frame(value, self.max_len)?)
    }

    /// Mutable reference to the underlying async writer for cancel-safe partial writes.
    pub fn inner_mut(&mut self) -> &mut W {
        &mut self.inner
    }
}

/// Async reader for length-prefixed Synapse JSON frames.
///
/// Uses `FrameDecoder::push_one` while in pre-auth handshake mode so coalesced
/// post-auth frames larger than `MAX_HELLO_BYTES` remain untouched until
/// `set_max_len` is called after `ServerHello`.
pub struct FrameReader<R> {
    inner: R,
    decoder: FrameDecoder,
    pending: Vec<u8>,
    pre_auth: bool,
    scratch: [u8; READ_CHUNK_SIZE],
}

impl<R: AsyncRead + Unpin> FrameReader<R> {
    /// Creates a new reader starting in pre-auth mode (`MAX_HELLO_BYTES`).
    pub fn new_pre_auth(inner: R) -> Self {
        Self {
            inner,
            decoder: FrameDecoder::new(MAX_HELLO_BYTES),
            pending: Vec::new(),
            pre_auth: true,
            scratch: [0u8; READ_CHUNK_SIZE],
        }
    }

    /// Switches the reader into post-auth mode with the negotiated frame limit.
    pub fn enter_post_auth(&mut self, max_len: usize) -> Result<(), ClientError> {
        self.decoder.set_max_len(max_len);
        self.pre_auth = false;
        if !self.pending.is_empty() {
            let leftover = std::mem::take(&mut self.pending);
            self.decoder.push(&leftover)?;
        }
        Ok(())
    }

    /// Reads and decodes the next frame, returning `Ok(None)` on clean EOF at a frame boundary.
    pub async fn next_frame<T: DeserializeOwned>(&mut self) -> Result<Option<T>, ClientError> {
        loop {
            match self.decoder.try_next::<T>() {
                Ok(Some(frame)) => return Ok(Some(frame)),
                Ok(None) => {}
                Err(FrameError::Json(err)) => {
                    return Err(ClientError::Frame(FrameError::Json(err)));
                }
                Err(other) => return Err(ClientError::Frame(other)),
            }

            if self.pre_auth && !self.pending.is_empty() {
                let raw = std::mem::take(&mut self.pending);
                let tail = self.decoder.push_one(&raw)?;
                if !tail.is_empty() {
                    self.pending.extend_from_slice(tail);
                }
                continue;
            }

            let n = self.inner.read(&mut self.scratch).await?;
            if n == 0 {
                if self.decoder.buffered_len() == 0 && self.pending.is_empty() {
                    return Ok(None);
                }
                return Err(ClientError::Frame(FrameError::UnexpectedEof));
            }

            let chunk = &self.scratch[..n];
            if self.pre_auth {
                let tail = self.decoder.push_one(chunk)?;
                if !tail.is_empty() {
                    self.pending.extend_from_slice(tail);
                }
            } else {
                self.decoder.push(chunk)?;
            }
        }
    }
}
