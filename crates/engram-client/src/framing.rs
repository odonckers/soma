//! Async length-prefixed Synapse frame I/O helpers.

use synapse::engram::{EngramClientFrame, EngramServerFrame};
use synapse::framing::{FrameDecoder, MAX_FRAME_BYTES, encode_frame};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Encodes and flushes a single [`EngramClientFrame`].
pub async fn write_client_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &EngramClientFrame,
    max_len: usize,
) -> Result<(), String> {
    let bytes = encode_frame(frame, max_len).map_err(|e| e.to_string())?;
    writer.write_all(&bytes).await.map_err(|e| e.to_string())?;
    writer.flush().await.map_err(|e| e.to_string())
}

/// Reads the next complete [`EngramServerFrame`] from `reader`.
pub async fn read_server_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    decoder: &mut FrameDecoder,
    scratch: &mut [u8],
    single_frame_limit: bool,
) -> Result<EngramServerFrame, String> {
    loop {
        if let Some(frame) = decoder
            .try_next::<EngramServerFrame>()
            .map_err(|e| e.to_string())?
        {
            return Ok(frame);
        }
        let n = reader.read(scratch).await.map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("connection closed by engramd".to_owned());
        }
        if single_frame_limit {
            let _ = decoder
                .push_one(&scratch[..n])
                .map_err(|e| e.to_string())?;
        } else {
            decoder.push(&scratch[..n]).map_err(|e| e.to_string())?;
        }
    }
}

/// Convenience helper for sending a frame under the post-auth [`MAX_FRAME_BYTES`] limit.
pub async fn write_post_auth_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &EngramClientFrame,
) -> Result<(), String> {
    write_client_frame(writer, frame, MAX_FRAME_BYTES).await
}
