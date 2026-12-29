//! Transport listeners and peer/client security layers (`LocalUnixOwner`, Tailscale, `PairedTls`, `PeerTls`).

pub mod paired_tls;
pub mod peer_tls;
pub mod tailscale;
pub mod unix;

use std::time::Duration;

use synapse::error::{ErrorCode, ErrorFrame};
use synapse::framing::{FrameDecoder, FrameError, MAX_HELLO_BYTES, encode_frame};
use synapse::handshake::ClientHello;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Pre-authentication handshake deadline.
pub const HANDSHAKE_DEADLINE: Duration = Duration::from_secs(10);

/// Reads a single pre-auth `ClientHello` frame using `FrameDecoder::push_one` at `MAX_HELLO_BYTES`.
pub async fn read_hello_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    decoder: &mut FrameDecoder,
) -> Result<(ClientHello, Vec<u8>), ErrorFrame> {
    let mut chunk = [0u8; 1024];
    loop {
        if let Some(hello) = decoder
            .try_next::<ClientHello>()
            .map_err(frame_err_to_wire)?
        {
            return Ok((hello, Vec::new()));
        }
        let n = reader.read(&mut chunk).await.map_err(|e| {
            ErrorFrame::connection(ErrorCode::Malformed, format!("handshake read error: {e}"))
        })?;
        if n == 0 {
            return Err(ErrorFrame::connection(
                ErrorCode::HelloRequired,
                "connection closed before ClientHello",
            ));
        }
        let trailing = decoder.push_one(&chunk[..n]).map_err(frame_err_to_wire)?;
        if let Some(hello) = decoder
            .try_next::<ClientHello>()
            .map_err(frame_err_to_wire)?
        {
            return Ok((hello, trailing.to_vec()));
        }
    }
}

/// Writes a single serialized frame to an async writer.
pub async fn write_async_frame<W: AsyncWrite + Unpin, T: serde::Serialize>(
    writer: &mut W,
    value: &T,
    max_len: usize,
) -> std::io::Result<()> {
    let bytes = encode_frame(value, max_len)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    writer.write_all(&bytes).await?;
    writer.flush().await
}

/// Maps a framing error to a connection-fatal Synapse `ErrorFrame`.
pub fn frame_err_to_wire(err: FrameError) -> ErrorFrame {
    match err {
        FrameError::FrameTooLarge { len, max_len } => ErrorFrame::connection(
            ErrorCode::FrameTooLarge,
            format!("frame length {len} exceeds maximum {max_len}"),
        ),
        other => ErrorFrame::connection(ErrorCode::Malformed, other.to_string()),
    }
}

/// Creates a fresh pre-auth decoder enforcing `MAX_HELLO_BYTES`.
pub fn pre_auth_decoder() -> FrameDecoder {
    FrameDecoder::new(MAX_HELLO_BYTES)
}
