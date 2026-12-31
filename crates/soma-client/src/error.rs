//! Error types returned by `soma-client`.

use std::fmt;
use std::io;

use synapse::error::ErrorFrame;
use synapse::framing::FrameError;
use synapse::handshake::HandshakeError;
use synapse::ids::HostId;

/// Errors returned by `soma-client` operations.
#[derive(Debug)]
pub enum ClientError {
    /// Underlying socket or stream I/O error.
    Transport(io::Error),
    /// Synapse framing encode/decode error.
    Frame(FrameError),
    /// Synapse handshake or pairing validation error.
    Handshake(HandshakeError),
    /// Error frame returned by `somad` (request-scoped or connection-fatal).
    Server(ErrorFrame),
    /// Wire protocol violation or unexpected response variant.
    Protocol(String),
    /// TLS configuration or certificate verification error.
    Tls(String),
    /// Connection dropped before the operation completed.
    Disconnected,
    /// Operation timed out waiting for the server.
    Timeout,
    /// Server mutual pairing proof verification failed.
    InvalidPairingProof,
    /// Requested host is not registered in the multi-host manager.
    UnknownHost(HostId),
    /// Requested endpoint key is not registered in the multi-host manager.
    UnknownEndpoint(String),
    /// Client or connection has been closed.
    Closed,
    /// In-flight request was dropped by the two-layer revocation fence after `VisibilityRevoked`.
    RevocationFenced,
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(err) => write!(f, "transport error: {err}"),
            Self::Frame(err) => write!(f, "frame error: {err}"),
            Self::Handshake(err) => write!(
                f,
                "handshake error ({}): {}",
                err.code.as_str(),
                err.message
            ),
            Self::Server(frame) => {
                write!(
                    f,
                    "server error ({}): {}",
                    frame.code.as_str(),
                    frame.message
                )
            }
            Self::Protocol(msg) => write!(f, "protocol error: {msg}"),
            Self::Tls(msg) => write!(f, "tls error: {msg}"),
            Self::Disconnected => f.write_str("connection disconnected"),
            Self::Timeout => f.write_str("request timed out"),
            Self::InvalidPairingProof => f.write_str("server pairing proof verification failed"),
            Self::UnknownHost(host_id) => write!(f, "unknown host {host_id}"),
            Self::UnknownEndpoint(key) => write!(f, "unknown endpoint '{key}'"),
            Self::Closed => f.write_str("client is closed"),
            Self::RevocationFenced => {
                f.write_str("request dropped by client revocation fence after visibility change")
            }
        }
    }
}

impl std::error::Error for ClientError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Transport(err) => Some(err),
            Self::Frame(err) => Some(err),
            Self::Server(_)
            | Self::Handshake(_)
            | Self::Protocol(_)
            | Self::Tls(_)
            | Self::Disconnected
            | Self::Timeout
            | Self::InvalidPairingProof
            | Self::UnknownHost(_)
            | Self::UnknownEndpoint(_)
            | Self::Closed
            | Self::RevocationFenced => None,
        }
    }
}

impl From<io::Error> for ClientError {
    fn from(err: io::Error) -> Self {
        Self::Transport(err)
    }
}

impl From<FrameError> for ClientError {
    fn from(err: FrameError) -> Self {
        Self::Frame(err)
    }
}

impl From<HandshakeError> for ClientError {
    fn from(err: HandshakeError) -> Self {
        Self::Handshake(err)
    }
}

impl From<ErrorFrame> for ClientError {
    fn from(err: ErrorFrame) -> Self {
        Self::Server(err)
    }
}
