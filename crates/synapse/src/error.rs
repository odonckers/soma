//! Wire error codes and `ErrorFrame` definitions for Synapse.

use std::borrow::Cow;
use std::fmt;

use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::ids::RequestId;

/// Canonical Synapse wire error codes, with forward-compatible `Other(String)`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ErrorCode {
    /// Connection sent a non-hello frame before completing handshake.
    HelloRequired,
    /// Wire major version does not match the server's supported major version.
    VersionMismatch,
    /// Client requested `somad` on an `engramd` endpoint or vice versa.
    WrongService,
    /// Missing or invalid authentication credential.
    Unauthenticated,
    /// Pairing code or mutual HMAC proof was invalid or expired.
    InvalidPairingCode,
    /// Frame exceeded the active pre-auth or post-auth size limit.
    FrameTooLarge,
    /// Unknown RPC method name.
    UnknownMethod,
    /// Requested capability is not offered or negotiated on this connection.
    UnsupportedCapability,
    /// Caller lacks permission to perform the operation.
    Forbidden,
    /// Target resource does not exist (or is hidden by visibility isolation).
    NotFound,
    /// Optimistic concurrency `base_revision` did not match current revision.
    RevisionConflict,
    /// `CommandId` was already used with different request parameters.
    CommandIdTaken,
    /// Client supplied a server-reserved `UUIDv5` `CommandId`.
    ReservedCommandId,
    /// Approval expired before the decision could be applied.
    ApprovalExpired,
    /// Document or resource scope did not match the target operation.
    ScopeMismatch,
    /// Attempted write against a read-only mounted directory.
    MountReadOnly,
    /// `somad` could not reach the backing `engramd` instance.
    EngramUnavailable,
    /// Transient unavailability.
    Unavailable,
    /// Operation timed out before completion.
    TimedOut,
    /// Request or payload violated wire format or validation rules.
    Malformed,
    /// Unspecified internal server error.
    Internal,
    /// Forward-compatible unknown error code from a newer server.
    Other(String),
}

impl ErrorCode {
    const KNOWN: &[(&str, Self)] = &[
        ("hello_required", Self::HelloRequired),
        ("version_mismatch", Self::VersionMismatch),
        ("wrong_service", Self::WrongService),
        ("unauthenticated", Self::Unauthenticated),
        ("invalid_pairing_code", Self::InvalidPairingCode),
        ("frame_too_large", Self::FrameTooLarge),
        ("unknown_method", Self::UnknownMethod),
        ("unsupported_capability", Self::UnsupportedCapability),
        ("forbidden", Self::Forbidden),
        ("not_found", Self::NotFound),
        ("revision_conflict", Self::RevisionConflict),
        ("command_id_taken", Self::CommandIdTaken),
        ("reserved_command_id", Self::ReservedCommandId),
        ("approval_expired", Self::ApprovalExpired),
        ("scope_mismatch", Self::ScopeMismatch),
        ("mount_read_only", Self::MountReadOnly),
        ("engram_unavailable", Self::EngramUnavailable),
        ("unavailable", Self::Unavailable),
        ("timed_out", Self::TimedOut),
        ("malformed", Self::Malformed),
        ("internal", Self::Internal),
    ];

    /// Returns the wire string representation of this error code.
    pub fn as_str(&self) -> &str {
        match self {
            Self::HelloRequired => "hello_required",
            Self::VersionMismatch => "version_mismatch",
            Self::WrongService => "wrong_service",
            Self::Unauthenticated => "unauthenticated",
            Self::InvalidPairingCode => "invalid_pairing_code",
            Self::FrameTooLarge => "frame_too_large",
            Self::UnknownMethod => "unknown_method",
            Self::UnsupportedCapability => "unsupported_capability",
            Self::Forbidden => "forbidden",
            Self::NotFound => "not_found",
            Self::RevisionConflict => "revision_conflict",
            Self::CommandIdTaken => "command_id_taken",
            Self::ReservedCommandId => "reserved_command_id",
            Self::ApprovalExpired => "approval_expired",
            Self::ScopeMismatch => "scope_mismatch",
            Self::MountReadOnly => "mount_read_only",
            Self::EngramUnavailable => "engram_unavailable",
            Self::Unavailable => "unavailable",
            Self::TimedOut => "timed_out",
            Self::Malformed => "malformed",
            Self::Internal => "internal",
            Self::Other(s) => s.as_str(),
        }
    }

    /// Parses a wire string into an `ErrorCode`, preserving unknown strings in `Other`.
    pub fn from_wire(raw: &str) -> Self {
        for (name, variant) in Self::KNOWN {
            if raw == *name {
                return variant.clone();
            }
        }
        Self::Other(raw.to_owned())
    }

    /// Returns true if this error code is fatal at the connection level.
    pub fn is_connection_fatal(&self) -> bool {
        matches!(
            self,
            Self::HelloRequired
                | Self::VersionMismatch
                | Self::WrongService
                | Self::Unauthenticated
                | Self::InvalidPairingCode
                | Self::FrameTooLarge
        )
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for ErrorCode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ErrorCode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Ok(Self::from_wire(&raw))
    }
}

impl JsonSchema for ErrorCode {
    fn schema_name() -> Cow<'static, str> {
        Cow::Borrowed("ErrorCode")
    }

    fn json_schema(_gen: &mut SchemaGenerator) -> Schema {
        let known: Vec<serde_json::Value> = Self::KNOWN
            .iter()
            .map(|(name, _)| serde_json::Value::String((*name).to_owned()))
            .collect();
        json_schema!({
            "anyOf": [
                { "type": "string", "enum": known },
                { "type": "string" }
            ]
        })
    }
}

/// Wire error frame returned by `somad` or `engramd`.
///
/// When `id` is `None`, the error is fatal to the connection and the server
/// closes the stream after writing it. When `id` is `Some(req_id)`, only that
/// request failed and the connection remains open.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ErrorFrame {
    /// Request identifier correlated with the failure, or `None` for connection-level errors.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<RequestId>,
    /// Machine-readable error code.
    pub code: ErrorCode,
    /// Human-readable error detail.
    pub message: String,
    /// Whether retrying the operation later may succeed.
    pub retryable: bool,
}

impl ErrorFrame {
    /// Creates a connection-level fatal error frame (`id: None`).
    pub fn connection(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            id: None,
            code,
            message: message.into(),
            retryable: false,
        }
    }

    /// Creates a request-scoped error frame (`id: Some(req_id)`).
    pub fn request(
        id: RequestId,
        code: ErrorCode,
        message: impl Into<String>,
        retryable: bool,
    ) -> Self {
        Self {
            id: Some(id),
            code,
            message: message.into(),
            retryable,
        }
    }
}
