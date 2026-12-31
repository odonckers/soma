//! Normalized error type for [`crate::TrackerProvider`] operations.

use synapse::error::ErrorCode;
use thiserror::Error;

/// Error returned by tracker providers.
#[derive(Debug, Error)]
#[error("{message}")]
pub struct TrackerError {
    pub code: ErrorCode,
    pub message: String,
    pub retry_after_ms: Option<u64>,
    pub upstream_version: Option<String>,
    /// True when an upstream create request failed after possibly being committed (timeout/drop).
    pub outcome_unknown: bool,
}

impl TrackerError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            retry_after_ms: None,
            upstream_version: None,
            outcome_unknown: false,
        }
    }

    pub fn unsupported(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::UnsupportedCapability, message)
    }

    pub fn malformed(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Malformed, message)
    }

    pub fn unavailable(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Unavailable, message)
    }

    pub fn timed_out(message: impl Into<String>) -> Self {
        Self {
            code: ErrorCode::TimedOut,
            message: message.into(),
            retry_after_ms: None,
            upstream_version: None,
            outcome_unknown: true,
        }
    }

    pub fn rate_limited(message: impl Into<String>, retry_after_ms: Option<u64>) -> Self {
        Self {
            code: ErrorCode::Unavailable,
            message: message.into(),
            retry_after_ms,
            upstream_version: None,
            outcome_unknown: false,
        }
    }

    pub fn revision_conflict(message: impl Into<String>, upstream_version: Option<String>) -> Self {
        Self {
            code: ErrorCode::RevisionConflict,
            message: message.into(),
            retry_after_ms: None,
            upstream_version,
            outcome_unknown: false,
        }
    }

    pub fn unauthenticated(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Unauthenticated, message)
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Forbidden, message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::NotFound, message)
    }
}
