//! Non-blocking degradation helpers for when `engramd` is unreachable or stalled.
//!
//! Security and protocol failures (`Forbidden`, `Unauthenticated`, `VersionMismatch`,
//! `WrongService`, TLS pin mismatch) always propagate as hard errors.

use std::time::{Duration, Instant};

use synapse::engram::priming::{PrimeAnswer, PrimeRequest};
use synapse::engram::{EngramRequest, EngramResponse, MemoryRecord, ScopeAssertion};
use synapse::error::{ErrorCode, ErrorFrame};

use crate::connection::{ClientError, EngramClient};

/// Outcome of [`prime_or_degrade`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrimeOutcome {
    /// Priming succeeded within deadline.
    Primed(Box<PrimeAnswer>),
    /// `engramd` was unreachable, disconnected, or timed out; turn proceeds with empty priming.
    Degraded { reason: String, elapsed: Duration },
}

/// Calls `prime` with an explicit deadline, degrading cleanly on offline/timeout failures
/// while propagating security and protocol errors.
pub async fn prime_or_degrade(
    client: Option<&EngramClient>,
    request: PrimeRequest,
    assertion: Option<&ScopeAssertion>,
    timeout_override: Option<Duration>,
) -> Result<PrimeOutcome, ClientError> {
    let start = Instant::now();
    let Some(c) = client else {
        return Ok(PrimeOutcome::Degraded {
            reason: "engramd client unavailable".to_owned(),
            elapsed: start.elapsed(),
        });
    };

    match c.prime(request, assertion, timeout_override).await {
        Ok(ans) => Ok(PrimeOutcome::Primed(Box::new(ans))),
        Err(err) if err.is_degradable() => Ok(PrimeOutcome::Degraded {
            reason: err.to_string(),
            elapsed: start.elapsed(),
        }),
        Err(err) => Err(err),
    }
}

/// Calls `remember` and returns `Ok(None)` on offline/timeout failures, while
/// propagating security/protocol errors.
pub async fn remember_or_degrade(
    client: Option<&EngramClient>,
    req: EngramRequest,
    assertion: Option<&ScopeAssertion>,
) -> Result<Option<MemoryRecord>, ClientError> {
    let Some(c) = client else {
        return Ok(None);
    };
    match c.remember(req, assertion).await {
        Ok(mem) => Ok(Some(mem)),
        Err(err) if err.is_degradable() => Ok(None),
        Err(err) => Err(err),
    }
}

/// Maps offline/unreachable errors on document gateway calls to `ErrorCode::EngramUnavailable`.
pub async fn doc_gateway_call(
    client: Option<&EngramClient>,
    req: EngramRequest,
    assertion: Option<&ScopeAssertion>,
) -> Result<EngramResponse, ClientError> {
    let Some(c) = client else {
        return Err(ClientError::Server(ErrorFrame::connection(
            ErrorCode::EngramUnavailable,
            "engramd is offline",
        )));
    };
    match c.call(req, assertion).await {
        Ok(resp) => Ok(resp),
        Err(err) if err.is_degradable() => Err(ClientError::Server(ErrorFrame::connection(
            ErrorCode::EngramUnavailable,
            err.to_string(),
        ))),
        Err(err) => Err(err),
    }
}
