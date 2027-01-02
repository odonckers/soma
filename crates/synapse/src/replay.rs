//! Event-sourced cursor replay, subscription ordering, dense run-log gaps, and delta credits.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::handshake::{ServerHello, ServiceKind};
use crate::ids::{CertFingerprint, HostId, LogId, Sequence, WorkspaceId};
use crate::visibility::ConnectionRole;

/// Reason a server forces a client subscription to resynchronize from a fresh snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ResyncReason {
    /// Requested cursor fell behind the retained replay window.
    Behind,
    /// Replay backlog exceeded the server's inline catch-up budget.
    TooLarge,
    /// Caller visibility changed and prior cached state must be discarded.
    VisibilityRevoked,
    /// Server event log rotated to a new `LogId`.
    LogRotated,
}

/// Full identity binding stored alongside a client's resume cursor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CursorBinding {
    /// Service profile (`somad` or `engramd`).
    pub service: ServiceKind,
    /// Host identity.
    pub host_id: HostId,
    /// Pinned TLS certificate fingerprint (if connected over TLS).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_fingerprint: Option<CertFingerprint>,
    /// Durable event log incarnation identifier.
    pub log_id: LogId,
    /// Granted connection role.
    pub role: ConnectionRole,
    /// Authenticated principal identifier.
    pub principal: String,
    /// Last durably applied sequence number.
    pub sequence: Sequence,
    /// Active Profile ID bound to `Catalog` streams (prevents cross-Profile cursor collisions).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<Uuid>,
    /// Active workspace selection per host bound to `Catalog` streams.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub workspaces_by_host: BTreeMap<HostId, WorkspaceId>,
    /// Room roster revision bound to `GroupRoom` `Thread` streams.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roster_revision: Option<u64>,
    /// Policy generation bound to `GroupRoom` `Thread` streams.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_generation: Option<u64>,
}

/// Client decision when comparing a saved [`CursorBinding`] against a new [`ServerHello`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientResumeDecision {
    /// Binding matches and `high_water >= cursor.sequence`; safe to request delta replay.
    Resume,
    /// Binding matches, but server `high_water` is absent or lower than cursor; discard and snapshot.
    SnapshotOnly,
    /// Identity, TLS cert, log, role, or principal changed; discard ALL cached state,
    /// cursors, presence, and pending writes before resubscribing.
    DiscardAllAndSnapshot,
}

/// Evaluates whether a client may resume from `cursor` after receiving `hello`.
pub fn validate_client_resume(
    cursor: &CursorBinding,
    hello: &ServerHello,
    peer_tls_fingerprint: Option<&CertFingerprint>,
) -> ClientResumeDecision {
    if cursor.service != hello.service
        || cursor.host_id != hello.server.host_id
        || cursor.log_id != hello.log_id
        || cursor.role != hello.role
        || cursor.principal != hello.visibility.principal_id
        || cursor.tls_fingerprint.as_ref() != peer_tls_fingerprint
    {
        return ClientResumeDecision::DiscardAllAndSnapshot;
    }
    match hello.high_water {
        Some(hw) if hw >= cursor.sequence => ClientResumeDecision::Resume,
        _ => ClientResumeDecision::SnapshotOnly,
    }
}

/// Evaluates whether a client may resume a `Catalog` stream binding `(profile_id, workspaces_by_host)`.
pub fn validate_catalog_client_resume(
    cursor: &CursorBinding,
    hello: &ServerHello,
    peer_tls_fingerprint: Option<&CertFingerprint>,
    profile_id: Option<Uuid>,
    workspaces_by_host: &BTreeMap<HostId, WorkspaceId>,
) -> ClientResumeDecision {
    if cursor.profile_id != profile_id || &cursor.workspaces_by_host != workspaces_by_host {
        return ClientResumeDecision::DiscardAllAndSnapshot;
    }
    validate_client_resume(cursor, hello, peer_tls_fingerprint)
}

/// Evaluates whether a client may resume a `GroupRoom` `Thread` stream binding `(roster_revision, policy_generation)`.
pub fn validate_thread_client_resume(
    cursor: &CursorBinding,
    hello: &ServerHello,
    peer_tls_fingerprint: Option<&CertFingerprint>,
    roster_revision: Option<u64>,
    policy_generation: Option<u64>,
) -> ClientResumeDecision {
    if cursor.roster_revision != roster_revision || cursor.policy_generation != policy_generation {
        return ClientResumeDecision::DiscardAllAndSnapshot;
    }
    validate_client_resume(cursor, hello, peer_tls_fingerprint)
}

/// Server-side plan for handling a client's `after` cursor on subscribe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerResumePlan {
    /// Visibility check failed before sequence inspection; return `NotFound` without leaking sequence info.
    NotFound,
    /// Stream events strictly after `after`.
    ReplayAfter(Sequence),
    /// Send a fresh snapshot at `snapshot_at` because `after` is absent or evicted.
    SnapshotAt {
        snapshot_at: Option<Sequence>,
        reason: ResyncReason,
    },
}

/// Evaluates a server resume request.
///
/// Enforces visibility **before** inspecting sequence numbers so unauthorized callers
/// cannot probe `min_retained_seq` or `high_water`.
pub fn evaluate_server_resume(
    after: Option<Sequence>,
    min_retained_seq: Option<Sequence>,
    high_water: Option<Sequence>,
    is_visible: bool,
) -> ServerResumePlan {
    if !is_visible {
        return ServerResumePlan::NotFound;
    }
    let Some(cursor) = after else {
        return ServerResumePlan::SnapshotAt {
            snapshot_at: high_water,
            reason: ResyncReason::Behind,
        };
    };
    let Some(hw) = high_water else {
        return ServerResumePlan::SnapshotAt {
            snapshot_at: None,
            reason: ResyncReason::LogRotated,
        };
    };
    if cursor > hw {
        return ServerResumePlan::SnapshotAt {
            snapshot_at: Some(hw),
            reason: ResyncReason::LogRotated,
        };
    }
    if cursor < hw {
        let Some(min_seq) = min_retained_seq else {
            return ServerResumePlan::SnapshotAt {
                snapshot_at: Some(hw),
                reason: ResyncReason::Behind,
            };
        };
        if cursor.0.saturating_add(1) < min_seq.0 {
            return ServerResumePlan::SnapshotAt {
                snapshot_at: Some(hw),
                reason: ResyncReason::Behind,
            };
        }
    }
    ServerResumePlan::ReplayAfter(cursor)
}

/// Outcome of feeding a sparse subscription frame into [`SubscriptionStreamState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamStep {
    /// Frame was accepted and advanced `last_applied`.
    Apply,
    /// Duplicate or already-applied event; ignore without mutation.
    Duplicate,
    /// `event.previous` did not match `last_applied`; client must resubscribe with snapshot.
    GapResyncNeeded,
}

/// Tracks sparse event-log continuity for a single subscription.
///
/// Handles both arrival orders: `Snapshot` / `Event` arriving before or after
/// `Response(Subscribed { resumed })`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SubscriptionStreamState {
    subscribed_ack: bool,
    resumed: Option<bool>,
    last_applied: Option<Sequence>,
}

impl SubscriptionStreamState {
    /// Creates a new stream state with an optional initial cursor.
    pub fn new(initial_cursor: Option<Sequence>) -> Self {
        Self {
            subscribed_ack: false,
            resumed: None,
            last_applied: initial_cursor,
        }
    }

    /// Records arrival of `Response(Subscribed { resumed })`.
    pub fn on_subscribed(&mut self, resumed: bool) {
        self.subscribed_ack = true;
        self.resumed = Some(resumed);
    }

    /// Returns whether the subscription ack has been received.
    pub fn is_acknowledged(&self) -> bool {
        self.subscribed_ack
    }

    /// Returns whether the server reported a resumed delta stream, if acknowledged.
    pub fn resumed(&self) -> Option<bool> {
        self.resumed
    }

    /// Returns the last durably applied sequence number.
    pub fn last_applied(&self) -> Option<Sequence> {
        self.last_applied
    }

    /// Records a snapshot anchored at `at_sequence` (`None` for an empty log).
    pub fn on_snapshot(&mut self, at_sequence: Option<Sequence>) -> StreamStep {
        match (self.last_applied, at_sequence) {
            (Some(_), None) => StreamStep::Duplicate,
            (Some(last), Some(seq)) if seq < last => StreamStep::Duplicate,
            (_, next) => {
                self.last_applied = next;
                StreamStep::Apply
            }
        }
    }

    /// Validates and advances the sparse log chain (`previous -> sequence`).
    pub fn on_event(&mut self, previous: Option<Sequence>, sequence: Sequence) -> StreamStep {
        match self.last_applied {
            None => {
                // Without a base snapshot/cursor, only an empty-log head event (previous == None) is valid.
                if previous.is_some() {
                    return StreamStep::GapResyncNeeded;
                }
            }
            Some(last) => {
                if sequence <= last {
                    return StreamStep::Duplicate;
                }
                if previous != Some(last) {
                    return StreamStep::GapResyncNeeded;
                }
            }
        }
        self.last_applied = Some(sequence);
        StreamStep::Apply
    }
}

/// Outcome of recording a dense per-run log sequence number (`1..`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunLogStep {
    /// Sequence appended in order.
    Apply,
    /// Duplicate sequence already seen (including below eviction boundary).
    Duplicate,
    /// Missing contiguous range `(start..=end)` detected before `run_seq`.
    Gap { start: u64, end: u64 },
}

/// Tracks dense per-run log sequences (`run_seq: 1..`) across bounded head eviction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DenseRunLogTracker {
    evicted_through: u64,
    highest_seen: u64,
    missing: Vec<(u64, u64)>,
}

impl Default for DenseRunLogTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl DenseRunLogTracker {
    /// Creates an empty tracker starting before sequence `1`.
    pub fn new() -> Self {
        Self {
            evicted_through: 0,
            highest_seen: 0,
            missing: Vec::new(),
        }
    }

    /// Marks sequences `1..=through_seq` as evicted from the visible buffer.
    ///
    /// Evicted sequences are still treated as duplicates on replay, and any missing
    /// ranges fully covered by eviction are pruned.
    pub fn evict_through(&mut self, through_seq: u64) {
        if through_seq > self.evicted_through {
            self.evicted_through = through_seq;
        }
        let mut next = Vec::with_capacity(self.missing.len());
        for (start, end) in self.missing.drain(..) {
            if end <= self.evicted_through {
                continue;
            }
            next.push((start.max(self.evicted_through + 1), end));
        }
        self.missing = next;
    }

    /// Returns currently known missing contiguous ranges `(start..=end)`.
    pub fn missing_ranges(&self) -> &[(u64, u64)] {
        &self.missing
    }

    /// Total count of currently unavailable events across missing ranges.
    pub fn unavailable_count(&self) -> u64 {
        self.missing
            .iter()
            .map(|(s, e)| e.saturating_sub(*s).saturating_add(1))
            .sum()
    }

    /// Records receipt of a `run_seq` (1-indexed).
    pub fn observe(&mut self, run_seq: u64) -> RunLogStep {
        if run_seq == 0 || run_seq <= self.evicted_through {
            return RunLogStep::Duplicate;
        }
        if run_seq <= self.highest_seen {
            if let Some(pos) = self
                .missing
                .iter()
                .position(|(s, e)| run_seq >= *s && run_seq <= *e)
            {
                let (s, e) = self.missing.remove(pos);
                if run_seq > s {
                    self.missing.insert(pos, (s, run_seq - 1));
                    if run_seq < e {
                        self.missing.insert(pos + 1, (run_seq + 1, e));
                    }
                } else if run_seq < e {
                    self.missing.insert(pos, (run_seq + 1, e));
                }
                return RunLogStep::Apply;
            }
            return RunLogStep::Duplicate;
        }
        let expected = self.highest_seen + 1;
        if run_seq > expected {
            let start = expected.max(self.evicted_through + 1);
            let end = run_seq - 1;
            self.highest_seen = run_seq;
            if start <= end {
                self.missing.push((start, end));
                return RunLogStep::Gap { start, end };
            }
            return RunLogStep::Apply;
        }
        self.highest_seen = run_seq;
        RunLogStep::Apply
    }
}

/// Errors returned by [`CreditWindow`] arithmetic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CreditError {
    /// Granting additional credits would overflow `u32::MAX`.
    Overflow,
}

/// Per-subscription credit window gating ephemeral `TurnDelta` frames.
///
/// Durable `Event` frames are never gated by credits; when credits reach `0`,
/// ephemeral deltas are dropped without queueing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CreditWindow {
    remaining: u32,
}

impl CreditWindow {
    /// Creates a credit window with an initial allowance.
    pub fn new(initial: u32) -> Self {
        Self { remaining: initial }
    }

    /// Returns remaining ephemeral delta credits.
    pub fn remaining(self) -> u32 {
        self.remaining
    }

    /// Adds credits, rejecting `u32` overflow.
    pub fn grant(&mut self, amount: u32) -> Result<u32, CreditError> {
        let next = self
            .remaining
            .checked_add(amount)
            .ok_or(CreditError::Overflow)?;
        self.remaining = next;
        Ok(next)
    }

    /// Attempts to consume 1 credit for an ephemeral `TurnDelta`.
    ///
    /// Returns `true` if the delta may be emitted, or `false` to drop it.
    pub fn try_consume_delta(&mut self) -> bool {
        if self.remaining == 0 {
            return false;
        }
        self.remaining -= 1;
        true
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn proof_evaluate_server_resume_visibility_before_sequence_oracle() {
        let after = if kani::any() {
            Some(Sequence(kani::any()))
        } else {
            None
        };
        let min_retained = if kani::any() {
            Some(Sequence(kani::any()))
        } else {
            None
        };
        let high_water = if kani::any() {
            Some(Sequence(kani::any()))
        } else {
            None
        };
        assert_eq!(
            evaluate_server_resume(after, min_retained, high_water, false),
            ServerResumePlan::NotFound
        );
    }

    #[kani::proof]
    fn proof_credit_window_no_overflow() {
        let initial: u32 = kani::any();
        let grant_amt: u32 = kani::any();
        let mut window = CreditWindow::new(initial);
        match window.grant(grant_amt) {
            Ok(next) => {
                assert_eq!(next, initial + grant_amt);
                assert_eq!(window.remaining(), next);
            }
            Err(CreditError::Overflow) => {
                assert!(initial.checked_add(grant_amt).is_none());
                assert_eq!(window.remaining(), initial);
            }
        }
        let before = window.remaining();
        if before == 0 {
            assert!(!window.try_consume_delta());
            assert_eq!(window.remaining(), 0);
        } else {
            assert!(window.try_consume_delta());
            assert_eq!(window.remaining(), before - 1);
        }
    }
}
