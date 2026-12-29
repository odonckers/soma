//! Shared wire envelope structs composed by `somad` and `engramd` frame enums.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::ids::{RequestId, Sequence, SubscriptionId};
use crate::replay::ResyncReason;

/// Generic RPC request envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RequestEnvelope<T> {
    /// Unique request identifier correlated in the response or error frame.
    pub id: RequestId,
    /// Domain-specific request payload.
    pub body: T,
}

/// Generic RPC response envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ResponseEnvelope<T> {
    /// Matching request identifier.
    pub id: RequestId,
    /// Domain-specific response payload.
    pub body: T,
}

/// Generic subscription snapshot envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SnapshotEnvelope<T> {
    /// Target subscription identifier.
    pub subscription_id: SubscriptionId,
    /// Authoritative sequence number this snapshot reflects (`None` for an empty log).
    #[serde(default)]
    pub at_sequence: Option<Sequence>,
    /// Domain-specific snapshot payload.
    pub body: T,
}

/// Generic sparse event-log envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct EventEnvelope<T> {
    /// Target subscription identifier.
    pub subscription_id: SubscriptionId,
    /// Previous visible sequence number for sparse continuity checking.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<Sequence>,
    /// Monotonic event sequence number.
    pub sequence: Sequence,
    /// Domain-specific event payload.
    pub body: T,
}

/// Server signal requiring a subscription to discard cached state and resync.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ResyncFrame {
    /// Target subscription identifier.
    pub subscription_id: SubscriptionId,
    /// Reason resynchronization is required.
    pub reason: ResyncReason,
    /// Current authoritative high-water sequence, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub high_water: Option<Sequence>,
}

/// Client or server keepalive ping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PingFrame {
    /// Opaque nonce echoed back in `PongFrame`.
    pub nonce: u64,
}

/// Keepalive pong matching a prior `PingFrame`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PongFrame {
    /// Echoed nonce.
    pub nonce: u64,
}

/// Acknowledgment that a subscription was established.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SubscribedAck {
    /// Assigned subscription identifier.
    pub subscription_id: SubscriptionId,
    /// `true` if the server resumed from the client's cursor; `false` if sending a snapshot.
    pub resumed: bool,
}

/// Acknowledgment that a subscription was closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct UnsubscribedAck {
    /// Closed subscription identifier.
    pub subscription_id: SubscriptionId,
}
