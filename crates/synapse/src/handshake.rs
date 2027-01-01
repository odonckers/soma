//! Handshake, capability negotiation, and mutual HMAC-SHA256 pairing proofs for Synapse.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::fmt;

use hmac::{Hmac, Mac};
use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::Sha256;

use crate::error::ErrorCode;
use crate::ids::{AgentSlug, CertFingerprint, DaemonName, HostId, LogId, Sequence};
use crate::visibility::{ConnectionRole, MindScope};

type HmacSha256 = Hmac<Sha256>;

/// Crockford base32 alphabet used for human-entered pairing codes.
pub const PAIRING_ALPHABET: &[u8] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Wire major version for Synapse v0.1.
pub const WIRE_MAJOR: u32 = 1;

/// Default heartbeat interval advertised in `ServerHello`.
pub const DEFAULT_HEARTBEAT_MS: u64 = 15_000;

/// Disjoint service profiles transported over Synapse Wire v1.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ServiceKind {
    /// Core live orchestration daemon (`somad`).
    Somad,
    /// Standalone Markdown memory, priming, and dual-scope document service (`engramd`).
    Engramd,
}

/// Capability flags negotiated during handshake (with forward-compatible `Other(String)`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Capability {
    SomadCore,
    Workflows,
    StagedIssues,
    IssueProperties,
    InboxGrouping,
    ApprovalsIdempotent,
    CursorReplay,
    TurnStreamingCredit,
    Squads,
    Autopilots,
    PeerHandoffs,
    DevicePairing,
    ActivityQuery,
    BotHarnessOverrides,
    EngramDocGateway,
    EngramTerminologyGateway,
    EngramMountedDocs,
    EngramWorkspaceDocs,
    EngramTerminology,
    EngramMemories,
    EngramRecall,
    EngramPriming,
    EngramImportExport,
    EngramSupersede,
    EngramSpacedUse,
    EngramTriggers,
    EngramDream,
    EngramWorkingSelf,
    EngramActiveClock,
    EngramCursorReplay,
    InviteOnboarding,
    FederatedCatalog,
    VaultOwnershipQuery,
    PolicyEpochFence,
    ExternalTrackers,
    ProfilesSpaces,
    GroupChatPairing,
    RunObservability,
    /// Forward-compatible unknown capability from a newer client or server.
    Other(String),
}

impl Capability {
    const KNOWN: &[(&str, Self)] = &[
        ("somad_core", Self::SomadCore),
        ("workflows", Self::Workflows),
        ("staged_issues", Self::StagedIssues),
        ("issue_properties", Self::IssueProperties),
        ("inbox_grouping", Self::InboxGrouping),
        ("approvals_idempotent", Self::ApprovalsIdempotent),
        ("cursor_replay", Self::CursorReplay),
        ("turn_streaming_credit", Self::TurnStreamingCredit),
        ("squads", Self::Squads),
        ("autopilots", Self::Autopilots),
        ("peer_handoffs", Self::PeerHandoffs),
        ("device_pairing", Self::DevicePairing),
        ("activity_query", Self::ActivityQuery),
        ("bot_harness_overrides", Self::BotHarnessOverrides),
        ("engram_doc_gateway", Self::EngramDocGateway),
        ("engram_terminology_gateway", Self::EngramTerminologyGateway),
        ("engram_mounted_docs", Self::EngramMountedDocs),
        ("engram_workspace_docs", Self::EngramWorkspaceDocs),
        ("engram_terminology", Self::EngramTerminology),
        ("engram_memories", Self::EngramMemories),
        ("engram_recall", Self::EngramRecall),
        ("engram_priming", Self::EngramPriming),
        ("engram_import_export", Self::EngramImportExport),
        ("engram_supersede", Self::EngramSupersede),
        ("engram_spaced_use", Self::EngramSpacedUse),
        ("engram_triggers", Self::EngramTriggers),
        ("engram_dream", Self::EngramDream),
        ("engram_working_self", Self::EngramWorkingSelf),
        ("engram_active_clock", Self::EngramActiveClock),
        ("engram_cursor_replay", Self::EngramCursorReplay),
        ("invite_onboarding", Self::InviteOnboarding),
        ("federated_catalog", Self::FederatedCatalog),
        ("vault_ownership_query", Self::VaultOwnershipQuery),
        ("policy_epoch_fence", Self::PolicyEpochFence),
        ("external_trackers", Self::ExternalTrackers),
        ("profiles_spaces", Self::ProfilesSpaces),
        ("group_chat_pairing", Self::GroupChatPairing),
        ("run_observability", Self::RunObservability),
    ];

    /// Returns the wire string representation.
    pub fn as_str(&self) -> &str {
        match self {
            Self::SomadCore => "somad_core",
            Self::Workflows => "workflows",
            Self::StagedIssues => "staged_issues",
            Self::IssueProperties => "issue_properties",
            Self::InboxGrouping => "inbox_grouping",
            Self::ApprovalsIdempotent => "approvals_idempotent",
            Self::CursorReplay => "cursor_replay",
            Self::TurnStreamingCredit => "turn_streaming_credit",
            Self::Squads => "squads",
            Self::Autopilots => "autopilots",
            Self::PeerHandoffs => "peer_handoffs",
            Self::DevicePairing => "device_pairing",
            Self::ActivityQuery => "activity_query",
            Self::BotHarnessOverrides => "bot_harness_overrides",
            Self::EngramDocGateway => "engram_doc_gateway",
            Self::EngramTerminologyGateway => "engram_terminology_gateway",
            Self::EngramMountedDocs => "engram_mounted_docs",
            Self::EngramWorkspaceDocs => "engram_workspace_docs",
            Self::EngramTerminology => "engram_terminology",
            Self::EngramMemories => "engram_memories",
            Self::EngramRecall => "engram_recall",
            Self::EngramPriming => "engram_priming",
            Self::EngramImportExport => "engram_import_export",
            Self::EngramSupersede => "engram_supersede",
            Self::EngramSpacedUse => "engram_spaced_use",
            Self::EngramTriggers => "engram_triggers",
            Self::EngramDream => "engram_dream",
            Self::EngramWorkingSelf => "engram_working_self",
            Self::EngramActiveClock => "engram_active_clock",
            Self::EngramCursorReplay => "engram_cursor_replay",
            Self::InviteOnboarding => "invite_onboarding",
            Self::FederatedCatalog => "federated_catalog",
            Self::VaultOwnershipQuery => "vault_ownership_query",
            Self::PolicyEpochFence => "policy_epoch_fence",
            Self::ExternalTrackers => "external_trackers",
            Self::ProfilesSpaces => "profiles_spaces",
            Self::GroupChatPairing => "group_chat_pairing",
            Self::RunObservability => "run_observability",
            Self::Other(s) => s.as_str(),
        }
    }

    /// Parses a wire capability string, mapping unknown values to `Other`.
    pub fn from_wire(raw: &str) -> Self {
        for (name, variant) in Self::KNOWN {
            if raw == *name {
                return variant.clone();
            }
        }
        Self::Other(raw.to_owned())
    }
}

impl fmt::Display for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for Capability {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for Capability {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Ok(Self::from_wire(&raw))
    }
}

impl JsonSchema for Capability {
    fn schema_name() -> Cow<'static, str> {
        Cow::Borrowed("Capability")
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

/// Client implementation metadata carried in `ClientHello`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ClientInfo {
    /// Client product name (for example, `soma-desktop` or `soma-tui`).
    pub name: String,
    /// Client version string.
    pub version: String,
}

/// Authentication material presented in `ClientHello`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum ClientAuth {
    /// Operator or paired-device bearer token.
    Bearer { token: String },
    /// Scoped agent bearer token bound to a single agent slug.
    ScopedBearer { agent: AgentSlug, token: String },
    /// First-time TLS pairing proof bound to the server DER certificate SHA-256.
    Pair { proof: String, device_name: String },
}

/// First frame sent by a client on a fresh connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ClientHello {
    /// Wire major version (must equal [`WIRE_MAJOR`]).
    pub wire_version: u32,
    /// Semantic protocol version string.
    pub protocol_version: String,
    /// Target service profile (`somad` or `engramd`).
    pub service: ServiceKind,
    /// Client metadata.
    pub client: ClientInfo,
    /// Capabilities requested by the client.
    #[serde(default)]
    pub requested_capabilities: BTreeSet<Capability>,
    /// Optional auth credential (may be omitted on `0600` local owner Unix sockets).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<ClientAuth>,
}

/// Authoritative server identity returned in `ServerHello`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ServerIdentity {
    /// Stable host identifier.
    pub host_id: HostId,
    /// Configured daemon name.
    pub server_name: DaemonName,
    /// Ephemeral process incarnation identifier.
    pub instance_id: String,
}

/// Validates that negotiated onboarding/catalog/vault extensions satisfy
/// fail-closed pairing requirements (`SOMA-SPEC-ONBOARDING` §2.5).
///
/// Whenever `federated_catalog` or `vault_ownership_query` is requested,
/// `policy_epoch_fence` MUST also be present in the negotiated capability set.
pub fn validate_extension_capabilities(caps: &BTreeSet<Capability>) -> Result<(), ErrorCode> {
    let needs_epoch_fence = caps.contains(&Capability::FederatedCatalog)
        || caps.contains(&Capability::VaultOwnershipQuery)
        || caps.contains(&Capability::ProfilesSpaces);
    if needs_epoch_fence && !caps.contains(&Capability::PolicyEpochFence) {
        return Err(ErrorCode::UnsupportedCapability);
    }
    Ok(())
}

/// Summary of visibility grants issued for this connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct VisibilityGrantSummary {
    /// Human-readable principal identifier bound to this connection.
    pub principal_id: String,
    /// Whether this connection may access mounted documents across workspaces.
    #[serde(default)]
    pub mounted_docs: bool,
    /// Allowed `engramd` minds (empty when connected to `somad`).
    #[serde(default)]
    pub allowed_minds: BTreeSet<MindScope>,
}

/// Negotiated framing and keepalive limits returned in `ServerHello`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FrameLimits {
    /// Maximum post-auth frame payload bytes.
    pub max_frame_bytes: u32,
    /// Recommended heartbeat interval in milliseconds.
    pub heartbeat_ms: u64,
}

/// Pairing confirmation returned when `ClientAuth::Pair` succeeds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PairedDevice {
    /// Assigned device identifier.
    pub device_id: String,
    /// Issued bearer token for future reconnects.
    pub bearer_token: String,
    /// Server mutual proof bound to the TLS DER certificate SHA-256.
    pub server_proof: String,
    /// Server certificate fingerprint pinned by the client.
    pub tls_fingerprint: CertFingerprint,
}

/// Server handshake reply confirming service, identity, capabilities, and limits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ServerHello {
    /// Wire major version.
    pub wire_version: u32,
    /// Semantic protocol version string.
    pub protocol_version: String,
    /// Service profile (`somad` or `engramd`).
    pub service: ServiceKind,
    /// Server identity.
    pub server: ServerIdentity,
    /// Current durable event log incarnation identifier.
    pub log_id: LogId,
    /// Highest committed event sequence at handshake time, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub high_water: Option<Sequence>,
    /// Granted connection role.
    pub role: ConnectionRole,
    /// Summary of granted visibility scope.
    pub visibility: VisibilityGrantSummary,
    /// Negotiated capability intersection.
    pub capabilities: BTreeSet<Capability>,
    /// Active framing limits.
    pub limits: FrameLimits,
    /// Populated only when completing a `ClientAuth::Pair` handshake.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paired: Option<PairedDevice>,
}

/// Handshake validation failure mapped directly to connection-fatal [`ErrorCode`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakeError {
    /// Canonical connection-level error code.
    pub code: ErrorCode,
    /// Human-readable reason.
    pub message: String,
}

/// Validates wire major version and service profile match between client and server.
pub fn validate_handshake(
    hello: &ClientHello,
    expected_service: ServiceKind,
) -> Result<(), HandshakeError> {
    if hello.wire_version != WIRE_MAJOR {
        return Err(HandshakeError {
            code: ErrorCode::VersionMismatch,
            message: format!(
                "unsupported wire_version {}; expected {WIRE_MAJOR}",
                hello.wire_version
            ),
        });
    }
    if hello.service != expected_service {
        return Err(HandshakeError {
            code: ErrorCode::WrongService,
            message: format!(
                "connected to {:?} endpoint but client requested {:?}",
                expected_service, hello.service
            ),
        });
    }
    Ok(())
}

/// Returns the deterministic intersection of requested and offered capabilities.
pub fn negotiate_capabilities(
    requested: &BTreeSet<Capability>,
    offered: &BTreeSet<Capability>,
) -> BTreeSet<Capability> {
    requested.intersection(offered).cloned().collect()
}

/// Normalizes a Crockford base32 pairing code.
///
/// Strips hyphens and ASCII whitespace, uppercases, maps `O -> 0` and `I`/`L -> 1`,
/// and rejects empty results or characters outside [`PAIRING_ALPHABET`].
pub fn normalize_pairing_code(raw: &str) -> Result<String, HandshakeError> {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch == '-' || ch.is_ascii_whitespace() {
            continue;
        }
        let upper = ch.to_ascii_uppercase();
        let mapped = match upper {
            'O' => '0',
            'I' | 'L' => '1',
            other => other,
        };
        if !mapped.is_ascii() || !PAIRING_ALPHABET.contains(&(mapped as u8)) {
            return Err(HandshakeError {
                code: ErrorCode::InvalidPairingCode,
                message: format!("invalid character '{ch}' in pairing code"),
            });
        }
        out.push(mapped);
    }
    if out.is_empty() {
        return Err(HandshakeError {
            code: ErrorCode::InvalidPairingCode,
            message: "pairing code must not be empty".to_owned(),
        });
    }
    Ok(out)
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn pairing_proof(prefix: &[u8], code: &str, cert_sha256: &[u8; 32]) -> String {
    let normalized = normalize_pairing_code(code).unwrap_or_default();
    let mut mac =
        HmacSha256::new_from_slice(normalized.as_bytes()).expect("HMAC accepts any key length");
    mac.update(prefix);
    mac.update(cert_sha256);
    hex_encode(&mac.finalize().into_bytes())
}

/// Computes the client HMAC-SHA256 pairing proof bound to `cert_sha256`.
pub fn client_pairing_proof(code: &str, cert_sha256: &[u8; 32]) -> Result<String, HandshakeError> {
    let normalized = normalize_pairing_code(code)?;
    Ok(pairing_proof(
        b"synapse-pair-client:",
        &normalized,
        cert_sha256,
    ))
}

/// Computes the server mutual HMAC-SHA256 pairing proof bound to `cert_sha256`.
pub fn server_pairing_proof(code: &str, cert_sha256: &[u8; 32]) -> Result<String, HandshakeError> {
    let normalized = normalize_pairing_code(code)?;
    Ok(pairing_proof(
        b"synapse-pair-server:",
        &normalized,
        cert_sha256,
    ))
}

/// Constant-time comparison helper for hex-encoded pairing proofs.
pub fn verify_pairing_proof(expected: &str, actual: &str) -> bool {
    if expected.len() != actual.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in expected.bytes().zip(actual.bytes()) {
        diff |= a ^ b;
    }
    diff == 0
}
