//! Strongly typed identifiers, sequences, and validated wire strings for Synapse.

use std::fmt;
use std::str::FromStr;

use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use uuid::Uuid;

/// Namespace UUID reserved for deterministic server-derived `CommandId` values.
///
/// Clients must send `UUIDv4` or `UUIDv7` values; `UUIDv5` is reserved for server-side
/// derivation of internal commands (for example, autopilot or handoff retries).
pub const SERVER_COMMAND_NAMESPACE: Uuid = Uuid::from_bytes([
    0x6f, 0x96, 0x19, 0xff, 0x8b, 0x86, 0x4d, 0x01, 0xb4, 0x2d, 0x00, 0xc0, 0x4f, 0xc9, 0x64, 0xff,
]);

/// Namespace UUID for deterministic external tracker `IssueId` and correlation markers (ADR-0010).
pub const NAMESPACE_SOMA_TRACKER: Uuid = Uuid::from_bytes([
    0x8b, 0x4c, 0x2e, 0x19, 0x73, 0xa5, 0x4f, 0x22, 0x9d, 0x61, 0x0e, 0x3b, 0x5f, 0xc8, 0x41, 0x7a,
]);

/// Derives the deterministic genesis [`IssueId`] for an external tracker issue.
pub fn derive_tracker_issue_id(tracker_uuid: Uuid, external_id: &str) -> IssueId {
    let key = format!("{tracker_uuid}:issue:{external_id}");
    IssueId::from_uuid(Uuid::new_v5(&NAMESPACE_SOMA_TRACKER, key.as_bytes()))
}

/// Derives a unique per-intent correlation marker for two-phase `ExternalCreateIntent` recovery.
pub fn derive_tracker_correlation_marker(
    tracker_uuid: Uuid,
    project_id: ProjectId,
    principal_id: &str,
    command_id: CommandId,
) -> Uuid {
    let key = format!(
        "{tracker_uuid}:{project_id}:{principal_id}:{}",
        command_id.as_uuid()
    );
    Uuid::new_v5(&NAMESPACE_SOMA_TRACKER, key.as_bytes())
}

/// Derives a deterministic `tracker_uuid` for a configured tracker alias.
pub fn derive_tracker_uuid(host_id: HostId, tracker_alias: &str) -> Uuid {
    let key = format!("{host_id}:tracker:{tracker_alias}");
    Uuid::new_v5(&NAMESPACE_SOMA_TRACKER, key.as_bytes())
}

/// Errors returned when constructing validated Synapse identifier types.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdError {
    /// A client supplied a reserved `UUIDv5` `CommandId`.
    ReservedCommandId,
    /// A `CommandId` was neither `UUIDv4` nor `UUIDv7` (nor server-derived `UUIDv5`).
    UnsupportedCommandIdVersion(usize),
    /// A daemon name or agent slug violated length or character rules.
    InvalidSlug(&'static str),
    /// An agent slug matched a reserved name.
    ReservedSlug(String),
    /// A qualified address was not in `name@daemon` form.
    InvalidQualifiedAddress,
    /// An issue key was not in `PREFIX-N` form.
    InvalidIssueKey,
    /// A relative document path violated traversal or character constraints.
    InvalidDocPath(&'static str),
    /// A certificate fingerprint was not 64 lowercase hex characters.
    InvalidCertFingerprint,
    /// A timestamp was not a valid RFC 3339 UTC instant.
    InvalidTimestamp,
}

impl fmt::Display for IdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReservedCommandId => f.write_str("UUIDv5 CommandId is reserved for server use"),
            Self::UnsupportedCommandIdVersion(v) => {
                write!(f, "unsupported CommandId UUID version: {v}")
            }
            Self::InvalidSlug(reason) => write!(f, "invalid identifier slug: {reason}"),
            Self::ReservedSlug(slug) => write!(f, "reserved identifier slug: {slug}"),
            Self::InvalidQualifiedAddress => {
                f.write_str("qualified address must have form name@daemon")
            }
            Self::InvalidIssueKey => f.write_str("issue key must have form PREFIX-N"),
            Self::InvalidDocPath(reason) => write!(f, "invalid relative document path: {reason}"),
            Self::InvalidCertFingerprint => {
                f.write_str("certificate fingerprint must be 64 lowercase hex characters")
            }
            Self::InvalidTimestamp => f.write_str("timestamp must be RFC 3339 UTC (ending in 'Z')"),
        }
    }
}

impl std::error::Error for IdError {}

/// Correlates a request with its response or error frame.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(transparent)]
pub struct RequestId(pub u64);

/// Identifies a live subscription stream on a connection.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(transparent)]
pub struct SubscriptionId(pub u64);

/// Monotonic 64-bit event sequence number (full `u64` wire fidelity).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(transparent)]
pub struct Sequence(pub u64);

/// Idempotency key for mutating commands.
///
/// Clients generate `UUIDv4` or `UUIDv7` values; `UUIDv5` is reserved for server-side
/// deterministic command derivation and is rejected on wire deserialization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, JsonSchema)]
#[serde(transparent)]
pub struct CommandId(Uuid);

impl<'de> Deserialize<'de> for CommandId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let uuid = Uuid::deserialize(deserializer)?;
        Self::from_client(uuid).map_err(serde::de::Error::custom)
    }
}

impl CommandId {
    /// Creates a client `CommandId`, accepting only `UUIDv4` and `UUIDv7`.
    pub fn from_client(uuid: Uuid) -> Result<Self, IdError> {
        match uuid.get_version_num() {
            4 | 7 => Ok(Self(uuid)),
            5 => Err(IdError::ReservedCommandId),
            other => Err(IdError::UnsupportedCommandIdVersion(other)),
        }
    }

    /// Generates a new random `UUIDv4` `CommandId`.
    pub fn new_v4() -> Self {
        Self(Uuid::new_v4())
    }

    /// Generates a new time-ordered `UUIDv7` `CommandId`.
    pub fn new_v7() -> Self {
        Self(Uuid::now_v7())
    }

    /// Derives a deterministic `UUIDv5` `CommandId` for server-initiated commands.
    pub fn derive_server(namespace: &Uuid, key: &[u8]) -> Self {
        Self(Uuid::new_v5(namespace, key))
    }

    /// Returns the underlying UUID.
    pub fn as_uuid(self) -> Uuid {
        self.0
    }

    /// Returns true if this command ID uses the server-reserved `UUIDv5` version.
    pub fn is_server_reserved(self) -> bool {
        self.0.get_version_num() == 5
    }
}

macro_rules! uuid_id {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
        #[serde(transparent)]
        pub struct $name(pub Uuid);

        impl $name {
            /// Wraps an existing UUID.
            pub fn from_uuid(uuid: Uuid) -> Self {
                Self(uuid)
            }

            /// Generates a random `UUIDv4` identifier.
            pub fn new_v4() -> Self {
                Self(Uuid::new_v4())
            }

            /// Returns the underlying UUID.
            pub fn as_uuid(self) -> Uuid {
                self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.fmt(f)
            }
        }
    };
}

uuid_id!(/// Identifies a federated host running `somad` or `engramd`.
HostId);
uuid_id!(/// Identifies a workspace.
WorkspaceId);
uuid_id!(/// Identifies a project inside a workspace.
ProjectId);
uuid_id!(/// Identifies an issue or sub-issue.
IssueId);
uuid_id!(/// Identifies a single agent execution run.
RunId);
uuid_id!(/// Identifies a single-flight approval request.
ApprovalId);
uuid_id!(/// Identifies a chat or work session.
SessionId);
uuid_id!(/// Identifies a conversation thread.
ThreadId);
uuid_id!(/// Identifies a single turn within a session or thread.
TurnId);
uuid_id!(/// Identifies an item within a turn or timeline.
ItemId);
uuid_id!(/// Identifies a squad of agents.
SquadId);
uuid_id!(/// Identifies a scheduled or event-driven autopilot.
AutopilotId);
uuid_id!(/// Identifies a bot/agent principal.
BotId);
uuid_id!(/// Identifies a human person principal.
PersonId);
uuid_id!(/// Identifies a configured always-accessible document mount on `engramd`.
MountId);
uuid_id!(/// Identifies a Markdown document in `engramd`.
DocId);
uuid_id!(/// Identifies a folder inside a workspace document tree.
FolderId);
uuid_id!(/// Identifies a durable memory record in `engramd`.
MemoryId);
uuid_id!(/// Identifies a shared terminology record in `engramd`.
TermId);
uuid_id!(/// Identifies a priming decision record in `engramd`'s audit log.
DecisionId);
uuid_id!(/// Identifies a server's durable event log incarnation.
LogId);

/// Human-readable issue key in `PREFIX-N` form (for example, `OOS-5`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, JsonSchema)]
pub struct IssueKey(String);

impl IssueKey {
    /// Validates and constructs an `IssueKey`.
    pub fn parse(raw: &str) -> Result<Self, IdError> {
        let Some((prefix, num)) = raw.split_once('-') else {
            return Err(IdError::InvalidIssueKey);
        };
        if prefix.is_empty()
            || prefix.len() > 16
            || !prefix
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            || !prefix.as_bytes()[0].is_ascii_uppercase()
        {
            return Err(IdError::InvalidIssueKey);
        }
        if num.is_empty() || !num.bytes().all(|b| b.is_ascii_digit()) {
            return Err(IdError::InvalidIssueKey);
        }
        Ok(Self(raw.to_owned()))
    }

    /// Returns the key as a string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for IssueKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for IssueKey {
    type Err = IdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for IssueKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for IssueKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

fn validate_slug(raw: &str) -> Result<(), IdError> {
    if raw.is_empty() || raw.len() > 64 {
        return Err(IdError::InvalidSlug("length must be 1..=64 bytes"));
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(IdError::InvalidSlug(
            "must contain only lowercase ASCII letters, digits, or '-'",
        ));
    }
    if raw.starts_with('-') || raw.ends_with('-') {
        return Err(IdError::InvalidSlug("must not start or end with '-'"));
    }
    Ok(())
}

/// Validated daemon name (`1..=64` chars, `[a-z0-9-]`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, JsonSchema)]
pub struct DaemonName(String);

impl DaemonName {
    /// Validates and constructs a `DaemonName`.
    pub fn parse(raw: &str) -> Result<Self, IdError> {
        validate_slug(raw)?;
        Ok(Self(raw.to_owned()))
    }

    /// Returns the daemon name as a string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for DaemonName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for DaemonName {
    type Err = IdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for DaemonName {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for DaemonName {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Reserved agent slugs that cannot be registered as ordinary bots.
pub const RESERVED_AGENT_SLUGS: &[&str] = &["person", "somad", "botd"];

/// Validated agent slug (`1..=64` chars, `[a-z0-9-]`, excluding reserved names).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, JsonSchema)]
pub struct AgentSlug(String);

impl AgentSlug {
    /// Validates and constructs an `AgentSlug`.
    pub fn parse(raw: &str) -> Result<Self, IdError> {
        validate_slug(raw)?;
        if RESERVED_AGENT_SLUGS.contains(&raw) {
            return Err(IdError::ReservedSlug(raw.to_owned()));
        }
        Ok(Self(raw.to_owned()))
    }

    /// Returns the slug as a string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for AgentSlug {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for AgentSlug {
    type Err = IdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for AgentSlug {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for AgentSlug {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Fully qualified federated address in `name@daemon` form.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, JsonSchema)]
pub struct QualifiedAddress(String);

impl QualifiedAddress {
    /// Validates and constructs a `QualifiedAddress`.
    pub fn parse(raw: &str) -> Result<Self, IdError> {
        let Some((name, daemon)) = raw.split_once('@') else {
            return Err(IdError::InvalidQualifiedAddress);
        };
        if daemon.contains('@') {
            return Err(IdError::InvalidQualifiedAddress);
        }
        validate_slug(name).map_err(|_| IdError::InvalidQualifiedAddress)?;
        validate_slug(daemon).map_err(|_| IdError::InvalidQualifiedAddress)?;
        Ok(Self(raw.to_owned()))
    }

    /// Returns the `name` segment before `@`.
    pub fn name(&self) -> &str {
        self.0.split_once('@').map_or("", |(n, _)| n)
    }

    /// Returns the `daemon` segment after `@`.
    pub fn daemon(&self) -> &str {
        self.0.split_once('@').map_or("", |(_, d)| d)
    }

    /// Returns the full address string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for QualifiedAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for QualifiedAddress {
    type Err = IdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for QualifiedAddress {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for QualifiedAddress {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Validated UTF-8 `/`-separated relative document path (`1..=512` chars).
///
/// Rejects leading `/`, trailing `/`, empty segments, `.`, `..`, `\`, and NUL.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RelativeDocPath(String);

impl JsonSchema for RelativeDocPath {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("RelativeDocPath")
    }

    fn json_schema(_gen: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "minLength": 1,
            "maxLength": 512,
            "pattern": "^(?:[^./\\\\\\u0000]|\\.[^./\\\\\\u0000]|\\.\\.[^/\\\\\\u0000])[^/\\\\\\u0000]*(?:/(?:[^./\\\\\\u0000]|\\.[^./\\\\\\u0000]|\\.\\.[^/\\\\\\u0000])[^/\\\\\\u0000]*)*$",
            "description": "UTF-8 '/'-separated relative document path (1..=512 chars); rejects leading/trailing '/', empty segments, '.', '..', '\\', and NUL."
        })
    }
}

impl RelativeDocPath {
    /// Validates and constructs a `RelativeDocPath`.
    pub fn parse(raw: &str) -> Result<Self, IdError> {
        if raw.is_empty() {
            return Err(IdError::InvalidDocPath("path must not be empty"));
        }
        if raw.chars().count() > 512 {
            return Err(IdError::InvalidDocPath("path exceeds 512 characters"));
        }
        if raw.starts_with('/') {
            return Err(IdError::InvalidDocPath("path must not start with '/'"));
        }
        if raw.contains('\\') {
            return Err(IdError::InvalidDocPath("path must not contain '\\'"));
        }
        if raw.contains('\0') {
            return Err(IdError::InvalidDocPath("path must not contain NUL"));
        }
        for segment in raw.split('/') {
            if segment.is_empty() {
                return Err(IdError::InvalidDocPath("empty path segment"));
            }
            if segment == "." || segment == ".." {
                return Err(IdError::InvalidDocPath(
                    "'.' and '..' segments are forbidden",
                ));
            }
        }
        Ok(Self(raw.to_owned()))
    }

    /// Returns the validated relative path string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RelativeDocPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for RelativeDocPath {
    type Err = IdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for RelativeDocPath {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for RelativeDocPath {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// SHA-256 TLS certificate fingerprint encoded as 64 lowercase hex characters.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, JsonSchema)]
pub struct CertFingerprint(String);

impl CertFingerprint {
    /// Validates and constructs a `CertFingerprint`.
    pub fn parse(raw: &str) -> Result<Self, IdError> {
        if raw.len() != 64
            || !raw
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(IdError::InvalidCertFingerprint);
        }
        Ok(Self(raw.to_owned()))
    }

    /// Returns the lowercase hex fingerprint string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CertFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for CertFingerprint {
    type Err = IdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for CertFingerprint {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for CertFingerprint {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// RFC 3339 UTC timestamp string (for example, `2026-12-29T20:00:00Z`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, JsonSchema)]
pub struct Timestamp(String);

fn is_leap_year(year: u32) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

impl Timestamp {
    /// Validates and constructs a UTC RFC 3339 `Timestamp`.
    pub fn parse(raw: &str) -> Result<Self, IdError> {
        if raw.len() < 20 || !raw.ends_with('Z') {
            return Err(IdError::InvalidTimestamp);
        }
        let bytes = raw.as_bytes();
        let ok_fixed = bytes[4] == b'-'
            && bytes[7] == b'-'
            && bytes[10] == b'T'
            && bytes[13] == b':'
            && bytes[16] == b':'
            && bytes[0..4].iter().all(u8::is_ascii_digit)
            && bytes[5..7].iter().all(u8::is_ascii_digit)
            && bytes[8..10].iter().all(u8::is_ascii_digit)
            && bytes[11..13].iter().all(u8::is_ascii_digit)
            && bytes[14..16].iter().all(u8::is_ascii_digit)
            && bytes[17..19].iter().all(u8::is_ascii_digit);
        if !ok_fixed {
            return Err(IdError::InvalidTimestamp);
        }
        let year: u32 = raw[0..4].parse().map_err(|_| IdError::InvalidTimestamp)?;
        let month: u32 = raw[5..7].parse().map_err(|_| IdError::InvalidTimestamp)?;
        let day: u32 = raw[8..10].parse().map_err(|_| IdError::InvalidTimestamp)?;
        let hour: u32 = raw[11..13].parse().map_err(|_| IdError::InvalidTimestamp)?;
        let minute: u32 = raw[14..16].parse().map_err(|_| IdError::InvalidTimestamp)?;
        let second: u32 = raw[17..19].parse().map_err(|_| IdError::InvalidTimestamp)?;
        let max_day = days_in_month(year, month);
        if max_day == 0 || day == 0 || day > max_day || hour > 23 || minute > 59 || second > 59 {
            return Err(IdError::InvalidTimestamp);
        }
        let middle = &raw[19..raw.len() - 1];
        if !middle.is_empty() {
            let Some(frac) = middle.strip_prefix('.') else {
                return Err(IdError::InvalidTimestamp);
            };
            if frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()) {
                return Err(IdError::InvalidTimestamp);
            }
        }
        Ok(Self(raw.to_owned()))
    }

    /// Returns the UTC calendar date prefix (`YYYY-MM-DD`).
    pub fn utc_date(&self) -> &str {
        &self.0[..10]
    }

    /// Returns the full RFC 3339 UTC timestamp string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for Timestamp {
    type Err = IdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for Timestamp {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Timestamp {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}
