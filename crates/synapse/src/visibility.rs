//! Visibility isolation, provenance (`Origin`), roles, and dual-scope document access rules.

use std::borrow::Cow;
use std::collections::BTreeSet;

use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::ids::{BotId, DaemonName, FolderId, MountId, PersonId, RelativeDocPath, WorkspaceId};

/// Maximum number of provenance hops retained in `Origin::on_behalf_of`.
pub const MAX_ORIGIN_HOPS: usize = 16;

/// Kind of authenticated principal on the wire.
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PrincipalSubject {
    /// Human operator or member.
    Person { id: PersonId },
    /// Agent/bot identity.
    Bot { id: BotId },
    /// Federated daemon service identity.
    Daemon { name: DaemonName },
    /// Unprivileged guest viewer.
    Guest { id: String },
}

/// Authenticated caller identity.
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
pub struct Principal {
    /// Subject identity.
    pub subject: PrincipalSubject,
    /// Optional human-readable display name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
}

/// Connection role granted during handshake.
///
/// Unknown roles deserialize to `Other(String)` and MUST be treated with
/// read-minimal (`Guest`/`Observer`) privileges by receivers.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ConnectionRole {
    /// Full operator control (subject to transport trust checks).
    Operator,
    /// Read-only observer.
    Observer,
    /// Scoped agent execution role.
    Agent,
    /// Minimal guest role.
    Guest,
    /// Federated peer daemon role.
    Peer,
    /// Forward-compatible unknown role (defaults to minimal privileges).
    Other(String),
}

impl ConnectionRole {
    const KNOWN: &[(&str, Self)] = &[
        ("operator", Self::Operator),
        ("observer", Self::Observer),
        ("agent", Self::Agent),
        ("guest", Self::Guest),
        ("peer", Self::Peer),
    ];

    /// Returns the wire string representation.
    pub fn as_str(&self) -> &str {
        match self {
            Self::Operator => "operator",
            Self::Observer => "observer",
            Self::Agent => "agent",
            Self::Guest => "guest",
            Self::Peer => "peer",
            Self::Other(s) => s.as_str(),
        }
    }

    /// Parses a wire string, mapping unknown roles to `Other`.
    pub fn from_wire(raw: &str) -> Self {
        for (name, variant) in Self::KNOWN {
            if raw == *name {
                return variant.clone();
            }
        }
        Self::Other(raw.to_owned())
    }

    /// Returns the effective privilege tier (unknown roles fall back to `Guest`).
    pub fn effective_role(&self) -> &Self {
        match self {
            Self::Other(_) => &Self::Guest,
            known => known,
        }
    }
}

impl Serialize for ConnectionRole {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ConnectionRole {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Ok(Self::from_wire(&raw))
    }
}

impl JsonSchema for ConnectionRole {
    fn schema_name() -> Cow<'static, str> {
        Cow::Borrowed("ConnectionRole")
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

/// Transport-layer trust classification for the current connection.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum TransportTrust {
    /// Local `0600` Unix socket owned by the daemon OS user.
    LocalUnixOwner,
    /// Local scoped Unix socket bound to a specific agent credential.
    LocalUnixScoped,
    /// Remote device authenticated via TLS 1.3 pairing.
    PairedTls,
    /// Federated daemon authenticated via mutual TLS.
    PeerTls,
}

/// Authoritative provenance attached to routed messages and handoffs.
///
/// Enforces the 16-entry loop-closing invariant:
/// - `author` never appears in `on_behalf_of`.
/// - `via` (daemon) never appears in `on_behalf_of`.
/// - Re-entering an earlier hop closes the cycle back to that hop.
/// - Length never exceeds [`MAX_ORIGIN_HOPS`], preserving element `0` and latest entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Origin {
    /// Immediate author slug or identifier.
    pub author: String,
    /// Authenticated principal backing the author.
    pub principal: Principal,
    /// Daemon that forwarded or stamped this origin.
    pub via: DaemonName,
    /// Bounded, loop-closed delegation chain.
    #[serde(default)]
    pub on_behalf_of: Vec<String>,
}

impl<'de> Deserialize<'de> for Origin {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct RawOrigin {
            author: String,
            principal: Principal,
            via: DaemonName,
            #[serde(default)]
            on_behalf_of: Vec<String>,
        }
        let raw = RawOrigin::deserialize(deserializer)?;
        Ok(Self::new(
            raw.author,
            raw.principal,
            raw.via,
            raw.on_behalf_of,
        ))
    }
}

impl Origin {
    /// Constructs a normalized `Origin` enforcing all provenance invariants.
    pub fn new(
        author: impl Into<String>,
        principal: Principal,
        via: DaemonName,
        raw_chain: Vec<String>,
    ) -> Self {
        let author = author.into();
        let via_str = via.as_str();
        let mut chain: Vec<String> = Vec::new();
        for hop in raw_chain {
            if hop == author || hop == via_str {
                continue;
            }
            if let Some(pos) = chain.iter().position(|existing| existing == &hop) {
                chain.truncate(pos + 1);
                continue;
            }
            chain.push(hop);
        }
        if chain.len() > MAX_ORIGIN_HOPS {
            let root = chain[0].clone();
            let keep_tail = MAX_ORIGIN_HOPS - 1;
            let tail_start = chain.len() - keep_tail;
            let mut trimmed = Vec::with_capacity(MAX_ORIGIN_HOPS);
            trimmed.push(root);
            trimmed.extend_from_slice(&chain[tail_start..]);
            chain = trimmed;
        }
        Self {
            author,
            principal,
            via,
            on_behalf_of: chain,
        }
    }
}

/// Contact visibility for bots in the `somad` directory.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ContactVisibility {
    /// Listable and resolvable by authorized callers.
    Public,
    /// Omitted from directory lists; resolvable only by exact match.
    Private,
    /// Omitted from both lists and resolves (even for `Operator`); inventory/internal senders only.
    Internal,
}

/// Result of attempting to resolve a bot contact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContactResolveOutcome {
    /// Contact may be returned.
    Allowed,
    /// Indistinguishable from a non-existent contact.
    NotFound,
}

/// Returns whether a contact may appear in directory listing responses.
pub fn can_list_contact(visibility: ContactVisibility, role: &ConnectionRole) -> bool {
    match (visibility, role.effective_role()) {
        (
            ContactVisibility::Public,
            ConnectionRole::Operator
            | ConnectionRole::Observer
            | ConnectionRole::Agent
            | ConnectionRole::Peer,
        ) => true,
        (
            ContactVisibility::Private | ContactVisibility::Internal | ContactVisibility::Public,
            _,
        ) => false,
    }
}

/// Returns whether a contact may be resolved by exact name/address.
pub fn can_resolve_contact(
    visibility: ContactVisibility,
    exact_match: bool,
    role: &ConnectionRole,
) -> ContactResolveOutcome {
    if !exact_match {
        return ContactResolveOutcome::NotFound;
    }
    match (visibility, role.effective_role()) {
        (
            ContactVisibility::Public,
            ConnectionRole::Operator
            | ConnectionRole::Observer
            | ConnectionRole::Agent
            | ConnectionRole::Peer,
        )
        | (
            ContactVisibility::Private,
            ConnectionRole::Operator | ConnectionRole::Agent | ConnectionRole::Peer,
        ) => ContactResolveOutcome::Allowed,
        _ => ContactResolveOutcome::NotFound,
    }
}

/// Privileged operator actions restricted strictly to `LocalUnixOwner`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PrivilegedOperatorAction {
    /// Full activity log read or prune.
    ActivityFullOrPrune,
    /// Approve, deny, or revoke a federated peer relationship.
    PeerReviewOrRevoke,
    /// Read or mutate per-bot harness and provider override configuration.
    BotHarnessConfig,
    /// Create or revoke single-use onboarding invites (local operator only).
    InviteManage,
}

/// Checks whether a connection may perform a privileged operator action.
pub fn can_perform_operator_action(
    trust: TransportTrust,
    role: &ConnectionRole,
    _action: PrivilegedOperatorAction,
) -> bool {
    trust == TransportTrust::LocalUnixOwner && role.effective_role() == &ConnectionRole::Operator
}

/// Returns whether a caller may read a peer-tainted thread.
///
/// Peer-tainted threads are withheld from untrusted `Guest`, `Observer`, and `Peer`
/// callers; only local/paired `Operator` or the participating `Agent` may read them.
pub fn can_read_peer_tainted_thread(
    is_peer_tainted: bool,
    role: &ConnectionRole,
    is_participating_agent: bool,
) -> bool {
    if !is_peer_tainted {
        return true;
    }
    match role.effective_role() {
        ConnectionRole::Operator => true,
        ConnectionRole::Agent => is_participating_agent,
        _ => false,
    }
}

/// Mind scope in `engramd` (matching legacy Priming mind isolation).
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MindScope {
    /// A human owner's private mind.
    Person,
    /// A single agent's mind (slug or UUID string).
    Agent { id: String },
    /// A shared project mind.
    Project { id: String, name: String },
    /// A shared organization mind.
    Organization { id: String, name: String },
}

/// Checks whether a caller with `allowed_minds` may access a record in `target_mind`.
///
/// Callers MUST return `ErrorCode::NotFound` (never `Forbidden`) when this returns `false`
/// so cross-mind existence is never leaked.
pub fn can_access_mind(target_mind: &MindScope, allowed_minds: &BTreeSet<MindScope>) -> bool {
    allowed_minds.contains(target_mind)
}

/// Visibility policy for a workspace-scoped Markdown document in `engramd`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WorkspaceDocVisibility {
    /// Visible to all authorized members of the owning workspace.
    Workspace,
    /// Restricted to an explicit set of principal identifiers.
    Restricted {
        allowed_principals: BTreeSet<String>,
    },
    /// Private to a single owner principal identifier.
    Private { owner: String },
}

/// Dual-scope document address in `engramd`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "scope", rename_all = "snake_case")]
pub enum DocumentScope {
    /// Always-accessible mounted directory configured on `engramd`.
    /// Accessible across **all** workspaces at all times (subject to mount grant & `read_only`).
    Mounted {
        mount_id: MountId,
        relative_path: RelativeDocPath,
    },
    /// Multica-style workspace-scoped document with optional folder hierarchy and visibility isolation.
    Workspace {
        workspace_id: WorkspaceId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        folder_id: Option<FolderId>,
        visibility: WorkspaceDocVisibility,
    },
}

/// Requested action against a dual-scope `engramd` document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DocumentAccessAction {
    /// Read metadata, content, search hits, history, or comments.
    Read,
    /// Create, edit, update, move, restore, or add/resolve comments.
    Write,
}

/// Result of evaluating document access against scope, mount grants, and workspace isolation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DocumentAccessDecision {
    /// Access permitted.
    Allow,
    /// Hidden / cross-workspace / unauthorized (MUST surface as `ErrorCode::NotFound`).
    NotFound,
    /// Target mount is read-only (MUST surface as `ErrorCode::MountReadOnly`).
    MountReadOnly,
}

/// Evaluates dual-scope document access rules.
///
/// - `DocumentScope::Mounted` ignores `active_workspace` so mounted directories stay
///   accessible across every workspace, while enforcing `granted_mounts` and `mount_read_only`.
/// - `DocumentScope::Workspace` enforces strict tenant isolation (`active_workspace == Some(workspace_id)`)
///   and checks `WorkspaceDocVisibility`.
pub fn can_access_document(
    scope: &DocumentScope,
    action: DocumentAccessAction,
    caller_principal: &str,
    active_workspace: Option<WorkspaceId>,
    granted_mounts: &BTreeSet<MountId>,
    mount_read_only: bool,
) -> DocumentAccessDecision {
    match scope {
        DocumentScope::Mounted { mount_id, .. } => {
            if !granted_mounts.contains(mount_id) {
                return DocumentAccessDecision::NotFound;
            }
            if action == DocumentAccessAction::Write && mount_read_only {
                return DocumentAccessDecision::MountReadOnly;
            }
            DocumentAccessDecision::Allow
        }
        DocumentScope::Workspace {
            workspace_id,
            visibility,
            ..
        } => {
            if active_workspace != Some(*workspace_id) {
                return DocumentAccessDecision::NotFound;
            }
            let visible = match visibility {
                WorkspaceDocVisibility::Workspace => true,
                WorkspaceDocVisibility::Restricted { allowed_principals } => {
                    allowed_principals.contains(caller_principal)
                }
                WorkspaceDocVisibility::Private { owner } => owner == caller_principal,
            };
            if visible {
                DocumentAccessDecision::Allow
            } else {
                DocumentAccessDecision::NotFound
            }
        }
    }
}

/// Priming M1/M2/M3/M9 read check: passes iff `channel_readers` is non-empty
/// and every channel reader is permitted to read the memory item.
///
/// MUST be applied **before** token budget packing so unauthorized records
/// never increment `left_out`.
pub fn can_include_in_priming(
    item_readers: &BTreeSet<String>,
    channel_readers: &BTreeSet<String>,
) -> bool {
    !channel_readers.is_empty() && channel_readers.is_subset(item_readers)
}
