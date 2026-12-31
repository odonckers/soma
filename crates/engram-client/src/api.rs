//! Complete typed RPC methods on [`EngramClient`] and standing-layer hash cache verification.

use std::collections::BTreeMap;
use std::time::Duration;

use synapse::engram::priming::{PrimeAnswer, PrimeRequest, context_hash_with_terminology};
use synapse::engram::{
    DataClassification, DocComment, DocFolder, DocRecord, DocRevisionEntry, DocScopeQuery,
    DocSearchHit, DocSummary, EngramRequest, EngramResponse, GlossaryTier, MemoryKind,
    MemoryRecallHit, MountDescriptor, RecordAudience, ScopeAssertion, TermConflictDiagnostic,
    TermRecord, TermStatus, TermSummary, VaultId, WorkingSelfRecord,
};
use synapse::error::{ErrorCode, ErrorFrame};
use synapse::handshake::Capability;
use synapse::ids::{
    CommandId, DocId, FolderId, HostId, ItemId, MemoryId, RequestId, TermId, Timestamp, WorkspaceId,
};
use synapse::visibility::{DocumentScope, MindScope, WorkspaceDocVisibility};

use crate::connection::{ClientError, EngramClient};

/// Generates a fresh time-ordered `UUIDv7` [`CommandId`].
pub fn new_command_id() -> CommandId {
    CommandId::new_v7()
}

/// Health snapshot returned by [`EngramClient::health`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthStatus {
    pub status: String,
    pub server_name: String,
    pub version: String,
    pub policy_version: String,
    pub vault_count: u32,
    pub min_policy_generations: BTreeMap<HostId, u64>,
}

impl EngramClient {
    /// Generic helper executing any [`EngramRequest`] with the default RPC deadline.
    pub async fn call(
        &self,
        req: EngramRequest,
        assertion: Option<&ScopeAssertion>,
    ) -> Result<EngramResponse, ClientError> {
        self.call_with_deadline(req, assertion, self.config().deadlines.rpc, "rpc")
            .await
    }

    /// Queries `engramd` health and persisted `min_policy_generation` floors.
    pub async fn health(
        &self,
        assertion: Option<&ScopeAssertion>,
    ) -> Result<HealthStatus, ClientError> {
        match self.call(EngramRequest::Health, assertion).await? {
            EngramResponse::Health {
                status,
                server_name,
                version,
                policy_version,
                vault_count,
                min_policy_generations,
            } => Ok(HealthStatus {
                status,
                server_name: server_name.to_string(),
                version,
                policy_version,
                vault_count,
                min_policy_generations,
            }),
            other => Err(ClientError::Protocol(format!(
                "unexpected health reply: {other:?}"
            ))),
        }
    }

    /// Lists configured mounted directories.
    pub async fn mount_list(
        &self,
        assertion: Option<&ScopeAssertion>,
    ) -> Result<Vec<MountDescriptor>, ClientError> {
        match self.call(EngramRequest::MountList, assertion).await? {
            EngramResponse::Mounts { mounts } => Ok(mounts),
            other => Err(ClientError::Protocol(format!(
                "unexpected mount_list reply: {other:?}"
            ))),
        }
    }

    /// Lists authorized Vault metadata descriptors (never exposes host paths).
    pub async fn vault_list(
        &self,
        assertion: Option<&ScopeAssertion>,
    ) -> Result<(uuid::Uuid, Vec<synapse::engram::EngramVaultSummary>), ClientError> {
        match self.call(EngramRequest::VaultList, assertion).await? {
            EngramResponse::Vaults { server_id, vaults } => Ok((server_id, vaults)),
            other => Err(ClientError::Protocol(format!(
                "unexpected vault_list reply: {other:?}"
            ))),
        }
    }

    /// Lists documents matching `query`.
    pub async fn doc_list(
        &self,
        query: DocScopeQuery,
        assertion: Option<&ScopeAssertion>,
    ) -> Result<Vec<DocSummary>, ClientError> {
        match self
            .call(EngramRequest::DocList { query }, assertion)
            .await?
        {
            EngramResponse::DocSummaries { docs } => Ok(docs),
            other => Err(ClientError::Protocol(format!(
                "unexpected doc_list reply: {other:?}"
            ))),
        }
    }

    /// Fetches a single document by ID.
    pub async fn doc_get(
        &self,
        doc_id: DocId,
        active_workspace: Option<WorkspaceId>,
        assertion: Option<&ScopeAssertion>,
    ) -> Result<DocRecord, ClientError> {
        match self
            .call(
                EngramRequest::DocGet {
                    doc_id,
                    active_workspace,
                },
                assertion,
            )
            .await?
        {
            EngramResponse::Doc { doc } => Ok(doc),
            other => Err(ClientError::Protocol(format!(
                "unexpected doc_get reply: {other:?}"
            ))),
        }
    }

    /// Searches accessible documents.
    pub async fn doc_search(
        &self,
        scope: DocScopeQuery,
        query: String,
        limit: u32,
        assertion: Option<&ScopeAssertion>,
    ) -> Result<Vec<DocSearchHit>, ClientError> {
        match self
            .call(
                EngramRequest::DocSearch {
                    scope,
                    query,
                    limit,
                },
                assertion,
            )
            .await?
        {
            EngramResponse::DocSearchHits { hits } => Ok(hits),
            other => Err(ClientError::Protocol(format!(
                "unexpected doc_search reply: {other:?}"
            ))),
        }
    }

    /// Creates a new document.
    pub async fn doc_create(
        &self,
        scope: DocumentScope,
        title: String,
        markdown_body: String,
        front_matter: BTreeMap<String, String>,
        assertion: Option<&ScopeAssertion>,
    ) -> Result<DocRecord, ClientError> {
        match self
            .call(
                EngramRequest::DocCreate {
                    command_id: new_command_id(),
                    scope,
                    title,
                    markdown_body,
                    front_matter,
                },
                assertion,
            )
            .await?
        {
            EngramResponse::Doc { doc } => Ok(doc),
            other => Err(ClientError::Protocol(format!(
                "unexpected doc_create reply: {other:?}"
            ))),
        }
    }

    /// Updates a document's content with optimistic `base_revision`.
    pub async fn doc_update(
        &self,
        doc_id: DocId,
        base_revision: u64,
        title: Option<String>,
        markdown_body: String,
        front_matter: BTreeMap<String, String>,
        assertion: Option<&ScopeAssertion>,
    ) -> Result<DocRecord, ClientError> {
        match self
            .call(
                EngramRequest::DocUpdate {
                    command_id: new_command_id(),
                    doc_id,
                    base_revision,
                    title,
                    markdown_body,
                    front_matter,
                },
                assertion,
            )
            .await?
        {
            EngramResponse::Doc { doc } => Ok(doc),
            other => Err(ClientError::Protocol(format!(
                "unexpected doc_update reply: {other:?}"
            ))),
        }
    }

    /// Lists revision history for a document.
    pub async fn doc_history(
        &self,
        doc_id: DocId,
        limit: u32,
        assertion: Option<&ScopeAssertion>,
    ) -> Result<Vec<DocRevisionEntry>, ClientError> {
        match self
            .call(EngramRequest::DocHistory { doc_id, limit }, assertion)
            .await?
        {
            EngramResponse::DocHistory { entries } => Ok(entries),
            other => Err(ClientError::Protocol(format!(
                "unexpected doc_history reply: {other:?}"
            ))),
        }
    }

    /// Creates a workspace folder.
    pub async fn folder_create(
        &self,
        workspace_id: WorkspaceId,
        parent_folder_id: Option<FolderId>,
        name: String,
        visibility: WorkspaceDocVisibility,
        assertion: Option<&ScopeAssertion>,
    ) -> Result<DocFolder, ClientError> {
        match self
            .call(
                EngramRequest::FolderCreate {
                    command_id: new_command_id(),
                    workspace_id,
                    parent_folder_id,
                    name,
                    visibility,
                },
                assertion,
            )
            .await?
        {
            EngramResponse::Folder { folder } => Ok(folder),
            other => Err(ClientError::Protocol(format!(
                "unexpected folder_create reply: {other:?}"
            ))),
        }
    }

    /// Adds a comment to a document.
    pub async fn doc_comment_add(
        &self,
        doc_id: DocId,
        parent_comment_id: Option<ItemId>,
        anchor: Option<String>,
        body: String,
        assertion: Option<&ScopeAssertion>,
    ) -> Result<DocComment, ClientError> {
        match self
            .call(
                EngramRequest::DocCommentAdd {
                    command_id: new_command_id(),
                    doc_id,
                    parent_comment_id,
                    anchor,
                    body,
                },
                assertion,
            )
            .await?
        {
            EngramResponse::DocComment { comment } => Ok(comment),
            other => Err(ClientError::Protocol(format!(
                "unexpected comment_add reply: {other:?}"
            ))),
        }
    }

    /// Persists a memory record.
    pub async fn remember(
        &self,
        req: EngramRequest,
        assertion: Option<&ScopeAssertion>,
    ) -> Result<synapse::engram::MemoryRecord, ClientError> {
        match self.call(req, assertion).await? {
            EngramResponse::Memory { memory } => Ok(memory),
            other => Err(ClientError::Protocol(format!(
                "unexpected remember reply: {other:?}"
            ))),
        }
    }

    /// Recalls memories matching `query` within `mind`.
    pub async fn recall(
        &self,
        query: String,
        mind: MindScope,
        kinds: Vec<MemoryKind>,
        limit: u32,
        assertion: Option<&ScopeAssertion>,
    ) -> Result<Vec<MemoryRecallHit>, ClientError> {
        match self
            .call(
                EngramRequest::Recall {
                    query,
                    mind,
                    kinds,
                    limit,
                },
                assertion,
            )
            .await?
        {
            EngramResponse::RecallHits { hits } => Ok(hits),
            other => Err(ClientError::Protocol(format!(
                "unexpected recall reply: {other:?}"
            ))),
        }
    }

    /// Fetches a memory by ID.
    pub async fn get_memory(
        &self,
        id: MemoryId,
        assertion: Option<&ScopeAssertion>,
    ) -> Result<synapse::engram::MemoryRecord, ClientError> {
        match self
            .call(EngramRequest::GetMemory { id }, assertion)
            .await?
        {
            EngramResponse::Memory { memory } => Ok(memory),
            other => Err(ClientError::Protocol(format!(
                "unexpected get_memory reply: {other:?}"
            ))),
        }
    }

    /// Forgets a memory by ID.
    pub async fn forget_memory(
        &self,
        id: MemoryId,
        assertion: Option<&ScopeAssertion>,
    ) -> Result<MemoryId, ClientError> {
        match self
            .call(
                EngramRequest::ForgetMemory {
                    command_id: new_command_id(),
                    id,
                },
                assertion,
            )
            .await?
        {
            EngramResponse::Forgotten { id } => Ok(id),
            other => Err(ClientError::Protocol(format!(
                "unexpected forget reply: {other:?}"
            ))),
        }
    }

    /// Sets working-self goals for `mind`.
    pub async fn set_working_self(
        &self,
        mind: MindScope,
        goals: Vec<String>,
        assertion: Option<&ScopeAssertion>,
    ) -> Result<WorkingSelfRecord, ClientError> {
        match self
            .call(
                EngramRequest::SetWorkingSelf {
                    command_id: new_command_id(),
                    mind,
                    goals,
                },
                assertion,
            )
            .await?
        {
            EngramResponse::WorkingSelf { working_self } => Ok(working_self),
            other => Err(ClientError::Protocol(format!(
                "unexpected working_self reply: {other:?}"
            ))),
        }
    }

    /// Pushes an `InvalidatePolicyGeneration` command.
    pub async fn invalidate_policy_generation(
        &self,
        issuer_host_id: HostId,
        issuer_pubkey: String,
        min_generation: u64,
        issued_at: Timestamp,
        ed25519_sig: String,
    ) -> Result<u64, ClientError> {
        match self
            .call(
                EngramRequest::InvalidatePolicyGeneration {
                    command_id: new_command_id(),
                    issuer_host_id,
                    issuer_pubkey,
                    min_generation,
                    issued_at,
                    ed25519_sig,
                },
                None,
            )
            .await?
        {
            EngramResponse::PolicyGenerationInvalidated { min_generation, .. } => {
                Ok(min_generation)
            }
            other => Err(ClientError::Protocol(format!(
                "unexpected invalidate reply: {other:?}"
            ))),
        }
    }

    /// Sends a signed `IssuerHeartbeat`.
    pub async fn issuer_heartbeat(
        &self,
        issuer_host_id: HostId,
        issuer_pubkey: String,
        policy_generation: u64,
        issued_at: Timestamp,
        ed25519_sig: String,
    ) -> Result<u64, ClientError> {
        match self
            .call(
                EngramRequest::IssuerHeartbeat {
                    issuer_host_id,
                    issuer_pubkey,
                    policy_generation,
                    issued_at,
                    ed25519_sig,
                },
                None,
            )
            .await?
        {
            EngramResponse::IssuerHeartbeatAck {
                min_policy_generation,
                ..
            } => Ok(min_policy_generation),
            other => Err(ClientError::Protocol(format!(
                "unexpected heartbeat reply: {other:?}"
            ))),
        }
    }

    /// Runs early-turn priming with standing-layer hash caching and automatic `context_hash` verification.
    ///
    /// If the server returns `standing.unchanged == true` and either the cache misses or
    /// the recomputed `context_hash` does not match, automatically re-requests without
    /// `standing_hash`.
    pub async fn prime(
        &self,
        request: PrimeRequest,
        assertion: Option<&ScopeAssertion>,
        timeout_override: Option<Duration>,
    ) -> Result<PrimeAnswer, ClientError> {
        let total_budget = timeout_override.unwrap_or(self.config().deadlines.prime);
        let start = tokio::time::Instant::now();
        let deadline = start + total_budget;
        let server_id = self.server_hello().server.host_id.to_string();
        let actor_id = self.server_hello().visibility.principal_id.clone();

        let answer = match self
            .call_with_deadline(
                EngramRequest::Prime(request.clone()),
                assertion,
                total_budget,
                "prime",
            )
            .await?
        {
            EngramResponse::Prime(ans) => ans,
            other => {
                return Err(ClientError::Protocol(format!(
                    "unexpected prime reply: {other:?}"
                )));
            }
        };

        let channel_id = request.channel_id.clone();
        let cache_key = (
            server_id.clone(),
            actor_id.clone(),
            channel_id.clone(),
            answer.standing.hash.clone(),
        );

        if answer.standing.unchanged {
            let cached_text = self.standing_cache().lock().await.get(&cache_key).cloned();
            let valid = cached_text.as_deref().is_some_and(|st| {
                context_hash_with_terminology(
                    st,
                    &answer.cued.text,
                    &answer.recent.text,
                    &answer.terminology.text,
                ) == answer.context_hash
            });
            if !valid {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    return Err(ClientError::Timeout {
                        operation: "prime_retry",
                        elapsed_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
                    });
                }
                let mut retry_req = request;
                retry_req.standing_hash = None;
                let fresh = match self
                    .call_with_deadline(
                        EngramRequest::Prime(retry_req),
                        assertion,
                        remaining,
                        "prime_retry",
                    )
                    .await?
                {
                    EngramResponse::Prime(ans) => ans,
                    other => {
                        return Err(ClientError::Protocol(format!(
                            "unexpected prime retry reply: {other:?}"
                        )));
                    }
                };
                if let Some(st) = &fresh.standing.text {
                    let fk = (server_id, actor_id, channel_id, fresh.standing.hash.clone());
                    self.standing_cache().lock().await.insert(fk, st.clone());
                }
                return Ok(fresh);
            }
        } else if let Some(st) = &answer.standing.text {
            self.standing_cache()
                .lock()
                .await
                .insert(cache_key, st.clone());
        }

        Ok(answer)
    }

    fn require_terminology_capability(&self) -> Result<(), ClientError> {
        if !self
            .server_hello()
            .capabilities
            .contains(&Capability::EngramTerminology)
        {
            return Err(ClientError::Server(ErrorFrame::request(
                RequestId(0),
                ErrorCode::UnsupportedCapability,
                "engram_terminology capability not negotiated",
                false,
            )));
        }
        Ok(())
    }

    /// Resolves a term or exact `(vault_id, term_id)` entry over `ScopedRequest`.
    pub async fn lookup_term(
        &self,
        assertion: &ScopeAssertion,
        term: Option<String>,
        workspace_id: Option<WorkspaceId>,
        vault_id: Option<VaultId>,
        term_id: Option<TermId>,
        include_shadowed: bool,
    ) -> Result<(Option<TermRecord>, Vec<TermSummary>), ClientError> {
        self.require_terminology_capability()?;
        match self
            .call(
                EngramRequest::LookupTerm {
                    term,
                    workspace_id,
                    vault_id,
                    term_id,
                    include_shadowed,
                },
                Some(assertion),
            )
            .await?
        {
            EngramResponse::TermLookup {
                effective,
                shadowed,
            } => Ok((effective, shadowed)),
            other => Err(ClientError::Protocol(format!(
                "unexpected lookup_term reply: {other:?}"
            ))),
        }
    }

    /// Lists admitted terminology entries (and optional candidates for authorized human reviewers).
    #[allow(clippy::too_many_arguments)]
    pub async fn list_terminology(
        &self,
        assertion: &ScopeAssertion,
        vault_id: Option<VaultId>,
        tier: Option<GlossaryTier>,
        workspace_id: Option<WorkspaceId>,
        query: Option<String>,
        include_candidates: bool,
        cursor: Option<String>,
        limit: u32,
    ) -> Result<
        (
            Vec<TermSummary>,
            Vec<TermConflictDiagnostic>,
            Option<String>,
        ),
        ClientError,
    > {
        self.require_terminology_capability()?;
        match self
            .call(
                EngramRequest::ListTerminology {
                    vault_id,
                    tier,
                    workspace_id,
                    query,
                    include_candidates,
                    cursor,
                    limit,
                },
                Some(assertion),
            )
            .await?
        {
            EngramResponse::TerminologyList {
                items,
                conflicts,
                next_cursor,
            } => Ok((items, conflicts, next_cursor)),
            other => Err(ClientError::Protocol(format!(
                "unexpected list_terminology reply: {other:?}"
            ))),
        }
    }

    /// Creates or updates a terminology entry over `ScopedRequest`.
    #[allow(clippy::too_many_arguments)]
    pub async fn upsert_term(
        &self,
        assertion: &ScopeAssertion,
        command_id: CommandId,
        vault_id: VaultId,
        term_id: Option<TermId>,
        base_revision: Option<u64>,
        term: String,
        aliases: Option<Vec<String>>,
        definition: String,
        markdown_body: Option<String>,
        examples: Option<Vec<String>>,
        see_also: Option<Vec<String>>,
        case_sensitive: Option<bool>,
        acronym: Option<bool>,
        classification: Option<DataClassification>,
        audience: Option<RecordAudience>,
    ) -> Result<(TermRecord, TermStatus), ClientError> {
        self.require_terminology_capability()?;
        match self
            .call(
                EngramRequest::UpsertTerm {
                    command_id,
                    vault_id,
                    term_id,
                    base_revision,
                    term,
                    aliases,
                    definition,
                    markdown_body,
                    examples,
                    see_also,
                    case_sensitive,
                    acronym,
                    classification,
                    audience,
                },
                Some(assertion),
            )
            .await?
        {
            EngramResponse::TermUpserted { record, status } => Ok((record, status)),
            other => Err(ClientError::Protocol(format!(
                "unexpected upsert_term reply: {other:?}"
            ))),
        }
    }
}
