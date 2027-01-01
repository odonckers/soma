//! Stage 2 extension seam for out-of-process `StdioTrackerProvider` plugins (`ADR-0010`).

use std::collections::BTreeMap;

use synapse::tracker::{
    CommentReceipt, CommentVisibility, MutationReceipt, NormalizedStatusTarget,
    NormalizedTaskDraft, NormalizedTaskPatch, OboProvenance, ProviderDescriptor, RelationReceipt,
    StatusMode, SyncDeltaPage, TaskFetchResult, TrackerCapabilities, TrackerProviderKind,
    WebhookPoke,
};
use uuid::Uuid;

use crate::error::TrackerError;
use crate::{TrackerFuture, TrackerProvider};

const STAGE2_MESSAGE: &str = "stdio tracker plugins land in ADR-0010 Stage 2";

/// Placeholder provider returned when `kind = "plugin"` is configured prior to Stage 2.
#[derive(Debug, Clone)]
pub struct PluginTrackerStub {
    pub command: String,
    pub args: Vec<String>,
}

impl PluginTrackerStub {
    pub fn new(command: impl Into<String>, args: Vec<String>) -> Self {
        Self {
            command: command.into(),
            args,
        }
    }
}

impl TrackerProvider for PluginTrackerStub {
    fn kind(&self) -> TrackerProviderKind {
        TrackerProviderKind::Plugin
    }

    fn capabilities(&self) -> TrackerCapabilities {
        TrackerCapabilities {
            status_mode: StatusMode::BinaryOnly,
            native_threads: false,
            scoped_labels: false,
            custom_statuses: false,
            sub_issues: false,
            blocking_relations: false,
            private_notes: false,
            optimistic_lock: false,
            webhooks: false,
        }
    }

    fn describe(&self) -> TrackerFuture<'_, ProviderDescriptor> {
        Box::pin(async move { Err(TrackerError::unsupported(STAGE2_MESSAGE)) })
    }

    fn pull_delta<'a>(
        &'a self,
        _cursor: Option<&'a str>,
        _if_none_match: Option<&'a str>,
        _limit: u32,
    ) -> TrackerFuture<'a, SyncDeltaPage> {
        Box::pin(async move { Err(TrackerError::unsupported(STAGE2_MESSAGE)) })
    }

    fn get_task<'a>(
        &'a self,
        _external_id: &'a str,
        _if_none_match: Option<&'a str>,
    ) -> TrackerFuture<'a, TaskFetchResult> {
        Box::pin(async move { Err(TrackerError::unsupported(STAGE2_MESSAGE)) })
    }

    fn create_task<'a>(
        &'a self,
        _idempotency_key: Uuid,
        _correlation_marker: &'a str,
        _draft: &'a NormalizedTaskDraft,
        _obo: &'a OboProvenance,
    ) -> TrackerFuture<'a, MutationReceipt> {
        Box::pin(async move { Err(TrackerError::unsupported(STAGE2_MESSAGE)) })
    }

    fn update_task<'a>(
        &'a self,
        _idempotency_key: Uuid,
        _external_id: &'a str,
        _expected_version: Option<&'a str>,
        _patch: &'a NormalizedTaskPatch,
        _obo: &'a OboProvenance,
    ) -> TrackerFuture<'a, MutationReceipt> {
        Box::pin(async move { Err(TrackerError::unsupported(STAGE2_MESSAGE)) })
    }

    fn transition_task<'a>(
        &'a self,
        _idempotency_key: Uuid,
        _external_id: &'a str,
        _expected_version: Option<&'a str>,
        _target_status: &'a NormalizedStatusTarget,
        _obo: &'a OboProvenance,
    ) -> TrackerFuture<'a, MutationReceipt> {
        Box::pin(async move { Err(TrackerError::unsupported(STAGE2_MESSAGE)) })
    }

    fn add_comment<'a>(
        &'a self,
        _idempotency_key: Uuid,
        _external_id: &'a str,
        _parent_external_comment_id: Option<&'a str>,
        _body: &'a str,
        _visibility: CommentVisibility,
        _obo: &'a OboProvenance,
    ) -> TrackerFuture<'a, CommentReceipt> {
        Box::pin(async move { Err(TrackerError::unsupported(STAGE2_MESSAGE)) })
    }

    fn set_relations<'a>(
        &'a self,
        _idempotency_key: Uuid,
        _external_id: &'a str,
        _parent_external_id: Option<&'a str>,
        _blocked_by_external_ids: &'a [String],
    ) -> TrackerFuture<'a, RelationReceipt> {
        Box::pin(async move { Err(TrackerError::unsupported(STAGE2_MESSAGE)) })
    }

    fn verify_webhook(
        &self,
        _headers: &BTreeMap<String, String>,
        _body_sha256: &str,
        _raw_body: &str,
    ) -> Result<WebhookPoke, TrackerError> {
        Err(TrackerError::unsupported(STAGE2_MESSAGE))
    }
}
