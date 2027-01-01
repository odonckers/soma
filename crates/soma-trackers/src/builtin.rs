//! Zero-dependency built-in Soma WAL tracker provider (`kind = "soma"`).

use std::collections::BTreeMap;

use synapse::tracker::{
    CommentReceipt, CommentVisibility, MutationReceipt, NormalizedStatusTarget,
    NormalizedTaskDraft, NormalizedTaskPatch, OboProvenance, ProviderDescriptor, RateLimitPolicy,
    RelationReceipt, SyncDeltaPage, TaskFetchResult, TrackerCapabilities, TrackerProviderKind,
    WebhookPoke,
};
use uuid::Uuid;

use crate::error::TrackerError;
use crate::{TrackerFuture, TrackerProvider};

/// Built-in local-only provider (`somad` `EventStore` is the authority; zero network I/O).
#[derive(Debug, Clone, Default)]
pub struct BuiltinProvider;

impl BuiltinProvider {
    pub const fn new() -> Self {
        Self
    }
}

impl TrackerProvider for BuiltinProvider {
    fn kind(&self) -> TrackerProviderKind {
        TrackerProviderKind::Soma
    }

    fn capabilities(&self) -> TrackerCapabilities {
        TrackerCapabilities::builtin()
    }

    fn describe(&self) -> TrackerFuture<'_, ProviderDescriptor> {
        Box::pin(async move {
            Ok(ProviderDescriptor {
                provider_kind: TrackerProviderKind::Soma,
                display_target: "soma-local".to_owned(),
                capabilities: self.capabilities(),
                rate_limit_policy: RateLimitPolicy {
                    default_poll_active_secs: 0,
                    default_poll_idle_secs: 0,
                },
            })
        })
    }

    fn pull_delta<'a>(
        &'a self,
        _cursor: Option<&'a str>,
        _if_none_match: Option<&'a str>,
        _limit: u32,
    ) -> TrackerFuture<'a, SyncDeltaPage> {
        Box::pin(async move {
            Ok(SyncDeltaPage {
                not_modified: true,
                ..SyncDeltaPage::default()
            })
        })
    }

    fn get_task<'a>(
        &'a self,
        _external_id: &'a str,
        _if_none_match: Option<&'a str>,
    ) -> TrackerFuture<'a, TaskFetchResult> {
        Box::pin(async move {
            Err(TrackerError::unsupported(
                "built-in soma tracker is served directly from somad EventStore",
            ))
        })
    }

    fn create_task<'a>(
        &'a self,
        _idempotency_key: Uuid,
        _correlation_marker: &'a str,
        _draft: &'a NormalizedTaskDraft,
        _obo: &'a OboProvenance,
    ) -> TrackerFuture<'a, MutationReceipt> {
        Box::pin(async move {
            Err(TrackerError::unsupported(
                "built-in soma tracker commits directly to somad EventStore",
            ))
        })
    }

    fn update_task<'a>(
        &'a self,
        _idempotency_key: Uuid,
        _external_id: &'a str,
        _expected_version: Option<&'a str>,
        _patch: &'a NormalizedTaskPatch,
        _obo: &'a OboProvenance,
    ) -> TrackerFuture<'a, MutationReceipt> {
        Box::pin(async move {
            Err(TrackerError::unsupported(
                "built-in soma tracker commits directly to somad EventStore",
            ))
        })
    }

    fn transition_task<'a>(
        &'a self,
        _idempotency_key: Uuid,
        _external_id: &'a str,
        _expected_version: Option<&'a str>,
        _target_status: &'a NormalizedStatusTarget,
        _obo: &'a OboProvenance,
    ) -> TrackerFuture<'a, MutationReceipt> {
        Box::pin(async move {
            Err(TrackerError::unsupported(
                "built-in soma tracker commits directly to somad EventStore",
            ))
        })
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
        Box::pin(async move {
            Err(TrackerError::unsupported(
                "built-in soma tracker commits directly to somad EventStore",
            ))
        })
    }

    fn set_relations<'a>(
        &'a self,
        _idempotency_key: Uuid,
        _external_id: &'a str,
        _parent_external_id: Option<&'a str>,
        _blocked_by_external_ids: &'a [String],
    ) -> TrackerFuture<'a, RelationReceipt> {
        Box::pin(async move {
            Err(TrackerError::unsupported(
                "built-in soma tracker commits directly to somad EventStore",
            ))
        })
    }

    fn verify_webhook(
        &self,
        _headers: &BTreeMap<String, String>,
        _body_sha256: &str,
        _raw_body: &str,
    ) -> Result<WebhookPoke, TrackerError> {
        Err(TrackerError::unsupported(
            "built-in soma tracker does not accept webhooks",
        ))
    }
}
