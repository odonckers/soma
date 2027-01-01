//! Universal common tracker protocol and Stage 1 first-party adapters (`ADR-0010`).
//!
//! Leaf workspace crate (`ALLOWED_DEPS["soma-trackers"] = {"synapse"}`) providing:
//! - [`TrackerProvider`] trait and normalized error/config types.
//! - [`http_client::TrackerHttpClient`] built on `hyper` + `tokio-rustls` with explicit
//!   `rustls::crypto::aws_lc_rs::default_provider()` (avoiding workspace feature-unification
//!   panics) and strict URL-scheme validation.
//! - [`builtin::BuiltinProvider`] (`kind = "soma"`, zero network I/O).
//! - [`github::GitHubProvider`] (`kind = "github"`, REST v3 + GraphQL v4).
//! - [`gitlab::GitLabProvider`] (`kind = "gitlab"`, REST v4, Premium & Free/CE modes).
//! - [`redmine::RedmineProvider`] (`kind = "redmine"`, REST JSON API).
//! - Stage 2 [`plugin::PluginTrackerStub`] seam for future `StdioTrackerProvider`.

pub mod builtin;
pub mod error;
pub mod github;
pub mod gitlab;
pub mod http_client;
pub mod plugin;
pub mod redmine;

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use synapse::tracker::CommentVisibility;
use synapse::tracker::{
    CommentReceipt, MutationReceipt, NormalizedStatusTarget, NormalizedTaskDraft,
    NormalizedTaskPatch, OboProvenance, ProviderDescriptor, RelationReceipt, SyncDeltaPage,
    TaskFetchResult, TrackerCapabilities, TrackerProviderKind, WebhookPoke,
};
use uuid::Uuid;

pub use error::TrackerError;

/// Boxed `Send` future returned by [`TrackerProvider`] methods.
pub type TrackerFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, TrackerError>> + Send + 'a>>;

/// Universal async contract implemented by every compiled and Stage 2 stdio tracker adapter.
pub trait TrackerProvider: Send + Sync {
    /// Returns the provider kind (`soma`, `github`, `gitlab`, `redmine`, `plugin`).
    fn kind(&self) -> TrackerProviderKind;

    /// Returns the static or negotiated capability bitset.
    fn capabilities(&self) -> TrackerCapabilities;

    /// Returns the provider descriptor (`describe` operation).
    fn describe(&self) -> TrackerFuture<'_, ProviderDescriptor>;

    /// Incremental conditional delta fetch (`pull_delta`).
    fn pull_delta<'a>(
        &'a self,
        cursor: Option<&'a str>,
        if_none_match: Option<&'a str>,
        limit: u32,
    ) -> TrackerFuture<'a, SyncDeltaPage>;

    /// Point fetch for a single external issue (`get_task`).
    fn get_task<'a>(
        &'a self,
        external_id: &'a str,
        if_none_match: Option<&'a str>,
    ) -> TrackerFuture<'a, TaskFetchResult>;

    /// Create a new task upstream embedding `correlation_marker`.
    fn create_task<'a>(
        &'a self,
        idempotency_key: Uuid,
        correlation_marker: &'a str,
        draft: &'a NormalizedTaskDraft,
        obo: &'a OboProvenance,
    ) -> TrackerFuture<'a, MutationReceipt>;

    /// Sparse partial update preserving unmapped upstream fields and labels.
    fn update_task<'a>(
        &'a self,
        idempotency_key: Uuid,
        external_id: &'a str,
        expected_version: Option<&'a str>,
        patch: &'a NormalizedTaskPatch,
        obo: &'a OboProvenance,
    ) -> TrackerFuture<'a, MutationReceipt>;

    /// Status transition using targeted label add/remove when emulated.
    fn transition_task<'a>(
        &'a self,
        idempotency_key: Uuid,
        external_id: &'a str,
        expected_version: Option<&'a str>,
        target_status: &'a NormalizedStatusTarget,
        obo: &'a OboProvenance,
    ) -> TrackerFuture<'a, MutationReceipt>;

    /// Post a comment/note/journal entry upstream.
    fn add_comment<'a>(
        &'a self,
        idempotency_key: Uuid,
        external_id: &'a str,
        parent_external_comment_id: Option<&'a str>,
        body: &'a str,
        visibility: CommentVisibility,
        obo: &'a OboProvenance,
    ) -> TrackerFuture<'a, CommentReceipt>;

    /// Sync hierarchy and blocking relations where supported by upstream.
    fn set_relations<'a>(
        &'a self,
        idempotency_key: Uuid,
        external_id: &'a str,
        parent_external_id: Option<&'a str>,
        blocked_by_external_ids: &'a [String],
    ) -> TrackerFuture<'a, RelationReceipt>;

    /// Constant-time webhook signature/token check producing dirty-ID wakeup hints only.
    fn verify_webhook(
        &self,
        headers: &BTreeMap<String, String>,
        body_sha256: &str,
        raw_body: &str,
    ) -> Result<WebhookPoke, TrackerError>;

    /// Re-seeds any provider-local durable ID mapping (e.g. GitLab global `id -> project iid`)
    /// from an `IssueRecord.external_ref.display` string after daemon restart or policy reload.
    fn register_external_iid(&self, _global_id: &str, _display: &str) {}

    /// Re-seeds any provider-local durable comment-to-thread mapping (e.g. GitLab `note_id -> discussion_id`)
    /// after daemon restart or policy reload.
    fn register_comment_thread(&self, _external_comment_id: &str, _thread_id: &str) {}
}

/// Shared handle to a [`TrackerProvider`].
pub type SharedTrackerProvider = Arc<dyn TrackerProvider>;

/// Constant-time byte comparison helper for webhook tokens and HMAC signatures.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    if a.len() != b.len() {
        return false;
    }
    a.ct_eq(b).into()
}

/// Redacts known external tracker secret prefixes and any dynamic secret values.
pub fn redact_tracker_secrets(input: &str, dynamic_secrets: &[String]) -> String {
    let mut out = input.to_owned();
    for secret in dynamic_secrets {
        if secret.len() >= 6 && out.contains(secret.as_str()) {
            out = out.replace(secret.as_str(), "[REDACTED]");
        }
    }
    for prefix in [
        "github_pat_",
        "ghp_",
        "ghs_",
        "gho_",
        "ghu_",
        "glpat-",
        "gloas-",
        "gldt-",
    ] {
        out = redact_prefix_token(&out, prefix);
    }
    out
}

fn redact_prefix_token(input: &str, prefix: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = rest.find(prefix) {
        result.push_str(&rest[..pos]);
        let after = &rest[pos + prefix.len()..];
        let token_len = after
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
            .count();
        if token_len >= 6 {
            result.push_str("[REDACTED]");
            rest = &after[token_len..];
        } else {
            result.push_str(prefix);
            rest = after;
        }
    }
    result.push_str(rest);
    result
}
