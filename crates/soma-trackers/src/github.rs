//! GitHub Issues first-party adapter (`kind = "github"`, REST v3, `ADR-0010`).

use std::collections::BTreeMap;

use hmac::{Hmac, Mac};
use http::{Method, StatusCode};
use serde_json::{Value, json};
use sha2::Sha256;
use synapse::tracker::{
    CommentReceipt, CommentVisibility, ExternalAuthor, MutationReceipt, NormalizedComment,
    NormalizedStatusTarget, NormalizedTask, NormalizedTaskDraft, NormalizedTaskPatch,
    NormalizedTaskState, OboProvenance, ProviderDescriptor, RateLimitPolicy, RelationReceipt,
    StateReason, StatusMode, SyncDeltaPage, TaskFetchResult, TrackerCapabilities,
    TrackerProviderKind, WebhookPoke, embed_intent_marker, extract_intent_marker,
    extract_parent_comment_marker, format_flat_reply, validate_external_url,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::TrackerError;
use crate::http_client::{
    MUTATION_TIMEOUT, PULL_TIMEOUT, TrackerHttpClient, encode_path_segment, header_get_ci,
    map_http_error,
};
use crate::{TrackerFuture, TrackerProvider, constant_time_eq};

type HmacSha256 = Hmac<Sha256>;

/// Configuration for [`GitHubProvider`].
#[derive(Debug, Clone)]
pub struct GitHubConfig {
    pub base_url: String,
    pub owner: String,
    pub repo: String,
    pub status_prefix: String,
    pub webhook_secret: Option<Zeroizing<String>>,
    pub projects_v2_status_field: Option<String>,
}

impl GitHubConfig {
    pub fn new(
        base_url: impl Into<String>,
        owner: impl Into<String>,
        repo: impl Into<String>,
    ) -> Self {
        Self {
            base_url: base_url.into(),
            owner: owner.into(),
            repo: repo.into(),
            status_prefix: "status:".to_owned(),
            webhook_secret: None,
            projects_v2_status_field: None,
        }
    }
}

/// First-party GitHub Issues adapter speaking REST v3.
pub struct GitHubProvider {
    client: TrackerHttpClient,
    cfg: GitHubConfig,
    token: Zeroizing<String>,
    secrets: Vec<String>,
}

impl GitHubProvider {
    pub fn new(cfg: GitHubConfig, token: String) -> Result<Self, TrackerError> {
        let client = TrackerHttpClient::new(&cfg.base_url)?;
        let mut secrets = vec![token.clone()];
        if let Some(ws) = &cfg.webhook_secret {
            secrets.push((**ws).clone());
        }
        Ok(Self {
            client,
            cfg,
            token: Zeroizing::new(token),
            secrets,
        })
    }

    fn auth_headers(&self) -> BTreeMap<String, String> {
        let mut h = BTreeMap::new();
        h.insert(
            "accept".to_owned(),
            "application/vnd.github+json".to_owned(),
        );
        h.insert(
            "authorization".to_owned(),
            format!("Bearer {}", self.token.as_str()),
        );
        h.insert("x-github-api-version".to_owned(), "2022-11-28".to_owned());
        h
    }

    fn repo_path(&self) -> String {
        format!(
            "/repos/{}/{}",
            encode_path_segment(&self.cfg.owner),
            encode_path_segment(&self.cfg.repo)
        )
    }

    fn display_for(&self, number: &str) -> String {
        format!("{}/{}#{number}", self.cfg.owner, self.cfg.repo)
    }

    #[allow(clippy::too_many_lines)]
    fn map_issue(&self, raw: &Value, etag: Option<&str>) -> Result<NormalizedTask, TrackerError> {
        let number = raw
            .get("number")
            .and_then(|v| {
                v.as_u64()
                    .map(|n| n.to_string())
                    .or_else(|| v.as_str().map(str::to_owned))
            })
            .ok_or_else(|| TrackerError::malformed("GitHub issue missing number"))?;
        let external_id = raw
            .get("number")
            .and_then(Value::as_u64)
            .map(|n| n.to_string())
            .or_else(|| raw.get("id").and_then(Value::as_u64).map(|n| n.to_string()))
            .unwrap_or_else(|| number.clone());
        let title = raw
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let body = raw.get("body").and_then(Value::as_str).map(str::to_owned);
        let state_str = raw.get("state").and_then(Value::as_str).unwrap_or("open");
        let state = if state_str.eq_ignore_ascii_case("closed") {
            NormalizedTaskState::Closed
        } else {
            NormalizedTaskState::Open
        };
        let state_reason = raw.get("state_reason").and_then(Value::as_str);

        let labels: Vec<String> = raw
            .get("labels")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|l| l.get("name").and_then(Value::as_str).or_else(|| l.as_str()))
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();

        let status_labels: Vec<String> = labels
            .iter()
            .filter(|l| l.starts_with(&self.cfg.status_prefix))
            .cloned()
            .collect();
        let status_conflict = if status_labels.len() > 1 {
            Some(status_labels.clone())
        } else {
            None
        };
        let status_key = match state {
            NormalizedTaskState::Closed => match state_reason {
                Some("not_planned") => "cancelled".to_owned(),
                _ => "done".to_owned(),
            },
            NormalizedTaskState::Open => {
                if let Some(first) = status_labels.first() {
                    let suffix = first.strip_prefix(&self.cfg.status_prefix).unwrap_or(first);
                    suffix.replace('-', "_")
                } else {
                    "todo".to_owned()
                }
            }
        };

        let author = parse_github_author(raw.get("user"));
        let assignee_ids: Vec<String> = raw
            .get("assignees")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|u| u.get("id").and_then(Value::as_u64).map(|id| id.to_string()))
                    .collect()
            })
            .unwrap_or_default();

        let url = raw
            .get("html_url")
            .and_then(Value::as_str)
            .and_then(|u| validate_external_url(u, self.client.allows_http()));
        let correlation_marker = body.as_deref().and_then(extract_intent_marker);
        let updated_at = raw
            .get("updated_at")
            .and_then(Value::as_str)
            .unwrap_or("1970-01-01T00:00:00Z")
            .to_owned();
        let upstream_version = etag.map_or_else(|| updated_at.clone(), str::to_owned);

        Ok(NormalizedTask {
            external_id,
            display: self.display_for(&number),
            title,
            body,
            state,
            status_key,
            labels,
            author,
            assignee_ids,
            url,
            moved_to_external_id: None,
            status_conflict,
            priority: None,
            correlation_marker,
            changes: Vec::new(),
            updated_at,
            upstream_version,
        })
    }

    fn map_comment(task_external_id: &str, raw: &Value) -> NormalizedComment {
        let external_comment_id = raw
            .get("id")
            .and_then(|v| {
                v.as_u64()
                    .map(|n| n.to_string())
                    .or_else(|| v.as_str().map(str::to_owned))
            })
            .unwrap_or_default();
        let body = raw
            .get("body")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let parent_external_comment_id = extract_parent_comment_marker(&body);
        let author = parse_github_author(raw.get("user"));
        let created_at = raw
            .get("created_at")
            .and_then(Value::as_str)
            .unwrap_or("1970-01-01T00:00:00Z")
            .to_owned();
        let updated_at = raw
            .get("updated_at")
            .and_then(Value::as_str)
            .map(str::to_owned);

        NormalizedComment {
            external_comment_id,
            task_external_id: task_external_id.to_owned(),
            parent_external_comment_id,
            thread_id: None,
            body,
            visibility: CommentVisibility::Public,
            author,
            created_at,
            updated_at,
        }
    }

    fn status_label_for(&self, status_key: &str) -> String {
        format!("{}{}", self.cfg.status_prefix, status_key.replace('_', "-"))
    }
}

fn parse_github_author(raw: Option<&Value>) -> ExternalAuthor {
    let obj = raw.and_then(Value::as_object);
    let external_user_id = obj
        .and_then(|o| o.get("id"))
        .and_then(|v| {
            v.as_u64()
                .map(|n| n.to_string())
                .or_else(|| v.as_str().map(str::to_owned))
        })
        .unwrap_or_else(|| "0".to_owned());
    let username = obj
        .and_then(|o| o.get("login"))
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_owned();
    let is_bot = obj
        .and_then(|o| o.get("type"))
        .and_then(Value::as_str)
        .is_some_and(|t| t.eq_ignore_ascii_case("Bot"));
    ExternalAuthor {
        external_user_id,
        username,
        display_name: None,
        is_bot,
    }
}

impl TrackerProvider for GitHubProvider {
    fn kind(&self) -> TrackerProviderKind {
        TrackerProviderKind::Github
    }

    fn capabilities(&self) -> TrackerCapabilities {
        let tier_b = self.cfg.projects_v2_status_field.is_some();
        TrackerCapabilities {
            status_mode: if tier_b {
                StatusMode::NativeFields
            } else {
                StatusMode::EmulatedLabels
            },
            native_threads: false,
            scoped_labels: false,
            custom_statuses: tier_b,
            sub_issues: false,
            blocking_relations: false,
            private_notes: false,
            optimistic_lock: false,
            webhooks: self.cfg.webhook_secret.is_some(),
        }
    }

    fn describe(&self) -> TrackerFuture<'_, ProviderDescriptor> {
        Box::pin(async move {
            Ok(ProviderDescriptor {
                provider_kind: TrackerProviderKind::Github,
                display_target: format!("{}/{}", self.cfg.owner, self.cfg.repo),
                capabilities: self.capabilities(),
                rate_limit_policy: RateLimitPolicy::default(),
            })
        })
    }

    fn pull_delta<'a>(
        &'a self,
        cursor: Option<&'a str>,
        if_none_match: Option<&'a str>,
        limit: u32,
    ) -> TrackerFuture<'a, SyncDeltaPage> {
        Box::pin(async move {
            let per_page = limit.clamp(1, 100);
            let (since_opt, page_in) = match cursor {
                Some(c) => match c.split_once('|') {
                    Some((ts, pg)) => (
                        (!ts.is_empty()).then_some(ts),
                        pg.parse::<u32>().unwrap_or(1).max(1),
                    ),
                    None => (Some(c), 1),
                },
                None => (None, 1),
            };
            let mut path = format!(
                "{}/issues?state=all&sort=updated&direction=asc&per_page={per_page}&page={page_in}",
                self.repo_path()
            );
            if let Some(since) = since_opt {
                path.push_str("&since=");
                path.push_str(&encode_path_segment(since));
            }
            let headers = self.auth_headers();
            let resp = self
                .client
                .send(
                    Method::GET,
                    &path,
                    &headers,
                    if_none_match,
                    None,
                    PULL_TIMEOUT,
                    &self.secrets,
                )
                .await?;
            if resp.status == StatusCode::NOT_MODIFIED {
                return Ok(SyncDeltaPage {
                    not_modified: true,
                    etag: if_none_match.map(str::to_owned),
                    rate_limit: resp.rate_limit,
                    ..SyncDeltaPage::default()
                });
            }
            if !resp.status.is_success() {
                return Err(map_http_error(&resp, &self.secrets, "github pull_delta"));
            }
            let raw_issues: Vec<Value> = resp.json(&self.secrets)?;
            let mut tasks = Vec::new();
            let mut last_ts = since_opt.map(str::to_owned);
            for raw in &raw_issues {
                if let Some(ts) = raw.get("updated_at").and_then(Value::as_str) {
                    last_ts = Some(ts.to_owned());
                }
                if raw.get("pull_request").is_some() {
                    continue;
                }
                let task = self.map_issue(raw, None)?;
                tasks.push(task);
            }
            let has_more = raw_issues.len() >= per_page as usize;
            let next_cursor = if has_more {
                Some(format!(
                    "{}|{}",
                    since_opt.unwrap_or(""),
                    page_in.saturating_add(1)
                ))
            } else {
                last_ts
            };
            Ok(SyncDeltaPage {
                not_modified: false,
                tasks,
                comments: Vec::new(),
                relations: Vec::new(),
                tombstones: Vec::new(),
                next_cursor,
                etag: resp.etag,
                has_more,
                rate_limit: resp.rate_limit,
            })
        })
    }

    fn get_task<'a>(
        &'a self,
        external_id: &'a str,
        if_none_match: Option<&'a str>,
    ) -> TrackerFuture<'a, TaskFetchResult> {
        Box::pin(async move {
            let path = format!(
                "{}/issues/{}",
                self.repo_path(),
                encode_path_segment(external_id)
            );
            let headers = self.auth_headers();
            let resp = self
                .client
                .send(
                    Method::GET,
                    &path,
                    &headers,
                    if_none_match,
                    None,
                    PULL_TIMEOUT,
                    &self.secrets,
                )
                .await?;
            if resp.status == StatusCode::NOT_MODIFIED {
                return Ok(TaskFetchResult {
                    not_modified: true,
                    task: None,
                    rate_limit: resp.rate_limit,
                });
            }
            if resp.status == StatusCode::NOT_FOUND {
                return Ok(TaskFetchResult {
                    not_modified: false,
                    task: None,
                    rate_limit: resp.rate_limit,
                });
            }
            if !resp.status.is_success() {
                return Err(map_http_error(&resp, &self.secrets, "github get_task"));
            }
            let raw: Value = resp.json(&self.secrets)?;
            let task = self.map_issue(&raw, resp.etag.as_deref())?;
            Ok(TaskFetchResult {
                not_modified: false,
                task: Some(task),
                rate_limit: resp.rate_limit,
            })
        })
    }

    fn create_task<'a>(
        &'a self,
        _idempotency_key: Uuid,
        correlation_marker: &'a str,
        draft: &'a NormalizedTaskDraft,
        _obo: &'a OboProvenance,
    ) -> TrackerFuture<'a, MutationReceipt> {
        Box::pin(async move {
            let path = format!("{}/issues", self.repo_path());
            let mut labels = draft.labels.clone();
            if draft.status.state == NormalizedTaskState::Open
                && draft.status.status_key != "todo"
                && draft.status.status_key != "backlog"
            {
                let sl = self.status_label_for(&draft.status.status_key);
                if !labels.contains(&sl) {
                    labels.push(sl);
                }
            }
            let body = embed_intent_marker(draft.body.as_deref(), correlation_marker);
            let payload = json!({
                "title": draft.title,
                "body": body,
                "labels": labels,
            });
            let headers = self.auth_headers();
            let resp = self
                .client
                .send(
                    Method::POST,
                    &path,
                    &headers,
                    None,
                    Some(&payload),
                    MUTATION_TIMEOUT,
                    &self.secrets,
                )
                .await?;
            if !resp.status.is_success() {
                return Err(map_http_error(&resp, &self.secrets, "github create_task"));
            }
            let raw: Value = resp.json(&self.secrets)?;
            let task = self.map_issue(&raw, resp.etag.as_deref())?;
            let upstream_version = task.upstream_version.clone();
            Ok(MutationReceipt {
                task,
                upstream_version,
                rate_limit: resp.rate_limit,
            })
        })
    }

    fn update_task<'a>(
        &'a self,
        _idempotency_key: Uuid,
        external_id: &'a str,
        _expected_version: Option<&'a str>,
        patch: &'a NormalizedTaskPatch,
        _obo: &'a OboProvenance,
    ) -> TrackerFuture<'a, MutationReceipt> {
        Box::pin(async move {
            let headers = self.auth_headers();
            let issue_path = format!(
                "{}/issues/{}",
                self.repo_path(),
                encode_path_segment(external_id)
            );

            // Targeted label add/remove — NEVER PUT /issues/{n}/labels full replacement.
            if !patch.add_labels.is_empty() {
                let labels_path = format!("{issue_path}/labels");
                let payload = json!({ "labels": patch.add_labels });
                let resp = self
                    .client
                    .send(
                        Method::POST,
                        &labels_path,
                        &headers,
                        None,
                        Some(&payload),
                        MUTATION_TIMEOUT,
                        &self.secrets,
                    )
                    .await?;
                if !resp.status.is_success() {
                    return Err(map_http_error(&resp, &self.secrets, "github add_labels"));
                }
            }
            for label in &patch.remove_labels {
                let del_path = format!("{issue_path}/labels/{}", encode_path_segment(label));
                let resp = self
                    .client
                    .send(
                        Method::DELETE,
                        &del_path,
                        &headers,
                        None,
                        None,
                        MUTATION_TIMEOUT,
                        &self.secrets,
                    )
                    .await?;
                if !resp.status.is_success() && resp.status != StatusCode::NOT_FOUND {
                    return Err(map_http_error(&resp, &self.secrets, "github delete_label"));
                }
            }

            let mut body_obj = serde_json::Map::new();
            if let Some(t) = &patch.title {
                body_obj.insert("title".to_owned(), json!(t));
            }
            if let Some(b) = &patch.body {
                body_obj.insert("body".to_owned(), json!(b));
            }
            let resp = if body_obj.is_empty() {
                self.client
                    .send(
                        Method::GET,
                        &issue_path,
                        &headers,
                        None,
                        None,
                        MUTATION_TIMEOUT,
                        &self.secrets,
                    )
                    .await?
            } else {
                self.client
                    .send(
                        Method::PATCH,
                        &issue_path,
                        &headers,
                        None,
                        Some(&Value::Object(body_obj)),
                        MUTATION_TIMEOUT,
                        &self.secrets,
                    )
                    .await?
            };
            if !resp.status.is_success() {
                return Err(map_http_error(&resp, &self.secrets, "github update_task"));
            }
            let raw: Value = resp.json(&self.secrets)?;
            let task = self.map_issue(&raw, resp.etag.as_deref())?;
            let upstream_version = task.upstream_version.clone();
            Ok(MutationReceipt {
                task,
                upstream_version,
                rate_limit: resp.rate_limit,
            })
        })
    }

    fn transition_task<'a>(
        &'a self,
        _idempotency_key: Uuid,
        external_id: &'a str,
        _expected_version: Option<&'a str>,
        target_status: &'a NormalizedStatusTarget,
        _obo: &'a OboProvenance,
    ) -> TrackerFuture<'a, MutationReceipt> {
        Box::pin(async move {
            let headers = self.auth_headers();
            let issue_path = format!(
                "{}/issues/{}",
                self.repo_path(),
                encode_path_segment(external_id)
            );

            // Targeted per-label DELETE of prior status:* labels ONLY (never PUT full list).
            for label in &target_status.remove_status_labels {
                if label.starts_with(&self.cfg.status_prefix) {
                    let del_path = format!("{issue_path}/labels/{}", encode_path_segment(label));
                    let resp = self
                        .client
                        .send(
                            Method::DELETE,
                            &del_path,
                            &headers,
                            None,
                            None,
                            MUTATION_TIMEOUT,
                            &self.secrets,
                        )
                        .await?;
                    if !resp.status.is_success() && resp.status != StatusCode::NOT_FOUND {
                        return Err(map_http_error(
                            &resp,
                            &self.secrets,
                            "github remove status label",
                        ));
                    }
                }
            }

            if target_status.state == NormalizedTaskState::Open
                && target_status.status_key != "todo"
                && target_status.status_key != "backlog"
            {
                let add_label = self.status_label_for(&target_status.status_key);
                let labels_path = format!("{issue_path}/labels");
                let payload = json!({ "labels": [add_label] });
                let resp = self
                    .client
                    .send(
                        Method::POST,
                        &labels_path,
                        &headers,
                        None,
                        Some(&payload),
                        MUTATION_TIMEOUT,
                        &self.secrets,
                    )
                    .await?;
                if !resp.status.is_success() {
                    return Err(map_http_error(
                        &resp,
                        &self.secrets,
                        "github add status label",
                    ));
                }
            }

            let mut patch = serde_json::Map::new();
            match target_status.state {
                NormalizedTaskState::Open => {
                    patch.insert("state".to_owned(), json!("open"));
                }
                NormalizedTaskState::Closed => {
                    patch.insert("state".to_owned(), json!("closed"));
                    let reason = match target_status.state_reason {
                        Some(StateReason::NotPlanned) => "not_planned",
                        _ => "completed",
                    };
                    patch.insert("state_reason".to_owned(), json!(reason));
                }
            }
            let resp = self
                .client
                .send(
                    Method::PATCH,
                    &issue_path,
                    &headers,
                    None,
                    Some(&Value::Object(patch)),
                    MUTATION_TIMEOUT,
                    &self.secrets,
                )
                .await?;
            if !resp.status.is_success() {
                return Err(map_http_error(
                    &resp,
                    &self.secrets,
                    "github transition_task",
                ));
            }
            let raw: Value = resp.json(&self.secrets)?;
            let task = self.map_issue(&raw, resp.etag.as_deref())?;
            let upstream_version = task.upstream_version.clone();
            Ok(MutationReceipt {
                task,
                upstream_version,
                rate_limit: resp.rate_limit,
            })
        })
    }

    fn add_comment<'a>(
        &'a self,
        _idempotency_key: Uuid,
        external_id: &'a str,
        parent_external_comment_id: Option<&'a str>,
        body: &'a str,
        visibility: CommentVisibility,
        _obo: &'a OboProvenance,
    ) -> TrackerFuture<'a, CommentReceipt> {
        Box::pin(async move {
            if visibility == CommentVisibility::Internal {
                return Err(TrackerError::unsupported(
                    "GitHub Issues does not support private/internal notes",
                ));
            }
            let formatted_body = match parent_external_comment_id {
                Some(parent_id) => format_flat_reply(parent_id, None, body),
                None => body.to_owned(),
            };
            let path = format!(
                "{}/issues/{}/comments",
                self.repo_path(),
                encode_path_segment(external_id)
            );
            let headers = self.auth_headers();
            let payload = json!({ "body": formatted_body });
            let resp = self
                .client
                .send(
                    Method::POST,
                    &path,
                    &headers,
                    None,
                    Some(&payload),
                    MUTATION_TIMEOUT,
                    &self.secrets,
                )
                .await?;
            if !resp.status.is_success() {
                return Err(map_http_error(&resp, &self.secrets, "github add_comment"));
            }
            let raw: Value = resp.json(&self.secrets)?;
            Ok(CommentReceipt {
                comment: Self::map_comment(external_id, &raw),
                rate_limit: resp.rate_limit,
            })
        })
    }

    fn set_relations<'a>(
        &'a self,
        _idempotency_key: Uuid,
        _external_id: &'a str,
        parent_external_id: Option<&'a str>,
        blocked_by_external_ids: &'a [String],
    ) -> TrackerFuture<'a, RelationReceipt> {
        Box::pin(async move {
            if parent_external_id.is_some() || !blocked_by_external_ids.is_empty() {
                return Err(TrackerError::unsupported(
                    "GitHub relation writes are not supported by REST v3 adapter; keep relations in somad local overlay",
                ));
            }
            Ok(RelationReceipt {
                relations: Vec::new(),
                rate_limit: synapse::tracker::RateLimitSnapshot::default(),
            })
        })
    }

    fn verify_webhook(
        &self,
        headers: &BTreeMap<String, String>,
        _body_sha256: &str,
        raw_body: &str,
    ) -> Result<WebhookPoke, TrackerError> {
        let Some(secret) = &self.cfg.webhook_secret else {
            return Err(TrackerError::unsupported(
                "GitHub webhook secret not configured",
            ));
        };
        let Some(sig_header) = header_get_ci(headers, "x-hub-signature-256") else {
            return Ok(WebhookPoke {
                verified: false,
                dirty_external_ids: Vec::new(),
            });
        };
        let Some(hex_sig) = sig_header.strip_prefix("sha256=") else {
            return Ok(WebhookPoke {
                verified: false,
                dirty_external_ids: Vec::new(),
            });
        };
        let Ok(sig_bytes) = hex::decode(hex_sig.trim()) else {
            return Ok(WebhookPoke {
                verified: false,
                dirty_external_ids: Vec::new(),
            });
        };
        let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
            .map_err(|_| TrackerError::malformed("invalid HMAC key"))?;
        mac.update(raw_body.as_bytes());
        let expected = mac.finalize().into_bytes();
        if !constant_time_eq(&expected, &sig_bytes) {
            return Ok(WebhookPoke {
                verified: false,
                dirty_external_ids: Vec::new(),
            });
        }
        let dirty_external_ids = serde_json::from_str::<Value>(raw_body)
            .ok()
            .and_then(|v| {
                v.get("issue")
                    .and_then(|i| i.get("number"))
                    .and_then(Value::as_u64)
                    .map(|n| vec![n.to_string()])
            })
            .unwrap_or_default();
        Ok(WebhookPoke {
            verified: true,
            dirty_external_ids,
        })
    }
}
