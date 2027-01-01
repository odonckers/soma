//! GitLab Issues first-party adapter (`kind = "gitlab"`, REST v4, `ADR-0010`).

use std::collections::BTreeMap;

use http::{Method, StatusCode};
use serde_json::{Value, json};
use synapse::tracker::{
    CommentReceipt, CommentVisibility, ExternalAuthor, MutationReceipt, NormalizedComment,
    NormalizedRelation, NormalizedRelationKind, NormalizedStatusTarget, NormalizedTask,
    NormalizedTaskDraft, NormalizedTaskPatch, NormalizedTaskState, OboProvenance,
    ProviderDescriptor, RateLimitPolicy, RelationReceipt, StatusMode, SyncDeltaPage,
    TaskFetchResult, TrackerCapabilities, TrackerProviderKind, WebhookPoke, embed_intent_marker,
    extract_intent_marker, validate_external_url,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::TrackerError;
use crate::http_client::{
    MUTATION_TIMEOUT, PULL_TIMEOUT, TrackerHttpClient, encode_path_segment, header_get_ci,
    map_http_error,
};
use crate::{TrackerFuture, TrackerProvider, constant_time_eq};

/// Configuration for [`GitLabProvider`].
#[derive(Debug, Clone)]
pub struct GitLabConfig {
    pub base_url: String,
    pub project_path: String,
    pub status_prefix: String,
    /// `true` on GitLab Premium/Ultimate (server-enforced scoped labels); `false` on Free/CE.
    pub scoped_labels: bool,
    pub webhook_token: Option<Zeroizing<String>>,
}

impl GitLabConfig {
    pub fn new(base_url: impl Into<String>, project_path: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            project_path: project_path.into(),
            status_prefix: "status::".to_owned(),
            scoped_labels: false,
            webhook_token: None,
        }
    }
}

/// First-party GitLab Issues adapter speaking REST v4.
pub struct GitLabProvider {
    client: TrackerHttpClient,
    cfg: GitLabConfig,
    token: Zeroizing<String>,
    secrets: Vec<String>,
    id_to_iid: std::sync::Mutex<BTreeMap<String, String>>,
    note_to_discussion: std::sync::Mutex<BTreeMap<String, String>>,
}

impl GitLabProvider {
    pub fn new(cfg: GitLabConfig, token: String) -> Result<Self, TrackerError> {
        let client = TrackerHttpClient::new(&cfg.base_url)?;
        let mut secrets = vec![token.clone()];
        if let Some(wt) = &cfg.webhook_token {
            secrets.push((**wt).clone());
        }
        Ok(Self {
            client,
            cfg,
            token: Zeroizing::new(token),
            secrets,
            id_to_iid: std::sync::Mutex::new(BTreeMap::new()),
            note_to_discussion: std::sync::Mutex::new(BTreeMap::new()),
        })
    }

    /// Registers a durable `global_id -> project_iid` mapping (used after restart).
    pub fn register_iid(&self, global_id: &str, iid: &str) {
        if let Ok(mut map) = self.id_to_iid.lock() {
            map.insert(global_id.to_owned(), iid.to_owned());
        }
    }

    fn resolve_iid(&self, external_id: &str) -> Result<String, TrackerError> {
        self.id_to_iid
            .lock()
            .ok()
            .and_then(|map| map.get(external_id).cloned())
            .ok_or_else(|| {
                TrackerError::not_found(format!(
                    "GitLab project IID unknown for global issue id '{external_id}'; sync project first"
                ))
            })
    }

    fn auth_headers(&self) -> BTreeMap<String, String> {
        let mut h = BTreeMap::new();
        h.insert("private-token".to_owned(), self.token.as_str().to_owned());
        h
    }

    fn project_api_path(&self) -> String {
        format!(
            "/api/v4/projects/{}",
            encode_path_segment(&self.cfg.project_path)
        )
    }

    fn display_for(&self, iid: &str) -> String {
        format!("{}#{iid}", self.cfg.project_path)
    }

    #[allow(clippy::too_many_lines)]
    fn map_issue(&self, raw: &Value, _etag: Option<&str>) -> Result<NormalizedTask, TrackerError> {
        // GitLab global `issue.id` is the canonical external_id (surviving across projects within a namespace).
        let external_id = raw
            .get("id")
            .and_then(|v| {
                v.as_u64()
                    .map(|n| n.to_string())
                    .or_else(|| v.as_str().map(str::to_owned))
            })
            .ok_or_else(|| TrackerError::malformed("GitLab issue missing id"))?;
        let iid = raw
            .get("iid")
            .and_then(|v| {
                v.as_u64()
                    .map(|n| n.to_string())
                    .or_else(|| v.as_str().map(str::to_owned))
            })
            .unwrap_or_else(|| external_id.clone());
        self.register_iid(&external_id, &iid);
        let title = raw
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let body = raw
            .get("description")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let state_str = raw.get("state").and_then(Value::as_str).unwrap_or("opened");
        let state = if state_str.eq_ignore_ascii_case("closed") {
            NormalizedTaskState::Closed
        } else {
            NormalizedTaskState::Open
        };
        let labels: Vec<String> = raw
            .get("labels")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();

        let status_labels: Vec<String> = labels
            .iter()
            .filter(|l| l.starts_with(&self.cfg.status_prefix))
            .cloned()
            .collect();
        let status_conflict = if !self.cfg.scoped_labels && status_labels.len() > 1 {
            Some(status_labels.clone())
        } else {
            None
        };
        let status_key = match state {
            NormalizedTaskState::Closed => {
                if status_labels
                    .iter()
                    .any(|l| l.ends_with("cancelled") || l.ends_with("canceled"))
                {
                    "cancelled".to_owned()
                } else {
                    "done".to_owned()
                }
            }
            NormalizedTaskState::Open => {
                if let Some(first) = status_labels.first() {
                    first
                        .strip_prefix(&self.cfg.status_prefix)
                        .unwrap_or(first)
                        .replace('-', "_")
                } else {
                    "todo".to_owned()
                }
            }
        };

        let author = parse_gitlab_author(raw.get("author"));
        let assignee_ids: Vec<String> = raw
            .get("assignees")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|u| u.get("id").and_then(Value::as_u64).map(|id| id.to_string()))
                    .collect()
            })
            .unwrap_or_default();

        let moved_to_external_id = raw.get("moved_to_id").and_then(|v| {
            v.as_u64()
                .map(|n| n.to_string())
                .or_else(|| v.as_str().map(str::to_owned))
        });
        let url = raw
            .get("web_url")
            .and_then(Value::as_str)
            .and_then(|u| validate_external_url(u, self.client.allows_http()));
        let correlation_marker = body.as_deref().and_then(extract_intent_marker);
        let updated_at = raw
            .get("updated_at")
            .and_then(Value::as_str)
            .unwrap_or("1970-01-01T00:00:00Z")
            .to_owned();
        let priority = labels.iter().find_map(|l| {
            let rest = l
                .strip_prefix("priority::")
                .or_else(|| l.strip_prefix("priority:"))?;
            let norm = rest.trim().to_ascii_lowercase();
            matches!(norm.as_str(), "urgent" | "high" | "medium" | "low" | "none").then_some(norm)
        });
        let upstream_version = updated_at.clone();

        Ok(NormalizedTask {
            external_id,
            display: self.display_for(&iid),
            title,
            body,
            state,
            status_key,
            labels,
            author,
            assignee_ids,
            url,
            moved_to_external_id,
            status_conflict,
            priority,
            correlation_marker,
            changes: Vec::new(),
            updated_at,
            upstream_version,
        })
    }

    fn status_label_for(&self, status_key: &str) -> String {
        format!("{}{}", self.cfg.status_prefix, status_key.replace('_', "-"))
    }
}

fn parse_gitlab_author(raw: Option<&Value>) -> ExternalAuthor {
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
        .and_then(|o| o.get("username"))
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_owned();
    let display_name = obj
        .and_then(|o| o.get("name"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let is_bot = obj
        .and_then(|o| o.get("bot"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    ExternalAuthor {
        external_user_id,
        username,
        display_name,
        is_bot,
    }
}

impl TrackerProvider for GitLabProvider {
    fn kind(&self) -> TrackerProviderKind {
        TrackerProviderKind::Gitlab
    }

    fn capabilities(&self) -> TrackerCapabilities {
        TrackerCapabilities {
            status_mode: if self.cfg.scoped_labels {
                StatusMode::NativeScopedLabels
            } else {
                StatusMode::EmulatedLabels
            },
            native_threads: true,
            scoped_labels: self.cfg.scoped_labels,
            custom_statuses: false,
            sub_issues: false,
            blocking_relations: true,
            private_notes: true,
            optimistic_lock: false,
            webhooks: self.cfg.webhook_token.is_some(),
        }
    }

    fn describe(&self) -> TrackerFuture<'_, ProviderDescriptor> {
        Box::pin(async move {
            Ok(ProviderDescriptor {
                provider_kind: TrackerProviderKind::Gitlab,
                display_target: self.cfg.project_path.clone(),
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
                "{}/issues?scope=all&order_by=updated_at&sort=asc&per_page={per_page}&page={page_in}",
                self.project_api_path()
            );
            if let Some(after) = since_opt {
                path.push_str("&updated_after=");
                path.push_str(&encode_path_segment(after));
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
                return Err(map_http_error(&resp, &self.secrets, "gitlab pull_delta"));
            }
            let raw_issues: Vec<Value> = resp.json(&self.secrets)?;
            let mut tasks = Vec::new();
            let mut last_ts = since_opt.map(str::to_owned);
            for raw in &raw_issues {
                let task = self.map_issue(raw, None)?;
                last_ts = Some(task.updated_at.clone());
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

    #[allow(clippy::too_many_lines)]
    fn get_task<'a>(
        &'a self,
        external_id: &'a str,
        if_none_match: Option<&'a str>,
    ) -> TrackerFuture<'a, TaskFetchResult> {
        Box::pin(async move {
            let iid = if let Ok(i) = self.resolve_iid(external_id) {
                i
            } else {
                let headers = self.auth_headers();
                let mut found_iid = None;
                let mut more_pages_remaining = false;
                let mut last_rate_limit = synapse::tracker::RateLimitSnapshot::default();
                for page in 1..=20u32 {
                    let list_path = format!(
                        "{}/issues?scope=all&per_page=100&page={page}",
                        self.project_api_path()
                    );
                    let list_resp = self
                        .client
                        .send(
                            Method::GET,
                            &list_path,
                            &headers,
                            None,
                            None,
                            PULL_TIMEOUT,
                            &self.secrets,
                        )
                        .await?;
                    if !list_resp.status.is_success() {
                        return Err(map_http_error(
                            &list_resp,
                            &self.secrets,
                            "gitlab get_task resolve",
                        ));
                    }
                    last_rate_limit = list_resp.rate_limit.clone();
                    let next_page_hdr = list_resp
                        .headers
                        .get("x-next-page")
                        .and_then(|v| v.to_str().ok())
                        .map(|v| v.trim().to_owned())
                        .filter(|v| !v.is_empty());
                    let items: Vec<Value> = list_resp.json(&self.secrets)?;
                    let item_count = items.len();
                    for item in &items {
                        let gid = item.get("id").and_then(|v| {
                            v.as_u64()
                                .map(|n| n.to_string())
                                .or_else(|| v.as_str().map(str::to_owned))
                        });
                        let item_iid = item.get("iid").and_then(|v| {
                            v.as_u64()
                                .map(|n| n.to_string())
                                .or_else(|| v.as_str().map(str::to_owned))
                        });
                        if let (Some(g), Some(i)) = (gid, item_iid) {
                            self.register_iid(&g, &i);
                            if g == external_id {
                                found_iid = Some(i);
                            }
                        }
                    }
                    more_pages_remaining = next_page_hdr.is_some() || item_count >= 100;
                    if found_iid.is_some() || !more_pages_remaining {
                        break;
                    }
                }
                let Some(resolved) = found_iid else {
                    if more_pages_remaining {
                        return Err(TrackerError::unavailable(format!(
                            "GitLab IID lookup for '{external_id}' exceeded page limit with more pages remaining"
                        )));
                    }
                    return Ok(TaskFetchResult {
                        not_modified: false,
                        task: None,
                        rate_limit: last_rate_limit,
                    });
                };
                resolved
            };
            let issue_path = format!(
                "{}/issues/{}",
                self.project_api_path(),
                encode_path_segment(&iid)
            );
            let headers = self.auth_headers();
            let resp = self
                .client
                .send(
                    Method::GET,
                    &issue_path,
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
                return Err(map_http_error(&resp, &self.secrets, "gitlab get_task"));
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
            let path = format!("{}/issues", self.project_api_path());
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
            if let Some(p) = &draft.priority {
                let prefix = if self.cfg.scoped_labels {
                    "priority::"
                } else {
                    "priority:"
                };
                let pl = format!("{prefix}{p}");
                if !labels.contains(&pl) {
                    labels.push(pl);
                }
            }
            let description = embed_intent_marker(draft.body.as_deref(), correlation_marker);
            let payload = json!({
                "title": draft.title,
                "description": description,
                "labels": labels.join(","),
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
                return Err(map_http_error(&resp, &self.secrets, "gitlab create_task"));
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
            let iid = self.resolve_iid(external_id)?;
            let issue_path = format!(
                "{}/issues/{}",
                self.project_api_path(),
                encode_path_segment(&iid)
            );
            let mut obj = serde_json::Map::new();
            if let Some(t) = &patch.title {
                obj.insert("title".to_owned(), json!(t));
            }
            if let Some(b) = &patch.body {
                obj.insert("description".to_owned(), json!(b));
            }
            let mut add_labels = patch.add_labels.clone();
            let mut remove_labels = patch.remove_labels.clone();
            if let Some(p) = &patch.priority {
                let prefix = if self.cfg.scoped_labels {
                    "priority::"
                } else {
                    "priority:"
                };
                let pl = format!("{prefix}{p}");
                if !add_labels.contains(&pl) {
                    add_labels.push(pl.clone());
                }
                for pfx in ["priority::", "priority:"] {
                    for level in ["urgent", "high", "medium", "low", "none"] {
                        let old = format!("{pfx}{level}");
                        if old != pl && !remove_labels.contains(&old) {
                            remove_labels.push(old);
                        }
                    }
                }
            }
            if !add_labels.is_empty() {
                obj.insert("add_labels".to_owned(), json!(add_labels.join(",")));
            }
            if !remove_labels.is_empty() {
                obj.insert("remove_labels".to_owned(), json!(remove_labels.join(",")));
            }
            let headers = self.auth_headers();
            let resp = self
                .client
                .send(
                    Method::PUT,
                    &issue_path,
                    &headers,
                    None,
                    Some(&Value::Object(obj)),
                    MUTATION_TIMEOUT,
                    &self.secrets,
                )
                .await?;
            if !resp.status.is_success() {
                return Err(map_http_error(&resp, &self.secrets, "gitlab update_task"));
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
            let iid = self.resolve_iid(external_id)?;
            let issue_path = format!(
                "{}/issues/{}",
                self.project_api_path(),
                encode_path_segment(&iid)
            );
            let mut obj = serde_json::Map::new();
            // Always use targeted add_labels/remove_labels (never full `labels` replacement).
            if !target_status.remove_status_labels.is_empty() {
                let to_remove: Vec<&str> = target_status
                    .remove_status_labels
                    .iter()
                    .map(String::as_str)
                    .filter(|l| l.starts_with(&self.cfg.status_prefix))
                    .collect();
                if !to_remove.is_empty() {
                    obj.insert("remove_labels".to_owned(), json!(to_remove.join(",")));
                }
            }
            match target_status.state {
                NormalizedTaskState::Open => {
                    obj.insert("state_event".to_owned(), json!("reopen"));
                    if target_status.status_key != "todo" && target_status.status_key != "backlog" {
                        obj.insert(
                            "add_labels".to_owned(),
                            json!(self.status_label_for(&target_status.status_key)),
                        );
                    }
                }
                NormalizedTaskState::Closed => {
                    obj.insert("state_event".to_owned(), json!("close"));
                    if target_status.status_key == "cancelled" {
                        obj.insert(
                            "add_labels".to_owned(),
                            json!(self.status_label_for("cancelled")),
                        );
                    }
                }
            }
            let headers = self.auth_headers();
            let resp = self
                .client
                .send(
                    Method::PUT,
                    &issue_path,
                    &headers,
                    None,
                    Some(&Value::Object(obj)),
                    MUTATION_TIMEOUT,
                    &self.secrets,
                )
                .await?;
            if !resp.status.is_success() {
                return Err(map_http_error(
                    &resp,
                    &self.secrets,
                    "gitlab transition_task",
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

    #[allow(clippy::too_many_lines)]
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
            let internal = visibility == CommentVisibility::Internal;
            let iid = self.resolve_iid(external_id)?;
            let resolved_disc = parent_external_comment_id.map(|pid| {
                self.note_to_discussion
                    .lock()
                    .ok()
                    .and_then(|m| m.get(pid).cloned())
                    .unwrap_or_else(|| pid.to_owned())
            });
            let path = if let Some(ref discussion_id) = resolved_disc {
                format!(
                    "{}/issues/{}/discussions/{}/notes",
                    self.project_api_path(),
                    encode_path_segment(&iid),
                    encode_path_segment(discussion_id)
                )
            } else {
                format!(
                    "{}/issues/{}/discussions",
                    self.project_api_path(),
                    encode_path_segment(&iid)
                )
            };
            let payload = json!({
                "body": body,
                "internal": internal,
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
                return Err(map_http_error(&resp, &self.secrets, "gitlab add_comment"));
            }
            let raw: Value = resp.json(&self.secrets)?;
            let note = if let Some(first) = raw
                .get("notes")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
            {
                first
            } else {
                &raw
            };
            let thread_id = raw
                .get("id")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .or_else(|| resolved_disc.clone());
            let ext_comment_id = note
                .get("id")
                .and_then(|v| {
                    v.as_u64()
                        .map(|n| n.to_string())
                        .or_else(|| v.as_str().map(str::to_owned))
                })
                .unwrap_or_default();
            if let Some(ref disc_id) = thread_id
                && !ext_comment_id.is_empty()
                && let Ok(mut map) = self.note_to_discussion.lock()
            {
                map.insert(ext_comment_id.clone(), disc_id.clone());
            }
            let comment = NormalizedComment {
                external_comment_id: ext_comment_id,
                task_external_id: external_id.to_owned(),
                parent_external_comment_id: parent_external_comment_id.map(str::to_owned),
                thread_id,
                body: note
                    .get("body")
                    .and_then(Value::as_str)
                    .unwrap_or(body)
                    .to_owned(),
                visibility: if note
                    .get("internal")
                    .and_then(Value::as_bool)
                    .unwrap_or(internal)
                {
                    CommentVisibility::Internal
                } else {
                    CommentVisibility::Public
                },
                author: parse_gitlab_author(note.get("author")),
                created_at: note
                    .get("created_at")
                    .and_then(Value::as_str)
                    .unwrap_or("1970-01-01T00:00:00Z")
                    .to_owned(),
                updated_at: note
                    .get("updated_at")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
            };
            Ok(CommentReceipt {
                comment,
                rate_limit: resp.rate_limit,
            })
        })
    }

    fn set_relations<'a>(
        &'a self,
        _idempotency_key: Uuid,
        external_id: &'a str,
        parent_external_id: Option<&'a str>,
        blocked_by_external_ids: &'a [String],
    ) -> TrackerFuture<'a, RelationReceipt> {
        Box::pin(async move {
            if parent_external_id.is_some() {
                return Err(TrackerError::unsupported(
                    "GitLab parent Work Item relation writes require GraphQL; keep parent in somad local overlay",
                ));
            }
            let iid = self.resolve_iid(external_id)?;
            let headers = self.auth_headers();
            let mut relations = Vec::new();
            let mut last_rl = synapse::tracker::RateLimitSnapshot::default();
            for blocker in blocked_by_external_ids {
                let target_iid = self.resolve_iid(blocker)?;
                let path = format!(
                    "{}/issues/{}/links",
                    self.project_api_path(),
                    encode_path_segment(&iid)
                );
                let payload = json!({
                    "target_project_id": self.cfg.project_path,
                    "target_issue_iid": target_iid,
                    "link_type": "is_blocked_by",
                });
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
                    return Err(map_http_error(&resp, &self.secrets, "gitlab set_relations"));
                }
                last_rl = resp.rate_limit;
                relations.push(NormalizedRelation {
                    source_external_id: external_id.to_owned(),
                    target_external_id: blocker.clone(),
                    kind: NormalizedRelationKind::BlockedBy,
                    note: None,
                });
            }
            Ok(RelationReceipt {
                relations,
                rate_limit: last_rl,
            })
        })
    }

    fn verify_webhook(
        &self,
        headers: &BTreeMap<String, String>,
        _body_sha256: &str,
        raw_body: &str,
    ) -> Result<WebhookPoke, TrackerError> {
        let Some(expected) = &self.cfg.webhook_token else {
            return Err(TrackerError::unsupported(
                "GitLab webhook token not configured",
            ));
        };
        let Some(presented) = header_get_ci(headers, "x-gitlab-token") else {
            return Ok(WebhookPoke {
                verified: false,
                dirty_external_ids: Vec::new(),
            });
        };
        if !constant_time_eq(expected.as_bytes(), presented.as_bytes()) {
            return Ok(WebhookPoke {
                verified: false,
                dirty_external_ids: Vec::new(),
            });
        }
        let dirty_external_ids = serde_json::from_str::<Value>(raw_body)
            .ok()
            .and_then(|v| {
                v.get("object_attributes")
                    .and_then(|o| o.get("id"))
                    .and_then(Value::as_u64)
                    .map(|n| vec![n.to_string()])
            })
            .unwrap_or_default();
        Ok(WebhookPoke {
            verified: true,
            dirty_external_ids,
        })
    }

    fn register_external_iid(&self, global_id: &str, display: &str) {
        if let Some((proj, iid)) = display.rsplit_once('#')
            && proj == self.cfg.project_path
            && !iid.is_empty()
            && iid.bytes().all(|b| b.is_ascii_digit())
        {
            self.register_iid(global_id, iid);
        }
    }

    fn register_comment_thread(&self, external_comment_id: &str, thread_id: &str) {
        if !external_comment_id.is_empty()
            && !thread_id.is_empty()
            && let Ok(mut map) = self.note_to_discussion.lock()
        {
            map.insert(external_comment_id.to_owned(), thread_id.to_owned());
        }
    }
}
