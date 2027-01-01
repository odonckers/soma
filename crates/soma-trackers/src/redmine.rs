//! Redmine first-party adapter (`kind = "redmine"`, REST JSON API, `ADR-0010`).

use std::collections::BTreeMap;

use http::{Method, StatusCode};
use serde_json::{Value, json};
use synapse::tracker::{
    CommentReceipt, CommentVisibility, ExternalAuthor, MutationReceipt, NormalizedChangeEvent,
    NormalizedChangeField, NormalizedComment, NormalizedRelation, NormalizedRelationKind,
    NormalizedStatusTarget, NormalizedTask, NormalizedTaskDraft, NormalizedTaskPatch,
    NormalizedTaskState, OboProvenance, ProviderDescriptor, RateLimitPolicy, RelationReceipt,
    StatusMode, SyncDeltaPage, TaskFetchResult, TrackerCapabilities, TrackerProviderKind,
    WebhookPoke, embed_intent_marker, extract_intent_marker, extract_parent_comment_marker,
    format_flat_reply, validate_external_url,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::TrackerError;
use crate::http_client::{
    MUTATION_TIMEOUT, PULL_TIMEOUT, TrackerHttpClient, encode_path_segment, header_get_ci,
    map_http_error,
};
use crate::{TrackerFuture, TrackerProvider, constant_time_eq};

/// Configuration for [`RedmineProvider`].
#[derive(Debug, Clone)]
pub struct RedmineConfig {
    pub base_url: String,
    pub project_identifier: String,
    /// Stock Redmine REST API omits `lock_version`; default `false`.
    pub optimistic_lock: bool,
    pub status_id_map: BTreeMap<String, u64>,
    pub closed_status_ids: Vec<u64>,
    pub webhook_token: Option<Zeroizing<String>>,
}

impl RedmineConfig {
    pub fn new(base_url: impl Into<String>, project_identifier: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            project_identifier: project_identifier.into(),
            optimistic_lock: false,
            status_id_map: BTreeMap::new(),
            closed_status_ids: Vec::new(),
            webhook_token: None,
        }
    }
}

/// First-party Redmine adapter speaking the REST JSON API.
pub struct RedmineProvider {
    client: TrackerHttpClient,
    cfg: RedmineConfig,
    api_key: Zeroizing<String>,
    secrets: Vec<String>,
}

impl RedmineProvider {
    pub fn new(cfg: RedmineConfig, api_key: String) -> Result<Self, TrackerError> {
        let client = TrackerHttpClient::new(&cfg.base_url)?;
        let mut secrets = vec![api_key.clone()];
        if let Some(wt) = &cfg.webhook_token {
            secrets.push((**wt).clone());
        }
        Ok(Self {
            client,
            cfg,
            api_key: Zeroizing::new(api_key),
            secrets,
        })
    }

    fn auth_headers(&self, obo: Option<&OboProvenance>) -> BTreeMap<String, String> {
        let mut h = BTreeMap::new();
        h.insert(
            "x-redmine-api-key".to_owned(),
            self.api_key.as_str().to_owned(),
        );
        if let Some(switch_user) = obo.and_then(|o| o.on_behalf_of_external_user_id.as_deref()) {
            h.insert("x-redmine-switch-user".to_owned(), switch_user.to_owned());
        }
        h
    }

    fn status_key_for(
        &self,
        status_id: Option<u64>,
        status_name: &str,
    ) -> (NormalizedTaskState, String) {
        if let Some(id) = status_id {
            if let Some((k, _)) = self.cfg.status_id_map.iter().find(|(_, v)| **v == id) {
                let state = if self.cfg.closed_status_ids.contains(&id)
                    || matches!(k.as_str(), "done" | "cancelled")
                {
                    NormalizedTaskState::Closed
                } else {
                    NormalizedTaskState::Open
                };
                return (state, k.clone());
            }
            if self.cfg.closed_status_ids.contains(&id) {
                return (NormalizedTaskState::Closed, "done".to_owned());
            }
        }
        let lower = status_name.to_ascii_lowercase();
        if lower.contains("closed") || lower.contains("resolved") {
            (NormalizedTaskState::Closed, "done".to_owned())
        } else if lower.contains("reject") || lower.contains("cancel") {
            (NormalizedTaskState::Closed, "cancelled".to_owned())
        } else if lower.contains("progress") {
            (NormalizedTaskState::Open, "in_progress".to_owned())
        } else if lower.contains("review") || lower.contains("feedback") {
            (NormalizedTaskState::Open, "in_review".to_owned())
        } else if lower.contains("block") {
            (NormalizedTaskState::Open, "blocked".to_owned())
        } else {
            (NormalizedTaskState::Open, "todo".to_owned())
        }
    }

    #[allow(clippy::too_many_lines)]
    fn map_issue(
        &self,
        raw: &Value,
    ) -> Result<
        (
            NormalizedTask,
            Vec<NormalizedComment>,
            Vec<NormalizedRelation>,
        ),
        TrackerError,
    > {
        let external_id = raw
            .get("id")
            .and_then(|v| {
                v.as_u64()
                    .map(|n| n.to_string())
                    .or_else(|| v.as_str().map(str::to_owned))
            })
            .ok_or_else(|| TrackerError::malformed("Redmine issue missing id"))?;
        let title = raw
            .get("subject")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let body = raw
            .get("description")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let status_obj = raw.get("status");
        let status_id = status_obj.and_then(|s| s.get("id")).and_then(Value::as_u64);
        let status_name = status_obj
            .and_then(|s| s.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("New");
        let (state, status_key) = self.status_key_for(status_id, status_name);

        let author = parse_redmine_author(raw.get("author"));
        let assignee_ids = raw
            .get("assigned_to")
            .and_then(|a| a.get("id"))
            .and_then(Value::as_u64)
            .map(|id| vec![id.to_string()])
            .unwrap_or_default();
        let updated_at = raw
            .get("updated_on")
            .and_then(Value::as_str)
            .unwrap_or("1970-01-01T00:00:00Z")
            .to_owned();
        let upstream_version = if self.cfg.optimistic_lock {
            raw.get("lock_version")
                .and_then(Value::as_u64)
                .map_or_else(|| updated_at.clone(), |v| v.to_string())
        } else {
            updated_at.clone()
        };
        let url_candidate = format!(
            "{}/issues/{external_id}",
            self.cfg.base_url.trim_end_matches('/')
        );
        let url = validate_external_url(&url_candidate, self.client.allows_http());
        let correlation_marker = body.as_deref().and_then(extract_intent_marker);

        let mut comments = Vec::new();
        let mut changes = Vec::new();
        if let Some(journals) = raw.get("journals").and_then(Value::as_array) {
            for j in journals {
                let jid = j
                    .get("id")
                    .and_then(|v| {
                        v.as_u64()
                            .map(|n| n.to_string())
                            .or_else(|| v.as_str().map(str::to_owned))
                    })
                    .unwrap_or_default();
                let j_author = parse_redmine_author(j.get("user"));
                let created_at = j
                    .get("created_on")
                    .and_then(Value::as_str)
                    .unwrap_or("1970-01-01T00:00:00Z")
                    .to_owned();
                if let Some(notes) = j.get("notes").and_then(Value::as_str)
                    && !notes.is_empty()
                {
                    let is_private = j
                        .get("private_notes")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let parent_external_comment_id = extract_parent_comment_marker(notes);
                    comments.push(NormalizedComment {
                        external_comment_id: jid.clone(),
                        task_external_id: external_id.clone(),
                        parent_external_comment_id,
                        thread_id: None,
                        body: notes.to_owned(),
                        visibility: if is_private {
                            CommentVisibility::Internal
                        } else {
                            CommentVisibility::Public
                        },
                        author: j_author.clone(),
                        created_at: created_at.clone(),
                        updated_at: None,
                    });
                }
                if let Some(details) = j.get("details").and_then(Value::as_array) {
                    for (idx, d) in details.iter().enumerate() {
                        let name = d.get("name").and_then(Value::as_str).unwrap_or("other");
                        let field = match name {
                            "status_id" => NormalizedChangeField::Status,
                            "subject" => NormalizedChangeField::Title,
                            "description" => NormalizedChangeField::Body,
                            "assigned_to_id" => NormalizedChangeField::Assignees,
                            _ => NormalizedChangeField::Other,
                        };
                        changes.push(NormalizedChangeEvent {
                            change_id: format!("{jid}-{idx}"),
                            field,
                            author: Some(j_author.clone()),
                            changed_at: created_at.clone(),
                            from_value: d
                                .get("old_value")
                                .and_then(Value::as_str)
                                .map(str::to_owned),
                            to_value: d
                                .get("new_value")
                                .and_then(Value::as_str)
                                .map(str::to_owned),
                        });
                    }
                }
            }
        }

        let mut relations = Vec::new();
        if let Some(parent_id) = raw
            .get("parent")
            .and_then(|p| p.get("id"))
            .and_then(Value::as_u64)
        {
            relations.push(NormalizedRelation {
                source_external_id: external_id.clone(),
                target_external_id: parent_id.to_string(),
                kind: NormalizedRelationKind::Parent,
                note: None,
            });
        }
        if let Some(raw_rels) = raw.get("relations").and_then(Value::as_array) {
            for r in raw_rels {
                let kind = match r.get("relation_type").and_then(Value::as_str) {
                    Some("blocks" | "precedes") => NormalizedRelationKind::Blocks,
                    Some("blocked" | "follows") => NormalizedRelationKind::BlockedBy,
                    _ => continue,
                };
                if let (Some(from_id), Some(to_id)) = (
                    r.get("issue_id").and_then(Value::as_u64),
                    r.get("issue_to_id").and_then(Value::as_u64),
                ) {
                    relations.push(NormalizedRelation {
                        source_external_id: from_id.to_string(),
                        target_external_id: to_id.to_string(),
                        kind,
                        note: None,
                    });
                }
            }
        }

        let task = NormalizedTask {
            external_id: external_id.clone(),
            display: format!("#{external_id}"),
            title,
            body,
            state,
            status_key,
            labels: Vec::new(),
            author,
            assignee_ids,
            url,
            moved_to_external_id: None,
            status_conflict: None,
            priority: raw
                .get("priority")
                .and_then(|p| p.get("name"))
                .and_then(Value::as_str)
                .map(str::to_ascii_lowercase),
            correlation_marker,
            changes,
            updated_at,
            upstream_version,
        };
        Ok((task, comments, relations))
    }
}

fn parse_redmine_author(raw: Option<&Value>) -> ExternalAuthor {
    let obj = raw.and_then(Value::as_object);
    let external_user_id = obj
        .and_then(|o| o.get("id"))
        .and_then(|v| {
            v.as_u64()
                .map(|n| n.to_string())
                .or_else(|| v.as_str().map(str::to_owned))
        })
        .unwrap_or_else(|| "0".to_owned());
    let display_name = obj
        .and_then(|o| o.get("name"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let username = display_name
        .clone()
        .unwrap_or_else(|| format!("user-{external_user_id}"));
    ExternalAuthor {
        external_user_id,
        username,
        display_name,
        is_bot: false,
    }
}

impl TrackerProvider for RedmineProvider {
    fn kind(&self) -> TrackerProviderKind {
        TrackerProviderKind::Redmine
    }

    fn capabilities(&self) -> TrackerCapabilities {
        TrackerCapabilities {
            status_mode: StatusMode::NativeFields,
            native_threads: false,
            scoped_labels: false,
            custom_statuses: true,
            sub_issues: true,
            blocking_relations: true,
            private_notes: true,
            optimistic_lock: self.cfg.optimistic_lock,
            webhooks: self.cfg.webhook_token.is_some(),
        }
    }

    fn describe(&self) -> TrackerFuture<'_, ProviderDescriptor> {
        Box::pin(async move {
            Ok(ProviderDescriptor {
                provider_kind: TrackerProviderKind::Redmine,
                display_target: self.cfg.project_identifier.clone(),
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
            let (since_opt, offset_in) = match cursor {
                Some(c) => match c.split_once('|') {
                    Some((ts, off)) => (Some(ts), off.parse::<u32>().unwrap_or(0)),
                    None => (Some(c), 0),
                },
                None => (None, 0),
            };
            let mut path = format!(
                "/issues.json?project_id={}&status_id=*&sort=updated_on:asc&limit={per_page}&offset={offset_in}",
                encode_path_segment(&self.cfg.project_identifier)
            );
            if let Some(since) = since_opt {
                path.push_str("&updated_on=");
                path.push_str(&encode_path_segment(&format!(">={since}")));
            }
            let headers = self.auth_headers(None);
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
                return Err(map_http_error(&resp, &self.secrets, "redmine pull_delta"));
            }
            let body: Value = resp.json(&self.secrets)?;
            let raw_issues = body
                .get("issues")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let mut tasks = Vec::new();
            let mut comments = Vec::new();
            let mut relations = Vec::new();
            let mut last_ts = since_opt.map(str::to_owned);
            for raw in &raw_issues {
                let (task, c, r) = self.map_issue(raw)?;
                last_ts = Some(task.updated_at.clone());
                tasks.push(task);
                comments.extend(c);
                relations.extend(r);
            }
            let has_more = raw_issues.len() >= per_page as usize;
            let next_cursor = if has_more {
                if let Some(ref ts) = last_ts {
                    if Some(ts.as_str()) == since_opt {
                        Some(format!("{ts}|{}", offset_in.saturating_add(per_page)))
                    } else {
                        let tied = tasks.iter().filter(|t| &t.updated_at == ts).count();
                        Some(format!("{ts}|{tied}"))
                    }
                } else {
                    None
                }
            } else {
                last_ts
            };
            Ok(SyncDeltaPage {
                not_modified: false,
                tasks,
                comments,
                relations,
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
                "/issues/{}.json?include=journals,relations",
                encode_path_segment(external_id)
            );
            let headers = self.auth_headers(None);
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
                return Err(map_http_error(&resp, &self.secrets, "redmine get_task"));
            }
            let body: Value = resp.json(&self.secrets)?;
            let raw = body
                .get("issue")
                .ok_or_else(|| TrackerError::malformed("Redmine response missing issue object"))?;
            let (task, _, _) = self.map_issue(raw)?;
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
        obo: &'a OboProvenance,
    ) -> TrackerFuture<'a, MutationReceipt> {
        Box::pin(async move {
            let description = embed_intent_marker(draft.body.as_deref(), correlation_marker);
            let mut issue_obj = serde_json::Map::new();
            issue_obj.insert("project_id".to_owned(), json!(self.cfg.project_identifier));
            issue_obj.insert("subject".to_owned(), json!(draft.title));
            issue_obj.insert("description".to_owned(), json!(description));
            if let Some(status_id) = self.cfg.status_id_map.get(&draft.status.status_key) {
                issue_obj.insert("status_id".to_owned(), json!(status_id));
            }
            let payload = json!({ "issue": Value::Object(issue_obj) });
            let headers = self.auth_headers(Some(obo));
            let resp = self
                .client
                .send(
                    Method::POST,
                    "/issues.json",
                    &headers,
                    None,
                    Some(&payload),
                    MUTATION_TIMEOUT,
                    &self.secrets,
                )
                .await?;
            if !resp.status.is_success() {
                return Err(map_http_error(&resp, &self.secrets, "redmine create_task"));
            }
            let body: Value = resp.json(&self.secrets)?;
            let raw = body
                .get("issue")
                .ok_or_else(|| TrackerError::malformed("Redmine create response missing issue"))?;
            let (task, _, _) = self.map_issue(raw)?;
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
        expected_version: Option<&'a str>,
        patch: &'a NormalizedTaskPatch,
        obo: &'a OboProvenance,
    ) -> TrackerFuture<'a, MutationReceipt> {
        Box::pin(async move {
            let mut issue_obj = serde_json::Map::new();
            if let Some(t) = &patch.title {
                issue_obj.insert("subject".to_owned(), json!(t));
            }
            if let Some(b) = &patch.body {
                issue_obj.insert("description".to_owned(), json!(b));
            }
            if self.cfg.optimistic_lock
                && let Some(ver) = expected_version
                && let Ok(lv) = ver.parse::<u64>()
            {
                issue_obj.insert("lock_version".to_owned(), json!(lv));
            }
            let issue_path = format!("/issues/{}.json", encode_path_segment(external_id));
            let payload = json!({ "issue": Value::Object(issue_obj) });
            let headers = self.auth_headers(Some(obo));
            let resp = self
                .client
                .send(
                    Method::PUT,
                    &issue_path,
                    &headers,
                    None,
                    Some(&payload),
                    MUTATION_TIMEOUT,
                    &self.secrets,
                )
                .await?;
            if !resp.status.is_success() {
                return Err(map_http_error(&resp, &self.secrets, "redmine update_task"));
            }
            let fetched = self.get_task(external_id, None).await?;
            let task = fetched
                .task
                .ok_or_else(|| TrackerError::not_found("Redmine issue vanished after update"))?;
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
        expected_version: Option<&'a str>,
        target_status: &'a NormalizedStatusTarget,
        obo: &'a OboProvenance,
    ) -> TrackerFuture<'a, MutationReceipt> {
        Box::pin(async move {
            let mut issue_obj = serde_json::Map::new();
            if let Some(status_id) = self.cfg.status_id_map.get(&target_status.status_key) {
                issue_obj.insert("status_id".to_owned(), json!(status_id));
            }
            if self.cfg.optimistic_lock
                && let Some(ver) = expected_version
                && let Ok(lv) = ver.parse::<u64>()
            {
                issue_obj.insert("lock_version".to_owned(), json!(lv));
            }
            let issue_path = format!("/issues/{}.json", encode_path_segment(external_id));
            let payload = json!({ "issue": Value::Object(issue_obj) });
            let headers = self.auth_headers(Some(obo));
            let resp = self
                .client
                .send(
                    Method::PUT,
                    &issue_path,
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
                    "redmine transition_task",
                ));
            }
            let fetched = self.get_task(external_id, None).await?;
            let task = fetched.task.ok_or_else(|| {
                TrackerError::not_found("Redmine issue vanished after transition")
            })?;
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
        obo: &'a OboProvenance,
    ) -> TrackerFuture<'a, CommentReceipt> {
        Box::pin(async move {
            let formatted_body = match parent_external_comment_id {
                Some(parent_id) => format_flat_reply(parent_id, None, body),
                None => body.to_owned(),
            };
            let private_notes = visibility == CommentVisibility::Internal;
            let path = format!("/issues/{}.json", encode_path_segment(external_id));
            let payload = json!({
                "issue": {
                    "notes": formatted_body,
                    "private_notes": private_notes,
                }
            });
            let headers = self.auth_headers(Some(obo));
            let resp = self
                .client
                .send(
                    Method::PUT,
                    &path,
                    &headers,
                    None,
                    Some(&payload),
                    MUTATION_TIMEOUT,
                    &self.secrets,
                )
                .await?;
            if !resp.status.is_success() {
                return Err(map_http_error(&resp, &self.secrets, "redmine add_comment"));
            }
            Ok(CommentReceipt {
                comment: NormalizedComment {
                    external_comment_id: Uuid::now_v7().to_string(),
                    task_external_id: external_id.to_owned(),
                    parent_external_comment_id: parent_external_comment_id.map(str::to_owned),
                    thread_id: None,
                    body: formatted_body,
                    visibility,
                    author: ExternalAuthor {
                        external_user_id: obo
                            .on_behalf_of_external_user_id
                            .clone()
                            .unwrap_or_else(|| obo.actor_principal_id.to_string()),
                        username: obo
                            .on_behalf_of_external_user_id
                            .clone()
                            .unwrap_or_else(|| "soma".to_owned()),
                        display_name: None,
                        is_bot: false,
                    },
                    created_at: "1970-01-01T00:00:00Z".to_owned(),
                    updated_at: None,
                },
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
            let headers = self.auth_headers(None);
            let mut relations = Vec::new();
            let mut last_rl = synapse::tracker::RateLimitSnapshot::default();
            if let Some(parent_id) = parent_external_id {
                let parent_num = parent_id.parse::<u64>().map_err(|_| {
                    TrackerError::malformed(format!("invalid Redmine parent_issue_id: {parent_id}"))
                })?;
                let path = format!("/issues/{}.json", encode_path_segment(external_id));
                let payload = json!({ "issue": { "parent_issue_id": parent_num } });
                let resp = self
                    .client
                    .send(
                        Method::PUT,
                        &path,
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
                        "redmine set parent relation",
                    ));
                }
                last_rl = resp.rate_limit;
                relations.push(NormalizedRelation {
                    source_external_id: external_id.to_owned(),
                    target_external_id: parent_id.to_owned(),
                    kind: NormalizedRelationKind::Parent,
                    note: None,
                });
            }
            for blocker in blocked_by_external_ids {
                let blocker_num = blocker.parse::<u64>().map_err(|_| {
                    TrackerError::malformed(format!("invalid Redmine blocker issue id: {blocker}"))
                })?;
                let path = format!(
                    "/issues/{}/relations.json",
                    encode_path_segment(external_id)
                );
                let payload = json!({
                    "relation": {
                        "issue_to_id": blocker_num,
                        "relation_type": "blocked",
                    }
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
                    return Err(map_http_error(
                        &resp,
                        &self.secrets,
                        "redmine set_relations",
                    ));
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
                "Redmine webhook token not configured",
            ));
        };
        let presented = header_get_ci(headers, "x-redmine-token")
            .or_else(|| header_get_ci(headers, "x-soma-webhook-token"));
        let Some(presented) = presented else {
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
                v.get("payload")
                    .and_then(|p| p.get("issue"))
                    .or_else(|| v.get("issue"))
                    .and_then(|i| i.get("id"))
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
