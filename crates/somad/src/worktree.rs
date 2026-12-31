//! Git worktree isolation manager for parallel local runs and `InPlace` serialization.
//!
//! Enforces daemon state confinement (`TB-2`): project repository locators can never
//! alias or reside inside `<state_dir>` (outside `<state_dir>/worktrees` or
//! `<state_dir>/sandboxes`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;

use synapse::ids::{BotId, ProjectId, RunId};
use synapse::somad::{ExecutionMode, ProjectResource};
use tokio::process::Command;
use tokio::sync::{Mutex, OwnedMutexGuard};
use uuid::Uuid;

use crate::config::{WorktreeCleanupPolicy, WorktreesConfig};
use crate::fs_util::ensure_private_dir;

/// Errors returned by [`WorktreeManager`].
#[derive(Debug, thiserror::Error)]
pub enum WorktreeError {
    #[error("project repo path denied (inside daemon state_dir): {0}")]
    StateDirConfinement(PathBuf),
    #[error("invalid git repository '{path}': {reason}")]
    InvalidRepo { path: PathBuf, reason: String },
    #[error("git command failed: {0}")]
    Git(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Disposition recorded when releasing an execution workspace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceReleaseReport {
    pub path: PathBuf,
    pub branch: Option<String>,
    pub head_sha: Option<String>,
    pub removed: bool,
    pub reason: String,
}

/// Active execution workspace leased to a single run or serialized turn.
pub struct ExecutionWorkspace {
    pub cwd: PathBuf,
    pub repo_root: Option<PathBuf>,
    pub git_common_dir: Option<PathBuf>,
    pub branch: Option<String>,
    pub base_sha: Option<String>,
    pub mode: ExecutionMode,
    pub is_worktree: bool,
    lease_key: Option<(ProjectId, String, BotId)>,
    _in_place_guard: Option<OwnedMutexGuard<()>>,
}

type ReusableWorktreeEntry = (PathBuf, PathBuf, String, Option<String>);
type ReusableWorktreeMap = BTreeMap<(ProjectId, String, BotId), ReusableWorktreeEntry>;

/// Coordinates Git worktrees, `InPlace` repo leases, and isolated scratch sandboxes.
pub struct WorktreeManager {
    state_dir: PathBuf,
    worktrees_root: PathBuf,
    sandboxes_root: PathBuf,
    base_ref: String,
    cleanup_policy: WorktreeCleanupPolicy,
    /// Per-canonical-`git_common_dir` mutex held ONLY around fast git worktree metadata ops.
    git_meta_locks: Mutex<BTreeMap<PathBuf, Arc<Mutex<()>>>>,
    /// Per-canonical-`repo_root` mutex serializing `ExecutionMode::InPlace` runs.
    in_place_locks: Mutex<BTreeMap<PathBuf, Arc<Mutex<()>>>>,
    /// Active worktree paths currently leased by an in-flight run.
    active_paths: Mutex<BTreeSet<PathBuf>>,
    /// Idle reusable worktrees keyed by `(project_id, scope_id, bot_id)`.
    reusable_worktrees: Mutex<ReusableWorktreeMap>,
}

impl WorktreeManager {
    pub fn new(state_dir: PathBuf, cfg: &WorktreesConfig) -> Self {
        let worktrees_root = cfg
            .root_dir
            .clone()
            .unwrap_or_else(|| state_dir.join("worktrees"));
        let sandboxes_root = state_dir.join("sandboxes");
        let base_ref = cfg
            .base_ref
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "HEAD".to_owned());
        Self {
            state_dir,
            worktrees_root,
            sandboxes_root,
            base_ref,
            cleanup_policy: cfg.cleanup,
            git_meta_locks: Mutex::new(BTreeMap::new()),
            in_place_locks: Mutex::new(BTreeMap::new()),
            active_paths: Mutex::new(BTreeSet::new()),
            reusable_worktrees: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn worktrees_root(&self) -> &Path {
        &self.worktrees_root
    }

    pub fn sandboxes_root(&self) -> &Path {
        &self.sandboxes_root
    }

    /// Resolves a local repository path from `ProjectResource` entries.
    pub fn resolve_project_repo_root(resources: &[ProjectResource]) -> Option<PathBuf> {
        for res in resources {
            let kind = res.kind.trim().to_ascii_lowercase();
            if !matches!(kind.as_str(), "git" | "repo" | "local_repo" | "directory") {
                continue;
            }
            let locator = res.locator.trim();
            if locator.is_empty() {
                continue;
            }
            let raw = if let Some(path_str) = locator.strip_prefix("file://") {
                PathBuf::from(path_str)
            } else if locator.contains("://") {
                continue;
            } else {
                PathBuf::from(locator)
            };
            return Some(raw);
        }
        None
    }

    /// Rejects any `repo_root` that aliases or resides inside `<state_dir>`
    /// (outside `<state_dir>/worktrees` or `<state_dir>/sandboxes`).
    pub fn validate_repo_confinement(&self, repo_root: &Path) -> Result<PathBuf, WorktreeError> {
        let canon_state = std::fs::canonicalize(&self.state_dir)
            .unwrap_or_else(|_| normalize_lexical(&self.state_dir));
        let canon_repo =
            std::fs::canonicalize(repo_root).unwrap_or_else(|_| normalize_lexical(repo_root));
        let allowed_wt = canon_state.join("worktrees");
        let allowed_sb = canon_state.join("sandboxes");
        if canon_repo.starts_with(&canon_state)
            && !canon_repo.starts_with(&allowed_wt)
            && !canon_repo.starts_with(&allowed_sb)
        {
            return Err(WorktreeError::StateDirConfinement(canon_repo));
        }
        Ok(canon_repo)
    }

    async fn meta_lock(&self, common_dir: &Path) -> Arc<Mutex<()>> {
        let mut map = self.git_meta_locks.lock().await;
        map.entry(common_dir.to_path_buf())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    async fn in_place_lock(&self, repo_root: &Path) -> Arc<Mutex<()>> {
        let mut map = self.in_place_locks.lock().await;
        map.entry(repo_root.to_path_buf())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    /// Acquires an isolated execution workspace for a run or turn.
    ///
    /// **AEL verifier (`worktree_and_harness_isolation`):**
    /// - Rejects any repo path inside `<state_dir>` (`TB-2`).
    /// - Under `ExecutionMode::Worktree`, guarantees two concurrent runs never share a working tree.
    /// - Under `ExecutionMode::InPlace`, serializes concurrent runs targeting the same repo.
    #[allow(
        clippy::missing_panics_doc,
        clippy::too_many_arguments,
        clippy::too_many_lines
    )]
    pub async fn acquire_execution_workspace(
        &self,
        project_id: ProjectId,
        scope_id: &str,
        bot_id: BotId,
        bot_slug: &str,
        run_id: RunId,
        mode: ExecutionMode,
        resources: &[ProjectResource],
    ) -> Result<ExecutionWorkspace, WorktreeError> {
        self.acquire_execution_workspace_with_cancel(
            project_id, scope_id, bot_id, bot_slug, run_id, mode, resources, None,
        )
        .await
        .map(|opt| opt.expect("uncancellable acquire always returns Some"))
    }

    /// Acquires an isolated execution workspace, interrupting sandbox and in-place mutex waits
    /// on `cancel` while letting any started Git worktree mutation run to completion so the caller
    /// can release it cleanly.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub async fn acquire_execution_workspace_with_cancel(
        &self,
        project_id: ProjectId,
        scope_id: &str,
        bot_id: BotId,
        bot_slug: &str,
        run_id: RunId,
        mode: ExecutionMode,
        resources: &[ProjectResource],
        cancel: Option<&crate::harness::CancellationToken>,
    ) -> Result<Option<ExecutionWorkspace>, WorktreeError> {
        let raw_repo = Self::resolve_project_repo_root(resources);
        let Some(raw_repo) = raw_repo else {
            if mode == ExecutionMode::Worktree {
                return Err(WorktreeError::InvalidRepo {
                    path: PathBuf::from("<none>"),
                    reason: "worktree execution mode requires a local git repo resource".to_owned(),
                });
            }
            let scope_key = sanitize_slug(scope_id);
            let sandbox = self.sandboxes_root.join(scope_key);
            ensure_private_dir(&self.sandboxes_root)?;
            ensure_private_dir(&sandbox)?;
            let lock = self.in_place_lock(&sandbox).await;
            let guard = if let Some(tok) = cancel {
                tokio::select! {
                    () = tok.cancelled() => return Ok(None),
                    g = lock.lock_owned() => g,
                }
            } else {
                lock.lock_owned().await
            };
            return Ok(Some(ExecutionWorkspace {
                cwd: sandbox,
                repo_root: None,
                git_common_dir: None,
                branch: None,
                base_sha: None,
                mode,
                is_worktree: false,
                lease_key: None,
                _in_place_guard: Some(guard),
            }));
        };

        let repo_root = self.validate_repo_confinement(&raw_repo)?;
        match mode {
            ExecutionMode::InPlace => {
                let lock = self.in_place_lock(&repo_root).await;
                let guard = if let Some(tok) = cancel {
                    tokio::select! {
                        () = tok.cancelled() => return Ok(None),
                        g = lock.lock_owned() => g,
                    }
                } else {
                    lock.lock_owned().await
                };
                Ok(Some(ExecutionWorkspace {
                    cwd: repo_root.clone(),
                    repo_root: Some(repo_root),
                    git_common_dir: None,
                    branch: None,
                    base_sha: None,
                    mode,
                    is_worktree: false,
                    lease_key: None,
                    _in_place_guard: Some(guard),
                }))
            }
            ExecutionMode::Worktree => {
                if cancel.is_some_and(crate::harness::CancellationToken::is_cancelled) {
                    return Ok(None);
                }
                let common_dir = git_common_dir(&repo_root).await?;
                let lease_key = (project_id, scope_id.to_owned(), bot_id);

                // Reuse an idle worktree for sequential turns on the same `(project, scope, bot)`.
                // Lock order is ALWAYS `reusable_worktrees` -> `active_paths` so cleanup can never
                // remove a worktree that another task just leased.
                {
                    let reuse = self.reusable_worktrees.lock().await;
                    if let Some((path, cached_common, branch, cached_base_sha)) =
                        reuse.get(&lease_key).cloned()
                        && cached_common == common_dir
                        && path.exists()
                    {
                        let mut active = self.active_paths.lock().await;
                        if !active.contains(&path) {
                            active.insert(path.clone());
                            return Ok(Some(ExecutionWorkspace {
                                cwd: path,
                                repo_root: Some(repo_root),
                                git_common_dir: Some(common_dir),
                                branch: Some(branch),
                                base_sha: cached_base_sha,
                                mode,
                                is_worktree: true,
                                lease_key: Some(lease_key),
                                _in_place_guard: None,
                            }));
                        }
                    }
                }

                // Allocate a brand-new collision-free worktree + branch using full UUID hex.
                let project_key = short_id(&project_id.as_uuid());
                let scope_slug = sanitize_slug(scope_id);
                let run_hex = run_id.as_uuid().simple().to_string();
                let bot_clean = sanitize_slug(bot_slug);
                let wt_dir = self
                    .worktrees_root
                    .join(project_key)
                    .join(format!("{scope_slug}-{run_hex}"));
                let branch = format!("soma/{bot_clean}/{scope_slug}/{run_hex}");

                if let Some(parent) = wt_dir.parent() {
                    ensure_private_dir(parent)?;
                }

                let meta_lock = self.meta_lock(&common_dir).await;
                let _meta_guard = if let Some(tok) = cancel {
                    tokio::select! {
                        () = tok.cancelled() => return Ok(None),
                        g = meta_lock.lock() => g,
                    }
                } else {
                    meta_lock.lock().await
                };
                if cancel.is_some_and(crate::harness::CancellationToken::is_cancelled) {
                    return Ok(None);
                }

                run_git(&repo_root, &["worktree", "prune"]).await?;
                if cancel.is_some_and(crate::harness::CancellationToken::is_cancelled) {
                    return Ok(None);
                }
                let existed_before = wt_dir.exists();
                let wt_str = wt_dir.to_string_lossy().to_string();
                let args = [
                    "worktree",
                    "add",
                    "-b",
                    branch.as_str(),
                    wt_str.as_str(),
                    self.base_ref.as_str(),
                ];
                if let Err(err) = run_git(&repo_root, &args).await {
                    // Only clean up destination directories created by this failed attempt.
                    if !existed_before && wt_dir.exists() {
                        let _ = std::fs::remove_dir_all(&wt_dir);
                    }
                    return Err(err);
                }

                let canon_wt = std::fs::canonicalize(&wt_dir).unwrap_or(wt_dir);
                let base_sha = git_rev_parse_head(&canon_wt).await.ok();
                {
                    let mut reuse = self.reusable_worktrees.lock().await;
                    let mut active = self.active_paths.lock().await;
                    active.insert(canon_wt.clone());
                    reuse.entry(lease_key.clone()).or_insert_with(|| {
                        (
                            canon_wt.clone(),
                            common_dir.clone(),
                            branch.clone(),
                            base_sha.clone(),
                        )
                    });
                }

                Ok(Some(ExecutionWorkspace {
                    cwd: canon_wt,
                    repo_root: Some(repo_root),
                    git_common_dir: Some(common_dir),
                    branch: Some(branch),
                    base_sha,
                    mode,
                    is_worktree: true,
                    lease_key: Some(lease_key),
                    _in_place_guard: None,
                }))
            }
        }
    }

    /// Releases an execution workspace and applies the configured [`WorktreeCleanupPolicy`].
    pub async fn release_workspace(
        &self,
        ws: ExecutionWorkspace,
        cancelled: bool,
    ) -> WorkspaceReleaseReport {
        if !ws.is_worktree {
            return WorkspaceReleaseReport {
                path: ws.cwd,
                branch: ws.branch,
                head_sha: None,
                removed: false,
                reason: "in-place or sandbox workspace retained".to_owned(),
            };
        }

        let path = ws.cwd;
        let branch = ws.branch;
        let repo_root = ws.repo_root;
        let common_dir = ws.git_common_dir;

        let head_sha = git_rev_parse_head(&path).await.ok();
        let base_sha = if ws.base_sha.is_some() {
            ws.base_sha
        } else if let Some(ref rr) = repo_root {
            git_rev_parse_ref(rr, &self.base_ref).await.ok()
        } else {
            None
        };
        let is_dirty = git_status_porcelain(&path)
            .await
            .map_or(true, |s| !s.trim().is_empty());
        // Fail safe: if we cannot resolve either SHA, treat the worktree as having commits.
        let has_new_commits = match (&head_sha, &base_sha) {
            (Some(h), Some(b)) => h != b,
            _ => true,
        };

        let should_remove = match self.cleanup_policy {
            WorktreeCleanupPolicy::Always => true,
            WorktreeCleanupPolicy::Keep => false,
            // Never delete uncommitted edits or new commits on cancel or error cleanup.
            WorktreeCleanupPolicy::OnEmptyOrCancel => !has_new_commits && !is_dirty,
        };

        if should_remove && let (Some(rr), Some(cd)) = (repo_root.as_deref(), common_dir.as_deref())
        {
            // Lock order `reusable_worktrees` -> `active_paths`: evict from reuse BEFORE
            // clearing active_paths so no concurrent acquire can lease a tree we are deleting.
            {
                let mut reuse = self.reusable_worktrees.lock().await;
                if let Some(ref key) = ws.lease_key
                    && reuse.get(key).is_some_and(|(p, _, _, _)| p == &path)
                {
                    reuse.remove(key);
                }
                self.active_paths.lock().await.remove(&path);
            }
            let meta_lock = self.meta_lock(cd).await;
            let _meta_guard = meta_lock.lock().await;
            let wt_str = path.to_string_lossy().to_string();
            let _ = run_git(rr, &["worktree", "remove", "--force", wt_str.as_str()]).await;
            if path.exists() {
                let _ = std::fs::remove_dir_all(&path);
            }
            if let Some(ref br) = branch {
                let _ = run_git(rr, &["branch", "-D", br.as_str()]).await;
            }
            let _ = run_git(rr, &["worktree", "prune"]).await;
            return WorkspaceReleaseReport {
                path,
                branch,
                head_sha,
                removed: true,
                reason: if cancelled {
                    "removed cancelled worktree".to_owned()
                } else {
                    "removed clean worktree per cleanup policy".to_owned()
                },
            };
        }

        self.active_paths.lock().await.remove(&path);

        WorkspaceReleaseReport {
            path,
            branch,
            head_sha,
            removed: false,
            reason: if has_new_commits {
                "retained worktree with commits".to_owned()
            } else if is_dirty {
                "retained worktree with uncommitted edits".to_owned()
            } else {
                "retained worktree per cleanup policy".to_owned()
            },
        }
    }

    /// Runs `git worktree prune` across all known local project repositories during startup.
    pub async fn prune_stale_worktrees(&self, repos: &[PathBuf]) {
        let mut seen = BTreeSet::new();
        for raw in repos {
            let Ok(repo) = self.validate_repo_confinement(raw) else {
                continue;
            };
            let Ok(common) = git_common_dir(&repo).await else {
                continue;
            };
            if !seen.insert(common.clone()) {
                continue;
            }
            let lock = self.meta_lock(&common).await;
            let _guard = lock.lock().await;
            let _ = run_git(&repo, &["worktree", "prune"]).await;
        }
    }
}

/// Top-level helper exposed for AEL binding `worktree_and_harness_isolation`.
#[allow(clippy::too_many_arguments)]
pub async fn acquire_execution_workspace(
    manager: &WorktreeManager,
    project_id: ProjectId,
    scope_id: &str,
    bot_id: BotId,
    bot_slug: &str,
    run_id: RunId,
    mode: ExecutionMode,
    resources: &[ProjectResource],
) -> Result<ExecutionWorkspace, WorktreeError> {
    manager
        .acquire_execution_workspace(
            project_id, scope_id, bot_id, bot_slug, run_id, mode, resources,
        )
        .await
}

async fn git_common_dir(repo_root: &Path) -> Result<PathBuf, WorktreeError> {
    let out = run_git(repo_root, &["rev-parse", "--git-common-dir"]).await?;
    let trimmed = out.trim();
    if trimmed.is_empty() {
        return Err(WorktreeError::InvalidRepo {
            path: repo_root.to_path_buf(),
            reason: "empty git-common-dir".to_owned(),
        });
    }
    let p = PathBuf::from(trimmed);
    let abs = if p.is_absolute() {
        p
    } else {
        repo_root.join(p)
    };
    Ok(std::fs::canonicalize(&abs).unwrap_or(abs))
}

async fn git_rev_parse_head(cwd: &Path) -> Result<String, WorktreeError> {
    Ok(run_git(cwd, &["rev-parse", "HEAD"])
        .await?
        .trim()
        .to_owned())
}

async fn git_rev_parse_ref(cwd: &Path, r: &str) -> Result<String, WorktreeError> {
    Ok(run_git(cwd, &["rev-parse", r]).await?.trim().to_owned())
}

async fn git_status_porcelain(cwd: &Path) -> Result<String, WorktreeError> {
    run_git(cwd, &["status", "--porcelain"]).await
}

async fn run_git(cwd: &Path, args: &[&str]) -> Result<String, WorktreeError> {
    let output = Command::new("git")
        .arg("-C")
        .arg(cwd)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(WorktreeError::Git(format!(
            "git -C {} {} failed ({}): {}",
            cwd.display(),
            args.join(" "),
            output.status,
            stderr.trim()
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn sanitize_slug(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(48));
    for ch in raw.chars() {
        if out.len() >= 48 {
            break;
        }
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "scope".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn short_id(id: &Uuid) -> String {
    let hex = id.simple().to_string();
    hex[..8].to_owned()
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                let _ = out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}
