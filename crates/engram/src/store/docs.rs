//! Dual-scope Markdown document store (`mounted_dir` + `workspace_docs`).
//!
//! Concrete AEL verifier symbol exported from this module:
//! - [`open_confined_mount_path`] (`INV-AUTH-04`)

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{Read, Seek, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use rustix::fs::{AtFlags, Dir, Mode, OFlags, linkat, openat, statat, unlinkat};
use serde::{Deserialize, Serialize};
use synapse::engram::{
    DocComment, DocFolder, DocRecord, DocRevisionEntry, DocScopeQuery, DocSearchHit, DocSummary,
    MountDescriptor,
};
use synapse::error::ErrorCode;
use synapse::ids::{DocId, FolderId, ItemId, MountId, RelativeDocPath, WorkspaceId};
use synapse::visibility::{DocumentScope, Origin, WorkspaceDocVisibility};
use uuid::Uuid;

use crate::config::{EngramConfig, VaultConfig, sha256_hex};
use crate::store::{StoreError, write_atomic_0600};
use crate::time::{now_timestamp, system_time_to_timestamp};

/// Safely unlinks a regular file inside `root` without following symlinks,
/// and only if the target's `(dev, ino)` and exact content SHA-256 still match what we created.
fn remove_confined_mount_file_if_unchanged(
    root: &Path,
    relative_path: &RelativeDocPath,
    expected_dev: u64,
    expected_ino: u64,
    expected_sha256: &str,
) -> Result<(), StoreError> {
    let mut cur_dir = rustix::fs::open(
        root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| StoreError::new(ErrorCode::NotFound, format!("mount root unavailable: {e}")))?;
    let segments: Vec<&str> = relative_path.as_str().split('/').collect();
    if segments.is_empty() {
        return Err(StoreError::new(ErrorCode::Malformed, "empty relative path"));
    }
    for dir_seg in &segments[..segments.len() - 1] {
        cur_dir = openat(
            &cur_dir,
            *dir_seg,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| StoreError::new(ErrorCode::NotFound, format!("dir segment escaped: {e}")))?;
    }
    let leaf = segments[segments.len() - 1];
    let fd = openat(
        &cur_dir,
        leaf,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| StoreError::new(ErrorCode::NotFound, format!("open failed: {e}")))?;
    let mut f = File::from(fd);
    let meta = f
        .metadata()
        .map_err(|e| StoreError::new(ErrorCode::Internal, format!("stat failed: {e}")))?;
    if !meta.is_file() || meta.dev() != expected_dev || meta.ino() != expected_ino {
        return Ok(());
    }
    let mut bytes = Vec::new();
    if f.read_to_end(&mut bytes).is_err() {
        return Ok(());
    }
    if sha256_hex(&bytes) != expected_sha256 {
        return Ok(());
    }
    rustix::fs::unlinkat(&cur_dir, leaf, rustix::fs::AtFlags::empty())
        .map_err(|e| StoreError::new(ErrorCode::Internal, format!("unlink failed: {e}")))
}

/// Returns `true` when `rel_str` uses a supported mounted-document extension (`.md`, case-insensitive).
fn is_supported_mounted_doc_path(rel_str: &str) -> bool {
    Path::new(rel_str)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("md"))
}

/// Verifies that `dir_fd` contains a directory entry whose raw byte name matches `expected`
/// exactly. Prevents case-insensitive or Unicode-normalizing filesystems (e.g. macOS APFS)
/// from creating a document under a different directory spelling than the one used to derive
/// its deterministic `DocId`.
fn verify_exact_dir_entry(dir_fd: &rustix::fd::OwnedFd, expected: &str) -> Result<(), StoreError> {
    let dup_fd = openat(
        dir_fd,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        StoreError::new(
            ErrorCode::Internal,
            format!("failed to open parent directory for spelling check: {e}"),
        )
    })?;
    let dir = Dir::new(dup_fd).map_err(|e| {
        StoreError::new(
            ErrorCode::Internal,
            format!("failed to iterate parent directory for spelling check: {e}"),
        )
    })?;
    let target = expected.as_bytes();
    for entry_res in dir {
        let entry = entry_res.map_err(|e| {
            StoreError::new(
                ErrorCode::Internal,
                format!("failed to read parent directory entry: {e}"),
            )
        })?;
        if entry.file_name().to_bytes() == target {
            return Ok(());
        }
    }
    Err(StoreError::new(
        ErrorCode::Malformed,
        format!("path segment '{expected}' does not match existing directory entry spelling"),
    ))
}

/// Walks parent directory segments of `relative_path` inside `root` without following symlinks,
/// returning the confined parent directory descriptor and the leaf file name.
fn open_confined_mount_parent<'a>(
    root: &Path,
    relative_path: &'a RelativeDocPath,
    create_parents: bool,
) -> Result<(rustix::fd::OwnedFd, &'a str), StoreError> {
    let root_fd = rustix::fs::open(
        root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        StoreError::new(
            ErrorCode::NotFound,
            format!("mount root unavailable or symlink: {e}"),
        )
    })?;

    let segments: Vec<&str> = relative_path.as_str().split('/').collect();
    if segments.is_empty() {
        return Err(StoreError::new(ErrorCode::Malformed, "empty relative path"));
    }

    let mut cur_dir = root_fd;
    for dir_seg in &segments[..segments.len() - 1] {
        if *dir_seg == "." || *dir_seg == ".." || dir_seg.is_empty() {
            return Err(StoreError::new(
                ErrorCode::Malformed,
                "invalid path segment",
            ));
        }
        let opened = openat(
            &cur_dir,
            *dir_seg,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        );
        cur_dir = match opened {
            Ok(fd) => {
                verify_exact_dir_entry(&cur_dir, dir_seg)?;
                fd
            }
            Err(e) if create_parents && e == rustix::io::Errno::NOENT => {
                rustix::fs::mkdirat(&cur_dir, *dir_seg, Mode::from_raw_mode(0o700)).map_err(
                    |me| {
                        StoreError::new(
                            ErrorCode::Internal,
                            format!("failed to create directory segment: {me}"),
                        )
                    },
                )?;
                openat(
                    &cur_dir,
                    *dir_seg,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|oe| {
                    StoreError::new(
                        ErrorCode::NotFound,
                        format!("directory segment escaped or symlink: {oe}"),
                    )
                })?
            }
            Err(e) => {
                return Err(StoreError::new(
                    ErrorCode::NotFound,
                    format!("path segment missing or symlink rejected: {e}"),
                ));
            }
        };
    }

    Ok((cur_dir, segments[segments.len() - 1]))
}

/// Stages a complete file in the confined parent directory and publishes it atomically
/// via `linkat` without replacing any existing file. Cleans up the temp file on every exit path.
fn stage_and_link_new_mount_file(
    root: &Path,
    relative_path: &RelativeDocPath,
    bytes: &[u8],
) -> Result<(u64, u64), StoreError> {
    let (cur_dir, leaf) = open_confined_mount_parent(root, relative_path, true)?;
    if statat(&cur_dir, leaf, AtFlags::SYMLINK_NOFOLLOW).is_ok() {
        return Err(StoreError::new(
            ErrorCode::RevisionConflict,
            "document already exists on disk",
        ));
    }

    let tmp_name = format!(".engram-tmp-{}", Uuid::now_v7());
    let tmp_fd = openat(
        &cur_dir,
        &tmp_name,
        OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|e| StoreError::new(ErrorCode::Internal, format!("stage temp file failed: {e}")))?;

    let mut tmp_file = File::from(tmp_fd);
    let write_res = tmp_file.write_all(bytes).and_then(|()| tmp_file.sync_all());
    if let Err(e) = write_res {
        let _ = unlinkat(&cur_dir, &tmp_name, AtFlags::empty());
        return Err(StoreError::new(ErrorCode::Internal, e.to_string()));
    }
    let meta = match tmp_file.metadata() {
        Ok(m) => m,
        Err(e) => {
            let _ = unlinkat(&cur_dir, &tmp_name, AtFlags::empty());
            return Err(StoreError::new(
                ErrorCode::Internal,
                format!("stat failed: {e}"),
            ));
        }
    };
    let created_inode = (meta.dev(), meta.ino());
    drop(tmp_file);

    let link_res = linkat(&cur_dir, &tmp_name, &cur_dir, leaf, AtFlags::empty());
    let _ = unlinkat(&cur_dir, &tmp_name, AtFlags::empty());
    if let Err(e) = link_res {
        if e == rustix::io::Errno::EXIST {
            return Err(StoreError::new(
                ErrorCode::RevisionConflict,
                "document already exists on disk",
            ));
        }
        return Err(StoreError::new(
            ErrorCode::Internal,
            format!("publish staged document failed: {e}"),
        ));
    }
    let _ = rustix::fs::fsync(&cur_dir);
    Ok(created_inode)
}

/// Namespace UUID for deterministic `mounted_dir` document IDs (`UUIDv5`).
const MOUNTED_DOC_NAMESPACE: Uuid = Uuid::from_bytes([
    0x7c, 0x1a, 0x42, 0x90, 0x5d, 0x13, 0x4b, 0x6f, 0x9f, 0x2c, 0x8e, 0x3b, 0x4a, 0x1f, 0x0d, 0x88,
]);

/// Derives a deterministic `UUIDv5` [`DocId`] for a mounted file so external edits keep identity.
pub fn mounted_doc_id(mount_id: MountId, relative_path: &RelativeDocPath) -> DocId {
    let key = format!("engram:mounted:{mount_id}:{}", relative_path.as_str());
    DocId::from_uuid(Uuid::new_v5(&MOUNTED_DOC_NAMESPACE, key.as_bytes()))
}

/// **AEL verifier (`INV-AUTH-04`):** Opens a file inside `root` component-by-component
/// using `rustix::fs::openat` with `OFlags::NOFOLLOW`.
///
/// Rejects:
/// - Root symlinks (`OFlags::NOFOLLOW | OFlags::DIRECTORY` on `root`)
/// - Any intermediate directory symlink
/// - Leaf symlinks
/// - Non-regular files (FIFOs, sockets, devices, directories)
/// - Multi-linked files (`nlink != 1`) when `for_write == true`
/// - Writes when `read_only == true` (`ErrorCode::MountReadOnly`)
#[allow(clippy::too_many_lines)]
pub fn open_confined_mount_path(
    root: &Path,
    relative_path: &RelativeDocPath,
    read_only: bool,
    for_write: bool,
    create_parents: bool,
) -> Result<File, StoreError> {
    open_confined_mount_path_inner(
        root,
        relative_path,
        read_only,
        for_write,
        create_parents,
        false,
    )
}

/// Opens a confined mount path with optional exclusive creation (`O_CREAT | O_EXCL`).
#[allow(clippy::too_many_lines, clippy::fn_params_excessive_bools)]
pub fn open_confined_mount_path_inner(
    root: &Path,
    relative_path: &RelativeDocPath,
    read_only: bool,
    for_write: bool,
    create_parents: bool,
    create_new: bool,
) -> Result<File, StoreError> {
    if for_write && read_only {
        return Err(StoreError::new(
            ErrorCode::MountReadOnly,
            "mounted directory is read-only",
        ));
    }

    // Open mount root with NOFOLLOW + DIRECTORY so a symlinked mount root is rejected.
    let root_fd = rustix::fs::open(
        root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        StoreError::new(
            ErrorCode::NotFound,
            format!("mount root unavailable or symlink: {e}"),
        )
    })?;

    let segments: Vec<&str> = relative_path.as_str().split('/').collect();
    if segments.is_empty() {
        return Err(StoreError::new(ErrorCode::Malformed, "empty relative path"));
    }

    let mut cur_dir = root_fd;
    for dir_seg in &segments[..segments.len() - 1] {
        if *dir_seg == "." || *dir_seg == ".." || dir_seg.is_empty() {
            return Err(StoreError::new(
                ErrorCode::Malformed,
                "invalid path segment",
            ));
        }
        let opened = openat(
            &cur_dir,
            *dir_seg,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        );
        cur_dir = match opened {
            Ok(fd) => {
                verify_exact_dir_entry(&cur_dir, dir_seg)?;
                fd
            }
            Err(e) if create_parents && e == rustix::io::Errno::NOENT => {
                rustix::fs::mkdirat(&cur_dir, *dir_seg, Mode::from_raw_mode(0o700)).map_err(
                    |me| {
                        StoreError::new(
                            ErrorCode::Internal,
                            format!("failed to create directory segment: {me}"),
                        )
                    },
                )?;
                openat(
                    &cur_dir,
                    *dir_seg,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|oe| {
                    StoreError::new(
                        ErrorCode::NotFound,
                        format!("directory segment escaped or symlink: {oe}"),
                    )
                })?
            }
            Err(e) => {
                return Err(StoreError::new(
                    ErrorCode::NotFound,
                    format!("path segment missing or symlink rejected: {e}"),
                ));
            }
        };
    }

    let leaf = segments[segments.len() - 1];
    let flags = if for_write && create_new {
        OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC
    } else if for_write {
        OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC
    } else {
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC
    };
    let mode = if for_write {
        Mode::from_raw_mode(0o600)
    } else {
        Mode::empty()
    };
    let leaf_fd = openat(&cur_dir, leaf, flags, mode).map_err(|e| {
        if create_new && e == rustix::io::Errno::EXIST {
            StoreError::new(
                ErrorCode::RevisionConflict,
                "document already exists on disk",
            )
        } else {
            StoreError::new(
                ErrorCode::NotFound,
                format!("document missing or symlink rejected: {e}"),
            )
        }
    })?;
    let file = File::from(leaf_fd);
    let meta = file
        .metadata()
        .map_err(|e| StoreError::new(ErrorCode::Internal, format!("stat failed: {e}")))?;
    if !meta.is_file() {
        return Err(StoreError::new(
            ErrorCode::NotFound,
            "target is not a regular file",
        ));
    }
    if for_write && meta.nlink() != 1 {
        return Err(StoreError::new(
            ErrorCode::Forbidden,
            "refusing to write through hard-linked file",
        ));
    }
    Ok(file)
}

/// Persisted revision snapshot stored in `<state_dir>/doc_meta/`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredDocRevision {
    pub entry: DocRevisionEntry,
    pub title: String,
    pub markdown_body: String,
    #[serde(default)]
    pub front_matter: BTreeMap<String, String>,
}

/// Sidecar metadata for a mounted or workspace document.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DocMetaSidecar {
    pub revisions: Vec<StoredDocRevision>,
    pub comments: Vec<DocComment>,
}

/// Persisted workspace document record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredWorkspaceDoc {
    pub record: DocRecord,
    pub workspace_id: WorkspaceId,
    pub folder_id: Option<FolderId>,
    pub visibility: WorkspaceDocVisibility,
}

/// In-memory + on-disk dual-scope document manager.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct WorkspaceDocDb {
    folders: BTreeMap<FolderId, DocFolder>,
    docs: BTreeMap<DocId, StoredWorkspaceDoc>,
}

/// Snapshot of `DocStore` database state for transactional rollback.
#[derive(Debug, Clone)]
pub struct DocDbSnapshot(WorkspaceDocDb);

/// Snapshot of a mounted file created by `create_doc_tracked`.
#[derive(Debug, Clone)]
pub struct CreatedDocGuard {
    pub scope: DocumentScope,
    pub doc_id: DocId,
    pub created_inode: Option<(u64, u64)>,
    pub created_sha256: Option<String>,
    pub prev_sidecar: Option<Vec<u8>>,
}

/// Manages mounted Markdown directories and workspace-specific documents.
#[derive(Debug)]
pub struct DocStore {
    state_dir: PathBuf,
    db: WorkspaceDocDb,
}

impl DocStore {
    /// Validates all persisted `doc_meta` sidecar JSON files under `<state_dir>/doc_meta/`.
    /// Fails closed on any unreadable or malformed sidecar.
    pub fn validate_dir(state_dir: &Path) -> Result<(), StoreError> {
        let meta_root = state_dir.join("doc_meta");
        if !meta_root.exists() {
            return Ok(());
        }
        let entries = fs::read_dir(&meta_root)
            .map_err(|e| StoreError::new(ErrorCode::Internal, format!("read doc_meta dir: {e}")))?;
        for entry in entries {
            let path = entry
                .map_err(|e| StoreError::new(ErrorCode::Internal, e.to_string()))?
                .path();
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let raw = fs::read_to_string(&path).map_err(|e| {
                StoreError::new(
                    ErrorCode::Malformed,
                    format!("unreadable doc_meta {}: {e}", path.display()),
                )
            })?;
            serde_json::from_str::<DocMetaSidecar>(&raw).map_err(|e| {
                StoreError::new(
                    ErrorCode::Malformed,
                    format!("corrupt doc_meta {}: {e}", path.display()),
                )
            })?;
        }
        Ok(())
    }

    /// Loads workspace document metadata from `<state_dir>/workspace_docs.json`.
    pub fn load(state_dir: &Path) -> Result<Self, StoreError> {
        fs::create_dir_all(state_dir.join("doc_meta"))
            .map_err(|e| StoreError::new(ErrorCode::Internal, e.to_string()))?;
        let db_path = state_dir.join("workspace_docs.json");
        let db = if db_path.exists() {
            let raw = fs::read_to_string(&db_path)
                .map_err(|e| StoreError::new(ErrorCode::Internal, e.to_string()))?;
            serde_json::from_str(&raw)
                .map_err(|e| StoreError::new(ErrorCode::Internal, e.to_string()))?
        } else {
            WorkspaceDocDb::default()
        };
        Ok(Self {
            state_dir: state_dir.to_path_buf(),
            db,
        })
    }

    fn save_db(&self) -> Result<(), StoreError> {
        let bytes = serde_json::to_vec_pretty(&self.db)
            .map_err(|e| StoreError::new(ErrorCode::Internal, e.to_string()))?;
        write_atomic_0600(&self.state_dir.join("workspace_docs.json"), &bytes)
    }

    fn sidecar_path(&self, doc_id: DocId) -> PathBuf {
        self.state_dir
            .join("doc_meta")
            .join(format!("{doc_id}.json"))
    }

    fn load_sidecar_strict(&self, doc_id: DocId) -> Result<DocMetaSidecar, StoreError> {
        let path = self.sidecar_path(doc_id);
        let raw = match fs::read_to_string(&path) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(DocMetaSidecar::default());
            }
            Err(e) => {
                return Err(StoreError::new(
                    ErrorCode::Internal,
                    format!("read sidecar {}: {e}", path.display()),
                ));
            }
        };
        serde_json::from_str(&raw).map_err(|e| {
            StoreError::new(
                ErrorCode::Malformed,
                format!("corrupt sidecar {}: {e}", path.display()),
            )
        })
    }

    fn save_sidecar(&self, doc_id: DocId, sidecar: &DocMetaSidecar) -> Result<(), StoreError> {
        let bytes = serde_json::to_vec_pretty(sidecar)
            .map_err(|e| StoreError::new(ErrorCode::Internal, e.to_string()))?;
        write_atomic_0600(&self.sidecar_path(doc_id), &bytes)
    }

    /// Lists configured mounted directories as [`MountDescriptor`]s.
    pub fn list_mounts(
        &self,
        cfg: &EngramConfig,
        allowed_mounts: Option<&BTreeSet<MountId>>,
    ) -> Vec<MountDescriptor> {
        let mut out = Vec::new();
        for (slug, vcfg) in &cfg.vaults {
            if vcfg.kind != synapse::engram::VaultKind::MountedDir {
                continue;
            }
            let mount_id = MountId::from_uuid(vcfg.id.as_uuid());
            if let Some(allowed) = allowed_mounts
                && !allowed.contains(&mount_id)
            {
                continue;
            }
            let fp = vcfg
                .path
                .as_deref()
                .map_or_else(String::new, mount_root_fingerprint);
            out.push(MountDescriptor {
                mount_id,
                slug: slug.clone(),
                display_name: slug.clone(),
                read_only: vcfg.read_only,
                indexed: vcfg.indexed,
                root_fingerprint: fp,
            });
        }
        out
    }

    fn find_mount_vault(
        cfg: &EngramConfig,
        mount_id: MountId,
    ) -> Option<(&str, &VaultConfig, &Path)> {
        cfg.vaults.iter().find_map(|(slug, v)| {
            if v.kind == synapse::engram::VaultKind::MountedDir
                && v.id.as_uuid() == mount_id.as_uuid()
            {
                v.path.as_deref().map(|p| (slug.as_str(), v, p))
            } else {
                None
            }
        })
    }

    /// Walks a mounted directory safely (skipping symlinks) and returns `(RelativeDocPath, DocRecord)`.
    /// When `target_doc_id` is `Some`, only that document is read and its errors propagate directly.
    /// When `target_doc_id` is `None`, per-document sidecar errors are isolated so healthy docs remain visible.
    #[allow(clippy::too_many_lines)]
    fn read_mounted_docs(
        &self,
        cfg: &EngramConfig,
        mount_id: MountId,
        prefix: Option<&RelativeDocPath>,
        target_doc_id: Option<DocId>,
    ) -> Result<Vec<(RelativeDocPath, DocRecord)>, StoreError> {
        let Some((_, vcfg, root)) = Self::find_mount_vault(cfg, mount_id) else {
            return Ok(Vec::new());
        };
        let mut rel_paths = Vec::new();
        walk_dir_no_symlinks(root, "", &mut rel_paths);
        let mut out = Vec::new();
        for rel_str in rel_paths {
            if !is_supported_mounted_doc_path(&rel_str) {
                continue;
            }
            if let Some(pfx) = prefix
                && !rel_str.starts_with(pfx.as_str())
            {
                continue;
            }
            let Ok(rel) = RelativeDocPath::parse(&rel_str) else {
                continue;
            };
            let doc_id = mounted_doc_id(mount_id, &rel);
            if let Some(tid) = target_doc_id
                && doc_id != tid
            {
                continue;
            }
            let Ok(mut file) = open_confined_mount_path(root, &rel, vcfg.read_only, false, false)
            else {
                continue;
            };
            let mut body = String::new();
            if file.read_to_string(&mut body).is_err() {
                continue;
            }
            if crate::store::terminology::is_terminology_markdown(&body) {
                continue;
            }
            let meta = file.metadata().ok();
            let updated_at = meta
                .and_then(|m| m.modified().ok())
                .map_or_else(now_timestamp, system_time_to_timestamp);
            let title = extract_title(&body, rel.as_str());
            let sha = sha256_hex(body.as_bytes());
            let mut sidecar = match self.load_sidecar_strict(doc_id) {
                Ok(s) => s,
                Err(e) if target_doc_id.is_some() => return Err(e),
                Err(_) => continue,
            };
            let (rev, title, front_matter, updated_at, updated_by) = match sidecar.revisions.last()
            {
                Some(last) if last.entry.content_sha256 == sha => (
                    last.entry.revision,
                    last.title.clone(),
                    last.front_matter.clone(),
                    last.entry.updated_at.clone(),
                    last.entry.updated_by.clone(),
                ),
                Some(last) => {
                    let next_rev = last.entry.revision.saturating_add(1);
                    sidecar.revisions.push(StoredDocRevision {
                        entry: DocRevisionEntry {
                            revision: next_rev,
                            content_sha256: sha.clone(),
                            updated_at: updated_at.clone(),
                            updated_by: "mount".to_owned(),
                            summary: "external edit".to_owned(),
                        },
                        title: title.clone(),
                        markdown_body: body.clone(),
                        front_matter: BTreeMap::new(),
                    });
                    match self.save_sidecar(doc_id, &sidecar) {
                        Ok(()) => (
                            next_rev,
                            title,
                            BTreeMap::new(),
                            updated_at,
                            "mount".to_owned(),
                        ),
                        Err(e) if target_doc_id.is_some() => return Err(e),
                        Err(_) => continue,
                    }
                }
                None => {
                    sidecar.revisions.push(StoredDocRevision {
                        entry: DocRevisionEntry {
                            revision: 1,
                            content_sha256: sha.clone(),
                            updated_at: updated_at.clone(),
                            updated_by: "mount".to_owned(),
                            summary: "baseline".to_owned(),
                        },
                        title: title.clone(),
                        markdown_body: body.clone(),
                        front_matter: BTreeMap::new(),
                    });
                    match self.save_sidecar(doc_id, &sidecar) {
                        Ok(()) => (1, title, BTreeMap::new(), updated_at, "mount".to_owned()),
                        Err(e) if target_doc_id.is_some() => return Err(e),
                        Err(_) => continue,
                    }
                }
            };
            out.push((
                rel.clone(),
                DocRecord {
                    doc_id,
                    scope: DocumentScope::Mounted {
                        mount_id,
                        relative_path: rel,
                    },
                    title,
                    markdown_body: body,
                    front_matter,
                    revision: rev,
                    content_sha256: sha,
                    updated_at,
                    updated_by,
                },
            ));
        }
        Ok(out)
    }

    /// Returns the owning `WorkspaceId` for a workspace document, if `doc_id` is one.
    pub fn workspace_id_for_doc(&self, doc_id: DocId) -> Option<WorkspaceId> {
        self.db.docs.get(&doc_id).map(|d| d.workspace_id)
    }

    /// Returns the owning `WorkspaceId` for a workspace folder, if `folder_id` exists.
    pub fn workspace_id_for_folder(&self, folder_id: FolderId) -> Option<WorkspaceId> {
        self.db.folders.get(&folder_id).map(|f| f.workspace_id)
    }

    /// Captures an in-memory snapshot of `workspace_docs.json` state for rollback.
    pub fn snapshot_db(&self) -> DocDbSnapshot {
        DocDbSnapshot(self.db.clone())
    }

    /// Restores `workspace_docs.json` state from a prior snapshot.
    pub fn restore_db(&mut self, snap: DocDbSnapshot) {
        self.db = snap.0;
        let _ = self.save_db();
    }

    /// Captures the raw bytes of a document's sidecar JSON, if present.
    /// Fails closed on any read error other than `NotFound`.
    pub fn snapshot_sidecar(&self, doc_id: DocId) -> Result<Option<Vec<u8>>, StoreError> {
        let path = self.sidecar_path(doc_id);
        match fs::read(&path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(StoreError::new(
                ErrorCode::Internal,
                format!("read sidecar {}: {e}", path.display()),
            )),
        }
    }

    /// Restores a document's sidecar JSON from prior raw bytes (or removes it if `None`).
    pub fn restore_sidecar(&self, doc_id: DocId, prev: Option<Vec<u8>>) {
        let path = self.sidecar_path(doc_id);
        match prev {
            Some(bytes) => {
                let _ = write_atomic_0600(&path, &bytes);
            }
            None => {
                if path.is_file() {
                    let _ = fs::remove_file(path);
                }
            }
        }
    }

    /// Reads the raw bytes and `(dev, ino)` of a mounted document file (if `scope` is mounted).
    pub fn snapshot_mounted_file(
        &self,
        cfg: &EngramConfig,
        scope: &DocumentScope,
    ) -> Option<(Vec<u8>, u64, u64)> {
        let DocumentScope::Mounted {
            mount_id,
            relative_path,
        } = scope
        else {
            return None;
        };
        let (_, vcfg, root) = Self::find_mount_vault(cfg, *mount_id)?;
        let mut f =
            open_confined_mount_path(root, relative_path, vcfg.read_only, false, false).ok()?;
        let meta = f.metadata().ok()?;
        let mut bytes = Vec::new();
        f.read_to_end(&mut bytes).ok()?;
        Some((bytes, meta.dev(), meta.ino()))
    }

    /// Restores the raw bytes of a mounted document file during rollback, but only if the
    /// file's `(dev, ino)` and current content SHA-256 still match the write we attempted.
    pub fn restore_mounted_file(
        &self,
        cfg: &EngramConfig,
        scope: &DocumentScope,
        prev: Option<(Vec<u8>, u64, u64)>,
        expected_sha256: &str,
    ) {
        let (
            Some((bytes, expected_dev, expected_ino)),
            DocumentScope::Mounted {
                mount_id,
                relative_path,
            },
        ) = (prev, scope)
        else {
            return;
        };
        let Some((_, _, root)) = Self::find_mount_vault(cfg, *mount_id) else {
            return;
        };
        let Ok(mut f) = open_confined_mount_path(root, relative_path, false, true, false) else {
            return;
        };
        let Ok(meta) = f.metadata() else {
            return;
        };
        if !meta.is_file() || meta.dev() != expected_dev || meta.ino() != expected_ino {
            return;
        }
        let mut current = Vec::new();
        if f.read_to_end(&mut current).is_err() {
            return;
        }
        if sha256_hex(&current) != expected_sha256 {
            return;
        }
        let _ = f
            .seek(std::io::SeekFrom::Start(0))
            .and_then(|_| f.set_len(0))
            .and_then(|()| f.write_all(&bytes))
            .and_then(|()| f.sync_all());
    }

    /// Removes a newly created mounted or workspace document and restores its prior sidecar.
    /// For mounted files, only unlinks the path if its `(dev, ino)` and content SHA-256 still
    /// match the file we created.
    pub fn rollback_created_doc(&mut self, cfg: &EngramConfig, guard: CreatedDocGuard) {
        match &guard.scope {
            DocumentScope::Workspace { .. } => {
                if self.db.docs.remove(&guard.doc_id).is_some() {
                    let _ = self.save_db();
                }
            }
            DocumentScope::Mounted {
                mount_id,
                relative_path,
            } => {
                if let (Some((dev, ino)), Some(sha)) =
                    (guard.created_inode, guard.created_sha256.as_deref())
                    && let Some((_, _, root)) = Self::find_mount_vault(cfg, *mount_id)
                {
                    let _ =
                        remove_confined_mount_file_if_unchanged(root, relative_path, dev, ino, sha);
                }
            }
        }
        self.restore_sidecar(guard.doc_id, guard.prev_sidecar);
    }

    /// Returns true if `doc_id` is a workspace document visible to `(caller_principal, viewers)`.
    pub fn is_workspace_doc_visible_by_id(
        &self,
        doc_id: DocId,
        caller_principal: &str,
        viewers: &BTreeSet<String>,
    ) -> bool {
        self.db.docs.get(&doc_id).is_some_and(|d| {
            Self::is_workspace_doc_visible(&d.visibility, caller_principal, viewers)
        })
    }

    pub(crate) fn is_workspace_doc_visible(
        visibility: &WorkspaceDocVisibility,
        caller_principal: &str,
        viewers: &BTreeSet<String>,
    ) -> bool {
        match visibility {
            WorkspaceDocVisibility::Workspace => true,
            WorkspaceDocVisibility::Restricted { allowed_principals } => {
                if viewers.is_empty() {
                    allowed_principals.contains(caller_principal)
                } else {
                    viewers.is_subset(allowed_principals)
                }
            }
            WorkspaceDocVisibility::Private { owner } => {
                if viewers.is_empty() {
                    owner == caller_principal
                } else {
                    viewers.iter().all(|v| v == owner)
                }
            }
        }
    }

    /// Lists document summaries matching `query` under caller workspace/mount visibility.
    pub fn list_docs(
        &self,
        cfg: &EngramConfig,
        query: &DocScopeQuery,
        caller_principal: &str,
        viewers: &BTreeSet<String>,
        active_workspace: Option<WorkspaceId>,
        allowed_mounts: &BTreeSet<MountId>,
    ) -> Vec<DocSummary> {
        let mut out = Vec::new();
        match query {
            DocScopeQuery::Mounted { mount_id, prefix } => {
                if allowed_mounts.contains(mount_id)
                    && let Ok(docs) = self.read_mounted_docs(cfg, *mount_id, prefix.as_ref(), None)
                {
                    for (_, doc) in docs {
                        out.push(doc_to_summary(&doc));
                    }
                }
            }
            DocScopeQuery::Workspace {
                workspace_id,
                folder_id,
            } => {
                if active_workspace == Some(*workspace_id) {
                    for d in self.db.docs.values() {
                        if d.workspace_id != *workspace_id {
                            continue;
                        }
                        if let Some(fid) = folder_id
                            && d.folder_id.as_ref() != Some(fid)
                        {
                            continue;
                        }
                        if Self::is_workspace_doc_visible(&d.visibility, caller_principal, viewers)
                        {
                            out.push(doc_to_summary(&d.record));
                        }
                    }
                }
            }
            DocScopeQuery::AllAccessible { workspace_id } => {
                for mount_id in allowed_mounts {
                    if let Ok(docs) = self.read_mounted_docs(cfg, *mount_id, None, None) {
                        for (_, doc) in docs {
                            out.push(doc_to_summary(&doc));
                        }
                    }
                }
                if let Some(ws) = workspace_id
                    && active_workspace == Some(*ws)
                {
                    for d in self.db.docs.values() {
                        if d.workspace_id == *ws
                            && Self::is_workspace_doc_visible(
                                &d.visibility,
                                caller_principal,
                                viewers,
                            )
                        {
                            out.push(doc_to_summary(&d.record));
                        }
                    }
                }
            }
        }
        out
    }

    /// Searches accessible documents by case-insensitive substring/term matching.
    #[allow(clippy::too_many_arguments, clippy::similar_names)]
    pub fn search_docs(
        &self,
        cfg: &EngramConfig,
        scope: &DocScopeQuery,
        query: &str,
        limit: u32,
        caller_principal: &str,
        viewers: &BTreeSet<String>,
        active_workspace: Option<WorkspaceId>,
        allowed_mounts: &BTreeSet<MountId>,
    ) -> Vec<DocSearchHit> {
        let q = query.trim().to_ascii_lowercase();
        let terms: Vec<&str> = q.split_whitespace().collect();
        if terms.is_empty() {
            return Vec::new();
        }
        let summaries = self.list_docs(
            cfg,
            scope,
            caller_principal,
            viewers,
            active_workspace,
            allowed_mounts,
        );
        let mut hits = Vec::new();
        for summary in summaries {
            let Ok(doc) = self.get_doc(
                cfg,
                summary.doc_id,
                caller_principal,
                viewers,
                active_workspace,
                allowed_mounts,
            ) else {
                continue;
            };
            let title_lc = doc.title.to_ascii_lowercase();
            let body_lc = doc.markdown_body.to_ascii_lowercase();
            let mut score = 0u32;
            for term in &terms {
                if title_lc.contains(term) {
                    score = score.saturating_add(500_000);
                }
                if body_lc.contains(term) {
                    score = score.saturating_add(250_000);
                }
            }
            if score == 0 {
                continue;
            }
            let snippet: String = doc.markdown_body.chars().take(160).collect();
            hits.push(DocSearchHit {
                summary,
                snippet,
                score_micro: score.min(1_000_000),
            });
        }
        hits.sort_by(|a, b| {
            b.score_micro
                .cmp(&a.score_micro)
                .then_with(|| a.summary.doc_id.cmp(&b.summary.doc_id))
        });
        hits.truncate(limit as usize);
        hits
    }

    /// Retrieves a full document record, returning `ErrorCode::NotFound` for missing or unauthorized docs.
    pub fn get_doc(
        &self,
        cfg: &EngramConfig,
        doc_id: DocId,
        caller_principal: &str,
        viewers: &BTreeSet<String>,
        active_workspace: Option<WorkspaceId>,
        allowed_mounts: &BTreeSet<MountId>,
    ) -> Result<DocRecord, StoreError> {
        if let Some(d) = self.db.docs.get(&doc_id) {
            if active_workspace != Some(d.workspace_id)
                || !Self::is_workspace_doc_visible(&d.visibility, caller_principal, viewers)
            {
                return Err(StoreError::new(ErrorCode::NotFound, "document not found"));
            }
            return Ok(d.record.clone());
        }
        for mount_id in allowed_mounts {
            for (_, doc) in self.read_mounted_docs(cfg, *mount_id, None, Some(doc_id))? {
                if doc.doc_id == doc_id {
                    return Ok(doc);
                }
            }
        }
        Err(StoreError::new(ErrorCode::NotFound, "document not found"))
    }

    /// Creates a new document and returns a [`CreatedDocGuard`] carrying the created inode
    /// and prior sidecar bytes so callers can roll back safely without clobbering concurrent edits.
    #[allow(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        clippy::needless_pass_by_value
    )]
    pub fn create_doc_tracked(
        &mut self,
        cfg: &EngramConfig,
        scope: DocumentScope,
        title: String,
        markdown_body: String,
        front_matter: BTreeMap<String, String>,
        caller_principal: &str,
        active_workspace: Option<WorkspaceId>,
        writable_mounts: &BTreeSet<MountId>,
        allowed_mounts: &BTreeSet<MountId>,
    ) -> Result<(DocRecord, CreatedDocGuard), StoreError> {
        let now = now_timestamp();
        let sha = sha256_hex(markdown_body.as_bytes());
        match scope {
            DocumentScope::Mounted {
                mount_id,
                ref relative_path,
            } => {
                if !allowed_mounts.contains(&mount_id) {
                    return Err(StoreError::new(ErrorCode::NotFound, "mount not found"));
                }
                let (_, vcfg, root) = Self::find_mount_vault(cfg, mount_id)
                    .ok_or_else(|| StoreError::new(ErrorCode::NotFound, "mount not found"))?;
                if vcfg.read_only || !writable_mounts.contains(&mount_id) {
                    return Err(StoreError::new(
                        ErrorCode::MountReadOnly,
                        "mounted directory is read-only",
                    ));
                }
                if !is_supported_mounted_doc_path(relative_path.as_str()) {
                    return Err(StoreError::new(
                        ErrorCode::Malformed,
                        "mounted document path must end with .md",
                    ));
                }
                let doc_id = mounted_doc_id(mount_id, relative_path);
                let prev_sidecar = self.snapshot_sidecar(doc_id)?;
                let mut sidecar = self.load_sidecar_strict(doc_id)?;
                let created_inode =
                    stage_and_link_new_mount_file(root, relative_path, markdown_body.as_bytes())?;
                let next_rev = sidecar
                    .revisions
                    .last()
                    .map_or(1, |r| r.entry.revision.saturating_add(1));
                let record = DocRecord {
                    doc_id,
                    scope: scope.clone(),
                    title: title.clone(),
                    markdown_body: markdown_body.clone(),
                    front_matter: front_matter.clone(),
                    revision: next_rev,
                    content_sha256: sha.clone(),
                    updated_at: now.clone(),
                    updated_by: caller_principal.to_owned(),
                };
                sidecar.revisions.push(StoredDocRevision {
                    entry: DocRevisionEntry {
                        revision: next_rev,
                        content_sha256: sha.clone(),
                        updated_at: now,
                        updated_by: caller_principal.to_owned(),
                        summary: "created".to_owned(),
                    },
                    title,
                    markdown_body,
                    front_matter,
                });
                if let Err(e) = self.save_sidecar(doc_id, &sidecar) {
                    let _ = remove_confined_mount_file_if_unchanged(
                        root,
                        relative_path,
                        created_inode.0,
                        created_inode.1,
                        &sha,
                    );
                    self.restore_sidecar(doc_id, prev_sidecar);
                    return Err(e);
                }
                Ok((
                    record,
                    CreatedDocGuard {
                        scope,
                        doc_id,
                        created_inode: Some(created_inode),
                        created_sha256: Some(sha),
                        prev_sidecar,
                    },
                ))
            }
            DocumentScope::Workspace {
                workspace_id,
                folder_id,
                ref visibility,
            } => {
                if active_workspace != Some(workspace_id) {
                    return Err(StoreError::new(ErrorCode::NotFound, "workspace not found"));
                }
                if let Some(fid) = folder_id
                    && self
                        .db
                        .folders
                        .get(&fid)
                        .is_none_or(|f| f.workspace_id != workspace_id)
                {
                    return Err(StoreError::new(ErrorCode::NotFound, "folder not found"));
                }
                let doc_id = DocId::from_uuid(Uuid::now_v7());
                let prev_sidecar = self.snapshot_sidecar(doc_id)?;
                let record = DocRecord {
                    doc_id,
                    scope: scope.clone(),
                    title: title.clone(),
                    markdown_body: markdown_body.clone(),
                    front_matter: front_matter.clone(),
                    revision: 1,
                    content_sha256: sha.clone(),
                    updated_at: now.clone(),
                    updated_by: caller_principal.to_owned(),
                };
                let sidecar = DocMetaSidecar {
                    revisions: vec![StoredDocRevision {
                        entry: DocRevisionEntry {
                            revision: 1,
                            content_sha256: sha,
                            updated_at: now,
                            updated_by: caller_principal.to_owned(),
                            summary: "created".to_owned(),
                        },
                        title,
                        markdown_body,
                        front_matter,
                    }],
                    comments: Vec::new(),
                };
                self.save_sidecar(doc_id, &sidecar)?;
                self.db.docs.insert(
                    doc_id,
                    StoredWorkspaceDoc {
                        record: record.clone(),
                        workspace_id,
                        folder_id,
                        visibility: visibility.clone(),
                    },
                );
                if let Err(e) = self.save_db() {
                    self.db.docs.remove(&doc_id);
                    self.restore_sidecar(doc_id, prev_sidecar);
                    return Err(e);
                }
                Ok((
                    record,
                    CreatedDocGuard {
                        scope,
                        doc_id,
                        created_inode: None,
                        created_sha256: None,
                        prev_sidecar,
                    },
                ))
            }
        }
    }

    /// Creates a new document in either a writable `mounted_dir` or `workspace_docs`.
    #[allow(clippy::too_many_arguments, clippy::needless_pass_by_value)]
    pub fn create_doc(
        &mut self,
        cfg: &EngramConfig,
        scope: DocumentScope,
        title: String,
        markdown_body: String,
        front_matter: BTreeMap<String, String>,
        caller_principal: &str,
        active_workspace: Option<WorkspaceId>,
        writable_mounts: &BTreeSet<MountId>,
        allowed_mounts: &BTreeSet<MountId>,
    ) -> Result<DocRecord, StoreError> {
        self.create_doc_tracked(
            cfg,
            scope,
            title,
            markdown_body,
            front_matter,
            caller_principal,
            active_workspace,
            writable_mounts,
            allowed_mounts,
        )
        .map(|(rec, _)| rec)
    }

    /// Replaces the full body/title of an existing document with optimistic `base_revision`.
    #[allow(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        clippy::needless_pass_by_value
    )]
    pub fn update_doc(
        &mut self,
        cfg: &EngramConfig,
        doc_id: DocId,
        base_revision: u64,
        new_title: Option<String>,
        markdown_body: String,
        front_matter: BTreeMap<String, String>,
        caller_principal: &str,
        viewers: &BTreeSet<String>,
        active_workspace: Option<WorkspaceId>,
        writable_mounts: &BTreeSet<MountId>,
        allowed_mounts: &BTreeSet<MountId>,
        summary: &str,
    ) -> Result<DocRecord, StoreError> {
        let existing = self.get_doc(
            cfg,
            doc_id,
            caller_principal,
            viewers,
            active_workspace,
            allowed_mounts,
        )?;
        if existing.revision != base_revision {
            return Err(StoreError::new(
                ErrorCode::RevisionConflict,
                format!(
                    "base_revision {base_revision} does not match current {}",
                    existing.revision
                ),
            ));
        }
        let now = now_timestamp();
        let next_rev = existing.revision.saturating_add(1);
        let sha = sha256_hex(markdown_body.as_bytes());
        let title = new_title.unwrap_or(existing.title);

        let prev_sidecar = self.snapshot_sidecar(doc_id)?;
        let mut sidecar = self.load_sidecar_strict(doc_id)?;
        #[allow(clippy::type_complexity)]
        let mut mounted_write_target: Option<(
            &Path,
            &RelativeDocPath,
            File,
            u64,
            u64,
            String,
            Vec<u8>,
        )> = None;

        if let DocumentScope::Mounted {
            mount_id,
            relative_path,
        } = &existing.scope
        {
            let (_, vcfg, root) = Self::find_mount_vault(cfg, *mount_id)
                .ok_or_else(|| StoreError::new(ErrorCode::NotFound, "mount not found"))?;
            if vcfg.read_only || !writable_mounts.contains(mount_id) {
                return Err(StoreError::new(
                    ErrorCode::MountReadOnly,
                    "mounted directory is read-only",
                ));
            }
            let mut f = open_confined_mount_path(root, relative_path, false, true, false)?;
            let meta = f
                .metadata()
                .map_err(|e| StoreError::new(ErrorCode::Internal, format!("stat failed: {e}")))?;
            let mut on_disk = String::new();
            f.read_to_string(&mut on_disk)
                .map_err(|e| StoreError::new(ErrorCode::Internal, e.to_string()))?;
            let disk_sha = sha256_hex(on_disk.as_bytes());
            let Some(last_rev) = sidecar.revisions.last() else {
                return Err(StoreError::new(
                    ErrorCode::RevisionConflict,
                    "mounted document has no revision baseline; reload before updating",
                ));
            };
            if last_rev.entry.content_sha256 != disk_sha {
                return Err(StoreError::new(
                    ErrorCode::RevisionConflict,
                    "mounted document was modified externally since last revision",
                ));
            }
            mounted_write_target = Some((
                root,
                relative_path,
                f,
                meta.dev(),
                meta.ino(),
                disk_sha,
                on_disk.into_bytes(),
            ));
        }

        let updated = DocRecord {
            doc_id,
            scope: existing.scope.clone(),
            title: title.clone(),
            markdown_body: markdown_body.clone(),
            front_matter: front_matter.clone(),
            revision: next_rev,
            content_sha256: sha.clone(),
            updated_at: now.clone(),
            updated_by: caller_principal.to_owned(),
        };

        sidecar.revisions.push(StoredDocRevision {
            entry: DocRevisionEntry {
                revision: next_rev,
                content_sha256: sha,
                updated_at: now,
                updated_by: caller_principal.to_owned(),
                summary: summary.to_owned(),
            },
            title,
            markdown_body: markdown_body.clone(),
            front_matter,
        });
        // Persist sidecar BEFORE modifying the mounted file or workspace db so a sidecar
        // write failure leaves the document completely untouched.
        self.save_sidecar(doc_id, &sidecar)?;

        if let Some((root, relative_path, mut f, orig_dev, orig_ino, disk_sha, orig_bytes)) =
            mounted_write_target
        {
            // Recheck BOTH path identity (catches atomic rename replacement) AND content
            // SHA-256 on the open descriptor (catches in-place edits) before writing.
            let still_same_path =
                open_confined_mount_path(root, relative_path, false, false, false)
                    .and_then(|cf| {
                        cf.metadata()
                            .map_err(|e| StoreError::new(ErrorCode::Internal, e.to_string()))
                    })
                    .is_ok_and(|cm| cm.is_file() && cm.dev() == orig_dev && cm.ino() == orig_ino);
            if !still_same_path {
                self.restore_sidecar(doc_id, prev_sidecar);
                return Err(StoreError::new(
                    ErrorCode::RevisionConflict,
                    "mounted document was replaced concurrently",
                ));
            }
            let mut cur_bytes = Vec::new();
            let same_content = f
                .seek(std::io::SeekFrom::Start(0))
                .and_then(|_| f.read_to_end(&mut cur_bytes))
                .is_ok()
                && sha256_hex(&cur_bytes) == disk_sha;
            if !same_content {
                self.restore_sidecar(doc_id, prev_sidecar);
                return Err(StoreError::new(
                    ErrorCode::RevisionConflict,
                    "mounted document was modified concurrently",
                ));
            }
            let new_len = u64::try_from(markdown_body.len())
                .map_err(|e| StoreError::new(ErrorCode::Internal, e.to_string()))?;
            if let Err(e) = f
                .seek(std::io::SeekFrom::Start(0))
                .and_then(|_| f.write_all(markdown_body.as_bytes()))
                .and_then(|()| f.set_len(new_len))
                .and_then(|()| f.sync_all())
            {
                let _ = f
                    .seek(std::io::SeekFrom::Start(0))
                    .and_then(|_| f.write_all(&orig_bytes))
                    .and_then(|()| f.set_len(u64::try_from(orig_bytes.len()).unwrap_or(0)))
                    .and_then(|()| f.sync_all());
                self.restore_sidecar(doc_id, prev_sidecar);
                return Err(StoreError::new(ErrorCode::Internal, e.to_string()));
            }
        }

        if let Some(ws_doc) = self.db.docs.get_mut(&doc_id) {
            let prev_record = ws_doc.record.clone();
            ws_doc.record = updated.clone();
            if let Err(e) = self.save_db() {
                if let Some(slot) = self.db.docs.get_mut(&doc_id) {
                    slot.record = prev_record;
                }
                self.restore_sidecar(doc_id, prev_sidecar);
                return Err(e);
            }
        }
        Ok(updated)
    }

    /// Moves a workspace document to another folder/visibility scope (or errors on scope mismatch).
    pub fn move_doc(
        &mut self,
        doc_id: DocId,
        base_revision: u64,
        target_scope: DocumentScope,
        caller_principal: &str,
        viewers: &BTreeSet<String>,
        active_workspace: Option<WorkspaceId>,
    ) -> Result<DocRecord, StoreError> {
        let Some(ws_doc) = self.db.docs.get(&doc_id).cloned() else {
            return Err(StoreError::new(ErrorCode::NotFound, "document not found"));
        };
        if active_workspace != Some(ws_doc.workspace_id)
            || !Self::is_workspace_doc_visible(&ws_doc.visibility, caller_principal, viewers)
        {
            return Err(StoreError::new(ErrorCode::NotFound, "document not found"));
        }
        if ws_doc.record.revision != base_revision {
            return Err(StoreError::new(
                ErrorCode::RevisionConflict,
                "revision conflict on DocMove",
            ));
        }
        let DocumentScope::Workspace {
            workspace_id,
            folder_id,
            visibility,
        } = target_scope.clone()
        else {
            return Err(StoreError::new(
                ErrorCode::ScopeMismatch,
                "cannot move workspace document into a mounted directory",
            ));
        };
        if workspace_id != ws_doc.workspace_id {
            return Err(StoreError::new(
                ErrorCode::ScopeMismatch,
                "cannot move document across workspaces",
            ));
        }
        if let Some(fid) = folder_id
            && self
                .db
                .folders
                .get(&fid)
                .is_none_or(|f| f.workspace_id != workspace_id)
        {
            return Err(StoreError::new(ErrorCode::NotFound, "folder not found"));
        }
        let mut updated = ws_doc;
        updated.folder_id = folder_id;
        updated.visibility = visibility;
        updated.record.scope = target_scope;
        updated.record.revision = updated.record.revision.saturating_add(1);
        updated.record.updated_at = now_timestamp();
        caller_principal.clone_into(&mut updated.record.updated_by);
        let rec = updated.record.clone();
        let prev_sidecar = self.snapshot_sidecar(doc_id)?;
        let mut sidecar = self.load_sidecar_strict(doc_id)?;
        sidecar.revisions.push(StoredDocRevision {
            entry: DocRevisionEntry {
                revision: rec.revision,
                content_sha256: rec.content_sha256.clone(),
                updated_at: rec.updated_at.clone(),
                updated_by: rec.updated_by.clone(),
                summary: "moved".to_owned(),
            },
            title: rec.title.clone(),
            markdown_body: rec.markdown_body.clone(),
            front_matter: rec.front_matter.clone(),
        });
        self.save_sidecar(doc_id, &sidecar)?;
        let prev_ws_doc = self.db.docs.insert(doc_id, updated);
        if let Err(e) = self.save_db() {
            if let Some(prev) = prev_ws_doc {
                self.db.docs.insert(doc_id, prev);
            } else {
                self.db.docs.remove(&doc_id);
            }
            self.restore_sidecar(doc_id, prev_sidecar);
            return Err(e);
        }
        Ok(rec)
    }

    /// Returns revision history for a document.
    #[allow(clippy::too_many_arguments)]
    pub fn doc_history(
        &self,
        cfg: &EngramConfig,
        doc_id: DocId,
        limit: u32,
        caller_principal: &str,
        viewers: &BTreeSet<String>,
        active_workspace: Option<WorkspaceId>,
        allowed_mounts: &BTreeSet<MountId>,
    ) -> Result<Vec<DocRevisionEntry>, StoreError> {
        let _ = self.get_doc(
            cfg,
            doc_id,
            caller_principal,
            viewers,
            active_workspace,
            allowed_mounts,
        )?;
        let sidecar = self.load_sidecar_strict(doc_id)?;
        let mut entries: Vec<DocRevisionEntry> =
            sidecar.revisions.into_iter().map(|r| r.entry).collect();
        entries.reverse();
        entries.truncate(limit as usize);
        Ok(entries)
    }

    /// Restores a document to `target_revision` as a new forward revision.
    #[allow(clippy::too_many_arguments)]
    pub fn restore_doc(
        &mut self,
        cfg: &EngramConfig,
        doc_id: DocId,
        base_revision: u64,
        target_revision: u64,
        caller_principal: &str,
        viewers: &BTreeSet<String>,
        active_workspace: Option<WorkspaceId>,
        writable_mounts: &BTreeSet<MountId>,
        allowed_mounts: &BTreeSet<MountId>,
    ) -> Result<DocRecord, StoreError> {
        let sidecar = self.load_sidecar_strict(doc_id)?;
        let target = sidecar
            .revisions
            .iter()
            .find(|r| r.entry.revision == target_revision)
            .cloned()
            .ok_or_else(|| StoreError::new(ErrorCode::NotFound, "target revision not found"))?;
        self.update_doc(
            cfg,
            doc_id,
            base_revision,
            Some(target.title),
            target.markdown_body,
            target.front_matter,
            caller_principal,
            viewers,
            active_workspace,
            writable_mounts,
            allowed_mounts,
            &format!("restored from rev {target_revision}"),
        )
    }

    /// Lists folders inside `workspace_id`.
    pub fn list_folders(
        &self,
        workspace_id: WorkspaceId,
        active_workspace: Option<WorkspaceId>,
    ) -> Vec<DocFolder> {
        if active_workspace != Some(workspace_id) {
            return Vec::new();
        }
        self.db
            .folders
            .values()
            .filter(|f| f.workspace_id == workspace_id)
            .cloned()
            .collect()
    }

    /// Creates a cycle-free folder in `workspace_id`.
    pub fn create_folder(
        &mut self,
        workspace_id: WorkspaceId,
        parent_folder_id: Option<FolderId>,
        name: String,
        visibility: WorkspaceDocVisibility,
        active_workspace: Option<WorkspaceId>,
    ) -> Result<DocFolder, StoreError> {
        if active_workspace != Some(workspace_id) {
            return Err(StoreError::new(ErrorCode::NotFound, "workspace not found"));
        }
        if let Some(pid) = parent_folder_id {
            let Some(parent) = self.db.folders.get(&pid) else {
                return Err(StoreError::new(
                    ErrorCode::NotFound,
                    "parent folder not found",
                ));
            };
            if parent.workspace_id != workspace_id {
                return Err(StoreError::new(
                    ErrorCode::ScopeMismatch,
                    "parent folder belongs to another workspace",
                ));
            }
        }
        let folder = DocFolder {
            folder_id: FolderId::from_uuid(Uuid::now_v7()),
            workspace_id,
            parent_folder_id,
            name,
            visibility,
            revision: 1,
        };
        self.db.folders.insert(folder.folder_id, folder.clone());
        if let Err(e) = self.save_db() {
            self.db.folders.remove(&folder.folder_id);
            return Err(e);
        }
        Ok(folder)
    }

    /// Renames a folder with optimistic `base_revision`.
    pub fn rename_folder(
        &mut self,
        folder_id: FolderId,
        base_revision: u64,
        name: String,
        active_workspace: Option<WorkspaceId>,
    ) -> Result<DocFolder, StoreError> {
        let Some(existing) = self.db.folders.get(&folder_id).cloned() else {
            return Err(StoreError::new(ErrorCode::NotFound, "folder not found"));
        };
        if active_workspace != Some(existing.workspace_id) {
            return Err(StoreError::new(ErrorCode::NotFound, "folder not found"));
        }
        if existing.revision != base_revision {
            return Err(StoreError::new(
                ErrorCode::RevisionConflict,
                "folder revision conflict",
            ));
        }
        let prev_folder = existing.clone();
        let mut updated = existing;
        updated.name = name;
        updated.revision = updated.revision.saturating_add(1);
        self.db.folders.insert(folder_id, updated.clone());
        if let Err(e) = self.save_db() {
            self.db.folders.insert(folder_id, prev_folder);
            return Err(e);
        }
        Ok(updated)
    }

    /// Deletes a folder with optimistic `base_revision`.
    pub fn delete_folder(
        &mut self,
        folder_id: FolderId,
        base_revision: u64,
        active_workspace: Option<WorkspaceId>,
    ) -> Result<WorkspaceId, StoreError> {
        let Some(existing) = self.db.folders.get(&folder_id).cloned() else {
            return Err(StoreError::new(ErrorCode::NotFound, "folder not found"));
        };
        if active_workspace != Some(existing.workspace_id) {
            return Err(StoreError::new(ErrorCode::NotFound, "folder not found"));
        }
        if existing.revision != base_revision {
            return Err(StoreError::new(
                ErrorCode::RevisionConflict,
                "folder revision conflict",
            ));
        }
        if self
            .db
            .docs
            .values()
            .any(|d| d.folder_id == Some(folder_id))
            || self
                .db
                .folders
                .values()
                .any(|f| f.parent_folder_id == Some(folder_id))
        {
            return Err(StoreError::new(
                ErrorCode::RevisionConflict,
                "cannot delete non-empty folder",
            ));
        }
        let prev_folder = existing.clone();
        self.db.folders.remove(&folder_id);
        if let Err(e) = self.save_db() {
            self.db.folders.insert(folder_id, prev_folder);
            return Err(e);
        }
        Ok(existing.workspace_id)
    }

    /// Lists threaded comments on a document.
    pub fn list_comments(
        &self,
        cfg: &EngramConfig,
        doc_id: DocId,
        caller_principal: &str,
        viewers: &BTreeSet<String>,
        active_workspace: Option<WorkspaceId>,
        allowed_mounts: &BTreeSet<MountId>,
    ) -> Result<Vec<DocComment>, StoreError> {
        let _ = self.get_doc(
            cfg,
            doc_id,
            caller_principal,
            viewers,
            active_workspace,
            allowed_mounts,
        )?;
        Ok(self.load_sidecar_strict(doc_id)?.comments)
    }

    /// Adds a threaded comment to a document (validating `parent_comment_id` within `doc_id`).
    #[allow(clippy::too_many_arguments)]
    pub fn add_comment(
        &mut self,
        cfg: &EngramConfig,
        doc_id: DocId,
        parent_comment_id: Option<ItemId>,
        anchor: Option<String>,
        origin: Origin,
        body: String,
        caller_principal: &str,
        viewers: &BTreeSet<String>,
        active_workspace: Option<WorkspaceId>,
        allowed_mounts: &BTreeSet<MountId>,
    ) -> Result<DocComment, StoreError> {
        let _ = self.get_doc(
            cfg,
            doc_id,
            caller_principal,
            viewers,
            active_workspace,
            allowed_mounts,
        )?;
        let mut sidecar = self.load_sidecar_strict(doc_id)?;
        if let Some(pid) = parent_comment_id
            && !sidecar.comments.iter().any(|c| c.comment_id == pid)
        {
            return Err(StoreError::new(
                ErrorCode::NotFound,
                "parent comment not found in document",
            ));
        }
        let comment = DocComment {
            comment_id: ItemId::from_uuid(Uuid::now_v7()),
            doc_id,
            parent_comment_id,
            anchor,
            origin,
            body,
            resolved: false,
            created_at: now_timestamp(),
        };
        sidecar.comments.push(comment.clone());
        self.save_sidecar(doc_id, &sidecar)?;
        Ok(comment)
    }

    /// Resolves or unresolves a document comment.
    #[allow(clippy::too_many_arguments)]
    pub fn resolve_comment(
        &mut self,
        cfg: &EngramConfig,
        doc_id: DocId,
        comment_id: ItemId,
        resolved: bool,
        caller_principal: &str,
        viewers: &BTreeSet<String>,
        active_workspace: Option<WorkspaceId>,
        allowed_mounts: &BTreeSet<MountId>,
    ) -> Result<DocComment, StoreError> {
        let _ = self.get_doc(
            cfg,
            doc_id,
            caller_principal,
            viewers,
            active_workspace,
            allowed_mounts,
        )?;
        let mut sidecar = self.load_sidecar_strict(doc_id)?;
        let Some(comment) = sidecar
            .comments
            .iter_mut()
            .find(|c| c.comment_id == comment_id)
        else {
            return Err(StoreError::new(ErrorCode::NotFound, "comment not found"));
        };
        comment.resolved = resolved;
        let out = comment.clone();
        self.save_sidecar(doc_id, &sidecar)?;
        Ok(out)
    }
}

fn doc_to_summary(doc: &DocRecord) -> DocSummary {
    DocSummary {
        doc_id: doc.doc_id,
        scope: doc.scope.clone(),
        title: doc.title.clone(),
        revision: doc.revision,
        content_sha256: doc.content_sha256.clone(),
        updated_at: doc.updated_at.clone(),
        updated_by: doc.updated_by.clone(),
    }
}

fn extract_title(body: &str, fallback: &str) -> String {
    for line in body.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("# ") {
            let t = rest.trim();
            if !t.is_empty() {
                return t.to_owned();
            }
        }
    }
    fallback.to_owned()
}

fn walk_dir_no_symlinks(root: &Path, prefix: &str, out: &mut Vec<String>) {
    let dir = if prefix.is_empty() {
        root.to_path_buf()
    } else {
        root.join(prefix)
    };
    let Ok(rd) = fs::read_dir(&dir) else {
        return;
    };
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for entry in entries {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let rel = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        if ft.is_dir() {
            walk_dir_no_symlinks(root, &rel, out);
        } else if ft.is_file() {
            out.push(rel);
        }
    }
}

fn mount_root_fingerprint(root: &Path) -> String {
    let mut acc = String::new();
    let Ok(rd) = fs::read_dir(root) else {
        return sha256_hex(b"missing");
    };
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for e in entries {
        use std::fmt::Write;
        if let Ok(m) = e.metadata() {
            let _ = write!(
                acc,
                "{}:{}:{};",
                e.file_name().to_string_lossy(),
                m.len(),
                m.ino()
            );
        }
    }
    sha256_hex(acc.as_bytes())
}
