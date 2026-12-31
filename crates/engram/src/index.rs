//! Disposable per-vault BM25 + structured-cue index cache (`ENGRIDX1`).
//!
//! Deleting, corrupting, or leaving stale `.idx` files transparently rebuilds from
//! the authoritative on-disk Markdown files.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use rustix::fs::{Mode, OFlags};
use serde::{Deserialize, Serialize};
use synapse::engram::VaultId;
use synapse::ids::MemoryId;

use crate::config::sha256_hex;
use crate::store::minds::StoredMemory;
use crate::store::write_atomic_0600;

/// Magic header for disposable Engram index cache files.
pub const INDEX_MAGIC: &[u8; 8] = b"ENGRIDX1";

/// Serializable per-vault inverted index payload.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VaultIndex {
    pub vault_id: Option<VaultId>,
    pub dir_fingerprint: String,
    pub doc_count: usize,
    pub avg_doc_len: f64,
    /// Map from lowercased token -> `(memory_id -> term_frequency)`.
    pub term_postings: BTreeMap<String, BTreeMap<MemoryId, u32>>,
    /// Map from `cue_kind:value` -> set of `memory_id`s.
    pub cue_postings: BTreeMap<String, BTreeSet<MemoryId>>,
    /// Token length per document for BM25 normalization.
    pub doc_lengths: BTreeMap<MemoryId, usize>,
}

/// On-disk envelope for `ENGRIDX1` cache verification.
#[derive(Serialize, Deserialize)]
struct IndexCacheFile {
    sha256: String,
    payload: VaultIndex,
}

impl VaultIndex {
    /// Builds a fresh index from the vault's in-memory Markdown records.
    pub fn build(vault_id: VaultId, records: &[&StoredMemory], dir_fingerprint: String) -> Self {
        let mut term_postings: BTreeMap<String, BTreeMap<MemoryId, u32>> = BTreeMap::new();
        let mut cue_postings: BTreeMap<String, BTreeSet<MemoryId>> = BTreeMap::new();
        let mut doc_lengths: BTreeMap<MemoryId, usize> = BTreeMap::new();
        let mut total_len = 0usize;

        for rec in records {
            let mut text = rec.content.clone();
            if let Some(gist) = &rec.meta.gist {
                text.push(' ');
                text.push_str(gist);
            }
            let tokens = tokenize(&text);
            doc_lengths.insert(rec.meta.id, tokens.len());
            total_len += tokens.len();

            for tok in tokens {
                let entry = term_postings
                    .entry(tok)
                    .or_default()
                    .entry(rec.meta.id)
                    .or_insert(0);
                *entry = entry.saturating_add(1);
            }

            let c = &rec.meta.cues;
            for (kind, vals) in [
                ("who", &c.who),
                ("where", &c.where_ctx),
                ("task", &c.task),
                ("entity", &c.entities),
                ("topic", &c.topic),
            ] {
                for v in vals {
                    let key = format!("{kind}:{}", v.to_ascii_lowercase());
                    cue_postings.entry(key).or_default().insert(rec.meta.id);
                }
            }
        }

        let doc_count = records.len();
        #[allow(clippy::cast_precision_loss)]
        let avg_doc_len = if doc_count == 0 {
            1.0
        } else {
            (total_len as f64) / (doc_count as f64)
        };

        Self {
            vault_id: Some(vault_id),
            dir_fingerprint,
            doc_count,
            avg_doc_len,
            term_postings,
            cue_postings,
            doc_lengths,
        }
    }

    /// Computes BM25 + cue relevance scores ONLY over `admitted_ids`.
    ///
    /// Both `doc_count`, `avg_doc_len`, and per-term `df`/`idf` are computed
    /// strictly over `admitted_ids` so excluded records never shift scores or
    /// leak existence via an IDF oracle.
    pub fn score_admitted(
        &self,
        query: &str,
        admitted_ids: &BTreeSet<MemoryId>,
    ) -> BTreeMap<MemoryId, (f64, Vec<String>)> {
        let q_tokens = tokenize(query);
        if q_tokens.is_empty() || admitted_ids.is_empty() {
            return BTreeMap::new();
        }
        #[allow(clippy::cast_precision_loss)]
        let n = admitted_ids.len() as f64;
        let total_admitted_len: usize = admitted_ids
            .iter()
            .map(|id| self.doc_lengths.get(id).copied().unwrap_or(1))
            .sum();
        #[allow(clippy::cast_precision_loss)]
        let avgdl = ((total_admitted_len as f64) / n).max(1.0);
        let k1 = 1.2_f64;
        let b = 0.75_f64;

        let mut scores: BTreeMap<MemoryId, (f64, Vec<String>)> = BTreeMap::new();

        for tok in &q_tokens {
            if let Some(postings) = self.term_postings.get(tok) {
                let admitted_postings: Vec<(&MemoryId, &u32)> = postings
                    .iter()
                    .filter(|(id, _)| admitted_ids.contains(id))
                    .collect();
                if !admitted_postings.is_empty() {
                    #[allow(clippy::cast_precision_loss)]
                    let df = admitted_postings.len() as f64;
                    let idf = ((n - df + 0.5) / (df + 0.5) + 1.0).ln();
                    for (id, tf) in admitted_postings {
                        #[allow(clippy::cast_precision_loss)]
                        let dl = self.doc_lengths.get(id).copied().unwrap_or(1) as f64;
                        let tf_f = f64::from(*tf);
                        let denom = tf_f + k1 * (1.0 - b + b * dl / avgdl);
                        let term_score = idf * (tf_f * (k1 + 1.0)) / denom;
                        let entry = scores.entry(*id).or_insert_with(|| (0.0, Vec::new()));
                        entry.0 += term_score;
                        if !entry.1.contains(tok) {
                            entry.1.push(tok.clone());
                        }
                    }
                }
            }
            for kind in ["who", "where", "task", "entity", "topic"] {
                let cue_key = format!("{kind}:{tok}");
                if let Some(ids) = self.cue_postings.get(&cue_key) {
                    for id in ids {
                        if !admitted_ids.contains(id) {
                            continue;
                        }
                        let entry = scores.entry(*id).or_insert_with(|| (0.0, Vec::new()));
                        entry.0 += 0.8;
                        if !entry.1.contains(&cue_key) {
                            entry.1.push(cue_key.clone());
                        }
                    }
                }
            }
        }

        // Normalize scores into roughly [0.0, 1.0+] for threshold comparisons.
        #[allow(clippy::cast_precision_loss)]
        let denom = (q_tokens.len() as f64).max(1.0);
        for (score, _) in scores.values_mut() {
            *score = (*score / denom).min(2.0);
        }
        scores
    }

    /// Saves the index to `<cache_dir>/index/<vault_id>.idx` (`0600`).
    pub fn save(&self, cache_dir: &Path, vault_id: VaultId) -> std::io::Result<()> {
        let dir = cache_dir.join("index");
        fs::create_dir_all(&dir)?;
        let payload_bytes = serde_json::to_vec(self).map_err(std::io::Error::other)?;
        let sha256 = sha256_hex(&payload_bytes);
        let wrapper = IndexCacheFile {
            sha256,
            payload: self.clone(),
        };
        let body = serde_json::to_vec(&wrapper).map_err(std::io::Error::other)?;
        let mut out = Vec::with_capacity(INDEX_MAGIC.len() + body.len());
        out.extend_from_slice(INDEX_MAGIC);
        out.extend_from_slice(&body);
        write_atomic_0600(&index_path(cache_dir, vault_id), &out)
            .map_err(|e| std::io::Error::other(e.message))
    }

    /// Loads an `.idx` file with `O_NOFOLLOW`, magic + SHA-256 verification, and fingerprint check.
    /// Returns `None` if missing, symlinked, corrupted, or stale.
    pub fn load_if_valid(
        cache_dir: &Path,
        vault_id: VaultId,
        expected_fingerprint: &str,
    ) -> Option<Self> {
        let path = index_path(cache_dir, vault_id);
        let fd = rustix::fs::open(
            &path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .ok()?;
        let mut file = File::from(fd);
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).ok()?;
        if bytes.len() < INDEX_MAGIC.len() || &bytes[..INDEX_MAGIC.len()] != INDEX_MAGIC {
            return None;
        }
        let wrapper: IndexCacheFile = serde_json::from_slice(&bytes[INDEX_MAGIC.len()..]).ok()?;
        let payload_bytes = serde_json::to_vec(&wrapper.payload).ok()?;
        if sha256_hex(&payload_bytes) != wrapper.sha256 {
            return None;
        }
        if wrapper.payload.vault_id != Some(vault_id)
            || wrapper.payload.dir_fingerprint != expected_fingerprint
        {
            return None;
        }
        Some(wrapper.payload)
    }
}

/// Computes `(name, mtime, ctime, size, ino)` fingerprint for a vault directory.
pub fn vault_dir_fingerprint(state_dir: &Path, vault_id: VaultId) -> String {
    let dir = state_dir.join("minds").join(vault_id.to_string());
    let Ok(rd) = fs::read_dir(&dir) else {
        return sha256_hex(b"empty");
    };
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(std::fs::DirEntry::file_name);
    let mut acc = String::new();
    for entry in entries {
        use std::fmt::Write;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if !name_str.ends_with(".md") {
            continue;
        }
        if let Ok(m) = entry.metadata() {
            let _ = write!(
                acc,
                "{name_str}:{}:{}:{}:{};",
                m.mtime(),
                m.ctime(),
                m.len(),
                m.ino()
            );
        }
    }
    sha256_hex(acc.as_bytes())
}

fn index_path(cache_dir: &Path, vault_id: VaultId) -> PathBuf {
    cache_dir.join("index").join(format!("{vault_id}.idx"))
}

/// Simple lowercase alphanumeric tokenizer for BM25 and cue matching.
pub fn tokenize(text: &str) -> Vec<String> {
    text.split(|c: char| !c.is_alphanumeric() && c != '_' && c != '-')
        .filter(|s| s.len() >= 2)
        .map(str::to_ascii_lowercase)
        .collect()
}

/// Manages disposable per-vault indexes with transparent rebuild-on-miss.
#[derive(Debug, Default)]
pub struct IndexManager {
    indexes: BTreeMap<VaultId, VaultIndex>,
}

impl IndexManager {
    /// Loads valid `.idx` caches from `cache_dir` or rebuilds from `records` in `data_dir`.
    ///
    /// # Panics
    ///
    /// Never panics in practice; the entry is inserted immediately before lookup.
    pub fn ensure_vault_index_split(
        &mut self,
        data_dir: &Path,
        cache_dir: &Path,
        vault_id: VaultId,
        records: &[&StoredMemory],
    ) -> &VaultIndex {
        let fp = vault_dir_fingerprint(data_dir, vault_id);
        let need_rebuild = match self.indexes.get(&vault_id) {
            Some(existing) => existing.dir_fingerprint != fp,
            None => true,
        };
        if need_rebuild {
            let idx = VaultIndex::load_if_valid(cache_dir, vault_id, &fp).unwrap_or_else(|| {
                let built = VaultIndex::build(vault_id, records, fp);
                let _ = built.save(cache_dir, vault_id);
                built
            });
            self.indexes.insert(vault_id, idx);
        }
        self.indexes.get(&vault_id).expect("index inserted")
    }

    /// Loads valid `.idx` caches or rebuilds from `memories`.
    ///
    /// # Panics
    ///
    /// Never panics in practice; the entry is inserted immediately before lookup.
    pub fn ensure_vault_index(
        &mut self,
        state_dir: &Path,
        vault_id: VaultId,
        records: &[&StoredMemory],
    ) -> &VaultIndex {
        self.ensure_vault_index_split(state_dir, &state_dir.join("cache"), vault_id, records)
    }

    /// Forces a full rebuild and disk write to `cache_dir` for `vault_id`.
    pub fn rebuild_vault_split(
        &mut self,
        data_dir: &Path,
        cache_dir: &Path,
        vault_id: VaultId,
        records: &[&StoredMemory],
    ) {
        let fp = vault_dir_fingerprint(data_dir, vault_id);
        let idx = VaultIndex::build(vault_id, records, fp);
        let _ = idx.save(cache_dir, vault_id);
        self.indexes.insert(vault_id, idx);
    }

    /// Forces a full rebuild and disk write for `vault_id`.
    pub fn rebuild_vault(
        &mut self,
        state_dir: &Path,
        vault_id: VaultId,
        records: &[&StoredMemory],
    ) {
        self.rebuild_vault_split(state_dir, &state_dir.join("cache"), vault_id, records);
    }

    /// Invalidates the in-memory index entry for `vault_id`.
    pub fn invalidate(&mut self, vault_id: VaultId) {
        self.indexes.remove(&vault_id);
    }
}
