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
use synapse::engram::{TermMatchKind, TermStatus, VaultId};
use synapse::ids::{MemoryId, TermId};

use crate::config::sha256_hex;
use crate::store::minds::StoredMemory;
use crate::store::terminology::{StoredTerm, norm_term_key};
use crate::store::write_atomic_0600;

/// Magic header for disposable Engram index cache files.
pub const INDEX_MAGIC: &[u8; 8] = b"ENGRIDX1";

/// Current `ENGRIDX1` index schema version (v2 adds normalized terminology phrase entries).
pub const INDEX_SCHEMA_VERSION: u32 = 2;

/// Maximum tokens allowed in an indexed terminology phrase (`SOMA-SPEC-TERMINOLOGY` §4.1).
pub const MAX_PHRASE_TOKENS: usize = 8;

/// Exact 32 common English stopwords (`len <= 3`) requiring exact-case matching during passive
/// auto-priming (`SOMA-SPEC-TERMINOLOGY` §4.2).
pub const SHORT_STOPWORDS: &[&str] = &[
    "it", "in", "on", "or", "as", "at", "by", "do", "go", "id", "is", "no", "of", "so", "to", "up",
    "us", "we", "and", "for", "the", "are", "not", "you", "all", "can", "had", "her", "was", "one",
    "our", "out",
];

/// Indexed terminology phrase entry mapped to a `TermId`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedTermPhrase {
    pub term_id: TermId,
    pub surface: String,
    pub normalized_key: String,
    pub match_kind: TermMatchKind,
    pub case_sensitive: bool,
    pub is_short_stopword: bool,
    pub token_count: usize,
}

/// Serializable per-vault inverted index payload (`ENGRIDX1` v2).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VaultIndex {
    #[serde(default)]
    pub schema_version: u32,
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
    /// Normalized terminology phrases (`term` + `aliases`) for active entries.
    #[serde(default)]
    pub terminology_phrases: Vec<IndexedTermPhrase>,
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
        Self::build_with_terms(vault_id, records, &[], dir_fingerprint)
    }

    /// Builds a fresh v2 index from the vault's memory records and active terminology entries.
    pub fn build_with_terms(
        vault_id: VaultId,
        records: &[&StoredMemory],
        terms: &[StoredTerm],
        dir_fingerprint: String,
    ) -> Self {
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

        let mut terminology_phrases = Vec::new();
        for entry in terms {
            if entry.record.status != TermStatus::Active {
                continue;
            }
            let candidates = std::iter::once((TermMatchKind::Term, entry.record.term.as_str()))
                .chain(
                    entry
                        .record
                        .aliases
                        .iter()
                        .map(|a| (TermMatchKind::Alias, a.as_str())),
                );
            for (match_kind, surface) in candidates {
                let Ok(norm) = norm_term_key(surface, entry.record.case_sensitive) else {
                    continue;
                };
                let token_count = norm.split_whitespace().count();
                if token_count == 0 || token_count > MAX_PHRASE_TOKENS {
                    continue;
                }
                let folded = norm.to_lowercase();
                let is_short_stopword =
                    folded.chars().count() <= 3 && SHORT_STOPWORDS.contains(&folded.as_str());
                terminology_phrases.push(IndexedTermPhrase {
                    term_id: entry.record.id,
                    surface: surface.to_owned(),
                    normalized_key: norm,
                    match_kind,
                    case_sensitive: entry.record.case_sensitive,
                    is_short_stopword,
                    token_count,
                });
            }
        }

        Self {
            schema_version: INDEX_SCHEMA_VERSION,
            vault_id: Some(vault_id),
            dir_fingerprint,
            doc_count,
            avg_doc_len,
            term_postings,
            cue_postings,
            doc_lengths,
            terminology_phrases,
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

    /// Saves the index to `<state_dir>/cache/index/<vault_id>.idx` (`0600`).
    pub fn save(&self, state_dir: &Path, vault_id: VaultId) -> std::io::Result<()> {
        self.save_to_cache_dir(&state_dir.join("cache"), vault_id)
    }

    /// Saves the index to `<cache_dir>/index/<vault_id>.idx` (`0600`).
    pub fn save_to_cache_dir(&self, cache_dir: &Path, vault_id: VaultId) -> std::io::Result<()> {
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
        write_atomic_0600(&index_path_in_cache(cache_dir, vault_id), &out)
            .map_err(|e| std::io::Error::other(e.message))
    }

    /// Loads an `.idx` file with `O_NOFOLLOW`, magic + SHA-256 verification, and fingerprint check.
    /// Returns `None` if missing, symlinked, corrupted, or stale.
    pub fn load_if_valid(
        state_dir: &Path,
        vault_id: VaultId,
        expected_fingerprint: &str,
    ) -> Option<Self> {
        Self::load_if_valid_from_cache_dir(&state_dir.join("cache"), vault_id, expected_fingerprint)
    }

    /// Loads an `.idx` file from `<cache_dir>/index/<vault_id>.idx`.
    pub fn load_if_valid_from_cache_dir(
        cache_dir: &Path,
        vault_id: VaultId,
        expected_fingerprint: &str,
    ) -> Option<Self> {
        let path = index_path_in_cache(cache_dir, vault_id);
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
        if wrapper.payload.schema_version != INDEX_SCHEMA_VERSION
            || wrapper.payload.vault_id != Some(vault_id)
            || wrapper.payload.dir_fingerprint != expected_fingerprint
        {
            return None;
        }
        Some(wrapper.payload)
    }
}

struct WordToken {
    /// Byte offset of the token start in the **original** `event_text`.
    byte_offset: usize,
    /// Normalized token text: whole-token NFKC, whitespace runs collapsed to `" "`,
    /// and whole-token `str::to_lowercase()` when `!exact_case`.
    norm: String,
}

/// Normalizes `text` to NFKC per UAX #29 segment (preserving adjacent composition such as
/// `Cafe\u{301}`, Hangul Jamo, and halfwidth katakana) and records a mapping from NFKC byte
/// offsets back to the **original** UTF-8 byte offsets in `text`.
///
/// Then splits the **NFKC-normalized** string on UAX #29 word boundaries so compatibility
/// characters that become word characters (`CO₂` -> `CO2`, `10㎏` -> `10kg`, `H₂O` -> `H2O`,
/// `m²` -> `m2`, `P⓪` -> `P0`) tokenize identically to their ASCII equivalents.
fn tokenize_for_phrase_match(text: &str, exact_case: bool) -> Vec<WordToken> {
    use unicode_normalization::UnicodeNormalization;
    use unicode_segmentation::UnicodeSegmentation;

    let mut nfkc_buf = String::with_capacity(text.len());
    let mut nfkc_to_orig: Vec<(usize, usize)> = Vec::new();
    for (orig_byte, seg) in text.split_word_bound_indices() {
        nfkc_to_orig.push((nfkc_buf.len(), orig_byte));
        for ch in seg.nfkc() {
            nfkc_buf.push(ch);
        }
    }
    let map_offset = |nfkc_byte: usize| -> usize {
        let idx = nfkc_to_orig
            .partition_point(|&(nb, _)| nb <= nfkc_byte)
            .saturating_sub(1);
        nfkc_to_orig.get(idx).map_or(0, |&(_, ob)| ob)
    };

    let mut tokens: Vec<WordToken> = Vec::new();
    let mut in_ws = false;
    for (nfkc_byte, seg) in nfkc_buf.split_word_bound_indices() {
        if seg.chars().all(char::is_whitespace) {
            if !in_ws {
                tokens.push(WordToken {
                    byte_offset: map_offset(nfkc_byte),
                    norm: " ".to_owned(),
                });
                in_ws = true;
            }
            continue;
        }
        in_ws = false;
        let norm = if exact_case {
            seg.to_owned()
        } else {
            seg.to_lowercase()
        };
        tokens.push(WordToken {
            byte_offset: map_offset(nfkc_byte),
            norm,
        });
    }
    while tokens.first().is_some_and(|t| t.norm == " ") {
        tokens.remove(0);
    }
    while tokens.last().is_some_and(|t| t.norm == " ") {
        tokens.pop();
    }
    tokens
}

/// Scans `event_text` for `phrase` strictly at UAX #29 Unicode word boundaries, honoring
/// `case_sensitive` and the 32-word short-acronym stopword exact-case rule.
///
/// Returns the byte offset of the first matching occurrence in the original `event_text`.
pub fn find_phrase_match(event_text: &str, phrase: &IndexedTermPhrase) -> Option<usize> {
    find_phrase_match_positions(event_text, phrase)
        .into_iter()
        .next()
}

/// Returns `(start_byte_offset, matched_token_len)` for all matching occurrences of `phrase` in
/// `event_text` strictly at UAX #29 Unicode word boundaries.
pub fn find_phrase_match_spans(
    event_text: &str,
    phrase: &IndexedTermPhrase,
) -> Vec<(usize, usize)> {
    let raw_target = phrase.surface.trim();
    if raw_target.is_empty() {
        return Vec::new();
    }

    let exact_case = phrase.case_sensitive || phrase.is_short_stopword;
    let hay = tokenize_for_phrase_match(event_text, exact_case);
    let needle = tokenize_for_phrase_match(raw_target, exact_case);
    if needle.is_empty() || needle.len() > hay.len() {
        return Vec::new();
    }

    let max_start = hay.len() - needle.len();
    let mut spans = Vec::new();
    for i in 0..=max_start {
        if hay[i..i + needle.len()]
            .iter()
            .zip(&needle)
            .all(|(h, n)| h.norm == n.norm)
        {
            spans.push((hay[i].byte_offset, needle.len()));
        }
    }
    spans
}

/// Returns the byte offsets of all matching occurrences of `phrase` in `event_text` strictly at
/// UAX #29 Unicode word boundaries.
pub fn find_phrase_match_positions(event_text: &str, phrase: &IndexedTermPhrase) -> Vec<usize> {
    find_phrase_match_spans(event_text, phrase)
        .into_iter()
        .map(|(start, _)| start)
        .collect()
}

/// Computes `(name, mtime, ctime, size, ino)` fingerprint for a vault's memory directory
/// and optional terminology directory.
pub fn vault_dir_fingerprint(state_dir: &Path, vault_id: VaultId) -> String {
    vault_dir_fingerprint_with_terms(state_dir, vault_id, None)
}

/// Computes `(name, mtime, ctime, size, ino)` fingerprint across a vault's `minds/` dir and
/// optional terminology directory.
pub fn vault_dir_fingerprint_with_terms(
    state_dir: &Path,
    vault_id: VaultId,
    term_dir: Option<&Path>,
) -> String {
    let mut acc = String::new();
    let dir = state_dir.join("minds").join(vault_id.to_string());
    append_dir_fingerprint(&dir, "minds", &mut acc);
    if let Some(td) = term_dir {
        append_dir_fingerprint(td, "term", &mut acc);
    }
    if acc.is_empty() {
        return sha256_hex(b"empty");
    }
    sha256_hex(acc.as_bytes())
}

fn append_dir_fingerprint(dir: &Path, label: &str, acc: &mut String) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for entry in entries {
        use std::fmt::Write;
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with('.') {
            continue;
        }
        if ft.is_dir() {
            let sub_label = format!("{label}/{name_str}");
            append_dir_fingerprint(&entry.path(), &sub_label, acc);
            continue;
        }
        if !Path::new(&*name_str)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("md"))
        {
            continue;
        }
        if let Ok(m) = entry.metadata() {
            let _ = write!(
                acc,
                "{label}/{name_str}:{}:{}:{}:{}:{}:{};",
                m.mtime(),
                m.mtime_nsec(),
                m.ctime(),
                m.ctime_nsec(),
                m.len(),
                m.ino()
            );
        }
    }
}

fn index_path_in_cache(cache_dir: &Path, vault_id: VaultId) -> PathBuf {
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
        self.ensure_vault_index_with_terms_in_cache(
            data_dir,
            cache_dir,
            vault_id,
            records,
            &[],
            None,
        )
    }

    /// Loads valid `.idx` caches or rebuilds from `memories` and optional terminology entries.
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
        self.ensure_vault_index_with_terms(state_dir, vault_id, records, &[], None)
    }

    /// Forces a full rebuild and disk write to `cache_dir` for `vault_id`.
    pub fn rebuild_vault_split(
        &mut self,
        data_dir: &Path,
        cache_dir: &Path,
        vault_id: VaultId,
        records: &[&StoredMemory],
    ) {
        self.rebuild_vault_with_terms_in_cache(data_dir, cache_dir, vault_id, records, &[], None);
    }

    /// Loads valid v2 `.idx` caches or rebuilds from `memories` + `terms`.
    ///
    /// # Panics
    ///
    /// Never panics in practice; the entry is inserted immediately before lookup.
    pub fn ensure_vault_index_with_terms(
        &mut self,
        state_dir: &Path,
        vault_id: VaultId,
        records: &[&StoredMemory],
        terms: &[StoredTerm],
        term_dir: Option<&Path>,
    ) -> &VaultIndex {
        self.ensure_vault_index_with_terms_in_cache(
            state_dir,
            &state_dir.join("cache"),
            vault_id,
            records,
            terms,
            term_dir,
        )
    }

    /// Loads valid v2 `.idx` caches from `cache_dir` or rebuilds from `memories` + `terms`.
    ///
    /// # Panics
    ///
    /// Never panics in practice; the entry is inserted immediately before lookup.
    pub fn ensure_vault_index_with_terms_in_cache(
        &mut self,
        state_dir: &Path,
        cache_dir: &Path,
        vault_id: VaultId,
        records: &[&StoredMemory],
        terms: &[StoredTerm],
        term_dir: Option<&Path>,
    ) -> &VaultIndex {
        let fp = vault_dir_fingerprint_with_terms(state_dir, vault_id, term_dir);
        let expected_phrases =
            VaultIndex::build_with_terms(vault_id, &[], terms, String::new()).terminology_phrases;
        let need_rebuild = match self.indexes.get(&vault_id) {
            Some(existing) => {
                existing.schema_version != INDEX_SCHEMA_VERSION
                    || existing.dir_fingerprint != fp
                    || existing.terminology_phrases != expected_phrases
            }
            None => true,
        };
        if need_rebuild {
            let idx = VaultIndex::load_if_valid_from_cache_dir(cache_dir, vault_id, &fp)
                .filter(|loaded| loaded.terminology_phrases == expected_phrases)
                .unwrap_or_else(|| {
                    let built = VaultIndex::build_with_terms(vault_id, records, terms, fp);
                    let _ = built.save_to_cache_dir(cache_dir, vault_id);
                    built
                });
            self.indexes.insert(vault_id, idx);
        }
        self.indexes.get(&vault_id).expect("index inserted")
    }

    /// Forces a full rebuild and disk write for `vault_id`.
    pub fn rebuild_vault(
        &mut self,
        state_dir: &Path,
        vault_id: VaultId,
        records: &[&StoredMemory],
    ) {
        self.rebuild_vault_with_terms_in_cache(
            state_dir,
            &state_dir.join("cache"),
            vault_id,
            records,
            &[],
            None,
        );
    }

    /// Forces a full v2 rebuild with terminology phrases into `cache_dir`.
    pub fn rebuild_vault_with_terms_in_cache(
        &mut self,
        state_dir: &Path,
        cache_dir: &Path,
        vault_id: VaultId,
        records: &[&StoredMemory],
        terms: &[StoredTerm],
        term_dir: Option<&Path>,
    ) {
        let fp = vault_dir_fingerprint_with_terms(state_dir, vault_id, term_dir);
        let idx = VaultIndex::build_with_terms(vault_id, records, terms, fp);
        let _ = idx.save_to_cache_dir(cache_dir, vault_id);
        self.indexes.insert(vault_id, idx);
    }

    /// Invalidates the in-memory index entry for `vault_id`.
    pub fn invalidate(&mut self, vault_id: VaultId) {
        self.indexes.remove(&vault_id);
    }
}
