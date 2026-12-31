//! Budgeted early-turn Priming engine and hash-chained `primings.jsonl` audit log.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use synapse::engram::priming::{
    CandidateMemory, LeftOutCounts, PrimeAnswer, PrimeItem, PrimeItemSource, PrimeLayer,
    PrimeRequest, PrimedTermItem, StandingLayer, TOKEN_ESTIMATE_RULE,
    context_hash_with_terminology, pack_layer, pack_terminology, standing_hash,
};
use synapse::engram::{DataClassification, MemoryKind, VaultId, VaultPerm};
use synapse::error::ErrorCode;
use synapse::ids::{DecisionId, MemoryId, TermId};
use uuid::Uuid;

use crate::authz::{EffectiveScope, admit_record};
use crate::config::{EngramConfig, sha256_hex};
use crate::index::IndexManager;
use crate::memory_model::{
    ABSTENTION_FLOOR, ABSTENTION_MIN_CORPUS, compute_goal_bias, rank_score, retrievability,
};
use crate::store::minds::StoredMemory;
use crate::store::terminology::{PrecedenceKey, TerminologyStore, managed_terminology_dir};
use crate::time::now_timestamp;

/// Shared monotonic early-turn priming deadline (`SOMA-SPEC-TERMINOLOGY` §4.3).
pub const PRIMING_DEADLINE: Duration = Duration::from_millis(150);

/// Single line appended to `<state_dir>/primings.jsonl` (hash-chained, NO `event.text`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrimingAuditEntry {
    pub decision_id: DecisionId,
    pub recorded_at: synapse::ids::Timestamp,
    pub principal_id: String,
    pub context_hash: String,
    pub standing_ids: Vec<MemoryId>,
    pub cued_ids: Vec<MemoryId>,
    pub recent_ids: Vec<MemoryId>,
    #[serde(default)]
    pub terminology_ids: Vec<TermId>,
    #[serde(default)]
    pub left_out_terminology: u32,
    pub prev_hash: String,
    pub entry_hash: String,
}

/// Appends a hash-chained audit record without persisting `event.text`.
#[allow(clippy::too_many_arguments)]
pub fn append_priming_audit(
    state_dir: &Path,
    decision_id: DecisionId,
    principal_id: &str,
    ctx_hash: &str,
    standing_ids: Vec<MemoryId>,
    cued_ids: Vec<MemoryId>,
    recent_ids: Vec<MemoryId>,
    terminology_ids: Vec<TermId>,
    left_out_terminology: u32,
) -> std::io::Result<()> {
    fs::create_dir_all(state_dir)?;
    let path = state_dir.join("primings.jsonl");
    let prev_hash = if path.exists() {
        let raw = fs::read_to_string(&path)?;
        raw.lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .and_then(|l| serde_json::from_str::<PrimingAuditEntry>(l).ok())
            .map_or_else(|| "0".repeat(64), |e| e.entry_hash)
    } else {
        "0".repeat(64)
    };

    let recorded_at = now_timestamp();
    let hash_input = format!(
        "{prev_hash}|{decision_id}|{}|{principal_id}|{ctx_hash}|{:?}|{:?}|{:?}",
        recorded_at.as_str(),
        standing_ids,
        cued_ids,
        recent_ids
    );
    let entry_hash = sha256_hex(hash_input.as_bytes());
    let entry = PrimingAuditEntry {
        decision_id,
        recorded_at,
        principal_id: principal_id.to_owned(),
        context_hash: ctx_hash.to_owned(),
        standing_ids,
        cued_ids,
        recent_ids,
        terminology_ids,
        left_out_terminology,
        prev_hash,
        entry_hash,
    };
    let mut line = serde_json::to_vec(&entry).map_err(std::io::Error::other)?;
    line.push(b'\n');
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(&path)?;
    file.write_all(&line)?;
    file.sync_all()
}

/// Computes collision-free lowercase hex `ref` prefixes (`>= 8` chars) for `ids` in `O(N log N)`.
pub fn assign_unique_refs(ids: &[MemoryId]) -> BTreeMap<MemoryId, String> {
    let mut hexes: Vec<(String, MemoryId)> = ids
        .iter()
        .map(|id| (id.as_uuid().simple().to_string().to_ascii_lowercase(), *id))
        .collect();
    hexes.sort_unstable_by(|a, b| a.0.cmp(&b.0));

    let lcp = |a: &str, b: &str| -> usize {
        a.bytes().zip(b.bytes()).take_while(|(x, y)| x == y).count()
    };

    let mut out = BTreeMap::new();
    for i in 0..hexes.len() {
        let (full, id) = &hexes[i];
        let prev_lcp = if i > 0 { lcp(full, &hexes[i - 1].0) } else { 0 };
        let next_lcp = if i + 1 < hexes.len() {
            lcp(full, &hexes[i + 1].0)
        } else {
            0
        };
        let min_len = prev_lcp
            .max(next_lcp)
            .saturating_add(1)
            .max(8)
            .min(full.len());
        out.insert(*id, full[..min_len].to_owned());
    }
    out
}

/// Runs budgeted early-turn priming across all authorized mind vaults.
///
/// Enforces:
/// - Priming M8: refuses direct `Person` principal without a `Bot` actor (`ErrorCode::Forbidden`).
/// - Pre-retrieval `admit_record` check before scoring or `left_out` accounting.
/// - `standing_hash` omission (`unchanged: true`).
/// - Hash-chained `primings.jsonl` audit log without `event.text`.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub fn run_prime(
    cfg: &EngramConfig,
    state_dir: &Path,
    scope: &EffectiveScope,
    request: &PrimeRequest,
    all_memories: &[&StoredMemory],
    lookup_meta: &impl Fn(VaultId, MemoryId) -> Option<crate::authz::RecordAuthMeta>,
    index_mgr: &mut IndexManager,
) -> Result<PrimeAnswer, (ErrorCode, String)> {
    let deadline = Instant::now() + PRIMING_DEADLINE;
    // Priming M8: refuse direct Person principals (must act through a Bot).
    if scope.is_direct_person {
        return Err((
            ErrorCode::Forbidden,
            "priming refused for direct Person principal (Priming M8)".to_owned(),
        ));
    }

    if !request.budget.is_valid() {
        return Err((
            ErrorCode::Malformed,
            "prime budget exceeds maximum".to_owned(),
        ));
    }

    // Group memories by vault_id and run pre-retrieval admission BEFORE scoring.
    let mut by_vault: BTreeMap<VaultId, Vec<&StoredMemory>> = BTreeMap::new();
    for m in all_memories {
        by_vault.entry(m.meta.vault_id).or_default().push(m);
    }

    let mut admitted_records: Vec<&StoredMemory> = Vec::new();
    let mut cue_scores: BTreeMap<MemoryId, f64> = BTreeMap::new();

    for (vault_id, recs) in &by_vault {
        if !scope.has_vault_perms(*vault_id, &[VaultPerm::Read, VaultPerm::Prime]) {
            continue;
        }
        let vault_max_class = cfg
            .vault_by_id(*vault_id)
            .map_or(DataClassification::Internal, |(_, v)| v.max_classification);

        let mut admitted_ids = BTreeSet::new();
        for rec in recs {
            let meta = rec.auth_meta();
            if admit_record(
                scope,
                &meta,
                &[VaultPerm::Read, VaultPerm::Prime],
                vault_max_class,
                lookup_meta,
            ) {
                admitted_ids.insert(rec.meta.id);
                admitted_records.push(rec);
            }
        }
        if admitted_ids.is_empty() {
            continue;
        }
        let idx = index_mgr.ensure_vault_index(state_dir, *vault_id, recs);
        let scored = idx.score_admitted(&request.event.text, &admitted_ids);
        for (id, (score, _)) in scored {
            cue_scores.insert(id, score);
        }
    }

    // Load persisted active-day clocks and working-self goals per mind present in admitted_records.
    let mut mind_clocks: BTreeMap<synapse::visibility::MindScope, u64> = BTreeMap::new();
    let mut mind_goals: BTreeMap<synapse::visibility::MindScope, Vec<String>> = BTreeMap::new();
    for rec in &admitted_records {
        if !mind_clocks.contains_key(&rec.meta.mind) {
            let clock_path = state_dir.join("clocks").join(format!(
                "{}.json",
                crate::store::minds::mind_hash(&rec.meta.mind)
            ));
            let day_idx = std::fs::read_to_string(clock_path)
                .ok()
                .and_then(|s| {
                    serde_json::from_str::<crate::store::minds::ActiveClockState>(&s).ok()
                })
                .map_or(0, |c| c.active_day_index);
            mind_clocks.insert(rec.meta.mind.clone(), day_idx);

            let ws_path = state_dir.join("working_self").join(format!(
                "{}.json",
                crate::store::minds::mind_hash(&rec.meta.mind)
            ));
            let goals = std::fs::read_to_string(ws_path)
                .ok()
                .and_then(|s| {
                    serde_json::from_str::<crate::store::minds::WorkingSelfState>(&s).ok()
                })
                .map_or_else(Vec::new, |w| w.goals);
            mind_goals.insert(rec.meta.mind.clone(), goals);
        }
    }

    let all_ids: Vec<MemoryId> = admitted_records.iter().map(|m| m.meta.id).collect();
    let refs = assign_unique_refs(&all_ids);
    let now_ts = now_timestamp();
    let readers = scope.channel_viewers.clone();

    let mut standing_cands = Vec::new();
    let mut cued_cands: Vec<(f64, CandidateMemory)> = Vec::new();
    let mut recent_cands = Vec::new();
    let corpus_len = admitted_records.len();

    for rec in &admitted_records {
        let ref_id = refs
            .get(&rec.meta.id)
            .cloned()
            .unwrap_or_else(|| rec.meta.id.as_uuid().simple().to_string()[..8].to_owned());
        let overdue = rec.meta.kind == MemoryKind::Intent
            && rec
                .meta
                .valid_to
                .as_ref()
                .is_some_and(|due| due.as_str() < now_ts.as_str());

        let is_standing = rec.meta.pinned
            || matches!(rec.meta.kind, MemoryKind::Trait | MemoryKind::Belief)
            || (rec.meta.kind == MemoryKind::Intent && overdue);

        let item = PrimeItem {
            id: rec.meta.id,
            ref_id,
            kind: memory_kind_str(rec.meta.kind).to_owned(),
            content: rec.content.clone(),
            why: if rec.meta.pinned {
                "pinned".to_owned()
            } else if overdue {
                "open_promise".to_owned()
            } else if is_standing {
                "standing".to_owned()
            } else {
                "matches_event".to_owned()
            },
            change: rec.meta.change_note.clone(),
            source: PrimeItemSource {
                source_type: rec.meta.source_type.clone(),
                source_trust: rec.meta.source_trust.clone(),
                recorded_at: rec.meta.recorded_at.clone(),
                written_by: rec.meta.written_by.clone(),
                author: None,
                mind: Some(rec.meta.mind.clone()),
            },
            valid_to: rec.meta.valid_to.clone(),
            overdue,
            tokens: 0,
        };

        let cand = CandidateMemory {
            item,
            readers: readers.clone(),
        };

        if is_standing {
            standing_cands.push(cand);
        } else if let Some(&rel) = cue_scores.get(&rec.meta.id) {
            if corpus_len < ABSTENTION_MIN_CORPUS || rel >= ABSTENTION_FLOOR {
                let active_idx = mind_clocks.get(&rec.meta.mind).copied().unwrap_or(0);
                let ref_day = rec
                    .meta
                    .last_used_active_day
                    .max(rec.meta.recorded_active_day);
                #[allow(clippy::cast_precision_loss)]
                let elapsed_days = active_idx.saturating_sub(ref_day) as f64;
                let goals = mind_goals
                    .get(&rec.meta.mind)
                    .map_or(&[][..], Vec::as_slice);
                let goal_bias = compute_goal_bias(goals, &rec.content, &rec.meta.cues);
                let r = retrievability(elapsed_days, rec.meta.stability_days);
                let final_score = rank_score(rel, r, rec.meta.salience, goal_bias);
                cued_cands.push((final_score, cand));
            } else {
                recent_cands.push((rec.meta.recorded_at.clone(), cand));
            }
        } else {
            recent_cands.push((rec.meta.recorded_at.clone(), cand));
        }
    }

    cued_cands.sort_by(|a, b| {
        b.0.partial_cmp(&a.0)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.1.item.id.cmp(&b.1.item.id))
    });
    let cued_sorted: Vec<CandidateMemory> = cued_cands.into_iter().map(|(_, c)| c).collect();

    recent_cands.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.item.id.cmp(&b.1.item.id)));
    let recent_sorted: Vec<CandidateMemory> = recent_cands.into_iter().map(|(_, c)| c).collect();

    let (standing_rendered, standing_left_out) = pack_layer(
        PrimeLayer::Standing,
        &standing_cands,
        &readers,
        request.budget.standing,
    );
    let (cued, cued_left_out) = pack_layer(
        PrimeLayer::Cued,
        &cued_sorted,
        &readers,
        request.budget.cued,
    );
    let (recent, recent_left_out) = pack_layer(
        PrimeLayer::Recent,
        &recent_sorted,
        &readers,
        request.budget.recent,
    );

    let s_hash = standing_hash(&standing_rendered.text);

    // Passive <terminology> auto-priming across Vaults granting {Read, Prime}.
    let cache_dir = cfg.effective_cache_dir();
    let term_store = TerminologyStore::new(cfg.effective_data_dir());
    let mut matched_by_span: BTreeMap<(usize, usize), (PrecedenceKey, PrimedTermItem)> =
        BTreeMap::new();

    if request.budget.terminology > 0 {
        for (slug, vcfg) in &cfg.vaults {
            if Instant::now() >= deadline {
                break;
            }
            if !scope.has_vault_perms(vcfg.id, &[VaultPerm::Read, VaultPerm::Prime]) {
                continue;
            }
            if vcfg.kind == synapse::engram::VaultKind::WorkspaceDocs
                && let Some(ws) = scope.workspace_id
                && vcfg.workspace_id != Some(ws)
            {
                continue;
            }
            let (all_terms, timed_out) =
                term_store.load_vault_terms_before(cfg, slug, vcfg, Some(deadline));
            if timed_out {
                break;
            }
            if all_terms.is_empty() {
                continue;
            }
            let mut admitted_terms = BTreeMap::new();
            for entry in &all_terms {
                if admit_record(
                    scope,
                    &entry.auth_meta(),
                    &[VaultPerm::Read, VaultPerm::Prime],
                    vcfg.max_classification,
                    lookup_meta,
                ) {
                    admitted_terms.insert(entry.record.id, entry);
                }
            }
            if admitted_terms.is_empty() {
                continue;
            }
            let recs_slice: &[&StoredMemory] =
                by_vault.get(&vcfg.id).map_or(&[][..], Vec::as_slice);
            let term_dir = vcfg
                .path
                .clone()
                .or_else(|| managed_terminology_dir(&cfg.effective_data_dir(), vcfg));
            let idx = index_mgr.ensure_vault_index_with_terms_in_cache(
                state_dir,
                &cache_dir,
                vcfg.id,
                recs_slice,
                &all_terms,
                term_dir.as_deref(),
            );
            for phrase in &idx.terminology_phrases {
                if Instant::now() >= deadline {
                    break;
                }
                let Some(entry) = admitted_terms.get(&phrase.term_id) else {
                    continue;
                };
                let spans = crate::index::find_phrase_match_spans(&request.event.text, phrase);
                if spans.is_empty() {
                    continue;
                }
                let pkey = PrecedenceKey::from_match(entry, phrase.match_kind);
                let item = PrimedTermItem {
                    id: entry.record.id,
                    term: entry.record.term.clone(),
                    vault_slug: entry.vault_slug.clone(),
                    glossary_tier: entry.glossary_tier,
                    matched_on: phrase.match_kind,
                    definition: entry.record.definition.clone(),
                    tokens: 0,
                    integrity_tier: Some(entry.integrity_tier),
                    audience: Some(entry.record.audience.clone()),
                };
                for span in spans {
                    let replace = match matched_by_span.get(&span) {
                        Some((existing_key, _)) => pkey < *existing_key,
                        None => true,
                    };
                    if replace {
                        matched_by_span.insert(span, (pkey.clone(), item.clone()));
                    }
                }
            }
        }
    }

    // Deduplicate by (vault_slug, term_id) ordered by first appearance in event.text,
    // preferring the longer matched span when two distinct phrases share a start offset.
    let mut term_candidates_with_pos: Vec<(usize, usize, PrimedTermItem)> = matched_by_span
        .into_iter()
        .map(|((pos, tok_len), (_, item))| (pos, tok_len, item))
        .collect();
    term_candidates_with_pos.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| a.2.vault_slug.cmp(&b.2.vault_slug))
            .then_with(|| a.2.id.cmp(&b.2.id))
    });
    let mut seen_term_ids = BTreeSet::new();
    let term_candidates: Vec<PrimedTermItem> = term_candidates_with_pos
        .into_iter()
        .filter_map(|(_, _, item)| {
            if seen_term_ids.insert((item.vault_slug.clone(), item.id)) {
                Some(item)
            } else {
                None
            }
        })
        .collect();
    let (terminology, term_left_out) =
        pack_terminology(&term_candidates, request.budget.terminology);

    let ctx_hash = context_hash_with_terminology(
        &standing_rendered.text,
        &cued.text,
        &recent.text,
        &terminology.text,
    );
    let unchanged = request.standing_hash.as_deref() == Some(s_hash.as_str());

    let standing_ids: Vec<MemoryId> = standing_rendered.items.iter().map(|i| i.id).collect();
    let cued_ids: Vec<MemoryId> = cued.items.iter().map(|i| i.id).collect();
    let recent_ids: Vec<MemoryId> = recent.items.iter().map(|i| i.id).collect();
    let terminology_ids: Vec<TermId> = terminology.items.iter().map(|i| i.id).collect();

    let decision_id = DecisionId::from_uuid(Uuid::now_v7());
    let _ = append_priming_audit(
        state_dir,
        decision_id,
        &scope.principal_id,
        &ctx_hash,
        standing_ids,
        cued_ids,
        recent_ids,
        terminology_ids,
        term_left_out,
    );

    let standing = if unchanged {
        StandingLayer {
            hash: s_hash,
            unchanged: true,
            text: None,
            items: None,
        }
    } else {
        StandingLayer {
            hash: s_hash,
            unchanged: false,
            text: Some(standing_rendered.text),
            items: Some(standing_rendered.items),
        }
    };

    Ok(PrimeAnswer {
        standing,
        cued,
        recent,
        terminology,
        left_out: LeftOutCounts {
            standing: standing_left_out,
            cued: cued_left_out,
            recent: recent_left_out,
            terminology: term_left_out,
        },
        token_estimate: TOKEN_ESTIMATE_RULE.to_owned(),
        decision_id,
        context_hash: ctx_hash,
        policy_version: "1".to_owned(),
    })
}

fn memory_kind_str(kind: MemoryKind) -> &'static str {
    match kind {
        MemoryKind::Fact => "fact",
        MemoryKind::Episode => "episode",
        MemoryKind::Intent => "intent",
        MemoryKind::Skill => "skill",
        MemoryKind::Trait => "trait",
        MemoryKind::Narrative => "narrative",
        MemoryKind::Belief => "belief",
    }
}
