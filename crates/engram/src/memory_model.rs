//! FSRS DSR retention math, fade-to-gist, supersession notes, and per-audience dreaming.
//!
//! Concrete AEL verifier symbol exported from this module:
//! - [`run_dream_consolidation`] (`INV-AUTH-06`)

use std::collections::{BTreeMap, BTreeSet};

use synapse::engram::{DataClassification, IntegrityTier, MemoryCues, MemoryKind, VaultId};
use synapse::ids::MemoryId;
use uuid::Uuid;

use crate::authz::{RecordAudience, RecordStatus};
use crate::store::minds::{MemoryFrontMatter, StoredMemory};
use crate::time::now_timestamp;

/// Abstention relevance floor applied when the admitted corpus has `>= 5` records.
pub const ABSTENTION_FLOOR: f64 = 0.35;

/// Minimum admitted corpus size before enforcing [`ABSTENTION_FLOOR`].
pub const ABSTENTION_MIN_CORPUS: usize = 5;

/// Maximum length in characters for faded gist summaries (zero deletion).
pub const MAX_GIST_CHARS: usize = 240;

/// Initial stability `S_0 = 10^sigma` in active days.
pub fn initial_stability(salience: f64) -> f64 {
    10.0_f64.powf(salience.clamp(0.0, 1.0))
}

/// FSRS retrievability $R = (1 + \frac{19}{81} \cdot \frac{t}{S})^{-0.5}$ over active days.
pub fn retrievability(elapsed_active_days: f64, stability_days: f64) -> f64 {
    let s = stability_days.max(0.1);
    let t = elapsed_active_days.max(0.0);
    (1.0 + (19.0 / 81.0) * (t / s)).powf(-0.5)
}

/// Composite rank score: `relevance * (0.6 + 0.4 * R + 0.3 * salience) * goal_bias`.
pub fn rank_score(relevance: f64, r: f64, salience: f64, goal_bias: f64) -> f64 {
    relevance * (0.6 + 0.4 * r + 0.3 * salience.clamp(0.0, 1.0)) * goal_bias
}

/// Computes a deterministic goal bias multiplier (`1.0` when no goals match, `1.25` when any
/// goal term appears in `content` or `cues`).
pub fn compute_goal_bias(
    goals: &[String],
    content: &str,
    cues: &synapse::engram::MemoryCues,
) -> f64 {
    if goals.is_empty() {
        return 1.0;
    }
    let content_lc = content.to_ascii_lowercase();
    for goal in goals {
        for term in goal
            .split(|c: char| !c.is_alphanumeric() && c != '_' && c != '-')
            .filter(|t| t.len() >= 3)
        {
            let tl = term.to_ascii_lowercase();
            if content_lc.contains(&tl)
                || cues
                    .task
                    .iter()
                    .any(|c| c.to_ascii_lowercase().contains(&tl))
                || cues
                    .topic
                    .iter()
                    .any(|c| c.to_ascii_lowercase().contains(&tl))
                || cues
                    .entities
                    .iter()
                    .any(|c| c.to_ascii_lowercase().contains(&tl))
            {
                return 1.25;
            }
        }
    }
    1.0
}

/// Computes a bounded gist (`<= 240` chars) without deleting the underlying record.
pub fn fade_to_gist(content: &str) -> String {
    let trimmed = content.trim();
    if trimmed.chars().count() <= MAX_GIST_CHARS {
        return trimmed.to_owned();
    }
    let mut out: String = trimmed.chars().take(MAX_GIST_CHARS - 3).collect();
    out.push_str("...");
    out
}

/// Returns true if a `Skill` record should be automatically demoted (`failures >= 3 && failures > successes`).
pub fn should_demote_skill(successes: u32, failures: u32) -> bool {
    failures >= 3 && failures > successes
}

/// Formats a supersession `<change>` note (`Was: ... / Now: ... / Because: ...`).
pub fn format_supersession_change(
    old_content: &str,
    new_content: &str,
    reason: Option<&str>,
) -> String {
    let old_gist = fade_to_gist(old_content);
    let new_gist = fade_to_gist(new_content);
    match reason {
        Some(r) if !r.trim().is_empty() => {
            format!("Was: {old_gist} | Now: {new_gist} | Because: {r}")
        }
        _ => format!("Was: {old_gist} | Now: {new_gist}"),
    }
}

/// **AEL verifier (`INV-AUTH-06`):** Partitions episodes strictly by `(vault_id, mind_hash, audience_hash)`
/// and consolidates groups of 2+ active episodes into `Belief` records with `derived_from`
/// and joined taint labels (minimum integrity tier, max classification, union sensitive tags).
///
/// Episodes are NEVER merged across vaults, minds, or distinct audiences.
pub fn run_dream_consolidation(records: &[&StoredMemory]) -> Vec<StoredMemory> {
    let mut buckets: BTreeMap<(VaultId, String, String), Vec<&StoredMemory>> = BTreeMap::new();
    for rec in records {
        if rec.meta.kind != MemoryKind::Episode {
            continue;
        }
        if rec.meta.status.unwrap_or(RecordStatus::Active) != RecordStatus::Active {
            continue;
        }
        let key = (
            rec.meta.vault_id,
            crate::store::minds::mind_hash(&rec.meta.mind),
            rec.audience_hash(),
        );
        buckets.entry(key).or_default().push(rec);
    }

    let mut synthesized = Vec::new();
    for ((vault_id, _mind_h, audience_hash), group) in buckets {
        if group.len() < 2 {
            continue;
        }
        let first = group[0];
        let mut derived_from = Vec::with_capacity(group.len());
        let mut joined_integrity = IntegrityTier::T0Operator;
        let mut joined_class = DataClassification::Public;
        let mut joined_tags = BTreeSet::new();
        let mut snippets = Vec::with_capacity(group.len());

        for ep in &group {
            derived_from.push(ep.meta.id);
            joined_integrity = joined_integrity.min(ep.meta.integrity_tier);
            joined_class = joined_class.max(ep.meta.classification);
            joined_tags.extend(ep.meta.sensitive_tags.iter().copied());
            snippets.push(fade_to_gist(&ep.content));
        }

        let summary = format!(
            "Consolidated pattern ({} episodes, audience {}): {}",
            group.len(),
            &audience_hash[..8],
            snippets.join(" | ")
        );
        let id_key = format!(
            "dream:{vault_id}:{audience_hash}:{}",
            derived_from
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(",")
        );
        let id = MemoryId::from_uuid(Uuid::new_v5(&Uuid::NAMESPACE_OID, id_key.as_bytes()));

        synthesized.push(StoredMemory {
            meta: MemoryFrontMatter {
                id,
                vault_id,
                kind: MemoryKind::Belief,
                mind: first.meta.mind.clone(),
                source_type: "dream".to_owned(),
                source_trust: format!("{joined_integrity:?}").to_ascii_lowercase(),
                written_by: "engram:dream".to_owned(),
                pinned: false,
                superseded_by: None,
                supersedes: None,
                change_note: None,
                valid_to: None,
                use_count: 0,
                last_used_day: None,
                recorded_active_day: 0,
                last_used_active_day: 0,
                successes: 0,
                failures: 0,
                salience: 0.6,
                stability_days: initial_stability(0.6),
                outcome_salience_set: false,
                gist: Some(fade_to_gist(&summary)),
                recorded_at: now_timestamp(),
                revision: 1,
                status: Some(RecordStatus::Active),
                audience: first
                    .meta
                    .audience
                    .clone()
                    .or(Some(RecordAudience::VaultDefault)),
                classification: joined_class,
                integrity_tier: joined_integrity,
                sensitive_tags: joined_tags,
                channel_id: None,
                subject_ids: Vec::new(),
                cues: MemoryCues::default(),
                outcome_signals: Vec::new(),
                triggers: Vec::new(),
                source_refs: Vec::new(),
                derived_from,
                declassified_by: None,
                payload: BTreeMap::new(),
            },
            content: summary,
        });
    }
    synthesized
}
