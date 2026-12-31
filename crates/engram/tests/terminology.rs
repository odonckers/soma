//! Conformance tests for Shared Terminology & Context-Aware Glossaries (`SOMA-SPEC-TERMINOLOGY`, ADR-0011).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signer, SigningKey};
use engram::authz::{EffectiveScope, TerminologyWriteDecision, evaluate_terminology_write_gate};
use engram::config::{EngramConfig, EngramMode, sha256_hex};
use engram::index::{
    INDEX_MAGIC, INDEX_SCHEMA_VERSION, IndexManager, VaultIndex, find_phrase_match,
};
use engram::priming_engine::run_prime;
use engram::server::serve;
use engram::store::terminology::{
    TerminologyStore, UpsertTermInput, mounted_term_id, norm_term_key,
};
use synapse::engram::priming::{PrimeBudget, PrimeEvent, PrimeEventKind, PrimeRequest};
use synapse::engram::{
    ApprovalAttestation, DataClassification, EngramClientFrame, EngramRequest, EngramServerFrame,
    IntegrityTier, RecordAudience, SensitiveTag, TaintLabel, TermMatchKind, TermStatus, VaultId,
    VaultPerm, terminology_upsert_payload_sha256,
};
use synapse::envelopes::RequestEnvelope;
use synapse::error::ErrorCode;
use synapse::framing::{FrameDecoder, MAX_FRAME_BYTES, MAX_HELLO_BYTES, encode_frame};
use synapse::handshake::{Capability, ClientHello, ClientInfo, ServiceKind, WIRE_MAJOR};
use synapse::ids::{DaemonName, HostId, PersonId, RequestId, Timestamp, WorkspaceId};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::watch;
use uuid::Uuid;

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn temp_dir(label: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("soma-term-{label}-{nanos}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn make_scope(
    principal_id: &str,
    is_direct_person: bool,
    viewers: &[&str],
    grants: Vec<(VaultId, Vec<VaultPerm>)>,
    max_classification: DataClassification,
    workspace_id: Option<WorkspaceId>,
) -> EffectiveScope {
    let vault_perms: BTreeMap<VaultId, BTreeSet<VaultPerm>> = grants
        .into_iter()
        .map(|(vid, perms)| (vid, perms.into_iter().collect()))
        .collect();
    EffectiveScope {
        principal_id: principal_id.to_owned(),
        is_direct_person,
        is_local_owner: false,
        channel_viewers: viewers.iter().map(|s| (*s).to_owned()).collect(),
        workspace_id,
        vault_perms,
        max_classification,
        taint: TaintLabel::default(),
        approval: None,
        issuer_host_id: None,
    }
}

fn make_4_vault_config(
    data_dir: &Path,
    ws_id: WorkspaceId,
    ws_vault: VaultId,
    org_vault: VaultId,
    family_vault: VaultId,
    personal_vault: VaultId,
    mode: EngramMode,
) -> EngramConfig {
    let mode_str = match mode {
        EngramMode::Personal => "personal",
        EngramMode::Standard => "standard",
        EngramMode::Organization => "organization",
    };
    let toml = format!(
        r#"
schema_version = 1
mode = "{mode_str}"

[server]
id = "{}"
name = "term-test"
state_dir = "{}"
data_dir = "{}"

[vaults.ws-payments]
id = "{ws_vault}"
kind = "workspace_docs"
workspace_id = "{ws_id}"
glossary_tier = "workspace"
max_classification = "internal"

[vaults.org-acme]
id = "{org_vault}"
kind = "shared_mind"
glossary_tier = "circle_org"
max_classification = "confidential"

[vaults.family-home]
id = "{family_vault}"
kind = "shared_mind"
glossary_tier = "family"
max_classification = "internal"

[vaults.personal-dana]
id = "{personal_vault}"
kind = "shared_mind"
glossary_tier = "personal"
max_classification = "internal"
"#,
        Uuid::new_v4(),
        data_dir.display(),
        data_dir.display(),
    );
    EngramConfig::parse_toml(&toml).unwrap()
}

fn no_sources(_: VaultId, _: synapse::ids::MemoryId) -> Option<engram::authz::RecordAuthMeta> {
    None
}

#[test]
#[allow(clippy::too_many_lines)]
fn multi_scope_precedence_matrix_and_zero_leak_obo() {
    let dir = temp_dir("matrix");
    let ws_id = WorkspaceId::new_v4();
    let ws_vault = VaultId::new_v4();
    let org_vault = VaultId::new_v4();
    let family_vault = VaultId::new_v4();
    let personal_vault = VaultId::new_v4();
    let cfg = make_4_vault_config(
        &dir,
        ws_id,
        ws_vault,
        org_vault,
        family_vault,
        personal_vault,
        EngramMode::Organization,
    );
    let store = TerminologyStore::new(dir.clone());

    let seed = |vault_id, term, def, class| {
        store
            .upsert_term(
                &cfg,
                UpsertTermInput {
                    vault_id,
                    term_id: None,
                    base_revision: None,
                    term,
                    aliases: None,
                    definition: def,
                    markdown_body: None,
                    examples: None,
                    see_also: None,
                    case_sensitive: None,
                    acronym: None,
                    classification: Some(class),
                    audience: None,
                    status: TermStatus::Active,
                    integrity_tier: IntegrityTier::T1VerifiedHuman,
                    written_by: "person:dana",
                    declassified_by: None,
                },
            )
            .unwrap()
            .0
    };

    seed(
        ws_vault,
        "group",
        "Working squad for checkout",
        DataClassification::Internal,
    );
    seed(
        org_vault,
        "group",
        "IAM RBAC security group",
        DataClassification::Confidential,
    );
    let orion = seed(
        org_vault,
        "Project Orion",
        "Internal ledger rewrite",
        DataClassification::Confidential,
    );
    seed(
        family_vault,
        "group",
        "Household meal/chore group",
        DataClassification::Internal,
    );
    seed(
        personal_vault,
        "group",
        "Book club reading group",
        DataClassification::Internal,
    );

    // Work 1:1 (dana, ws-payments)
    let work_scope = make_scope(
        "person:dana",
        true,
        &["person:dana"],
        vec![
            (ws_vault, vec![VaultPerm::Read]),
            (org_vault, vec![VaultPerm::Read]),
            (personal_vault, vec![VaultPerm::Read]),
        ],
        DataClassification::Confidential,
        Some(ws_id),
    );
    let g = store
        .resolve_effective_term(&cfg, &work_scope, "group", Some(ws_id), true, &no_sources)
        .unwrap();
    assert_eq!(g.effective.vault_id, ws_vault);
    assert_eq!(g.shadowed.len(), 2);
    assert_eq!(g.shadowed[0].provenance.vault_slug, "org-acme");
    assert_eq!(g.shadowed[1].provenance.vault_slug, "personal-dana");

    let o = store
        .resolve_effective_term(
            &cfg,
            &work_scope,
            "Project Orion",
            Some(ws_id),
            true,
            &no_sources,
        )
        .unwrap();
    assert_eq!(o.effective.vault_id, org_vault);

    // Family group chat (dana, sam)
    let family_scope = make_scope(
        "person:dana",
        true,
        &["person:dana", "person:sam"],
        vec![
            (family_vault, vec![VaultPerm::Read]),
            (personal_vault, vec![VaultPerm::Read]),
        ],
        DataClassification::Confidential,
        None,
    );
    let gf = store
        .resolve_effective_term(&cfg, &family_scope, "group", None, true, &no_sources)
        .unwrap();
    assert_eq!(gf.effective.vault_id, family_vault);
    assert_eq!(gf.shadowed.len(), 1);
    assert_eq!(gf.shadowed[0].provenance.vault_slug, "personal-dana");
    assert_eq!(
        store
            .resolve_effective_term(
                &cfg,
                &family_scope,
                "Project Orion",
                None,
                true,
                &no_sources
            )
            .unwrap_err()
            .code,
        ErrorCode::NotFound
    );
    assert_eq!(
        store
            .lookup_exact(&cfg, &family_scope, org_vault, orion.record.id, &no_sources)
            .unwrap_err()
            .code,
        ErrorCode::NotFound
    );

    // External contractor (ws-payments, max_classification = internal)
    let contractor_scope = make_scope(
        "person:contractor",
        true,
        &["person:contractor"],
        vec![
            (ws_vault, vec![VaultPerm::Read]),
            (org_vault, vec![VaultPerm::Read]),
        ],
        DataClassification::Internal,
        Some(ws_id),
    );
    let gc = store
        .resolve_effective_term(
            &cfg,
            &contractor_scope,
            "group",
            Some(ws_id),
            true,
            &no_sources,
        )
        .unwrap();
    assert_eq!(gc.effective.vault_id, ws_vault);
    assert_eq!(gc.shadowed, []);
    assert_eq!(
        store
            .resolve_effective_term(
                &cfg,
                &contractor_scope,
                "Project Orion",
                Some(ws_id),
                true,
                &no_sources
            )
            .unwrap_err()
            .code,
        ErrorCode::NotFound
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
#[allow(clippy::too_many_lines)]
fn priority_tiebreak_candidate_review_and_round_trip_edit() {
    let dir = temp_dir("priority-rt");
    let squad_v = VaultId::new_v4();
    let org_v = VaultId::new_v4();
    let cfg = EngramConfig::parse_toml(&format!(
        r#"
schema_version = 1
mode = "organization"

[server]
id = "{}"
name = "term-prio"
state_dir = "{}"
data_dir = "{}"

[vaults.squad]
id = "{squad_v}"
kind = "shared_mind"
glossary_tier = "circle_org"
glossary_priority = 200

[vaults.org]
id = "{org_v}"
kind = "shared_mind"
glossary_tier = "circle_org"
glossary_priority = 100
max_classification = "confidential"
"#,
        Uuid::new_v4(),
        dir.display(),
        dir.display()
    ))
    .unwrap();
    let store = TerminologyStore::new(dir.clone());

    let org_p0 = store
        .upsert_term(
            &cfg,
            UpsertTermInput {
                vault_id: org_v,
                term_id: None,
                base_revision: None,
                term: "P0",
                aliases: Some(&["Sev-0".to_owned(), "Priority Zero".to_owned()]),
                definition: "Original org P0",
                markdown_body: Some("Extended org runbook"),
                examples: Some(&["Page oncall".to_owned()]),
                see_also: Some(&["sev-1".to_owned()]),
                case_sensitive: Some(false),
                acronym: Some(true),
                classification: Some(DataClassification::Confidential),
                audience: Some(&RecordAudience::Principals {
                    ids: BTreeSet::from(["person:dana".to_owned()]),
                }),
                status: TermStatus::Active,
                integrity_tier: IntegrityTier::T1VerifiedHuman,
                written_by: "person:dana",
                declassified_by: None,
            },
        )
        .unwrap()
        .0;

    store
        .upsert_term(
            &cfg,
            UpsertTermInput {
                vault_id: squad_v,
                term_id: None,
                base_revision: None,
                term: "SevZero",
                aliases: Some(&["P0".to_owned()]),
                definition: "Squad higher-priority alias",
                markdown_body: None,
                examples: None,
                see_also: None,
                case_sensitive: None,
                acronym: None,
                classification: Some(DataClassification::Internal),
                audience: None,
                status: TermStatus::Active,
                integrity_tier: IntegrityTier::T1VerifiedHuman,
                written_by: "person:dana",
                declassified_by: None,
            },
        )
        .unwrap();

    // Candidate entry quarantined on org vault.
    let cand = store
        .upsert_term(
            &cfg,
            UpsertTermInput {
                vault_id: org_v,
                term_id: None,
                base_revision: None,
                term: "ShadowTerm",
                aliases: None,
                definition: "Untrusted candidate definition",
                markdown_body: Some("Candidate notes"),
                examples: Some(&["Ex 1".to_owned()]),
                see_also: None,
                case_sensitive: Some(false),
                acronym: Some(false),
                classification: Some(DataClassification::Internal),
                audience: None,
                status: TermStatus::Candidate,
                integrity_tier: IntegrityTier::T4UntrustedExternal,
                written_by: "bot:helper",
                declassified_by: None,
            },
        )
        .unwrap()
        .0;

    let reviewer_scope = make_scope(
        "person:dana",
        true,
        &["person:dana"],
        vec![
            (squad_v, vec![VaultPerm::Read]),
            (org_v, vec![VaultPerm::Read, VaultPerm::Write]),
        ],
        DataClassification::Confidential,
        None,
    );
    let reader_scope = make_scope(
        "person:dana",
        true,
        &["person:dana"],
        vec![(org_v, vec![VaultPerm::Read])],
        DataClassification::Confidential,
        None,
    );
    let bot_scope = make_scope(
        "bot:helper",
        false,
        &["person:dana"],
        vec![(org_v, vec![VaultPerm::Read, VaultPerm::Write])],
        DataClassification::Confidential,
        None,
    );

    // Intra-tier priority: squad (200) beats org (100) even when matched on alias.
    let res = store
        .resolve_effective_term(&cfg, &reviewer_scope, "P0", None, true, &no_sources)
        .unwrap();
    assert_eq!(res.effective.vault_id, squad_v);
    assert_eq!(
        res.effective.provenance.unwrap().matched_on,
        TermMatchKind::Alias
    );
    assert_eq!(res.shadowed.len(), 1);
    assert_eq!(res.shadowed[0].id, org_p0.record.id);

    // Candidate hidden from lookup_term (exact and by-term), read-only human, and bots.
    assert_eq!(
        store
            .lookup_exact(&cfg, &reviewer_scope, org_v, cand.record.id, &no_sources)
            .unwrap_err()
            .code,
        ErrorCode::NotFound
    );
    let (ro_items, _, _) = store.list_terminology(
        &cfg,
        &reader_scope,
        None,
        None,
        None,
        None,
        true,
        None,
        50,
        &no_sources,
    );
    assert!(ro_items.iter().all(|i| i.id != cand.record.id));
    let (bot_items, _, _) = store.list_terminology(
        &cfg,
        &bot_scope,
        None,
        None,
        None,
        None,
        true,
        None,
        50,
        &no_sources,
    );
    assert!(bot_items.iter().all(|i| i.id != cand.record.id));

    // Authorized human reviewer sees full editable candidate fields.
    let (rev_items, _, _) = store.list_terminology(
        &cfg,
        &reviewer_scope,
        Some(org_v),
        None,
        None,
        None,
        true,
        None,
        50,
        &no_sources,
    );
    let found_cand = rev_items.iter().find(|i| i.id == cand.record.id).unwrap();
    assert_eq!(found_cand.status, TermStatus::Candidate);
    assert_eq!(found_cand.markdown_body.as_deref(), Some("Candidate notes"));
    assert_eq!(
        found_cand.examples.as_deref(),
        Some(&["Ex 1".to_owned()][..])
    );
    assert_eq!(found_cand.revision, Some(1));

    // Round-trip edit: reopen shadowed org P0 by exact (vault_id, term_id), update ONLY definition.
    let opened = store
        .lookup_exact(&cfg, &reviewer_scope, org_v, org_p0.record.id, &no_sources)
        .unwrap();
    let updated = store
        .upsert_term(
            &cfg,
            UpsertTermInput {
                vault_id: org_v,
                term_id: Some(opened.id),
                base_revision: Some(opened.revision),
                term: &opened.term,
                aliases: None,
                definition: "Updated org P0",
                markdown_body: None,
                examples: None,
                see_also: None,
                case_sensitive: None,
                acronym: None,
                classification: None,
                audience: None,
                status: TermStatus::Active,
                integrity_tier: IntegrityTier::T1VerifiedHuman,
                written_by: "person:dana",
                declassified_by: None,
            },
        )
        .unwrap()
        .0;
    assert_eq!(updated.record.revision, 2);
    assert_eq!(updated.record.definition, "Updated org P0");
    assert_eq!(updated.record.aliases, vec!["Sev-0", "Priority Zero"]);
    assert_eq!(
        updated.record.markdown_body.as_deref(),
        Some("Extended org runbook")
    );
    assert_eq!(updated.record.examples, vec!["Page oncall"]);
    assert_eq!(updated.record.see_also, vec!["sev-1"]);
    assert!(!updated.record.case_sensitive);
    assert!(updated.record.acronym);
    assert_eq!(
        updated.record.classification,
        DataClassification::Confidential
    );
    assert_eq!(
        updated.record.audience,
        RecordAudience::Principals {
            ids: BTreeSet::from(["person:dana".to_owned()])
        }
    );

    // Stale base_revision rejected.
    let conflict = store.upsert_term(
        &cfg,
        UpsertTermInput {
            vault_id: org_v,
            term_id: Some(opened.id),
            base_revision: Some(1),
            term: "P0",
            aliases: None,
            definition: "Stale edit",
            markdown_body: None,
            examples: None,
            see_also: None,
            case_sensitive: None,
            acronym: None,
            classification: None,
            audience: None,
            status: TermStatus::Active,
            integrity_tier: IntegrityTier::T1VerifiedHuman,
            written_by: "person:dana",
            declassified_by: None,
        },
    );
    assert_eq!(conflict.unwrap_err().code, ErrorCode::RevisionConflict);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
#[allow(clippy::too_many_lines)]
fn engridx_v2_rebuild_word_boundaries_stopword_rule_and_prime() {
    let dir = temp_dir("prime-idx");
    let v_id = VaultId::new_v4();
    let cfg = EngramConfig::parse_toml(&format!(
        r#"
schema_version = 1
mode = "personal"

[server]
id = "{}"
name = "term-prime"
state_dir = "{}"
data_dir = "{}"

[vaults.personal]
id = "{v_id}"
kind = "shared_mind"
glossary_tier = "personal"
"#,
        Uuid::new_v4(),
        dir.display(),
        dir.display()
    ))
    .unwrap();
    let store = TerminologyStore::new(dir.clone());
    store
        .upsert_term(
            &cfg,
            UpsertTermInput {
                vault_id: v_id,
                term_id: None,
                base_revision: None,
                term: "P0",
                aliases: Some(&["Sev-0".to_owned(), "Priority Zero".to_owned()]),
                definition: "Critical outage <check & fix>",
                markdown_body: None,
                examples: None,
                see_also: None,
                case_sensitive: Some(false),
                acronym: Some(true),
                classification: Some(DataClassification::Internal),
                audience: None,
                status: TermStatus::Active,
                integrity_tier: IntegrityTier::T1VerifiedHuman,
                written_by: "person:dana",
                declassified_by: None,
            },
        )
        .unwrap();
    store
        .upsert_term(
            &cfg,
            UpsertTermInput {
                vault_id: v_id,
                term_id: None,
                base_revision: None,
                term: "IT",
                aliases: None,
                definition: "Information Technology desk",
                markdown_body: None,
                examples: None,
                see_also: None,
                case_sensitive: Some(false),
                acronym: Some(true),
                classification: Some(DataClassification::Internal),
                audience: None,
                status: TermStatus::Active,
                integrity_tier: IntegrityTier::T1VerifiedHuman,
                written_by: "person:dana",
                declassified_by: None,
            },
        )
        .unwrap();

    // Write a stale v1 .idx file and confirm transparent rebuild to v2.
    let idx_dir = dir.join("cache").join("index");
    fs::create_dir_all(&idx_dir).unwrap();
    let stale_payload = VaultIndex {
        schema_version: 1,
        vault_id: Some(v_id),
        dir_fingerprint: "stale".to_owned(),
        ..Default::default()
    };
    let mut stale_bytes = Vec::new();
    stale_bytes.extend_from_slice(INDEX_MAGIC);
    stale_bytes.extend_from_slice(
        serde_json::to_vec(&serde_json::json!({
            "sha256": sha256_hex(&serde_json::to_vec(&stale_payload).unwrap()),
            "payload": stale_payload,
        }))
        .unwrap()
        .as_slice(),
    );
    fs::write(idx_dir.join(format!("{v_id}.idx")), stale_bytes).unwrap();

    let bot_scope = make_scope(
        "bot:helper",
        false,
        &["person:dana"],
        vec![(v_id, vec![VaultPerm::Read, VaultPerm::Prime])],
        DataClassification::Internal,
        None,
    );
    let mut idx_mgr = IndexManager::default();
    let req = PrimeRequest {
        channel_id: None,
        event: PrimeEvent {
            kind: PrimeEventKind::Message,
            text: "Please handle P00 and priority. Zero and fix it, then ask IT about P0."
                .to_owned(),
            subject_ids: vec![],
        },
        budget: PrimeBudget::default(),
        standing_hash: None,
    };
    let ans = run_prime(&cfg, &dir, &bot_scope, &req, &[], &no_sources, &mut idx_mgr).unwrap();
    assert_eq!(ans.terminology.items.len(), 2);
    assert!(
        ans.terminology
            .text
            .contains("Critical outage &lt;check &amp; fix&gt;")
    );
    assert!(ans.terminology.text.contains("Information Technology desk"));

    // Confirm index rebuilt at schema_version 2.
    let terms = store.load_vault_terms(&cfg, "personal", cfg.vaults.get("personal").unwrap());
    let rebuilt = idx_mgr.ensure_vault_index_with_terms(&dir, v_id, &[], &terms, None);
    assert_eq!(rebuilt.schema_version, INDEX_SCHEMA_VERSION);
    let it_phrase = rebuilt
        .terminology_phrases
        .iter()
        .find(|p| p.normalized_key == "it")
        .unwrap();
    assert!(it_phrase.is_short_stopword);
    assert!(find_phrase_match("fix it now", it_phrase).is_none());
    assert!(find_phrase_match("ask IT now", it_phrase).is_some());

    // Explicit lookup_term("it") still resolves despite stopword passive rule.
    let explicit = store
        .resolve_effective_term(&cfg, &bot_scope, "it", None, false, &no_sources)
        .unwrap();
    assert_eq!(explicit.effective.term, "IT");

    // Repeated whitespace, Unicode casing (expanding İ, Greek final sigma Σ->ς),
    // exact byte offsets across punctuation, and source word-boundary enforcement.
    for (surface, event, expected) in [
        ("New  York", "New  York", Some(0)),
        ("New  York", "New York", Some(0)),
        ("İstanbul", "İstanbul", Some(0)),
        ("ΚΌΣΜΟΣ", "κόσμος", Some(0)),
        ("Beta", "Alpha/Beta", Some(6)),
        ("Beta", "İstanbul/Beta", Some(10)),
        ("İ", "İstanbul", None),
        ("Stanbul", "İstanbul", None),
        ("i", "İstanbul", None),
        ("i", "i\u{0307}stanbul", None),
        ("Stanbul", "i\u{0307}stanbul", None),
        ("İstanbul", "i\u{0307}stanbul", Some(0)),
        ("ΚΌΣΜΟΣ:Α", "κόσμοσ:α", Some(0)),
        ("東京Σ", "東京σ", Some(0)),
        ("Beta", "Ａ/Beta", Some(4)),
        ("Café", "Cafe\u{0301}", Some(0)),
        ("A\u{030a}land", "Åland", Some(0)),
        ("가", "\u{1100}\u{1161}", Some(0)),
        ("ガ", "\u{FF76}\u{FF9E}", Some(0)),
        ("शक्ति", "शक्ति", Some(0)),
        ("शक", "शक्ति", None),
        ("ति", "शक्ति", None),
        ("Beta", "\u{1100}\u{1161}/Beta", Some(7)),
        ("Beta", "\u{FF76}\u{FF9E}/Beta", Some(7)),
        ("CO2", "CO\u{2082}", Some(0)),
        ("CO", "CO\u{2082}", None),
        ("kg", "10\u{338F}", None),
        ("H\u{2082}O", "H2O", Some(0)),
        ("m2", "m\u{00B2}", Some(0)),
        ("P0", "P\u{24EA}", Some(0)),
    ] {
        let p = engram::index::IndexedTermPhrase {
            term_id: synapse::ids::TermId::new_v4(),
            surface: surface.to_owned(),
            normalized_key: norm_term_key(surface, false).unwrap(),
            match_kind: synapse::engram::TermMatchKind::Term,
            case_sensitive: false,
            is_short_stopword: false,
            token_count: surface.split_whitespace().count(),
        };
        assert_eq!(
            find_phrase_match(event, &p),
            expected,
            "phrase {surface:?} against event {event:?}"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
#[allow(clippy::too_many_lines)]
fn write_gate_mounted_minimal_and_hard_refusals() {
    let dir = temp_dir("gate");
    let mount_dir = dir.join("mount");
    fs::create_dir_all(&mount_dir).unwrap();
    let mount_v = VaultId::new_v4();
    let managed_v = VaultId::new_v4();
    let issuer_host = HostId::new_v4();
    let signing_key = SigningKey::from_bytes(&[7u8; 32]);
    let pubkey_hex = hex_encode(signing_key.verifying_key().as_bytes());
    let pubkey_sha256 = sha256_hex(signing_key.verifying_key().as_bytes());

    let cfg = EngramConfig::parse_toml(&format!(
        r#"
schema_version = 1
mode = "personal"

[server]
id = "{}"
name = "term-gate"
state_dir = "{}"
data_dir = "{}"

[trust.issuers.local]
host_id = "{issuer_host}"
ed25519_pubkey_sha256 = "{pubkey_sha256}"

[vaults.mounted]
id = "{mount_v}"
kind = "mounted_dir"
path = "{}"
glossary_tier = "personal"

[vaults.managed]
id = "{managed_v}"
kind = "shared_mind"
glossary_tier = "family"
"#,
        Uuid::new_v4(),
        dir.display(),
        dir.display(),
        mount_dir.display()
    ))
    .unwrap();

    // Minimal hand-authored mounted terminology file (deterministic UUIDv5) + typo rejection.
    fs::write(
        mount_dir.join("sla.md"),
        "+++\nkind = \"terminology\"\nterm = \"SLA\"\ndefinition = \"Service Level Agreement\"\n+++\n",
    )
    .unwrap();
    fs::write(
        mount_dir.join("bad.md"),
        "+++\nkind = \"terminology\"\nterm = \"Bad\"\ndefinition = \"Typo\"\nclasification = \"internal\"\n+++\n",
    )
    .unwrap();
    let store = TerminologyStore::new(dir.clone());
    let loaded = store.load_vault_terms(&cfg, "mounted", cfg.vaults.get("mounted").unwrap());
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].record.id, mounted_term_id(mount_v, "sla.md"));
    assert!(loaded[0].record.acronym);

    // norm_term_key rejects control chars.
    assert!(norm_term_key("bad\0key", false).is_err());

    // T4 bot write: denied on mounted_dir, quarantined on managed create, denied on existing active update.
    let mut t4_scope = make_scope(
        "bot:worker",
        false,
        &["person:dana"],
        vec![
            (mount_v, vec![VaultPerm::Read, VaultPerm::Write]),
            (managed_v, vec![VaultPerm::Read, VaultPerm::Write]),
        ],
        DataClassification::Internal,
        None,
    );
    t4_scope.taint.integrity_tier = IntegrityTier::T4UntrustedExternal;
    let payload_sha = terminology_upsert_payload_sha256(
        managed_v,
        None,
        None,
        "NewTerm",
        None,
        "Untrusted def",
        None,
        None,
        None,
        None,
        None,
        None,
        None,
    );
    assert!(matches!(
        evaluate_terminology_write_gate(
            &cfg,
            &t4_scope,
            mount_v,
            false,
            None,
            None,
            &["NewTerm", "Untrusted def"],
            &RecordAudience::VaultDefault,
            &payload_sha
        ),
        TerminologyWriteDecision::Deny {
            code: ErrorCode::Forbidden,
            ..
        }
    ));
    assert!(matches!(
        evaluate_terminology_write_gate(
            &cfg,
            &t4_scope,
            managed_v,
            false,
            None,
            None,
            &["NewTerm", "Untrusted def"],
            &RecordAudience::VaultDefault,
            &payload_sha
        ),
        TerminologyWriteDecision::QuarantineCandidate
    ));
    assert!(matches!(
        evaluate_terminology_write_gate(
            &cfg,
            &t4_scope,
            managed_v,
            true,
            Some(TermStatus::Active),
            Some(IntegrityTier::T1VerifiedHuman),
            &["NewTerm", "Overwrite"],
            &RecordAudience::VaultDefault,
            &payload_sha
        ),
        TerminologyWriteDecision::Deny {
            code: ErrorCode::Forbidden,
            ..
        }
    ));

    // Secret scanner hard refusal & PeerTainted bot refusal.
    let mut clean_scope = t4_scope.clone();
    clean_scope.taint.integrity_tier = IntegrityTier::T2Agent;
    assert!(matches!(
        evaluate_terminology_write_gate(
            &cfg,
            &clean_scope,
            managed_v,
            false,
            None,
            None,
            &["Token", "sk-abcdefghijklmnopqrstuvwxyz1234567890"],
            &RecordAudience::VaultDefault,
            &payload_sha
        ),
        TerminologyWriteDecision::Deny {
            code: ErrorCode::Forbidden,
            ..
        }
    ));
    clean_scope
        .taint
        .sensitive_tags
        .insert(SensitiveTag::PeerTainted);
    assert!(matches!(
        evaluate_terminology_write_gate(
            &cfg,
            &clean_scope,
            managed_v,
            false,
            None,
            None,
            &["Term", "Normal def"],
            &RecordAudience::VaultDefault,
            &payload_sha
        ),
        TerminologyWriteDecision::Deny {
            code: ErrorCode::Forbidden,
            ..
        }
    ));

    // Valid payload-bound ApprovalAttestation promotes T4 write to Active.
    let mut att = ApprovalAttestation {
        approval_id: Uuid::new_v4(),
        approver_principal_id: format!("person:{}", PersonId::new_v4()),
        gate: "terminology_upsert".to_owned(),
        payload_sha256: payload_sha.clone(),
        approved_at: Timestamp::parse("2026-12-30T16:00:00Z").unwrap(),
        reason: Some("reviewed".to_owned()),
        issuer_host_id: issuer_host,
        issuer_pubkey: pubkey_hex,
        ed25519_sig: String::new(),
    };
    let sig = signing_key.sign(&att.canonical_signing_bytes());
    att.ed25519_sig = hex_encode(&sig.to_bytes());
    t4_scope.approval = Some(att);
    assert!(matches!(
        evaluate_terminology_write_gate(
            &cfg,
            &t4_scope,
            managed_v,
            false,
            None,
            None,
            &["NewTerm", "Untrusted def"],
            &RecordAudience::VaultDefault,
            &payload_sha
        ),
        TerminologyWriteDecision::Allow {
            status: TermStatus::Active,
            declassified_by: Some(_),
        }
    ));

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn server_enforces_capability_gate_and_scoped_request_only() {
    let dir = temp_dir("server-gate");
    let sock = dir.join("engram.sock");
    let v_id = VaultId::new_v4();
    let cfg = EngramConfig::parse_toml(&format!(
        r#"
schema_version = 1
mode = "personal"

[server]
id = "{}"
name = "{}"
state_dir = "{}"
data_dir = "{}"
listen_unix = "{}"

[vaults.personal]
id = "{v_id}"
kind = "shared_mind"
glossary_tier = "personal"
"#,
        Uuid::new_v4(),
        DaemonName::parse("term-srv").unwrap(),
        dir.display(),
        dir.display(),
        sock.display(),
    ))
    .unwrap();

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let srv_cfg = cfg.clone();
    let srv_dir = dir.clone();
    let handle = tokio::spawn(async move { serve(srv_cfg, srv_dir, shutdown_rx).await });

    // Wait for socket.
    for _ in 0..50 {
        if sock.exists() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    // 1. Without Capability::EngramTerminology -> UnsupportedCapability.
    let mut s1 = UnixStream::connect(&sock).await.unwrap();
    let hello1 = EngramClientFrame::Hello(ClientHello {
        wire_version: WIRE_MAJOR,
        protocol_version: synapse::PROTOCOL_VERSION.to_owned(),
        service: ServiceKind::Engramd,
        client: ClientInfo {
            name: "test".to_owned(),
            version: "0.1.0".to_owned(),
        },
        requested_capabilities: BTreeSet::from([Capability::EngramMemories]),
        auth: None,
    });
    s1.write_all(&encode_frame(&hello1, MAX_HELLO_BYTES).unwrap())
        .await
        .unwrap();
    let mut dec1 = FrameDecoder::new(MAX_FRAME_BYTES);
    let mut buf = vec![0u8; 4096];
    let n = s1.read(&mut buf).await.unwrap();
    dec1.push(&buf[..n]).unwrap();
    let _sh: EngramServerFrame = dec1.try_next().unwrap().unwrap();
    let req = EngramClientFrame::Request(RequestEnvelope {
        id: RequestId(1),
        body: EngramRequest::ListTerminology {
            vault_id: None,
            tier: None,
            workspace_id: None,
            query: None,
            include_candidates: false,
            cursor: None,
            limit: 10,
        },
    });
    s1.write_all(&encode_frame(&req, MAX_FRAME_BYTES).unwrap())
        .await
        .unwrap();
    let n = s1.read(&mut buf).await.unwrap();
    dec1.push(&buf[..n]).unwrap();
    match dec1.try_next::<EngramServerFrame>().unwrap().unwrap() {
        EngramServerFrame::Error(err) => assert_eq!(err.code, ErrorCode::UnsupportedCapability),
        other => panic!("expected UnsupportedCapability, got {other:?}"),
    }

    // 2. With Capability::EngramTerminology but unscoped Request -> Forbidden even in personal mode.
    let mut s2 = UnixStream::connect(&sock).await.unwrap();
    let hello2 = EngramClientFrame::Hello(ClientHello {
        wire_version: WIRE_MAJOR,
        protocol_version: synapse::PROTOCOL_VERSION.to_owned(),
        service: ServiceKind::Engramd,
        client: ClientInfo {
            name: "test".to_owned(),
            version: "0.1.0".to_owned(),
        },
        requested_capabilities: BTreeSet::from([Capability::EngramTerminology]),
        auth: None,
    });
    s2.write_all(&encode_frame(&hello2, MAX_HELLO_BYTES).unwrap())
        .await
        .unwrap();
    let mut dec2 = FrameDecoder::new(MAX_FRAME_BYTES);
    let n = s2.read(&mut buf).await.unwrap();
    dec2.push(&buf[..n]).unwrap();
    let _sh: EngramServerFrame = dec2.try_next().unwrap().unwrap();
    let req2 = EngramClientFrame::Request(RequestEnvelope {
        id: RequestId(2),
        body: EngramRequest::LookupTerm {
            term: Some("P0".to_owned()),
            workspace_id: None,
            vault_id: None,
            term_id: None,
            include_shadowed: false,
        },
    });
    s2.write_all(&encode_frame(&req2, MAX_FRAME_BYTES).unwrap())
        .await
        .unwrap();
    let n = s2.read(&mut buf).await.unwrap();
    dec2.push(&buf[..n]).unwrap();
    match dec2.try_next::<EngramServerFrame>().unwrap().unwrap() {
        EngramServerFrame::Error(err) => assert_eq!(err.code, ErrorCode::Forbidden),
        other => panic!("expected Forbidden for unscoped Request, got {other:?}"),
    }

    let _ = shutdown_tx.send(true);
    let _ = handle.await;
    let _ = fs::remove_dir_all(&dir);
}

#[test]
#[allow(clippy::too_many_lines)]
fn vex_regressions_rollback_broadcast_nfkc_acronym_and_backup() {
    use engram::server::EngramCore;
    use synapse::engram::EngramResponse;
    use synapse::ids::CommandId;

    let root = temp_dir("vex-reg");
    let state = root.join("state");
    let data = root.join("data");
    let cache = root.join("cache");
    let mount = root.join("mount");
    fs::create_dir_all(&mount).unwrap();
    let managed = VaultId::new_v4();
    let mounted = VaultId::new_v4();
    let cfg = EngramConfig::parse_toml(&format!(
        r#"
schema_version = 1
mode = "personal"
[server]
id = "{}"
name = "vex-reg"
state_dir = "{}"
data_dir = "{}"
cache_dir = "{}"
[vaults.managed]
id = "{managed}"
kind = "shared_mind"
[vaults.mounted]
id = "{mounted}"
kind = "mounted_dir"
path = "{}"
"#,
        Uuid::new_v4(),
        state.display(),
        data.display(),
        cache.display(),
        mount.display()
    ))
    .unwrap();
    let mut core = EngramCore::open(cfg.clone(), state.clone()).unwrap();
    let perms = vec![VaultPerm::Read, VaultPerm::Prime, VaultPerm::Write];
    let mut scope = make_scope(
        "person:dana",
        true,
        &["person:dana"],
        vec![(managed, perms.clone()), (mounted, perms)],
        DataClassification::Internal,
        None,
    );
    let store = TerminologyStore::new(cfg.effective_data_dir());

    // Rollback when command_ledger.json write fails.
    fs::create_dir(state.join("command_ledger.json")).unwrap();
    let create_req = |vault_id: VaultId, term: &str| EngramRequest::UpsertTerm {
        command_id: CommandId::new_v7(),
        vault_id,
        term_id: None,
        base_revision: None,
        term: term.to_owned(),
        aliases: None,
        definition: "example".to_owned(),
        markdown_body: None,
        examples: None,
        see_also: None,
        case_sensitive: None,
        acronym: None,
        classification: None,
        audience: None,
    };
    assert_eq!(
        core.dispatch(&scope, create_req(managed, "SLA"))
            .unwrap_err()
            .0,
        ErrorCode::Internal
    );
    assert_eq!(
        store.load_vault_terms(&cfg, "managed", &cfg.vaults["managed"]),
        []
    );
    assert_eq!(core.event_log.checkpoint().0, 0);
    fs::remove_dir(state.join("command_ledger.json")).unwrap();

    // Normal create succeeds and publishes event.
    assert!(core.dispatch(&scope, create_req(managed, "SLA")).is_ok());
    let loaded = store.load_vault_terms(&cfg, "managed", &cfg.vaults["managed"]);
    assert_eq!(loaded.len(), 1);
    assert_eq!(core.event_log.checkpoint().0, 1);
    assert!(loaded[0].record.acronym);

    // Rename with acronym=None preserves acronym=true.
    let mut rename = create_req(managed, "Service Level Agreement");
    if let EngramRequest::UpsertTerm {
        term_id,
        base_revision,
        ..
    } = &mut rename
    {
        *term_id = Some(loaded[0].record.id);
        *base_revision = Some(1);
    }
    match core.dispatch(&scope, rename).unwrap() {
        EngramResponse::TermUpserted { record, .. } => assert!(record.acronym),
        other => panic!("unexpected response: {other:?}"),
    }

    // Mounted NFKC fullwidth priming, live beta.md invalidation, reindex preserves terms, cache_dir honored.
    core.dispatch(&scope, create_req(mounted, "Alpha")).unwrap();
    scope.is_direct_person = false;
    scope.principal_id = "bot:helper".to_owned();
    let prime_terms = |text: &str, ix: &mut IndexManager| {
        let req = PrimeRequest {
            channel_id: None,
            standing_hash: None,
            budget: PrimeBudget::default(),
            event: PrimeEvent {
                kind: PrimeEventKind::Message,
                text: text.to_owned(),
                subject_ids: vec![],
            },
        };
        run_prime(&cfg, &state, &scope, &req, &[], &no_sources, ix)
            .unwrap()
            .terminology
            .items
            .into_iter()
            .map(|t| t.term)
            .collect::<Vec<_>>()
    };
    assert_eq!(
        prime_terms("Ａｌｐｈａ", &mut core.index_mgr),
        vec!["Alpha"]
    );
    fs::write(
        mount.join("beta.md"),
        "+++\nkind = \"terminology\"\nterm = \"Beta\"\ndefinition = \"example\"\n+++\n",
    )
    .unwrap();
    assert_eq!(prime_terms("Beta", &mut core.index_mgr), vec!["Beta"]);
    core.reindex_all();
    assert_eq!(prime_terms("Alpha", &mut core.index_mgr), vec!["Alpha"]);
    assert!(cache.join("index").exists());
    assert!(!state.join("cache").join("index").exists());

    let _ = fs::remove_dir_all(&root);
}
