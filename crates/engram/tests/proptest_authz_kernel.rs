use std::collections::{BTreeMap, BTreeSet};

use engram::authz::{
    EffectiveScope, RecordAudience, RecordAuthMeta, RecordStatus, WritebackDecision, admit_record,
    evaluate_writeback_gate,
};
use engram::config::EngramConfig;
use proptest::prelude::*;
use synapse::engram::{
    DataClassification, IntegrityTier, SensitiveTag, TaintLabel, VaultId, VaultPerm,
};
use synapse::ids::{HostId, MemoryId};
use synapse::security_kernel::{admit_scoped_epoch, advance_epoch_floor};

fn sample_engram_config() -> (EngramConfig, VaultId) {
    let vault_id =
        VaultId::from_uuid(uuid::Uuid::parse_str("019412e0-0000-7000-8000-000000000001").unwrap());
    let toml_str = format!(
        r#"
schema_version = 1
mode = "standard"

[server]
id = "019412e0-0000-7000-8000-000000000010"
name = "prop-engram"
listen_unix = "run/engram.sock"
listen_tcp = []
state_dir = "state"

[vaults.shared]
id = "{vault_id}"
kind = "shared_mind"
path = "vaults/shared"
write_policy = "auto_within_audience"
"#
    );
    let cfg: EngramConfig = toml::from_str(&toml_str).expect("valid engram config");
    (cfg, vault_id)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn epoch_floor_and_scoped_admission_monotonic(
        cur in any::<u64>(),
        cand in any::<u64>(),
        assertion_gen in any::<u64>(),
        offline in any::<bool>(),
        fresh in any::<bool>(),
    ) {
        let floor = advance_epoch_floor(cur, cand);
        prop_assert!(floor >= cur);
        prop_assert!(floor >= cand);
        let admitted = admit_scoped_epoch(offline, fresh, assertion_gen, floor);
        if offline || !fresh || assertion_gen < floor {
            prop_assert!(!admitted);
        } else {
            prop_assert!(admitted);
        }
    }

    #[test]
    fn empty_non_owner_taint_audience_never_bypasses_widening_gate(
        viewer in prop::sample::select(vec!["person:alice", "person:bob"]),
    ) {
        let (cfg, vault_id) = sample_engram_config();
        let scope = EffectiveScope {
            principal_id: "bot:helper".to_owned(),
            is_direct_person: false,
            is_local_owner: false,
            channel_viewers: BTreeSet::from([viewer.to_owned()]),
            workspace_id: None,
            vault_perms: BTreeMap::from([(
                vault_id,
                BTreeSet::from([VaultPerm::Read, VaultPerm::Prime, VaultPerm::Write]),
            )]),
            max_classification: DataClassification::Internal,
            taint: TaintLabel {
                conf_audience: BTreeSet::new(),
                integrity_tier: IntegrityTier::T1VerifiedHuman,
                sensitive_tags: BTreeSet::new(),
            },
            approval: None,
            issuer_host_id: Some(HostId::new_v4()),
        };

        let decision = evaluate_writeback_gate(
            &cfg,
            &scope,
            vault_id,
            "episode",
            "00".repeat(32).as_str(),
            &BTreeSet::from([viewer.to_owned()]),
            &[],
            "clean non-secret memory",
        );
        prop_assert!(
            matches!(decision, WritebackDecision::QuarantineCandidate | WritebackDecision::Deny { .. }),
            "empty non-owner conf_audience must not auto-allow widened writeback: {decision:?}"
        );

        // Non-owner T2 bot with empty target_audience (VaultDefault fallback) must also be held.
        let default_scope = EffectiveScope {
            channel_viewers: BTreeSet::new(),
            taint: TaintLabel {
                conf_audience: BTreeSet::new(),
                integrity_tier: IntegrityTier::T2Agent,
                sensitive_tags: BTreeSet::new(),
            },
            ..scope
        };
        let default_decision = evaluate_writeback_gate(
            &cfg,
            &default_scope,
            vault_id,
            "episode",
            "00".repeat(32).as_str(),
            &BTreeSet::new(),
            &[],
            "clean non-secret memory",
        );
        prop_assert!(
            matches!(default_decision, WritebackDecision::Deny { .. }),
            "empty non-owner bot target_audience must not allow VaultDefault writeback: {default_decision:?}"
        );
    }

    #[test]
    fn admit_record_enforces_classification_and_audience_subset(
        rec_class_idx in 0u8..4u8,
        max_class_idx in 0u8..4u8,
        viewer_allowed in any::<bool>(),
    ) {
        let to_class = |i: u8| match i {
            0 => DataClassification::Public,
            1 => DataClassification::Internal,
            2 => DataClassification::Confidential,
            _ => DataClassification::Restricted,
        };
        let vault_id = VaultId::new_v4();
        let scope = EffectiveScope {
            principal_id: "bot:helper".to_owned(),
            is_direct_person: false,
            is_local_owner: false,
            channel_viewers: BTreeSet::from(["person:alice".to_owned()]),
            workspace_id: None,
            vault_perms: BTreeMap::from([(
                vault_id,
                BTreeSet::from([VaultPerm::Read, VaultPerm::Prime]),
            )]),
            max_classification: to_class(max_class_idx),
            taint: TaintLabel {
                conf_audience: BTreeSet::from(["person:alice".to_owned()]),
                integrity_tier: IntegrityTier::T1VerifiedHuman,
                sensitive_tags: BTreeSet::from([SensitiveTag::RestrictedSource]),
            },
            approval: None,
            issuer_host_id: None,
        };
        let audience = if viewer_allowed {
            RecordAudience::Principals {
                ids: BTreeSet::from(["person:alice".to_owned()]),
            }
        } else {
            RecordAudience::Principals {
                ids: BTreeSet::from(["person:bob".to_owned()]),
            }
        };
        let meta = RecordAuthMeta {
            vault_id,
            record_id: MemoryId::new_v4(),
            status: RecordStatus::Active,
            audience,
            classification: to_class(rec_class_idx),
            source_refs: vec![],
            derived_from: vec![],
        };
        let admitted = admit_record(
            &scope,
            &meta,
            &[VaultPerm::Read],
            to_class(max_class_idx),
            &|_, _| None,
        );
        if !viewer_allowed || rec_class_idx > max_class_idx {
            prop_assert!(!admitted);
        } else {
            prop_assert!(admitted);
        }
    }
}
