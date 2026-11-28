use std::fs;

use ed25519_dalek::SigningKey;
use tempfile::tempdir;

use crate::ceiling::EffectiveLimits;
use crate::error::DeployError;
use crate::journal::{
    CommitPhase, DeployJournalStore, DeployOutcome, DeployReceipt, ModuleRuntimeState,
    SequenceDecision,
};
use crate::trust::{
    DEPLOYMENT_AUTH_VERSION, DeployAction, DeploymentAuthorization, DeploymentScope,
    RequestedCapabilities, hex_encode_lower, sha256_bytes, sign_deployment_authorization,
};

fn d(label: &str) -> String {
    hex_encode_lower(&sha256_bytes(label.as_bytes()))
}

fn sc(m: &str) -> DeploymentScope {
    DeploymentScope::new("prod", "cn-east", m).unwrap()
}

fn act(art: &str, man: &str) -> DeployAction {
    DeployAction::Activate {
        artifact_sha256: d(art),
        manifest_sha256: d(man),
        probe_path: "/health".into(),
        probe_expected_status: 200,
    }
}

fn running_state(scope: &DeploymentScope, seq: u64, art: &str, man: &str) -> ModuleRuntimeState {
    let sk = SigningKey::from_bytes(&[9u8; 32]);
    let auth = DeploymentAuthorization {
        auth_version: DEPLOYMENT_AUTH_VERSION,
        scope: scope.clone(),
        deploy_seq: seq,
        action: act(art, man),
        effective_capabilities: None,
        issued_at_unix_secs: 100,
        expires_at_unix_secs: 500,
    };
    ModuleRuntimeState::Running {
        artifact_sha256: d(art),
        manifest_sha256: d(man),
        deploy_seq: seq,
        activated_at_unix_secs: 101 + seq,
        signed_authorization: Box::new(sign_deployment_authorization(auth, &[&sk]).unwrap()),
        approved_capabilities: RequestedCapabilities::deny_all(),
        approved_limits: EffectiveLimits {
            max_memory_bytes: 2 * 1024 * 1024,
            max_invocation_timeout_ms: 1000,
            max_host_io_calls: 4,
            max_host_alloc_bytes: 256 * 1024,
            max_log_entries: 10,
            max_log_bytes: 2048,
        },
    }
}

fn commit_ok(
    s: &DeployJournalStore,
    scope: &DeploymentScope,
    seq: u64,
    a: &str,
    w: &str,
) -> DeployReceipt {
    assert_eq!(
        s.begin_pending(scope, seq, d(a), act(w, w), 100 + seq)
            .unwrap(),
        SequenceDecision::Proceed
    );
    s.advance_pending_phase(scope, seq, CommitPhase::Verified)
        .unwrap();
    s.advance_pending_phase(scope, seq, CommitPhase::Probed)
        .unwrap();
    s.commit_receipt(
        scope,
        seq,
        DeployOutcome::Succeeded,
        running_state(scope, seq, w, w),
        101 + seq,
    )
    .unwrap()
}

#[test]
fn enforces_strict_phase_steps_evicted_equivocation_and_rollback_idempotency() {
    let dir = tempdir().unwrap();
    let s = DeployJournalStore::open(dir.path(), 2).unwrap();
    let scope = sc("orders");

    assert!(matches!(
        DeployJournalStore::open(dir.path(), 2),
        Err(DeployError::StoreLocked(_))
    ));

    // 跳步 Staged -> Probed 或从 Staged 直接提交 Succeeded 必须被拒绝。
    s.begin_pending(&scope, 1, d("a1"), act("w1", "w1"), 100)
        .unwrap();
    assert!(
        s.advance_pending_phase(&scope, 1, CommitPhase::Probed)
            .is_err()
    );
    assert!(
        s.commit_receipt(
            &scope,
            1,
            DeployOutcome::Succeeded,
            running_state(&scope, 1, "w1", "w1"),
            101,
        )
        .is_err()
    );

    // 以 RolledBack 终结 seq=1：同授权幂等返 RolledBack，异授权返 SequenceEquivocation。
    let rb = s.commit_rollback(&scope, 1, "probe 500", 102).unwrap();
    assert!(matches!(rb.outcome, DeployOutcome::RolledBack { .. }));
    assert_eq!(
        s.evaluate_sequence(&scope, 1, &d("a1")).unwrap(),
        SequenceDecision::IdempotentRetry(Box::new(rb))
    );
    assert!(matches!(
        s.evaluate_sequence(&scope, 1, &d("a1-evil")),
        Err(DeployError::SequenceEquivocation { deploy_seq: 1, .. })
    ));

    // seq=1 滑出 committed_history(max=2) 后，seen_seq_digests 仍保证异授权返 SequenceEquivocation。
    commit_ok(&s, &scope, 2, "a2", "w2");
    commit_ok(&s, &scope, 3, "a3", "w3");
    commit_ok(&s, &scope, 4, "a4", "w4");
    assert!(matches!(
        s.evaluate_sequence(&scope, 1, &d("a1-evil-after-evict")),
        Err(DeployError::SequenceEquivocation { deploy_seq: 1, .. })
    ));
    assert!(matches!(
        s.evaluate_sequence(&scope, 1, &d("a1")),
        Err(DeployError::SequenceReplay { deploy_seq: 1, .. })
    ));
}

#[test]
fn recovery_aborts_pending_persists_quarantine_and_protects_stopped_and_rollback_refs() {
    let dir = tempdir().unwrap();
    let scope = sc("payments");
    {
        let s = DeployJournalStore::open_default(dir.path()).unwrap();
        commit_ok(&s, &scope, 1, "a1", "w1");
        s.begin_pending(&scope, 2, d("a2"), act("w2", "w2"), 200)
            .unwrap();
        s.advance_pending_phase(&scope, 2, CommitPhase::Verified)
            .unwrap();
        fs::create_dir_all(dir.path().join("staging")).unwrap();
        fs::write(dir.path().join("staging").join("orphan.tmp"), b"x").unwrap();
    }

    let s2 = DeployJournalStore::open_default(dir.path()).unwrap();
    let rep = s2.recover_on_startup().unwrap();
    assert_eq!(
        (
            rep.cleaned_staging_files,
            rep.rolled_back_transactions.len(),
            rep.running_scopes.len()
        ),
        (1, 1, 1)
    );
    assert_eq!(rep.running_scopes[0].artifact_sha256, d("w1"));

    // 崩溃恢复中止的 seq=2：同摘要幂等返 AbortedOnRecovery，异摘要返 SequenceEquivocation。
    assert!(matches!(
        s2.evaluate_sequence(&scope, 2, &d("a2")).unwrap(),
        SequenceDecision::IdempotentRetry(r) if matches!(r.outcome, DeployOutcome::AbortedOnRecovery { .. })
    ));
    assert!(matches!(
        s2.evaluate_sequence(&scope, 2, &d("a2-other")),
        Err(DeployError::SequenceEquivocation { deploy_seq: 2, .. })
    ));

    // 持久化隔离后二次重启不再出现在 running_scopes，且保留水位与防歧义索引。
    s2.mark_quarantined(&scope, "publisher key revoked", 300)
        .unwrap();
    let rep2 = s2.recover_on_startup().unwrap();
    assert!(rep2.running_scopes.is_empty());
    assert_eq!(s2.load_scope(&scope).unwrap().last_committed_seq, 2);
    assert!(s2.protected_artifact_refs().unwrap().is_empty());
}

#[test]
fn reconcile_orphan_pending_heals_scope_and_tiers_separate_hard_from_soft_rollback() {
    let dir = tempdir().unwrap();
    let s = DeployJournalStore::open_default(dir.path()).unwrap();
    let scope = sc("billing");

    // 连续成功提交 v1 -> v2：v2 应在 hard_protected，v1 应在 soft_ordered_oldest_first。
    commit_ok(&s, &scope, 1, "a1", "w1");
    commit_ok(&s, &scope, 2, "a2", "w2");
    let tiers = s.protected_artifact_ref_tiers().unwrap();
    assert_eq!(tiers.hard_protected.len(), 1);
    assert!(
        tiers
            .hard_protected
            .iter()
            .any(|r| r.artifact_sha256 == d("w2"))
    );
    assert_eq!(tiers.soft_ordered_oldest_first.len(), 1);
    assert_eq!(tiers.soft_ordered_oldest_first[0].artifact_sha256, d("w1"));

    // 模拟 Future 被 Drop 后磁盘残留 seq=3 的 in_progress：reconcile_orphan_pending 自愈归档！
    s.begin_pending(&scope, 3, d("a3"), act("w3", "w3"), 300)
        .unwrap();
    assert!(
        s.reconcile_orphan_pending(&scope, "caller future dropped", 305)
            .unwrap()
            .is_some()
    );
    assert!(
        s.reconcile_orphan_pending(&scope, "noop second call", 306)
            .unwrap()
            .is_none()
    );

    // 归档后 seq=3 同摘要幂等返 RolledBack，异摘要返 SequenceEquivocation，seq=4 可正常继续。
    assert!(matches!(
        s.evaluate_sequence(&scope, 3, &d("a3")).unwrap(),
        SequenceDecision::IdempotentRetry(r) if matches!(r.outcome, DeployOutcome::RolledBack { .. })
    ));
    assert!(matches!(
        s.evaluate_sequence(&scope, 3, &d("a3-evil")),
        Err(DeployError::SequenceEquivocation { deploy_seq: 3, .. })
    ));
    assert_eq!(
        s.evaluate_sequence(&scope, 4, &d("a4")).unwrap(),
        SequenceDecision::Proceed
    );
}
