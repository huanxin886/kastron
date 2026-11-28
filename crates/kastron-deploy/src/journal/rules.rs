//! 部署日志 C3 序号判定、阶段状态机校验与历史裁剪纯函数模块。

use std::collections::BTreeMap;

use crate::error::{DeployError, DeployResult};
use crate::journal::types::{
    ArtifactManifestRef, CommitPhase, CommittedRecord, DeployOutcome, ModuleRuntimeState,
    PendingDeployRecord, ScopeJournalState, SequenceDecision,
};
use crate::trust::canonical::{constant_time_eq_hex32_pair, hex_decode_lower_fixed};
use crate::trust::verify::DeploymentScope;

pub(crate) fn take_matching_pending(
    state: &mut ScopeJournalState,
    scope: &DeploymentScope,
    deploy_seq: u64,
) -> DeployResult<PendingDeployRecord> {
    let Some(pending) = state.in_progress.take() else {
        return Err(DeployError::NoTransactionInProgress {
            scope: scope.to_string(),
        });
    };
    if pending.deploy_seq != deploy_seq {
        let active_seq = pending.deploy_seq;
        state.in_progress = Some(pending);
        return Err(DeployError::TransactionInProgress {
            scope: scope.to_string(),
            deploy_seq: active_seq,
        });
    }
    Ok(pending)
}

pub(crate) fn validate_commit_transition(
    pending: &PendingDeployRecord,
    outcome: &DeployOutcome,
    resulting: &ModuleRuntimeState,
) -> DeployResult<()> {
    if !matches!(outcome, DeployOutcome::Succeeded) {
        return (*resulting == pending.previous_state)
            .then_some(())
            .ok_or_else(|| {
                DeployError::InvalidEnvelope(
                    "RolledBack/AbortedOnRecovery commit must preserve pending.previous_state"
                        .into(),
                )
            });
    }
    let (Some(exp_art), Some(exp_man)) = (
        pending.action.target_artifact_sha256(),
        pending.action.target_manifest_sha256(),
    ) else {
        if pending.phase != CommitPhase::Verified {
            return Err(DeployError::InvalidEnvelope(format!(
                "Stop commit requires phase Verified, got {:?}",
                pending.phase
            )));
        }
        return matches!(resulting, ModuleRuntimeState::Stopped { .. })
            .then_some(())
            .ok_or_else(|| {
                DeployError::InvalidEnvelope("Stop Succeeded commit must yield Stopped".into())
            });
    };
    if pending.phase != CommitPhase::Probed {
        return Err(DeployError::InvalidEnvelope(format!(
            "{} Succeeded commit requires phase Probed, got {:?}",
            pending.action.kind_name(),
            pending.phase
        )));
    }
    match resulting {
        ModuleRuntimeState::Running {
            artifact_sha256,
            manifest_sha256,
            deploy_seq,
            ..
        } if artifact_sha256 == exp_art
            && manifest_sha256 == exp_man
            && *deploy_seq == pending.deploy_seq =>
        {
            Ok(())
        }
        _ => Err(DeployError::InvalidEnvelope(
            "Succeeded activation/rollback/start must yield matching Running state".into(),
        )),
    }
}

pub(crate) fn record_rollback_target(
    targets: &mut Vec<ArtifactManifestRef>,
    item: ArtifactManifestRef,
    max_targets: usize,
) {
    targets.retain(|existing| existing != &item);
    targets.push(item);
    if targets.len() > max_targets {
        let excess = targets.len() - max_targets;
        targets.drain(..excess);
    }
}

pub(crate) fn prune_receipt_cache(
    history: &mut BTreeMap<u64, CommittedRecord>,
    max_history: usize,
    last_committed_seq: u64,
) {
    while history.len() > max_history {
        let Some(oldest) = history
            .keys()
            .next()
            .copied()
            .filter(|k| *k != last_committed_seq)
        else {
            break;
        };
        history.remove(&oldest);
    }
}

pub(crate) fn decide_sequence(
    state: &ScopeJournalState,
    deploy_seq: u64,
    auth_digest_hex: &str,
) -> DeployResult<SequenceDecision> {
    // 永不裁剪的全历史防歧义索引优先检查：任何旧序号传入不同摘要永远返 SequenceEquivocation。
    if let Some(existing_digest) = state.seen_seq_digests.get(&deploy_seq) {
        let same = constant_time_eq_hex32_pair(existing_digest, auth_digest_hex).map_err(|r| {
            DeployError::JournalCorrupted(format!("invalid digest in seen_seq_digests: {r}"))
        })?;
        if !same {
            return Err(DeployError::SequenceEquivocation {
                scope: state.scope.to_string(),
                deploy_seq,
                existing_digest: existing_digest.clone(),
                incoming_digest: auth_digest_hex.to_string(),
            });
        }
        if let Some(rec) = state.committed_history.get(&deploy_seq) {
            return Ok(SequenceDecision::IdempotentRetry(Box::new(
                rec.receipt.clone(),
            )));
        }
        if let Some(pending) = &state.in_progress {
            if pending.deploy_seq == deploy_seq {
                return Err(DeployError::TransactionInProgress {
                    scope: state.scope.to_string(),
                    deploy_seq,
                });
            }
        }
        return Err(DeployError::SequenceReplay {
            scope: state.scope.to_string(),
            deploy_seq,
            last_committed_seq: state.last_committed_seq,
        });
    }

    if deploy_seq <= state.last_committed_seq {
        return Err(DeployError::SequenceReplay {
            scope: state.scope.to_string(),
            deploy_seq,
            last_committed_seq: state.last_committed_seq,
        });
    }
    if let Some(pending) = &state.in_progress {
        return Err(DeployError::TransactionInProgress {
            scope: state.scope.to_string(),
            deploy_seq: pending.deploy_seq,
        });
    }
    Ok(SequenceDecision::Proceed)
}

pub(crate) fn validate_seq_and_digest(deploy_seq: u64, auth_digest_hex: &str) -> DeployResult<()> {
    if deploy_seq == 0 {
        return Err(DeployError::InvalidEnvelope(
            "deploy_seq must be >= 1".to_string(),
        ));
    }
    check_hex32("auth_digest_hex", auth_digest_hex)
}

pub(crate) fn validate_runtime_state(state: &ModuleRuntimeState) -> DeployResult<()> {
    match state {
        ModuleRuntimeState::Running {
            artifact_sha256,
            manifest_sha256,
            deploy_seq,
            ..
        }
        | ModuleRuntimeState::Quarantined {
            artifact_sha256,
            manifest_sha256,
            deploy_seq,
            ..
        } => {
            check_hex32("artifact_sha256", artifact_sha256)?;
            check_hex32("manifest_sha256", manifest_sha256)?;
            if *deploy_seq == 0 {
                return Err(DeployError::InvalidEnvelope(
                    "deploy_seq must be >= 1".to_string(),
                ));
            }
        }
        ModuleRuntimeState::Stopped {
            last_artifact_sha256,
            last_manifest_sha256,
            ..
        } => {
            if last_artifact_sha256.is_some() != last_manifest_sha256.is_some() {
                return Err(DeployError::InvalidEnvelope(
                    "Stopped state must set both last_artifact_sha256 and last_manifest_sha256 or neither"
                        .to_string(),
                ));
            }
            if let (Some(a), Some(m)) = (last_artifact_sha256, last_manifest_sha256) {
                check_hex32("last_artifact_sha256", a)?;
                check_hex32("last_manifest_sha256", m)?;
            }
        }
    }
    Ok(())
}

fn check_hex32(label: &str, value: &str) -> DeployResult<()> {
    hex_decode_lower_fixed::<32>(value)
        .map(|_| ())
        .map_err(|r| DeployError::InvalidEnvelope(format!("invalid {label}: {r}")))
}
