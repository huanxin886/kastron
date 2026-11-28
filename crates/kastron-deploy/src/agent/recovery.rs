//! `DeployAgent` 开机崩溃恢复、不扩权能力重验与不可中断原子提交临界区实现。

use std::collections::BTreeSet;
use std::sync::Arc;

use bytes::Bytes;
use tokio::sync::OwnedMutexGuard;

use crate::agent::controller::DeployAgent;
use crate::agent::generation::{ActiveGeneration, ensure_limits_not_widened};
use crate::ceiling::{EnforcedDeploymentPlan, enforce_ceiling, ensure_capabilities_not_widened};
use crate::error::{DeployError, DeployResult};
use crate::journal::{
    ArtifactManifestRef, ArtifactPinGuard, CommitPhase, DeployOutcome, DeployReceipt,
    ModuleRuntimeState, RunningScopeRecord, StagedArtifactGuard,
};
use crate::trust::{
    DeploymentScope, SignedArtifactManifest, SignedDeploymentAuthorization, validate_time_window,
    verify_artifact_binding, verify_artifact_manifest, verify_authorization_time_window,
    verify_deployment_authorization, verify_deployment_authorization_signature_only,
};

impl DeployAgent {
    pub(super) fn revalidate_before_commit(
        &self,
        initial_trust_epoch: u64,
        signed_auth: &SignedDeploymentAuthorization,
        signed_manifest: &SignedArtifactManifest,
        raw_wasm: &[u8],
        final_now: u64,
    ) -> DeployResult<()> {
        let root = self.trust_root.read().unwrap_or_else(|e| e.into_inner());
        if root.trust_epoch() != initial_trust_epoch {
            verify_deployment_authorization(&root, signed_auth, final_now)?;
            verify_artifact_manifest(&root, signed_manifest, raw_wasm, final_now)?;
            return Ok(());
        }
        verify_authorization_time_window(
            &signed_auth.authorization,
            final_now,
            &root.clock_policy,
        )?;
        validate_time_window(
            "artifact_manifest",
            signed_manifest.manifest.issued_at_unix_secs,
            signed_manifest.manifest.expires_at_unix_secs,
            final_now,
            root.clock_policy.max_clock_skew_secs,
            root.clock_policy.max_artifact_ttl_secs,
        )
    }

    /// 不可中断的激活原子提交临界区：将 `OwnedMutexGuard`、`candidate_gen` 与 `active_slots`
    /// 全部移入独立 `tokio::spawn` 后台任务，保证即便外层 Future 被 M4 50ms 取消宽限期丢弃，
    /// 磁盘落盘与内存槽位切流（或失败回滚）仍 100% 原子一致，彻底消除账实分裂。
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn commit_activation_critical_section(
        &self,
        scope_guard: OwnedMutexGuard<()>,
        scope: &DeploymentScope,
        deploy_seq: u64,
        candidate_gen: ActiveGeneration,
        signed_auth: &SignedDeploymentAuthorization,
        signed_manifest: &SignedArtifactManifest,
        plan: &EnforcedDeploymentPlan,
        staged_guard: Option<StagedArtifactGuard>,
        existing_pin: Option<ArtifactPinGuard>,
        final_now: u64,
    ) -> DeployResult<DeployReceipt> {
        let journal = self.journal.clone();
        let staging = self.staging.clone();
        let active_slots = Arc::clone(&self.active_slots);
        let scope_owned = scope.clone();
        let signed_auth_owned = signed_auth.clone();
        let signed_manifest_owned = signed_manifest.clone();
        let plan_owned = plan.clone();
        let active_refs = self.collect_active_slot_refs();

        let commit_task = tokio::spawn(async move {
            let _guard = scope_guard;
            let journal_io = journal.clone();
            let scope_io = scope_owned.clone();

            let io_res = tokio::task::spawn_blocking(move || -> DeployResult<DeployReceipt> {
                journal_io.advance_pending_phase(&scope_io, deploy_seq, CommitPhase::Probed)?;

                // 使用两级保护集（硬保护含活跃槽位/Running/Stopped.last_*，软保留为历史回滚目标滚动淘汰）。
                let mut tiers = journal_io.protected_artifact_ref_tiers()?;
                tiers.hard_protected.extend(active_refs);
                tiers.hard_protected.insert(ArtifactManifestRef::new(
                    plan_owned.artifact_sha256.clone(),
                    plan_owned.manifest_sha256.clone(),
                ));

                let _commit_pin = if let Some(guard) = staged_guard {
                    let (_rec, pin) =
                        staging.commit_staged_tiered(guard, &signed_manifest_owned, &tiers)?;
                    Some(pin)
                } else {
                    existing_pin
                };

                let new_state = ModuleRuntimeState::Running {
                    artifact_sha256: plan_owned.artifact_sha256,
                    manifest_sha256: plan_owned.manifest_sha256,
                    deploy_seq,
                    activated_at_unix_secs: final_now,
                    signed_authorization: Box::new(signed_auth_owned),
                    approved_capabilities: plan_owned.approved_capabilities,
                    approved_limits: plan_owned.limits,
                };
                let receipt = journal_io.commit_receipt(
                    &scope_io,
                    deploy_seq,
                    DeployOutcome::Succeeded,
                    new_state,
                    final_now,
                )?;
                // 耐久落盘后再释 pin，消除跨 scope GC 竞态。
                drop(_commit_pin);
                Ok(receipt)
            })
            .await
            .map_err(|err| DeployError::Runtime(format!("commit critical section join: {err}")))?;

            match io_res {
                Ok(receipt) => {
                    let candidate_arc = Arc::new(candidate_gen);
                    let previous_slot = {
                        let mut slots = active_slots.write().unwrap_or_else(|e| e.into_inner());
                        slots.insert(scope_owned, candidate_arc)
                    };
                    // 在锁外释放旧槽位引用；若仍有在途请求持 `Arc` 租约，旧代自然延迟至其完成后析构。
                    drop(previous_slot);
                    Ok(receipt)
                }
                Err(err) => {
                    drop(candidate_gen);
                    let reason = err.to_string();
                    let rb_res = tokio::task::spawn_blocking(move || {
                        journal.commit_rollback(&scope_owned, deploy_seq, reason, final_now)
                    })
                    .await
                    .map_err(|e| DeployError::Runtime(format!("rollback task join: {e}")))?;
                    rb_res?;
                    Err(err)
                }
            }
        });

        commit_task
            .await
            .map_err(|err| DeployError::Runtime(format!("commit critical task join: {err}")))?
    }

    /// 持久化落盘 `DeployOutcome::RolledBack` 并严格向上传播写盘错误，绝不静默吞错。
    pub(super) async fn commit_rollback_durable(
        &self,
        scope: &DeploymentScope,
        deploy_seq: u64,
        reason: &str,
    ) -> DeployResult<DeployReceipt> {
        let journal = self.journal.clone();
        let scope_owned = scope.clone();
        let reason_owned = reason.to_string();
        let now = self.now_unix_secs();
        tokio::task::spawn_blocking(move || {
            journal.commit_rollback(&scope_owned, deploy_seq, reason_owned, now)
        })
        .await
        .map_err(|err| DeployError::Runtime(format!("rollback task join failed: {err}")))?
    }

    pub(super) fn collect_active_slot_refs(&self) -> BTreeSet<ArtifactManifestRef> {
        let slots = self.active_slots.read().unwrap_or_else(|e| e.into_inner());
        slots
            .values()
            .map(|slot| ArtifactManifestRef::new(slot.artifact_sha256(), slot.manifest_sha256()))
            .collect()
    }

    pub(super) async fn recover_running_scope(
        &self,
        record: &RunningScopeRecord,
        now_unix_secs: u64,
    ) -> DeployResult<ActiveGeneration> {
        {
            let slots = self.active_slots.read().unwrap_or_else(|e| e.into_inner());
            if slots.len() >= self.max_active_scopes {
                return Err(DeployError::CapabilityCeilingExceeded(format!(
                    "recovery exceeded max_active_scopes ({})",
                    self.max_active_scopes
                )));
            }
        }

        let staging = self.staging.clone();
        let art_sha = record.artifact_sha256.clone();
        let man_sha = record.manifest_sha256.clone();
        let (raw_wasm, signed_manifest, _pin_guard) = self
            .run_blocking(move || staging.load_artifact_pair(&art_sha, &man_sha))
            .await?;

        let trust_root = self.trust_root_snapshot();
        // 1. 重验制品清单在当前本地信任根下签名有效、未吊销且当前未过期。
        let verified_artifact =
            verify_artifact_manifest(&trust_root, &signed_manifest, &raw_wasm, now_unix_secs)?;
        // 2. 重验原始签名部署授权在当前本地信任根下签名有效且授权者未吊销。
        let verified_auth = verify_deployment_authorization_signature_only(
            &trust_root,
            &record.signed_authorization,
        )?;
        // 3. 验证原始授权在其激活时刻曾处于合法时间窗内且作用域/序号/制品绑定完全一致。
        verify_authorization_time_window(
            &verified_auth.authorization,
            record.activated_at_unix_secs,
            &trust_root.clock_policy,
        )?;
        if verified_auth.authorization.scope != record.scope {
            return Err(DeployError::ScopeMismatch {
                expected: record.scope.to_string(),
                actual: verified_auth.authorization.scope.to_string(),
            });
        }
        if verified_auth.authorization.deploy_seq != record.deploy_seq {
            return Err(DeployError::JournalCorrupted(format!(
                "recovery deploy_seq mismatch: record={}, auth={}",
                record.deploy_seq, verified_auth.authorization.deploy_seq
            )));
        }
        verify_artifact_binding(&verified_artifact, &verified_auth)?;

        // 4. 以原始授权重算部署计划，严格断言不扩大原批准能力与配额（闭合 Critical #3）。
        let plan = enforce_ceiling(
            &verified_artifact.manifest,
            &verified_auth.authorization,
            &self.ceiling,
        )?;
        ensure_capabilities_not_widened(
            &record.approved_capabilities,
            &plan.approved_capabilities,
        )?;
        ensure_limits_not_widened(&record.approved_limits, &plan.limits)?;

        let (probe_path, probe_expected_status) = verified_auth
            .authorization
            .action
            .probe_spec()
            .ok_or_else(|| {
            DeployError::JournalCorrupted("recovery auth missing probe spec".to_string())
        })?;

        ActiveGeneration::build_and_probe(
            &self.base_runtime_config,
            &self.dns_resolver,
            &self.host_io,
            &plan,
            Bytes::from(raw_wasm),
            record.deploy_seq,
            record.activated_at_unix_secs,
            probe_path,
            probe_expected_status,
            self.probe_timeout,
            None,
        )
        .await
    }

    pub(super) fn insert_recovered_slot(&self, scope: DeploymentScope, slot: ActiveGeneration) {
        let mut slots = self.active_slots.write().unwrap_or_else(|e| e.into_inner());
        slots.insert(scope, Arc::new(slot));
    }
}
