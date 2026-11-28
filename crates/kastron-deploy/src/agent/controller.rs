//! Worker 侧受控远程部署控制器与崩溃恢复状态机（C3 全链路闭合）。
//!
//! 核心安全不变量：
//! - 统一从 `LocalCapabilityCeiling` 内部装配 `ArtifactStagingStore` 与 `DeployJournalStore`；
//! - 未验签/越权作用域请求绝不写入作用域串行锁表；锁表采用 `Weak` 自动回收并受 `max_scope_locks` 约束；
//! - 持有 `OwnedMutexGuard` 后先执行 `reconcile_orphan_pending` 自愈孤儿未完成事务；
//! - 已提交授权即使后续过期仍可通过 `evaluate_sequence` 幂等取回历史回执；新交易在锁内现取 UTC 时钟校验；
//! - `Activate` / `Rollback` / `Start` 严格按动作约束输入与持久化目标，均经完整信任链重验与上限裁决；
//! - 提交前在 `trust_root` 读锁下现取 UTC 时钟校验未过期与 `trust_epoch` 未变，并在进入临界区前执行最终取消裁决；
//! - 跨过最终取消裁决后，将 `OwnedMutexGuard`、候选代际与 `active_slots` 整体移入不可取消 `tokio::spawn` 任务，
//!   原子完成写盘与内存切换（或回滚），彻底消除 M4 50ms 取消宽限期下的账实分裂。

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, RwLock, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use ed25519_dalek::VerifyingKey;
use kastron_plugin_wasm::{
    CancellationSignal, DnsResolver, HostIoProvider, SystemDnsResolver, WasmInvokeInput,
    WasmInvokeOutput, WasmRuntimeConfig,
};
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard};
use tokio::time::Instant;

use crate::agent::generation::{ActiveGeneration, validate_action_input_and_target};
use crate::agent::types::{
    ActiveSlotInfo, AgentRecoverySummary, DeployAgentConfig, DeployClock, DeployRequest,
    QuarantinedScope,
};
use crate::ceiling::{
    EnforcedDeploymentPlan, LocalCapabilityCeiling, enforce_ceiling, enforce_scope_ceiling,
};
use crate::error::{DeployError, DeployResult};
use crate::journal::{
    ArtifactPinGuard, ArtifactStagingStore, CommitPhase, DeployJournalStore, DeployOutcome,
    DeployReceipt, ModuleRuntimeState, SequenceDecision, StagedArtifactGuard,
};
use crate::trust::{
    DeployAction, DeploymentScope, KeyId, LocalTrustRoot, SignedArtifactManifest,
    SignedDeploymentAuthorization, VerifiedAuthorization, verify_artifact_binding,
    verify_artifact_manifest, verify_deployment_authorization,
    verify_deployment_authorization_signature_only,
};

pub(super) type ActiveSlotsMap = Arc<RwLock<HashMap<DeploymentScope, Arc<ActiveGeneration>>>>;

/// Worker 本地受控部署控制器。
pub struct DeployAgent {
    pub(super) base_runtime_config: WasmRuntimeConfig,
    pub(super) dns_resolver: Arc<dyn DnsResolver>,
    pub(super) trust_root: Arc<RwLock<LocalTrustRoot>>,
    pub(super) ceiling: LocalCapabilityCeiling,
    pub(super) staging: ArtifactStagingStore,
    pub(super) journal: DeployJournalStore,
    pub(super) host_io: Arc<dyn HostIoProvider>,
    pub(super) probe_timeout: Duration,
    pub(super) max_active_scopes: usize,
    max_scope_locks: usize,
    clock: Option<DeployClock>,
    scope_locks: RwLock<HashMap<DeploymentScope, Weak<AsyncMutex<()>>>>,
    pub(super) active_slots: ActiveSlotsMap,
}

impl DeployAgent {
    /// 从统一数据目录与本地能力上限装配暂存库/提交日志，并执行开机崩溃恢复。
    pub async fn open_and_recover(
        data_dir: impl Into<PathBuf>,
        trust_root: LocalTrustRoot,
        ceiling: LocalCapabilityCeiling,
        host_io: Arc<dyn HostIoProvider>,
        config: DeployAgentConfig,
    ) -> DeployResult<(Self, AgentRecoverySummary)> {
        trust_root.validate()?;
        ceiling.validate()?;
        config.validate()?;

        let data_dir = data_dir.into();
        let ceiling_for_open = ceiling.clone();
        let max_history = config.max_committed_history;

        let (staging, journal, journal_report, extra_cleaned_staging_files) =
            tokio::task::spawn_blocking(move || -> DeployResult<_> {
                let staging =
                    ArtifactStagingStore::open_with_ceiling(&data_dir, &ceiling_for_open)?;
                let journal = DeployJournalStore::open(&data_dir, max_history)?;
                let journal_report = journal.recover_on_startup()?;
                let extra_cleaned = staging.cleanup_orphan_staging()?;
                Ok((staging, journal, journal_report, extra_cleaned))
            })
            .await
            .map_err(|err| DeployError::Runtime(format!("startup recovery task join: {err}")))??;

        let dns_resolver = config
            .dns_resolver
            .clone()
            .unwrap_or_else(|| Arc::new(SystemDnsResolver));

        let agent = Self {
            base_runtime_config: config.base_runtime_config,
            dns_resolver,
            trust_root: Arc::new(RwLock::new(trust_root)),
            ceiling,
            staging,
            journal,
            host_io,
            probe_timeout: config.probe_timeout,
            max_active_scopes: config.max_active_scopes,
            max_scope_locks: config.max_scope_locks,
            clock: config.clock,
            scope_locks: RwLock::new(HashMap::new()),
            active_slots: Arc::new(RwLock::new(HashMap::new())),
        };

        let mut restored_scopes = Vec::new();
        let mut quarantined_scopes = Vec::new();

        for record in &journal_report.running_scopes {
            let scope_now = agent.now_unix_secs();
            match agent.recover_running_scope(record, scope_now).await {
                Ok(slot) => {
                    agent.insert_recovered_slot(record.scope.clone(), slot);
                    restored_scopes.push(record.scope.clone());
                }
                Err(err) => {
                    let reason = err.to_string();
                    let journal_clone = agent.journal.clone();
                    let scope_clone = record.scope.clone();
                    let reason_clone = reason.clone();
                    // 严格传播隔离落盘写盘错误，绝不静默吞错留下内存与磁盘分裂。
                    tokio::task::spawn_blocking(move || {
                        journal_clone.mark_quarantined(&scope_clone, reason_clone, scope_now)
                    })
                    .await
                    .map_err(|e| DeployError::Runtime(format!("quarantine task join: {e}")))??;
                    quarantined_scopes.push(QuarantinedScope {
                        scope: record.scope.clone(),
                        artifact_sha256: record.artifact_sha256.clone(),
                        manifest_sha256: record.manifest_sha256.clone(),
                        deploy_seq: record.deploy_seq,
                        reason,
                    });
                }
            }
        }

        // 恢复完成后按两级保护集清理已隔离失联的无引用制品与孤儿清单。
        let staging_prune = agent.staging.clone();
        let journal_prune = agent.journal.clone();
        let active_refs = agent.collect_active_slot_refs();
        tokio::task::spawn_blocking(move || -> DeployResult<()> {
            let mut tiers = journal_prune.protected_artifact_ref_tiers()?;
            tiers.hard_protected.extend(active_refs);
            let _ = staging_prune.prune_unreferenced_tiered(&tiers)?;
            Ok(())
        })
        .await
        .map_err(|err| DeployError::Runtime(format!("startup prune task join: {err}")))??;

        let summary = AgentRecoverySummary {
            journal_report,
            extra_cleaned_staging_files,
            restored_scopes,
            quarantined_scopes,
        };
        Ok((agent, summary))
    }

    /// 执行一次签名远程部署或生命周期操作。
    pub async fn apply_deploy(&self, request: DeployRequest) -> DeployResult<DeployReceipt> {
        self.apply_deploy_cancellable(request, None).await
    }

    /// 执行可响应外部取消信号（编译与探活阶段）的签名远程部署；跨过最终取消裁决点后不可中断原子闭环。
    pub async fn apply_deploy_cancellable(
        &self,
        request: DeployRequest,
        cancel: Option<CancellationSignal>,
    ) -> DeployResult<DeployReceipt> {
        // 1. 锁前硬校验载荷体积、作用域与部署授权签名（防未验签请求污染锁表或触发大内存暂存）。
        if let Some(bytes) = &request.wasm_bytes {
            let actual = bytes.len() as u64;
            if actual > self.ceiling.max_artifact_bytes {
                return Err(DeployError::ArtifactTooLarge {
                    actual,
                    max: self.ceiling.max_artifact_bytes,
                });
            }
        }
        let scope = request.authorization.authorization.scope.clone();
        scope.validate()?;

        let precheck_root = self.trust_root_snapshot();
        let pre_auth =
            verify_deployment_authorization_signature_only(&precheck_root, &request.authorization)?;
        enforce_scope_ceiling(&pre_auth.authorization, &self.ceiling)?;

        // 2. 获取有界可回收作用域 `OwnedMutexGuard`，支持移入不可取消的提交临界区任务。
        let scope_lock = self.acquire_scope_mutex(&scope)?;
        let scope_guard = scope_lock.lock_owned().await;

        // 3. 持锁后第一时间自愈任何因前次 Future Drop 或瞬时写盘故障残留的孤儿 `in_progress`。
        let reconcile_now = self.now_unix_secs();
        self.run_blocking({
            let journal = self.journal.clone();
            let s = scope.clone();
            move || {
                journal.reconcile_orphan_pending(
                    &s,
                    "reconciled orphaned in-progress transaction from aborted deploy",
                    reconcile_now,
                )
            }
        })
        .await?;

        let deploy_seq = pre_auth.authorization.deploy_seq;
        let auth_digest_hex = pre_auth.auth_digest_hex.clone();

        // 4. 锁内优先检查序号与已提交幂等回执（已提交授权即使过期仍可取回原回执）。
        let decision = self
            .run_blocking({
                let journal = self.journal.clone();
                let s = scope.clone();
                let d = auth_digest_hex.clone();
                move || journal.evaluate_sequence(&s, deploy_seq, &d)
            })
            .await?;
        if let SequenceDecision::IdempotentRetry(receipt) = decision {
            return Ok(*receipt);
        }

        // 5. 确认属于新交易：现取 UTC 时钟与最新信任根快照复验签名及有效期窗口。
        let now = self.now_unix_secs();
        let trust_snapshot = self.trust_root_snapshot();
        let initial_trust_epoch = trust_snapshot.trust_epoch();
        let verified_auth =
            verify_deployment_authorization(&trust_snapshot, &request.authorization, now)?;
        enforce_scope_ceiling(&verified_auth.authorization, &self.ceiling)?;

        if cancel
            .as_ref()
            .is_some_and(CancellationSignal::is_cancelled)
        {
            return Err(DeployError::Runtime(
                "deployment cancelled before transaction start".to_string(),
            ));
        }

        match &verified_auth.authorization.action {
            DeployAction::Stop {} => {
                if request.manifest.is_some() || request.wasm_bytes.is_some() {
                    return Err(DeployError::InvalidEnvelope(
                        "Stop request must not carry manifest or wasm_bytes".to_string(),
                    ));
                }
                self.execute_stop(
                    scope_guard,
                    &scope,
                    deploy_seq,
                    verified_auth.auth_digest_hex,
                    now,
                    cancel,
                )
                .await
            }
            DeployAction::Activate { .. }
            | DeployAction::Rollback { .. }
            | DeployAction::Start { .. } => {
                self.execute_activation(
                    scope_guard,
                    &scope,
                    trust_snapshot,
                    initial_trust_epoch,
                    request.authorization,
                    verified_auth,
                    request.manifest,
                    request.wasm_bytes,
                    now,
                    cancel,
                )
                .await
            }
        }
    }

    /// 持有 `Arc<ActiveGeneration>` 租约执行业务调用，切流并发下绝不因旧代替换返回 502。
    pub async fn invoke_module(
        &self,
        scope: &DeploymentScope,
        input: WasmInvokeInput,
    ) -> DeployResult<WasmInvokeOutput> {
        let generation = self.resolve_active_generation(scope)?;
        generation.invoke(input, None).await
    }

    /// 持有 `Arc<ActiveGeneration>` 租约执行业务调用，并共享外层单调时钟 `external_deadline`。
    pub async fn invoke_module_with_deadline(
        &self,
        scope: &DeploymentScope,
        input: WasmInvokeInput,
        external_deadline: Instant,
    ) -> DeployResult<WasmInvokeOutput> {
        let generation = self.resolve_active_generation(scope)?;
        generation.invoke(input, Some(external_deadline)).await
    }

    /// 本地管理员运行期吊销指定公钥（推进 `trust_epoch`，阻断在途探活切流与后续回滚/恢复）。
    pub fn revoke_key(&self, key_id: KeyId) {
        let mut root = self.trust_root.write().unwrap_or_else(|e| e.into_inner());
        root.revoke_key(key_id);
    }

    /// 本地管理员运行期轮换制品发布者公钥。
    pub fn rotate_artifact_publisher(
        &self,
        revoke_old: Option<&KeyId>,
        new_key: VerifyingKey,
    ) -> DeployResult<KeyId> {
        let mut root = self.trust_root.write().unwrap_or_else(|e| e.into_inner());
        root.rotate_artifact_publisher(revoke_old, new_key)
    }

    /// 本地管理员运行期轮换部署授权者公钥。
    pub fn rotate_deployment_authorizer(
        &self,
        revoke_old: Option<&KeyId>,
        new_key: VerifyingKey,
    ) -> DeployResult<KeyId> {
        let mut root = self.trust_root.write().unwrap_or_else(|e| e.into_inner());
        root.rotate_deployment_authorizer(revoke_old, new_key)
    }

    /// 获取当前本地信任根只读快照。
    pub fn trust_root_snapshot(&self) -> LocalTrustRoot {
        self.trust_root
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// 查询指定作用域的活跃模块槽位只读快照。
    pub fn active_slot_info(&self, scope: &DeploymentScope) -> Option<ActiveSlotInfo> {
        let slots = self.active_slots.read().unwrap_or_else(|e| e.into_inner());
        slots.get(scope).map(|slot| slot.info(scope))
    }

    /// 列出全部活跃模块槽位只读快照（按作用域字典序稳定排序）。
    pub fn list_active_slots(&self) -> Vec<ActiveSlotInfo> {
        let slots = self.active_slots.read().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<ActiveSlotInfo> =
            slots.iter().map(|(scope, slot)| slot.info(scope)).collect();
        out.sort_by(|a, b| a.scope.cmp(&b.scope));
        out
    }

    /// 判断指定作用域当前是否处于在线运行态。
    pub fn is_scope_active(&self, scope: &DeploymentScope) -> bool {
        let slots = self.active_slots.read().unwrap_or_else(|e| e.into_inner());
        slots.contains_key(scope)
    }

    pub fn ceiling(&self) -> &LocalCapabilityCeiling {
        &self.ceiling
    }

    pub fn staging(&self) -> &ArtifactStagingStore {
        &self.staging
    }

    pub fn journal(&self) -> &DeployJournalStore {
        &self.journal
    }

    pub(super) fn now_unix_secs(&self) -> u64 {
        match &self.clock {
            Some(clock) => clock(),
            None => SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
        }
    }

    fn resolve_active_generation(
        &self,
        scope: &DeploymentScope,
    ) -> DeployResult<Arc<ActiveGeneration>> {
        let slots = self.active_slots.read().unwrap_or_else(|e| e.into_inner());
        slots.get(scope).cloned().ok_or_else(|| {
            DeployError::Runtime(format!("deployment scope `{scope}` is not active"))
        })
    }

    fn acquire_scope_mutex(&self, scope: &DeploymentScope) -> DeployResult<Arc<AsyncMutex<()>>> {
        let mut locks = self.scope_locks.write().unwrap_or_else(|e| e.into_inner());
        locks.retain(|_, weak| weak.strong_count() > 0);
        if let Some(existing) = locks.get(scope).and_then(Weak::upgrade) {
            return Ok(existing);
        }
        if locks.len() >= self.max_scope_locks {
            return Err(DeployError::Runtime(format!(
                "concurrent deploy scope lock table reached capacity ({})",
                self.max_scope_locks
            )));
        }
        let mutex = Arc::new(AsyncMutex::new(()));
        locks.insert(scope.clone(), Arc::downgrade(&mutex));
        Ok(mutex)
    }

    pub(super) async fn run_blocking<F, T>(&self, task: F) -> DeployResult<T>
    where
        F: FnOnce() -> DeployResult<T> + Send + 'static,
        T: Send + 'static,
    {
        tokio::task::spawn_blocking(task)
            .await
            .map_err(|err| DeployError::Runtime(format!("blocking i/o task join failed: {err}")))?
    }

    async fn execute_stop(
        &self,
        scope_guard: OwnedMutexGuard<()>,
        scope: &DeploymentScope,
        deploy_seq: u64,
        auth_digest_hex: String,
        now: u64,
        cancel: Option<CancellationSignal>,
    ) -> DeployResult<DeployReceipt> {
        // 提交前最终取消裁决点：未进入写盘前取消直接返回，绝不产生副作用。
        if cancel
            .as_ref()
            .is_some_and(CancellationSignal::is_cancelled)
        {
            return Err(DeployError::Runtime(
                "stop cancelled before commit".to_string(),
            ));
        }

        let journal = self.journal.clone();
        let active_slots = Arc::clone(&self.active_slots);
        let s = scope.clone();

        // 将 `OwnedMutexGuard` 与 `active_slots` 整体移入不可取消的后台任务：
        // 即使外层 Future 因 M4 50ms 取消宽限期被 drop，磁盘落盘与内存移除+在途取消仍 100% 原子一致。
        let commit_task = tokio::spawn(async move {
            let _guard = scope_guard;
            let s_io = s.clone();
            let receipt = tokio::task::spawn_blocking(move || -> DeployResult<DeployReceipt> {
                let current = journal.load_scope(&s_io)?;
                let prev_ref = current.module_state.retained_ref();
                let stopped_state = ModuleRuntimeState::Stopped {
                    last_artifact_sha256: prev_ref.as_ref().map(|r| r.artifact_sha256.clone()),
                    last_manifest_sha256: prev_ref.map(|r| r.manifest_sha256),
                    stopped_at_unix_secs: now,
                };
                if let SequenceDecision::IdempotentRetry(receipt) = journal.begin_pending(
                    &s_io,
                    deploy_seq,
                    auth_digest_hex,
                    DeployAction::Stop {},
                    now,
                )? {
                    return Ok(*receipt);
                }
                let step = journal
                    .advance_pending_phase(&s_io, deploy_seq, CommitPhase::Verified)
                    .and_then(|()| {
                        journal.commit_receipt(
                            &s_io,
                            deploy_seq,
                            DeployOutcome::Succeeded,
                            stopped_state,
                            now,
                        )
                    });
                match step {
                    Ok(r) => Ok(r),
                    Err(err) => {
                        journal.commit_rollback(&s_io, deploy_seq, err.to_string(), now)?;
                        Err(err)
                    }
                }
            })
            .await
            .map_err(|err| DeployError::Runtime(format!("stop commit join failed: {err}")))??;

            let removed = {
                let mut slots = active_slots.write().unwrap_or_else(|e| e.into_inner());
                slots.remove(&s)
            };
            if let Some(old_gen) = removed {
                old_gen.abort_immediately();
            }
            Ok(receipt)
        });

        commit_task
            .await
            .map_err(|err| DeployError::Runtime(format!("stop critical task join: {err}")))?
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_activation(
        &self,
        scope_guard: OwnedMutexGuard<()>,
        scope: &DeploymentScope,
        trust_snapshot: LocalTrustRoot,
        initial_trust_epoch: u64,
        signed_auth: SignedDeploymentAuthorization,
        verified_auth: VerifiedAuthorization,
        req_manifest: Option<SignedArtifactManifest>,
        req_wasm_bytes: Option<Bytes>,
        now: u64,
        cancel: Option<CancellationSignal>,
    ) -> DeployResult<DeployReceipt> {
        let deploy_seq = verified_auth.authorization.deploy_seq;
        let action = verified_auth.authorization.action.clone();
        let target_art = action
            .target_artifact_sha256()
            .ok_or_else(|| DeployError::InvalidEnvelope("missing artifact_sha256".to_string()))?
            .to_string();
        let target_man = action
            .target_manifest_sha256()
            .ok_or_else(|| DeployError::InvalidEnvelope("missing manifest_sha256".to_string()))?
            .to_string();
        let (probe_path, probe_expected_status) = action
            .probe_spec()
            .map(|(p, s)| (p.to_string(), s))
            .ok_or_else(|| DeployError::InvalidEnvelope("missing probe spec".to_string()))?;

        // 活跃作用域预算前置检查。
        {
            let slots = self.active_slots.read().unwrap_or_else(|e| e.into_inner());
            if !slots.contains_key(scope) && slots.len() >= self.max_active_scopes {
                return Err(DeployError::CapabilityCeilingExceeded(format!(
                    "active deployment scopes reached limit ({})",
                    self.max_active_scopes
                )));
            }
        }

        // 动作级输入与持久化目标合法性前置校验。
        let scope_state = self
            .run_blocking({
                let journal = self.journal.clone();
                let s = scope.clone();
                move || journal.load_scope(&s)
            })
            .await?;
        validate_action_input_and_target(
            &action,
            &scope_state,
            &target_art,
            &target_man,
            req_manifest.is_some(),
            req_wasm_bytes.is_some(),
        )?;

        // 开启持久化事务（此后任何失败均按 C3 落盘 `DeployOutcome::RolledBack` 并严格传播写盘错）。
        let begin_decision = self
            .run_blocking({
                let journal = self.journal.clone();
                let s = scope.clone();
                let digest = verified_auth.auth_digest_hex.clone();
                let act = action.clone();
                move || journal.begin_pending(&s, deploy_seq, digest, act, now)
            })
            .await?;
        if let SequenceDecision::IdempotentRetry(receipt) = begin_decision {
            return Ok(*receipt);
        }

        // 阶段 1：准备制品并持有暂存守卫或 RAII Pin 守卫，完成完整验签、绑定与上限裁决。
        let prepared = self
            .prepare_and_verify_candidate(
                &trust_snapshot,
                &verified_auth,
                &target_art,
                &target_man,
                req_manifest,
                req_wasm_bytes,
                now,
            )
            .await;
        let (raw_wasm, signed_manifest, plan, staged_guard, pin_guard) = match prepared {
            Ok(v) => v,
            Err(err) => {
                self.commit_rollback_durable(scope, deploy_seq, &err.to_string())
                    .await?;
                return Err(err);
            }
        };

        if let Err(err) = self
            .run_blocking({
                let journal = self.journal.clone();
                let s = scope.clone();
                move || journal.advance_pending_phase(&s, deploy_seq, CommitPhase::Verified)
            })
            .await
        {
            drop(staged_guard);
            drop(pin_guard);
            self.commit_rollback_durable(scope, deploy_seq, &err.to_string())
                .await?;
            return Err(err);
        }

        // 阶段 2：构建候选代际独立配额运行时、原始字节编译与无凭据探活（可响应取消）。
        let gen_res = ActiveGeneration::build_and_probe(
            &self.base_runtime_config,
            &self.dns_resolver,
            &self.host_io,
            &plan,
            raw_wasm.clone(),
            deploy_seq,
            now,
            &probe_path,
            probe_expected_status,
            self.probe_timeout,
            cancel.clone(),
        )
        .await;
        let candidate_gen = match gen_res {
            Ok(g) => g,
            Err(err) => {
                drop(staged_guard);
                drop(pin_guard);
                self.commit_rollback_durable(scope, deploy_seq, &err.to_string())
                    .await?;
                return Err(err);
            }
        };

        // 阶段 3：提交前最终信任代际与有效期复检（阻断探活期间密钥吊销或授权/清单过期）。
        let final_now = self.now_unix_secs();
        if let Err(err) = self.revalidate_before_commit(
            initial_trust_epoch,
            &signed_auth,
            &signed_manifest,
            &raw_wasm,
            final_now,
        ) {
            drop(candidate_gen);
            drop(staged_guard);
            drop(pin_guard);
            self.commit_rollback_durable(scope, deploy_seq, &err.to_string())
                .await?;
            return Err(err);
        }

        // 提交前最终取消裁决点：跨过此处即进入不可中断原子提交临界区。
        if cancel
            .as_ref()
            .is_some_and(CancellationSignal::is_cancelled)
        {
            drop(candidate_gen);
            drop(staged_guard);
            drop(pin_guard);
            self.commit_rollback_durable(scope, deploy_seq, "deployment cancelled before commit")
                .await?;
            return Err(DeployError::Runtime(
                "deployment cancelled before commit".to_string(),
            ));
        }

        // 阶段 4：将 `OwnedMutexGuard` 与 `candidate_gen` 整体移入不可取消后台提交任务，
        // 原子完成磁盘提交与内存 `active_slots` 切流（消除外层 Future Drop 账实分裂）。
        self.commit_activation_critical_section(
            scope_guard,
            scope,
            deploy_seq,
            candidate_gen,
            &signed_auth,
            &signed_manifest,
            &plan,
            staged_guard,
            pin_guard,
            final_now,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn prepare_and_verify_candidate(
        &self,
        trust_root: &LocalTrustRoot,
        verified_auth: &VerifiedAuthorization,
        target_art: &str,
        target_man: &str,
        req_manifest: Option<SignedArtifactManifest>,
        req_wasm_bytes: Option<Bytes>,
        now: u64,
    ) -> DeployResult<(
        Bytes,
        SignedArtifactManifest,
        EnforcedDeploymentPlan,
        Option<StagedArtifactGuard>,
        Option<ArtifactPinGuard>,
    )> {
        let (raw_wasm, signed_manifest, staged_guard, pin_guard) = if let Some(wasm_bytes) =
            req_wasm_bytes
        {
            let manifest = req_manifest.ok_or_else(|| {
                DeployError::InvalidEnvelope(
                    "wasm_bytes provided without signed artifact manifest".to_string(),
                )
            })?;
            let staging = self.staging.clone();
            let bytes_clone = wasm_bytes.clone();
            let guard = self
                .run_blocking(move || staging.stage_raw_component(&bytes_clone))
                .await?;
            (wasm_bytes, manifest, Some(guard), None)
        } else {
            let staging = self.staging.clone();
            let art = target_art.to_string();
            let man = target_man.to_string();
            let (stored_wasm, stored_manifest, pin) = self
                .run_blocking(move || staging.load_artifact_pair(&art, &man))
                .await?;
            if let Some(provided) = req_manifest {
                if provided != stored_manifest {
                    return Err(DeployError::ArtifactConflict(
                        "provided manifest differs from stored immutable manifest for manifest_sha256"
                            .to_string(),
                    ));
                }
            }
            (Bytes::from(stored_wasm), stored_manifest, None, Some(pin))
        };

        let verified_artifact =
            verify_artifact_manifest(trust_root, &signed_manifest, &raw_wasm, now)?;
        verify_artifact_binding(&verified_artifact, verified_auth)?;
        let plan = enforce_ceiling(
            &verified_artifact.manifest,
            &verified_auth.authorization,
            &self.ceiling,
        )?;
        Ok((raw_wasm, signed_manifest, plan, staged_guard, pin_guard))
    }
}
