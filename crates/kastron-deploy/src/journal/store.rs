//! 按 `DeploymentScope` 隔离的部署序号作用域与崩溃可恢复提交日志（C3 严格闭环）。
//!
//! 安全不变量：
//! - 独占持有 `scopes/.journal.lock` 单写者目录锁，防止同目录双开绕过锁竞争；
//! - `seen_seq_digests` 永不裁剪：任何曾受理过的 `deploy_seq` 传入不同摘要永远返 `SequenceEquivocation`；
//! - `advance_pending_phase` 强制 `Staged -> Verified -> Probed` 严格单步推进；
//! - `reconcile_orphan_pending` 支持在持有 scope 独占锁时对异常丢弃留下的孤儿 `in_progress` 做自愈归档；
//! - `protected_artifact_ref_tiers` 明确区分硬保护与软保留历史回滚目标，防止连续升级自锁死。

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::error::{DeployError, DeployResult};
use crate::journal::rules::{
    decide_sequence, prune_receipt_cache, record_rollback_target, take_matching_pending,
    validate_commit_transition, validate_runtime_state, validate_seq_and_digest,
};
use crate::journal::types::{
    ArtifactManifestRef, ArtifactRetentionTiers, CommitPhase, CommittedRecord,
    DEFAULT_MAX_COMMITTED_HISTORY, DEFAULT_MAX_ROLLBACK_TARGETS, DeployOutcome, DeployReceipt,
    ModuleRuntimeState, PendingDeployRecord, RolledBackTransaction, RunningScopeRecord,
    SCOPE_JOURNAL_SCHEMA_VERSION, ScopeJournalState, SequenceDecision, StartupRecoveryReport,
};
use crate::journal::{
    DirectoryLockGuard, atomic_write_bytes, has_unrecovered_backup, recover_atomic_dir,
    remove_file_strict,
};
use crate::trust::verify::{DeployAction, DeploymentScope};

const JOURNAL_LOCK_FILE: &str = ".journal.lock";
const STAGING_LOCK_FILE: &str = ".staging.lock";

/// 按 `DeploymentScope` 隔离的崩溃可恢复持久化日志存储。
#[derive(Clone, Debug)]
pub struct DeployJournalStore {
    base_dir: PathBuf,
    scopes_dir: PathBuf,
    staging_dir: PathBuf,
    max_history: usize,
    max_rollback_targets: usize,
    io_lock: Arc<Mutex<()>>,
    _dir_lock: Arc<DirectoryLockGuard>,
}

impl DeployJournalStore {
    /// 打开或初始化部署提交日志目录（`max_history >= 1`，独占单写者目录锁）。
    pub fn open(base_dir: impl Into<PathBuf>, max_history: usize) -> DeployResult<Self> {
        if max_history == 0 {
            return Err(DeployError::InvalidConfig(
                "journal max_history must be >= 1".to_string(),
            ));
        }
        let base_dir = base_dir.into();
        let scopes_dir = base_dir.join("scopes");
        let staging_dir = base_dir.join("staging");
        fs::create_dir_all(&scopes_dir).map_err(|err| {
            DeployError::io("create_scopes_dir", scopes_dir.display().to_string(), err)
        })?;
        let dir_lock = DirectoryLockGuard::acquire(&scopes_dir, JOURNAL_LOCK_FILE)?;

        Ok(Self {
            base_dir,
            scopes_dir,
            staging_dir,
            max_history,
            max_rollback_targets: DEFAULT_MAX_ROLLBACK_TARGETS,
            io_lock: Arc::new(Mutex::new(())),
            _dir_lock: Arc::new(dir_lock),
        })
    }

    /// 使用默认历史保留窗口（64 条）打开日志目录。
    pub fn open_default(base_dir: impl Into<PathBuf>) -> DeployResult<Self> {
        Self::open(base_dir, DEFAULT_MAX_COMMITTED_HISTORY)
    }

    pub fn base_dir(&self) -> &Path {
        &self.base_dir
    }
    pub fn scopes_dir(&self) -> &Path {
        &self.scopes_dir
    }

    /// 读取指定 `scope` 的当前持久化状态；若存在未恢复的 `.bak` 备份文件则拒绝静默重置。
    pub fn load_scope(&self, scope: &DeploymentScope) -> DeployResult<ScopeJournalState> {
        scope.validate()?;
        let _guard = self.io_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.load_scope_locked(scope)
    }

    /// 只读评估指定 `(scope, deploy_seq, auth_digest_hex)` 的 C3 序号规则。
    pub fn evaluate_sequence(
        &self,
        scope: &DeploymentScope,
        deploy_seq: u64,
        auth_digest_hex: &str,
    ) -> DeployResult<SequenceDecision> {
        scope.validate()?;
        validate_seq_and_digest(deploy_seq, auth_digest_hex)?;
        let _guard = self.io_lock.lock().unwrap_or_else(|e| e.into_inner());
        let state = self.load_scope_locked(scope)?;
        decide_sequence(&state, deploy_seq, auth_digest_hex)
    }

    /// 在调用方已持有该 `scope` 独占串行锁（确保内存绝无并发在途事务）时，
    /// 对磁盘残留的孤儿 `in_progress` 执行自愈归档为 `DeployOutcome::RolledBack` 并落盘。
    ///
    /// 若磁盘无残留 `in_progress` 返回 `Ok(None)`；写盘失败严格向上返回 `Err`，绝不吞错。
    pub fn reconcile_orphan_pending(
        &self,
        scope: &DeploymentScope,
        reason: impl Into<String>,
        now_unix_secs: u64,
    ) -> DeployResult<Option<DeployReceipt>> {
        scope.validate()?;
        let _guard = self.io_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut state = self.load_scope_locked(scope)?;
        let Some(pending) = state.in_progress.take() else {
            return Ok(None);
        };

        let restored_state = pending.previous_state.clone();
        let receipt = DeployReceipt {
            scope: scope.clone(),
            deploy_seq: pending.deploy_seq,
            auth_digest_hex: pending.auth_digest_hex.clone(),
            action: pending.action,
            outcome: DeployOutcome::RolledBack {
                reason: reason.into(),
            },
            resulting_state: restored_state.clone(),
            committed_at_unix_secs: now_unix_secs,
        };
        state.module_state = restored_state;
        state.last_committed_seq = state.last_committed_seq.max(pending.deploy_seq);
        state
            .seen_seq_digests
            .insert(pending.deploy_seq, pending.auth_digest_hex.clone());
        state.committed_history.insert(
            pending.deploy_seq,
            CommittedRecord {
                auth_digest_hex: pending.auth_digest_hex,
                receipt: receipt.clone(),
            },
        );
        prune_receipt_cache(
            &mut state.committed_history,
            self.max_history,
            state.last_committed_seq,
        );
        self.save_scope_locked(&state)?;
        Ok(Some(receipt))
    }

    /// 原子执行序号校验并开启一条 `Staged` 阶段的未完成事务，同时将 `(deploy_seq -> digest)` 写入永久防歧义索引。
    pub fn begin_pending(
        &self,
        scope: &DeploymentScope,
        deploy_seq: u64,
        auth_digest_hex: String,
        action: DeployAction,
        started_at_unix_secs: u64,
    ) -> DeployResult<SequenceDecision> {
        scope.validate()?;
        action.validate()?;
        validate_seq_and_digest(deploy_seq, &auth_digest_hex)?;

        let _guard = self.io_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut state = self.load_scope_locked(scope)?;
        if let SequenceDecision::IdempotentRetry(receipt) =
            decide_sequence(&state, deploy_seq, &auth_digest_hex)?
        {
            return Ok(SequenceDecision::IdempotentRetry(receipt));
        }

        state
            .seen_seq_digests
            .insert(deploy_seq, auth_digest_hex.clone());
        state.in_progress = Some(PendingDeployRecord {
            deploy_seq,
            auth_digest_hex,
            action,
            phase: CommitPhase::Staged,
            previous_state: state.module_state.clone(),
            started_at_unix_secs,
        });
        self.save_scope_locked(&state)?;
        Ok(SequenceDecision::Proceed)
    }

    /// 严格单步推进进行中事务阶段：仅允许 `Staged -> Verified` 与 `Verified -> Probed`。
    pub fn advance_pending_phase(
        &self,
        scope: &DeploymentScope,
        deploy_seq: u64,
        next_phase: CommitPhase,
    ) -> DeployResult<()> {
        scope.validate()?;
        let _guard = self.io_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut state = self.load_scope_locked(scope)?;
        let mut pending = take_matching_pending(&mut state, scope, deploy_seq)?;
        let valid_step = matches!(
            (pending.phase, next_phase),
            (CommitPhase::Staged, CommitPhase::Verified)
                | (CommitPhase::Verified, CommitPhase::Probed)
        );
        if !valid_step {
            let current = pending.phase;
            state.in_progress = Some(pending);
            return Err(DeployError::InvalidEnvelope(format!(
                "illegal commit phase transition: {current:?} -> {next_phase:?} (must advance strictly Staged -> Verified -> Probed)"
            )));
        }
        pending.phase = next_phase;
        state.in_progress = Some(pending);
        self.save_scope_locked(&state)
    }

    /// 原子提交进行中事务终态（`Succeeded` / `RolledBack` / `AbortedOnRecovery`），
    /// 强制校验动作、阶段、序号与终态一致性，单次刷盘推进水位并归档回执（不删 `seen_seq_digests`）。
    pub fn commit_receipt(
        &self,
        scope: &DeploymentScope,
        deploy_seq: u64,
        outcome: DeployOutcome,
        resulting_state: ModuleRuntimeState,
        committed_at_unix_secs: u64,
    ) -> DeployResult<DeployReceipt> {
        scope.validate()?;
        validate_runtime_state(&resulting_state)?;

        let _guard = self.io_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut state = self.load_scope_locked(scope)?;
        let pending = take_matching_pending(&mut state, scope, deploy_seq)?;

        if let Err(err) = validate_commit_transition(&pending, &outcome, &resulting_state) {
            state.in_progress = Some(pending);
            return Err(err);
        }

        let receipt = DeployReceipt {
            scope: scope.clone(),
            deploy_seq,
            auth_digest_hex: pending.auth_digest_hex.clone(),
            action: pending.action.clone(),
            outcome: outcome.clone(),
            resulting_state: resulting_state.clone(),
            committed_at_unix_secs,
        };

        if matches!(outcome, DeployOutcome::Succeeded) {
            if let ModuleRuntimeState::Running {
                artifact_sha256,
                manifest_sha256,
                ..
            } = &resulting_state
            {
                record_rollback_target(
                    &mut state.rollback_targets,
                    ArtifactManifestRef::new(artifact_sha256.clone(), manifest_sha256.clone()),
                    self.max_rollback_targets,
                );
            }
        }

        state.last_committed_seq = state.last_committed_seq.max(deploy_seq);
        state.module_state = resulting_state;
        state
            .seen_seq_digests
            .insert(deploy_seq, pending.auth_digest_hex.clone());
        state.committed_history.insert(
            deploy_seq,
            CommittedRecord {
                auth_digest_hex: pending.auth_digest_hex,
                receipt: receipt.clone(),
            },
        );
        prune_receipt_cache(
            &mut state.committed_history,
            self.max_history,
            state.last_committed_seq,
        );

        self.save_scope_locked(&state)?;
        Ok(receipt)
    }

    /// 将当前进行中事务按 C3 规则以 `DeployOutcome::RolledBack` 落盘终结（保持 `previous_state` 并持久化回执）。
    pub fn commit_rollback(
        &self,
        scope: &DeploymentScope,
        deploy_seq: u64,
        reason: impl Into<String>,
        committed_at_unix_secs: u64,
    ) -> DeployResult<DeployReceipt> {
        let state = self.load_scope(scope)?;
        let prev = state
            .in_progress
            .as_ref()
            .filter(|p| p.deploy_seq == deploy_seq)
            .map(|p| p.previous_state.clone())
            .ok_or_else(|| DeployError::NoTransactionInProgress {
                scope: scope.to_string(),
            })?;
        self.commit_receipt(
            scope,
            deploy_seq,
            DeployOutcome::RolledBack {
                reason: reason.into(),
            },
            prev,
            committed_at_unix_secs,
        )
    }

    /// 将指定 scope 持久化落盘为 `Quarantined` 隔离态，保留序号水位、防歧义映射与历史回执，
    /// 并移除该被隔离制品对应的回滚目标引用。
    pub fn mark_quarantined(
        &self,
        scope: &DeploymentScope,
        reason: impl Into<String>,
        quarantined_at_unix_secs: u64,
    ) -> DeployResult<ModuleRuntimeState> {
        scope.validate()?;
        let _guard = self.io_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut state = self.load_scope_locked(scope)?;

        let (artifact_sha256, manifest_sha256, deploy_seq) = match &state.module_state {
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
            } => (
                artifact_sha256.clone(),
                manifest_sha256.clone(),
                *deploy_seq,
            ),
            ModuleRuntimeState::Stopped { .. } => {
                return Err(DeployError::InvalidEnvelope(format!(
                    "cannot quarantine scope {scope} in Stopped state"
                )));
            }
        };

        state.rollback_targets.retain(|r| {
            !(r.artifact_sha256 == artifact_sha256 && r.manifest_sha256 == manifest_sha256)
        });
        let quarantined = ModuleRuntimeState::Quarantined {
            artifact_sha256,
            manifest_sha256,
            deploy_seq,
            reason: reason.into(),
            quarantined_at_unix_secs,
        };
        state.module_state = quarantined.clone();
        self.save_scope_locked(&state)?;
        Ok(quarantined)
    }

    /// 收集两级制品保护集合：
    /// - `hard_protected`：`Running`、`Stopped.last_*` 与 `in_progress.previous_state`；
    /// - `soft_ordered_oldest_first`：非硬保护的 `rollback_targets`（按最老优先保序去重）。
    pub fn protected_artifact_ref_tiers(&self) -> DeployResult<ArtifactRetentionTiers> {
        let _guard = self.io_lock.lock().unwrap_or_else(|e| e.into_inner());
        let states = self.load_all_scopes_locked()?;

        let mut hard_protected = BTreeSet::new();
        for state in &states {
            hard_protected.extend(state.module_state.retained_ref());
            hard_protected.extend(
                state
                    .in_progress
                    .as_ref()
                    .and_then(|p| p.previous_state.retained_ref()),
            );
        }

        let mut soft_seen = BTreeSet::new();
        let mut soft_ordered_oldest_first = Vec::new();
        for state in states {
            for target in state.rollback_targets {
                if !hard_protected.contains(&target) && soft_seen.insert(target.clone()) {
                    soft_ordered_oldest_first.push(target);
                }
            }
        }

        Ok(ArtifactRetentionTiers {
            hard_protected,
            soft_ordered_oldest_first,
        })
    }

    /// 返回当前全部硬保护制品引用集合（`Running`、`Stopped.last_*` 与 `in_progress.previous_state`）。
    ///
    /// 历史回滚目标归属软保留层级，请使用 `protected_artifact_ref_tiers()` 获取完整两级保护。
    pub fn protected_artifact_refs(&self) -> DeployResult<BTreeSet<ArtifactManifestRef>> {
        Ok(self.protected_artifact_ref_tiers()?.hard_protected)
    }

    /// 返回全部硬保护制品的 `artifact_sha256` 集合（兼容辅助）。
    pub fn active_artifact_digests(&self) -> DeployResult<BTreeSet<String>> {
        Ok(self
            .protected_artifact_refs()?
            .into_iter()
            .map(|r| r.artifact_sha256)
            .collect())
    }

    /// 开机崩溃恢复：严格恢复原子替换备份与清理孤儿暂存，将未完成事务以 `AbortedOnRecovery` 归档，
    /// 返回所有 `Running` scope 的完整恢复证据。
    pub fn recover_on_startup(&self) -> DeployResult<StartupRecoveryReport> {
        let _guard = self.io_lock.lock().unwrap_or_else(|e| e.into_inner());
        let cleaned_staging_files = clear_staging_orphans(&self.staging_dir)?;
        let _ = recover_atomic_dir(&self.scopes_dir)?;

        let mut rolled_back_transactions = Vec::new();
        let mut running_scopes = Vec::new();
        for mut state in self.load_all_scopes_locked()? {
            if let Some(pending) = state.in_progress.take() {
                let reason = format!(
                    "aborted unfinished transaction at phase {:?} during startup recovery",
                    pending.phase
                );
                let restored_state = pending.previous_state.clone();
                let receipt = DeployReceipt {
                    scope: state.scope.clone(),
                    deploy_seq: pending.deploy_seq,
                    auth_digest_hex: pending.auth_digest_hex.clone(),
                    action: pending.action.clone(),
                    outcome: DeployOutcome::AbortedOnRecovery { reason },
                    resulting_state: restored_state.clone(),
                    committed_at_unix_secs: pending.started_at_unix_secs,
                };
                state.module_state = restored_state.clone();
                state.last_committed_seq = state.last_committed_seq.max(pending.deploy_seq);
                state
                    .seen_seq_digests
                    .insert(pending.deploy_seq, pending.auth_digest_hex.clone());
                state.committed_history.insert(
                    pending.deploy_seq,
                    CommittedRecord {
                        auth_digest_hex: pending.auth_digest_hex,
                        receipt,
                    },
                );
                prune_receipt_cache(
                    &mut state.committed_history,
                    self.max_history,
                    state.last_committed_seq,
                );
                self.save_scope_locked(&state)?;
                rolled_back_transactions.push(RolledBackTransaction {
                    scope: state.scope.clone(),
                    deploy_seq: pending.deploy_seq,
                    phase: pending.phase,
                    restored_state,
                });
            }

            if let ModuleRuntimeState::Running {
                artifact_sha256,
                manifest_sha256,
                deploy_seq,
                activated_at_unix_secs,
                signed_authorization,
                approved_capabilities,
                approved_limits,
            } = state.module_state
            {
                running_scopes.push(RunningScopeRecord {
                    scope: state.scope,
                    artifact_sha256,
                    manifest_sha256,
                    deploy_seq,
                    activated_at_unix_secs,
                    signed_authorization,
                    approved_capabilities,
                    approved_limits,
                });
            }
        }
        rolled_back_transactions.sort_by(|a, b| a.scope.cmp(&b.scope));
        running_scopes.sort_by(|a, b| a.scope.cmp(&b.scope));
        Ok(StartupRecoveryReport {
            cleaned_staging_files,
            rolled_back_transactions,
            running_scopes,
        })
    }

    fn scope_file_path(&self, scope: &DeploymentScope) -> PathBuf {
        self.scopes_dir
            .join(format!("{}.json", scope.storage_key()))
    }

    fn load_scope_locked(&self, scope: &DeploymentScope) -> DeployResult<ScopeJournalState> {
        let path = self.scope_file_path(scope);
        if !path.exists() {
            if has_unrecovered_backup(&path)? {
                return Err(DeployError::JournalCorrupted(format!(
                    "scope `{scope}` primary journal missing while unrecovered `.bak` exists; run startup recovery first"
                )));
            }
            return Ok(ScopeJournalState::new(scope.clone()));
        }
        let state = read_scope_file(&path)?;
        if state.scope != *scope {
            return Err(DeployError::ScopeMismatch {
                expected: scope.to_string(),
                actual: state.scope.to_string(),
            });
        }
        Ok(state)
    }

    fn load_all_scopes_locked(&self) -> DeployResult<Vec<ScopeJournalState>> {
        if !self.scopes_dir.exists() {
            return Ok(Vec::new());
        }
        let dir_str = self.scopes_dir.display().to_string();
        let mut states = Vec::new();
        for entry in fs::read_dir(&self.scopes_dir)
            .map_err(|e| DeployError::io("read_scopes_dir", &dir_str, e))?
        {
            let path = entry
                .map_err(|e| DeployError::io("read_scopes_entry", &dir_str, e))?
                .path();
            if path.is_file() && path.extension().and_then(|e| e.to_str()) == Some("json") {
                states.push(read_scope_file(&path)?);
            }
        }
        Ok(states)
    }

    fn save_scope_locked(&self, state: &ScopeJournalState) -> DeployResult<()> {
        let path = self.scope_file_path(&state.scope);
        let bytes = serde_json::to_vec_pretty(state).map_err(|err| {
            DeployError::JournalCorrupted(format!("serialize scope failed: {err}"))
        })?;
        atomic_write_bytes(&path, &bytes)
    }
}

fn clear_staging_orphans(dir: &Path) -> DeployResult<usize> {
    if !dir.exists() {
        return Ok(0);
    }
    let mut cleaned = 0usize;
    for entry in fs::read_dir(dir)
        .map_err(|err| DeployError::io("read_staging_dir", dir.display().to_string(), err))?
    {
        let path = entry
            .map_err(|err| DeployError::io("read_staging_entry", dir.display().to_string(), err))?
            .path();
        if !path.is_file() || path.file_name().and_then(|n| n.to_str()) == Some(STAGING_LOCK_FILE) {
            continue;
        }
        if remove_file_strict(&path, "remove_staging_orphan")? {
            cleaned += 1;
        }
    }
    Ok(cleaned)
}

fn read_scope_file(path: &Path) -> DeployResult<ScopeJournalState> {
    let raw = fs::read(path)
        .map_err(|err| DeployError::io("read_scope_journal", path.display().to_string(), err))?;
    let state: ScopeJournalState = serde_json::from_slice(&raw).map_err(|err| {
        DeployError::JournalCorrupted(format!(
            "corrupted scope journal `{}`: {err}",
            path.display()
        ))
    })?;
    if state.schema_version != SCOPE_JOURNAL_SCHEMA_VERSION {
        return Err(DeployError::JournalCorrupted(format!(
            "unsupported scope journal schema_version {} in `{}`",
            state.schema_version,
            path.display()
        )));
    }
    state.scope.validate()?;
    Ok(state)
}

#[cfg(test)]
#[path = "store_tests.rs"]
mod tests;
