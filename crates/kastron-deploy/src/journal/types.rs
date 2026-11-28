//! 持久化提交日志与 C3 生命周期状态机的全部序列化数据模型。

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::ceiling::EffectiveLimits;
use crate::trust::verify::{
    DeployAction, DeploymentScope, RequestedCapabilities, SignedDeploymentAuthorization,
};

/// 持久化 scope 日志 schema 版本号。
pub const SCOPE_JOURNAL_SCHEMA_VERSION: u32 = 1;
/// 默认每个 scope 在有界回执缓存中保留的近期已提交记录数。
pub const DEFAULT_MAX_COMMITTED_HISTORY: usize = 64;
/// 默认每个 scope 保留的可回滚历史激活目标数上限。
pub const DEFAULT_MAX_ROLLBACK_TARGETS: usize = 16;

/// 内容寻址制品与独立清单摘要对（用于回滚目标校验、GC 保护与 RAII Pin）。
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactManifestRef {
    pub artifact_sha256: String,
    pub manifest_sha256: String,
}

impl ArtifactManifestRef {
    pub fn new(artifact_sha256: impl Into<String>, manifest_sha256: impl Into<String>) -> Self {
        Self {
            artifact_sha256: artifact_sha256.into(),
            manifest_sha256: manifest_sha256.into(),
        }
    }
}

/// 两级制品保留策略，防止历史 `rollback_targets` 占满槽位导致连续升级自锁死。
///
/// - `hard_protected`：当前 `Running`、`Stopped.last_*`、`in_progress.previous_state` 及调用方在线槽位；
///   硬保护与 `PinRegistry` 占满 `max_retained_artifacts` 时 fail-closed 返回 `StagingQuotaExceeded`。
/// - `soft_ordered_oldest_first`：非硬保护的历史 `rollback_targets`（最老在前）；
///   GC 优先清理完全无引用的孤儿制品，仍超配额时按最老优先滚动淘汰软保留制品。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ArtifactRetentionTiers {
    pub hard_protected: BTreeSet<ArtifactManifestRef>,
    pub soft_ordered_oldest_first: Vec<ArtifactManifestRef>,
}

/// 单次部署事务的持久化终态结果（满足 C3 幂等回执语义）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case", deny_unknown_fields)]
pub enum DeployOutcome {
    Succeeded,
    RolledBack { reason: String },
    AbortedOnRecovery { reason: String },
}

/// 单个 `DeploymentScope` 持久化的模块运行态与完整恢复证据。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum ModuleRuntimeState {
    Stopped {
        last_artifact_sha256: Option<String>,
        last_manifest_sha256: Option<String>,
        stopped_at_unix_secs: u64,
    },
    Running {
        artifact_sha256: String,
        manifest_sha256: String,
        deploy_seq: u64,
        activated_at_unix_secs: u64,
        /// 触发本次激活的原始签名部署授权，用于重启恢复时重验授权者未吊销与不扩权。
        signed_authorization: Box<SignedDeploymentAuthorization>,
        approved_capabilities: RequestedCapabilities,
        approved_limits: EffectiveLimits,
    },
    Quarantined {
        artifact_sha256: String,
        manifest_sha256: String,
        deploy_seq: u64,
        reason: String,
        quarantined_at_unix_secs: u64,
    },
}

impl ModuleRuntimeState {
    /// 构造初始空停止态（尚未部署过任何制品）。
    pub fn initial_stopped() -> Self {
        Self::Stopped {
            last_artifact_sha256: None,
            last_manifest_sha256: None,
            stopped_at_unix_secs: 0,
        }
    }

    /// 提取该运行态当前关联的制品与清单引用（`Running` 或带停止前版本的 `Stopped`）。
    pub fn retained_ref(&self) -> Option<ArtifactManifestRef> {
        match self {
            Self::Running {
                artifact_sha256,
                manifest_sha256,
                ..
            } => Some(ArtifactManifestRef::new(
                artifact_sha256.clone(),
                manifest_sha256.clone(),
            )),
            Self::Stopped {
                last_artifact_sha256: Some(art),
                last_manifest_sha256: Some(man),
                ..
            } => Some(ArtifactManifestRef::new(art.clone(), man.clone())),
            Self::Stopped { .. } | Self::Quarantined { .. } => None,
        }
    }
}

/// 进行中部署事务的持久化检查点阶段（强制单步推进：`Staged -> Verified -> Probed`）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommitPhase {
    Staged,
    Verified,
    Probed,
}

/// 持久化中的未完成部署事务记录，用于在崩溃重启后精确回滚至 `previous_state`。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingDeployRecord {
    pub deploy_seq: u64,
    pub auth_digest_hex: String,
    pub action: DeployAction,
    pub phase: CommitPhase,
    pub previous_state: ModuleRuntimeState,
    pub started_at_unix_secs: u64,
}

/// 单次已提交部署的幂等回执（覆盖成功、回滚失败与崩溃恢复中止）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeployReceipt {
    pub scope: DeploymentScope,
    pub deploy_seq: u64,
    pub auth_digest_hex: String,
    pub action: DeployAction,
    pub outcome: DeployOutcome,
    pub resulting_state: ModuleRuntimeState,
    pub committed_at_unix_secs: u64,
}

/// 历史回执缓存中的 `(deploy_seq -> CommittedRecord)` 条目。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommittedRecord {
    pub auth_digest_hex: String,
    pub receipt: DeployReceipt,
}

/// 单个 `DeploymentScope` 对应的持久化提交日志状态文件结构。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeJournalState {
    pub schema_version: u32,
    pub scope: DeploymentScope,
    pub last_committed_seq: u64,
    pub module_state: ModuleRuntimeState,
    pub in_progress: Option<PendingDeployRecord>,
    /// 永不裁剪的全历史 `(deploy_seq -> auth_digest_hex)` 映射，彻底杜绝历史淘汰后退化为 `SequenceReplay`。
    pub seen_seq_digests: BTreeMap<u64, String>,
    /// 有界回执缓存（用于同序号同摘要幂等重试返回完整回执）。
    pub committed_history: BTreeMap<u64, CommittedRecord>,
    /// 本 scope 历史成功激活过的有界 `(artifact_sha256, manifest_sha256)` 列表，用于校验 `Rollback` 目标合法性。
    pub rollback_targets: Vec<ArtifactManifestRef>,
}

impl ScopeJournalState {
    pub(crate) fn new(scope: DeploymentScope) -> Self {
        Self {
            schema_version: SCOPE_JOURNAL_SCHEMA_VERSION,
            scope,
            last_committed_seq: 0,
            module_state: ModuleRuntimeState::initial_stopped(),
            in_progress: None,
            seen_seq_digests: BTreeMap::new(),
            committed_history: BTreeMap::new(),
            rollback_targets: Vec::new(),
        }
    }

    /// 检查 `(artifact_sha256, manifest_sha256)` 是否属于本 scope 已成功激活过的合法回滚目标。
    pub fn contains_rollback_target(&self, artifact_sha256: &str, manifest_sha256: &str) -> bool {
        self.rollback_targets
            .iter()
            .any(|r| r.artifact_sha256 == artifact_sha256 && r.manifest_sha256 == manifest_sha256)
    }
}

/// C3 序号判定结果。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SequenceDecision {
    /// 序号严格递增且无并发进行中事务，允许进入执行。
    Proceed,
    /// 同序号同授权摘要的幂等重试，直接返回已持久化回执（含成功、回滚或恢复中止结果）。
    IdempotentRetry(Box<DeployReceipt>),
}

/// 开机崩溃恢复中被中止并归档的未提交事务摘要。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RolledBackTransaction {
    pub scope: DeploymentScope,
    pub deploy_seq: u64,
    pub phase: CommitPhase,
    pub restored_state: ModuleRuntimeState,
}

/// 开机崩溃恢复后处于 `Running` 状态、需按当前信任根与原始授权证据重验恢复的 scope 记录。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunningScopeRecord {
    pub scope: DeploymentScope,
    pub artifact_sha256: String,
    pub manifest_sha256: String,
    pub deploy_seq: u64,
    pub activated_at_unix_secs: u64,
    pub signed_authorization: Box<SignedDeploymentAuthorization>,
    pub approved_capabilities: RequestedCapabilities,
    pub approved_limits: EffectiveLimits,
}

/// 开机崩溃恢复报告。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StartupRecoveryReport {
    pub cleaned_staging_files: usize,
    pub rolled_back_transactions: Vec<RolledBackTransaction>,
    pub running_scopes: Vec<RunningScopeRecord>,
}
