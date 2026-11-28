use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use crate::audit::AuditError;
use crate::core::error::{KastronError, KastronResult};
use crate::core::router::{BuildError, MAX_TIMEOUT_DURATION};
use crate::module::{ModuleError, ModuleShutdownReport};

pub mod lease;
pub mod publisher;
pub mod service;
pub mod snapshot;

pub use lease::{SnapshotDrainSignal, SnapshotLease, SnapshotLeaseTracker};
pub use publisher::{PublishHandle, SnapshotPublisher};
pub use service::ReloadableKastronService;
pub use snapshot::{RuntimeSnapshot, SnapshotCandidate, SnapshotVersion};

pub const DEFAULT_SNAPSHOT_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_FORCE_CANCEL_GRACE: Duration = Duration::from_millis(200);
pub const DEFAULT_MODULE_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

/// 候选快照探活回调的 dyn-safe 异步返回类型。
pub type ProbeFuture<'a> = Pin<Box<dyn Future<Output = KastronResult<()>> + Send + 'a>>;

/// 候选快照切换前探活回调句柄。
pub type SnapshotProbe = Arc<dyn for<'a> Fn(&'a RuntimeSnapshot) -> ProbeFuture<'a> + Send + Sync>;

/// 热发布排空与模块停机超时策略。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReloadConfig {
    pub drain_timeout: Duration,
    pub force_cancel_grace: Duration,
    pub module_shutdown_timeout: Duration,
}

impl Default for ReloadConfig {
    fn default() -> Self {
        Self {
            drain_timeout: DEFAULT_SNAPSHOT_DRAIN_TIMEOUT,
            force_cancel_grace: DEFAULT_FORCE_CANCEL_GRACE,
            module_shutdown_timeout: DEFAULT_MODULE_SHUTDOWN_TIMEOUT,
        }
    }
}

impl ReloadConfig {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_drain_timeout(mut self, timeout: Duration) -> Self {
        self.drain_timeout = timeout.min(MAX_TIMEOUT_DURATION);
        self
    }

    pub fn with_force_cancel_grace(mut self, grace: Duration) -> Self {
        self.force_cancel_grace = grace.min(MAX_TIMEOUT_DURATION);
        self
    }

    pub fn with_module_shutdown_timeout(mut self, timeout: Duration) -> Self {
        self.module_shutdown_timeout = timeout.min(MAX_TIMEOUT_DURATION);
        self
    }
}

/// 旧快照排空终态。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DrainOutcome {
    /// 所有在途请求、流式响应与升级连接在 `drain_timeout` 内自然归零，模块已安全停机。
    Clean,
    /// 达到 `drain_timeout` 后触发强制取消信号并在 `force_cancel_grace` 内全部归零，模块已安全停机。
    TimedOutForced {
        active_at_timeout: usize,
        remaining_after_grace: usize,
    },
    /// 宽限期结束后仍有残余活跃租约未释放：已跳过提前 `on_shutdown`，由延迟回收任务等待租约归零后再安全停机模块。
    TimedOutUnconverged {
        active_at_timeout: usize,
        remaining_after_grace: usize,
    },
    /// 排空后台任务异常退出或被意外中止（绝不伪装为成功或零残余强收）。
    TaskFailed {
        remaining_leases: usize,
        reason: String,
    },
}

/// 单个退役快照的完整排空与停机报告。
#[derive(Clone, Debug)]
pub struct DrainReport {
    pub retired_version: SnapshotVersion,
    pub outcome: DrainOutcome,
    pub module_shutdown: ModuleShutdownReport,
    /// 若宽限期后仍有残余租约，模块停机已挂起延迟执行，此时为 `true`。
    pub module_shutdown_deferred: bool,
    /// 本次排空的停机审计事件是否已确认落盘。
    pub audit_persisted: bool,
    /// 报告产出时审计序列器中仍滞留的待补审计事件数量。
    pub pending_audit_events: usize,
}

/// 热发布构建、初始化、配置校验、探活与审计提交错误（无 `panic!`）。
#[derive(Clone, Debug)]
pub enum ReloadError {
    Build(BuildError),
    Module(ModuleError),
    ProbeFailed {
        version: SnapshotVersion,
        source: KastronError,
    },
    AuditFailed {
        version: SnapshotVersion,
        source: AuditError,
    },
    UnsupportedConfigChange {
        field: &'static str,
        baseline: String,
        candidate: String,
    },
    VersionExhausted {
        current: SnapshotVersion,
    },
    RouteRegistrationPanicked {
        module: String,
    },
    PublisherShuttingDown,
}

impl From<BuildError> for ReloadError {
    fn from(err: BuildError) -> Self {
        Self::Build(err)
    }
}

impl From<ModuleError> for ReloadError {
    fn from(err: ModuleError) -> Self {
        Self::Module(err)
    }
}

impl fmt::Display for ReloadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Build(err) => write!(f, "snapshot route/config preflight failed: {err}"),
            Self::Module(err) => write!(f, "snapshot module lifecycle failed: {err}"),
            Self::ProbeFailed { version, source } => {
                write!(f, "candidate snapshot {version} probe failed: {source}")
            }
            Self::AuditFailed { version, source } => write!(
                f,
                "candidate snapshot {version} rejected because audit persistence failed: {source}"
            ),
            Self::UnsupportedConfigChange {
                field,
                baseline,
                candidate,
            } => write!(
                f,
                "connection-level config '{field}' cannot be hot-reloaded (baseline={baseline}, candidate={candidate})"
            ),
            Self::VersionExhausted { current } => {
                write!(f, "snapshot version space exhausted at {current}")
            }
            Self::RouteRegistrationPanicked { module } => write!(
                f,
                "module '{module}' panicked during register_routes (sanitized)"
            ),
            Self::PublisherShuttingDown => {
                f.write_str("snapshot publisher is shutting down and cannot accept new releases")
            }
        }
    }
}

impl std::error::Error for ReloadError {}
