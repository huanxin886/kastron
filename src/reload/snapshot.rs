use std::fmt;
use std::sync::Arc;

use axum::body::Body;
use http::{Request, Response};
use serde::{Deserialize, Serialize};

use crate::core::router::{KastronApp, KastronAppBuilder, KastronConfig, RouteMetadata};
use crate::core::types::RequestOutcomeStats;
use crate::http::body::KastronResponseBody;
use crate::http::edge::{EdgeRuntime, call_edge_with_lease};
use crate::module::{InitializedModules, KastronModule, ModuleError, ServiceContainer, ServiceKey};
use crate::reload::SnapshotProbe;
use crate::reload::lease::{SnapshotDrainSignal, SnapshotLease, SnapshotLeaseTracker};

/// 严格单调递增的不可变快照版本号（从 `1` 起步）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SnapshotVersion(pub u64);

impl SnapshotVersion {
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    pub const fn as_u64(self) -> u64 {
        self.0
    }

    /// 严格检查递增版本号，溢出 `u64::MAX` 时返回 `None` 而非静默饱和。
    pub const fn checked_next(self) -> Option<Self> {
        match self.0.checked_add(1) {
            Some(next) => Some(Self(next)),
            None => None,
        }
    }
}

impl fmt::Display for SnapshotVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "v{}", self.0)
    }
}

/// 不可变运行时快照整包（对外仅暴露只读元信息与受排空约束的探活入口）。
///
/// 整包绑定单一版本号、已通过静态预检的 [`KastronApp`]（路由 + 元数据 + 鉴权策略）、
/// 按拓扑序初始化完成且容器已冻结的模块集合句柄与租约追踪器；
/// 退役标记、租约签发与模块停机完全由 [`crate::reload::SnapshotPublisher`] 独占控制。
pub struct RuntimeSnapshot {
    version: SnapshotVersion,
    app: KastronApp,
    modules: InitializedModules,
    leases: SnapshotLeaseTracker,
}

impl fmt::Debug for RuntimeSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuntimeSnapshot")
            .field("version", &self.version)
            .field("route_count", &self.app.routes().len())
            .field("modules", &self.modules)
            .field("leases", &self.leases)
            .finish()
    }
}

impl RuntimeSnapshot {
    pub(crate) fn new(
        version: SnapshotVersion,
        app: KastronApp,
        modules: InitializedModules,
    ) -> Self {
        let leases = SnapshotLeaseTracker::new(version);
        Self {
            version,
            app,
            modules,
            leases,
        }
    }

    pub fn version(&self) -> SnapshotVersion {
        self.version
    }

    pub fn config(&self) -> &KastronConfig {
        self.app.config()
    }

    pub fn routes(&self) -> &[RouteMetadata] {
        self.app.routes()
    }

    pub fn routes_arc(&self) -> Arc<[RouteMetadata]> {
        self.app.routes_arc()
    }

    pub fn module_names(&self) -> Vec<&'static str> {
        self.modules.module_names()
    }

    pub fn module_count(&self) -> usize {
        self.modules.len()
    }

    /// 返回已冻结的只读服务容器（仅允许查询，发布后任何写入均返回 `ModuleError::ContainerFrozen`）。
    pub fn services(&self) -> &ServiceContainer {
        self.modules.context().services()
    }

    pub fn active_task_count(&self) -> usize {
        self.modules.context().supervisor().active_task_count()
    }

    pub fn active_leases(&self) -> usize {
        self.leases.active_leases()
    }

    pub fn is_draining(&self) -> bool {
        self.leases.is_draining()
    }

    pub fn is_force_cancelled(&self) -> bool {
        self.leases.is_force_cancelled()
    }

    /// 返回当前单个快照版本内的只读请求统计（全局跨版本累计统计请查询 `ReloadableKastronService::stats()`）。
    pub fn stats(&self) -> RequestOutcomeStats {
        self.app.version_stats()
    }

    pub fn drain_signal(&self) -> SnapshotDrainSignal {
        self.leases.drain_signal()
    }

    /// 受排空租约边界约束的候选探活派发入口。
    ///
    /// 仅当快照尚未进入退役态时原子签发租约并执行路由派发；若快照已退役则返回 `None`，
    /// 彻底封堵通过公开句柄绕过排空直接派发旧快照的缺口。
    pub async fn probe_request(
        &self,
        req: Request<Body>,
    ) -> Option<Response<KastronResponseBody<Body, SnapshotLease>>> {
        let lease = self.leases.try_acquire()?;
        let drain_signal = self.leases.drain_signal();
        let runtime = self.app.edge_runtime();
        let Ok(res) = call_edge_with_lease(runtime, req, lease, Some(drain_signal)).await;
        Some(res)
    }

    pub(crate) fn modules(&self) -> &InitializedModules {
        &self.modules
    }

    pub(crate) fn leases(&self) -> &SnapshotLeaseTracker {
        &self.leases
    }

    pub(crate) fn try_acquire_lease(&self) -> Option<SnapshotLease> {
        self.leases.try_acquire()
    }

    pub(crate) fn edge_runtime(&self) -> Arc<EdgeRuntime> {
        self.app.edge_runtime()
    }
}

/// 待发布或回切的候选快照声明。
pub struct SnapshotCandidate {
    pub(crate) builder: KastronAppBuilder<()>,
    pub(crate) modules: Vec<Arc<dyn KastronModule>>,
    pub(crate) base_services: ServiceContainer,
    pub(crate) probe: Option<SnapshotProbe>,
    pub(crate) reason: Option<String>,
}

impl fmt::Debug for SnapshotCandidate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SnapshotCandidate")
            .field("module_count", &self.modules.len())
            .field("has_probe", &self.probe.is_some())
            .field("reason", &self.reason)
            .finish()
    }
}

impl SnapshotCandidate {
    pub fn new(builder: KastronAppBuilder<()>) -> Self {
        Self {
            builder,
            modules: Vec::new(),
            base_services: ServiceContainer::new(),
            probe: None,
            reason: None,
        }
    }

    pub fn with_module<M>(mut self, module: M) -> Self
    where
        M: KastronModule,
    {
        self.modules.push(Arc::new(module));
        self
    }

    pub fn with_module_arc(mut self, module: Arc<dyn KastronModule>) -> Self {
        self.modules.push(module);
        self
    }

    pub fn with_modules<I>(mut self, modules: I) -> Self
    where
        I: IntoIterator<Item = Arc<dyn KastronModule>>,
    {
        self.modules.extend(modules);
        self
    }

    /// 预注入宿主提供的只读共享服务（拓扑校验时视为已满足依赖）。
    pub fn with_service<T>(self, key: ServiceKey, service: Arc<T>) -> Result<Self, ModuleError>
    where
        T: Send + Sync + 'static,
    {
        self.base_services.register(key, service)?;
        Ok(self)
    }

    /// 使用既有服务容器快照作为本候选的基础服务集。
    pub fn with_services(mut self, services: ServiceContainer) -> Self {
        self.base_services = services.fork();
        self
    }

    /// 注册候选快照切换前的异步探活回调；探活返回 `Err` 或发生 panic 时拒绝提交并逆序清理候选模块。
    pub fn with_probe<F>(mut self, probe: F) -> Self
    where
        F: for<'a> Fn(&'a RuntimeSnapshot) -> crate::reload::ProbeFuture<'a>
            + Send
            + Sync
            + 'static,
    {
        self.probe = Some(Arc::new(probe));
        self
    }

    pub fn with_reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }
}
