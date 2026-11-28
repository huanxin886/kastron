use std::collections::{HashMap, HashSet};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use pin_project_lite::pin_project;
use tokio::sync::watch;

use crate::core::error::{KastronError, run_in_sanitized_panic_scope};
use crate::module::container::ServiceContainer;
use crate::module::graph::{SanitizedModuleMeta, extract_module_meta};
use crate::module::supervisor::{CancellationSignal, TaskShutdownReport, TaskSupervisor};
use crate::module::{KastronModule, ModuleError, ModuleShutdownError, ServiceKey};

pin_project! {
    /// 在脱敏作用域内隔离异步模块/探活钩子可能抛出的 panic，防止击穿发布或排空任务。
    pub(crate) struct SanitizedModuleFuture<F> {
        #[pin]
        inner: Option<F>,
    }

    impl<F> PinnedDrop for SanitizedModuleFuture<F> {
        fn drop(mut this: Pin<&mut Self>) {
            let _ = run_in_sanitized_panic_scope(|| {
                this.as_mut().project().inner.set(None);
            });
        }
    }
}

impl<F> SanitizedModuleFuture<F> {
    pub(crate) fn new(inner: F) -> Self {
        Self { inner: Some(inner) }
    }
}

impl<F, T> Future for SanitizedModuleFuture<F>
where
    F: Future<Output = T>,
{
    type Output = Result<T, ()>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let Some(inner_pin) = self.as_mut().project().inner.as_pin_mut() else {
            return Poll::Ready(Err(()));
        };
        match run_in_sanitized_panic_scope(|| inner_pin.poll(cx)) {
            Ok(Poll::Ready(val)) => {
                let _ = run_in_sanitized_panic_scope(|| {
                    self.as_mut().project().inner.set(None);
                });
                Poll::Ready(Ok(val))
            }
            Ok(Poll::Pending) => Poll::Pending,
            Err(()) => {
                let _ = run_in_sanitized_panic_scope(|| {
                    self.as_mut().project().inner.set(None);
                });
                Poll::Ready(Err(()))
            }
        }
    }
}

async fn run_bounded_module_shutdown(
    module: &Arc<dyn KastronModule>,
    module_name: &'static str,
    ctx: &ModuleContext,
    deadline: tokio::time::Instant,
) -> Result<(), ModuleShutdownError> {
    let name = module_name.to_owned();
    if tokio::time::Instant::now() >= deadline {
        return Err(ModuleShutdownError {
            module: name,
            source: KastronError::gateway_timeout(
                "module on_shutdown budget exhausted before start",
            ),
        });
    }

    let shutdown_fut = async {
        let fut = match run_in_sanitized_panic_scope(|| module.on_shutdown(ctx)) {
            Ok(f) => f,
            Err(()) => {
                return Err(ModuleShutdownError {
                    module: name.clone(),
                    source: KastronError::internal("module on_shutdown panicked before polling"),
                });
            }
        };

        if tokio::time::Instant::now() >= deadline {
            let _ = run_in_sanitized_panic_scope(move || drop(fut));
            return Err(ModuleShutdownError {
                module: name.clone(),
                source: KastronError::gateway_timeout(
                    "module on_shutdown constructor exceeded shutdown deadline",
                ),
            });
        }

        match SanitizedModuleFuture::new(fut).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(source)) => Err(ModuleShutdownError {
                module: name.clone(),
                source,
            }),
            Err(()) => Err(ModuleShutdownError {
                module: name.clone(),
                source: KastronError::internal("module on_shutdown panicked (sanitized)"),
            }),
        }
    };

    match tokio::time::timeout_at(deadline, shutdown_fut).await {
        Ok(res) => res,
        Err(_elapsed) => Err(ModuleShutdownError {
            module: name,
            source: KastronError::gateway_timeout("module on_shutdown timed out"),
        }),
    }
}

/// 单个快照版本的模块运行上下文，封装服务容器与受管任务协调器。
#[derive(Clone, Debug)]
pub struct ModuleContext {
    snapshot_version: u64,
    services: ServiceContainer,
    supervisor: TaskSupervisor,
}

impl ModuleContext {
    pub fn new(
        snapshot_version: u64,
        services: ServiceContainer,
        supervisor: TaskSupervisor,
    ) -> Self {
        Self {
            snapshot_version,
            services,
            supervisor,
        }
    }

    fn scoped_for_meta(&self, meta: &SanitizedModuleMeta) -> Self {
        Self {
            snapshot_version: self.snapshot_version,
            services: self.services.scoped_for_module(meta.name, meta.provides),
            supervisor: self.supervisor.scoped_for_module(meta.name),
        }
    }

    pub fn snapshot_version(&self) -> u64 {
        self.snapshot_version
    }

    pub fn services(&self) -> &ServiceContainer {
        &self.services
    }

    pub fn supervisor(&self) -> &TaskSupervisor {
        &self.supervisor
    }

    pub fn cancel_signal(&self) -> CancellationSignal {
        self.supervisor.signal()
    }

    pub fn spawn_task<F>(&self, name: impl Into<String>, fut: F) -> Result<(), ModuleError>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        self.supervisor.spawn(name, fut)
    }

    pub fn spawn_cancellable_task<F, Fut>(
        &self,
        name: impl Into<String>,
        f: F,
    ) -> Result<(), ModuleError>
    where
        F: FnOnce(CancellationSignal) -> Fut,
        Fut: Future<Output = ()> + Send + 'static,
    {
        self.supervisor.spawn_with_signal(name, f)
    }

    /// 登记协作式阻塞后台任务（底层走 `spawn_blocking` 并在安全检查点轮询取消信号）。
    pub fn spawn_blocking_task<F>(&self, name: impl Into<String>, f: F) -> Result<(), ModuleError>
    where
        F: FnOnce(CancellationSignal) + Send + 'static,
    {
        self.supervisor.spawn_blocking_with_signal(name, f)
    }
}

/// 模块集停机汇报，记录逆拓扑序实际清理轨迹、因依赖卡死跳过的提供方、模块错误与任务回收统计。
#[derive(Clone, Debug, Default)]
pub struct ModuleShutdownReport {
    pub shutdown_order: Vec<String>,
    /// 因上层依赖模块存在未退出 `stuck_tasks` 而跳过 `on_shutdown` 的提供方模块名列表。
    pub skipped_due_to_stuck_dependents: Vec<String>,
    pub module_errors: Vec<ModuleShutdownError>,
    pub task_report: TaskShutdownReport,
    /// 后台停机协调任务意外 panic 或被外部中止时为 `true`（绝不伪装为空报告 `Completed`）。
    pub shutdown_task_panicked: bool,
}

impl ModuleShutdownReport {
    pub fn is_clean(&self) -> bool {
        !self.shutdown_task_panicked
            && self.module_errors.is_empty()
            && self.skipped_due_to_stuck_dependents.is_empty()
            && self.task_report.panicked == 0
            && self.task_report.stuck_tasks.is_empty()
    }
}

struct RegisteredModule {
    module: Arc<dyn KastronModule>,
    meta: SanitizedModuleMeta,
}

struct InitializedModulesInner {
    ordered: Vec<RegisteredModule>,
    context: ModuleContext,
    shutdown_rx: Mutex<Option<watch::Receiver<Option<ModuleShutdownReport>>>>,
}

/// 保证 `InitializedModules::shutdown` 后台任务在异常展开/取消时仍显式上报 `shutdown_task_panicked: true`。
struct ModuleShutdownChannelGuard {
    tx: Option<watch::Sender<Option<ModuleShutdownReport>>>,
}

impl ModuleShutdownChannelGuard {
    fn new(tx: watch::Sender<Option<ModuleShutdownReport>>) -> Self {
        Self { tx: Some(tx) }
    }

    fn finish(mut self, report: ModuleShutdownReport) {
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(Some(report));
        }
    }
}

impl Drop for ModuleShutdownChannelGuard {
    fn drop(&mut self) {
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(Some(ModuleShutdownReport {
                shutdown_task_panicked: true,
                ..ModuleShutdownReport::default()
            }));
        }
    }
}

/// 已按拓扑序完成初始化且服务容器已冻结的不可变模块集合句柄。
pub struct InitializedModules {
    inner: Arc<InitializedModulesInner>,
}

impl fmt::Debug for InitializedModules {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<&'static str> = self.inner.ordered.iter().map(|m| m.meta.name).collect();
        let shutdown_started = self
            .inner
            .shutdown_rx
            .lock()
            .map(|g| g.is_some())
            .unwrap_or(false);
        f.debug_struct("InitializedModules")
            .field("snapshot_version", &self.inner.context.snapshot_version())
            .field("modules", &names)
            .field("shutdown_started", &shutdown_started)
            .finish()
    }
}

impl InitializedModules {
    /// 按已验证的拓扑序逐一初始化模块（无外部取消信号）。
    pub async fn initialize(
        snapshot_version: u64,
        ordered_modules: Vec<Arc<dyn KastronModule>>,
        base_services: ServiceContainer,
        cleanup_timeout: Duration,
    ) -> Result<Self, ModuleError> {
        Self::initialize_with_cancel(
            snapshot_version,
            ordered_modules,
            base_services,
            cleanup_timeout,
            None,
        )
        .await
    }

    /// 按已验证的拓扑序逐一初始化模块，支持在收到停机取消信号时立即中断挂起的 `on_init` 并逆序回滚已启动模块。
    pub(crate) async fn initialize_with_cancel(
        snapshot_version: u64,
        ordered_modules: Vec<Arc<dyn KastronModule>>,
        base_services: ServiceContainer,
        cleanup_timeout: Duration,
        mut cancel_rx: Option<watch::Receiver<bool>>,
    ) -> Result<Self, ModuleError> {
        let mut registered = Vec::with_capacity(ordered_modules.len());
        for (idx, module) in ordered_modules.into_iter().enumerate() {
            let meta = extract_module_meta(idx, &module)?;
            registered.push(RegisteredModule { module, meta });
        }

        let supervisor = TaskSupervisor::new();
        let context = ModuleContext::new(snapshot_version, base_services, supervisor);

        for idx in 0..registered.len() {
            if cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
                let rollback_errors = rollback_modules_in_reverse(
                    &registered[..idx],
                    None,
                    &context,
                    cleanup_timeout,
                )
                .await;
                return Err(ModuleError::InitFailed {
                    module: registered[idx].meta.name.to_owned(),
                    source: KastronError::service_unavailable(
                        "module initialization cancelled by publisher shutdown",
                    ),
                    rollback_errors,
                });
            }

            let entry = &registered[idx];
            // 1. 逐模块运行期校验所有 `requires` 确实已被前置模块或宿主实际交付。
            for &req_key in entry.meta.requires {
                if !context.services().contains(req_key) {
                    let rollback_errors = rollback_modules_in_reverse(
                        &registered[..idx],
                        None,
                        &context,
                        cleanup_timeout,
                    )
                    .await;
                    return Err(ModuleError::InitFailed {
                        module: entry.meta.name.to_owned(),
                        source: KastronError::internal(format!(
                            "required service '{}' was not delivered before module '{}' init",
                            req_key, entry.meta.name
                        )),
                        rollback_errors,
                    });
                }
            }

            // 2. 使用模块级作用域视图执行 `on_init`，防止越权注册非自身 `provides` 键，并支持被停机取消中断。
            let mod_ctx = context.scoped_for_meta(&entry.meta);
            let init_res = match run_in_sanitized_panic_scope(|| entry.module.on_init(&mod_ctx)) {
                Ok(fut) => {
                    let sanitized = SanitizedModuleFuture::new(fut);
                    match cancel_rx.as_mut() {
                        Some(rx) => {
                            tokio::select! {
                                biased;
                                _ = wait_watch_true(rx) => Err(KastronError::service_unavailable(
                                    "module initialization cancelled by publisher shutdown",
                                )),
                                res = sanitized => match res {
                                    Ok(inner) => inner,
                                    Err(()) => Err(KastronError::internal("module on_init panicked (sanitized)")),
                                }
                            }
                        }
                        None => match sanitized.await {
                            Ok(res) => res,
                            Err(()) => Err(KastronError::internal(
                                "module on_init panicked (sanitized)",
                            )),
                        },
                    }
                }
                Err(()) => Err(KastronError::internal(
                    "module on_init panicked before polling",
                )),
            };

            if let Err(err) = init_res {
                // 先回收第 k 个失败/被取消模块已 spawn 的后台任务，再逆拓扑序回滚 `0..k`。
                let rollback_errors = rollback_modules_in_reverse(
                    &registered[..idx],
                    Some(entry.meta.name),
                    &context,
                    cleanup_timeout,
                )
                .await;
                return Err(ModuleError::InitFailed {
                    module: entry.meta.name.to_owned(),
                    source: err,
                    rollback_errors,
                });
            }

            // 3. `on_init` 成功后强制校验该模块宣告的所有 `provides` 键均已实际注册交付。
            for &prov_key in entry.meta.provides {
                if !context.services().contains(prov_key) {
                    let _ = rollback_modules_in_reverse(
                        &registered[..=idx],
                        None,
                        &context,
                        cleanup_timeout,
                    )
                    .await;
                    return Err(ModuleError::MissingProvidedService {
                        module: entry.meta.name.to_owned(),
                        service: prov_key.name().to_owned(),
                    });
                }
            }
        }

        // 4. 所有模块初始化验收通过后立即冻结服务容器，确立快照不可变边界。
        context.services().freeze();

        Ok(Self {
            inner: Arc::new(InitializedModulesInner {
                ordered: registered,
                context,
                shutdown_rx: Mutex::new(None),
            }),
        })
    }

    pub fn context(&self) -> &ModuleContext {
        &self.inner.context
    }

    pub fn module_names(&self) -> Vec<&'static str> {
        self.inner.ordered.iter().map(|m| m.meta.name).collect()
    }

    pub fn len(&self) -> usize {
        self.inner.ordered.len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.ordered.is_empty()
    }

    /// 取消安全且幂等地按逆拓扑序停机全部模块：
    /// - 并发或重复调用共享同一后台停机事务与真实终态报告；
    /// - 调用方丢弃 future 不会中止后台清理流程；
    /// - 按逆拓扑序先取消/回收消费方模块的后台任务，若某模块仍有未退出 `stuck_tasks`，
    ///   跳过关闭其依赖提供方并在 `skipped_due_to_stuck_dependents` 中显式汇报；
    /// - 若后台停机任务异常退出，显式报告 `shutdown_task_panicked: true` 绝不伪装成功。
    pub async fn shutdown(&self, task_timeout: Duration) -> ModuleShutdownReport {
        let mut rx = {
            let mut slot = self
                .inner
                .shutdown_rx
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(existing) = slot.as_ref() {
                existing.clone()
            } else {
                let (tx, rx) = watch::channel(None);
                *slot = Some(rx.clone());
                let inner = Arc::clone(&self.inner);
                tokio::spawn(async move {
                    let guard = ModuleShutdownChannelGuard::new(tx);
                    let report = execute_ordered_shutdown(&inner, task_timeout).await;
                    guard.finish(report);
                });
                rx
            }
        };

        loop {
            if let Some(report) = rx.borrow().clone() {
                return report;
            }
            if rx.changed().await.is_err() {
                return rx.borrow().clone().unwrap_or_else(|| ModuleShutdownReport {
                    shutdown_task_panicked: true,
                    ..ModuleShutdownReport::default()
                });
            }
        }
    }
}

async fn wait_watch_true(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
}

/// 构建 `module_name -> direct_provider_names` 映射，便于在存在 `stuck_tasks` 时快速保护所有传递依赖提供方。
fn build_provider_dependency_map(
    ordered: &[RegisteredModule],
) -> HashMap<&'static str, Vec<&'static str>> {
    let mut service_to_provider: HashMap<ServiceKey, &'static str> = HashMap::new();
    for entry in ordered {
        for &svc in entry.meta.provides {
            service_to_provider.insert(svc, entry.meta.name);
        }
    }

    let mut deps: HashMap<&'static str, Vec<&'static str>> = HashMap::with_capacity(ordered.len());
    for entry in ordered {
        let mut providers = Vec::new();
        for &req in entry.meta.requires {
            if let Some(&prov) = service_to_provider.get(&req) {
                if prov != entry.meta.name && !providers.contains(&prov) {
                    providers.push(prov);
                }
            }
        }
        deps.insert(entry.meta.name, providers);
    }
    deps
}

fn mark_transitive_providers_protected(
    root_module: &'static str,
    deps_map: &HashMap<&'static str, Vec<&'static str>>,
    protected: &mut HashSet<&'static str>,
) {
    let mut stack = Vec::new();
    if let Some(direct) = deps_map.get(root_module) {
        stack.extend(direct.iter().copied());
    }
    while let Some(prov) = stack.pop() {
        if protected.insert(prov) {
            if let Some(next_deps) = deps_map.get(prov) {
                stack.extend(next_deps.iter().copied());
            }
        }
    }
}

async fn rollback_modules_in_reverse(
    initialized_prefix: &[RegisteredModule],
    failed_module_name: Option<&'static str>,
    context: &ModuleContext,
    cleanup_timeout: Duration,
) -> Vec<ModuleShutdownError> {
    let now = tokio::time::Instant::now();
    let deadline = now.checked_add(cleanup_timeout).unwrap_or(now);
    let deps_map = build_provider_dependency_map(initialized_prefix);
    let mut protected_providers: HashSet<&'static str> = HashSet::new();

    if let Some(failed_name) = failed_module_name {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        let failed_report = context
            .supervisor()
            .shutdown_module_tasks(failed_name, remaining)
            .await;
        if !failed_report.stuck_tasks.is_empty() {
            // 失败模块若遗留卡住任务，保全所有已初始化前置提供方以免悬空访问。
            for prev in initialized_prefix {
                protected_providers.insert(prev.meta.name);
            }
        }
    }

    let mut rollback_errors = Vec::new();
    for prev in initialized_prefix.iter().rev() {
        if protected_providers.contains(prev.meta.name) {
            mark_transitive_providers_protected(
                prev.meta.name,
                &deps_map,
                &mut protected_providers,
            );
            continue;
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        let task_rep = context
            .supervisor()
            .shutdown_module_tasks(prev.meta.name, remaining)
            .await;
        if !task_rep.stuck_tasks.is_empty() {
            mark_transitive_providers_protected(
                prev.meta.name,
                &deps_map,
                &mut protected_providers,
            );
        }
        let mod_ctx = context.scoped_for_meta(&prev.meta);
        if let Err(shutdown_err) =
            run_bounded_module_shutdown(&prev.module, prev.meta.name, &mod_ctx, deadline).await
        {
            rollback_errors.push(shutdown_err);
        }
    }

    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    let _ = context
        .supervisor()
        .shutdown_except_protected(&protected_providers, remaining)
        .await;
    rollback_errors
}

async fn execute_ordered_shutdown(
    inner: &InitializedModulesInner,
    task_timeout: Duration,
) -> ModuleShutdownReport {
    let now = tokio::time::Instant::now();
    let deadline = now.checked_add(task_timeout).unwrap_or(now);
    let mut shutdown_order = Vec::with_capacity(inner.ordered.len());
    let mut skipped_due_to_stuck_dependents = Vec::new();
    let mut module_errors = Vec::new();

    let deps_map = build_provider_dependency_map(&inner.ordered);
    let mut protected_providers: HashSet<&'static str> = HashSet::new();

    // 逆拓扑序：先停止并回收依赖者的后台任务，再执行依赖者 `on_shutdown`；
    // 若某消费方存在未退出 `stuck_tasks`，跳过其依赖提供方的停机以免关闭卡住任务仍在使用的服务。
    for entry in inner.ordered.iter().rev() {
        if protected_providers.contains(entry.meta.name) {
            mark_transitive_providers_protected(
                entry.meta.name,
                &deps_map,
                &mut protected_providers,
            );
            skipped_due_to_stuck_dependents.push(entry.meta.name.to_owned());
            continue;
        }

        shutdown_order.push(entry.meta.name.to_owned());
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        let mod_task_report = inner
            .context
            .supervisor()
            .shutdown_module_tasks(entry.meta.name, remaining)
            .await;
        if !mod_task_report.stuck_tasks.is_empty() {
            mark_transitive_providers_protected(
                entry.meta.name,
                &deps_map,
                &mut protected_providers,
            );
        }

        let mod_ctx = inner.context.scoped_for_meta(&entry.meta);
        if let Err(err) =
            run_bounded_module_shutdown(&entry.module, entry.meta.name, &mod_ctx, deadline).await
        {
            module_errors.push(err);
        }
    }

    // 回收剩余未受保护模块的后台任务（受保护提供方的任务保留运行），并汇总全部模块任务报告。
    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    let task_report = inner
        .context
        .supervisor()
        .shutdown_except_protected(&protected_providers, remaining)
        .await;

    ModuleShutdownReport {
        shutdown_order,
        skipped_due_to_stuck_dependents,
        module_errors,
        task_report,
        shutdown_task_panicked: false,
    }
}
