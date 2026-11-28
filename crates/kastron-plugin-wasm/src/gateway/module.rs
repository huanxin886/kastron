use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use bytes::Bytes;
use kastron::{
    KastronAppBuilder, KastronError, KastronModule, ModuleContext, ModuleFuture, RawRequest,
    RouteSpec, ServiceKey, VerifiedCaller,
};

use crate::config::{PluginCapabilities, TenantTrustLevel, WasmRuntimeConfig};
use crate::error::WasmError;
use crate::gateway::{WasmProxyFuture, WasmRouteConfig, forward_raw_request_by_registration};
use crate::host::{HostIoProvider, NoopHostIoProvider};
use crate::runtime::{PluginRegistrationHandle, RegistrationId, WasmRuntime};

/// `WasmPluginModule` 向 `ServiceContainer` 注册的默认强类型服务键。
pub const WASM_RUNTIME_SERVICE: ServiceKey = ServiceKey::of::<WasmRuntime>();

const DEFAULT_WASM_SERVICE_KEYS: &[ServiceKey] = &[WASM_RUNTIME_SERVICE];

const MODULE_STATE_FRESH: u8 = 0;
const MODULE_STATE_ACTIVE: u8 = 1;
const MODULE_STATE_RETIRED: u8 = 2;

/// 单个待在 `WasmPluginModule::on_init` 阶段编译注册的插件声明。
#[derive(Clone)]
pub struct WasmPluginRegistration {
    pub plugin_id: String,
    pub wasm_bytes: Bytes,
    pub trust_level: TenantTrustLevel,
    pub capabilities: PluginCapabilities,
    pub host_io: Arc<dyn HostIoProvider>,
}

impl WasmPluginRegistration {
    /// 构造默认可信进程内、零宿主权限、`NoopHostIoProvider` 的插件注册声明。
    pub fn new(plugin_id: impl Into<String>, wasm_bytes: impl Into<Bytes>) -> Self {
        Self {
            plugin_id: plugin_id.into(),
            wasm_bytes: wasm_bytes.into(),
            trust_level: TenantTrustLevel::TrustedInProcess,
            capabilities: PluginCapabilities::deny_all(),
            host_io: Arc::new(NoopHostIoProvider),
        }
    }

    pub fn with_trust_level(mut self, trust_level: TenantTrustLevel) -> Self {
        self.trust_level = trust_level;
        self
    }

    pub fn with_capabilities(mut self, capabilities: PluginCapabilities) -> Self {
        self.capabilities = capabilities;
        self
    }

    pub fn with_host_io(mut self, host_io: Arc<dyn HostIoProvider>) -> Self {
        self.host_io = host_io;
        self
    }
}

enum RuntimeOwnership {
    /// 独占模式：本代 `on_init` 创建独立 `WasmRuntime`，`on_shutdown`/`Drop` 释放句柄并停机运行时。
    Owned(Box<WasmRuntimeConfig>),
    /// 共享模式：复用外部 `Arc<WasmRuntime>`，`on_shutdown`/`Drop` 仅精准释放本代 `RegistrationId`。
    Shared(Arc<WasmRuntime>),
}

/// 将无状态 WASM Component 运行时接入 Kastron 模块生命周期与快照热发布（`feature = "reload"`）。
///
/// 代际隔离不变量：
/// 1. 严格执行 `Fresh -> Active -> Retired` 原子状态机，严禁跨代复用同一个 `Arc<WasmPluginModule>`；
/// 2. 每次注册成功后**立即**将 RAII [`PluginRegistrationHandle`] 存入模块自持容器，路由绑定到不可变
///    [`RegistrationId`]，候选初始化绝不覆写共享运行时上的在线旧代；
/// 3. 无论 `on_init` 失败、被中途取消、`on_shutdown` 正常退役或模块被直接 `Drop`，均通过 RAII
///    句柄精准回收本代 `RegistrationId`，零泄漏且绝不误删其他代际。
pub struct WasmPluginModule {
    module_name: &'static str,
    service_keys: &'static [ServiceKey],
    ownership: RuntimeOwnership,
    plugins: Vec<WasmPluginRegistration>,
    routes: Vec<(RouteSpec, WasmRouteConfig)>,
    lifecycle_state: AtomicU8,
    runtime_slot: Arc<RwLock<Option<Arc<WasmRuntime>>>>,
    route_bindings: Arc<RwLock<HashMap<String, RegistrationId>>>,
    owned_handles: Arc<Mutex<Vec<PluginRegistrationHandle>>>,
}

impl WasmPluginModule {
    /// 以独占运行时模式构造单代模块（每代持有独立 `WasmRuntime` 与 Epoch 线程）。
    pub fn new(runtime_config: WasmRuntimeConfig) -> Self {
        Self::from_ownership(RuntimeOwnership::Owned(Box::new(runtime_config)))
    }

    /// 以共享运行时模式构造单代模块；`on_shutdown` / `Drop` 仅注销本代注册句柄，绝不停机共享运行时。
    pub fn with_shared_runtime(runtime: Arc<WasmRuntime>) -> Self {
        Self::from_ownership(RuntimeOwnership::Shared(runtime))
    }

    fn from_ownership(ownership: RuntimeOwnership) -> Self {
        Self {
            module_name: "kastron-plugin-wasm",
            service_keys: DEFAULT_WASM_SERVICE_KEYS,
            ownership,
            plugins: Vec::new(),
            routes: Vec::new(),
            lifecycle_state: AtomicU8::new(MODULE_STATE_FRESH),
            runtime_slot: Arc::new(RwLock::new(None)),
            route_bindings: Arc::new(RwLock::new(HashMap::new())),
            owned_handles: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub fn with_module_name(mut self, name: &'static str) -> Self {
        self.module_name = name;
        self
    }

    pub fn with_service_keys(mut self, keys: &'static [ServiceKey]) -> Self {
        self.service_keys = keys;
        self
    }

    /// 声明在 `on_init` 阶段编译并注册的 WASM Component 插件。
    pub fn with_plugin(mut self, registration: WasmPluginRegistration) -> Self {
        self.plugins.push(registration);
        self
    }

    /// 声明由本模块自动挂载的代理路由；请求到达时固定路由到本代不可变 `RegistrationId`。
    pub fn with_route(mut self, spec: RouteSpec, route_cfg: WasmRouteConfig) -> Self {
        self.routes.push((spec, route_cfg));
        self
    }

    /// 返回当前已初始化的 [`WasmRuntime`] 句柄（若尚未 `on_init` 或已退役则返回 `None`）。
    pub fn runtime(&self) -> Option<Arc<WasmRuntime>> {
        let guard = self
            .runtime_slot
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.as_ref().map(Arc::clone)
    }

    /// 返回本代为指定逻辑插件名绑定的不可变 [`RegistrationId`]。
    pub fn registration_id(&self, plugin_id: &str) -> Option<RegistrationId> {
        let guard = self
            .route_bindings
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.get(plugin_id).copied()
    }

    /// 幂等清理本代全部 RAII 注册句柄与路由绑定，独占模式下同时关闭本代运行时。
    fn cleanup_generation(&self) {
        self.lifecycle_state
            .store(MODULE_STATE_RETIRED, Ordering::Release);

        {
            let mut bindings = self
                .route_bindings
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            bindings.clear();
        }

        let handles_to_drop: Vec<PluginRegistrationHandle> = {
            let mut guard = self
                .owned_handles
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            std::mem::take(&mut *guard)
        };
        drop(handles_to_drop);

        let runtime = {
            let mut slot = self
                .runtime_slot
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            slot.take()
        };
        if let (RuntimeOwnership::Owned(_), Some(rt)) = (&self.ownership, runtime) {
            rt.shutdown();
        }
    }
}

impl Drop for WasmPluginModule {
    fn drop(&mut self) {
        self.cleanup_generation();
    }
}

/// 保护 `on_init` 异步路径：一旦发生错误或 Future 被外层超时/取消 Drop，立即精准回滚本代已注册句柄。
struct InitRollbackGuard<'a> {
    module: &'a WasmPluginModule,
    committed: bool,
}

impl<'a> InitRollbackGuard<'a> {
    fn new(module: &'a WasmPluginModule) -> Self {
        Self {
            module,
            committed: false,
        }
    }

    fn commit(&mut self) {
        self.committed = true;
    }
}

impl Drop for InitRollbackGuard<'_> {
    fn drop(&mut self) {
        if !self.committed {
            self.module.cleanup_generation();
        }
    }
}

impl KastronModule for WasmPluginModule {
    fn name(&self) -> &'static str {
        self.module_name
    }

    fn provides(&self) -> &'static [ServiceKey] {
        self.service_keys
    }

    fn register_routes(&self, mut builder: KastronAppBuilder<()>) -> KastronAppBuilder<()> {
        for (spec, route_cfg) in &self.routes {
            let runtime_slot = Arc::clone(&self.runtime_slot);
            let route_bindings = Arc::clone(&self.route_bindings);
            let cfg = route_cfg.clone();
            builder = builder.route(
                spec.clone(),
                move |caller: Option<VerifiedCaller>, raw: RawRequest| {
                    let runtime_slot = Arc::clone(&runtime_slot);
                    let route_bindings = Arc::clone(&route_bindings);
                    let cfg = cfg.clone();
                    Box::pin(async move {
                        let runtime = {
                            let guard = runtime_slot
                                .read()
                                .unwrap_or_else(|poisoned| poisoned.into_inner());
                            guard.as_ref().map(Arc::clone)
                        };
                        let reg_id = {
                            let guard = route_bindings
                                .read()
                                .unwrap_or_else(|poisoned| poisoned.into_inner());
                            guard.get(&cfg.plugin_id).copied()
                        };
                        let (Some(runtime), Some(reg_id)) = (runtime, reg_id) else {
                            return Err(WasmError::RuntimeShutdown.into_kastron_error());
                        };
                        forward_raw_request_by_registration(&runtime, reg_id, &cfg, caller, raw)
                            .await
                    }) as WasmProxyFuture
                },
            );
        }
        builder
    }

    fn on_init<'a>(&'a self, ctx: &'a ModuleContext) -> ModuleFuture<'a> {
        let service_keys = self.service_keys;
        let plugins = self.plugins.clone();
        let route_cfgs: Vec<WasmRouteConfig> =
            self.routes.iter().map(|(_, cfg)| cfg.clone()).collect();
        let runtime_source = match &self.ownership {
            RuntimeOwnership::Owned(cfg) => Err((**cfg).clone()),
            RuntimeOwnership::Shared(rt) => Ok(Arc::clone(rt)),
        };

        Box::pin(async move {
            // 严格拒绝跨代复用同一个 `Arc<WasmPluginModule>`，防止不同快照串扰。
            if self
                .lifecycle_state
                .compare_exchange(
                    MODULE_STATE_FRESH,
                    MODULE_STATE_ACTIVE,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_err()
            {
                return Err(KastronError::internal(
                    "WasmPluginModule instance cannot be reused across snapshots; construct a dedicated module per snapshot",
                ));
            }

            let mut rollback = InitRollbackGuard::new(self);

            // 预检：禁止同代重复声明相同逻辑 plugin_id，并确保所有路由均可解析到本代声明的插件。
            let mut declared_ids: HashSet<&str> = HashSet::with_capacity(plugins.len());
            for reg in &plugins {
                if !declared_ids.insert(reg.plugin_id.as_str()) {
                    return Err(WasmError::InvalidConfig(format!(
                        "duplicate plugin_id `{}` in WasmPluginModule",
                        reg.plugin_id
                    ))
                    .into_kastron_error());
                }
            }
            for cfg in &route_cfgs {
                cfg.validate().map_err(|err| err.into_kastron_error())?;
                if !declared_ids.contains(cfg.plugin_id.as_str()) {
                    return Err(WasmError::PluginNotFound {
                        plugin_id: cfg.plugin_id.clone(),
                    }
                    .into_kastron_error());
                }
            }

            let runtime = match runtime_source {
                Ok(shared) => shared,
                Err(cfg) => {
                    Arc::new(WasmRuntime::new(cfg).map_err(|err| err.into_kastron_error())?)
                }
            };
            {
                let mut slot = self
                    .runtime_slot
                    .write()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                *slot = Some(Arc::clone(&runtime));
            }

            let mut bindings = HashMap::with_capacity(plugins.len());
            for reg in plugins {
                let handle = runtime
                    .compile_and_register_handle(
                        reg.plugin_id,
                        reg.wasm_bytes,
                        reg.trust_level,
                        reg.capabilities,
                        reg.host_io,
                    )
                    .await
                    .map_err(|err| err.into_kastron_error())?;

                let plugin_id = handle.plugin_id().to_string();
                let reg_id = handle.id();
                // 立即存入模块自持容器：即便后续插件编译失败或 Future 被取消，仍由 RAII 精确回收。
                {
                    let mut guard = self
                        .owned_handles
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    guard.push(handle);
                }
                bindings.insert(plugin_id, reg_id);
            }

            for cfg in &route_cfgs {
                if !bindings.contains_key(&cfg.plugin_id) {
                    return Err(WasmError::PluginNotFound {
                        plugin_id: cfg.plugin_id.clone(),
                    }
                    .into_kastron_error());
                }
            }

            for &key in service_keys {
                ctx.services()
                    .register(key, Arc::clone(&runtime))
                    .map_err(|err| {
                        KastronError::internal(format!(
                            "failed to register wasm runtime service: {err}"
                        ))
                    })?;
            }

            {
                let mut guard = self
                    .route_bindings
                    .write()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                *guard = bindings;
            }
            rollback.commit();
            Ok(())
        })
    }

    fn on_shutdown<'a>(&'a self, _ctx: &'a ModuleContext) -> ModuleFuture<'a> {
        Box::pin(async move {
            self.cleanup_generation();
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kastron::{AccessPolicy, ServiceContainer, TaskSupervisor};

    #[tokio::test]
    async fn wasm_plugin_module_rejects_reuse_across_generations() {
        let module = WasmPluginModule::new(WasmRuntimeConfig::default()).with_plugin(
            WasmPluginRegistration::new("bad-wasm", Bytes::from_static(b"not-a-wasm-component")),
        );
        let ctx = ModuleContext::new(1, ServiceContainer::new(), TaskSupervisor::new());

        assert!(module.on_init(&ctx).await.is_err());
        assert!(module.runtime().is_none());

        let err = module
            .on_init(&ctx)
            .await
            .expect_err("reusing module must fail");
        assert!(err.message().contains("cannot be reused"));
    }

    #[tokio::test]
    async fn rejects_route_with_unbound_plugin_id_before_activation() {
        let shared = Arc::new(WasmRuntime::new(WasmRuntimeConfig::default()).expect("runtime"));
        let module = WasmPluginModule::with_shared_runtime(Arc::clone(&shared)).with_route(
            RouteSpec::get("wasm.missing", "/wasm/missing", AccessPolicy::public()),
            WasmRouteConfig::new("does-not-exist"),
        );
        let ctx = ModuleContext::new(1, ServiceContainer::new(), TaskSupervisor::new());
        let err = module
            .on_init(&ctx)
            .await
            .expect_err("route bound to missing plugin must fail");
        assert_eq!(err.status(), http::StatusCode::NOT_FOUND);
        assert!(!shared.stats().is_shutdown);
        shared.shutdown();
    }
}
