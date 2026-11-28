use std::sync::{Arc, Mutex, RwLock};

use kastron::{
    KastronAppBuilder, KastronError, KastronModule, ModuleContext, ModuleFuture, RawRequest,
    RouteSpec, ServiceKey,
};

use crate::directory::ClusterRevocationHub;
use crate::master::config::{ClusterRouteConfig, MasterClusterConfig, SharedClusterListeners};
use crate::master::proxy::dispatch_kastron_raw_request;
use crate::master::runtime::MasterCluster;

/// `MasterClusterModule` 在 Kastron `ServiceContainer` 中注册共享 `MasterCluster` 时使用的强类型服务键。
pub const MASTER_CLUSTER_SERVICE_KEY: ServiceKey =
    ServiceKey::typed::<MasterCluster>("kastron.cluster.master");

static MASTER_CLUSTER_PROVIDES: &[ServiceKey] = &[MASTER_CLUSTER_SERVICE_KEY];

/// 严格单向模块代次状态机：`Fresh -> Active -> Retired`，杜绝跨代热发布复用或误关其他代集群实例。
enum ModuleLifecycleState {
    Fresh {
        config: Option<Box<MasterClusterConfig>>,
    },
    Active {
        cluster: Arc<MasterCluster>,
        snapshot_version: u64,
    },
    Retired,
}

/// 将 [`MasterCluster`] 接入 Kastron 热重载生命周期的 `KastronModule` 适配器（仅在 `reload` 特性下启用）。
///
/// 支持注入跨热发布代际共享的 [`ClusterRevocationHub`] 与 [`SharedClusterListeners`]，
/// 在固定端口热发布交接期间保证新旧代次共存、统一吊销与平滑零断服退场。
pub struct MasterClusterModule {
    name: &'static str,
    state: Mutex<ModuleLifecycleState>,
    active_slot: Arc<RwLock<Option<Arc<MasterCluster>>>>,
    proxy_routes: Vec<(RouteSpec, ClusterRouteConfig)>,
}

impl MasterClusterModule {
    pub fn new(config: MasterClusterConfig) -> Self {
        Self::with_name("kastron-cluster-master", config)
    }

    pub fn with_name(name: &'static str, config: MasterClusterConfig) -> Self {
        Self {
            name,
            state: Mutex::new(ModuleLifecycleState::Fresh {
                config: Some(Box::new(config)),
            }),
            active_slot: Arc::new(RwLock::new(None)),
            proxy_routes: Vec::new(),
        }
    }

    /// 便捷绑定跨代共享吊销中心与共享固定端口监听器（Medium #2）。
    pub fn with_shared_resources(
        self,
        hub: ClusterRevocationHub,
        listeners: SharedClusterListeners,
    ) -> Self {
        {
            let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
            if let ModuleLifecycleState::Fresh { config: Some(cfg) } = &mut *guard {
                let updated = (**cfg)
                    .clone()
                    .with_revocation_hub(hub)
                    .with_shared_listeners(listeners);
                **cfg = updated;
            }
        }
        self
    }

    /// 声明式附加需要在本代路由快照中挂载的集群反向代理路由（全部经由 Kastron `RouteSpec` + `AuthGate`）。
    pub fn with_proxy_route(mut self, spec: RouteSpec, route_cfg: ClusterRouteConfig) -> Self {
        self.proxy_routes.push((spec, route_cfg));
        self
    }

    /// 返回当前处于 `Active` 状态的 `MasterCluster` 句柄（`Fresh` 或 `Retired` 时返回 `None`）。
    pub fn active_cluster(&self) -> Option<Arc<MasterCluster>> {
        let guard = self.active_slot.read().unwrap_or_else(|p| p.into_inner());
        guard.clone()
    }
}

impl KastronModule for MasterClusterModule {
    fn name(&self) -> &'static str {
        self.name
    }

    fn provides(&self) -> &'static [ServiceKey] {
        MASTER_CLUSTER_PROVIDES
    }

    fn register_routes(&self, mut builder: KastronAppBuilder<()>) -> KastronAppBuilder<()> {
        for (spec, route_cfg) in &self.proxy_routes {
            let slot = Arc::clone(&self.active_slot);
            let cfg = route_cfg.clone();
            builder = builder.route(spec.clone(), move |req: RawRequest| {
                let slot = Arc::clone(&slot);
                let cfg = cfg.clone();
                async move {
                    let cluster = {
                        let guard = slot.read().unwrap_or_else(|p| p.into_inner());
                        guard.clone()
                    };
                    let Some(cluster) = cluster else {
                        return Err(KastronError::service_unavailable(
                            "cluster module is not active",
                        )
                        .with_code("cluster_module_inactive"));
                    };
                    dispatch_kastron_raw_request(&cluster, &cfg, req).await
                }
            });
        }
        builder
    }

    fn on_init<'a>(&'a self, ctx: &'a ModuleContext) -> ModuleFuture<'a> {
        Box::pin(async move {
            let config = {
                let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
                match &mut *guard {
                    ModuleLifecycleState::Fresh { config } => config.take().ok_or_else(|| {
                        KastronError::internal("cluster module config already consumed")
                            .with_code("cluster_module_invalid_state")
                    })?,
                    ModuleLifecycleState::Active { .. } => {
                        return Err(KastronError::internal("cluster module is already active")
                            .with_code("cluster_module_already_active"));
                    }
                    ModuleLifecycleState::Retired => {
                        return Err(KastronError::internal(
                            "retired cluster module cannot be re-initialized",
                        )
                        .with_code("cluster_module_retired"));
                    }
                }
            };

            let cluster = match MasterCluster::bind(*config).await {
                Ok(c) => Arc::new(c),
                Err(err) => {
                    let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
                    *guard = ModuleLifecycleState::Retired;
                    return Err(err.into_kastron_error());
                }
            };

            if let Err(err) = ctx
                .services()
                .register(MASTER_CLUSTER_SERVICE_KEY, Arc::clone(&cluster))
            {
                cluster.shutdown().await;
                let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
                *guard = ModuleLifecycleState::Retired;
                return Err(KastronError::internal(format!(
                    "failed to register MasterCluster service: {err}"
                ))
                .with_code("cluster_service_register_failed"));
            }

            {
                let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
                *guard = ModuleLifecycleState::Active {
                    cluster: Arc::clone(&cluster),
                    snapshot_version: ctx.snapshot_version(),
                };
            }
            {
                let mut slot = self.active_slot.write().unwrap_or_else(|p| p.into_inner());
                *slot = Some(cluster);
            }
            Ok(())
        })
    }

    fn on_shutdown<'a>(&'a self, ctx: &'a ModuleContext) -> ModuleFuture<'a> {
        Box::pin(async move {
            let to_shutdown = {
                let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
                match std::mem::replace(&mut *guard, ModuleLifecycleState::Retired) {
                    ModuleLifecycleState::Active {
                        cluster,
                        snapshot_version,
                    } => {
                        if snapshot_version == ctx.snapshot_version() {
                            Some(cluster)
                        } else {
                            *guard = ModuleLifecycleState::Active {
                                cluster,
                                snapshot_version,
                            };
                            return Err(KastronError::internal(
                                "cluster module shutdown snapshot_version mismatch",
                            )
                            .with_code("cluster_module_generation_mismatch"));
                        }
                    }
                    ModuleLifecycleState::Fresh { .. } | ModuleLifecycleState::Retired => None,
                }
            };

            {
                let mut slot = self.active_slot.write().unwrap_or_else(|p| p.into_inner());
                *slot = None;
            }

            if let Some(cluster) = to_shutdown {
                cluster.shutdown().await;
            }
            Ok(())
        })
    }
}
