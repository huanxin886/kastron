use std::collections::{HashMap, HashSet};
use std::marker::PhantomData;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::handler::Handler;
use axum::response::{IntoResponse, Response};
use axum::routing::MethodRouter;
use http::Method;
use tokio::sync::Semaphore;

use crate::auth::{
    AccessPolicy, AuthGateBinding, AuthGateService, AuthVerifier, CompiledAccess, RevocationLedger,
};
use crate::core::error::{
    DefaultJsonErrorRenderer, ErrorRenderer, KastronError, install_sanitized_panic_hook,
};
use crate::core::router::{FallbackEndpointFactory, KastronApp, RouteEntry, RouteGroup};
use crate::core::spec::{
    BuildError, FallbackSpec, KastronConfig, RouteMetadata, RouteSpec, classify_matchit_error,
    effective_body_limit, method_to_filter, validate_config, validate_route_template_syntax,
};
use crate::core::types::{RouteId, RuntimeTelemetry};
use crate::http::edge::admission::AdmissionController;
use crate::http::edge::{EdgeRuntime, KastronService};

struct PendingFallback<S> {
    spec: FallbackSpec,
    factory: FallbackEndpointFactory<S>,
}

/// 由热发布器跨版本统一持有并注入每个快照的共享资源集（全局请求并发、连接许可、跨代统计与版本外吊销墓碑）。
#[cfg(feature = "reload")]
pub(crate) struct SharedRuntimeResources {
    pub(crate) admission: Arc<AdmissionController>,
    pub(crate) conn_semaphore: Arc<Semaphore>,
    pub(crate) telemetry: Arc<RuntimeTelemetry>,
    pub(crate) revocation_ledger: RevocationLedger,
}

/// 两阶段无 `panic!` 应用构建器。
pub struct KastronAppBuilder<S = ()> {
    config: KastronConfig,
    verifiers: HashMap<Arc<str>, Arc<dyn AuthVerifier>>,
    revocation_ledger: Option<RevocationLedger>,
    routes: Vec<RouteEntry<S>>,
    fallback: Option<PendingFallback<S>>,
    deferred_error: Option<BuildError>,
    error_renderer: Arc<dyn ErrorRenderer>,
    #[cfg(feature = "openapi")]
    pub(crate) route_snapshot_sinks: Vec<Arc<std::sync::OnceLock<Arc<[RouteMetadata]>>>>,
    _marker: PhantomData<fn(S)>,
}

impl Default for KastronAppBuilder<()> {
    fn default() -> Self {
        Self::new()
    }
}

impl<S> KastronAppBuilder<S>
where
    S: Clone + Send + Sync + 'static,
{
    pub fn new() -> Self {
        Self {
            config: KastronConfig::default(),
            verifiers: HashMap::new(),
            revocation_ledger: None,
            routes: Vec::new(),
            fallback: None,
            deferred_error: None,
            error_renderer: Arc::new(DefaultJsonErrorRenderer),
            #[cfg(feature = "openapi")]
            route_snapshot_sinks: Vec::new(),
            _marker: PhantomData,
        }
    }

    #[cfg(feature = "reload")]
    pub(crate) fn config(&self) -> &KastronConfig {
        &self.config
    }

    pub fn max_body_bytes(mut self, bytes: usize) -> Self {
        self.config.max_body_bytes = bytes;
        self
    }

    pub fn header_read_timeout(mut self, timeout: Duration) -> Self {
        self.config.header_read_timeout = timeout;
        self
    }

    pub fn body_read_timeout(mut self, timeout: Duration) -> Self {
        self.config.body_read_timeout = timeout;
        self
    }

    pub fn handler_header_timeout(mut self, timeout: Duration) -> Self {
        self.config.handler_header_timeout = timeout;
        self
    }

    pub fn stream_idle_timeout(mut self, timeout: Duration) -> Self {
        self.config.stream_idle_timeout = timeout;
        self
    }

    pub fn max_concurrency(mut self, limit: usize) -> Self {
        self.config.max_concurrency = limit;
        self
    }

    pub fn max_connections(mut self, limit: usize) -> Self {
        self.config.max_connections = limit;
        self
    }

    pub fn max_wait_queue(mut self, limit: usize) -> Self {
        self.config.max_wait_queue = limit;
        self
    }

    /// 绑定跨存储共享的版本外凭据吊销墓碑账本（热发布场景由 `SnapshotPublisher` 自动注入）。
    pub fn with_revocation_ledger(mut self, ledger: RevocationLedger) -> Self {
        self.revocation_ledger = Some(ledger);
        self
    }

    pub fn auth_verifier<V>(mut self, scheme: impl Into<Arc<str>>, verifier: V) -> Self
    where
        V: AuthVerifier,
    {
        let scheme = scheme.into();
        if scheme.trim().is_empty() {
            if self.deferred_error.is_none() {
                self.deferred_error = Some(BuildError::InvalidConfig {
                    field: "auth_verifier.scheme",
                    reason: "auth verifier scheme name must not be empty".to_owned(),
                });
            }
            return self;
        }
        if self.verifiers.contains_key(&scheme) {
            if self.deferred_error.is_none() {
                self.deferred_error = Some(BuildError::DuplicateAuthVerifier {
                    scheme: scheme.to_string(),
                });
            }
            return self;
        }
        self.verifiers.insert(scheme, Arc::new(verifier));
        self
    }

    pub fn with_error_renderer<R>(mut self, renderer: R) -> Self
    where
        R: ErrorRenderer,
    {
        self.error_renderer = Arc::new(renderer);
        self
    }

    pub fn route<H, T>(self, spec: RouteSpec, handler: H) -> Self
    where
        H: Handler<T, S>,
        T: 'static,
    {
        self.route_entry(RouteEntry::new(spec, handler))
    }

    pub fn route_entry(mut self, entry: RouteEntry<S>) -> Self {
        self.routes.push(entry);
        self
    }

    #[cfg(feature = "openapi")]
    pub fn mount_openapi(self, config: crate::openapi::OpenApiConfig) -> Self {
        crate::openapi::mount_openapi_routes(self, config)
    }

    pub fn group(mut self, group: RouteGroup<S>) -> Self {
        if self.deferred_error.is_none() {
            self.deferred_error = group.prefix_error;
        }
        self.routes.extend(group.routes);
        self
    }

    pub fn fallback<H, T>(mut self, spec: FallbackSpec, handler: H) -> Self
    where
        H: Handler<T, S>,
        T: 'static,
    {
        if let Some(existing) = &self.fallback {
            if self.deferred_error.is_none() {
                self.deferred_error = Some(BuildError::DuplicateFallback {
                    existing_route_id: existing.spec.id.to_string(),
                    conflicting_route_id: spec.id.to_string(),
                });
            }
            return self;
        }

        let factory: FallbackEndpointFactory<S> = Box::new(move |state, binding| {
            let svc = AuthGateService::new(binding, Handler::with_state(handler, state));
            Router::new().fallback_service(svc)
        });

        self.fallback = Some(PendingFallback { spec, factory });
        self
    }

    pub fn build_with_state(self, state: S) -> Result<KastronApp, BuildError> {
        self.build_internal(state, None)
    }

    #[cfg(feature = "reload")]
    pub(crate) fn build_with_shared_runtime(
        self,
        state: S,
        shared: SharedRuntimeResources,
    ) -> Result<KastronApp, BuildError> {
        self.build_internal(state, Some(shared))
    }

    fn build_internal(
        self,
        state: S,
        #[cfg(feature = "reload")] shared: Option<SharedRuntimeResources>,
        #[cfg(not(feature = "reload"))] shared: Option<()>,
    ) -> Result<KastronApp, BuildError> {
        install_sanitized_panic_hook();
        validate_config(&self.config)?;

        if let Some(err) = self.deferred_error {
            return Err(err);
        }

        let mut seen_route_ids: HashSet<RouteId> = HashSet::with_capacity(self.routes.len() + 1);
        let mut path_methods: HashMap<String, HashMap<Method, RouteId>> = HashMap::new();
        let mut matchit_checker: matchit::Router<String> = matchit::Router::new();

        // 第一阶段：纯元数据全量静态预检（零 panic）。
        for pending in &self.routes {
            if let Some(err) = &pending.group_error {
                return Err(err.clone());
            }

            let spec = &pending.spec;
            if spec.id.as_str().trim().is_empty() {
                return Err(BuildError::EmptyRouteId);
            }
            if !seen_route_ids.insert(spec.id.clone()) {
                return Err(BuildError::DuplicateRouteId {
                    route_id: spec.id.to_string(),
                });
            }

            if let Some(0) = spec.max_body_bytes {
                return Err(BuildError::InvalidConfig {
                    field: "route.max_body_bytes",
                    reason: format!("route '{}' max_body_bytes must be > 0", spec.id),
                });
            }

            if method_to_filter(&spec.method).is_none() {
                return Err(BuildError::UnsupportedHttpMethod {
                    route_id: spec.id.to_string(),
                    method: spec.method.as_str().to_owned(),
                });
            }

            validate_route_template_syntax(&spec.path).map_err(|reason| {
                BuildError::InvalidRoutePath {
                    route_id: spec.id.to_string(),
                    path: spec.path.clone(),
                    reason,
                }
            })?;

            if let Some(methods_for_path) = path_methods.get_mut(&spec.path) {
                if let Some(existing_id) = methods_for_path.get(&spec.method) {
                    return Err(BuildError::DuplicateMethodRoute {
                        path: spec.path.clone(),
                        method: spec.method.clone(),
                        existing_route_id: existing_id.to_string(),
                        conflicting_route_id: spec.id.to_string(),
                    });
                }
                methods_for_path.insert(spec.method.clone(), spec.id.clone());
            } else {
                matchit_checker
                    .insert(spec.path.clone(), spec.id.to_string())
                    .map_err(|err| classify_matchit_error(&spec.id, &spec.path, err))?;
                let mut methods_for_path = HashMap::new();
                methods_for_path.insert(spec.method.clone(), spec.id.clone());
                path_methods.insert(spec.path.clone(), methods_for_path);
            }

            if let AccessPolicy::Protected(scheme) = &spec.access {
                if !self.verifiers.contains_key(scheme) {
                    return Err(BuildError::MissingAuthVerifier {
                        route_id: spec.id.to_string(),
                        scheme: scheme.to_string(),
                    });
                }
            }
        }

        if let Some(fb) = &self.fallback {
            if fb.spec.id.as_str().trim().is_empty() {
                return Err(BuildError::EmptyRouteId);
            }
            if !seen_route_ids.insert(fb.spec.id.clone()) {
                return Err(BuildError::DuplicateRouteId {
                    route_id: fb.spec.id.to_string(),
                });
            }
            if let Some(0) = fb.spec.max_body_bytes {
                return Err(BuildError::InvalidConfig {
                    field: "fallback.max_body_bytes",
                    reason: format!("fallback '{}' max_body_bytes must be > 0", fb.spec.id),
                });
            }
            if let AccessPolicy::Protected(scheme) = &fb.spec.access {
                if !self.verifiers.contains_key(scheme) {
                    return Err(BuildError::MissingAuthVerifier {
                        route_id: fb.spec.id.to_string(),
                        scheme: scheme.to_string(),
                    });
                }
            }
        }

        #[cfg(feature = "reload")]
        let (admission, conn_semaphore, telemetry, version_telemetry, effective_revocation_ledger) =
            match shared {
                Some(s) => {
                    // 热发布发布器统一管控版本外吊销账本，确保跨快照强制共享同一份墓碑。
                    let derived = s.admission.derive_for_snapshot(
                        self.config.max_concurrency,
                        self.config.max_wait_queue,
                    );
                    (
                        Arc::new(derived),
                        s.conn_semaphore,
                        s.telemetry,
                        Some(Arc::new(RuntimeTelemetry::default())),
                        Some(s.revocation_ledger),
                    )
                }
                None => (
                    Arc::new(AdmissionController::new(
                        self.config.max_concurrency,
                        self.config.max_wait_queue,
                    )),
                    Arc::new(Semaphore::new(self.config.max_connections)),
                    Arc::new(RuntimeTelemetry::default()),
                    None,
                    self.revocation_ledger,
                ),
            };

        #[cfg(not(feature = "reload"))]
        let (admission, conn_semaphore, telemetry, version_telemetry, effective_revocation_ledger) = {
            let _ = shared;
            (
                Arc::new(AdmissionController::new(
                    self.config.max_concurrency,
                    self.config.max_wait_queue,
                )),
                Arc::new(Semaphore::new(self.config.max_connections)),
                Arc::new(RuntimeTelemetry::default()),
                None,
                self.revocation_ledger,
            )
        };

        // 第二阶段：预检全部通过，按唯一路径聚合 `MethodRouter`。
        let mut router: Router<()> = Router::new();
        let mut metadata = Vec::with_capacity(self.routes.len());
        let mut path_order: Vec<String> = Vec::new();
        let mut aggregated_methods: HashMap<String, MethodRouter<()>> = HashMap::new();

        for pending in self.routes {
            let spec = pending.spec;
            let filter = method_to_filter(&spec.method).expect("validated method");
            let effective_limit =
                effective_body_limit(self.config.max_body_bytes, spec.max_body_bytes);
            let compiled_access = compile_access(&spec.access, &self.verifiers);

            let implicit_head = spec.method == Method::GET
                && !path_methods
                    .get(&spec.path)
                    .is_some_and(|m| m.contains_key(&Method::HEAD));

            let binding = AuthGateBinding {
                route_id: spec.id.clone(),
                #[cfg(feature = "logging")]
                path_template: Arc::from(spec.path.as_str()),
                effective_body_limit: effective_limit,
                access: compiled_access,
                revocation_ledger: effective_revocation_ledger.clone(),
            };

            let prev_mr = match aggregated_methods.remove(&spec.path) {
                Some(existing) => existing,
                None => {
                    path_order.push(spec.path.clone());
                    MethodRouter::new()
                }
            };
            let next_mr = (pending.factory)(prev_mr, state.clone(), filter, binding);
            aggregated_methods.insert(spec.path.clone(), next_mr);

            metadata.push(RouteMetadata {
                id: spec.id,
                method: spec.method,
                path: spec.path,
                access: spec.access,
                effective_max_body_bytes: effective_limit,
                implicit_head,
                summary: spec.summary,
                description: spec.description,
                tags: spec.tags,
                operation_id: spec.operation_id,
                deprecated: spec.deprecated,
                request_schema: spec.request_schema,
                response_schemas: spec.response_schemas,
            });
        }

        for path in path_order {
            if let Some(mr) = aggregated_methods.remove(&path) {
                router = router.route(&path, mr);
            }
        }

        router = router.method_not_allowed_fallback(protocol_method_not_allowed);

        if let Some(fb) = self.fallback {
            let effective_limit =
                effective_body_limit(self.config.max_body_bytes, fb.spec.max_body_bytes);
            let compiled_access = compile_access(&fb.spec.access, &self.verifiers);
            let binding = AuthGateBinding {
                route_id: fb.spec.id,
                #[cfg(feature = "logging")]
                path_template: Arc::from("<fallback>"),
                effective_body_limit: effective_limit,
                access: compiled_access,
                revocation_ledger: effective_revocation_ledger.clone(),
            };
            let fb_router = (fb.factory)(state, binding);
            router = router.merge(fb_router);
        } else {
            router = router.fallback(protocol_not_found);
        }

        let runtime = Arc::new(EdgeRuntime {
            router,
            error_renderer: self.error_renderer,
            admission,
            conn_semaphore,
            body_read_timeout: self.config.body_read_timeout,
            handler_header_timeout: self.config.handler_header_timeout,
            stream_idle_timeout: self.config.stream_idle_timeout,
            telemetry,
            version_telemetry,
        });

        let routes: Arc<[RouteMetadata]> = Arc::from(metadata);
        #[cfg(feature = "openapi")]
        for sink in self.route_snapshot_sinks {
            let _ = sink.set(Arc::clone(&routes));
        }

        Ok(KastronApp {
            service: KastronService::new(runtime),
            config: self.config,
            routes,
        })
    }
}

impl KastronAppBuilder<()> {
    pub fn build(self) -> Result<KastronApp, BuildError> {
        self.build_with_state(())
    }
}

async fn protocol_not_found() -> Response {
    KastronError::not_found("requested resource was not found").into_response()
}

async fn protocol_method_not_allowed() -> Response {
    KastronError::method_not_allowed("method not allowed for this resource").into_response()
}

fn compile_access(
    policy: &AccessPolicy,
    verifiers: &HashMap<Arc<str>, Arc<dyn AuthVerifier>>,
) -> CompiledAccess {
    match policy {
        AccessPolicy::Public => CompiledAccess::Public,
        AccessPolicy::Protected(scheme) => {
            let verifier = verifiers
                .get(scheme)
                .expect("verifier presence checked in phase 1");
            CompiledAccess::Protected {
                scheme: Arc::clone(scheme),
                verifier: Arc::clone(verifier),
            }
        }
    }
}
