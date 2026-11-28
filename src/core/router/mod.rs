mod builder;

use std::convert::Infallible;
use std::fmt;
use std::future::Future;
use std::marker::PhantomData;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use axum::Router;
use axum::body::Body;
use axum::handler::Handler;
use axum::response::Response;
use axum::routing::{MethodFilter, MethodRouter};
use bytes::Bytes;
use http::Request;
use http_body::Body as HttpBody;
use tower_service::Service;

use crate::auth::{AuthGateBinding, AuthGateService};
use crate::core::spec::{join_group_path, validate_group_prefix, validate_route_template_syntax};
use crate::core::types::RequestOutcomeStats;
use crate::http::body::KastronResponseBody;
use crate::http::edge::KastronService;

pub use crate::core::spec::{
    BuildError, DEFAULT_BODY_READ_TIMEOUT, DEFAULT_HANDLER_HEADER_TIMEOUT,
    DEFAULT_HEADER_READ_TIMEOUT, DEFAULT_MAX_CONCURRENCY, DEFAULT_MAX_CONNECTIONS,
    DEFAULT_MAX_WAIT_QUEUE, DEFAULT_STREAM_IDLE_TIMEOUT, FallbackSpec, KastronConfig,
    MAX_ROUTE_PARAMS, MAX_TIMEOUT_DURATION, PayloadSchemaMetadata, ResponseSchemaMetadata,
    RouteMetadata, RouteSpec,
};
pub use builder::KastronAppBuilder;
#[cfg(feature = "reload")]
pub(crate) use builder::SharedRuntimeResources;

pub(crate) type MethodEndpointFactory<S> =
    Box<dyn FnOnce(MethodRouter<()>, S, MethodFilter, AuthGateBinding) -> MethodRouter<()> + Send>;

pub(crate) type FallbackEndpointFactory<S> =
    Box<dyn FnOnce(S, AuthGateBinding) -> Router<()> + Send>;

/// 封装声明式 [`RouteSpec`] 与类型擦除 handler 工厂的公开路由条目。
///
/// 供无宏手写模块化注册与 `kastron-macros` 属性宏直接生成，无需暴露任何 `__private` 内部接口。
pub struct RouteEntry<S = ()> {
    pub(crate) spec: RouteSpec,
    pub(crate) group_error: Option<BuildError>,
    pub(crate) factory: MethodEndpointFactory<S>,
}

impl<S> fmt::Debug for RouteEntry<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RouteEntry")
            .field("spec", &self.spec)
            .field("has_group_error", &self.group_error.is_some())
            .finish()
    }
}

impl<S> RouteEntry<S>
where
    S: Clone + Send + Sync + 'static,
{
    pub fn new<H, T>(spec: RouteSpec, handler: H) -> Self
    where
        H: Handler<T, S>,
        T: 'static,
    {
        let factory: MethodEndpointFactory<S> =
            Box::new(move |method_router, state, filter, binding| {
                let svc = AuthGateService::new(binding, Handler::with_state(handler, state));
                method_router.on_service(filter, svc)
            });
        Self {
            spec,
            group_error: None,
            factory,
        }
    }

    pub fn spec(&self) -> &RouteSpec {
        &self.spec
    }

    pub fn spec_mut(&mut self) -> &mut RouteSpec {
        &mut self.spec
    }

    pub fn map_spec(mut self, f: impl FnOnce(RouteSpec) -> RouteSpec) -> Self {
        self.spec = f(self.spec);
        self
    }

    /// 绑定当前路由所需状态并擦除为上层状态 `S2`。
    pub fn with_state<S2>(self, state: S) -> RouteEntry<S2>
    where
        S2: Clone + Send + Sync + 'static,
    {
        let old_factory = self.factory;
        let new_factory: MethodEndpointFactory<S2> =
            Box::new(move |mr, _parent_state, filter, binding| {
                old_factory(mr, state, filter, binding)
            });
        RouteEntry {
            spec: self.spec,
            group_error: self.group_error,
            factory: new_factory,
        }
    }
}

/// 声明式路由组。
///
/// 在构建期完成纯前缀拼接并汇入统一路由表，避免 `axum::Router::nest` 静默兼容尾斜杠及在通配路径上 `panic!`。
pub struct RouteGroup<S = ()> {
    pub(crate) prefix: String,
    pub(crate) prefix_error: Option<BuildError>,
    pub(crate) routes: Vec<RouteEntry<S>>,
    _marker: PhantomData<fn(S)>,
}

impl<S> RouteGroup<S>
where
    S: Clone + Send + Sync + 'static,
{
    pub fn new(prefix: impl Into<String>) -> Self {
        let prefix = prefix.into();
        let prefix_error = validate_group_prefix(&prefix).err();
        Self {
            prefix,
            prefix_error,
            routes: Vec::new(),
            _marker: PhantomData,
        }
    }

    pub fn route<H, T>(self, spec: RouteSpec, handler: H) -> Self
    where
        H: Handler<T, S>,
        T: 'static,
    {
        self.route_entry(RouteEntry::new(spec, handler))
    }

    pub fn route_entry(mut self, mut entry: RouteEntry<S>) -> Self {
        let mut group_error = self.prefix_error.clone().or(entry.group_error.take());
        if group_error.is_none() {
            if let Err(reason) = validate_route_template_syntax(&entry.spec.path) {
                group_error = Some(BuildError::InvalidRoutePath {
                    route_id: entry.spec.id.to_string(),
                    path: entry.spec.path.clone(),
                    reason,
                });
            } else {
                entry.spec.path = join_group_path(&self.prefix, &entry.spec.path);
            }
        }
        entry.group_error = group_error;
        self.routes.push(entry);
        self
    }

    pub fn group(mut self, child: RouteGroup<S>) -> Self {
        let combined_err = self.prefix_error.clone().or(child.prefix_error);
        if child.routes.is_empty() {
            if self.prefix_error.is_none() {
                self.prefix_error = combined_err;
            }
            return self;
        }

        for mut pending in child.routes {
            if pending.group_error.is_none() {
                if let Some(err) = combined_err.clone() {
                    pending.group_error = Some(err);
                } else {
                    pending.spec.path = join_group_path(&self.prefix, &pending.spec.path);
                }
            }
            self.routes.push(pending);
        }
        self
    }

    /// 绑定子模块自有状态并擦除为任意上层状态 `S2`，便于模块化状态隔离。
    pub fn with_state<S2>(self, state: S) -> RouteGroup<S2>
    where
        S2: Clone + Send + Sync + 'static,
    {
        let routes = self
            .routes
            .into_iter()
            .map(|entry| entry.with_state(state.clone()))
            .collect();

        RouteGroup {
            prefix: self.prefix,
            prefix_error: self.prefix_error,
            routes,
            _marker: PhantomData,
        }
    }
}

/// 构建完成的可执行 Kastron 应用实例。
///
/// 内部不提供挂载裸 `axum::Router` 的通道，确保所有流量 100% 经过 Edge 接入层与方法级 `AuthGate`。
#[derive(Clone)]
pub struct KastronApp {
    pub(crate) service: KastronService,
    pub(crate) config: KastronConfig,
    pub(crate) routes: Arc<[RouteMetadata]>,
}

impl fmt::Debug for KastronApp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KastronApp")
            .field("config", &self.config)
            .field("route_count", &self.routes.len())
            .field("stats", &self.stats())
            .finish()
    }
}

impl KastronApp {
    pub fn builder() -> KastronAppBuilder<()> {
        KastronAppBuilder::new()
    }

    pub fn builder_with_state<S>() -> KastronAppBuilder<S>
    where
        S: Clone + Send + Sync + 'static,
    {
        KastronAppBuilder::new()
    }

    pub fn config(&self) -> &KastronConfig {
        &self.config
    }

    pub fn routes(&self) -> &[RouteMetadata] {
        &self.routes
    }

    pub fn available_permits(&self) -> usize {
        self.service.available_permits()
    }

    pub fn active_requests(&self) -> usize {
        self.service
            .effective_max_concurrency()
            .saturating_sub(self.service.available_permits())
    }

    pub fn available_connection_permits(&self) -> usize {
        self.service.available_connection_permits()
    }

    pub fn active_connections(&self) -> usize {
        self.config
            .max_connections
            .saturating_sub(self.service.available_connection_permits())
    }

    pub fn stats(&self) -> RequestOutcomeStats {
        self.service.stats()
    }

    #[cfg(feature = "reload")]
    pub(crate) fn version_stats(&self) -> RequestOutcomeStats {
        self.service.version_stats()
    }

    pub fn completed_requests(&self) -> u64 {
        self.service.completed_requests()
    }

    pub fn limit_exceeded_requests(&self) -> u64 {
        self.service.limit_exceeded_requests()
    }

    pub fn cancelled_requests(&self) -> u64 {
        self.service.cancelled_requests()
    }

    pub fn connection_errors(&self) -> u64 {
        self.service.connection_errors()
    }

    pub fn into_service(self) -> KastronService {
        self.service
    }

    #[cfg(feature = "reload")]
    pub(crate) fn edge_runtime(&self) -> Arc<crate::http::edge::EdgeRuntime> {
        Arc::clone(&self.service.runtime)
    }

    #[cfg(feature = "reload")]
    pub(crate) fn routes_arc(&self) -> Arc<[RouteMetadata]> {
        Arc::clone(&self.routes)
    }
}

impl<B> Service<Request<B>> for KastronApp
where
    B: HttpBody<Data = Bytes> + Send + 'static,
    B::Error: fmt::Display + Send + Sync + 'static,
{
    type Response = Response<KastronResponseBody<Body, ()>>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        <KastronService as Service<Request<B>>>::poll_ready(&mut self.service, cx)
    }

    fn call(&mut self, req: Request<B>) -> Self::Future {
        self.service.call(req)
    }
}
