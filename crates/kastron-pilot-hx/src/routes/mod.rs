pub mod handlers;
pub mod openapi;
pub mod schemas;
pub mod yiyan;

#[cfg(test)]
mod tests;

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use http::StatusCode;
use kastron::{
    AccessPolicy, DocsUiMode, KastronApp, KastronAppBuilder, KastronModule, ModuleContext,
    ModuleFuture, OpenApiConfig, RouteGroup, RouteSpec, SnapshotCandidate,
};
use serde_json::json;

use crate::auth::HxApiKeyTotpVerifier;
use crate::config::Profile2C2G;
use crate::error::{HxErrorRenderer, PilotError, PilotResult};
use crate::routes::handlers::{
    handle_echo, handle_health_wal, handle_info_detail, handle_info_list, handle_session_create,
    handle_session_revoke, handle_session_validate, handle_yiyan,
};
use crate::routes::openapi::mount_pilot_openapi_route;
use crate::storage::{
    AuthCredentialStore, EndpointCatalogItem, EndpointCatalogStore, MetricsStore, RateLimitStore,
    SessionStore, SqliteWalStorage,
};

pub const DEFAULT_SESSION_COOKIE_NAME: &str = "hx_session";
pub const DEFAULT_YIYAN_RATE_LIMIT: u64 = 120;
pub const DEFAULT_YIYAN_RATE_WINDOW_SECS: u64 = 60;
pub const DEFAULT_SESSION_CREATE_RATE_LIMIT: u64 = 30;
pub const DEFAULT_SESSION_CREATE_RATE_WINDOW_SECS: u64 = 60;
pub const DEFAULT_SESSION_TTL_SECS: u64 = 3600;
pub const DEFAULT_RELEASE_TAG: &str = "v1";

pub const PATH_YIYAN: &str = "/api/v1/example/yiyan";
pub const PATH_ECHO: &str = "/api/v1/example/echo";
pub const PATH_INFO_LIST: &str = "/api/v1/info/list";
pub const PATH_INFO_DETAIL: &str = "/api/v1/info/detail/{*path}";
pub const PATH_SESSION_CREATE: &str = "/api/v1/session/create";
pub const PATH_SESSION_VALIDATE: &str = "/api/v1/session/validate";
pub const PATH_SESSION_REVOKE: &str = "/api/v1/session/revoke";
pub const PATH_HEALTH_WAL: &str = "/api/v1/health/wal";

/// 记录到 `MetricsStore` 的规范业务路径列表。
///
/// `/api/v1/info/list` 与 `/api/v1/info/detail/{*path}` 显式排除，保证只读目录查询在请求期与
/// 后台批刷期均保持 100% 零 DB 写入放大。
pub const PILOT_METRIC_PATHS: &[&str] = &[
    PATH_YIYAN,
    PATH_ECHO,
    PATH_SESSION_CREATE,
    PATH_SESSION_VALIDATE,
    PATH_SESSION_REVOKE,
    PATH_HEALTH_WAL,
];

pub use handlers::X_HX_SESSION_HEADER as PILOT_SESSION_HEADER;
pub use openapi::{
    OPENAPI_SCHEME_API_KEY, OPENAPI_SCHEME_BEARER_API_KEY, OPENAPI_SCHEME_SESSION_COOKIE,
    OPENAPI_SCHEME_SESSION_HEADER, OPENAPI_SCHEME_TOTP_TOKEN, generate_pilot_openapi_document,
    pilot_openapi_info,
};
pub use schemas::{
    CreateSessionRequest, EchoCallerInfo, EchoData, EchoRequest, EchoResponse,
    EndpointDetailResponse, EndpointInfoView, EndpointListData, EndpointListResponse,
    SessionCreateData, SessionCreateResponse, SessionRevokeData, SessionRevokeResponse,
    SessionValidateData, SessionValidateResponse, WalHealthEnvelope, WalHealthResponse, YiyanData,
    YiyanQuery, YiyanResponse,
};
pub use yiyan::{YiyanCatalog, YiyanQuote};

/// 业务试点路由运行配置（基于可信 IP 的限流配额、会话 TTL、Cookie 安全属性与快照发布标识）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PilotRouteConfig {
    pub yiyan_rate_limit_per_window: u64,
    pub yiyan_rate_limit_window_secs: u64,
    pub session_create_rate_limit_per_window: u64,
    pub session_create_rate_limit_window_secs: u64,
    pub default_session_ttl_secs: u64,
    pub session_cookie_name: String,
    /// 生产默认 `true` 输出 `Secure` 属性；本地明文回环测试可显式关闭。
    pub secure_cookie: bool,
    pub release_tag: String,
}

impl Default for PilotRouteConfig {
    fn default() -> Self {
        Self {
            yiyan_rate_limit_per_window: DEFAULT_YIYAN_RATE_LIMIT,
            yiyan_rate_limit_window_secs: DEFAULT_YIYAN_RATE_WINDOW_SECS,
            session_create_rate_limit_per_window: DEFAULT_SESSION_CREATE_RATE_LIMIT,
            session_create_rate_limit_window_secs: DEFAULT_SESSION_CREATE_RATE_WINDOW_SECS,
            default_session_ttl_secs: DEFAULT_SESSION_TTL_SECS,
            session_cookie_name: DEFAULT_SESSION_COOKIE_NAME.to_owned(),
            secure_cookie: true,
            release_tag: DEFAULT_RELEASE_TAG.to_owned(),
        }
    }
}

impl PilotRouteConfig {
    pub fn with_yiyan_rate_limit(mut self, limit: u64, window_secs: u64) -> Self {
        self.yiyan_rate_limit_per_window = limit;
        self.yiyan_rate_limit_window_secs = window_secs;
        self
    }

    pub fn with_session_create_rate_limit(mut self, limit: u64, window_secs: u64) -> Self {
        self.session_create_rate_limit_per_window = limit;
        self.session_create_rate_limit_window_secs = window_secs;
        self
    }

    pub fn with_default_session_ttl_secs(mut self, ttl_secs: u64) -> Self {
        self.default_session_ttl_secs = ttl_secs;
        self
    }

    pub fn with_session_cookie_name(mut self, name: impl Into<String>) -> Self {
        self.session_cookie_name = name.into();
        self
    }

    pub fn with_secure_cookie(mut self, secure: bool) -> Self {
        self.secure_cookie = secure;
        self
    }

    pub fn with_release_tag(mut self, tag: impl Into<String>) -> Self {
        self.release_tag = tag.into();
        self
    }

    pub fn validate(&self) -> PilotResult<()> {
        if self.yiyan_rate_limit_per_window == 0 {
            return Err(PilotError::invalid_config(
                "yiyan_rate_limit_per_window must be greater than 0",
            ));
        }
        if self.yiyan_rate_limit_window_secs == 0 {
            return Err(PilotError::invalid_config(
                "yiyan_rate_limit_window_secs must be greater than 0",
            ));
        }
        if self.session_create_rate_limit_per_window == 0 {
            return Err(PilotError::invalid_config(
                "session_create_rate_limit_per_window must be greater than 0",
            ));
        }
        if self.session_create_rate_limit_window_secs == 0 {
            return Err(PilotError::invalid_config(
                "session_create_rate_limit_window_secs must be greater than 0",
            ));
        }
        if self.default_session_ttl_secs < 60 || self.default_session_ttl_secs > 86_400 {
            return Err(PilotError::invalid_config(
                "default_session_ttl_secs must be within 60..=86400",
            ));
        }
        if self.session_cookie_name.trim().is_empty()
            || !self
                .session_cookie_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err(PilotError::invalid_config(
                "session_cookie_name must be non-empty ASCII token characters",
            ));
        }
        if self.release_tag.trim().is_empty() {
            return Err(PilotError::invalid_config("release_tag must not be empty"));
        }
        Ok(())
    }
}

/// 业务试点路由共享不可变状态。
///
/// 全部业务读写仅通过 5 大窄存储 Trait 对象访问；`storage` 字段仅用于只读 WAL 健康快照与
/// 生命周期协调，严禁向业务层暴露裸连接或 SQL 执行能力。
#[derive(Clone)]
pub struct PilotState {
    auth_store: Arc<dyn AuthCredentialStore>,
    catalog_store: Arc<dyn EndpointCatalogStore>,
    rate_limit_store: Arc<dyn RateLimitStore>,
    session_store: Arc<dyn SessionStore>,
    metrics_store: Arc<dyn MetricsStore>,
    storage: Arc<SqliteWalStorage>,
    yiyan: Arc<YiyanCatalog>,
    route_config: Arc<PilotRouteConfig>,
    recorded_metric_hits: Arc<AtomicU64>,
}

impl fmt::Debug for PilotState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PilotState")
            .field("route_config", &self.route_config)
            .field("yiyan_count", &self.yiyan.len())
            .field(
                "recorded_metric_hits",
                &self.recorded_metric_hits.load(Ordering::Relaxed),
            )
            .finish()
    }
}

impl PilotState {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        auth_store: Arc<dyn AuthCredentialStore>,
        catalog_store: Arc<dyn EndpointCatalogStore>,
        rate_limit_store: Arc<dyn RateLimitStore>,
        session_store: Arc<dyn SessionStore>,
        metrics_store: Arc<dyn MetricsStore>,
        storage: Arc<SqliteWalStorage>,
        yiyan: Arc<YiyanCatalog>,
        route_config: PilotRouteConfig,
    ) -> Self {
        Self {
            auth_store,
            catalog_store,
            rate_limit_store,
            session_store,
            metrics_store,
            storage,
            yiyan,
            route_config: Arc::new(route_config),
            recorded_metric_hits: Arc::new(AtomicU64::new(0)),
        }
    }

    /// 基于单个 [`SqliteWalStorage`] 实例构造全部 5 大窄存储 Trait 视图。
    pub fn from_sqlite(storage: Arc<SqliteWalStorage>, route_config: PilotRouteConfig) -> Self {
        let auth_store: Arc<dyn AuthCredentialStore> = storage.clone();
        let catalog_store: Arc<dyn EndpointCatalogStore> = storage.clone();
        let rate_limit_store: Arc<dyn RateLimitStore> = storage.clone();
        let session_store: Arc<dyn SessionStore> = storage.clone();
        let metrics_store: Arc<dyn MetricsStore> = storage.clone();
        Self::new(
            auth_store,
            catalog_store,
            rate_limit_store,
            session_store,
            metrics_store,
            storage,
            Arc::new(YiyanCatalog::synthetic_default()),
            route_config,
        )
    }

    pub fn with_yiyan(mut self, yiyan: Arc<YiyanCatalog>) -> Self {
        self.yiyan = yiyan;
        self
    }

    pub fn with_yiyan_quotes(self, quotes: Vec<YiyanQuote>) -> Self {
        self.with_yiyan(Arc::new(YiyanCatalog::from_quotes(quotes)))
    }

    pub fn with_route_config(mut self, route_config: PilotRouteConfig) -> Self {
        self.route_config = Arc::new(route_config);
        self
    }

    /// 跨快照热发布时注入共享计次器，便于验证跨代总计次与最终落盘指标的严格一致性。
    pub fn with_shared_metric_counter(mut self, counter: Arc<AtomicU64>) -> Self {
        self.recorded_metric_hits = counter;
        self
    }

    pub fn auth_store(&self) -> &Arc<dyn AuthCredentialStore> {
        &self.auth_store
    }

    pub fn catalog_store(&self) -> &Arc<dyn EndpointCatalogStore> {
        &self.catalog_store
    }

    pub fn rate_limit_store(&self) -> &Arc<dyn RateLimitStore> {
        &self.rate_limit_store
    }

    pub fn session_store(&self) -> &Arc<dyn SessionStore> {
        &self.session_store
    }

    pub fn metrics_store(&self) -> &Arc<dyn MetricsStore> {
        &self.metrics_store
    }

    pub fn storage(&self) -> &Arc<SqliteWalStorage> {
        &self.storage
    }

    pub fn yiyan(&self) -> &YiyanCatalog {
        &self.yiyan
    }

    pub fn route_config(&self) -> &PilotRouteConfig {
        &self.route_config
    }

    pub fn recorded_metric_hits(&self) -> u64 {
        self.recorded_metric_hits.load(Ordering::Acquire)
    }

    pub(crate) fn record_metric_hit(&self, path: &str, ok: bool) {
        self.metrics_store.record_hit(path, ok);
        self.recorded_metric_hits.fetch_add(1, Ordering::AcqRel);
    }
}

/// 业务试点运行时模块（实现 [`KastronModule`]），负责共享存储后台刷盘幂等激活与停机收尾。
///
/// 生命周期边界：
/// - 共享后台定时刷盘任务所有权统一归于 [`SqliteWalStorage`]（由 `on_init` 幂等调用
///   `start_background_flusher()`），避免跨代热发布产生重复刷盘定时器；
/// - `on_shutdown` 显式冲刷本代残留指标并严格向上传播错误（绝不吞错）；
/// - 默认 `shutdown_storage_on_stop = false`，热发布旧代退役不关闭外部共享存储；单代独占存储时
///   可通过 [`Self::with_owned_storage_shutdown`] 显式开启。
pub struct PilotRuntimeModule {
    metrics_store: Arc<dyn MetricsStore>,
    storage: Arc<SqliteWalStorage>,
    shutdown_storage_on_stop: bool,
}

impl PilotRuntimeModule {
    pub fn new(state: &PilotState) -> Self {
        Self {
            metrics_store: Arc::clone(state.metrics_store()),
            storage: Arc::clone(state.storage()),
            shutdown_storage_on_stop: false,
        }
    }

    /// 显式控制本模块停机时是否连带关闭底层 [`SqliteWalStorage`]。
    pub fn with_owned_storage_shutdown(mut self, shutdown_storage: bool) -> Self {
        self.shutdown_storage_on_stop = shutdown_storage;
        self
    }
}

impl KastronModule for PilotRuntimeModule {
    fn name(&self) -> &'static str {
        "kastron-pilot-hx-runtime"
    }

    fn on_init<'a>(&'a self, _ctx: &'a ModuleContext) -> ModuleFuture<'a> {
        let storage = Arc::clone(&self.storage);
        Box::pin(async move {
            storage.start_background_flusher();
            Ok(())
        })
    }

    fn on_shutdown<'a>(&'a self, _ctx: &'a ModuleContext) -> ModuleFuture<'a> {
        let metrics_store = Arc::clone(&self.metrics_store);
        let storage = Arc::clone(&self.storage);
        let shutdown_storage = self.shutdown_storage_on_stop;
        Box::pin(async move {
            metrics_store
                .flush_now()
                .await
                .map_err(PilotError::into_kastron_error)?;
            if shutdown_storage {
                storage
                    .shutdown()
                    .await
                    .map_err(PilotError::into_kastron_error)?;
            }
            Ok(())
        })
    }
}

/// 返回 6 组试点业务路由对应的初始公开/受控目录元数据，用于启动期 `EndpointCatalogStore::sync_endpoints`。
pub fn default_pilot_catalog_items() -> Vec<EndpointCatalogItem> {
    vec![
        EndpointCatalogItem {
            path: PATH_YIYAN.to_owned(),
            method: "GET".to_owned(),
            name: "Synthetic Yiyan Quote".to_owned(),
            category: "example".to_owned(),
            description:
                "Returns a synthetic quote with optional category, length and format filters."
                    .to_owned(),
            is_public: true,
            enabled: true,
            rate_limit_per_min: DEFAULT_YIYAN_RATE_LIMIT as u32,
        },
        EndpointCatalogItem {
            path: PATH_ECHO.to_owned(),
            method: "POST".to_owned(),
            name: "Protected Echo".to_owned(),
            category: "example".to_owned(),
            description: "API Key + single-use 8-digit TOTP protected structured echo endpoint."
                .to_owned(),
            is_public: true,
            enabled: true,
            rate_limit_per_min: 60,
        },
        EndpointCatalogItem {
            path: PATH_INFO_LIST.to_owned(),
            method: "GET".to_owned(),
            name: "Endpoint Catalog List".to_owned(),
            category: "info".to_owned(),
            description: "Read-only public endpoint catalog merged with real-time hit counters."
                .to_owned(),
            is_public: true,
            enabled: true,
            rate_limit_per_min: 240,
        },
        EndpointCatalogItem {
            path: PATH_INFO_DETAIL.to_owned(),
            method: "GET".to_owned(),
            name: "Endpoint Catalog Detail".to_owned(),
            category: "info".to_owned(),
            description: "Read-only single endpoint detail lookup merged with hit counters."
                .to_owned(),
            is_public: true,
            enabled: true,
            rate_limit_per_min: 240,
        },
        EndpointCatalogItem {
            path: PATH_SESSION_CREATE.to_owned(),
            method: "POST".to_owned(),
            name: "Session Create".to_owned(),
            category: "session".to_owned(),
            description:
                "Creates a server-issued anonymous SHA-256 hashed session and sets HttpOnly cookie."
                    .to_owned(),
            is_public: true,
            enabled: true,
            rate_limit_per_min: DEFAULT_SESSION_CREATE_RATE_LIMIT as u32,
        },
        EndpointCatalogItem {
            path: PATH_SESSION_VALIDATE.to_owned(),
            method: "GET".to_owned(),
            name: "Session Validate".to_owned(),
            category: "session".to_owned(),
            description: "Validates and touches an active session from Cookie or x-hx-session."
                .to_owned(),
            is_public: true,
            enabled: true,
            rate_limit_per_min: 240,
        },
        EndpointCatalogItem {
            path: PATH_SESSION_REVOKE.to_owned(),
            method: "POST".to_owned(),
            name: "Session Revoke".to_owned(),
            category: "session".to_owned(),
            description: "Revokes an active session and clears the session cookie.".to_owned(),
            is_public: true,
            enabled: true,
            rate_limit_per_min: 60,
        },
        EndpointCatalogItem {
            path: PATH_HEALTH_WAL.to_owned(),
            method: "GET".to_owned(),
            name: "WAL Storage Health".to_owned(),
            category: "ops".to_owned(),
            description: "Protected sanitized SQLite WAL health and backpressure telemetry."
                .to_owned(),
            is_public: false,
            enabled: true,
            rate_limit_per_min: 60,
        },
    ]
}

pub fn pilot_openapi_config(release_tag: &str) -> OpenApiConfig {
    OpenApiConfig::new(pilot_openapi_info(release_tag), AccessPolicy::public())
        .docs_ui(DocsUiMode::InlineMinimal)
}

fn apply_profile_to_builder(
    builder: KastronAppBuilder<()>,
    profile: &Profile2C2G,
) -> KastronAppBuilder<()> {
    let cfg = profile.to_kastron_config();
    builder
        .max_body_bytes(cfg.max_body_bytes)
        .header_read_timeout(cfg.header_read_timeout)
        .body_read_timeout(cfg.body_read_timeout)
        .handler_header_timeout(cfg.handler_header_timeout)
        .stream_idle_timeout(cfg.stream_idle_timeout)
        .max_concurrency(cfg.max_concurrency)
        .max_connections(cfg.max_connections)
        .max_wait_queue(cfg.max_wait_queue)
}

fn build_pilot_route_group(state: PilotState, scheme_name: &str) -> RouteGroup<()> {
    let yiyan_spec = RouteSpec::get(
        "pilot.example.yiyan",
        "/example/yiyan",
        AccessPolicy::public(),
    )
    .summary("Fetch a synthetic yiyan quote")
    .tags(["example", "public"])
    .operation_id("getExampleYiyan")
    .response_schema::<YiyanResponse>(StatusCode::OK)
    .response_schema_raw(
        StatusCode::OK,
        "text/plain; charset=utf-8",
        json!({
            "type": "string",
            "description": "Plain-text quote when encode=text"
        }),
        Some(json!("守住边界，系统才能长久稳态运行。")),
    );

    let echo_spec = RouteSpec::post(
        "pilot.example.echo",
        "/example/echo",
        AccessPolicy::protected(scheme_name),
    )
    .summary("Authenticated structured echo")
    .tags(["example", "protected"])
    .operation_id("postExampleEcho")
    .max_body_bytes(16 * 1024)
    .request_schema_validated::<EchoRequest>()
    .response_schema::<EchoResponse>(StatusCode::OK);

    let info_list_spec = RouteSpec::get("pilot.info.list", "/info/list", AccessPolicy::public())
        .summary("List public endpoints with hit metrics")
        .tags(["info", "public"])
        .operation_id("listPublicEndpoints")
        .response_schema::<EndpointListResponse>(StatusCode::OK);

    let info_detail_spec = RouteSpec::get(
        "pilot.info.detail",
        "/info/detail/{*path}",
        AccessPolicy::public(),
    )
    .summary("Fetch single public endpoint metadata and metrics")
    .tags(["info", "public"])
    .operation_id("getEndpointDetail")
    .response_schema::<EndpointDetailResponse>(StatusCode::OK);

    let session_create_spec = RouteSpec::post(
        "pilot.session.create",
        "/session/create",
        AccessPolicy::public(),
    )
    .summary("Create a server-issued anonymous hashed session and set HttpOnly cookie")
    .tags(["session", "public"])
    .operation_id("createSession")
    .max_body_bytes(8 * 1024)
    .request_schema_validated::<CreateSessionRequest>()
    .response_schema::<SessionCreateResponse>(StatusCode::CREATED);

    let session_validate_spec = RouteSpec::get(
        "pilot.session.validate",
        "/session/validate",
        AccessPolicy::public(),
    )
    .summary("Validate an active session token")
    .tags(["session", "public"])
    .operation_id("validateSession")
    .response_schema::<SessionValidateResponse>(StatusCode::OK);

    let session_revoke_spec = RouteSpec::post(
        "pilot.session.revoke",
        "/session/revoke",
        AccessPolicy::public(),
    )
    .summary("Revoke an active session token")
    .tags(["session", "public"])
    .operation_id("revokeSession")
    .response_schema::<SessionRevokeResponse>(StatusCode::OK);

    let health_wal_spec = RouteSpec::get(
        "pilot.health.wal",
        "/health/wal",
        AccessPolicy::protected(scheme_name),
    )
    .summary("Sanitized SQLite WAL storage health telemetry")
    .tags(["ops", "protected"])
    .operation_id("getWalHealth")
    .response_schema::<WalHealthEnvelope>(StatusCode::OK);

    RouteGroup::new("/api/v1")
        .route(yiyan_spec, handle_yiyan)
        .route(echo_spec, handle_echo)
        .route(info_list_spec, handle_info_list)
        .route(info_detail_spec, handle_info_detail)
        .route(session_create_spec, handle_session_create)
        .route(session_validate_spec, handle_session_validate)
        .route(session_revoke_spec, handle_session_revoke)
        .route(health_wal_spec, handle_health_wal)
        .with_state(state)
}

/// 构造已绑定 2C2G 配置、`HxErrorRenderer`、双因子鉴权器与完整 OpenAPI 3.1 契约的 [`KastronAppBuilder`]。
///
/// 强制校验 `verifier.policy().enforce_endpoint_whitelist == true`，防止运行期误降级关闭端点白名单。
pub fn build_pilot_builder(
    state: PilotState,
    verifier: HxApiKeyTotpVerifier,
    profile: &Profile2C2G,
) -> PilotResult<KastronAppBuilder<()>> {
    profile.validate()?;
    state.route_config().validate()?;
    if !verifier.policy().enforce_endpoint_whitelist {
        return Err(PilotError::invalid_config(
            "verifier policy must enforce endpoint whitelist",
        ));
    }

    let scheme_name = verifier.policy().scheme_name.clone();
    let require_totp = verifier.policy().require_totp;
    let release_tag = state.route_config().release_tag.clone();
    let session_cookie_name = state.route_config().session_cookie_name.clone();

    // 先构建一份业务路由快照，供增强型 OpenAPI 3.1 文档在构建期静态预生成（热路径零分配）。
    let preview_app = apply_profile_to_builder(KastronApp::builder(), profile)
        .with_error_renderer(HxErrorRenderer)
        .auth_verifier(scheme_name.clone(), verifier.clone())
        .group(build_pilot_route_group(state.clone(), scheme_name.as_ref()))
        .build()
        .map_err(|err| {
            PilotError::invalid_config(format!("failed to build pilot routes: {err}"))
        })?;

    let api_group = build_pilot_route_group(state, scheme_name.as_ref());
    let builder = apply_profile_to_builder(KastronApp::builder(), profile)
        .with_error_renderer(HxErrorRenderer)
        .auth_verifier(scheme_name.clone(), verifier)
        .group(api_group);

    Ok(mount_pilot_openapi_route(
        builder,
        &preview_app,
        &release_tag,
        require_totp,
        &session_cookie_name,
        scheme_name.as_ref(),
    ))
}

/// 构造可直接交付 [`kastron::KastronServer::new`] 的试点业务 [`KastronApp`]。
pub fn build_pilot_app(
    state: PilotState,
    verifier: HxApiKeyTotpVerifier,
    profile: &Profile2C2G,
) -> PilotResult<KastronApp> {
    let builder = build_pilot_builder(state, verifier, profile)?;
    builder
        .build()
        .map_err(|err| PilotError::invalid_config(format!("failed to build pilot app: {err}")))
}

/// 构造可挂载进 [`kastron::SnapshotPublisher`] 做热发布切换与排空演练的 [`SnapshotCandidate`]。
pub fn build_pilot_candidate(
    state: PilotState,
    verifier: HxApiKeyTotpVerifier,
    profile: &Profile2C2G,
    reason: Option<String>,
) -> PilotResult<SnapshotCandidate> {
    let module = PilotRuntimeModule::new(&state);
    let builder = build_pilot_builder(state, verifier, profile)?;
    let mut candidate = SnapshotCandidate::new(builder).with_module(module);
    if let Some(r) = reason {
        candidate = candidate.with_reason(r);
    }
    Ok(candidate)
}
