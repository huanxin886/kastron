use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::header::{HeaderName, HeaderValue};
use http::{HeaderMap, Response, StatusCode};
use kastron::{KastronError, KastronResult, RawRequest, VerifiedCaller};

use crate::config::{FORBIDDEN_REQUEST_HEADER_PREFIX, ProtocolBudgets};
use crate::error::IpcError;
use crate::protocol::CallerSnapshot;
use crate::supervisor::{InvokeInput, IpcPluginClient};

#[cfg(feature = "reload")]
use std::sync::RwLock;
#[cfg(feature = "reload")]
use std::sync::atomic::{AtomicU8, Ordering};

#[cfg(feature = "reload")]
use crate::config::PluginConfig;
#[cfg(feature = "reload")]
use kastron::{
    KastronAppBuilder, KastronModule, ModuleContext, ModuleFuture, RouteSpec, ServiceKey,
};

/// 严禁从插件侧车透传回 HTTP 客户端的逐跳头与响应走私敏感头（小写匹配）。
///
/// 显式剔除 `content-length` 以交由 HTTP 服务器按实际 `Bytes` 负载长度重新计算，
/// 防止恶意的或缺陷侧车伪造 `Content-Length` 引发响应走私或截断。
pub const FORBIDDEN_RESPONSE_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "proxy-connection",
    "content-length",
];

/// 判断响应头名是否属于应被宿主网关剔除的逐跳头、`content-length` 或 `x-kastron-*` 内部头。
pub fn is_forbidden_response_header(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    lower.starts_with(FORBIDDEN_REQUEST_HEADER_PREFIX)
        || FORBIDDEN_RESPONSE_HEADERS.contains(&lower.as_str())
}

/// 过滤侧车响应头（默认剥离 `Set-Cookie`、静态与 `Connection` 动态逐跳头、`content-length` 与 `x-kastron-*`）。
pub fn filter_response_headers(headers: &[(String, String)]) -> HeaderMap {
    filter_response_headers_with_policy(headers, false)
}

/// 按显式 `Set-Cookie` 策略过滤侧车响应头，同时解析 `Connection` 剔除全部动态逐跳头。
pub fn filter_response_headers_with_policy(
    headers: &[(String, String)],
    allow_set_cookie: bool,
) -> HeaderMap {
    let mut dynamic_hop: HashSet<String> = HashSet::new();
    for (name, value) in headers {
        if name.trim().eq_ignore_ascii_case("connection") {
            for token in value.split(',') {
                let lowered = token.trim().to_ascii_lowercase();
                if !lowered.is_empty() {
                    dynamic_hop.insert(lowered);
                }
            }
        }
    }

    let mut map = HeaderMap::new();
    for (name, value) in headers {
        let lower = name.trim().to_ascii_lowercase();
        if is_forbidden_response_header(&lower) || dynamic_hop.contains(&lower) {
            continue;
        }
        if !allow_set_cookie && lower == "set-cookie" {
            continue;
        }
        let Ok(header_name) = HeaderName::from_bytes(name.trim().as_bytes()) else {
            continue;
        };
        let Ok(header_value) = HeaderValue::from_str(value) else {
            continue;
        };
        map.append(header_name, header_value);
    }
    map
}

/// 挂载到 Kastron 路由的单条插件 IPC 代理配置。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IpcRouteConfig {
    /// 路由级请求体硬上限；实际执行上限始终收紧为 `min(route_limit, ipc_max_body, raw.effective_hard_limit())`。
    pub max_body_bytes: Option<usize>,
    /// 单条路由可选超时覆盖；最终有效超时仍受 `PluginConfig::budgets.default_request_timeout` 钳制。
    pub timeout: Option<Duration>,
    /// 标记该路由请求语义是否幂等（透传至 `InvokeRequest::idempotent` 供侧车参考，宿主本身绝不自动重发）。
    pub idempotent: bool,
    /// 可选覆盖发往插件侧车的目标路径；为 `None` 时透传原始请求 `uri().path()`。
    pub path_override: Option<String>,
    /// 是否允许侧车向下游浏览器返回 `Set-Cookie` 响应头（默认 `false`，防止不可信插件污染宿主域 Cookie）。
    pub allow_response_set_cookie: bool,
}

impl IpcRouteConfig {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_max_body_bytes(mut self, max_body_bytes: usize) -> Self {
        self.max_body_bytes = Some(max_body_bytes);
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    pub fn with_idempotent(mut self, idempotent: bool) -> Self {
        self.idempotent = idempotent;
        self
    }

    pub fn with_path_override(mut self, path: impl Into<String>) -> Self {
        self.path_override = Some(path.into());
        self
    }

    pub fn with_allow_response_set_cookie(mut self, allow: bool) -> Self {
        self.allow_response_set_cookie = allow;
        self
    }
}

/// 从 HTTP [`HeaderMap`] 过滤可透传给侧车的请求头。
///
/// 对 `Connection` 头使用 `String::from_utf8_lossy` 解析动态逐跳头名，
/// 防止攻击者借非 UTF-8 `obs-text` 字节绕过 `to_str()` 检查导致动态逐跳头漏剥离。
fn filter_http_request_headers(
    budgets: &ProtocolBudgets,
    headers: &HeaderMap,
) -> Vec<(String, String)> {
    let mut dynamic_hop: HashSet<String> = HashSet::new();
    for value in headers.get_all(http::header::CONNECTION) {
        let lossy = String::from_utf8_lossy(value.as_bytes());
        for token in lossy.split(',') {
            let lowered = token.trim().to_ascii_lowercase();
            if !lowered.is_empty() {
                dynamic_hop.insert(lowered);
            }
        }
    }

    budgets
        .filter_request_headers(
            headers
                .iter()
                .filter_map(|(k, v)| v.to_str().ok().map(|val| (k.as_str(), val))),
        )
        .into_iter()
        .filter(|(k, _)| !dynamic_hop.contains(k.as_str()))
        .collect()
}

/// 将单次 Kastron [`RawRequest`] 安全转发至插件侧车并返回经过响应头清洗的 HTTP 响应。
///
/// - 鉴权完全留在 Kastron 方法内侧 `AuthGate` 完成，此处仅以只读方式消费 `Option<VerifiedCaller>`；
/// - 请求体通过 `raw.into_limited_bytes(effective_max_body)` 严格收紧上限；
/// - 请求头仅按 `ProtocolBudgets::filter_request_headers` 透传白名单头（含动态 `Connection` 逐跳头与 `Trailer` 剔除）；
/// - 响应头剔除静态/动态逐跳头、`content-length`、`x-kastron-*` 与默认 `set-cookie`，挂载至 `KastronAppBuilder` 后由 Kastron Edge 出口自动封装为 `http::Response<kastron::KastronResponseBody>`；
/// - 任何 [`IpcError`] 经 `into_kastron_error()` 脱敏后走 Kastron 两段式 `ErrorRenderer` 渲染（保留 `Retry-After` 与 `x-request-id`）。
pub async fn forward_raw_request(
    client: &IpcPluginClient,
    route_cfg: &IpcRouteConfig,
    caller: Option<VerifiedCaller>,
    raw: RawRequest,
) -> KastronResult<Response<Bytes>> {
    let method = raw.method().as_str().to_string();
    let path = route_cfg
        .path_override
        .clone()
        .unwrap_or_else(|| raw.uri().path().to_string());
    let query = raw.uri().query().map(str::to_string);

    let caller_snapshot = caller
        .as_ref()
        .or_else(|| raw.caller())
        .map(CallerSnapshot::from_verified_caller);

    let budgets = &client.config().budgets;
    let filtered_headers = filter_http_request_headers(budgets, raw.headers());

    let effective_max_body = route_cfg
        .max_body_bytes
        .unwrap_or(usize::MAX)
        .min(budgets.max_body_bytes)
        .min(raw.effective_hard_limit());
    let body = raw.into_limited_bytes(effective_max_body).await?;

    let mut input = InvokeInput::new(method, path)
        .with_headers(filtered_headers)
        .with_body(body)
        .with_idempotent(route_cfg.idempotent);
    if let Some(q) = query {
        input = input.with_query(q);
    }
    if let Some(snapshot) = caller_snapshot {
        input = input.with_caller(snapshot);
    }
    if let Some(timeout) = route_cfg.timeout {
        input = input.with_timeout(timeout);
    }

    let ipc_resp = client
        .invoke(input)
        .await
        .map_err(|err| err.into_kastron_error())?;

    let status = StatusCode::from_u16(ipc_resp.status).map_err(|_| {
        IpcError::ProtocolViolation(format!(
            "invalid status code {} from sidecar",
            ipc_resp.status
        ))
        .into_kastron_error()
    })?;
    if status.is_informational() {
        return Err(IpcError::ProtocolViolation(format!(
            "informational status code {} is forbidden from sidecar",
            ipc_resp.status
        ))
        .into_kastron_error());
    }

    let safe_headers =
        filter_response_headers_with_policy(&ipc_resp.headers, route_cfg.allow_response_set_cookie);
    let mut builder = Response::builder().status(status);
    if let Some(headers_mut) = builder.headers_mut() {
        *headers_mut = safe_headers;
    }
    builder
        .body(ipc_resp.body)
        .map_err(|_| KastronError::internal("failed to assemble plugin http response"))
}

/// 插件网关代理响应三元组（在 Kastron Edge 出口自动包装为 `http::Response<kastron::KastronResponseBody>`）。
pub type IpcProxyResponse = (StatusCode, HeaderMap, Bytes);

/// 插件网关异步代理返回 Future 别名。
pub type IpcProxyFuture = Pin<Box<dyn Future<Output = KastronResult<IpcProxyResponse>> + Send>>;

/// 构造可直接注册到 `KastronAppBuilder::route` 的插件 IPC 代理 Handler。
///
/// 该 Handler 消费 `Option<kastron::VerifiedCaller>` 与 `kastron::RawRequest`，
/// 返回 `KastronResult<IpcProxyResponse>`，在 Kastron Edge 出口自动封装为
/// `http::Response<kastron::KastronResponseBody>` 并接入两段式 `ErrorRenderer` 错误渲染链。
pub fn ipc_proxy_handler(
    client: Arc<IpcPluginClient>,
    route_cfg: IpcRouteConfig,
) -> impl Fn(Option<VerifiedCaller>, RawRequest) -> IpcProxyFuture + Clone + Send + Sync + 'static {
    move |caller: Option<VerifiedCaller>, raw: RawRequest| {
        let client = Arc::clone(&client);
        let route_cfg = route_cfg.clone();
        Box::pin(async move {
            let resp = forward_raw_request(&client, &route_cfg, caller, raw).await?;
            let (parts, body) = resp.into_parts();
            Ok((parts.status, parts.headers, body))
        })
    }
}

/// `IpcPluginModule` 向 `ServiceContainer` 注册的默认强类型服务键。
#[cfg(feature = "reload")]
pub const IPC_PLUGIN_CLIENT_SERVICE: ServiceKey = ServiceKey::of::<IpcPluginClient>();

#[cfg(feature = "reload")]
const DEFAULT_IPC_SERVICE_KEYS: &[ServiceKey] = &[IPC_PLUGIN_CLIENT_SERVICE];

#[cfg(feature = "reload")]
const MODULE_STATE_FRESH: u8 = 0;
#[cfg(feature = "reload")]
const MODULE_STATE_ACTIVE: u8 = 1;
#[cfg(feature = "reload")]
const MODULE_STATE_RETIRED: u8 = 2;

/// 将进程外插件看门狗客户端接入 Kastron 模块生命周期与快照热发布（`feature = "reload"`）。
///
/// 严格执行**一代一实例**（generation isolation）：每个快照候选必须构造独立的 `IpcPluginModule` 实例，
/// 若误将同一个 `Arc<IpcPluginModule>` 跨代重复挂载到多个快照，第二次 `on_init` 会立即报错拒绝，
/// 杜绝新旧快照互相覆盖 `client_slot` 或停机串扰。
#[cfg(feature = "reload")]
pub struct IpcPluginModule {
    module_name: &'static str,
    service_keys: &'static [ServiceKey],
    config: PluginConfig,
    wait_ready_timeout: Option<Duration>,
    routes: Vec<(RouteSpec, IpcRouteConfig)>,
    lifecycle_state: AtomicU8,
    client_slot: Arc<RwLock<Option<Arc<IpcPluginClient>>>>,
}

#[cfg(feature = "reload")]
impl IpcPluginModule {
    /// 基于插件配置构造单代模块，默认模块名为 `"kastron-plugin-ipc"`，
    /// 默认在 `on_init` 时等待 `config.budgets.handshake_timeout` 直到侧车握手就绪。
    pub fn new(config: PluginConfig) -> Self {
        let wait_ready_timeout = Some(config.budgets.handshake_timeout);
        Self {
            module_name: "kastron-plugin-ipc",
            service_keys: DEFAULT_IPC_SERVICE_KEYS,
            config,
            wait_ready_timeout,
            routes: Vec::new(),
            lifecycle_state: AtomicU8::new(MODULE_STATE_FRESH),
            client_slot: Arc::new(RwLock::new(None)),
        }
    }

    pub fn with_module_name(mut self, name: &'static str) -> Self {
        self.module_name = name;
        self
    }

    /// 覆盖本模块向 `ServiceContainer` 提供的服务键切片（每个键均会在 `on_init` 时完成注册）。
    pub fn with_service_keys(mut self, keys: &'static [ServiceKey]) -> Self {
        self.service_keys = keys;
        self
    }

    /// 调整 `on_init` 阶段的就绪等待超时；传入 `None` 表示异步拉起不阻塞初始化。
    pub fn with_wait_ready_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.wait_ready_timeout = timeout;
        self
    }

    /// 声明由本模块自动挂载的代理路由；请求到达时自动路由到本代模块启动的 `IpcPluginClient`。
    pub fn with_route(mut self, spec: RouteSpec, route_cfg: IpcRouteConfig) -> Self {
        self.routes.push((spec, route_cfg));
        self
    }

    /// 返回当前已初始化的 [`IpcPluginClient`] 句柄（若尚未 `on_init` 或已 `on_shutdown` 则返回 `None`）。
    pub fn client(&self) -> Option<Arc<IpcPluginClient>> {
        let guard = self
            .client_slot
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.as_ref().map(Arc::clone)
    }
}

#[cfg(feature = "reload")]
impl KastronModule for IpcPluginModule {
    fn name(&self) -> &'static str {
        self.module_name
    }

    fn provides(&self) -> &'static [ServiceKey] {
        self.service_keys
    }

    fn register_routes(&self, mut builder: KastronAppBuilder<()>) -> KastronAppBuilder<()> {
        for (spec, route_cfg) in &self.routes {
            let slot = Arc::clone(&self.client_slot);
            let cfg = route_cfg.clone();
            builder = builder.route(
                spec.clone(),
                move |caller: Option<VerifiedCaller>, raw: RawRequest| {
                    let slot = Arc::clone(&slot);
                    let cfg = cfg.clone();
                    Box::pin(async move {
                        let client = {
                            let guard =
                                slot.read().unwrap_or_else(|poisoned| poisoned.into_inner());
                            guard.as_ref().map(Arc::clone)
                        };
                        let Some(client) = client else {
                            return Err(IpcError::SidecarUnavailable(
                                "plugin module is not initialized".to_string(),
                            )
                            .into_kastron_error());
                        };
                        let resp = forward_raw_request(&client, &cfg, caller, raw).await?;
                        let (parts, body) = resp.into_parts();
                        Ok((parts.status, parts.headers, body))
                    }) as IpcProxyFuture
                },
            );
        }
        builder
    }

    fn on_init<'a>(&'a self, ctx: &'a ModuleContext) -> ModuleFuture<'a> {
        let config = self.config.clone();
        let wait_ready_timeout = self.wait_ready_timeout;
        let service_keys = self.service_keys;
        let slot = Arc::clone(&self.client_slot);
        Box::pin(async move {
            // 严格拒绝跨代复用同一个 `Arc<IpcPluginModule>` 实例，保障热发布代际隔离。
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
                    "IpcPluginModule instance cannot be reused across snapshots; construct a dedicated module per snapshot",
                ));
            }

            let client = match IpcPluginClient::start(config) {
                Ok(c) => Arc::new(c),
                Err(err) => {
                    self.lifecycle_state
                        .store(MODULE_STATE_RETIRED, Ordering::Release);
                    return Err(err.into_kastron_error());
                }
            };

            if let Some(timeout) = wait_ready_timeout {
                if let Err(err) = client.wait_ready(timeout).await {
                    client.shutdown().await;
                    self.lifecycle_state
                        .store(MODULE_STATE_RETIRED, Ordering::Release);
                    return Err(err.into_kastron_error());
                }
            }

            for &key in service_keys {
                if let Err(err) = ctx.services().register(key, Arc::clone(&client)) {
                    client.shutdown().await;
                    self.lifecycle_state
                        .store(MODULE_STATE_RETIRED, Ordering::Release);
                    return Err(KastronError::internal(format!(
                        "failed to register ipc plugin client service: {err}"
                    )));
                }
            }

            {
                let mut guard = slot
                    .write()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                *guard = Some(client);
            }
            Ok(())
        })
    }

    fn on_shutdown<'a>(&'a self, ctx: &'a ModuleContext) -> ModuleFuture<'a> {
        let service_keys = self.service_keys;
        let slot = Arc::clone(&self.client_slot);
        Box::pin(async move {
            self.lifecycle_state
                .store(MODULE_STATE_RETIRED, Ordering::Release);
            let mut client = {
                let mut guard = slot
                    .write()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                guard.take()
            };
            if client.is_none() {
                for &key in service_keys {
                    if let Some(found) = ctx.services().get::<IpcPluginClient>(key) {
                        client = Some(found);
                        break;
                    }
                }
            }
            if let Some(client) = client {
                client.shutdown().await;
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{
        PluginBinarySpec, PluginConfig, PrivilegeMode, ProtocolBudgets, ResourcePolicy,
        SupervisorConfig,
    };
    use crate::platform::{current_process_user_sid, generate_pipe_name};
    use crate::protocol::{InvokeRequest, InvokeResponse, ScopedSessionToken, SidecarBootstrap};
    use crate::sidecar::{RequestContext, SidecarHandler, SidecarRuntime};
    use crate::supervisor::ExternalSidecarEndpoint;
    use kastron::{AccessPolicy, KastronApp, RouteSpec};

    struct HeaderInjectingSidecar;

    impl SidecarHandler for HeaderInjectingSidecar {
        fn handle(
            &self,
            _ctx: RequestContext,
            req: InvokeRequest,
        ) -> Pin<Box<dyn Future<Output = InvokeResponse> + Send + '_>> {
            Box::pin(async move {
                InvokeResponse {
                    request_id: req.request_id,
                    status: 201,
                    headers: vec![
                        ("content-type".to_string(), "text/plain".to_string()),
                        ("x-plugin-ok".to_string(), "yes".to_string()),
                        ("connection".to_string(), "close, x-dynamic-hop".to_string()),
                        ("x-dynamic-hop".to_string(), "strip-me".to_string()),
                        ("set-cookie".to_string(), "session=hijack".to_string()),
                        ("transfer-encoding".to_string(), "chunked".to_string()),
                        ("content-length".to_string(), "999999".to_string()),
                        ("x-kastron-forged".to_string(), "evil".to_string()),
                    ],
                    body: req.body,
                }
            })
        }
    }

    #[test]
    fn filters_static_and_dynamic_hop_headers_set_cookie_and_internal_headers() {
        let raw = vec![
            ("Content-Type".to_string(), "application/json".to_string()),
            (
                "Connection".to_string(),
                "keep-alive, X-Hop-Custom".to_string(),
            ),
            ("X-Hop-Custom".to_string(), "secret".to_string()),
            ("Transfer-Encoding".to_string(), "chunked".to_string()),
            ("Trailer".to_string(), "X-Checksum".to_string()),
            ("Content-Length".to_string(), "123".to_string()),
            ("Set-Cookie".to_string(), "sid=evil".to_string()),
            ("X-Kastron-Request-Id".to_string(), "forged".to_string()),
            ("X-Plugin-Version".to_string(), "1.0".to_string()),
            ("bad header\r\n".to_string(), "val".to_string()),
        ];

        let filtered = filter_response_headers(&raw);
        assert_eq!(filtered.get("content-type").unwrap(), "application/json");
        assert_eq!(filtered.get("x-plugin-version").unwrap(), "1.0");
        assert!(filtered.get("connection").is_none());
        assert!(filtered.get("x-hop-custom").is_none());
        assert!(filtered.get("transfer-encoding").is_none());
        assert!(filtered.get("trailer").is_none());
        assert!(filtered.get("content-length").is_none());
        assert!(filtered.get("set-cookie").is_none());
        assert!(filtered.get("x-kastron-request-id").is_none());

        let allowed_cookie = filter_response_headers_with_policy(&raw, true);
        assert_eq!(allowed_cookie.get("set-cookie").unwrap(), "sid=evil");
        assert!(allowed_cookie.get("x-hop-custom").is_none());
    }

    #[test]
    fn strips_dynamic_hop_headers_declared_in_non_utf8_connection_header() {
        let mut budgets = ProtocolBudgets::default();
        budgets.allowed_request_headers.push("x-trace-id".into());
        budgets.allowed_request_headers.push("x-keep".into());

        let mut headers = HeaderMap::new();
        // 包含非 UTF-8 obs-text (0xFF) 的 Connection 头：即便 `to_str()` 失败也必须解析并剥离 `x-trace-id`。
        headers.insert(
            http::header::CONNECTION,
            HeaderValue::from_bytes(b"x-trace-id, \xffbad-token").expect("valid obs-text"),
        );
        headers.insert("x-trace-id", HeaderValue::from_static("must-strip"));
        headers.insert("x-keep", HeaderValue::from_static("stay"));

        let filtered = filter_http_request_headers(&budgets, &headers);
        assert_eq!(filtered, vec![("x-keep".to_string(), "stay".to_string())]);
    }

    #[tokio::test]
    async fn mounts_ipc_proxy_handler_onto_kastron_app_builder() {
        let sid = current_process_user_sid().expect("sid");
        let pipe_name = generate_pipe_name("gw-unit").expect("pipe");
        let token = ScopedSessionToken::issue_for_handshake("gw-unit", Duration::from_secs(30))
            .expect("token");
        let config = PluginConfig {
            plugin_id: "gw-unit".to_string(),
            binary: PluginBinarySpec::new(r"C:\Windows\System32\cmd.exe"),
            privilege: PrivilegeMode::ExternalLowPrivilegeSid { allowed_sid: sid },
            resources: ResourcePolicy::new(std::env::temp_dir()),
            budgets: ProtocolBudgets::default(),
            supervisor: SupervisorConfig {
                heartbeat_interval: Duration::from_millis(100),
                heartbeat_timeout: Duration::from_millis(500),
                shutdown_grace: Duration::from_millis(500),
                ..SupervisorConfig::default()
            },
        };
        let bootstrap = SidecarBootstrap {
            pipe_name: pipe_name.clone(),
            plugin_id: "gw-unit".to_string(),
            session_token: token.to_wire_token(),
            max_frame_bytes: config.budgets.max_frame_bytes,
            max_inflight: config.budgets.max_inflight,
            expected_host_pid: Some(std::process::id()),
        };
        let client = Arc::new(
            IpcPluginClient::start_external(config, ExternalSidecarEndpoint::new(pipe_name, token))
                .expect("start external"),
        );
        let sidecar_task = tokio::spawn(async move {
            SidecarRuntime::run(bootstrap, Arc::new(HeaderInjectingSidecar)).await
        });
        client
            .wait_ready(Duration::from_secs(3))
            .await
            .expect("ready");

        // 编译期与运行期同时验证 `ipc_proxy_handler` 完美适配 `KastronAppBuilder::route`。
        let app = KastronApp::builder()
            .route(
                RouteSpec::post("plugin.echo", "/plugin/echo", AccessPolicy::public()),
                ipc_proxy_handler(
                    Arc::clone(&client),
                    IpcRouteConfig::new().with_max_body_bytes(1024),
                ),
            )
            .build()
            .expect("build kastron app");
        assert_eq!(app.routes().len(), 1);

        client.shutdown().await;
        let _ = sidecar_task.await;
    }

    #[cfg(feature = "reload")]
    #[tokio::test]
    async fn ipc_plugin_module_rejects_reuse_across_generations() {
        let cfg = PluginConfig {
            plugin_id: "reuse-guard".to_string(),
            binary: PluginBinarySpec::new(r"C:\nonexistent-plugin-reuse-test.exe"),
            privilege: PrivilegeMode::RestrictedCurrentUser,
            resources: ResourcePolicy::new(std::env::temp_dir()),
            budgets: ProtocolBudgets::default(),
            supervisor: SupervisorConfig::default(),
        };
        let module = IpcPluginModule::new(cfg).with_wait_ready_timeout(None);
        let ctx = ModuleContext::new(
            1,
            kastron::ServiceContainer::new(),
            kastron::TaskSupervisor::new(),
        );
        // 首次 on_init 因可执行文件不存在失败并进入 Retired 态。
        assert!(module.on_init(&ctx).await.is_err());
        // 第二次 on_init 必须因实例不可复用被显式拒绝。
        let err = module.on_init(&ctx).await.expect_err("reuse must fail");
        assert!(err.message().contains("cannot be reused"));
    }
}
