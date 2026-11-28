[English](getting-started.md) | 简体中文

# 快速入门指南

本指南从零搭建一个 Kastron HTTP API 服务，依次介绍特性选择、Builder 路由与路径预检、过程宏、请求提取器、`RawRequest` 双出口、鉴权、自定义 `ErrorRenderer`、OpenAPI 3.1 挂载、非阻塞日志与 `kastron.toml` 配置加载。

## 安装与 Feature 选择

`kastron` 默认特性集为空（`default = []`），最小接入只编译 HTTP/1 接入层、路由构建器、基础提取器与 `StaticTokenVerifier`。

仅使用手写 Builder 的最小配置：

```toml
[dependencies]
kastron = "0.1"
serde = { version = "1", features = ["derive"] }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

如果服务需要属性宏、SHA-256 API Key 存储、OpenAPI 3.1 生成与非阻塞访问日志，按需开启对应特性（或直接启用 `full`）：

```toml
[dependencies]
http = "1"
kastron = { version = "0.1", features = ["macros", "openapi", "auth", "logging"] }
serde = { version = "1", features = ["derive"] }
serde_json = "1"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

需要用声明式 TOML/JSON 文件配合 `KASTRON__*` 环境变量管理全栈配置时，额外添加 `kastron-config = "0.1"`。注意 `kastron-config` 依赖了工作区各扩展子 crate（含当前以 Windows 为首发平台的 `kastron-plugin-ipc`）。

## 构建器路由与静态路径校验

Kastron 中的每条路由都由 `RouteSpec` 定义，包含全局唯一的 `RouteId`、HTTP 方法、路径模板与显式的 `AccessPolicy`。多条同前缀路由可以用 `RouteGroup` 归组，最后调用 `KastronAppBuilder::build`（带共享状态时调用 `build_with_state`）完成构造。

```rust
use kastron::{AccessPolicy, ApiOk, FallbackSpec, KastronApp, KastronError, RouteGroup, RouteSpec};

async fn list_items() -> ApiOk<Vec<&'static str>> {
    ApiOk::new(vec!["alpha", "beta"])
}

async fn not_found() -> KastronError {
    KastronError::not_found("route does not exist")
}

fn build_router() -> Result<KastronApp, kastron::BuildError> {
    let v1 = RouteGroup::new("/api/v1").route(
        RouteSpec::get("items.list", "/items", AccessPolicy::public())
            .max_body_bytes(16 * 1024),
        list_items,
    );

    KastronApp::builder()
        .max_body_bytes(1024 * 1024)
        .max_concurrency(512)
        .group(v1)
        .fallback(
            FallbackSpec::new("fallback.default", AccessPolicy::public()),
            not_found,
        )
        .build()
}
```

`build()` 在真正生成底层 `axum::Router` 之前会完成全量静态预检：

- 所有路由与可选 `fallback` 的 `RouteId` 必须非空且互不重复。
- 路径模板必须以 `/` 开头，拒绝语法歧义，并将单条路由的路径参数个数限制在 `MAX_ROUTE_PARAMS`（`25`）以内，避免触发底层 `matchit` 的参数数量 `panic!`。
- 冲突的路径模板（例如 `/items/{id}` 与 `/items/{slug}`）或重复的 `(path, method)` 组合会直接返回 `Err(BuildError)`。
- 凡声明为 `AccessPolicy::Protected(scheme)` 的路由，构建器都会核验对应的 `auth_verifier` 是否已注册。
- 路由级 `max_body_bytes` 只能收紧全局上限（`min(global, route_override)`），不能突破全局硬限额。

## 过程宏（`macros` 特性）

启用 `features = ["macros"]` 后，可用 `#[kastron::schema]` 定义请求/响应数据结构，并用 `#[kastron::get]`、`#[kastron::post]`、`#[kastron::put]`、`#[kastron::patch]`、`#[kastron::delete]`、`#[kastron::head]`、`#[kastron::options]` 标注处理函数。

`#[kastron::schema]` 会同时生成 `serde::Serialize`、`serde::Deserialize`、`KastronSchema` 与 `KastronValidate` 实现：

```rust
use kastron::{
    ApiOk, KastronApp, KastronResult, RouteGroup, ValidatedJson, VerifiedCaller,
};

#[kastron::schema(name = "CreateItemRequest")]
#[derive(Clone, Debug)]
pub struct CreateItemRequest {
    #[validate(length(min = 1, max = 64))]
    #[schema(example = "widget", description = "Display name of the item")]
    pub name: String,

    #[validate(range(min = 1, max = 100))]
    #[schema(example = 5, description = "Initial quantity (1..=100)")]
    pub quantity: u16,
}

#[kastron::schema(name = "ItemResponse")]
#[derive(Clone, Debug)]
pub struct ItemResponse {
    #[schema(example = "widget")]
    pub name: String,
    #[schema(example = 5)]
    pub quantity: u16,
    #[schema(example = "svc-inventory")]
    pub created_by: String,
}

#[kastron::post(
    "/items",
    access = "api_key",
    id = "items.create",
    summary = "Create an inventory item",
    tags = ["inventory"],
    operation_id = "createItem",
    max_body_bytes = 4096,
    request_schema_validated = CreateItemRequest,
    response_schema = (201, ItemResponse),
)]
async fn create_item(
    caller: VerifiedCaller,
    ValidatedJson(input): ValidatedJson<CreateItemRequest>,
) -> KastronResult<ApiOk<ItemResponse>> {
    Ok(ApiOk::created(ItemResponse {
        name: input.name,
        quantity: input.quantity,
        created_by: caller.subject().to_owned(),
    }))
}
```

被标注的异步函数 `fn foo(...)` 保持原签名不变，宏会在同作用域额外生成返回 `RouteEntry<S>` 的 `foo_route()` 函数，通过 `.route_entry(...)` 挂入 `KastronAppBuilder` 或 `RouteGroup`：

```rust
let v1 = RouteGroup::new("/api/v1").route_entry(create_item_route());
```

如果接口返回非 JSON 媒体类型（如 `text/plain`），可通过 `RouteEntry::map_spec(|spec| spec.response_schema_raw(...))` 补充响应 Schema。若下游在 `Cargo.toml` 中重命名了 `kastron` 包名，可在宏属性上显式传入 `crate = "::your_alias"`。

## 请求提取器与 `RawRequest` 双出口

原生 Axum 提取器在解析失败时默认返回纯文本报错，容易暴露内部字段信息。Kastron 提供了与两阶段错误渲染打通的结构化提取器。

### `KastronPath`、`KastronQuery` 与 `State`

`KastronPath<T>` 与 `KastronQuery<T>` 用于提取路径参数和查询字符串，解码失败统一转为 `KastronError` 的 `400 Bad Request`。应用状态通过 `State<S>` 注入，支持实现 `FromRef` 按需拆分子状态：

```rust
use std::sync::Arc;
use serde::Deserialize;
use kastron::{
    AccessPolicy, ApiOk, FromRef, KastronAppBuilder, KastronPath, KastronQuery,
    KastronResult, RouteSpec, State,
};

#[derive(Clone)]
struct AppState {
    region: Arc<str>,
}

impl FromRef<AppState> for Arc<str> {
    fn from_ref(state: &AppState) -> Self {
        Arc::clone(&state.region)
    }
}

#[derive(Deserialize)]
struct Pagination {
    limit: Option<u32>,
}

async fn get_order(
    State(region): State<Arc<str>>,
    KastronPath(order_id): KastronPath<u64>,
    KastronQuery(page): KastronQuery<Pagination>,
) -> KastronResult<ApiOk<serde_json::Value>> {
    Ok(ApiOk::new(serde_json::json!({
        "order_id": order_id,
        "region": &*region,
        "limit": page.limit.unwrap_or(20),
    })))
}

fn build_stateful() -> Result<kastron::KastronApp, kastron::BuildError> {
    let state = AppState {
        region: Arc::from("ap-east-1"),
    };
    KastronAppBuilder::<AppState>::new()
        .route(
            RouteSpec::get("orders.get", "/orders/{order_id}", AccessPolicy::public()),
            get_order,
        )
        .build_with_state(state)
}
```

### `ValidJson` 与 `ValidatedJson`

- `ValidJson<T>` 要求请求携带唯一的 `application/json` 或具体的 `application/<subtype>+json` 媒体类型（拒绝 `application/*+json` 通配子类型与重复 `Content-Type`，违者返回 `415`），强制执行请求体字节预算（超限返回 `413`，帧间读空闲超时返回 `408`），并将 JSON 语法错误映射为 `400`、字段类型不匹配映射为 `422`，不在错误消息中回显客户端原始输入。
- `ValidatedJson<T>` 在 `ValidJson<T>` 反序列化通过后继续执行 `KastronValidate`。字段越界统一返回 `422`（`code = "validation_failed"`），违规明细写入 `error.details.violations`，并受 `ValidationBudget`（默认最多收集 `64` 条违规）保护。

### `RawRequest` 受限双出口

Webhook 验签和流式代理需要读取未解析的原始字节，直接暴露无界 `axum::body::Body` 则会绕过全局请求体上限。末位提取器 `RawRequest` 不提供 `into_body()`，只暴露两个受 `min(max_bytes, effective_hard_limit)` 约束的消费出口：

1. `raw.into_limited_bytes(max_bytes).await`（或带 Trailers 检测的 `into_limited_bytes_with_trailers`）：在上限内收集完整字节，单帧请求体直接零拷贝返回 `Bytes`。
2. `raw.into_limited_stream(max_bytes)`：在提交响应头前预检 `Content-Length`，并返回逐帧扣减额度的 `LimitedBodyStream`。

`RawRequest::raw_target()` 可拿到 HTTP/1 Edge 在进入路由前捕获的原始请求行字节（保留未重排的原始 query 字节序），供上游 HMAC 验签使用：

```rust
use kastron::{ApiOk, KastronError, KastronResult, RawRequest};

async fn receive_webhook(raw: RawRequest) -> KastronResult<ApiOk<usize>> {
    let target = raw
        .raw_target()
        .cloned()
        .ok_or_else(|| KastronError::bad_request("missing wire request target"))?;
    let body = raw.into_limited_bytes(64 * 1024).await?;

    // 先对 `target.as_bytes()` 与 `&body` 完成恒定时间 HMAC 验签，再反序列化业务 JSON。
    let _ = target;
    Ok(ApiOk::new(body.len()))
}
```

## 鉴权与身份提取

`AccessPolicy` 不实现 `Default`，每条路由必须显式指定 `AccessPolicy::public()` 或 `AccessPolicy::protected("scheme")`。Kastron 将 `AuthGate` 挂载在每个匹配的 HTTP 方法分支内部、所有请求体提取器之前：未匹配的方法仍按 HTTP 规范返回带 `Allow` 头的 `405 Method Not Allowed`，隐式 `HEAD` 请求也会自动继承同路径 `GET` 路由的鉴权策略。

### `StaticTokenVerifier`（核心内置）

无需额外特性，适合内部服务间固定令牌或本地联调：

```rust
use kastron::{StaticTokenVerifier, VerifiedCaller};

let bearer = StaticTokenVerifier::bearer("internal")
    .with_caller(
        "tok_live_example",
        VerifiedCaller::new("billing-worker", "internal")
            .with_log_subject("billing-worker")
            .with_scopes(["ledger:write"]),
    );
```

### `ApiKeyVerifier` 与 `InMemoryApiKeyStore`（`auth` 特性）

启用 `features = ["auth"]` 后，可通过 `X-API-Key` 或 `Authorization: Bearer` 校验 `<key_id>.<secret>` 格式凭据：

```rust
use std::sync::Arc;
use kastron::{ApiKeyRecord, ApiKeyVerifier, InMemoryApiKeyStore};

fn build_api_key_verifier() -> Result<ApiKeyVerifier<Arc<InMemoryApiKeyStore>>, kastron::ApiKeyStoreError> {
    let store = Arc::new(InMemoryApiKeyStore::new());
    store.insert(
        ApiKeyRecord::from_secret("key_prod_01", "high_entropy_random_secret_value")
            .with_subject("partner-acme")
            .with_scopes(["orders:read", "orders:write"]),
    )?;
    Ok(ApiKeyVerifier::from_shared_store("api_key", store))
}
```

`ApiKeyRecord::from_secret` 会立即计算高熵密钥的 SHA-256 摘要并丢弃明文，`Debug` 输出无条件隐藏摘要字节。调用 `store.revoke("key_prod_01")` 写入吊销墓碑后，同一 `key_id` 无法再次通过 `insert` 重新激活；轮换密钥时使用 `store.rotate(...)` 签发新的 `key_id`。

### 提取 `VerifiedCaller`

受保护路由的 Handler 可直接提取 `VerifiedCaller`（通用辅助函数可提取 `Option<VerifiedCaller>`）。已验证身份存放在 crate 私有的扩展键中，外层自定义 Tower 中间件即使往 `Request::extensions` 塞入 `VerifiedCaller` 也无法伪造通过鉴权。业务层可通过 `caller.has_scope("orders:write")` 检查权限范围，不足时返回 `KastronError::forbidden(...)`。

为防止自定义验证器把敏感信息放进 `subject` 后流入日志，`VerifiedCaller::new` 默认不输出日志主体；确认标识脱敏后，显式调用 `.with_log_subject("safe-id")` 才会写入访问日志。

## 自定义 `ErrorRenderer`

Kastron 采用两阶段错误渲染：

1. Handler 返回 `KastronError`、提取器拒收、`AuthGate` 拦截、`404`/`405` 协议拒绝或捕获同步 `panic` 时，内层先生成携带 `KastronErrorMeta` 扩展与协议响应头（`WWW-Authenticate`、`Retry-After`、`Allow`）的空体占位响应。
2. 响应到达最外层 Edge 并注入 `RequestId` 后，框架在提交响应头前调用 `ErrorRenderer::render(&ErrorRenderContext)` 一次性生成最终字节体。不含 `KastronErrorMeta` 的正常流式响应与 `101 Switching Protocols` 升级响应原样透传，不做缓冲。

通过 `.with_error_renderer(...)` 替换默认的 `DefaultJsonErrorRenderer`：

```rust
use serde::Serialize;
use kastron::{ErrorRenderContext, ErrorRenderer, KastronApp, RenderedError, RequestId};

struct ProblemEnvelopeRenderer;

#[derive(Serialize)]
struct ProblemBody<'a> {
    ok: bool,
    code: &'a str,
    detail: &'a str,
    request_id: Option<&'a str>,
}

impl ErrorRenderer for ProblemEnvelopeRenderer {
    fn render(&self, ctx: &ErrorRenderContext<'_>) -> RenderedError {
        RenderedError::json(&ProblemBody {
            ok: false,
            code: ctx.code(),
            detail: ctx.message(),
            request_id: ctx.request_id().map(RequestId::as_str),
        })
    }
}

let builder = KastronApp::builder().with_error_renderer(ProblemEnvelopeRenderer);
```

## 挂载 OpenAPI 3.1（`openapi` 特性）

启用 `features = ["openapi"]` 后，Kastron 可根据路由注册元数据与 `KastronSchema` 生成 OpenAPI 3.1.0 文档，并按指定的 `AccessPolicy` 挂载 `/openapi.json` 与无外部资源依赖的内联 `/docs` 页面：

```rust
use serde_json::json;
use kastron::{
    AccessPolicy, DocsUiMode, KastronApp, OpenApiConfig, OpenApiInfo,
    generate_openapi, validate_schema_examples,
};

let info = OpenApiInfo::new("Inventory Service", "1.0.0")
    .summary("Internal inventory HTTP API")
    .security_scheme(
        "api_key",
        json!({
            "type": "apiKey",
            "in": "header",
            "name": "X-API-Key"
        }),
    );

let openapi_cfg = OpenApiConfig::new(info.clone(), AccessPolicy::public())
    .docs_ui(DocsUiMode::InlineMinimal);

let app = KastronApp::builder()
    // 注册 auth_verifier 与业务路由
    .mount_openapi(openapi_cfg)
    .build()?;

// 可在单元测试或 CI 中离线校验 Schema 示例契约并导出文档 JSON：
let summary = validate_schema_examples(&app)?;
let _spec_json = generate_openapi(&app, &info);
let _ = summary;
```

当文档路由配置为 `AccessPolicy::protected(...)` 时，Kastron 会自动附加 `Cache-Control: private, no-store`、`Vary: Authorization, X-API-Key` 与 `X-Content-Type-Options: nosniff`，防止带鉴权的接口文档被共享代理缓存。

## 非阻塞结构化日志（`logging` 特性）

启用 `features = ["logging"]` 后，`try_init_logging` 会创建基于有界 `mpsc::sync_channel` 与独立后台写线程的全局 `tracing` 订阅器。队列写满时新日志立即非阻塞丢弃并累加丢弃计数，避免慢速终端或管道反压阻塞 Tokio 工作线程。

```rust
use kastron::{LevelFilter, LoggingConfig, try_init_logging};

let log_cfg = LoggingConfig::json()
    .with_level(LevelFilter::INFO)
    .with_queue_capacity(2048);

let log_handle = try_init_logging(log_cfg)?;

// 运行期无需重启即可动态调整过滤级别：
log_handle.set_level(LevelFilter::DEBUG)?;
```

框架访问日志固定使用 target `kastron::access` 并显式设置 `parent: None`，隔绝外层宿主 span 中的敏感字段，仅允许输出 `WHITELISTED_LOG_FIELDS` 中的 8 个白名单字段：`request_id`、`route_id`、`method`、`path_template`、`status`、`elapsed_ms`、`caller_subject` 与 `phase`（`headers_committed`、`body_completed`、`stream_aborted`、`limit_exceeded`）。

## 从 `kastron.toml` 与 `KASTRON__*` 加载配置

`kastron-config` 按固定五层优先级合并并校验配置：

1. `KastronFileConfig::default()` 内置安全默认值
2. `[server].preset` 容量预设（`2c2g`、`4c8g`、`8c16g` 或 `custom`）
3. `kastron.toml`（或 `.json`）中的显式字段
4. `KASTRON__*` 进程环境变量覆盖（先在 `std::env::vars_os()` 原始键上过滤前缀，不受系统无关非 UTF-8 环境变量影响）
5. 全量跨段 `validate()` 校验

示例 `kastron.toml`：

```toml
[server]
preset = "2c2g"
bind_addr = "127.0.0.1:3000"

[timeouts]
header_read = "10s"
body_read = "15s"
handler_header = "30s"
stream_idle = "60s"

[logging]
enabled = true
format = "json"
level = "info"
queue_capacity = 1024

[openapi]
enabled = true
title = "Inventory Service"
version = "1.0.0"
docs_ui = "inline_minimal"
```

部署时用双下划线分层的环境变量覆盖任意叶子字段：

```powershell
$env:KASTRON__SERVER__BIND_ADDR = "127.0.0.1:8080"
$env:KASTRON__TIMEOUTS__BODY_READ = "20s"
```

将校验通过的配置装配到 `KastronServer`：

```rust
use kastron::{AccessPolicy, ApiOk, KastronApp, KastronServer, RouteSpec, try_init_logging};
use kastron_config::ConfigLoader;

async fn health() -> ApiOk<&'static str> {
    ApiOk::new("ok")
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let file_cfg = ConfigLoader::new().load_file_with_process_env("kastron.toml")?;

    let _log_handle = if let Some(log_cfg) = file_cfg.to_logging_config()? {
        Some(try_init_logging(log_cfg)?)
    } else {
        None
    };

    let bind_addr = file_cfg.server.parsed_bind_addr()?;
    let kastron_cfg = file_cfg.to_kastron_config()?;

    let mut builder = KastronApp::builder()
        .max_body_bytes(kastron_cfg.max_body_bytes)
        .header_read_timeout(kastron_cfg.header_read_timeout)
        .body_read_timeout(kastron_cfg.body_read_timeout)
        .handler_header_timeout(kastron_cfg.handler_header_timeout)
        .stream_idle_timeout(kastron_cfg.stream_idle_timeout)
        .max_concurrency(kastron_cfg.max_concurrency)
        .max_connections(kastron_cfg.max_connections)
        .max_wait_queue(kastron_cfg.max_wait_queue)
        .route(
            RouteSpec::get("health", "/health", AccessPolicy::public()),
            health,
        );

    if let Some(openapi_cfg) = file_cfg.to_openapi_config(AccessPolicy::public())? {
        builder = builder.mount_openapi(openapi_cfg);
    }

    let app = builder.build()?;
    KastronServer::bind(bind_addr, app).await?.run().await?;
    Ok(())
}
```

## 下一步

- 阅读[架构设计](architecture.zh-CN.md)，了解请求管线各阶段、准入许可与响应租约的协作机制。
- 查阅[配置参考手册](config/configuration-reference.zh-CN.md)，查看全部 11 个配置节字段与跨段不变量。
- 按需阅读专题指南：[热发布与模块生命周期](guides/hot-reload.zh-CN.md)、[WASM 插件隔离](guides/plugins-wasm.zh-CN.md)、[IPC 侧车插件](guides/plugins-ipc.zh-CN.md)、[反向隧道集群与签名部署](guides/cluster-and-deploy.zh-CN.md)以及 [SQLite WAL 领域窄存储](guides/sqlite-wal-storage.zh-CN.md)。
