English | [简体中文](getting-started.zh-CN.md)

# Getting started

This guide walks through building an HTTP API service with Kastron from scratch: selecting features, registering routes with either the builder or procedural macros, validating payloads, handling raw request bodies, authenticating callers, customizing error responses, serving OpenAPI 3.1 documentation, configuring non-blocking logs, and loading `kastron.toml`.

## Installation and feature selection

Kastron ships with `default = []` so minimal services only pull in the HTTP/1 core, router builder, basic extractors, and `StaticTokenVerifier`.

For a minimal service with manual route definitions:

```toml
[dependencies]
kastron = "0.1"
serde = { version = "1", features = ["derive"] }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

For services that use attribute macros, hashed API key stores, OpenAPI 3.1 generation, and structured access logs, enable the corresponding features (or `full`):

```toml
[dependencies]
http = "1"
kastron = { version = "0.1", features = ["macros", "openapi", "auth", "logging"] }
serde = { version = "1", features = ["derive"] }
serde_json = "1"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

Add `kastron-config = "0.1"` if you want declarative TOML/JSON configuration files with `KASTRON__*` environment variable overrides. Note that `kastron-config` pulls in the workspace extension crates, including the Windows-first `kastron-plugin-ipc` crate.

## Builder routing and static path validation

Every route in Kastron is described by a `RouteSpec` carrying a unique `RouteId`, an HTTP method, a path template, and an explicit `AccessPolicy`. You can group routes under a common prefix with `RouteGroup` and finalize the application with `KastronAppBuilder::build` (or `build_with_state` when using shared state).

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

`build()` runs a static preflight pass before constructing the underlying `axum::Router`:

- Route IDs must be non-empty and unique across all routes and the optional fallback.
- Path templates must start with `/`, avoid ambiguous segments, and contain at most `MAX_ROUTE_PARAMS` (`25`) parameters so `matchit` never panics at build time.
- Overlapping path templates (such as `/items/{id}` and `/items/{slug}`) or duplicate `(path, method)` pairs return `Err(BuildError)` instead of panicking.
- Every `AccessPolicy::Protected(scheme)` reference is checked against registered `auth_verifier` names.
- Per-route `max_body_bytes` overrides can tighten the global ceiling (`min(global, route_override)`), never widen it.

## Procedural macros (`macros` feature)

Enabling `features = ["macros"]` unlocks `#[kastron::schema]` for payload types and HTTP method attributes (`#[kastron::get]`, `#[kastron::post]`, `#[kastron::put]`, `#[kastron::patch]`, `#[kastron::delete]`, `#[kastron::head]`, `#[kastron::options]`) for handlers.

`#[kastron::schema]` derives `serde::Serialize` and `serde::Deserialize` alongside `KastronSchema` and `KastronValidate`:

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

Each annotated handler `fn foo(...)` remains a normal async function and generates a companion `foo_route()` function returning `RouteEntry<S>`. Register it with `.route_entry(create_item_route())` on `KastronAppBuilder` or `RouteGroup`:

```rust
let v1 = RouteGroup::new("/api/v1").route_entry(create_item_route());
```

For non-JSON endpoints (such as `text/plain`), you can enrich the generated entry via `RouteEntry::map_spec(|spec| spec.response_schema_raw(...))`. If your `Cargo.toml` renames the `kastron` dependency, pass `crate = "::your_alias"` to both `#[kastron::schema]` and the route macros.

## Request extractors and `RawRequest` dual outlets

Kastron replaces raw Axum extractors that emit plain-text failure bodies with structured extractors whose rejections always pass through `ErrorRenderer`.

### `KastronPath`, `KastronQuery`, and `State`

`KastronPath<T>` and `KastronQuery<T>` extract typed path and query parameters, mapping decode failures to structured `400 Bad Request` errors. Shared application state uses `State<S>` (with optional sub-state projection via `FromRef`):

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

### `ValidJson` and `ValidatedJson`

- `ValidJson<T>` checks that the request carries a single valid `application/json` or concrete `application/<subtype>+json` header (rejecting wildcard subtypes like `application/*+json` and duplicate `Content-Type` headers with `415`), enforces the effective byte budget (`413` on overflow, `408` on inter-frame read idle timeout), and classifies `serde_json` failures into `400 Bad Request` (syntax/EOF) or `422 Unprocessable Entity` (type mismatch) without echoing raw client input.
- `ValidatedJson<T>` runs `ValidJson<T>` first and then executes `T::validate_with`. Field constraint failures return `422` (`code = "validation_failed"`) with structured `error.details.violations` bounded by `ValidationBudget` (`DEFAULT_MAX_VALIDATION_VIOLATIONS = 64`).

### `RawRequest` dual outlets

Webhook signature verification and streaming proxies need unparsed body bytes, yet exposing an unbounded `axum::body::Body` would bypass framework body caps. `RawRequest` is a terminal `FromRequest` extractor that deliberately omits `into_body()` and exposes only two bounded outlets:

1. `raw.into_limited_bytes(max_bytes).await` (or `into_limited_bytes_with_trailers`): buffers the complete payload up to `min(max_bytes, effective_hard_limit)` and preserves zero-copy `Bytes` for single-frame bodies.
2. `raw.into_limited_stream(max_bytes)`: pre-checks `Content-Length` before response headers are committed and returns a `LimitedBodyStream` that enforces the byte budget frame by frame.

`RawRequest::raw_target()` returns the exact wire request-target bytes (including un-reordered query parameters) captured by the HTTP/1 edge before routing, which is required when verifying upstream HMAC signatures:

```rust
use kastron::{ApiOk, KastronError, KastronResult, RawRequest};

async fn receive_webhook(raw: RawRequest) -> KastronResult<ApiOk<usize>> {
    let target = raw
        .raw_target()
        .cloned()
        .ok_or_else(|| KastronError::bad_request("missing wire request target"))?;
    let body = raw.into_limited_bytes(64 * 1024).await?;

    // Verify HMAC over `target.as_bytes()` and `&body` BEFORE parsing JSON.
    let _ = target;
    Ok(ApiOk::new(body.len()))
}
```

## Authentication and authorization

`AccessPolicy` does not implement `Default`. Every route chooses `AccessPolicy::public()` or `AccessPolicy::protected("scheme")`. Kastron runs `AuthGate` inside each matched HTTP method branch before any body extractor runs, which preserves `405 Method Not Allowed` with an `Allow` header on unmatched methods and automatically applies the `GET` policy to implicit `HEAD` requests.

### `StaticTokenVerifier` (core)

Available without optional features for internal service tokens or local testing:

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

### `ApiKeyVerifier` and `InMemoryApiKeyStore` (`auth` feature)

Enabling `features = ["auth"]` provides hashed `<key_id>.<secret>` verification over `X-API-Key` and/or `Authorization: Bearer`:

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

`ApiKeyRecord::from_secret` hashes the high-entropy secret with SHA-256 immediately and redacts the digest in `Debug` output. Calling `store.revoke("key_prod_01")` records a permanent tombstone so the same `key_id` cannot be re-inserted later; key rotation issues a fresh `key_id` via `store.rotate(...)`.

### Extracting `VerifiedCaller`

Handlers on protected routes extract `VerifiedCaller` (or `Option<VerifiedCaller>` on mixed helpers). Kastron stores the verified identity in a crate-private extension key rather than a public `VerifiedCaller` extension, preventing external Tower middleware from forging caller identities. Inside a handler, check scopes with `caller.has_scope("orders:write")` and return `KastronError::forbidden(...)` when insufficient.

By default, `VerifiedCaller::new` sets `log_subject` to `None` so custom verifiers cannot accidentally leak PII or raw credentials into access logs; call `.with_log_subject("safe-id")` to opt in an audited identifier.

## Custom `ErrorRenderer`

Kastron uses two-phase error rendering:

1. Returning `KastronError` (or failing an extractor, `AuthGate`, `404`/`405`, or catching a handler panic) creates an empty placeholder response carrying `KastronErrorMeta` and protocol headers (`WWW-Authenticate`, `Retry-After`, `Allow`).
2. At the outer edge, once `RequestId` is attached and before headers are written to the wire, Kastron invokes `ErrorRenderer::render(&ErrorRenderContext)` to materialize the body. Streaming responses and `101 Switching Protocols` upgrades without `KastronErrorMeta` pass through unbuffered.

Replace `DefaultJsonErrorRenderer` with `.with_error_renderer(...)`:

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

## Mounting OpenAPI 3.1 (`openapi` feature)

With `features = ["openapi"]`, Kastron generates an OpenAPI 3.1.0 specification from registered route metadata and `KastronSchema` implementations, and can serve both `/openapi.json` and a minimal self-contained `/docs` UI:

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
    // .auth_verifier(...) and .route(...)
    .mount_openapi(openapi_cfg)
    .build()?;

// Optional CI checks: validate examples against KastronValidate and export JSON offline.
let summary = validate_schema_examples(&app)?;
let _spec_json = generate_openapi(&app, &info);
let _ = summary;
```

When OpenAPI routes are mounted under `AccessPolicy::protected(...)`, Kastron automatically attaches `Cache-Control: private, no-store`, `Vary: Authorization, X-API-Key`, and `X-Content-Type-Options: nosniff` so authenticated documentation is never stored by shared caches.

## Non-blocking structured logging (`logging` feature)

With `features = ["logging"]`, `try_init_logging` installs a global `tracing` subscriber backed by a bounded `mpsc::sync_channel` and a dedicated writer thread. When the queue is full, log records are dropped non-blockingly and counted rather than stalling Tokio worker threads on slow stdout/pipe sinks.

```rust
use kastron::{LevelFilter, LoggingConfig, try_init_logging};

let log_cfg = LoggingConfig::json()
    .with_level(LevelFilter::INFO)
    .with_queue_capacity(2048);

let log_handle = try_init_logging(log_cfg)?;

// Adjust filter level at runtime without restarting the server:
log_handle.set_level(LevelFilter::DEBUG)?;
```

Framework access events use target `kastron::access` with `parent: None` (preventing sensitive fields in ambient host spans from leaking into access logs) and emit only the eight whitelisted fields in `WHITELISTED_LOG_FIELDS`: `request_id`, `route_id`, `method`, `path_template`, `status`, `elapsed_ms`, `caller_subject`, and `phase` (`headers_committed`, `body_completed`, `stream_aborted`, `limit_exceeded`).

## Loading `kastron.toml` and `KASTRON__*` overrides

`kastron-config` merges configuration in five strict stages:

1. `KastronFileConfig::default()`
2. `[server].preset` (`2c2g`, `4c8g`, `8c16g`, or `custom`)
3. Explicit keys in `kastron.toml` (or `.json`)
4. `KASTRON__*` process environment variables (filtered via `std::env::vars_os()` so unrelated non-UTF-8 OS variables never panic)
5. Cross-section `validate()`

Example `kastron.toml`:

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

Override any leaf at deployment time using double-underscore environment variables:

```powershell
$env:KASTRON__SERVER__BIND_ADDR = "127.0.0.1:8080"
$env:KASTRON__TIMEOUTS__BODY_READ = "20s"
```

Wire the validated config into `KastronServer`:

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

## Next steps

- Read [Architecture](architecture.md) to understand how edge validation, admission permits, timeouts, and snapshot reload fit together.
- Check the [Configuration Reference](config/configuration-reference.md) for all 11 configuration sections and cross-section rules.
- Explore subsystem guides for [Hot Reload](guides/hot-reload.md), [WASM Plugins](guides/plugins-wasm.md), [IPC Sidecars](guides/plugins-ipc.md), [Cluster and Deploy](guides/cluster-and-deploy.md), and [SQLite WAL Storage](guides/sqlite-wal-storage.md).
