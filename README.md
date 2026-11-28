English | [简体中文](README.zh-CN.md)

# Kastron

Kastron is a modular HTTP API framework for Rust built on `axum` 0.8 and `hyper` 1.x. Standard Axum and Hyper setups leave wire-level URI canonicalization, default-deny route authorization, unified body budgets, bounded admission, and error redaction to user-assembled middleware layers, where ordering mistakes can silently weaken security boundaries. Kastron enforces these invariants in a two-phase, panic-free router builder and an HTTP/1 edge runtime while keeping macros, OpenAPI, hot reload, plugin sandboxes, and clustering in opt-in features or separate crates.

## Quick start

Add `kastron`, `tokio`, and `serde` to your `Cargo.toml`:

```toml
[dependencies]
kastron = "0.1"
serde = { version = "1", features = ["derive"] }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

Build a service with a public health route and a bearer-protected JSON route:

```rust
use std::net::SocketAddr;
use serde::{Deserialize, Serialize};
use kastron::{
    AccessPolicy, ApiOk, KastronApp, KastronResult, KastronServer, RouteSpec,
    StaticTokenVerifier, ValidJson, VerifiedCaller,
};

#[derive(Deserialize)]
struct EchoInput {
    message: String,
}

#[derive(Serialize)]
struct EchoOutput {
    message: String,
    caller: String,
}

async fn health() -> ApiOk<&'static str> {
    ApiOk::new("ok")
}

async fn echo(
    caller: VerifiedCaller,
    ValidJson(input): ValidJson<EchoInput>,
) -> KastronResult<ApiOk<EchoOutput>> {
    Ok(ApiOk::new(EchoOutput {
        message: input.message,
        caller: caller.subject().to_owned(),
    }))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let verifier = StaticTokenVerifier::bearer("bearer")
        .with_token("dev-secret-token", "service-a");

    let app = KastronApp::builder()
        .auth_verifier("bearer", verifier)
        .route(
            RouteSpec::get("health", "/health", AccessPolicy::public()),
            health,
        )
        .route(
            RouteSpec::post("echo", "/api/v1/echo", AccessPolicy::protected("bearer")),
            echo,
        )
        .build()?;

    let addr: SocketAddr = "127.0.0.1:3000".parse()?;
    KastronServer::bind(addr, app).await?.run().await?;
    Ok(())
}
```

Every route declares an explicit `AccessPolicy` (`public()` or `protected(scheme)`). `KastronAppBuilder::build` validates route parameter syntax, `matchit` path conflicts, duplicate HTTP methods, and registered `AuthVerifier` schemes before binding a socket, returning `Result<KastronApp, BuildError>` without panicking.

## Feature flags

The core `kastron` crate enables no optional features by default (`default = []`), keeping minimal consumers free of procedural macros, hashing crates, and logging subscribers.

| Feature | Optional dependencies | Capabilities unlocked |
| --- | --- | --- |
| `default` | None (`[]`) | HTTP/1 edge validation, two-phase router builder, `AccessPolicy` and `StaticTokenVerifier`, `ValidJson` / `ValidatedJson` / `RawRequest`, three-tier timeouts, bounded admission, and `ErrorRenderer`. |
| `macros` | `kastron-macros` | Attribute macros `#[kastron::get]`, `#[kastron::post]`, `#[kastron::put]`, `#[kastron::patch]`, `#[kastron::delete]`, `#[kastron::head]`, `#[kastron::options]`, and `#[kastron::schema]` (plus `#[kastron::module]` when combined with `reload`). |
| `openapi` | None | OpenAPI 3.1.0 document generation, schema example contract validation, and inline documentation route mounting (`/openapi.json`, `/docs`). |
| `auth` | `sha2` | `ApiKeyVerifier`, `InMemoryApiKeyStore`, SHA-256 constant-time secret verification, key rotation, and revocation tombstones. |
| `logging` | `tracing`, `tracing-subscriber` | Bounded non-blocking background writer, field-whitelisted `kastron::access` lifecycle logs, and live `LogLevelHandle` filtering. |
| `reload` | `arc-swap` | Lock-free `RuntimeSnapshot` hot swaps, in-flight lease draining, topological `KastronModule` lifecycle management, and JSONL audit trails. |
| `full` | All above | Enables `macros`, `openapi`, `auth`, `logging`, and `reload`. |

## Workspace crates

Heavy subsystems live in dedicated workspace crates so core HTTP services only compile what they use.

| Crate | Role |
| --- | --- |
| `kastron` | Core HTTP/1 edge runtime, two-phase router builder, method-inner auth gate, bounded body extractors, OpenAPI 3.1, logging, and snapshot hot reload. |
| `kastron-macros` | Procedural macros for route registration, `KastronSchema` / `KastronValidate` derivation, and `KastronModule` wiring without cyclic crate dependencies. |
| `kastron-config` | Layered TOML, JSON, and `KASTRON__*` environment loader with `HumanDuration` and `HumanBytes` parsing, capacity presets, and cross-section validation. |
| `kastron-plugin-wasm` | Stateless WebAssembly Component runtime built on `wasmtime` 32 with versioned WIT host bindings, per-call `Store` isolation, and six-dimensional resource budgets. |
| `kastron-plugin-ipc` | Out-of-process sidecar plugin supervisor over a versioned binary protocol (`KRIP`) using Windows Named Pipes, Low Integrity tokens, and Job Object limits. |
| `kastron-cluster` | Master/Worker reverse-tunnel cluster over dual physical mTLS 1.3 + Yamux connections with SPIFFE node identities and immediate cross-generation revocation. |
| `kastron-deploy` | Signed remote WASM Component deployment agent with a dual-role Ed25519 local trust root, local capability ceilings, and a crash-recoverable journal. |
| `kastron-pilot-hx` | Single-node reference service and soak-test harness backed by SQLite WAL narrow domain stores, API key + TOTP authentication, and `RuntimeProfile` presets. |

## Declarative configuration

Use `kastron-config` when you want to drive server budgets, timeouts, logging, storage, plugins, clustering, and deployment from a checked `kastron.toml` file with `KASTRON__*` environment overrides:

```toml
[server]
preset = "2c2g"
bind_addr = "127.0.0.1:3000"

[timeouts]
header_read = "10s"
body_read = "15s"
handler_header = "30s"

[logging]
enabled = true
format = "json"
level = "info"
```

```rust
use kastron::KastronApp;
use kastron_config::ConfigLoader;

let file_cfg = ConfigLoader::new().load_file_with_process_env("kastron.toml")?;
let kastron_cfg = file_cfg.to_kastron_config()?;

let builder = KastronApp::builder()
    .max_body_bytes(kastron_cfg.max_body_bytes)
    .header_read_timeout(kastron_cfg.header_read_timeout)
    .body_read_timeout(kastron_cfg.body_read_timeout)
    .handler_header_timeout(kastron_cfg.handler_header_timeout)
    .stream_idle_timeout(kastron_cfg.stream_idle_timeout)
    .max_concurrency(kastron_cfg.max_concurrency)
    .max_connections(kastron_cfg.max_connections)
    .max_wait_queue(kastron_cfg.max_wait_queue);
```

Every configuration section rejects unknown fields (`deny_unknown_fields`) and redacts sensitive keys in both `Display` and `Debug` error output. Full annotated templates are available at [`config/kastron.example.en-US.toml`](config/kastron.example.en-US.toml) ([简体中文模板](config/kastron.example.zh-CN.toml)), and every field is documented in the [Configuration Reference](docs/config/configuration-reference.md) ([简体中文](docs/config/configuration-reference.zh-CN.md)).

## Documentation

Core documentation:

- [Getting Started](docs/getting-started.md) ([简体中文](docs/getting-started.zh-CN.md)): End-to-end walkthrough covering routing, macros, extractors, `RawRequest`, authentication, custom `ErrorRenderer`, OpenAPI 3.1, logging, and `kastron.toml` wiring.
- [Architecture](docs/architecture.md) ([简体中文](docs/architecture.zh-CN.md)): Request pipeline stages, dependency and `unsafe` boundaries, and subsystem design across reload, plugins, clustering, and signed deployment.
- [Benchmarks](docs/benchmarks.md) ([简体中文](docs/benchmarks.zh-CN.md)): Reproducible measurements and experimental boundaries for HTTP/1 echo overhead, dual-TCP vs. single-TCP Yamux control-plane latency, and single-node SQLite WAL soak workloads.
- [Configuration Reference](docs/config/configuration-reference.md) ([简体中文](docs/config/configuration-reference.zh-CN.md)): Layered precedence rules, `HumanDuration` / `HumanBytes` syntax, capacity presets, and all 11 configuration sections.

Subsystem guides:

- [Hot Reload and Module Lifecycle](docs/guides/hot-reload.md) ([简体中文](docs/guides/hot-reload.zh-CN.md))
- [WebAssembly Component Plugins](docs/guides/plugins-wasm.md) ([简体中文](docs/guides/plugins-wasm.zh-CN.md))
- [Out-of-Process IPC Sidecar Plugins](docs/guides/plugins-ipc.md) ([简体中文](docs/guides/plugins-ipc.zh-CN.md))
- [Reverse-Tunnel Cluster and Signed Deployment](docs/guides/cluster-and-deploy.md) ([简体中文](docs/guides/cluster-and-deploy.zh-CN.md))
- [SQLite WAL Narrow Storage](docs/guides/sqlite-wal-storage.md) ([简体中文](docs/guides/sqlite-wal-storage.zh-CN.md))

## Minimum supported Rust version (MSRV)

Kastron requires **Rust 1.85.0** or later and uses **Rust Edition 2024**. MSRV compatibility is enforced in CI and local checks via `clippy::incompatible_msrv = "deny"`.

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([`LICENSE-APACHE`](LICENSE-APACHE))
- MIT License ([`LICENSE-MIT`](LICENSE-MIT))

at your option.
