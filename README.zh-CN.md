[English](README.md) | 简体中文

# Kastron

Kastron 是构建在 `axum` 0.8 与 `hyper` 1.x 之上的模块化 Rust HTTP API 框架。在原生 Axum 与 Hyper 中，请求行规范化校验、默认拒绝的路由鉴权、统一请求体预算、有界并发准入和错误脱敏需要由业务侧自行拼装中间件，一旦层序放错就会悄悄削弱安全边界。Kastron 将这些约束直接收进两阶段无 `panic!` 路由构建器与 HTTP/1 接入层，同时把过程宏、OpenAPI、热发布、插件沙箱和集群拆分为按需启用的特性与独立子 crate。

## 快速上手

在 `Cargo.toml` 中添加 `kastron`、`tokio` 与 `serde`：

```toml
[dependencies]
kastron = "0.1"
serde = { version = "1", features = ["derive"] }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

编写一个包含公开健康检查接口与 Bearer 保护 JSON 接口的最小可运行服务：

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

每条路由都必须显式声明 `AccessPolicy`（`public()` 或 `protected(scheme)`）。`KastronAppBuilder::build` 会在绑定监听端口前静态校验路径参数语法、`matchit` 路由冲突、重复 HTTP 方法与已注册的 `AuthVerifier` 方案，返回 `Result<KastronApp, BuildError>`，不会因配置错误在启动期触发 `panic!`。

## Feature 特性表

核心 `kastron` crate 默认不开启任何可选特性（`default = []`），最小接入方不会引入过程宏、哈希库或日志订阅器依赖。

| Feature | 引入的可选依赖 | 解锁能力 |
| --- | --- | --- |
| `default` | 无（`[]`） | HTTP/1 Edge 校验、两阶段路由构建器、`AccessPolicy` 与 `StaticTokenVerifier`、`ValidJson` / `ValidatedJson` / `RawRequest`、三层超时、有界并发准入与 `ErrorRenderer`。 |
| `macros` | `kastron-macros` | 属性宏 `#[kastron::get]`、`#[kastron::post]`、`#[kastron::put]`、`#[kastron::patch]`、`#[kastron::delete]`、`#[kastron::head]`、`#[kastron::options]` 与 `#[kastron::schema]`（同时启用 `reload` 时额外导出 `#[kastron::module]`）。 |
| `openapi` | 无 | OpenAPI 3.1.0 文档生成、Schema 示例契约校验与内联文档路由挂载（`/openapi.json`、`/docs`）。 |
| `auth` | `sha2` | `ApiKeyVerifier`、`InMemoryApiKeyStore`、SHA-256 恒定时间密钥核验、密钥轮换与吊销墓碑。 |
| `logging` | `tracing`, `tracing-subscriber` | 有界非阻塞后台写线程、字段白名单 `kastron::access` 请求生命周期日志与运行期 `LogLevelHandle` 动态调级。 |
| `reload` | `arc-swap` | 无锁 `RuntimeSnapshot` 原子热切换、在途请求租约排空、拓扑有序 `KastronModule` 生命周期管理与 JSONL 审计日志。 |
| `full` | 以上全部 | 同时开启 `macros`、`openapi`、`auth`、`logging` 与 `reload`。 |

## Workspace Crates 总览

重型扩展能力拆分在独立的 workspace 子 crate 中，常规 HTTP 服务只需编译实际用到的模块。

| Crate | 职责 |
| --- | --- |
| `kastron` | 核心 HTTP/1 Edge 运行时、两阶段路由构建器、方法内 `AuthGate`、有界请求体提取器、OpenAPI 3.1、结构化日志与快照热发布。 |
| `kastron-macros` | 提供路由注册、`KastronSchema` / `KastronValidate` 派生与 `KastronModule` 装配过程宏，对 `kastron` 零循环依赖。 |
| `kastron-config` | 支持 TOML、JSON 与 `KASTRON__*` 环境变量的分层配置加载器，内置 `HumanDuration` / `HumanBytes` 解析、规格预设与跨段安全校验。 |
| `kastron-plugin-wasm` | 基于 `wasmtime` 32 的无状态 WebAssembly Component 隔离运行时，提供版本化 WIT 宿主接口、单次调用独立 `Store` 与六维资源预算。 |
| `kastron-plugin-ipc` | 基于版本化二进制帧协议（`KRIP`）的进程外侧车插件监管器，首发支持 Windows Named Pipe、Low Integrity 令牌与 Job Object 限额。 |
| `kastron-cluster` | 基于物理双通道 mTLS 1.3 + Yamux 的 Master/Worker 反向隧道集群，支持 SPIFFE 节点身份与跨代际即时热吊销。 |
| `kastron-deploy` | 签名远程 WASM Component 部署代理，内置双角色 Ed25519 本地信任根、本地能力上限与崩溃可恢复生命周期日志。 |
| `kastron-pilot-hx` | 单机参考业务服务与持续压测套件，封装 SQLite WAL 领域窄存储、API Key + TOTP 双因子鉴权与 `RuntimeProfile` 资源预设。 |

## 声明式配置文件接入

需要用配置文件统一管理服务容量、超时、日志、存储、插件、集群与远程部署时，可通过 `kastron-config` 读取 `kastron.toml` 并叠加 `KASTRON__*` 环境变量：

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

全部配置节均开启未知字段拒绝（`deny_unknown_fields`），且 `ConfigError` 的 `Display` 与 `Debug` 输出都会自动脱敏敏感键与路径。完整注释模板见 [`config/kastron.example.zh-CN.toml`](config/kastron.example.zh-CN.toml)（[English template](config/kastron.example.en-US.toml)），逐字段说明见[配置参考手册](docs/config/configuration-reference.zh-CN.md)（[English](docs/config/configuration-reference.md)）。

## 文档导航

核心文档：

- [快速入门指南](docs/getting-started.zh-CN.md)（[English](docs/getting-started.md)）：从零搭建服务的实操教程，涵盖路由构建、过程宏、提取器、`RawRequest`、鉴权、自定义 `ErrorRenderer`、OpenAPI 3.1、非阻塞日志与 `kastron.toml` 配置加载。
- [架构设计](docs/architecture.zh-CN.md)（[English](docs/architecture.md)）：请求处理管线、依赖分层与 `unsafe` 边界，以及热发布、WASM/IPC 插件、反向隧道集群与签名部署的子系统总览。
- [性能基线](docs/benchmarks.zh-CN.md)（[English](docs/benchmarks.md)）：HTTP/1 Echo 同机对照、单/双 TCP Yamux 隧道控制面心跳延迟对照与单机 SQLite WAL 持续压测的实测数据及实验边界。
- [配置参考手册](docs/config/configuration-reference.zh-CN.md)（[English](docs/config/configuration-reference.md)）：分层优先级、`HumanDuration` / `HumanBytes` 语法、容量预设与全部 11 个配置节参考。

专题指南：

- [热发布与模块生命周期](docs/guides/hot-reload.zh-CN.md)（[English](docs/guides/hot-reload.md)）
- [WebAssembly Component 插件隔离](docs/guides/plugins-wasm.zh-CN.md)（[English](docs/guides/plugins-wasm.md)）
- [进程外 IPC 侧车插件](docs/guides/plugins-ipc.zh-CN.md)（[English](docs/guides/plugins-ipc.md)）
- [反向隧道集群与签名远程部署](docs/guides/cluster-and-deploy.zh-CN.md)（[English](docs/guides/cluster-and-deploy.md)）
- [SQLite WAL 领域窄存储](docs/guides/sqlite-wal-storage.zh-CN.md)（[English](docs/guides/sqlite-wal-storage.md)）

## 最低支持 Rust 版本（MSRV）

Kastron 要求 **Rust 1.85.0** 及以上版本，采用 **Rust Edition 2024**，并通过 `clippy::incompatible_msrv = "deny"` 持续校验 MSRV 兼容性。

## 开源协议

本项目采用以下任一协议双许可授权（任选其一）：

- Apache License, Version 2.0（[`LICENSE-APACHE`](LICENSE-APACHE)）
- MIT License（[`LICENSE-MIT`](LICENSE-MIT)）
