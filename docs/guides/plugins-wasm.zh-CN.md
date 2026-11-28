[English](plugins-wasm.md) | 简体中文

# WebAssembly Component 插件隔离

`kastron-plugin-wasm` 基于 `wasmtime` 32 在宿主进程内运行无状态 WebAssembly Component 插件，全 crate 开启 `#![forbid(unsafe_code)]`，提供版本化 WIT 窄接口（`kastron:plugin@1.0.0`）、单次调用全新 `Store` 隔离、六维资源预算以及可取消异步宿主 I/O。

## 信任边界与 `UntrustedMultiTenant` 强拒绝

进程内 WebAssembly 沙箱与宿主共享同一虚拟地址空间、Cranelift 编译线程池及 CPU 微架构状态。因此，`kastron-plugin-wasm` 严格限定用于第一方或经组织审计的可信插件（`TenantTrustLevel::TrustedInProcess`）：

- 向编译或执行入口传入 `TenantTrustLevel::UntrustedMultiTenant` 会立即返回 `WasmError::RequiresOsProcessIsolation`（对外映射为脱敏的 `403 Forbidden` 响应，不回显内部插件标识）。不可信多租户代码或第三方原生依赖必须交由 [`kastron-plugin-ipc`](plugins-ipc.zh-CN.md) 独立 OS 进程沙箱运行。
- 禁止反序列化预编译机器码：全工作区 `0` 处 `Component::deserialize*` 调用。`WasmRuntime` 仅接受原始 WebAssembly Component 二进制字节，并在受信号量约束的 `spawn_blocking` 池中通过 `Component::new(&engine, &wasm_bytes)` 完成在线校验与编译。

## 版本化 WIT `kastron:plugin@1.0.0` 接口契约

插件面向 `crates/kastron-plugin-wasm/wit/kastron-plugin-v1.wit` 构建，链接前强制校验精确包名与版本号，不挂载任何 WASI 文件系统、裸套接字或宿主环境变量接口：

```wit
package kastron:plugin@1.0.0;

interface types {
    record header {
        name: string,
        value: string,
    }

    record plugin-request {
        method: string,
        path: string,
        query: option<string>,
        headers: list<header>,
        body: list<u8>,
        caller-subject: option<string>,
        caller-scheme: option<string>,
    }

    record plugin-response {
        status: u16,
        headers: list<header>,
        body: list<u8>,
    }

    record plugin-error {
        status: u16,
        code: string,
        message: string,
    }

    enum log-level { trace, debug, info, warn, error }

    record host-http-request {
        method: string,
        url: string,
        headers: list<header>,
        body: list<u8>,
    }

    record host-http-response {
        status: u16,
        headers: list<header>,
        body: list<u8>,
    }

    variant host-error {
        permission-denied(string),
        quota-exceeded(string),
        invalid-argument(string),
        timeout,
        cancelled,
        upstream-failed(string),
    }
}

interface host-api {
    use types.{host-error, host-http-request, host-http-response, log-level};

    log: func(level: log-level, message: string) -> result<_, host-error>;
    kv-get: func(key: string) -> result<option<list<u8>>, host-error>;
    http-call: func(req: host-http-request) -> result<host-http-response, host-error>;
    now-unix-ms: func() -> u64;
}

world kastron-handler {
    use types.{plugin-error, plugin-request, plugin-response};
    import host-api;
    export handle: func(req: plugin-request) -> result<plugin-response, plugin-error>;
}
```

全部 `host-api` 导入项默认处于全拒绝状态（`PluginCapabilities::deny_all()`）；未开启 `allow_clock` 时，调用 `now-unix-ms` 固定返回 `0`。

## 零堆分配 WIT 游标预检与防 SSRF 策略

在标准 WIT `Lift` 反序列化中，异常或恶意 Guest 组件可以构造一个上万项元素全部指向同一段线性内存的 `list<header>`，仅用极小的 Guest 内存就在宿主堆上触发数 GiB 的拷贝放大。

`kastron-plugin-wasm` 在分配任何宿主堆内存之前先行拦截该路径：

- 零堆分配游标预检：无论是 Guest `handle` 返回值（`plugin-response`、`plugin-error`）还是 `host-api` 入参（`log`、`kv-get`、`http-call`），宿主均先通过借用的 `WasmStr` 与 `WasmList` 游标统计头数量（`max_headers`）、累计字节长度（`max_header_bytes`、`max_response_body_bytes`）、`PluginError` 上限（`code <= 128 B`、`message <= 1024 B`）及当前剩余 `max_host_alloc_bytes` 配额，预检通过后才拷贝为宿主 `String` 或 `Vec<u8>`。
- KV 键语法与配额预检：`kv-get` 先执行规范语法校验（`validate_kv_key`），再匹配 `allowed_kv_prefixes` 前缀白名单，并将剩余宿主分配额度作为 `max_value_bytes` 传给 `HostIoProvider` 有界读取。
- 出站 HTTP 主机白名单与防 SSRF：`http-call` 先扣减 `max_host_handles`、`max_host_io_calls` 与请求分配额度，再校验 `allowed_http_hosts`。不带端口的白名单条目（如 `"api.example.com"`）仅放行对应协议默认端口（`http` 为 `80`，`https` 为 `443`），访问非默认端口必须显式声明 `"host:port"`（`1..=65535`）。随后经异步 `DnsResolver` 解析目标 IP，在 `allow_private_ips = false`（默认）下拦截回环、RFC 1918 私网、链路本地、CGNAT、ULA、IPv4-mapped IPv6 以及 RFC 6890 转换与保留网段（`64:ff9b::/96`、`64:ff9b:1::/48`、`2002::/16`、`2001::/23`、`100::/64`）。`allow_redirects` 默认为 `false`，防止白名单站点通过 `3xx` 跳转绕过主机与内网检查。

## 六维资源预算体系

`WasmRuntime` 对编译与单次调用施加六个正交维度的资源硬预算：

| 预算维度 | 配置字段（`WasmResourceLimits`） | 默认值 | 硬上限 | 执行机制与对外 HTTP 映射 |
| --- | --- | --- | --- | --- |
| 1. 编译与组件缓存 | `max_component_bytes`、`max_concurrent_compiles`、`max_compile_wait_queue`、`max_compile_queued_bytes`、`compile_timeout`、`max_cached_components`、`max_cached_component_bytes` | `4 MiB`, `2`, `16`, `32 MiB`, `10s`, `64`, `64 MiB` | `16 MiB`, `16`, `256`, `512 MiB`, `60s`, `1024`, `1 GiB` | 单锁 `CompileRegistry` 对相同 SHA-256 并发编译执行 singleflight 合并，编译许可一直持有至 `spawn_blocking` 实际退出。体积超限返 `413`，排队满载返 `503 + Retry-After`，编译超时返 `504`。 |
| 2. 调用并发准入 | `max_concurrent_invocations`、`max_wait_queue` | `32`, `64` | `1024`, `4096` | 并发信号量配合原子队列槽位守卫，满载立即返回 `503 + Retry-After`。 |
| 3. Guest 内存与表 | `max_memory_bytes`、`max_table_elements`、`max_instances`、`max_tables`、`max_memories` | `16 MiB`, `1024`, `8`, `8`, `4` | `256 MiB`, `65536`, `64`, `64`, `16` | 每次调用创建独立 `Store` 并挂载 `InvocationLimiter`（`ResourceLimiter`）；扩容越界立即终止并返回 `502 Bad Gateway`。 |
| 4. 宿主分配与 I/O | `max_host_alloc_bytes`、`max_host_handles`、`max_host_io_calls`、`max_log_entries`、`max_log_bytes` | `4 MiB`, `16`, `8`, `32`, `8 KiB` | `64 MiB`, `256`, `128`, `512`, `256 KiB` | 由 `HostBudgetTracker` 与 RAII `HostHandleGuard` 统计宿主缓冲与打开句柄；超额返回 WIT `host-error::quota-exceeded`。 |
| 5. HTTP 分帧与响应校验 | `max_request_body_bytes`、`max_response_body_bytes`、`max_headers`、`max_header_bytes` | `1 MiB`, `1 MiB`, `64`, `16 KiB` | `16 MiB`, `16 MiB`, `256`, `128 KiB` | 请求超限返 `413`；携带实际 chunked trailers 返 `501`；响应超限或状态码超出 `200..=599` 返 `502`。`HEAD` 请求在插件返回非空体时保留精确 `Content-Length` 并清空响应体，返回空体时采用 `UnknownLengthEmptyBody` 省略 `Content-Length`；`204`/`304` 强制无体无长度；`205` 输出空体与 `Content-Length: 0`。 |
| 6. 单调截止时间与 Epoch | `epoch_tick_interval`、`default_invocation_timeout`、`host_io_call_timeout` | `10ms`, `5s`, `1s` | `1ms..=1s`, `60s`, `30s` | 网关入口计算唯一单调 `Instant` 截止时间贯穿读体、排队、Guest 执行与宿主 I/O；独立 OS 线程 `EpochTicker` 抢占死循环计算，且在 `runtime.shutdown()` 期间持续打点直至 `active_invocations == 0`。超时统一映射 `504`。 |

## `OnDemand` 与 `Pooling` 分配策略对比

每次插件调用都会构建全新的 `wasmtime::Store<InvocationState>`，并在返回、Trap、超时或取消时立即销毁，保证线性内存、全局变量与函数表（含 `table.set` / `call_indirect` 修改）在请求之间零残留。

`WasmRuntimeConfig` 支持两种底层分配策略：

- `AllocationStrategy::OnDemand`（默认）：按次分配并释放线性内存与表，空闲内存占用低，适合低并发节点或开发测试环境。
- `AllocationStrategy::Pooling(PoolingConfig)`：预先分配虚拟内存池与实例槽位以降低高并发实例创建开销，同时在槽位复用间严格重置全部状态。为避免并发信号量放行后因池槽位不足触发误判报错，`WasmRuntimeConfig::validate()` 强制校验以下容量匹配条件：
  - `total_component_instances >= limits.max_concurrent_invocations`
  - `total_stacks >= limits.max_concurrent_invocations`
  - `total_memories >= limits.max_concurrent_invocations`
  - `total_tables >= limits.max_concurrent_invocations`
  - `max_memory_size >= limits.max_memory_bytes`
  - `table_elements >= limits.max_table_elements`

## 可取消异步宿主 I/O 与受保护路由请求头白名单

通过 `wasm_proxy_handler` 或 `wasm_proxy_handler_by_registration` 将插件挂载到 Kastron 路由时：

- Drop 即时取消传播：网关用 `CancelOnDropFuture` 包装每次调用并绑定持久化 `CancellationToken`。一旦下游 HTTP 客户端断开连接或总超时触发 Future 被丢弃，取消信号会立即中断在途的 `HostIoProvider` 异步操作（例如慢速 `http-call`）或等待队列中的挂起请求，当场归还并发或队列槽位。单次宿主 I/O 另有独立的 `host_io_call_timeout` 限制。
- 受保护路由凭据隔离：认证与鉴权全部由宿主方法内侧 `AuthGate` 完成。`WasmRouteConfig` 默认采用 `RequestHeaderForwardPolicy::SafeAuto`：凡是经过鉴权、携带 `VerifiedCaller` 的受保护路由，默认仅向 WIT 转发 7 个安全请求头（`accept`、`accept-language`、`content-type`、`x-request-id`、`traceparent`、`tracestate`、`user-agent`）及显式配置的 `extra_allowed_headers`，调用方身份仅以只读 `caller-subject` 与 `caller-scheme` 字段传入。无论是标准凭据头（`authorization`、`cookie`、`x-api-key`）、任意自定义企业鉴权头（如 `X-Custom-Corp-Key`）、`x-kastron-*`、`Connection` 动态逐跳头，还是被 Edge 记录进 `ConnectionNominatedProtectedHeaders` 的点名头（如 `Connection: content-type`），都会在进入 WIT 边界前被剥离。插件响应默认剥离 `Set-Cookie`，仅在路由显式开启 `with_allow_response_set_cookie(true)` 时放行。

## 代际隔离热发布（`WasmPluginModule`）

在开启 `kastron-plugin-wasm` 的 `reload` 特性后，`WasmPluginModule` 可接入 `SnapshotPublisher` 实现零干扰热切换：

- `WasmRuntime::compile_and_register_handle` 为每次注册分配全局单调唯一的 `RegistrationId(u64)` 并返回 RAII `PluginRegistrationHandle`，不覆写逻辑名称索引。
- `WasmPluginModule` 内部执行单向原子状态机（`Fresh -> Active -> Retired`），禁止跨多个快照复用同一个 `Arc<WasmPluginModule>`。
- 模块既可通过 `WasmPluginModule::new(runtime_config)` 为每代创建独占的 `WasmRuntime`，也可通过 `WasmPluginModule::with_shared_runtime(Arc::clone(&runtime))` 在多代快照之间共享同一个编译缓存与实例池。共享模式下，候选快照 `on_init` 即使编译同名或同 SHA-256 组件也不会扰动在线旧代流量；候选初始化失败或中途取消会经 RAII 守卫自动回滚；旧代排空退役时仅按精确 `RegistrationId` 注销自身句柄，不会误删新代注册或关闭共享运行时。

```rust
use std::sync::Arc;
use kastron::{AccessPolicy, KastronApp, RouteSpec};
use kastron_plugin_wasm::{
    InMemoryKvHostProvider, PluginCapabilities, TenantTrustLevel, WasmRouteConfig, WasmRuntime,
    WasmRuntimeConfig, wasm_proxy_handler_by_registration,
};

pub async fn mount_wasm_component(
    component_bytes: Vec<u8>,
) -> Result<KastronApp, Box<dyn std::error::Error>> {
    let runtime = Arc::new(WasmRuntime::new(WasmRuntimeConfig::default())?);

    let kv = InMemoryKvHostProvider::new();
    kv.insert("tenant/acme/greeting", b"hello from kv".to_vec())
        .await;

    let caps = PluginCapabilities::deny_all()
        .with_allow_log(true)
        .with_allowed_kv_prefixes(["tenant/acme/"]);

    let reg_handle = runtime
        .compile_and_register_handle(
            "acme-greeter",
            component_bytes,
            TenantTrustLevel::TrustedInProcess,
            caps,
            Arc::new(kv),
        )
        .await?;

    let route_cfg = WasmRouteConfig::new("acme-greeter").with_max_body_bytes(64 * 1024);

    let app = KastronApp::builder()
        .route(
            RouteSpec::post("wasm.greeter", "/plugins/greeter", AccessPolicy::public()),
            wasm_proxy_handler_by_registration(
                Arc::clone(&runtime),
                reg_handle.registration_id(),
                route_cfg,
            ),
        )
        .build()?;

    // 生产环境请将 `reg_handle` 保存在服务状态中，或直接交由 `WasmPluginModule` 按代际托管。
    std::mem::forget(reg_handle);
    Ok(app)
}
```

## 相关文档

- [进程外 IPC 侧车插件](plugins-ipc.zh-CN.md)：面向不可信多租户代码与原生二进制依赖的 OS 进程级沙箱。
- [反向隧道集群与签名远程部署](cluster-and-deploy.zh-CN.md)：基于双角色本地信任根与能力上限的远程 WASM Component 部署（`kastron-deploy`）。
- [配置参考手册](../config/configuration-reference.zh-CN.md)：`[wasm]`、`[wasm.pooling]`、`[wasm.limits]` 与 `[wasm.default_capabilities]` 逐字段说明。
