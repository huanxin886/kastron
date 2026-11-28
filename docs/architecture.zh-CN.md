[English](architecture.md) | 简体中文

# 架构设计

Kastron 将 HTTP/1 核心协议安全边界与可选的开发体验扩展、分布式子系统解耦。每一笔入站请求在进入业务 Handler 前后，都会按固定顺序穿过传输分帧、Edge 规范化校验、双层并发准入、分级超时、方法内鉴权、统一请求体限额与响应生命周期租约。

## 请求处理管线

```mermaid
flowchart TD
    A["TCP 接入与连接许可 (max_connections)"] --> B["HTTP/1 传输分帧预检与请求头读超时"]
    B --> C["Edge URI 规范化校验与请求头清洗"]
    C --> D["并发执行准入与有界排队 (过载快返 503)"]
    D --> E["Handler 响应头截止时间 (504) 与请求体帧间空闲超时 (408)"]
    E --> F["axum::Router 路由分发与方法内侧 AuthGate"]
    F --> G["统一请求体硬上限 (ValidJson / ValidatedJson / RawRequest)"]
    G --> H["作用域脱敏 Panic 保护下执行业务 Handler"]
    H --> I["两阶段 ErrorRenderer 渲染与响应体生命周期租约 (stream_idle_timeout)"]
```

### 1. HTTP/1 传输层预检与 Edge 校验

在 Hyper 将请求交给业务路由前，`KastronServer` 内置的 `Http1WireInspector` 会先捕获精确的原始请求行字节（`RawRequestTarget`），并在传输解析阶段直接拦截同时携带 `Transfer-Encoding` 与 `Content-Length` 的分帧冲突、非法 `Content-Length` 值、超限请求头以及超过 `16 KiB` 的 chunk-size 行。

进入最外层 `KastronService`（Edge）后，框架依次执行四项操作：

- 清空入站 `http::Extensions` 中可能由外层中间件预填的框架内部键（`VerifiedCaller`、`RawRequestTarget`、`RequestId`、`RouteId`、请求体限额标记等），杜绝内部上下文伪造。
- 校验请求目标与 `Host`：拒绝包含点段（`.`、`..`）、连续斜杠（`//`）、反斜杠、编码路径分隔符或空字节（`%2F`、`%5C`、`%00`）、`#fragment`、ASCII 控制字符的歧义 URI，以及缺失、重复或冲突的 `Host` 头，违者直接返回 `400 Bad Request`。
- 清洗入站请求头：剥离全部 `x-kastron-*` 内部头、不可信代理转发身份头（`x-forwarded-for`、`x-real-ip`、`x-client-ip`、`true-client-ip`、`cf-connecting-ip`）以及 `Connection` 声明的逐跳头，同时保护 `Host`、`Content-Length`、`Transfer-Encoding`、`Content-Type` 等关键分帧头并记录 `ConnectionNominatedProtectedHeaders` 供下游网关消费。
- 生成全局唯一的 `RequestId`，同时写入请求扩展与出站 `x-request-id` 响应头。

### 2. 连接与并发双层准入

准入控制拆分为连接层与请求执行层，防止空闲 Keep-Alive 长连接耗尽工作槽位，也防止慢速响应体读取绕过并发上限。

在套接字层，`KastronServer` 通过连接信号量（默认 `DEFAULT_MAX_CONNECTIONS = 4096`）与 `ServerIoRegistry` 统一纳管普通连接及 `101 Switching Protocols` 升级后的底层 I/O，注册与 `Drop` 注销均为 O(1)。在请求执行层，`AdmissionController` 控制并发执行槽位（默认 `DEFAULT_MAX_CONCURRENCY = 1024`）与有界等待队列（默认 `DEFAULT_MAX_WAIT_QUEUE = 1024`）。队列满载时立即返回 `503 Service Unavailable` 与 `Retry-After`；已获取的准入许可一直绑定在 `KastronResponseBody` 上，直到响应流正常结束或客户端断开才释放。

### 3. 三层显式超时与慢流空闲回收

Kastron 不使用粗粒度的整连接单一超时，而是按协议阶段分别计时：

1. `header_read_timeout`（默认 `10s`）：在 Hyper HTTP/1 连接层限制完整请求头的读取耗时。
2. `body_read_timeout`（默认 `15s`）：由 `RequestBodyTimeoutBody` 监控相邻入站数据帧的空闲间隔，慢速上传停滞超限时返回 `408 Request Timeout`。
3. `handler_header_timeout`（默认 `30s`）：限制业务 Handler 在产出响应头前的最大耗时，超时返回 `504 Gateway Timeout`。

响应头一旦提交，出站流式响应体改由 `stream_idle_timeout`（默认 `60s`）接管，超时未推进的慢读连接会被主动回收，释放并发许可与热发布租约。所有超时配置均受 `MAX_TIMEOUT_DURATION`（`365` 天）上界保护，避免加到单调时钟 `Instant` 时发生算术溢出。

### 4. 路由方法内侧 `AuthGate`

如果把鉴权写成包裹整个 `Router` 的外层中间件，未匹配的 HTTP 方法会被误判为 `401`（破坏原生 `405 Method Not Allowed` 语义），或者迫使调用方维护重复的路径匹配表。Kastron 将 `AuthGateService` 下沉到每条已匹配路由的具体 HTTP 方法分支内部：

- 路径匹配而方法不匹配时，仍返回标准的 `405 Method Not Allowed` 与 `Allow` 响应头。
- 命中 `GET` 路由的隐式 `HEAD` 请求自动继承该 `GET` 路由声明的 `AccessPolicy`。
- 鉴权在所有请求体提取器读取网络字节之前执行，未授权请求无法消耗请求体内存或 JSON 解析算力。
- 验证通过的 `VerifiedCaller` 写入 crate 私有扩展槽 `VerifiedCallerExt`，并联动核查跨代共享的 `RevocationLedger` 吊销账本。

### 5. 统一请求体硬上限

每条路由按 `min(global_max_body_bytes, route_max_body_bytes)` 计算生效硬上限（全局默认 `1 MiB`），在读取前预检定长 `Content-Length`，并将缓冲区单次预分配限制在 `64 KiB` 以内，防止恶意客户端虚报超大 `Content-Length` 诱导瞬时内存放大。

`ValidJson<T>`、`ValidatedJson<T>`、`RawRequest::into_limited_bytes` 与 `RawRequest::into_limited_stream` 共享同一套字节预算追踪器。`RawRequest` 故意不提供 `into_body()`，避免业务代码拿到未受限的底层流。

### 6. 作用域脱敏 Panic 保护

Rust 标准库在 `catch_unwind` 捕获栈展开之前就会先调用全局 panic hook。`SanitizedRouteFuture` 在每次同步 `poll` 与取消析构边界进入线程局部脱敏作用域（`install_sanitized_panic_hook`）：发生在请求执行或取消析构期间的 `panic` 不会向标准错误输出打印原始敏感负载，异常对象也在有界 `catch_unwind` 循环内安全释放（防止病态 `Drop` 二次 `panic` 击穿进程），并统一收敛为脱敏的 `500 Internal Server Error`。Kastron 作用域之外的 `panic` 原样转发给宿主预先注册的 hook。

### 7. 两阶段 `ErrorRenderer` 与响应租约

来自 `KastronError`、提取器拒收、`AuthGate` 拒绝、`404`/`405` 协议错误或同步 `panic` 的失败路径，在内层仅生成挂载了 `KastronErrorMeta` 的空体响应。到达最外层 Edge 并取得 `RequestId` 后，`finalize_response` 调用宿主配置的 `ErrorRenderer` 一次性生成响应体，同时校验补齐 `401` 的合法 `WWW-Authenticate` 头，并按 RFC 9110 §8.6 裁剪 `HEAD` 响应体（已知精确长度时保留 `Content-Length`，未知长度流省略该头）。

常规业务响应、流式响应与 `101` 协议升级不经过错误缓冲，直接包裹在 `KastronResponseBody` 中出站，持续持有并发许可与热发布 `SnapshotLease` 直至终态。

## 依赖分层与 `unsafe` 边界

Kastron 严格压缩核心默认依赖，使普通 HTTP 服务无需为未启用的重型组件承担编译与审计成本。

主 crate `kastron` 默认特性集为空（`default = []`），全局开启 `#![forbid(unsafe_code)]`、`unsafe_op_in_unsafe_fn = "deny"` 与 `clippy::incompatible_msrv = "deny"`。最小独立接入方（`default-features = false`）锁文件仅包含 53 个基础包（裁剪特性的 `axum`、仅开启 `http1` + `server` 的 `hyper`、仅开启 `macros` + `net` + `rt` + `sync` + `time` 的 `tokio`、`matchit` 与 `serde`/`serde_json`），完全不含 `sha2`、`hmac`、`rustls`、`openssl`、`ring`、`arc-swap`、`yamux`、`wasmtime` 或 `rusqlite`。

六个扩展子 crate（`kastron-macros`、`kastron-config`、`kastron-plugin-wasm`、`kastron-cluster`、`kastron-deploy` 与 `kastron-pilot-hx`）在库源码、示例与全部集成测试中也同样强制 `unsafe_code = "forbid"`。全工作区仅 `crates/kastron-plugin-ipc/src/platform/windows_ffi*` 模块允许使用受控 `unsafe` 调用 Win32 Named Pipe SDDL、`CreateRestrictedToken`（Low Integrity `S-1-16-4096`）、`PROC_THREAD_ATTRIBUTE_HANDLE_LIST` 句柄白名单与 Job Object 系统原语；该 FFI 模块开启 `unsafe_op_in_unsafe_fn = "deny"` 并以 RAII 守卫管理内核句柄，`kastron-plugin-ipc` 其余模块（`config`、`error`、`protocol`、`sidecar`、`supervisor`、`gateway`）全部标注 `#[forbid(unsafe_code)]`。

## 扩展子系统总览

### 无锁快照热发布与模块生命周期（`kastron` `reload` 特性）

`ReloadableKastronService` 在请求热路径通过 `ArcSwap` 无锁读取当前活跃的 `RuntimeSnapshot`。`SnapshotPublisher` 由独立后台 actor 串行推进候选快照发布：按依赖拓扑顺序执行 `KastronModule::on_init`、运行提交前 `SnapshotProbe` 自检、将单调递增记录刷入 JSONL `AuditSink`、原子切换在线快照指针，并协调旧代排空。

在途请求与 `101` 升级连接均持有 `SnapshotLease`。旧代模块仅在租约归零后（或到达 `force_cancel_grace` 强取消宽限期中止慢流后；若仍有未释放响应体句柄则自动推迟 `on_shutdown` 直至彻底释放）按逆拓扑顺序停机。全局并发信号量与 `RevocationLedger` 吊销墓碑跨代共享，热切换既不会突破全局并发上限，也不会让已吊销的 API Key 在新快照中复活。详见[热发布与模块生命周期](guides/hot-reload.zh-CN.md)。

### 插件隔离双轨：WASM Component 与进程外 IPC 侧车

同进程 WebAssembly 沙箱无法消除推测执行侧信道与同地址空间共置风险，Kastron 按信任等级提供两套互补的插件隔离机制：

| 维度 | `kastron-plugin-wasm` | `kastron-plugin-ipc` |
| --- | --- | --- |
| 适用信任等级 | 组织内受控插件（`TenantTrustLevel::TrustedInProcess`）；对 `UntrustedMultiTenant` 显式硬拒并返回 `403`。 | 不可信多租户代码、第三方二进制或依赖原生 C/C++ 库的插件，通过独立 OS 进程隔离。 |
| 隔离与配额机制 | 基于 `wasmtime` 32 Component Model 与版本化 WIT 窄接口（`kastron:plugin@1.0.0`），每次调用新建独立 `Store`，配合 `ResourceLimiter` 六维预算与独立 OS 线程 `EpochTicker` 中断。 | 独立 OS 子进程 + 20 字节定长头 `KRIP` 二进制帧协议；首发平台使用 Windows 单实例随机 Named Pipe、保护型 SDDL DACL、Low Integrity 受限令牌（`S-1-16-4096`）与 Job Object 内存/进程树硬上限。 |
| 代码加载安全 | 仅接受原始 WASM Component 二进制字节在线验证与编译（`Component::new`），全仓零 `Component::deserialize*` 调用。 | 启动前沿路径链拒绝重解析点/软链接，以仅共享读（`FILE_SHARE_READ`）锁定可执行文件完成 SHA-256 校验直至子进程创建返回，阻断 TOCTOU 替换。 |
| 凭据透传边界 | 鉴权在宿主 `AuthGate` 内完成；仅向 WIT 转发安全白名单请求头与只读 `caller-subject` / `caller-scheme`。 | 宿主强制剥离 `authorization`、`x-api-key`、`cookie`、`x-kastron-*` 与逐跳头，仅传递脱敏只读的 `CallerSnapshot`。 |

详见 [WebAssembly Component 插件隔离](guides/plugins-wasm.zh-CN.md)与[进程外 IPC 侧车插件](guides/plugins-ipc.zh-CN.md)。

### mTLS 反向隧道集群（`kastron-cluster`）

`kastron-cluster` 面向子机无公网 IP、零入站端口的主子机部署拓扑。Worker 不开放任何监听端口，主动向 Master 建立控制面（`ALPN kastron-ctrl/1`，默认 `16` 流 / `4 MiB` 窗口）与业务面（`ALPN kastron-data/1`，默认 `64` 流 / `16 MiB` 窗口）两条独立 TLS 1.3 + Yamux 长连接。物理拆分两条 TCP 连接可避免大包或慢读业务流占满内核套接字缓冲时阻塞控制面心跳（实测数据见[性能基线](benchmarks.zh-CN.md)）。

双端锁定 TLS 1.3 并禁用 0-RTT 与会话恢复，强校角色匹配的 SPIFFE URI（`spiffe://kastron/...`）与环境标识，通过单调递增 `SessionEpoch` 原子配对控制与业务双通道。流量调度仅采信 Master 本端实测的在途请求数、EWMA 延迟与连续传输失败计数，Worker 自报负载仅作只读观测。调用 `ClusterRevocationHub` 吊销节点或证书指纹时，同步阻断新握手、使所有存活热发布代际中的 `DispatchLease` 立即失效，并调用双通道 `abort_immediately()` 中断在途慢流。

`KRCL` v1 二进制线协议仅承载节点配对、心跳续约、摘流协调与受限 HTTP/1.1 业务请求转发，不包含任何远程代码下发或宿主控制指令。

### 签名远程部署（`kastron-deploy`）

`kastron-deploy` 复用集群 HTTP 数据流投递远程 WASM Component 部署请求，同时将整个传输链路（包括 Master 节点）视为不可信搬运层。Worker 本地独立预置互不相交的 `artifact_publishers`（签署规范化 `ArtifactManifest`）与 `deployment_authorizers`（签署同时绑定 `artifact_sha256` 与 `manifest_sha256` 的 `DeploymentAuthorization`）双角色 Ed25519 公钥集合与阈值策略，带领域分离前缀与排他过期窗口校验。即使集群入口失陷，攻击者也无法在缺少双角色阈值签名的情况下伪造部署包。

清单与授权声明的内存、宿主分配、I/O 调用次数、超时、KV 路径段前缀和出站 HTTP `(scheme, host, port)` 白名单均由 Worker 本地的 `LocalCapabilityCeiling` 强制裁剪，越界清单直接拒收。每次激活在候选独立 `WasmRuntime` 上执行探活，不占用在线旧代并发许可；通过不可取消提交临界区写入崩溃可恢复的 `DeployJournalStore`（配两级制品保留策略自动淘汰最老历史回滚包），并以 `Arc<ActiveGeneration>` 租约原子切流，消除升级窗口期的 `502` 报错。详见[反向隧道集群与签名远程部署](guides/cluster-and-deploy.zh-CN.md)。
