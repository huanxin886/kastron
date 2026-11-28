[English](sqlite-wal-storage.md) | 简体中文

# SQLite WAL 领域窄存储

`kastron-pilot-hx` 将单机 SQLite WAL 存储引擎、API Key + 防重放 TOTP 双因子鉴权、基于真实对端 IP 的原子限流以及 `RuntimeProfile` 容量预设封装在独立的 workspace 子 crate 中。这种拆分让核心 `kastron` crate 保持零数据库依赖，不引入 `rusqlite` 或内置 C SQLite 编译开销。

## 五个领域窄存储 Trait

`kastron-pilot-hx` 的业务路由层不接触通用 ORM 或裸 SQL 连接，所有持久化调用均通过以下 5 个对象安全（`Send + Sync + 'static`、统一返回 `PilotFuture<'a, T>`）的领域窄存储 Trait 完成：

| 领域 Trait | 核心方法 | 运行期保证 |
| --- | --- | --- |
| `AuthCredentialStore` | `lookup_api_key`、`is_endpoint_allowed`、`consume_totp_once`、`verify_and_consume_auth`、`touch_key_usage_debounced`、`revoke_api_key` | 在单一 SQLite `IMMEDIATE` 写事务中原子执行 IP 封禁检查、密钥核验、端点白名单检查、TOTP 防重放消费与失败计数；`last_used_at` 默认按 `30s` 防抖更新，避免鉴权热路径每次写库。 |
| `EndpointCatalogStore` | `sync_endpoints`、`list_public_endpoints`、`get_endpoint_detail` | `sync_endpoints` 仅在启动或管理同步时写入；公开目录查询走 `PRAGMA query_only=ON` 只读连接池，热路径零数据库写入。 |
| `RateLimitStore` | `check_and_consume(scope_key, limit, window_secs)` | 在显式事务内执行单条 `INSERT ... ON CONFLICT DO UPDATE ... RETURNING count`（封顶 `limit + 1`），仅在事务 `commit()` 成功后返回放行结果。 |
| `SessionStore` | `create_session`、`validate_and_touch_session`、`revoke_session`、`record_login_failure`、`is_ip_banned` | 使用 OS CSPRNG（`getrandom` 32 字节）生成随机令牌，落盘仅存 SHA-256 哈希（`hash_session_token`），并维护对端 IP 失败封禁状态。 |
| `MetricsStore` | `record_hit`、`flush_now`、`get_metrics` | `record_hit` 仅做纯内存原子累加，不触发同步写库；后台刷盘器按唯一 `batch_id` 写入 `metrics_committed_batches` 实现幂等批刷。 |

## 单写者有界队列与背压控制

SQLite WAL 模式支持多读一写，但如果让任意 Tokio 工作线程直接在底层争抢 SQLite 的 C 级 `busy_timeout`，慢写操作会阻塞异步工作线程并引发尾部延迟雪崩。`SqliteWalStorage` 在内部将读路径与写路径物理隔离：

1. 单写者文件独占互斥：`SqliteWalStorage::open(WalStorageConfig)` 内置 SQLite `>= 3.49.2`，拒绝 `":memory:"` 内存路径（独立只读池必须共享同一个磁盘数据库文件），并通过进程内规范路径登记表与 OS 独占锁文件（Windows `share_mode(0)`）阻止同一数据库路径被重复可写打开，冲突时立即返回 `PilotError::Conflict`。
2. 独立只读连接池：按 `read_pool_size`（默认 `4`，范围 `1..=64`）创建专用只读连接，强制开启 `SQLITE_OPEN_READ_ONLY` 与 `PRAGMA query_only=ON`。优雅停机时先排空已借出连接再关闭句柄。
3. 有界写队列：所有写事务统一进入深度为 `max_write_queue`（默认 `128`，范围 `1..=4096`）的有界队列，由单一专用写线程串行执行。队列满载时直接快速拒绝，不会无限堆积内存。
4. 贯通事务边界的写等待预算：每笔入队写任务均按 `write_wait_budget`（默认 `150ms`，范围 `1ms..=30s`）计算单调时钟截止时间。写线程执行前先将剩余时间设为 `conn.busy_timeout(remaining)`，并在事务 `commit()` 前二次核查取消状态与截止时间；一旦超时必定回滚，不会发生迟到提交。队列满载与写等待超预算均对外映射为 `503 Service Unavailable` 并携带 `Retry-After` 响应头。
5. WAL 在线回收与幂等指标批刷：除 `PRAGMA wal_autocheckpoint`（`wal_autocheckpoint_pages`，默认 `1000` 页）外，后台任务还会对照 `max_wal_bytes_soft`（默认 `16 MiB`）巡检 `-wal` 文件体积。超过软阈值时先执行在线 `PASSIVE` checkpoint，若仍残留未回填帧或体积未降则执行受预算约束的 `TRUNCATE` 物理回收。停机收尾阶段会将剩余内存指标全量落盘（中途取消 `flush_now()` 既不丢批次也不重复计数），最后执行一次 `TRUNCATE` 将 `-wal` 归零。

部署时请将数据库文件放在本地 SSD 卷上，不要挂载在 NFS 或 SMB 等网络文件系统上，以免共享内存（`-shm`）文件锁语义不完整导致 WAL 损坏。

## 双因子 API Key、原子防重放 TOTP 与登录失败 IP 封禁

`HxApiKeyTotpVerifier` 基于 `AuthCredentialStore` 实现了 `kastron::AuthVerifier`，其提取规则与校验窗口由 `HxAuthPolicy` 控制：

- `api_key_header`（默认 `"x-api-key"`）与 `allow_bearer_fallback`（默认 `true`）：优先从自定义头提取 API Key，仅在开启 `allow_bearer_fallback` 时允许回退读取 `Authorization: Bearer <token>`。
- `totp_header`（默认 `"x-totp-token"`）、`require_totp` 与 `totp_window_steps`（默认 `1`，范围 `0..=2`，采用 30 秒步长、8 位数字的 RFC 6238 SHA-256 算法）。
- 代码与配置文件默认值差异：Rust 侧 `HxAuthPolicy::default()` 默认 `require_totp = true`，而 `kastron_config::AuthConfig::default()` 默认 `require_totp = false`（便于默认配置模板在不预置 TOTP 密钥时直接启动）。调用 `KastronFileConfig::to_hx_auth_policy()` 会原样透传 `[auth]` 中的全部 5 个字段。

当受保护路由收到请求时，`AuthCredentialStore::verify_and_consume_auth` 会在单个 `IMMEDIATE` 写事务内按固定顺序完成 5 步校验：

1. 对端 IP 封禁检查：严格以 `KastronServer` 从底层套接字提取的 `ClientPeerAddr` 为准（忽略客户端伪造的 `X-Forwarded-For` 或 `X-Real-IP`），命中封禁期直接拒绝。
2. API Key 状态与摘要核验：依次检查密钥是否存在、是否已吊销或禁用、是否已过期，并以恒定时间比对 SHA-256 密钥哈希。
3. 先验端点白名单再消费 TOTP：在触碰 TOTP 防重放表之前先检查当前密钥是否获准访问目标路径；越权请求直接返回 `403 Forbidden`，不会白白消耗调用方当前 30 秒窗口内的有效 TOTP 动态码。
4. 原子 TOTP 防重放落盘：在 `±totp_window_steps` 窗口内匹配步长并将 `(key_id, time_step, token_hash)` 原子写入已消费记录表。同一动态码即使遭遇高并发同时重放，也严格只有首个事务提交成功，其余并发请求全部返回 `401 Unauthorized`。
5. 失败计数封禁与存储过载区分：凭据错误会在滑动窗口内累加该对端 IP 的失败次数（默认 `login_failure_window = 15m` 内连续失败 `5` 次封禁 `15m`）。若遇到单写者队列满载或等待超时，校验器返回 `AuthError::ServiceUnavailable`（对外映射 `503 Service Unavailable` + `Retry-After`，错误码 `auth_service_unavailable`），不会误记为密码错误，也不会消耗有效 TOTP。

## 通用 `RuntimeProfile` 容量预设

`RuntimeProfile`（保留向后兼容类型别名 `Profile2C2G`）将 Tokio 工作线程数、连接与并发上限、请求体上限、排空宽限期、单进程峰值 RSS 目标及四项 HTTP 阶段超时收敛为一个强校验配置结构体：

| 预设构造函数 | `[server].preset` | 工作线程 | 最大连接数 | 并发 / 排队上限 | 请求体上限 | 峰值 RSS 目标 | Handler / 流空闲超时 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `RuntimeProfile::preset_2c2g()`（同 `frozen()`） | `"2c2g"` | `2` | `256` | `64` / `128` | `256 KiB` | `128 MiB` | `15s` / `30s` |
| `RuntimeProfile::preset_4c8g()` | `"4c8g"` | `4` | `1024` | `256` / `512` | `2 MiB` | `512 MiB` | `30s` / `60s` |
| `RuntimeProfile::preset_8c16g()` | `"8c16g"` | `8` | `4096` | `512` / `1024` | `2 MiB` | `2 GiB` | `60s` / `120s` |
| `RuntimeProfile::custom()` | `"custom"` | `4` | `4096` | `1024` / `1024` | `1 MiB` | `512 MiB` | `30s` / `60s` |

`RuntimeProfile::preset_8c16g()` 将并发上限 `512` 与默认单请求体上限 `2 MiB` 配对，使极端满载下的请求体缓冲总和不超过 `1 GiB`，为 `2 GiB` 峰值 RSS 目标留出余量。所有预设均可通过链式方法按需覆盖（例如通过 `with_max_body_bytes` 调高至 `HARD_MAX_BODY_BYTES = 128 MiB`，或通过 `with_max_wait_queue(0)` 启用零排队快速拒绝），随后调用 `profile.validate()` 与 `profile.to_kastron_config()`。

## 配置文件与代码接入示例

在 `kastron.toml` 中启用 `[server]`、`[auth]` 与 `[storage.sqlite_wal]`：

```toml
[server]
preset = "2c2g"
bind_addr = "127.0.0.1:8080"

[auth]
enabled = true
api_key_header = "x-api-key"
allow_bearer_fallback = false
totp_header = "x-totp-token"
require_totp = true
totp_window_steps = 1

[storage.sqlite_wal]
enabled = true
db_path = "data/kastron.db"
read_pool_size = 4
busy_timeout = "250ms"
write_wait_budget = "150ms"
max_write_queue = 128
max_wal_bytes_soft = "16MiB"
totp_window_steps = 1
```

当 `auth.enabled`、`auth.require_totp` 与 `storage.sqlite_wal.enabled` 同时为 `true` 时，`KastronFileConfig::validate()` 强制校验 `auth.totp_window_steps == storage.sqlite_wal.totp_window_steps`。

在 Rust 中加载配置、写入初始双因子 API Key、挂载 `HxApiKeyTotpVerifier` 并在退出时优雅关闭存储：

```rust
use std::sync::Arc;
use kastron::{AccessPolicy, ApiOk, KastronApp, KastronResult, KastronServer, RouteSpec, VerifiedCaller};
use kastron_config::ConfigLoader;
use kastron_pilot_hx::{
    ApiKeySeed, DEFAULT_HX_AUTH_SCHEME, HxApiKeyTotpVerifier, HxErrorRenderer, SqliteWalStorage,
};

async fn protected_ping(caller: VerifiedCaller) -> KastronResult<ApiOk<String>> {
    Ok(ApiOk::new(format!("authenticated as {}", caller.subject())))
}

pub async fn run_with_sqlite_wal(config_path: &str) -> Result<(), Box<dyn std::error::Error>> {
    let file_cfg = ConfigLoader::new().load_file_with_process_env(config_path)?;
    let bind_addr = file_cfg.server.parsed_bind_addr()?;
    let kastron_cfg = file_cfg.to_kastron_config()?;

    let wal_cfg = file_cfg
        .to_wal_storage_config()?
        .ok_or("storage.sqlite_wal.enabled must be true")?;
    let auth_policy = file_cfg
        .to_hx_auth_policy()?
        .ok_or("auth.enabled must be true")?;

    let storage = Arc::new(SqliteWalStorage::open(wal_cfg)?);

    // 预置一把绑定 32 字节 TOTP 密钥与端点白名单的 API Key
    let seed = ApiKeySeed::from_secret("ops-key-1", "replace-with-strong-random-secret")
        .with_subject("ops-admin")
        .with_totp_secret(b"0123456789abcdef0123456789abcdef".to_vec())
        .with_require_totp(true)
        .with_allowed_endpoints(["/api/v1/ping"]);
    storage.upsert_api_key(seed).await?;

    let verifier = HxApiKeyTotpVerifier::new(Arc::clone(&storage), auth_policy)
        .with_enforce_endpoint_whitelist(true);

    let app = KastronApp::builder()
        .max_body_bytes(kastron_cfg.max_body_bytes)
        .header_read_timeout(kastron_cfg.header_read_timeout)
        .body_read_timeout(kastron_cfg.body_read_timeout)
        .handler_header_timeout(kastron_cfg.handler_header_timeout)
        .stream_idle_timeout(kastron_cfg.stream_idle_timeout)
        .max_concurrency(kastron_cfg.max_concurrency)
        .max_connections(kastron_cfg.max_connections)
        .max_wait_queue(kastron_cfg.max_wait_queue)
        .error_renderer(HxErrorRenderer::new())
        .auth_verifier(DEFAULT_HX_AUTH_SCHEME, verifier)
        .route(
            RouteSpec::post(
                "ping",
                "/api/v1/ping",
                AccessPolicy::protected(DEFAULT_HX_AUTH_SCHEME),
            ),
            protected_ping,
        )
        .build()?;

    let server = KastronServer::bind(bind_addr, app).await?;
    server.run().await?;

    // 刷盘剩余内存指标批次、排空只读池并执行 TRUNCATE 归零 WAL
    let _shutdown_report = storage.shutdown().await?;
    Ok(())
}
```

## 相关文档

- [性能基线](../benchmarks.zh-CN.md)：`RealClock` 与 `VirtualClockWriteStress` 双模式持续压测下的吞吐、尾延迟、RSS 与 WAL 在线回收实测数据。
- [热发布与模块生命周期](hot-reload.zh-CN.md)：通过 `PilotRuntimeModule` 在多代快照间安全共享 `SqliteWalStorage`，避免热切换误关活跃连接。
- [配置参考手册](../config/configuration-reference.zh-CN.md)：`[server]`、`[auth]` 与 `[storage.sqlite_wal]` 完整字段参考。
