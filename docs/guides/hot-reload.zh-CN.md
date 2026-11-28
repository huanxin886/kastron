[English](hot-reload.md) | 简体中文

# 热发布与模块生命周期

在核心 `kastron` crate 上启用 `reload` 特性后，可使用无锁 `RuntimeSnapshot` 原子热切换、按拓扑依赖排序的 `KastronModule` 初始化与停机、在途请求租约排空以及严格递增的 JSONL 审计日志。同时启用 `macros` 可解锁 `#[kastron::module]` 过程宏，同时启用 `auth` 可解锁跨快照防复活的 API Key 吊销墓碑。

```toml
[dependencies]
kastron = { version = "0.1", features = ["reload", "macros", "auth"] }
```

## 不可变快照发布机制

在请求热路径上，`ReloadableKastronService` 通过 `ArcSwap` 无锁读取当前活跃的 `Arc<RuntimeSnapshot>`，不会引入读写互斥锁竞争。所有状态变更操作（`bootstrap`、`publish`、`rollback_to_spec` 与 `shutdown`）均由 `SnapshotPublisher` 内部的独立后台事务协程串行执行：

1. 连接基线校验：检查候选 `KastronConfig` 参数合法性及与共享连接基线的兼容性。
2. 模块拓扑初始化：解析 `KastronModule` 依赖图，按正向拓扑序执行 `on_init` 钩子、挂载模块路由，并调用 `ServiceContainer::freeze()` 将服务容器冻结为只读视图。
3. 路由构建与预提交探活：无 `panic!` 编译候选 `KastronApp` 路由表，并在切流前对候选快照执行可选的 `SnapshotProbe` 预检。
4. 审计序列落盘：通过共享 `AuditSequencer` 向 `AuditSink` 追加单调递增序号的 `AuditEvent`（`AuditOperation::Publish` 或 `AuditOperation::Rollback`）。
5. 原子切流与后台排空：原子替换 `ArcSwap` 活跃指针，异步启动旧快照租约排空流程，并向调用方返回 `PublishHandle`。

只要路由冲突检查、任一模块的 `on_init`、预提交 `SnapshotProbe` 或 `AuditSink` 写盘任一环节失败，或者调用方中途取消（drop）了 `publish(...)` Future，后台事务协程都会按逆拓扑序清理已初始化的候选模块。在此期间，在线旧快照的真实 TCP 流量不受影响，且不会消耗 `SnapshotVersion` 版本号。

调用 `publisher.rollback_to_spec(candidate)` 回滚时不会倒退版本号，而是将回切目标规格作为版本号严格 `+1` 的新提交（例如 `v1 -> v2 -> v3`）走完校验、审计、切换与排空，并在审计日志中记录 `AuditOperation::Rollback`。

所有快照代际共享同一个全局 `AdmissionController`（`max_concurrency` 与 `max_wait_queue`）、TCP 连接信号量（`max_connections`）、累计统计 `RuntimeTelemetry` 以及版本外 `RevocationLedger` 墓碑账本。热切换不会导致跨代总并发突破上限，也不会让已吊销的密钥复活。

## 模块依赖拓扑排序与 `#[kastron::module]`

模块既可以手写实现 `KastronModule`，也可以通过 `#[kastron::module]` 过程宏声明（受 `all(feature = "macros", feature = "reload")` 双特性门控保护）。每个模块可声明 `provides` 与 `requires` 服务键（支持按名称 `ServiceKey::named("...")` 或按类型 `ServiceKey::of::<T>()`）、可选路由前缀 `prefix`、路由列表 `routes` 以及异步 `on_init` / `on_shutdown` 钩子。

`resolve_module_order` 会在执行生命周期钩子前完成依赖图静态校验：

- 缺失依赖、重复提供同一 `ServiceKey`、模块重名或存在依赖环时，直接返回 `ModuleError` 拒绝启动或发布。
- `on_init` 严格按正向拓扑序执行，保证 `requires` 中声明的上游服务在当前模块初始化时已就绪。
- `on_shutdown` 严格按逆拓扑序执行，保证上层业务模块先停止消费，底层连接池或存储最后关闭。
- 通过 `ctx.spawn_cancellable_task(name, |mut signal| ...)` 派生的后台任务由该快照的 `TaskSupervisor` 统一托管，在快照退役时自动触发取消信号并等待退出。

```rust
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use kastron::{
    AccessPolicy, ApiOk, JsonlFileAuditSink, KastronApp, KastronError, KastronResult, KastronServer,
    ModuleContext, ReloadConfig, SnapshotCandidate, SnapshotPublisher, State,
};

#[derive(Clone)]
struct BannerConfig {
    release: &'static str,
}

#[kastron::module(
    name = "banner-config",
    provides = [BannerConfig],
    on_init = init_banner,
    on_shutdown = shutdown_banner,
)]
struct BannerModule {
    release: &'static str,
}

async fn init_banner(module: &BannerModule, ctx: &ModuleContext) -> KastronResult<()> {
    ctx.services()
        .register_type(Arc::new(BannerConfig {
            release: module.release,
        }))
        .map_err(|e| KastronError::internal(e.to_string()))?;

    ctx.spawn_cancellable_task("banner-housekeeper", |mut sig| async move {
        sig.cancelled().await;
    })
    .map_err(|e| KastronError::internal(e.to_string()))?;

    Ok(())
}

async fn shutdown_banner(_module: &BannerModule, _ctx: &ModuleContext) -> KastronResult<()> {
    Ok(())
}

#[kastron::get("/version", access = public)]
async fn get_version(State(release): State<&'static str>) -> ApiOk<&'static str> {
    ApiOk::new(release)
}

fn candidate_for(release: &'static str, reason: &'static str) -> SnapshotCandidate {
    let builder = KastronApp::builder()
        .with_state(release)
        .register(get_version);

    SnapshotCandidate::new(builder)
        .with_module(BannerModule { release })
        .with_reason(reason)
}

pub async fn serve_with_hot_reload(addr: SocketAddr) -> Result<(), Box<dyn std::error::Error>> {
    let (sink, recovery) = JsonlFileAuditSink::open_and_recover("data/audit.jsonl").await?;
    let last_seq = recovery.last_valid_seq.unwrap_or(0);

    let reload_cfg = ReloadConfig::new()
        .with_drain_timeout(Duration::from_secs(10))
        .with_module_shutdown_timeout(Duration::from_secs(5))
        .with_force_cancel_grace(Duration::from_millis(200));

    let publisher = Arc::new(
        SnapshotPublisher::bootstrap_with_last_audit_seq(
            candidate_for("v1", "initial bootstrap"),
            Arc::new(sink),
            last_seq,
            reload_cfg,
        )
        .await?,
    );

    let server = KastronServer::bind_reloadable(addr, publisher.service()).await?;

    // 触发原子发布 v2，并异步等待旧快照 v1 完成在途排空与逆序停机
    let pub_clone = Arc::clone(&publisher);
    tokio::spawn(async move {
        if let Ok(handle) = pub_clone.publish(candidate_for("v2", "rollout v2")).await {
            let _drain_report = handle.wait_drain().await;
        }
    });

    server.run().await?;
    let _final_drain = publisher.shutdown().await;
    Ok(())
}
```

若调用方已自行绑定 `tokio::net::TcpListener`，也可直接使用 `KastronServer::new_reloadable(listener, publisher.service())` 或简写入口 `serve_reloadable(listener, publisher.service()).await`。停机时请保持职责边界清晰：先完成 `KastronServer` 的优雅停机以关闭监听并排空底层连接，再调用幂等且取消安全的 `publisher.shutdown().await` 清理当前活跃快照的模块与受管任务。

## 排空预算与在途租约行为

每个进入 `RuntimeSnapshot` 的请求都会持有一份绑定在 `KastronResponseBody` 上的 `SnapshotLease`（同时覆盖流式 chunked 响应与 `101 Switching Protocols` 协议升级底层连接）。`ReloadConfig`（对应 `kastron.toml` 中的 `[reload]` 配置节）控制三个阶段的时限：

| 配置项 | 默认值 | 退役排空阶段行为 |
| --- | --- | --- |
| `snapshot_drain_timeout` | `10s` | 切流后等待旧快照在途请求与流自然结束（`DrainOutcome::Clean`）的最大时间。一旦进入排空态，旧快照立即拒绝 `probe_request`，防止租约归零后发生 `0 -> 1` 复活。 |
| `force_cancel_grace` | `200ms` | 超过 `snapshot_drain_timeout` 仍有存活租约时触发强制取消：慢速 HTTP/1.1 chunked 响应直接截断底层流而不发送 `0\r\n\r\n` 终帧（让客户端明确识别截断）、中止 `101` 升级连接、唤醒内核写缓冲背压阻塞（`DrainOutcome::TimedOutForced`）。 |
| `module_shutdown_timeout` | `5s` | 租约全部归零后，按逆拓扑序执行 `KastronModule::on_shutdown` 与回收 `TaskSupervisor` 后台任务的最大超时。 |

如果在 `force_cancel_grace` 结束后，仍有进程内调用方持着未消费完的响应体句柄，发布器会在 `DrainReport` 中报告 `DrainOutcome::TimedOutUnconverged` 并置 `module_shutdown_deferred = true`，推迟调用 `on_shutdown` 以确保在途处理器不会访问已销毁的模块资源；一旦最后一个残留租约释放，模块清理会自动补齐执行。

## JSONL 审计恢复与跨代防复活吊销

`JsonlFileAuditSink` 以按行分隔的 JSON 格式持久化 `AuditEvent`，并强制校验单行与单事件字节上限（`DEFAULT_MAX_EVENT_BYTES`、`DEFAULT_MAX_RECOVERY_LINE_BYTES`）。

启动时调用 `JsonlFileAuditSink::open_and_recover(path)` 会返回有界扫描生成的 `AuditRecoveryReport`：

- 日志完好时 `report.is_clean() == true`，将其中的 `report.last_valid_seq` 传入 `SnapshotPublisher::bootstrap_with_last_audit_seq` 即可无缝续写严格单调递增的审计序号。
- 若前次异常断电留下了半写尾行，Sink 会进入隔离态（`QuarantineState`），并在 `CorruptedLineInfo` 中记录脱敏的 `fnv1a64:` 摘要（不回显原始残缺明文）。核查确认后调用 `sink.truncate_corrupted_tail().await` 截除损坏尾行即可恢复追加写入。
- 离线校验与巡检可调用 `JsonlFileAuditSink::recover_and_verify_path(path)` 与 `JsonlFileAuditSink::read_events_from_path(path, limit)`。

针对 API Key 紧急吊销（`feature = "auth"`），Kastron 按是否涉及多快照存储切换提供两个入口：

- 单快照固定存储服务：调用 `audited_revoke_api_key(revoker, sequencer, key_id, reason)` 撤销存储中的密钥并经 `AuditSequencer` 落盘审计。
- 支持热发布的服务：优先调用 `publisher.revoke_api_key(scheme, revoker, key_id, reason)`（内部调用 `audited_revoke_api_key_with_ledger`）。该函数会在首个 `.await` 之前原子同步写入跨快照共享的 `RevocationLedger` 墓碑并入队 `PendingAuditRecord`：

```rust
use kastron::{InMemoryApiKeyStore, SnapshotPublisher};

async fn emergency_revoke(
    publisher: &SnapshotPublisher,
    store: &InMemoryApiKeyStore,
    key_id: &str,
) {
    match publisher
        .revoke_api_key("api_key", store, key_id, Some("compromised key".to_owned()))
        .await
    {
        Ok((_was_present, seq)) => {
            tracing::info!(audit_seq = seq, "key revoked and persisted");
        }
        Err(err) => {
            // 即使返回 AuditAppendFailedAfterRevoke 或 RevokedInLedgerButStoreFailed，
            // 共享 RevocationLedger 墓碑已在全部快照上同步生效，待补审计记录也会在后续自动冲刷。
            tracing::warn!(error = %err, "revocation tombstone active; audit pending retry");
        }
    }
}
```

由于 `AuthGate` 会同时核查共享 `RevocationLedger` 与当前快照的 `AuthVerifier`，被吊销密钥会立即对在线请求返回 `401 Unauthorized`；即便后续发布 `v3` 或回切 `v4` 时挂载了全新的 `InMemoryApiKeyStore`，墓碑依然拦截该密钥。若吊销当下遭遇磁盘故障导致审计追加失败，待补队列会在后续发布或 `flush_pending_audits()` 时自动附带 `compensates_event_id` 补齐审计链。

## 声明式 `[reload]` 配置接入

使用 `kastron-config` 时，可在 `kastron.toml` 中配置排空预算并通过 `file_cfg.to_reload_config()?` 转换：

```toml
[reload]
enabled = true
snapshot_drain_timeout = "10s"
module_shutdown_timeout = "5s"
force_cancel_grace = "200ms"
```

## 相关文档

- [架构设计](../architecture.zh-CN.md)：`ReloadableKastronService`、`AuthGate` 与 `KastronResponseBody` 在 HTTP/1 请求管线中的协作关系。
- [WebAssembly Component 插件隔离](plugins-wasm.zh-CN.md) 与 [进程外 IPC 侧车插件](plugins-ipc.zh-CN.md)：基于 `KastronModule` 实现代际隔离的 `WasmPluginModule` 与 `IpcPluginModule`。
- [配置参考手册](../config/configuration-reference.zh-CN.md)：`[reload]` 配置节字段约束。
