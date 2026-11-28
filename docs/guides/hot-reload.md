English | [简体中文](hot-reload.zh-CN.md)

# Hot reload and module lifecycle

Enabling the `reload` feature on `kastron` unlocks lock-free `RuntimeSnapshot` swaps, topologically ordered `KastronModule` initialization and shutdown, bounded lease draining, and sequenced JSONL audit trails. Combine `reload` with `macros` to unlock `#[kastron::module]`, and combine `reload` with `auth` to unlock cross-snapshot API key revocation tombstones.

```toml
[dependencies]
kastron = { version = "0.1", features = ["reload", "macros", "auth"] }
```

## Immutable snapshot publishing

On the request path, `ReloadableKastronService` loads the active `Arc<RuntimeSnapshot>` from an `ArcSwap` without locks. All mutating lifecycle transitions (`bootstrap`, `publish`, `rollback_to_spec`, and `shutdown`) are serialized by `SnapshotPublisher` inside a dedicated background actor task:

1. Connection baseline validation: Verifies that `KastronConfig` parameters are valid and compatible with the server's shared connection baseline.
2. Topological module initialization: Resolves `KastronModule` dependencies, runs `on_init` hooks in dependency order, registers module routes, and freezes `ServiceContainer` so runtime readers see an immutable service map.
3. Router build and pre-commit probe: Compiles the candidate `KastronApp` router without panicking and runs the optional `SnapshotProbe` against the candidate before exposing it to live traffic.
4. Sequenced audit append: Appends a monotonically numbered `AuditEvent` (`AuditOperation::Publish` or `AuditOperation::Rollback`) through `AuditSequencer` to the configured `AuditSink`.
5. Atomic cutover and background drain: Swaps the active `ArcSwap` pointer to the new snapshot and spawns a drain workflow for the retired generation, returning a `PublishHandle` to the caller.

If route validation, any module's `on_init`, the pre-commit probe, or `AuditSink` persistence fails, or if the caller drops the `publish(...)` future mid-flight, the publisher actor rolls back already-initialized candidate modules in reverse topological order without advancing `SnapshotVersion` or disturbing live requests on the active generation.

Rollbacks via `publisher.rollback_to_spec(candidate)` never decrement version numbers. Instead, they validate and commit the target specification as the next monotonic `SnapshotVersion` (for example, `v1 -> v2 -> v3`) with `AuditOperation::Rollback` recorded in the audit log.

Across all snapshot generations, `SnapshotPublisher` shares a single `AdmissionController` (`max_concurrency` and `max_wait_queue`), TCP connection semaphore (`max_connections`), cumulative `RuntimeTelemetry`, and out-of-snapshot `RevocationLedger`. Publishing a new snapshot cannot double global concurrency above `max_concurrency` or revive revoked credentials.

## Modules, topological order, and `#[kastron::module]`

Modules implement `KastronModule` either manually or through `#[kastron::module]` (gated on `all(feature = "macros", feature = "reload")`). Each module can declare provided and required `ServiceKey` entries (by name via `ServiceKey::named("...")` or by type via `ServiceKey::of::<T>()`), register routes under an optional prefix, initialize services or background tasks in `on_init`, and release resources in `on_shutdown`.

`resolve_module_order` validates the module graph before running hooks:

- Missing providers, duplicate `ServiceKey` providers, duplicate module names, and dependency cycles fail immediately with `ModuleError` before mutating live state.
- `on_init` executes in forward topological order so every key listed in `requires` is already present in `ctx.services()`.
- `on_shutdown` executes in strict reverse topological order so downstream consumers stop before the upstream pools or stores they depend on.
- Background tasks spawned via `ctx.spawn_cancellable_task(name, |mut signal| ...)` are tracked by the snapshot's `TaskSupervisor`, signaled on retirement, and awaited before `on_shutdown` completes.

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

    // Trigger an atomic v2 cutover and wait for v1 leases and modules to drain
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

When you already hold a bound `tokio::net::TcpListener`, you can pass it directly to `KastronServer::new_reloadable(listener, publisher.service())` or the shorthand `serve_reloadable(listener, publisher.service()).await`. Keep `KastronServer` shutdown and `publisher.shutdown()` ordered: stop accepting sockets and drain HTTP connections on `KastronServer` first, then call `publisher.shutdown().await` (which is idempotent and cancellation-safe) to retire the active snapshot's modules.

## Drain budgets and in-flight lease behavior

Every request entering a `RuntimeSnapshot` acquires a `SnapshotLease` held inside `KastronResponseBody` (including streaming chunked responses and `101 Switching Protocols` upgraded connections). `ReloadConfig` (configurable in `kastron.toml` under `[reload]`) controls three retirement timers:

| Parameter | Default | Role during retirement |
| --- | --- | --- |
| `snapshot_drain_timeout` | `10s` | Time allowed for in-flight requests and streams on the retired snapshot to finish naturally (`DrainOutcome::Clean`). Once marked draining, the retired snapshot rejects late `probe_request` attempts so lease counts cannot bounce from `0` back to `1`. |
| `force_cancel_grace` | `200ms` | If leases remain after `snapshot_drain_timeout`, the runtime triggers force-cancellation: slow HTTP/1.1 chunked responses abort without writing a trailing `0\r\n\r\n` terminator so clients detect truncation, `101` upgraded sockets abort, and kernel write-backpressure stalls wake immediately (`DrainOutcome::TimedOutForced`). |
| `module_shutdown_timeout` | `5s` | Maximum duration granted to reverse-topological `KastronModule::on_shutdown` hooks and supervised background task exits after leases reach zero. |

If an external caller still holds an unconsumed response body handle past `force_cancel_grace`, the publisher reports `DrainOutcome::TimedOutUnconverged` with `module_shutdown_deferred = true` instead of running `on_shutdown` while handlers could still reference module resources. Shutdown runs automatically as soon as the last lingering lease drops.

## Sequenced JSONL audit log and anti-resurrection revocation

`JsonlFileAuditSink` persists newline-delimited JSON `AuditEvent` records with bounded line and event sizes (`DEFAULT_MAX_EVENT_BYTES`, `DEFAULT_MAX_RECOVERY_LINE_BYTES`).

On startup, `JsonlFileAuditSink::open_and_recover(path)` scans existing records and returns an `AuditRecoveryReport`:

- Clean files yield `report.is_clean() == true` and `report.last_valid_seq`, which you pass to `SnapshotPublisher::bootstrap_with_last_audit_seq` to continue monotonic sequence numbers without gaps or collisions.
- If a prior crash left a torn trailing line, the sink enters a quarantine state (`QuarantineState`) and records a sanitized `fnv1a64:` digest in `CorruptedLineInfo` without echoing raw payload bytes. Inspect the report, call `sink.truncate_corrupted_tail().await` to remove the torn tail, and resume appending.
- Offline verification tools can inspect logs via `JsonlFileAuditSink::recover_and_verify_path(path)` and `JsonlFileAuditSink::read_events_from_path(path, limit)`.

For credential revocation (`feature = "auth"`), Kastron provides two entrypoints depending on whether key stores can be swapped across snapshots:

- Single-snapshot services: `audited_revoke_api_key(revoker, sequencer, key_id, reason)` revokes the key in `ApiKeyRevoker` and appends an `AuditOperation::Revoke` event through `AuditSequencer`.
- Hot-reloadable services: `publisher.revoke_api_key(scheme, revoker, key_id, reason)` (which delegates to `audited_revoke_api_key_with_ledger`) writes an out-of-snapshot tombstone into the shared `RevocationLedger` and enqueues a `PendingAuditRecord` synchronously before the first `.await`:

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
            // Even on AuditAppendFailedAfterRevoke or RevokedInLedgerButStoreFailed,
            // the shared RevocationLedger tombstone is already active across all snapshots.
            tracing::warn!(error = %err, "revocation tombstone active; audit pending retry");
        }
    }
}
```

Because `AuthGate` checks `RevocationLedger` alongside the snapshot's `AuthVerifier`, a revoked key immediately returns `401 Unauthorized` on live traffic, remains rejected even if a subsequent `v3` publish or `v4` rollback supplies a fresh `InMemoryApiKeyStore`, and any transient `AuditSink` write failure is automatically compensated on the next audit flush with `compensates_event_id` linking back to the original pending record.

## Declarative `[reload]` configuration

When using `kastron-config`, configure drain budgets under `[reload]` and convert them with `file_cfg.to_reload_config()?`:

```toml
[reload]
enabled = true
snapshot_drain_timeout = "10s"
module_shutdown_timeout = "5s"
force_cancel_grace = "200ms"
```

## Related documentation

- [Architecture](../architecture.md): How `ReloadableKastronService`, `AuthGate`, and `KastronResponseBody` interact on the HTTP/1 request path.
- [WebAssembly Component Plugins](plugins-wasm.md) and [Out-of-Process IPC Sidecar Plugins](plugins-ipc.md): Generation-isolated plugin modules (`WasmPluginModule` and `IpcPluginModule`) built on `KastronModule`.
- [Configuration Reference](../config/configuration-reference.md): Full `[reload]` schema constraints.
