English | [简体中文](sqlite-wal-storage.zh-CN.md)

# SQLite WAL narrow storage

`kastron-pilot-hx` packages a single-node SQLite WAL persistence layer, API key plus replay-protected TOTP authentication, peer-IP rate limiting, and calibrated `RuntimeProfile` presets into a standalone workspace crate. Keeping database dependencies inside `kastron-pilot-hx` leaves the core `kastron` crate free of `rusqlite` and bundled C SQLite builds when a service uses external databases or runs statelessly.

## Narrow domain storage traits

Route handlers in `kastron-pilot-hx` do not accept raw SQL connections or generic ORM repositories. Persistence is exposed exclusively through five object-safe (`Send + Sync + 'static`) traits returning `PilotFuture<'a, T>`:

| Trait | Core methods | Operational guarantee |
| --- | --- | --- |
| `AuthCredentialStore` | `lookup_api_key`, `is_endpoint_allowed`, `consume_totp_once`, `verify_and_consume_auth`, `touch_key_usage_debounced`, `revoke_api_key` | Runs full credential, endpoint-allowlist, TOTP replay, and IP-ban updates inside one atomic SQLite `IMMEDIATE` transaction; debounces `last_used_at` updates (`30s` default) to keep read-heavy auth off the write lock. |
| `EndpointCatalogStore` | `sync_endpoints`, `list_public_endpoints`, `get_endpoint_detail` | `sync_endpoints` runs at startup or admin sync time; public catalog reads execute on `PRAGMA query_only=ON` connections with zero database writes. |
| `RateLimitStore` | `check_and_consume(scope_key, limit, window_secs)` | Executes a single transactional `INSERT ... ON CONFLICT DO UPDATE ... RETURNING count` capped at `limit + 1` and returns the decision only after `commit()` succeeds. |
| `SessionStore` | `create_session`, `validate_and_touch_session`, `revoke_session`, `record_login_failure`, `is_ip_banned` | Generates 32-byte OS CSPRNG tokens (`getrandom`), persists only SHA-256 token digests (`hash_session_token`), and tracks per-IP failure bans. |
| `MetricsStore` | `record_hit`, `flush_now`, `get_metrics` | `record_hit` increments lock-free in-memory counters without touching SQLite; a background flusher commits deduplicated batches by `batch_id` into `metrics_committed_batches`. |

## Single-writer architecture, bounded queue, and backpressure

SQLite in WAL mode allows concurrent readers alongside at most one active writer. Letting arbitrary Tokio worker threads contend directly on SQLite's C-level `busy_timeout` blocks async runtime threads and turns write spikes into tail-latency cascades. `SqliteWalStorage` isolates reads and writes into separate execution paths:

1. Exclusive file ownership: `SqliteWalStorage::open(WalStorageConfig)` bundles SQLite `>= 3.49.2`, rejects `":memory:"` paths (because read-pool connections must share an on-disk WAL file), and acquires both an in-process canonical-path entry and an OS-level exclusive lock file (`share_mode(0)` on Windows). Opening the same database path twice for writing fails immediately with `PilotError::Conflict`.
2. Read-only connection pool: `read_pool_size` connections (default `4`, range `1..=64`) are opened with `SQLITE_OPEN_READ_ONLY` and `PRAGMA query_only=ON`. On graceful shutdown, the pool drains borrowed connections before closing handles.
3. Bounded single-writer queue: Write operations enter a bounded channel (`max_write_queue`, default `128`, range `1..=4096`) serviced by one dedicated OS writer thread. When the queue is full, callers fail immediately rather than allocating unbounded memory.
4. End-to-end write wait budget: Every queued write carries a monotonic deadline computed from `write_wait_budget` (default `150ms`, range `1ms..=30s`). Before running a statement, the writer sets `conn.busy_timeout(remaining)` to the remaining budget, and re-checks cancellation and deadline expiry right before `commit()`. Timed-out writes always roll back and never commit late. Both queue saturation and write-budget expiry map to `503 Service Unavailable` with a `Retry-After` header.
5. Online WAL reclamation and idempotent metrics flushing: Alongside `PRAGMA wal_autocheckpoint` (`wal_autocheckpoint_pages`, default `1000` pages), the background task inspects `-wal` file size against `max_wal_bytes_soft` (default `16 MiB`). Crossing the soft threshold triggers an online `PASSIVE` checkpoint followed by a budgeted `TRUNCATE` checkpoint if uncheckpointed frames remain or the file still exceeds the threshold. Graceful shutdown flushes remaining in-memory metric hits (cancelling `flush_now()` futures neither drops nor double-counts batches) and runs a final `TRUNCATE` checkpoint.

Store SQLite files on local SSD volumes. Network filesystems such as NFS or SMB do not provide reliable shared-memory (`-shm`) locking semantics for WAL mode.

## Two-factor API key, atomic TOTP, and peer-IP bans

`HxApiKeyTotpVerifier` implements `kastron::AuthVerifier` on top of `AuthCredentialStore`. Configure header extraction and TOTP enforcement with `HxAuthPolicy`:

- `api_key_header` (default `"x-api-key"`) and `allow_bearer_fallback` (default `true`): extracts the API key from the configured header, falling back to `Authorization: Bearer <token>` only when `allow_bearer_fallback` is `true`.
- `totp_header` (default `"x-totp-token"`), `require_totp`, and `totp_window_steps` (default `1`, range `0..=2` steps of 30 seconds, 8-digit RFC 6238 SHA-256 codes).
- Default difference between Rust and TOML: `HxAuthPolicy::default()` sets `require_totp = true` for code-first setups, whereas `kastron_config::AuthConfig::default()` sets `require_totp = false` so the base `kastron.toml` template works out of the box without TOTP secrets. Calling `KastronFileConfig::to_hx_auth_policy()` forwards all five configured `[auth]` fields verbatim.

When a request hits a protected route, `AuthCredentialStore::verify_and_consume_auth` executes five steps inside a single `IMMEDIATE` write transaction:

1. Peer-IP ban check: Rejects requests from client IPs currently banned in `login_failures`, keyed strictly by the socket-derived `ClientPeerAddr` injected by `KastronServer` (ignoring forged `X-Forwarded-For` or `X-Real-IP` headers).
2. Key verification: Validates key existence, revocation flag, disabled state, expiration timestamp, and constant-time SHA-256 secret digest.
3. Endpoint allowlist before TOTP consumption: Checks whether the key is authorized for the target route path before touching TOTP state. Unauthorized route access returns `403 Forbidden` without burning the caller's current 30-second TOTP code.
4. Atomic TOTP replay consumption: Computes candidate 8-digit SHA-256 TOTP steps across `±totp_window_steps` and inserts `(key_id, time_step, token_hash)` into the replay table. Under concurrent replay of the same code, exactly one request commits and every concurrent duplicate receives `401 Unauthorized`.
5. Failure accounting and overload separation: Invalid credentials increment the peer IP's sliding-window failure counter (`login_failure_window = 15m`, `login_failure_ban_threshold = 5`, `login_failure_ban_duration = 15m` by default). If the storage write queue is full or `write_wait_budget` expires, the verifier returns `AuthError::ServiceUnavailable` (`503 Service Unavailable` with `Retry-After`, code `auth_service_unavailable`) without recording a false authentication failure or consuming TOTP tokens.

## `RuntimeProfile` capacity presets

`RuntimeProfile` (aliased as `Profile2C2G` for backward compatibility) bundles Tokio thread count, connection and concurrency limits, request body cap, drain grace period, advisory peak RSS target, and the four HTTP phase timeouts into one validated struct:

| Preset constructor | `[server].preset` | Workers | Connections | Concurrency / Queue | Max body | Peak RSS target | Handler / Stream idle |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `RuntimeProfile::preset_2c2g()` (`frozen()`) | `"2c2g"` | `2` | `256` | `64` / `128` | `256 KiB` | `128 MiB` | `15s` / `30s` |
| `RuntimeProfile::preset_4c8g()` | `"4c8g"` | `4` | `1024` | `256` / `512` | `2 MiB` | `512 MiB` | `30s` / `60s` |
| `RuntimeProfile::preset_8c16g()` | `"8c16g"` | `8` | `4096` | `512` / `1024` | `2 MiB` | `2 GiB` | `60s` / `120s` |
| `RuntimeProfile::custom()` | `"custom"` | `4` | `4096` | `1024` / `1024` | `1 MiB` | `512 MiB` | `30s` / `60s` |

`RuntimeProfile::preset_8c16g()` pairs `512` concurrent requests with a `2 MiB` default body cap so worst-case concurrent request buffering stays within `1 GiB`, leaving headroom below the `2 GiB` RSS target. Any field can be customized via builder methods (`with_max_body_bytes` up to `HARD_MAX_BODY_BYTES = 128 MiB`, `with_max_wait_queue(0)` for immediate fail-fast rejection) before calling `profile.validate()` and `profile.to_kastron_config()`.

## Wiring from `kastron.toml` and Rust

Configure `[server]`, `[auth]`, and `[storage.sqlite_wal]` in `kastron.toml`:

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

Note that `KastronFileConfig::validate()` enforces `auth.totp_window_steps == storage.sqlite_wal.totp_window_steps` whenever `auth.enabled`, `auth.require_totp`, and `storage.sqlite_wal.enabled` are all `true`.

Load the configuration, seed an API key, mount `HxApiKeyTotpVerifier`, and shut down the storage cleanly on exit:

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

    // Seed a key bound to a 32-byte TOTP secret and an explicit endpoint allowlist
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

    // Flush remaining in-memory metric batches, drain read pool, and TRUNCATE WAL
    let _shutdown_report = storage.shutdown().await?;
    Ok(())
}
```

## Related documentation

- [Benchmarks](../benchmarks.md): Sustained throughput, tail latency, RSS, and WAL reclamation measurements under `RealClock` and `VirtualClockWriteStress` workloads.
- [Hot Reload and Module Lifecycle](hot-reload.md): Sharing `SqliteWalStorage` across reloadable snapshots via `PilotRuntimeModule` without closing active connections during cutover.
- [Configuration Reference](../config/configuration-reference.md): Full field tables for `[server]`, `[auth]`, and `[storage.sqlite_wal]`.
