English | [简体中文](configuration-reference.zh-CN.md)

# Configuration reference

`kastron-config` provides layered TOML, JSON, and `KASTRON__*` environment variable loading with strict field validation and typed conversion into runtime configuration structs across the workspace.

Annotated default templates:

- English template: [`config/kastron.example.en-US.toml`](../../config/kastron.example.en-US.toml)
- Simplified Chinese template: [`config/kastron.example.zh-CN.toml`](../../config/kastron.example.zh-CN.toml)

Platform note: `kastron-config` currently depends on the Windows-first `kastron-plugin-ipc` crate for sidecar configuration types. Building `kastron-config` on non-Windows targets requires platform IPC adapter support planned for a future release.

## Contents

1. [Layered precedence and validation](#1-layered-precedence-and-validation)
2. [`HumanDuration` and `HumanBytes` formats](#2-humanduration-and-humanbytes-formats)
3. [Environment variable overrides and redaction (`KASTRON__*`)](#3-environment-variable-overrides-and-redaction-kastron__)
4. [`[server].preset` capacity presets](#4-serverpreset-capacity-presets)
5. [Section-by-section field reference (all 11 sections)](#5-section-by-section-field-reference-all-11-sections)
   - [5.1 `[server]`](#51-server)
   - [5.2 `[timeouts]`](#52-timeouts)
   - [5.3 `[auth]`](#53-auth)
   - [5.4 `[logging]`](#54-logging)
   - [5.5 `[openapi]`](#55-openapi)
   - [5.6 `[reload]`](#56-reload)
   - [5.7 `[storage.sqlite_wal]`](#57-storagesqlite_wal)
   - [5.8 `[wasm]`](#58-wasm)
   - [5.9 `[ipc]`](#59-ipc)
   - [5.10 `[cluster]`](#510-cluster)
   - [5.11 `[deploy]`](#511-deploy)
6. [Cross-section security invariants](#6-cross-section-security-invariants)
7. [Complete Rust loading and runtime wiring](#7-complete-rust-loading-and-runtime-wiring)

## 1. Layered precedence and validation

`ConfigLoader` merges configuration layers in five bottom-to-top stages. Higher layers override only explicitly provided leaf keys, while omitted keys inherit from lower baselines:

1. Built-in safe defaults from `KastronFileConfig::default()`, where optional subsystems (`openapi`, `reload`, `storage.sqlite_wal`, `wasm`, `ipc`, `cluster`, and `deploy`) default to `enabled = false`.
2. The `[server].preset` capacity baseline (`2c2g`, `4c8g`, `8c16g`, or `custom`). When set in the config file or via `KASTRON__SERVER__PRESET`, the value is trimmed, lowercased, written back canonically into the merged tree, and used to initialize `[server]` and `[timeouts]`. `KASTRON__SERVER__PRESET` takes precedence over `server.preset` in the file.
3. Explicit TOML or JSON file keys, deep-merged on top of the preset baseline. JSON parsing rejects duplicate object keys with `ConfigError::DuplicateKey { source_kind: "json", .. }`.
4. `KASTRON__*` environment variable overrides, parsed through a static schema field-type table so suffixed strings can override numeric file values and vice versa. Duplicate normalized environment keys fail with `ConfigError::DuplicateKey { source_kind: "env", .. }`.
5. Full validation via `KastronFileConfig::validate()`, checking every schema constraint, subsystem boundary, and cross-section invariant.

### Hardening guarantees

- Every schema struct applies `#[serde(deny_unknown_fields)]`, so field-name typos fail immediately at startup instead of being ignored.
- `ConfigLoader` enforces a default file size limit of `MAX_CONFIG_FILE_BYTES = 2 MiB` (adjustable via `ConfigLoader::with_max_file_bytes()`), returning `ConfigError::FileTooLarge` on oversized files, `ConfigError::InvalidUtf8` on invalid UTF-8, and `ConfigError::UnsupportedFormat` for extensions other than `.toml` or `.json`.
- `load_from_process_env()` and `load_file_with_process_env()` filter raw `std::env::vars_os()` by prefix first so unrelated non-UTF-8 OS environment variables never trigger panics. `load_from_os_env_iter()` and `load_file_with_os_env()` are exposed for deterministic tests.
- Both `Display` and custom `Debug` implementations on `ConfigError` redact sensitive data: file errors emit basenames only (sensitive file names become `<redacted-file>` via `sanitize_file_name()`), TOML and JSON parse errors report line/column and static categories without source snippets, and deserialization or validation errors never echo raw credential values.
- Disabled optional fields round-trip losslessly through TOML: `[deploy].admin_path = None` serializes as `""` (accepting `""`, JSON `null`, or an empty env value), and `[[ipc.plugins]].resource_policy.memory_limit_bytes = None` serializes as `"0B"` (accepting `"0B"`, `0`, `"unlimited"`, `"none"`, or JSON `null`).
- Integration tests parse both repository templates (`zh-CN` and `en-US`), assert `zh == en == KastronFileConfig::default()`, and programmatically substitute and validate every commented example block.

## 2. `HumanDuration` and `HumanBytes` formats

### 2.1 `HumanDuration`

Deserialization accepts two unambiguous representations:

| Input form | Examples | Semantics |
| --- | --- | --- |
| Compound suffixed string | `"250ms"`, `"10s"`, `"15m"`, `"1h30m"`, `"1d12h"`, `"500us"`, `"500µs"`, `"100ns"` | Supported units: `d` (86,400s), `h` (3,600s), `m` (60s), `s`, `ms`, `us`/`µs`, `ns`. Distinct units may be combined. |
| Non-negative integer | `250`, `5000` | Interpreted strictly as milliseconds (`ms`) to avoid seconds-vs-milliseconds ambiguity. |

Rejected inputs include empty strings, leading signs (`"-5s"`, `"+10s"`, negative integers), bare unitless numeric strings (`"10"`), duplicate units (`"10s5s"`), unknown units (`"10x"`), and arithmetic overflow.

Serialization emits canonical lossless strings such as `0ms`, `1h30m`, `250ms`, and `500ns`. Subsystem precision rules:

- In `[storage.sqlite_wal]`, `busy_timeout`, `write_wait_budget`, and `metrics_flush_interval` require whole milliseconds (`>= 1ms`); `usage_touch_debounce`, `login_failure_window`, and `login_failure_ban_duration` require whole seconds (`>= 1s`).
- In `[ipc]` and `[cluster]`, all timeout fields require `1ms..=365d`, rejecting sub-millisecond values such as `"1ns"` that would truncate to `0ms` as well as values that overflow `Instant`.
- In `[deploy.trust_root]`, `max_clock_skew`, `max_artifact_ttl`, and `max_auth_ttl` require whole seconds; `[deploy.capability_ceiling].max_invocation_timeout` requires whole milliseconds; `[deploy].probe_timeout` requires `>= 1ms`.

### 2.2 `HumanBytes`

Deserialization distinguishes binary IEC units from decimal SI units:

| Input form | Units (case-insensitive) | Multiplier | Examples |
| --- | --- | --- | --- |
| Binary IEC string | `KiB` / `MiB` / `GiB` / `TiB` | $1024^1$ / $1024^2$ / $1024^3$ / $1024^4$ | `"256KiB"` = 262,144 B, `"16MiB"` = 16,777,216 B |
| Decimal SI string | `B` (or empty suffix) / `KB` / `MB` / `GB` / `TB` | $1$ / $1000^1$ / $1000^2$ / $1000^3$ / $1000^4$ | `"4KB"` = 4,000 B, `"10MB"` = 10,000,000 B, `"1024"` = 1,024 B |
| Non-negative integer | none | 1 (bytes) | `4096` = 4,096 B |

Rejected inputs include empty strings, leading signs (`"-1MiB"`, negative integers), fractional values (`"1.5MiB"`), unknown suffixes (`"16Mi"`, `"16XB"`), and overflow past `u64` (or `usize::MAX` on `usize`-backed fields).

## 3. Environment variable overrides and redaction (`KASTRON__*`)

### 3.1 Naming convention and duplicate rejection

The default prefix is `KASTRON` (configurable via `ConfigLoader::with_env_prefix(...)`). Hierarchy segments are separated by double underscores (`__`) and mapped to lowercase schema keys:

```text
KASTRON__<SECTION>__<FIELD>
KASTRON__<SECTION>__<SUBSECTION>__<FIELD>
```

Examples:

- `KASTRON__SERVER__PRESET=" 8C16G "` (normalized to `"8c16g"`)
- `KASTRON__SERVER__MAX_BODY_BYTES=32MiB` (overrides numeric file values such as `1048576`)
- `KASTRON__TIMEOUTS__BODY_READ=30s` (or numeric milliseconds `30000`, overriding either numeric or string file values)
- `KASTRON__STORAGE__SQLITE_WAL__ENABLED=true`
- `KASTRON__CLUSTER__TRANSPORT__CONTROL_YAMUX__MAX_NUM_STREAMS=32`

Duplicate normalized environment keys targeting the same leaf path (such as `KASTRON__SERVER__WORKER_THREADS` alongside `KASTRON__server__worker_threads`) fail immediately with `ConfigError::DuplicateKey { source_kind: "env", .. }`. Process environment variables not starting with `<PREFIX>__` are ignored during `vars_os()` prefix filtering.

### 3.2 Static schema value and list parsing

`ConfigLoader` resolves every target leaf field via a static schema metadata table rather than inspecting the merged JSON runtime value type:

| Target field kind | Environment variable parsing rules |
| --- | --- |
| Boolean (`bool`) | Accepts `true`, `1`, `false`, or `0` (case-insensitive). |
| Optional boolean (`logging.ansi`) | Empty string, `null`, or `none` sets `None`; otherwise parsed as boolean. |
| Integer (`usize` / `u32` / `u64`) | Non-negative base-10 unsigned integer. |
| Preset (`server.preset`) | Trimmed and lowercased (`custom`, `2c2g`, `4c8g`, `8c16g`), written back canonically. |
| Optional string (`openapi.summary`, `openapi.description`, `cluster.*_path`, `deploy.admin_path`) | Empty string or `null` sets `None`; otherwise preserved verbatim. |
| Duration / Bytes (`HumanDuration` / `HumanBytes`) | All-ASCII-digit values parse as integer (`ms` or bytes); suffixed strings pass to the corresponding parser. |
| String list (`Vec<String>`) | Accepts three forms: (1) empty string -> `[]`; (2) starting with `[` -> strict JSON string array (e.g. `'["orders/","billing/"]'`); (3) comma-separated items (e.g. `app/,tenant/`, trimmed, empty entries rejected). |
| Structured array (`openapi.servers`, `ipc.plugins`, `deploy.routes`) | Requires a valid strict JSON array string (duplicate object keys rejected). |

### 3.3 Fail-closed unknown key rejection

By default `allow_unknown_env = false`: any `KASTRON__*` key that does not map to a known static schema leaf field (including typos, empty segments like `KASTRON__SERVER__`, or intermediate table paths like `KASTRON__SERVER`) fails immediately with `ConfigError::UnknownEnvKey`.

To tolerate platform-injected `KASTRON__*` metadata variables, opt in explicitly via `ConfigLoader::new().allow_unknown_env(true)`.

### 3.4 Automatic sensitive key redaction

`is_sensitive_key(key)` performs case-insensitive substring matching against these markers:

`KEY`, `SECRET`, `TOKEN`, `PASS`, `CREDENTIAL`, `PRIVATE`, `AUTH`, `CERT`, `PEM`

Both `Display` and custom `Debug` on `ConfigError` withhold raw TOML/JSON snippets, sensitive environment values, and parent directory paths, replacing sensitive file names with `<redacted-file>`. `is_sensitive_key`, `redact_for_key`, and `sanitize_file_name` are exported publicly for host startup logging.

## 4. `[server].preset` capacity presets

Selecting `[server].preset` initializes `[server]` and `[timeouts]` with the corresponding baseline below. Any individual field can still be overridden in the config file or via `KASTRON__*` (including raising `max_body_bytes` up to `128MiB`):

| Field | `2c2g` (lightweight single-node) | `4c8g` (standard production) | `8c16g` (high-spec calibrated) | `custom` (default, matches `KastronConfig::default`) |
| --- | --- | --- | --- | --- |
| `server.worker_threads` | `2` | `4` | `8` | `4` |
| `server.max_connections` | `256` | `1024` | `4096` | `4096` |
| `server.max_concurrency` | `64` | `256` | `512` | `1024` |
| `server.max_wait_queue` | `128` | `512` | `1024` | `1024` |
| `server.max_body_bytes` | `256KiB` | `2MiB` | `2MiB` | `1MiB` |
| `server.drain_grace_period` | `5s` | `10s` | `15s` | `10s` |
| `server.peak_rss_target_bytes` | `128MiB` | `512MiB` | `2GiB` | `512MiB` |
| `timeouts.header_read` | `10s` | `10s` | `10s` | `10s` |
| `timeouts.body_read` | `15s` | `30s` | `60s` | `15s` |
| `timeouts.handler_header` | `15s` | `30s` | `60s` | `30s` |
| `timeouts.stream_idle` | `30s` | `60s` | `120s` | `60s` |

## 5. Section-by-section field reference (all 11 sections)

### 5.1 `[server]`

| Key | Type | Default (`custom`) | Range / Constraints | Description |
| --- | --- | --- | --- | --- |
| `bind_addr` | `String` | `"127.0.0.1:8080"` | Valid `SocketAddr` | TCP listener address and port |
| `preset` | `ServerPreset` | `"custom"` | `"custom"` \| `"2c2g"` \| `"4c8g"` \| `"8c16g"` (trimmed and lowercased) | Capacity preset baseline |
| `worker_threads` | `usize` | `4` | `>= 1` | Tokio worker thread count |
| `max_connections` | `usize` | `4096` | `1..=Semaphore::MAX_PERMITS` | Maximum concurrent TCP connections |
| `max_concurrency` | `usize` | `1024` | `1..=max_connections` | Maximum concurrent in-flight requests |
| `max_wait_queue` | `usize` | `1024` | `0..=Semaphore::MAX_PERMITS` (`0` = immediate fail-fast rejection), no overflow with `max_concurrency` | Bounded queue capacity when concurrency is saturated |
| `max_body_bytes` | `HumanBytes` | `"1MiB"` | `1B..=128MiB` (`HARD_MAX_BODY_BYTES`) | Maximum HTTP request body size |
| `drain_grace_period` | `HumanDuration` | `"10s"` | `> 0` and `<= 365d` (`MAX_TIMEOUT_DURATION`, no `Instant` overflow) | Graceful shutdown or reload drain grace period |
| `peak_rss_target_bytes` | `HumanBytes` | `"512MiB"` | `>= 16MiB` | Advisory single-process peak RSS target |

### 5.2 `[timeouts]`

| Key | Type | Default (`custom`) | Range / Constraints | Description |
| --- | --- | --- | --- | --- |
| `header_read` | `HumanDuration` | `"10s"` | `> 0` and `<= 365d` | Timeout for reading complete HTTP request headers |
| `body_read` | `HumanDuration` | `"15s"` | `> 0` and `<= 365d` | Per-frame request body read idle timeout (resets on every non-empty frame received; not a total wall-clock deadline for the entire body) |
| `handler_header` | `HumanDuration` | `"30s"` | `> 0` and `<= 365d` | Timeout for route handlers to emit response headers (TTFB) |
| `stream_idle` | `HumanDuration` | `"60s"` | `> 0` and `<= 365d` | Idle timeout without frames on streaming responses |

### 5.3 `[auth]`

| Key | Type | Default | Range / Constraints | Description |
| --- | --- | --- | --- | --- |
| `enabled` | `bool` | `true` | `true` / `false` (`false` makes converters return `Ok(None)`) | Enable auth configuration builders |
| `api_key_header` | `String` | `"x-api-key"` | Non-empty valid HTTP `HeaderName`, not `"authorization"`, distinct from `totp_header` | Custom HTTP header carrying the API Key (enforced by `HxApiKeyTotpVerifier`) |
| `allow_bearer_fallback` | `bool` | `true` | `true` / `false` | Fall back to `Authorization: Bearer` when `api_key_header` is absent (`false` rejects Bearer) |
| `totp_header` | `String` | `"x-totp-token"` | Non-empty valid HTTP `HeaderName`, not `"authorization"`, distinct from `api_key_header` | Custom HTTP header carrying the TOTP code (enforced by `HxApiKeyTotpVerifier`) |
| `require_totp` | `bool` | `false` | `true` / `false` | Enforce two-factor TOTP verification (`AuthConfig` defaults to `false`, whereas Rust `HxAuthPolicy::default()` defaults to `true`; `to_hx_auth_policy()` forwards all 5 fields verbatim) |
| `totp_window_steps` | `u64` | `1` | `0..=2`; must match `storage.sqlite_wal.totp_window_steps` when both `require_totp` and `sqlite_wal` are enabled | Tolerated TOTP clock drift steps (±N steps of 30s) |

### 5.4 `[logging]`

| Key | Type | Default | Range / Constraints | Description |
| --- | --- | --- | --- | --- |
| `enabled` | `bool` | `true` | `true` / `false` | Enable built-in non-blocking logging configuration |
| `format` | `LogFormatChoice` | `"pretty"` | `"json"` \| `"pretty"` \| `"compact"` | Output format (`json` maps to `LogFormat::Json`; `pretty` and `compact` map to `LogFormat::Compact`) |
| `ansi` | `Option<bool>` | `None` | `true` / `false` / omitted | Emit ANSI colors; omitted infers `false` for `json` and `true` otherwise |
| `level` | `LogLevelChoice` | `"info"` | `"off"` \| `"error"` \| `"warn"` \| `"info"` \| `"debug"` \| `"trace"` | Initial global log level filter |
| `queue_capacity` | `usize` | `1024` | `1..=1_048_576` | Non-blocking writer bounded channel capacity |

### 5.5 `[openapi]`

| Key | Type | Default | Range / Constraints | Description |
| --- | --- | --- | --- | --- |
| `enabled` | `bool` | `false` | `true` / `false` | Enable OpenAPI 3.1 spec and docs routes |
| `title` | `String` | `"Kastron API"` | Non-blank when enabled | OpenAPI document title |
| `version` | `String` | `"0.1.0"` | Non-blank when enabled | OpenAPI document version |
| `summary` | `Option<String>` | `None` | Optional string | Short OpenAPI document summary (`openapi.info.summary`) |
| `description` | `Option<String>` | `None` | Optional string | Detailed OpenAPI document description (`openapi.info.description`) |
| `servers` | `Vec<OpenApiServerConfig>` | `[]` | Non-empty printable ASCII `url` without whitespace; optional `description` | OpenAPI 3.1 server list (`[[openapi.servers]]`) |
| `docs_ui_mode` | `OpenApiDocsUiMode` | `"inline_minimal"` | `"disabled"` \| `"inline_minimal"` \| `"scalar_cdn"` (alias `"scalar"`) \| `"swagger_cdn"` (alias `"swagger"`) | Interactive docs rendering mode (aligns with `kastron::DocsUiMode`) |
| `spec_path` | `String` | `"/openapi.json"` | Starts with `/`, printable ASCII only; forbids `//`, `\`, `?`, `#`, `{`, `}`, `.`/`..`, encoded traversal (`%2e`/`%2f`/`%5c`/`%00`), `:param`, `*wildcard` | OpenAPI JSON route path |
| `docs_path` | `String` | `"/docs"` | Same as `spec_path`; distinct from `spec_path` unless `disabled` | Interactive docs HTML route path |
| `spec_route_id` | `String` | `"kastron.openapi.json"` | Non-blank when enabled | Internal `RouteId` for OpenAPI JSON route |
| `docs_route_id` | `String` | `"kastron.openapi.docs"` | Non-blank and distinct from `spec_route_id` unless `disabled` | Internal `RouteId` for interactive docs route |
| `include_self_routes` | `bool` | `false` | `true` / `false` | Include `spec_path` / `docs_path` inside the generated spec |
| `scalar_script_url` | `Option<String>` | `None` | Required for `scalar_cdn`; immutable pinned HTTPS URL | Scalar standalone script CDN URL |
| `scalar_integrity` | `Option<String>` | `None` | Required for `scalar_cdn`; valid SRI hash (e.g. `sha384-...`) | Scalar script SRI integrity digest |
| `swagger_css_url` | `Option<String>` | `None` | Required for `swagger_cdn`; pinned HTTPS URL | Swagger UI CSS CDN URL |
| `swagger_css_integrity` | `Option<String>` | `None` | Required for `swagger_cdn`; valid SRI hash | Swagger UI CSS SRI digest |
| `swagger_bundle_js_url` | `Option<String>` | `None` | Required for `swagger_cdn`; pinned HTTPS URL | Swagger UI bundle JS CDN URL |
| `swagger_bundle_js_integrity` | `Option<String>` | `None` | Required for `swagger_cdn`; valid SRI hash | Swagger UI bundle JS SRI digest |

### 5.6 `[reload]`

| Key | Type | Default | Range / Constraints | Description |
| --- | --- | --- | --- | --- |
| `enabled` | `bool` | `false` | `true` / `false` | Enable hot-reload drain configuration |
| `snapshot_drain_timeout` | `HumanDuration` | `"10s"` | `> 0` and `<= 365d` | Maximum wait for previous-snapshot in-flight requests to drain |
| `module_shutdown_timeout` | `HumanDuration` | `"5s"` | `> 0` and `<= 365d` | Maximum timeout for previous-generation module shutdown hooks |
| `force_cancel_grace` | `HumanDuration` | `"200ms"` | `> 0` and `<= 365d` | Final grace window before force-cancelling straggler tasks |

### 5.7 `[storage.sqlite_wal]`

| Key | Type | Default | Range / Constraints | Description |
| --- | --- | --- | --- | --- |
| `enabled` | `bool` | `false` | `true` / `false` | Enable single-node SQLite WAL storage |
| `db_path` | `PathBuf` | `"data/kastron.db"` | Non-empty; `":memory:"` forbidden | SQLite database file path |
| `read_pool_size` | `usize` | `4` | `1..=64` | Dedicated read-only connection pool size (`PRAGMA query_only=ON`) |
| `busy_timeout` | `HumanDuration` | `"250ms"` | Whole milliseconds, `1ms..=30s` | SQLite lock busy timeout |
| `write_wait_budget` | `HumanDuration` | `"150ms"` | Whole milliseconds, `1ms..=30s` | Per-write end-to-end wait budget (queue + commit) |
| `max_write_queue` | `usize` | `128` | `1..=4096` | Bounded single-writer serialization queue depth |
| `wal_autocheckpoint_pages` | `u32` | `1000` | `>= 1` | Automatic WAL checkpoint page threshold |
| `max_wal_bytes_soft` | `HumanBytes` | `"16MiB"` | `>= 64KiB` | Soft WAL size threshold for online `PASSIVE`/`TRUNCATE` checkpointing |
| `metrics_flush_interval` | `HumanDuration` | `"500ms"` | Whole milliseconds, `>= 1ms` | Periodic idempotent metrics batch flush interval |
| `totp_window_steps` | `u64` | `1` | `0..=2` | Storage-side TOTP replay-protected step window |
| `usage_touch_debounce` | `HumanDuration` | `"30s"` | Whole seconds, `>= 1s` | Debounce window for persisting API key `last_used_at` |
| `login_failure_window` | `HumanDuration` | `"15m"` | Whole seconds, `>= 1s` | Sliding window for per-IP authentication failure counts |
| `login_failure_ban_threshold` | `u32` | `5` | `>= 1` | Failures within window required to trigger IP ban |
| `login_failure_ban_duration` | `HumanDuration` | `"15m"` | Whole seconds, `>= 1s` | Temporary peer IP ban duration |

### 5.8 `[wasm]`

#### Top-level `[wasm]`

| Key | Type | Default | Range / Constraints | Description |
| --- | --- | --- | --- | --- |
| `enabled` | `bool` | `false` | `true` / `false` | Enable in-process stateless WASM sandbox |
| `allocation_strategy` | `WasmAllocationStrategyKind` | `"on_demand"` | `"on_demand"` \| `"pooling"` | Wasmtime instance and memory allocation strategy |
| `allow_response_set_cookie` | `bool` | `false` | `true` / `false` | Allow plugin responses to emit `Set-Cookie` |

#### `[wasm.pooling]` (effective when `allocation_strategy = "pooling"`)

| Key | Type | Default | Range / Constraints | Description |
| --- | --- | --- | --- | --- |
| `total_component_instances` | `u32` | `32` | `1..=1024`; `>= limits.max_concurrent_invocations` when pooling | Component instance slot pool size |
| `total_core_instances` | `u32` | `64` | `1..=4096` | Core instance slot pool size |
| `total_memories` | `u32` | `64` | `1..=4096`; `>= limits.max_concurrent_invocations` when pooling | Linear memory slot count |
| `total_tables` | `u32` | `64` | `1..=4096`; `>= limits.max_concurrent_invocations` when pooling | Function table slot count |
| `total_stacks` | `u32` | `32` | `1..=1024`; `>= limits.max_concurrent_invocations` when pooling | Async execution stack slot count |
| `max_memory_size` | `HumanBytes` | `"16MiB"` | `64KiB..=256MiB`; `>= limits.max_memory_bytes` when pooling | Max bytes per pooled linear memory slot |
| `table_elements` | `usize` | `1024` | `1..=65536`; `>= limits.max_table_elements` when pooling | Max elements per pooled table slot |
| `max_memories_per_component` | `u32` | `4` | `1..=16` | Max linear memories per Component |
| `max_tables_per_component` | `u32` | `8` | `1..=64` | Max function tables per Component |
| `max_core_instances_per_component` | `u32` | `8` | `1..=64` | Max Core instances per Component |

#### `[wasm.limits]`

| Key | Type | Default | Range / Constraints | Description |
| --- | --- | --- | --- | --- |
| `max_component_bytes` | `HumanBytes` | `"4MiB"` | `1KiB..=16MiB` | Max size of a single WASM Component binary |
| `max_concurrent_compiles` | `usize` | `2` | `1..=16` | Max concurrent compilation jobs |
| `max_compile_wait_queue` | `usize` | `16` | `0..=256` | Max queued compilation jobs |
| `max_compile_queued_bytes` | `HumanBytes` | `"32MiB"` | `0B..=512MiB` | Total bytes allowed across queued compilations |
| `compile_timeout` | `HumanDuration` | `"10s"` | `10ms..=60s` | Per-component compilation timeout |
| `max_cached_components` | `usize` | `64` | `1..=1024` | Max compiled components in LRU cache |
| `max_cached_component_bytes` | `HumanBytes` | `"64MiB"` | `1KiB..=1GiB` | Max aggregate bytes in compiled component cache |
| `max_concurrent_invocations` | `usize` | `32` | `1..=1024` | Max concurrent in-flight invocations |
| `max_wait_queue` | `usize` | `64` | `0..=4096` | Bounded invocation waiting queue depth |
| `max_memory_bytes` | `HumanBytes` | `"16MiB"` | `64KiB..=256MiB` | Per-invocation Guest linear memory cap |
| `max_table_elements` | `usize` | `1024` | `1..=65536` | Per-invocation function table element cap |
| `max_instances` | `usize` | `8` | `1..=64` | Per-invocation max instances |
| `max_tables` | `usize` | `8` | `1..=64` | Per-invocation max function tables |
| `max_memories` | `usize` | `4` | `1..=16` | Per-invocation max linear memories |
| `max_host_alloc_bytes` | `HumanBytes` | `"4MiB"` | `1KiB..=64MiB` | Per-invocation host-side allocation cap |
| `max_host_handles` | `usize` | `16` | `1..=256` | Per-invocation open host resource handles |
| `max_host_io_calls` | `usize` | `8` | `0..=128` | Per-invocation host I/O calls cap |
| `max_log_entries` | `usize` | `32` | `0..=512` | Per-invocation plugin log entries cap |
| `max_log_bytes` | `HumanBytes` | `"8KiB"` | `0B..=256KiB` | Per-invocation plugin log bytes cap |
| `max_request_body_bytes` | `HumanBytes` | `"1MiB"` | `0B..=16MiB` | Max HTTP request body passed to plugin |
| `max_response_body_bytes` | `HumanBytes` | `"1MiB"` | `0B..=16MiB` | Max HTTP response body returned by plugin |
| `max_headers` | `usize` | `64` | `0..=256` | Max HTTP headers per request/response |
| `max_header_bytes` | `HumanBytes` | `"16KiB"` | `0B..=128KiB` | Max aggregate HTTP header bytes |
| `epoch_tick_interval` | `HumanDuration` | `"10ms"` | `1ms..=1s` | Wasmtime epoch preemption tick interval |
| `default_invocation_timeout` | `HumanDuration` | `"5s"` | `5ms..=60s` | Default per-invocation wall-clock timeout |
| `host_io_call_timeout` | `HumanDuration` | `"1s"` | `5ms..=30s` | Default timeout per single host I/O call |

#### `[wasm.default_capabilities]`

| Key | Type | Default | Range / Constraints | Description |
| --- | --- | --- | --- | --- |
| `allow_log` | `bool` | `false` | `true` / `false` | Allow quota-bounded host logging |
| `allow_clock` | `bool` | `false` | `true` / `false` | Allow reading Unix epoch milliseconds |
| `allowed_kv_prefixes` | `Vec<String>` | `[]` | Canonical non-empty KV prefixes | Whitelisted KV read prefixes |
| `allow_host_http` | `bool` | `false` | `true` / `false` | Allow host-mediated outbound HTTP calls |
| `allowed_http_hosts` | `Vec<String>` | `[]` | Exact lowercase `host` or `host:port` (`1..=65535`); rejects `:0`, `:65536`, `*`, `/`, `@`, whitespace without echoing raw entries | Outbound HTTP host whitelist |
| `allow_private_ips` | `bool` | `false` | `true` / `false` | Allow private/loopback/link-local/CGNAT/ULA IPs |
| `allow_redirects` | `bool` | `false` | `true` / `false` | Allow automatic HTTP 3xx redirect following |

### 5.9 `[ipc]`

#### Top-level `[ipc]` and `[[ipc.plugins]]`

| Key | Type | Default | Range / Constraints | Description |
| --- | --- | --- | --- | --- |
| `enabled` | `bool` | `false` | `true` / `false` | Enable out-of-process managed IPC sidecar plugins |
| `plugins` | `Vec<IpcPluginSectionConfig>` | `[]` | Unique `plugin_id` across all entries | Managed sidecar plugin declarations |
| `plugins[].plugin_id` | `String` | Required | `1..=64` ASCII alnum/`.`/`_`/`-`, not `.`/`..` | Unique plugin identifier |
| `plugins[].executable_path` | `PathBuf` | Required | Absolute path, no `..`; under `restricted_current_user` must reside outside `working_dir` | Absolute path to plugin executable |
| `plugins[].expected_sha256` | `Option<String>` | `None` | 64-char lowercase hex | Optional SHA-256 binary integrity digest |
| `plugins[].working_dir` | `PathBuf` | Required | Absolute path, no `..` | Isolated plugin working directory |
| `plugins[].args` | `Vec<String>` | `[]` | No NUL bytes | Command-line arguments passed to plugin |
| `plugins[].privilege_mode` | `IpcPrivilegeModeKind` | `"restricted_current_user"` | `"restricted_current_user"` \| `"external_low_privilege_sid"` | Process privilege isolation mode |
| `plugins[].allowed_peer_sid` | `Option<String>` | `None` | Required only for `external_low_privilege_sid`; valid `S-1-...`, broad/built-in SIDs forbidden | Allowed Windows SID for external low-privilege peer |

#### `[[ipc.plugins]].protocol_budgets`

| Key | Type | Default | Range / Constraints | Description |
| --- | --- | --- | --- | --- |
| `max_frame_bytes` | `HumanBytes` | `"1088KiB"` | `1KiB..=16MiB` | Max IPC frame size (1 MiB + 64 KiB) |
| `max_headers` | `usize` | `64` | `1..=256` | Max forwarded HTTP headers |
| `max_header_bytes` | `HumanBytes` | `"16KiB"` | `256B..=128KiB` and `<= max_frame_bytes` | Max total header bytes |
| `max_body_bytes` | `HumanBytes` | `"1MiB"` | `0B..=16MiB` and `<= max_frame_bytes` | Max request/response body bytes |
| `max_inflight` | `usize` | `32` | `1..=1024` | Max concurrent in-flight requests |
| `max_queue` | `usize` | `64` | `0..=4096` | Max queued requests |
| `handshake_timeout` | `HumanDuration` | `"5s"` | `1ms..=365d` | Named-pipe handshake timeout |
| `default_request_timeout` | `HumanDuration` | `"10s"` | `1ms..=365d` | Default per-request timeout |
| `allowed_request_headers` | `Vec<String>` | `["accept", "content-type", "x-request-id"]` | Valid header names; forbids `authorization`, `x-api-key`, `cookie`, `x-kastron-*`, and hop-by-hop headers | Forwarded request header allowlist |

#### `[[ipc.plugins]].resource_policy`

| Key | Type | Default | Range / Constraints | Description |
| --- | --- | --- | --- | --- |
| `allowed_env` | `BTreeMap<String, String>` | `{}` | Non-empty keys without `=`/NUL; values without NUL | Explicit env vars injected into sidecar |
| `memory_limit_bytes` | `Option<HumanBytes>` | `Some("256MiB")` | Positive values `>= 1MiB`; `"0B"`, `0`, `"unlimited"`, `"none"`, or `null` denote `None` (unlimited; serializes as `"0B"` for lossless TOML round-trips) | Windows Job Object memory cap |
| `active_process_limit` | `u32` | `4` | `>= 1` | Max active processes inside the Job Object |
| `inherit_stdio` | `bool` | `false` | `true` / `false` | Inherit host stdin/stdout/stderr |

#### `[[ipc.plugins]].supervisor`

| Key | Type | Default | Range / Constraints | Description |
| --- | --- | --- | --- | --- |
| `heartbeat_interval` | `HumanDuration` | `"5s"` | `1ms..=365d` | Supervisor heartbeat interval |
| `heartbeat_timeout` | `HumanDuration` | `"15s"` | `1ms..=365d`, strictly `> heartbeat_interval` in ms | Heartbeat failure timeout |
| `restart_backoff_initial` | `HumanDuration` | `"200ms"` | `1ms..=365d` | Initial crash-restart backoff |
| `restart_backoff_max` | `HumanDuration` | `"10s"` | `1ms..=365d`, `>= restart_backoff_initial` in ms | Maximum crash-restart backoff |
| `restart_backoff_multiplier` | `u32` | `2` | `>= 1` | Exponential backoff multiplier |
| `circuit_window` | `HumanDuration` | `"30s"` | `1ms..=365d` | Circuit-breaker sliding failure window |
| `circuit_failure_threshold` | `u32` | `5` | `>= 1` | Failures within window to trip breaker |
| `circuit_cooldown` | `HumanDuration` | `"15s"` | `1ms..=365d` | Circuit-breaker cooldown duration |
| `shutdown_grace` | `HumanDuration` | `"5s"` | `1ms..=365d` | Graceful sidecar shutdown grace period |
| `session_token_ttl` | `HumanDuration` | `"30s"` | `1ms..=365d` | Session handshake token TTL |

### 5.10 `[cluster]`

#### Top-level `[cluster]`

| Key | Type | Default | Range / Constraints | Description |
| --- | --- | --- | --- | --- |
| `enabled` | `bool` | `false` | `true` / `false` | Enable cluster mode |
| `role` | `ClusterRoleChoice` | `"worker"` | `"master"` \| `"worker"` | Cluster node role |
| `trust_domain` | `String` | `"kastron"` | Locked to `"kastron"` (`REQUIRED_CLUSTER_TRUST_DOMAIN`), matching `spiffe://kastron/` | mTLS SPIFFE trust domain |
| `env` | `String` | `"dev"` | Valid cluster identifier | Logical environment name |
| `node_group` | `String` | `"default"` | Valid cluster identifier | Logical node group |
| `node_id` | `String` | `"node-01"` | Valid cluster identifier | Unique node identifier |
| `control_bind_addr` | `Option<String>` | `None` | Required valid `SocketAddr` for Master; forbidden for Worker | Master control-channel bind address |
| `data_bind_addr` | `Option<String>` | `None` | Required valid `SocketAddr` for Master, distinct port from `control_bind_addr` (unless port 0); forbidden for Worker | Master data-channel bind address |
| `master_control_addr` | `Option<String>` | `None` | Required valid `SocketAddr` for Worker | Master control-channel dial address |
| `master_data_addr` | `Option<String>` | `None` | Required valid `SocketAddr` for Worker | Master data-channel dial address |
| `cert_pem_path` | `Option<PathBuf>` | `None` | Required when enabled; non-empty, no `..` | Node mTLS certificate PEM path |
| `key_pem_path` | `Option<PathBuf>` | `None` | Required when enabled; non-empty, no `..` | Node mTLS private key PEM path |
| `ca_pem_path` | `Option<PathBuf>` | `None` | Required when enabled; non-empty, no `..` | Cluster CA root PEM path |
| `revocation_list_path` | `Option<PathBuf>` | `None` | Non-empty, no `..` when set | Optional node certificate revocation list path |

#### `[cluster.transport]`

| Key | Type | Default | Range / Constraints | Description |
| --- | --- | --- | --- | --- |
| `tcp_nodelay` | `bool` | `true` | `true` / `false` | Enable `TCP_NODELAY` on cluster sockets |
| `handshake_timeout` | `HumanDuration` | `"5s"` | `1ms..=365d` | TLS and control-plane handshake timeout |
| `heartbeat_interval` | `HumanDuration` | `"5s"` | `1ms..=365d` | Control-channel heartbeat interval |
| `heartbeat_timeout` | `HumanDuration` | `"3s"` | `1ms..=365d` | Timeout awaiting single heartbeat ack |
| `heartbeat_miss_limit` | `u32` | `3` | `>= 1` | Consecutive missed heartbeats before disconnect |
| `lease_ttl` | `HumanDuration` | `"15s"` | `1ms..=365d`, strictly `> heartbeat_interval` in ms | Master-side node session lease TTL |
| `reconnect_initial_backoff` | `HumanDuration` | `"500ms"` | `1ms..=365d` | Initial Worker reconnect backoff |
| `reconnect_max_backoff` | `HumanDuration` | `"30s"` | `1ms..=365d`, `>= reconnect_initial_backoff` in ms | Maximum Worker reconnect backoff |
| `request_timeout` | `HumanDuration` | `"10s"` | `1ms..=365d` | Default timeout for tunneled requests |
| `stream_open_timeout` | `HumanDuration` | `"2s"` | `1ms..=365d` | Yamux substream open timeout |
| `close_grace` | `HumanDuration` | `"3s"` | `1ms..=365d` | Substream close grace period |

#### `[cluster.transport.control_yamux]` and `[cluster.transport.data_yamux]`

| Key | Type | `control_yamux` Default | `data_yamux` Default | Range / Constraints | Description |
| --- | --- | --- | --- | --- | --- |
| `max_num_streams` | `usize` | `16` | `64` | `1..=512` | Max concurrent Yamux substreams |
| `max_connection_receive_window` | `HumanBytes` | `"4MiB"` | `"16MiB"` | `max_num_streams * 256KiB ..= 128MiB` | Connection-level receive window cap |
| `split_send_size` | `HumanBytes` | `"16KiB"` | `"16KiB"` | `1KiB..=256KiB` | Write frame chunk size |
| `open_queue_capacity` | `usize` | `64` | `64` | `1..=1024` | Bounded outbound open queue capacity |
| `inbound_queue_capacity` | `usize` | `64` | `64` | `1..=1024` | Bounded inbound accept queue capacity |

#### `[cluster.protocol_limits]`

| Key | Type | Default | Range / Constraints | Description |
| --- | --- | --- | --- | --- |
| `max_frame_bytes` | `HumanBytes` | `"1088KiB"` | `1KiB..=16MiB` | Max wire frame bytes (1 MiB + 64 KiB) |
| `max_headers` | `usize` | `64` | `1..=256` | Max HTTP header count |
| `max_header_bytes` | `HumanBytes` | `"16KiB"` | `256B..=128KiB` and `<= max_frame_bytes` | Max total HTTP header bytes |
| `max_body_bytes` | `HumanBytes` | `"1MiB"` | `0B..=16MiB` and `<= max_frame_bytes` | Max HTTP body bytes |

### 5.11 `[deploy]`

#### Top-level `[deploy]`

| Key | Type | Default | Range / Constraints | Description |
| --- | --- | --- | --- | --- |
| `enabled` | `bool` | `false` | `true` / `false` | Enable signed remote WASM deployment agent |
| `state_dir` | `PathBuf` | `"data/deploy"` | Non-empty, no `..` when enabled | Local staging and WAL journal persistence directory |
| `admin_path` | `Option<String>` | `Some("/__kastron_deploy/apply")` | Safe route path, cannot be `"/"`; `""`, JSON `null`, or empty env disables (`None`, serializes as `""` for lossless TOML round-trips) | Controlled deployment endpoint path |
| `max_deploy_body_bytes` | `HumanBytes` | `"16MiB"` | `>= 1KiB` | Max JSON payload size accepted by the deployment endpoint |
| `routes` | `Vec<DeployRouteMapping>` | `[]` | Safe route `prefix` + valid `env`, `node_group`, `module_id` identifiers | Business prefix to `DeploymentScope` routes (`[[deploy.routes]]`) |
| `probe_timeout` | `HumanDuration` | `"5s"` | `1ms..=30s` | Pre-activation health-probe timeout |
| `max_active_scopes` | `usize` | `64` | `1..=512` | Max concurrent online Running deployment scopes |
| `max_scope_locks` | `usize` | `128` | `1..=2048` | Max in-flight per-scope serialization locks |
| `max_committed_history` | `usize` | `64` | `>= 1` | Recent committed receipts retained per scope |

#### `[deploy.trust_root]`

| Key | Type | Default | Range / Constraints | Description |
| --- | --- | --- | --- | --- |
| `artifact_publisher_threshold` | `usize` | `1` | `1..=min(len(pubkeys), 32)` | Signature quorum threshold for artifact manifests |
| `artifact_publisher_pubkeys_hex` | `Vec<String>` | `[]` | Non-empty when enabled; 64-char lowercase hex canonical non-weak Ed25519 keys | Artifact publisher public keys |
| `deployment_authorizer_threshold` | `usize` | `1` | `1..=min(len(pubkeys), 32)` | Signature quorum threshold for deployment authorizations |
| `deployment_authorizer_pubkeys_hex` | `Vec<String>` | `[]` | Non-empty when enabled; strictly disjoint from publisher keys | Deployment authorizer public keys |
| `revoked_key_ids` | `Vec<String>` | `[]` | Valid `KeyId` (SHA-256 hex); active keys must retain quorum | Revoked key IDs |
| `max_clock_skew` | `HumanDuration` | `"60s"` | Whole seconds, `>= 0s` | Max tolerated forward clock skew |
| `max_artifact_ttl` | `HumanDuration` | `"90d"` | Whole seconds, `>= 1s` | Max artifact manifest validity span |
| `max_auth_ttl` | `HumanDuration` | `"24h"` | Whole seconds, `>= 1s` | Max deployment authorization validity span |

#### `[deploy.capability_ceiling]`

| Key | Type | Default | Range / Constraints | Description |
| --- | --- | --- | --- | --- |
| `allowed_env` | `String` | `"dev"` | Valid cluster identifier; must equal `cluster.env` on a Worker | Allowed deployment target environment |
| `allowed_node_group` | `String` | `"default"` | Valid cluster identifier; must equal `cluster.node_group` on a Worker | Allowed deployment target node group |
| `allow_log` | `bool` | `false` | `true` / `false` | Ceiling: allow remote modules to request host logging |
| `allow_clock` | `bool` | `false` | `true` / `false` | Ceiling: allow remote modules to request host clock |
| `allowed_kv_prefixes` | `Vec<String>` | `[]` | Canonical KV prefixes | Upper-bound allowlist of KV prefixes |
| `allowed_http_hosts` | `Vec<String>` | `[]` | Canonical HTTP hosts | Upper-bound allowlist of outbound HTTP hosts |
| `allow_private_ips` | `bool` | `false` | `true` / `false` | Ceiling: allow private/loopback IP access |
| `allow_redirects` | `bool` | `false` | Must be `false` (`true` is rejected) | Hard security invariant against redirect bypass |
| `max_memory_bytes` | `HumanBytes` | `"16MiB"` | `64KiB..=256MiB` | Ceiling on per-invocation Guest linear memory |
| `max_invocation_timeout` | `HumanDuration` | `"5s"` | Exact multiple of `1ms`, `5ms..=60s` | Ceiling on per-invocation timeout |
| `max_host_io_calls` | `u32` | `8` | `0..=128` | Ceiling on host I/O calls per invocation |
| `max_host_alloc_bytes` | `HumanBytes` | `"4MiB"` | `1KiB..=64MiB` | Ceiling on host-side allocation bytes |
| `max_log_entries` | `u32` | `32` | `0..=512` | Ceiling on log entries per invocation |
| `max_log_bytes` | `HumanBytes` | `"8KiB"` | `0B..=256KiB` | Ceiling on total log bytes per invocation |
| `max_artifact_bytes` | `HumanBytes` | `"4MiB"` | `1KiB..=16MiB` | Ceiling on single WASM artifact size |
| `max_staging_bytes` | `HumanBytes` | `"16MiB"` | `max_artifact_bytes..=256MiB` | Ceiling on total local staging disk bytes |
| `max_retained_artifacts` | `usize` | `8` | `1..=256` | Ceiling on historical artifacts retained for rollback |

## 6. Cross-section security invariants

Beyond per-field checks, `KastronFileConfig::validate()` enforces six cross-section invariants:

1. When `auth.enabled && auth.require_totp && storage.sqlite_wal.enabled`, `auth.totp_window_steps` must equal `storage.sqlite_wal.totp_window_steps`.
2. When `cluster.enabled`, `cluster.trust_domain` must equal `"kastron"` (matching `spiffe://kastron/` in `kastron-cluster`).
3. When `cluster.enabled && cluster.role == "worker"`, setting `control_bind_addr` or `data_bind_addr` is rejected to preserve zero-inbound Worker sockets.
4. When `deploy.enabled && cluster.enabled && cluster.role == "worker"`, `deploy.capability_ceiling.allowed_env` must equal `cluster.env` and `deploy.capability_ceiling.allowed_node_group` must equal `cluster.node_group`.
5. When `deploy.enabled`, `DeployAgentConfig` is validated against the active `[wasm]` runtime config (if `wasm.enabled = true`) or `WasmRuntimeConfig::default()`.
6. `deploy.trust_root` rejects weak or non-canonical Ed25519 keys, rejects overlapping publisher and authorizer keys, and verifies that non-revoked keys still satisfy both quorum thresholds.

## 7. Complete Rust loading and runtime wiring

The example below loads a TOML or JSON file layered with `KASTRON__*` process environment variables and converts it into concrete runtime configuration structs across the workspace:

```rust
use std::sync::Arc;

use kastron::{AccessPolicy, KastronApp, try_init_logging};
use kastron_cluster::{
    ClusterProtocolLimits, ClusterTransportConfig, MasterTlsConfig, WorkerTlsConfig,
};
use kastron_config::{ClusterRoleChoice, ConfigLoader, KastronFileConfig};
use kastron_deploy::{DeployAgent, DeployWorkerHandler};
use kastron_pilot_hx::{HxApiKeyTotpVerifier, PilotConfig, RuntimeProfile, SqliteWalStorage};
use kastron_plugin_wasm::{HostIoProvider, WasmRuntime};

pub async fn bootstrap_from_config(
    config_path: &str,
    host_io: Arc<dyn HostIoProvider>,
    master_tls: Option<MasterTlsConfig>,
    worker_tls: Option<WorkerTlsConfig>,
) -> Result<(), Box<dyn std::error::Error>> {
    // 1. Load file + KASTRON__* process env overrides (uses vars_os() to ignore unrelated non-UTF-8 vars)
    let file_cfg: KastronFileConfig = ConfigLoader::new()
        .load_file_with_process_env(config_path)?;

    // 2. Initialize structured non-blocking logging ([logging])
    let _log_handle = if let Some(logging_cfg) = file_cfg.to_logging_config()? {
        Some(try_init_logging(logging_cfg)?)
    } else {
        None
    };

    // 3. Build core KastronConfig and general RuntimeProfile ([server] + [timeouts])
    let bind_addr = file_cfg.server.parsed_bind_addr()?;
    let kastron_cfg = file_cfg.to_kastron_config()?;
    let runtime_profile: RuntimeProfile = file_cfg.to_runtime_profile()?;
    let _ = (bind_addr, runtime_profile.worker_threads);

    let mut app_builder = KastronApp::builder()
        .max_body_bytes(kastron_cfg.max_body_bytes)
        .header_read_timeout(kastron_cfg.header_read_timeout)
        .body_read_timeout(kastron_cfg.body_read_timeout)
        .handler_header_timeout(kastron_cfg.handler_header_timeout)
        .stream_idle_timeout(kastron_cfg.stream_idle_timeout)
        .max_concurrency(kastron_cfg.max_concurrency)
        .max_connections(kastron_cfg.max_connections)
        .max_wait_queue(kastron_cfg.max_wait_queue);

    // 4. Optionally mount OpenAPI 3.1 spec and docs ([openapi], including summary/servers/route_ids)
    if let Some(openapi_cfg) = file_cfg.to_openapi_config(AccessPolicy::Public)? {
        app_builder = app_builder.mount_openapi(openapi_cfg);
    }

    // 5. Optionally read hot-reload ([reload]) and authentication ([auth]) policies
    let _reload_cfg = file_cfg.to_reload_config()?;
    let _api_key_source = file_cfg.to_api_key_header_source()?;
    let hx_auth_policy = file_cfg.to_hx_auth_policy()?;

    // 6. Optionally open PilotConfig, SQLite WAL storage, and HxApiKeyTotpVerifier ([storage.sqlite_wal])
    if let Some(pilot_cfg) = file_cfg.to_pilot_config()? {
        let pilot_cfg: PilotConfig = pilot_cfg;
        let storage = Arc::new(SqliteWalStorage::open(pilot_cfg.storage.clone())?);
        if let Some(policy) = hx_auth_policy {
            let _verifier = HxApiKeyTotpVerifier::new(storage, policy);
        }
    }

    let _app = app_builder.build()?;

    // 7. Optionally construct stateless WASM runtime and default capabilities ([wasm])
    if let Some(wasm_cfg) = file_cfg.to_wasm_runtime_config()? {
        let _wasm_runtime = WasmRuntime::new(wasm_cfg)?;
        let _default_caps = file_cfg.to_wasm_default_capabilities()?;
    }

    // 8. Optionally retrieve managed IPC sidecar plugin configs ([ipc])
    if let Some(ipc_plugins) = file_cfg.to_ipc_plugin_configs()? {
        let _plugin_count = ipc_plugins.len();
    }

    // 9. Optionally build dual-channel cluster transport, protocol limits, and Master/Worker configs ([cluster])
    if let Some(cluster_transport) = file_cfg.to_cluster_transport_config()? {
        let _transport: ClusterTransportConfig = cluster_transport;
        let _limits: Option<ClusterProtocolLimits> = file_cfg.to_cluster_protocol_limits()?;
        match file_cfg.cluster.role {
            ClusterRoleChoice::Master => {
                if let Some(tls) = master_tls {
                    let _master_cfg = file_cfg.to_master_cluster_config(tls, None)?;
                }
            }
            ClusterRoleChoice::Worker => {
                if let Some(tls) = worker_tls {
                    let _worker_cfg = file_cfg.to_worker_cluster_config(tls, None)?;
                }
            }
        }
    }

    // 10. Optionally initialize signed remote DeployAgent and Worker handler ([deploy])
    if let Some(trust_root) = file_cfg.to_deploy_trust_root()? {
        let ceiling = file_cfg
            .to_deploy_capability_ceiling()?
            .expect("deploy enabled");
        let agent_cfg = file_cfg
            .to_deploy_agent_config()?
            .expect("deploy enabled");
        let handler_cfg = file_cfg
            .to_deploy_worker_handler_config()?
            .expect("deploy enabled");

        let (agent, _recovery) = DeployAgent::open_and_recover(
            &file_cfg.deploy.state_dir,
            trust_root,
            ceiling,
            host_io,
            agent_cfg,
        )
        .await?;
        let _worker_handler = DeployWorkerHandler::new(Arc::new(agent), handler_cfg)?;
    }

    Ok(())
}
```
