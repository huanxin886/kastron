English | [简体中文](architecture.zh-CN.md)

# Architecture

Kastron separates core HTTP/1 protocol enforcement from optional application ergonomics and distributed subsystems. Every inbound request traverses a fixed sequence of wire, edge, admission, timeout, authorization, body-budget, and response-lifecycle boundaries before and after reaching user handlers.

## Request processing pipeline

```mermaid
flowchart TD
    A["TCP Accept & Connection Permit (max_connections)"] --> B["HTTP/1 Wire Framing & Header Read Timeout"]
    B --> C["Edge URI Canonicalization & Header Sanitization"]
    C --> D["Concurrency Admission & Bounded Queue (503 on overload)"]
    D --> E["Handler Header Deadline (504) & Inter-Frame Body Timeout (408)"]
    E --> F["axum::Router Dispatch & Method-Inner AuthGate"]
    F --> G["Effective Body Hard Limit (ValidJson / ValidatedJson / RawRequest)"]
    G --> H["Handler Execution in Scoped Sanitized Panic Guard"]
    H --> I["Two-Phase ErrorRenderer & Response Lease (stream_idle_timeout)"]
```

### 1. HTTP/1 wire framing and edge validation

Before Hyper hands a request to application routing, `KastronServer`'s wire inspector records the exact request-target bytes (`RawRequestTarget`) and rejects framing ambiguities such as simultaneous `Transfer-Encoding` and `Content-Length` headers, malformed `Content-Length` values, oversized header blocks, or chunk-size lines exceeding `16 KiB`.

At the outer `KastronService` edge:

- Any pre-existing internal `http::Extensions` keys (`VerifiedCaller`, `RawRequestTarget`, `RequestId`, `RouteId`, body limit markers) are purged so outer Tower wrappers cannot spoof internal state.
- `validate_request_target` and `Host` checks reject dot-segments (`.`, `..`), empty segments (`//`), backslashes, percent-encoded path separators or NUL bytes (`%2F`, `%5C`, `%00`), `#fragment` suffixes, ASCII control characters, and missing, duplicate, or conflicting `Host` headers with `400 Bad Request`.
- `sanitize_request_headers` strips `x-kastron-*` headers, untrusted proxy identity headers (`x-forwarded-for`, `x-real-ip`, `x-client-ip`, `true-client-ip`, `cf-connecting-ip`), and hop-by-hop fields nominated by `Connection` while protecting framing-critical headers (`Host`, `Content-Length`, `Transfer-Encoding`, `Content-Type`) and recording `ConnectionNominatedProtectedHeaders` for downstream gateways.
- A unique `RequestId` is generated and attached to both request extensions and the outbound `x-request-id` header.

### 2. Connection and concurrency admission

Admission happens at two distinct levels so idle keep-alive sockets cannot starve active requests and slow response consumers cannot bypass concurrency caps.

At the socket layer, `KastronServer` bounds live TCP connections and `101 Switching Protocols` upgraded I/O streams through a connection semaphore (`DEFAULT_MAX_CONNECTIONS = 4096`) tracked in `ServerIoRegistry` with O(1) registration and drop cleanup. At the request layer, `AdmissionController` enforces active execution concurrency (`DEFAULT_MAX_CONCURRENCY = 1024`) plus a bounded waiting queue (`DEFAULT_MAX_WAIT_QUEUE = 1024`). Requests exceeding the queue fail immediately with `503 Service Unavailable` and `Retry-After`, and acquired permits stay bound to `KastronResponseBody` until the response body reaches EOF or the client disconnects.

### 3. Three-tier explicit timeouts and stream reclamation

Rather than wrapping an entire HTTP connection in a single coarse timer, Kastron applies phase-specific deadlines:

1. `header_read_timeout` (default `10s`): enforced at Hyper's HTTP/1 connection layer while reading request headers.
2. `body_read_timeout` (default `15s`): enforced by `RequestBodyTimeoutBody` between consecutive inbound body frames; stalling mid-upload yields `408 Request Timeout`.
3. `handler_header_timeout` (default `30s`): bounds the time a handler may spend before producing response headers; exceeding the deadline yields `504 Gateway Timeout`.

Once response headers are committed, outbound streaming bodies are governed by `stream_idle_timeout` (default `60s`) so stalled downstream readers do not hold concurrency permits or reload leases indefinitely. All configured durations are capped at `MAX_TIMEOUT_DURATION` (`365` days) to prevent `Instant` addition overflow on any platform.

### 4. Method-inner `AuthGate`

Attaching authentication as a router-wide outer middleware breaks HTTP method semantics (turning `405 Method Not Allowed` into `401`) or forces path tables to be duplicated. Kastron instead wraps each matched HTTP method endpoint inside `AuthGateService`:

- Unmatched HTTP methods on a valid path still return native `405 Method Not Allowed` with an accurate `Allow` header.
- Implicit `HEAD` requests routed to a `GET` handler automatically inherit that `GET` route's `AccessPolicy`.
- Authorization runs before any `FromRequest` body extractor reads payload bytes, blocking unauthenticated callers from consuming body memory or JSON CPU.
- Verified identities are stored in the crate-private `VerifiedCallerExt` slot and checked against the optional cross-generation `RevocationLedger`.

### 5. Unified request body ceiling

Each route computes `effective_limit = min(global_max_body_bytes, route_max_body_bytes)` (global default `1 MiB`), pre-checks fixed `Content-Length` headers before body reads, and caps initial buffer preallocation at `64 KiB` so forged `Content-Length` headers cannot trigger large upfront allocations.

All body consumption paths enforce this same ceiling: `ValidJson<T>`, `ValidatedJson<T>`, `RawRequest::into_limited_bytes`, and `RawRequest::into_limited_stream`. `RawRequest` intentionally omits `into_body()` so handlers cannot extract an unguarded Hyper stream.

### 6. Handler execution and scoped panic redaction

Rust invokes the global panic hook before `catch_unwind` catches an unwinding stack. `SanitizedRouteFuture` wraps each synchronous `poll` and cancellation `drop` in a thread-local scope (`install_sanitized_panic_hook`): panics inside request polling or future teardown suppress raw panic payload printing, drop the panic payload inside a bounded `catch_unwind` loop to survive panicking `Drop` implementations, and convert the failure into a generic `500 Internal Server Error`. Panics outside Kastron scopes forward unchanged to the host's previous panic hook.

### 7. Two-phase `ErrorRenderer` and response leases

Errors returned by `KastronError`, extractors, `AuthGate`, protocol rejections, or caught panics attach `KastronErrorMeta` to an empty response. At the outer edge, `finalize_response` invokes the configured `ErrorRenderer` once `RequestId` is available, normalizes `401` `WWW-Authenticate` challenges, and strips `HEAD` bodies while preserving exact `Content-Length` headers where known.

Normal responses, streaming bodies, and `101` upgrades skip buffering and exit wrapped in `KastronResponseBody`, which holds the concurrency permit, telemetry tracker, and active `SnapshotLease` until terminal completion.

## Dependency layering and `unsafe` boundaries

Kastron keeps its default dependency graph narrow so core HTTP services do not pay compile-time or audit costs for unused subsystems.

The core `kastron` crate ships with `default = []`, `#![forbid(unsafe_code)]`, `unsafe_op_in_unsafe_fn = "deny"`, and `clippy::incompatible_msrv = "deny"`. A minimal consumer (`default-features = false`) resolves 53 crates centered on trimmed `axum`, `hyper` (`http1`, `server`), `tokio` (`macros`, `net`, `rt`, `sync`, `time`), `matchit`, and `serde` / `serde_json`, with zero `sha2`, `hmac`, `rustls`, `openssl`, `ring`, `arc-swap`, `yamux`, `wasmtime`, or `rusqlite` in its lockfile.

Six workspace crates (`kastron-macros`, `kastron-config`, `kastron-plugin-wasm`, `kastron-cluster`, `kastron-deploy`, and `kastron-pilot-hx`) also enforce `unsafe_code = "forbid"` across library, example, and test targets. Across the entire workspace, `unsafe` is permitted only in `crates/kastron-plugin-ipc/src/platform/windows_ffi*` to invoke Win32 Named Pipe SDDL, `CreateRestrictedToken` (Low Integrity MIC `S-1-16-4096`), `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`, and Job Object OS primitives. Those FFI modules enforce `unsafe_op_in_unsafe_fn = "deny"` and wrap raw handles in RAII guards, while every sibling module in `kastron-plugin-ipc` (`config`, `error`, `protocol`, `sidecar`, `supervisor`, `gateway`) carries `#[forbid(unsafe_code)]`.

## Extension subsystems

### Lock-free hot reload and module lifecycle (`kastron` `reload` feature)

`ReloadableKastronService` reads the active `RuntimeSnapshot` on the request path via `ArcSwap` without locks. `SnapshotPublisher` serializes candidate publishes through an actor that resolves `KastronModule` dependencies topologically (`on_init`), runs a pre-commit `SnapshotProbe`, appends a sequenced JSONL record to `AuditSink`, swaps the active pointer, and drains retired snapshots.

In-flight requests and `101` upgraded connections hold a `SnapshotLease`. Retired modules run `on_shutdown` in reverse topological order only after leases reach zero (or after `force_cancel_grace` aborts lingering streams; if an unconsumed body handle still outlives grace, module shutdown is safely deferred until final drop). Global concurrency limits and `RevocationLedger` tombstones are shared across generations so snapshot swaps cannot double admission capacity or revive revoked API keys. See [Hot Reload and Module Lifecycle](guides/hot-reload.md).

### Plugin sandboxes: WASM Component vs. IPC sidecars

Kastron provides two distinct plugin runtimes matched to different trust models rather than treating in-process WebAssembly as a universal multi-tenant boundary:

| Dimension | `kastron-plugin-wasm` | `kastron-plugin-ipc` |
| --- | --- | --- |
| Target trust model | First-party or organization-trusted plugins (`TenantTrustLevel::TrustedInProcess`). Explicitly rejects `UntrustedMultiTenant` with `403`. | Untrusted multi-tenant code, third-party binaries, or native C/C++ dependencies requiring OS process isolation. |
| Isolation mechanism | `wasmtime` 32 Component Model (`kastron:plugin@1.0.0` WIT), fresh `Store` per call, `ResourceLimiter`, and dedicated OS-thread `EpochTicker` interruption. | Separate OS child process over 20-byte `KRIP` binary frames; Windows Named Pipe (`FILE_FLAG_FIRST_PIPE_INSTANCE`, `PIPE_REJECT_REMOTE_CLIENTS`, restricted SDDL DACL), Low Integrity token (`S-1-16-4096`), and Job Object memory/process-tree caps. |
| Code loading rule | Accepts raw WASM Component bytes only (`Component::new`); zero `Component::deserialize*` calls anywhere in the workspace. | Verifies executable path against reparse points/junctions and locks the binary (`FILE_SHARE_READ`) during SHA-256 check through `CreateProcessAsUserW`. |
| Credential boundary | `AuthGate` runs in the host; only whitelisted headers and read-only `caller-subject` / `caller-scheme` cross the WIT boundary. | Host strips `authorization`, `x-api-key`, `cookie`, `x-kastron-*`, and hop-by-hop headers, forwarding only a read-only `CallerSnapshot`. |

See [WebAssembly Component Plugins](guides/plugins-wasm.md) and [Out-of-Process IPC Sidecar Plugins](guides/plugins-ipc.md).

### Reverse-tunnel cluster (`kastron-cluster`)

`kastron-cluster` connects zero-inbound Worker nodes to a reachable Master gateway. Workers open no listening ports and dial two separate TLS 1.3 connections to the Master: a control channel (`ALPN kastron-ctrl/1`, default `16` streams / `4 MiB` window) and a data channel (`ALPN kastron-data/1`, default `64` streams / `16 MiB` window). Separating TCP sockets prevents large or slow-reading HTTP data streams from delaying control heartbeats at the kernel socket buffer layer (quantified in [Benchmarks](benchmarks.md)).

Both sides enforce TLS 1.3 with 0-RTT and session resumption disabled, validate SPIFFE URIs (`spiffe://kastron/...`) and deployment environments, and bind channel pairs atomically under a monotonic `SessionEpoch`. Dispatch decisions rely on Master-observed in-flight counts, EWMA latency, and consecutive transport failures rather than trusting Worker self-reports. When an operator revokes a node or certificate digest, `ClusterRevocationHub` executes a three-step sequence that blocks new handshakes, invalidates active `DispatchLease` handles across all reload generations, and aborts live Yamux channels immediately.

The `KRCL` v1 wire protocol carries only session pairing, heartbeats, drain coordination, and bounded HTTP/1.1 request/response forwarding. It contains no remote code loading or host command primitives.

### Signed remote deployment (`kastron-deploy`)

`kastron-deploy` layers remote WASM Component lifecycle management over standard cluster data streams while treating the transport (including the Master node itself) as untrusted. Each Worker holds an offline-style `LocalTrustRoot` with disjoint Ed25519 key sets and thresholds for `artifact_publishers` (signing canonical `ArtifactManifest` JSON) and `deployment_authorizers` (signing `DeploymentAuthorization` envelopes bound to both `artifact_sha256` and `manifest_sha256` with domain-separated prefixes and strict TTLs). Compromising the cluster tunnel cannot forge a deployment without threshold signatures from both roles.

Requested memory, host allocation, I/O counts, invocation timeouts, KV key-segment prefixes, and outbound HTTP `(scheme, host, port)` allowlists are intersected against the Worker's non-widening `LocalCapabilityCeiling`; manifests exceeding the ceiling are rejected outright. Each activated deployment builds a dedicated bounded `WasmRuntime`, runs an activation probe without contending with live traffic, commits state transitions through an uninterruptible atomic journal (`DeployJournalStore`) with two-tier artifact retention, and swaps `Arc<ActiveGeneration>` slots so in-flight requests finish cleanly without `502` cutover errors. See [Reverse-Tunnel Cluster and Signed Deployment](guides/cluster-and-deploy.md).
