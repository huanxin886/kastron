English | [简体中文](plugins-wasm.zh-CN.md)

# WebAssembly Component plugins

`kastron-plugin-wasm` runs stateless WebAssembly Component plugins inside the host process on `wasmtime` 32 with `#![forbid(unsafe_code)]`, a narrow versioned WIT interface (`kastron:plugin@1.0.0`), fresh per-call `Store` isolation, six-dimensional resource budgets, and cancellable async host I/O.

## Trust boundary and `UntrustedMultiTenant` rejection

In-process WebAssembly shares the host process address space, Cranelift compilation threads, and CPU microarchitectural state. Kastron therefore scopes `kastron-plugin-wasm` strictly to first-party or audited organization code (`TenantTrustLevel::TrustedInProcess`):

- Passing `TenantTrustLevel::UntrustedMultiTenant` to compilation or execution entrypoints fails immediately with `WasmError::RequiresOsProcessIsolation` (mapped to a redacted `403 Forbidden` HTTP response without leaking internal plugin IDs). Run untrusted third-party or multi-tenant workloads in [`kastron-plugin-ipc`](plugins-ipc.md), which enforces OS process, token, and Job Object boundaries.
- Zero precompiled machine-code deserialization: Across the entire workspace, there are zero calls to `Component::deserialize*`. `WasmRuntime` accepts only raw WebAssembly Component bytes and compiles them online through `Component::new(&engine, &wasm_bytes)` inside a bounded `spawn_blocking` pool.

## Versioned WIT `kastron:plugin@1.0.0` contract

Plugins target `crates/kastron-plugin-wasm/wit/kastron-plugin-v1.wit` and are checked for exact package and interface version compatibility before linking. No WASI filesystem, raw socket, or host environment interfaces are linked:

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

All `host-api` imports default to deny-all (`PluginCapabilities::deny_all()`). When `allow_clock` is `false`, `now-unix-ms` deterministically returns `0`.

## Zero-heap WIT cursor preflight and SSRF defenses

A buggy or malicious Guest component can construct a WIT `list<header>` whose entries alias the same linear-memory string slice thousands of times, turning a tiny Guest buffer into multi-gigabyte host heap allocations during naive `Lift` deserialization.

`kastron-plugin-wasm` blocks this amplification before allocating on the host heap:

- Zero-heap cursor preflight: Both Guest `handle` return values (`plugin-response` and `plugin-error`) and `host-api` inputs (`log`, `kv-get`, `http-call`) inspect borrowed `WasmStr` and `WasmList` cursors first, verifying header counts (`max_headers`), aggregate borrowed byte lengths (`max_header_bytes`, `max_response_body_bytes`), `PluginError` bounds (`code <= 128 B`, `message <= 1024 B`), and remaining `max_host_alloc_bytes` before copying bytes into Rust `String` or `Vec<u8>` buffers.
- KV key validation: `kv-get` validates canonical key syntax (`validate_kv_key`) before checking `allowed_kv_prefixes`, then passes the caller's remaining allocation budget as `max_value_bytes` to `HostIoProvider`.
- Outbound HTTP allowlist and SSRF filtering: `http-call` charges `max_host_handles`, `max_host_io_calls`, and request allocation quota up front, then validates the target URL against `allowed_http_hosts`. Host-only entries (such as `"api.example.com"`) permit only the scheme's default port (`80` for `http`, `443` for `https`); non-default ports require an explicit `"host:port"` entry (`1..=65535`). Before connecting, async `DnsResolver` results are checked against `is_forbidden_ip` unless `allow_private_ips = true`, blocking loopback, RFC 1918 private ranges, link-local, CGNAT, ULA, IPv4-mapped IPv6, and RFC 6890 transition/reserved prefixes (`64:ff9b::/96`, `64:ff9b:1::/48`, `2002::/16`, `2001::/23`, `100::/64`). Redirect following defaults to `false` so an allowed host cannot 3xx-redirect into internal networks.

## Six-dimensional resource budgets

Every `WasmRuntime` enforces six orthogonal resource budgets with hard upper bounds:

| Dimension | Fields (`WasmResourceLimits`) | Defaults | Hard caps | Enforcement and HTTP mapping |
| --- | --- | --- | --- | --- |
| 1. Compilation and cache | `max_component_bytes`, `max_concurrent_compiles`, `max_compile_wait_queue`, `max_compile_queued_bytes`, `compile_timeout`, `max_cached_components`, `max_cached_component_bytes` | `4 MiB`, `2`, `16`, `32 MiB`, `10s`, `64`, `64 MiB` | `16 MiB`, `16`, `256`, `512 MiB`, `60s`, `1024`, `1 GiB` | Unified single-lock `CompileRegistry` deduplicates concurrent compiles of the same SHA-256 (singleflight) and holds compile permits until `spawn_blocking` exits. Oversized binaries map to `413`, queue saturation to `503 + Retry-After`, compile timeout to `504`. |
| 2. Invocation admission | `max_concurrent_invocations`, `max_wait_queue` | `32`, `64` | `1024`, `4096` | Bounded semaphore plus atomic queue-slot guard; saturation returns `503 + Retry-After`. |
| 3. Guest memory and tables | `max_memory_bytes`, `max_table_elements`, `max_instances`, `max_tables`, `max_memories` | `16 MiB`, `1024`, `8`, `8`, `4` | `256 MiB`, `65536`, `64`, `64`, `16` | Fresh `Store` per call with `InvocationLimiter` (`ResourceLimiter`); growth violations terminate the call and return `502 Bad Gateway`. |
| 4. Host memory and I/O | `max_host_alloc_bytes`, `max_host_handles`, `max_host_io_calls`, `max_log_entries`, `max_log_bytes` | `4 MiB`, `16`, `8`, `32`, `8 KiB` | `64 MiB`, `256`, `128`, `512`, `256 KiB` | `HostBudgetTracker` and RAII `HostHandleGuard` meter host buffers and active handles; violations return `host-error::quota-exceeded`. |
| 5. HTTP framing and status | `max_request_body_bytes`, `max_response_body_bytes`, `max_headers`, `max_header_bytes` | `1 MiB`, `1 MiB`, `64`, `16 KiB` | `16 MiB`, `16 MiB`, `256`, `128 KiB` | Oversized requests return `413`; chunked trailers return `501`; response status codes outside `200..=599` or oversized responses return `502`. `HEAD` responses preserve exact `Content-Length` on non-empty plugin bodies while returning `UnknownLengthEmptyBody` (omitting `Content-Length`) when the plugin returns an empty body; `204`/`304` strip body and length; `205` emits `Content-Length: 0`. |
| 6. Wall-clock and Epoch | `epoch_tick_interval`, `default_invocation_timeout`, `host_io_call_timeout` | `10ms`, `5s`, `1s` | `1ms..=1s`, `60s`, `30s` | Single monotonic `Instant` deadline spans body read, queue wait, Guest execution, and host I/O. A dedicated OS thread (`EpochTicker`) preempts tight CPU loops and stays alive during `runtime.shutdown()` until `active_invocations == 0`. Timeouts return `504`. |

## `OnDemand` vs. `Pooling` allocation strategies

Every invocation builds a fresh `wasmtime::Store<InvocationState>` that is dropped immediately when the call completes, traps, times out, or cancels, leaving zero linear-memory, global, or function-table residue across requests.

`WasmRuntimeConfig` supports two `AllocationStrategy` modes:

- `AllocationStrategy::OnDemand` (default): Allocates and unmaps Guest linear memory and tables per invocation. Best suited for low-concurrency services or memory-constrained nodes where idle RAM matters more than microsecond instantiation overhead.
- `AllocationStrategy::Pooling(PoolingConfig)`: Pre-allocates reusable virtual memory and instance slots via Wasmtime's pooling allocator while still resetting memory, globals, and tables cleanly between calls. To prevent pool starvation behind the invocation semaphore, `WasmRuntimeConfig::validate()` enforces:
  - `total_component_instances >= limits.max_concurrent_invocations`
  - `total_stacks >= limits.max_concurrent_invocations`
  - `total_memories >= limits.max_concurrent_invocations`
  - `total_tables >= limits.max_concurrent_invocations`
  - `max_memory_size >= limits.max_memory_bytes`
  - `table_elements >= limits.max_table_elements`

## Cancellable async host I/O and protected-route header allowlisting

When mounting a plugin onto Kastron via `wasm_proxy_handler` or `wasm_proxy_handler_by_registration`:

- Immediate drop cancellation: Each gateway call wraps execution in a `CancelOnDropFuture` paired with a `CancellationToken`. If the downstream HTTP client disconnects or the handler deadline fires, dropping the future immediately cancels in-flight `HostIoProvider` futures (such as a slow `http-call`) or queued invocation waiters, reclaiming concurrency and queue slots without waiting for upstream timeouts. Individual host calls are also bounded by `host_io_call_timeout` independently of `default_invocation_timeout`.
- Credential isolation on protected routes: Authentication runs entirely in the host's method-inner `AuthGate`. `WasmRouteConfig` defaults to `RequestHeaderForwardPolicy::SafeAuto`: whenever a route carries a `VerifiedCaller`, only seven safe headers (`accept`, `accept-language`, `content-type`, `x-request-id`, `traceparent`, `tracestate`, `user-agent`) plus explicit `extra_allowed_headers` cross into WIT, while `caller-subject` and `caller-scheme` are passed as read-only fields. Custom authentication headers (such as `X-Custom-Corp-Key`), static forbidden headers (`authorization`, `cookie`, `x-api-key`, `x-kastron-*`), dynamic `Connection` hop-by-hop tokens, and headers recorded in `ConnectionNominatedProtectedHeaders` (such as `Connection: content-type`) are stripped before reaching the component. `Set-Cookie` on plugin responses is stripped unless `with_allow_response_set_cookie(true)` is enabled.

## Generation-isolated hot reload (`WasmPluginModule`)

With the `reload` feature enabled on `kastron-plugin-wasm`, `WasmPluginModule` integrates WASM plugins into `SnapshotPublisher` without cross-generation collisions:

- Calling `WasmRuntime::compile_and_register_handle` allocates a unique monotonic `RegistrationId(u64)` wrapped in an RAII `PluginRegistrationHandle` rather than overwriting logical string names in place.
- `WasmPluginModule` enforces a one-way `Fresh -> Active -> Retired` atomic state machine that rejects reusing the same `Arc<WasmPluginModule>` across multiple snapshots.
- You can construct `WasmPluginModule::new(runtime_config)` for an exclusive per-snapshot `WasmRuntime`, or `WasmPluginModule::with_shared_runtime(Arc::clone(&runtime))` to share one Cranelift compilation cache and pooling allocator across snapshots. In shared-runtime mode, candidate initialization never mutates active routes on the live generation, failed or cancelled candidate builds drop their `PluginRegistrationHandle` guards cleanly, and retiring `v1` unregisters only `v1`'s `RegistrationId` handles without shutting down the shared `WasmRuntime`.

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

    // Keep `reg_handle` alive for as long as the route serves traffic (or use WasmPluginModule).
    std::mem::forget(reg_handle);
    Ok(app)
}
```

In production services, store `PluginRegistrationHandle` in your application state or register plugins via `WasmPluginModule` so handles release deterministically when a snapshot retires.

## Related documentation

- [Out-of-Process IPC Sidecar Plugins](plugins-ipc.md): OS-level process sandboxing for untrusted multi-tenant code and native binaries.
- [Reverse-Tunnel Cluster and Signed Deployment](cluster-and-deploy.md): Remote Ed25519-signed WASM Component rollouts and local capability ceilings (`kastron-deploy`).
- [Configuration Reference](../config/configuration-reference.md): Full `[wasm]`, `[wasm.pooling]`, `[wasm.limits]`, and `[wasm.default_capabilities]` reference.
