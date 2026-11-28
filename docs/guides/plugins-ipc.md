English | [简体中文](plugins-ipc.zh-CN.md)

# Out-of-process IPC sidecar plugins

`kastron-plugin-ipc` runs untrusted multi-tenant plugins, third-party executables, or native C/C++ workloads in separate low-privilege OS child processes over a versioned binary framing protocol (`KRIP` v1) with supervisor heartbeats, exponential-backoff restarts, and a post-handshake circuit breaker.

## Platform support and `unsafe` boundary

- Windows-first support: `kastron-plugin-ipc` currently targets Windows (`x86_64-pc-windows-msvc`), emitting an explicit `compile_error!` on non-Windows targets. Future releases will extend the same platform trait layer to Linux using `0600` Unix Domain Sockets, `SO_PEERCRED` peer verification, dedicated low-privilege UID/GID credentials, and cgroup/prctl process-tree cleanup.
- Narrow `unsafe` boundary: Across the entire Kastron workspace, `unsafe` code is permitted only inside `crates/kastron-plugin-ipc/src/platform/{windows_ffi,windows_ffi_process}.rs` to invoke Win32 Named Pipe SDDL, token restriction, handle-list, and Job Object syscalls (`unsafe_op_in_unsafe_fn = "deny"` with RAII handle guards). Every sibling module (`config`, `error`, `protocol`, `sidecar`, `supervisor`, and `gateway`) carries `#[forbid(unsafe_code)]`.

## Windows OS sandbox and transport defenses

`SidecarLauncher` and `SecurePipeServer` layer ten OS-level controls around each sidecar process:

| Defense layer | Win32 mechanism | Threat mitigated |
| --- | --- | --- |
| Unpredictable local pipe | `\\.\pipe\kastron-ipc-<plugin>-<32_hex>` generated from 128 bits of `BCryptGenRandom` entropy | Prevents pipe name prediction and collisions |
| Single-instance anti-squatting | `FILE_FLAG_FIRST_PIPE_INSTANCE` + `max_instances(1)`; rejected or cancelled handshakes destroy the pipe and rotate to a new random name | Blocks local pipe squatting and reuse races |
| Local-only transport | `PIPE_REJECT_REMOTE_CLIENTS` | Blocks cross-host SMB named-pipe connections |
| Protected minimal SDDL DACL + MIC | `D:P(A;;GA;;;<host_sid>)S:(ML;;NW;;;LW)`; external mode adds `(A;;0x0012019b;;;<allowed_sid>)` without `FILE_CREATE_PIPE_INSTANCE` | Blocks `Everyone`, `Anonymous`, `Network`, and Untrusted integrity processes while permitting Low Integrity read/write |
| Mutual kernel peer verification | Host checks `GetNamedPipeClientProcessId` (`ExactPid`) or `ImpersonateNamedPipeClient` + `OpenThreadToken` (`AllowedSid`); sidecar checks `GetNamedPipeServerProcessId` (`expected_host_pid`) before sending `Hello` | Prevents rogue processes from connecting and fake hosts from stealing session tokens |
| Explicit handle allowlisting | `bInheritHandle = FALSE` by default; `DuplicateHandle` + `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` under a global spawn lock | Eliminates accidental handle inheritance across concurrent spawns |
| One-shot `stdin` bootstrap | Host writes `Zeroizing` `SidecarBootstrap` JSON (`<= 4096 B`) over an anonymous pipe and closes the write handle; sidecar closes `stdin` immediately after reading and zeroizes buffers | Keeps pipe names and 256-bit tokens out of command-line arguments and PEB environment blocks |
| Low Integrity restricted token | `CreateRestrictedToken(DISABLE_MAX_PRIVILEGE)` + `TokenIntegrityLevel` `S-1-16-4096` (RID `0x1000`) + `CreateProcessAsUserW` | Blocks writes to Medium Integrity host directories (`PermissionDenied`) and blocks opening host process handles (`PROCESS_VM_READ`/`WRITE`, `PROCESS_CREATE_THREAD`) |
| Anti-TOCTOU binary lock and SHA-256 | `ensure_no_reparse_points` rejects NTFS junctions and symlinks along the path chain; opens binary with `FILE_SHARE_READ` only while computing `expected_sha256` and holds the lock until `CreateProcessAsUserW` returns | Eliminates check-to-exec binary swap attacks |
| Atomic Job Object process tree | Spawns with `CREATE_SUSPENDED`, attaches to `CreateJobObjectW` (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, memory cap, `active_process_limit`), then calls `ResumeThread`; teardown polls `JobObjectBasicAccountingInformation` until `ActiveProcesses == 0` | Prevents pre-assignment child escape, caps memory/fork bombs, and guarantees zero surviving grandchild processes |

### Privilege modes and environment isolation

`PluginConfig` supports two `PrivilegeMode` settings:

- `PrivilegeMode::RestrictedCurrentUser` (default): Host spawns and supervises the sidecar under a restricted Low Integrity token (`S-1-16-4096`). The plugin executable path must be absolute, free of `..` or reparse points, and located outside the writable `working_dir` (which receives `S:(ML;OICI;NW;;;LW)` so the sidecar can write scratch files only inside its own directory).
- `PrivilegeMode::ExternalLowPrivilegeSid { allowed_sid }`: Connects to an external sidecar running under a dedicated low-privilege Windows service account. `validate_allowed_peer_sid` rejects broad or built-in group SIDs (`S-1-1-0`, `S-1-5-2`, `S-1-5-7`, `S-1-5-11`, `S-1-5-32-*`), isolating kernel object ACLs across user accounts (including blocking same-user `PROCESS_TERMINATE`).

By default, the child environment block is wiped clean (zero host `USERPROFILE`, `APPDATA`, or secret variables leak into the sidecar) and populated solely from `ResourcePolicy::allowed_env`, with `inherit_stdio = false`.

## Binary framing protocol v1 (`KRIP`) and header boundaries

Host and sidecar communicate full-duplex over a fixed 20-byte header followed by `PAYLOAD_LEN` bytes:

```text
 0       4       6       7       8               16              20
 +-------+-------+-------+-------+---------------+---------------+
 | MAGIC |  VER  | TYPE  | FLAGS |  REQUEST_ID   |  PAYLOAD_LEN  |
 | "KRIP"|   1   |  1B   |   0   |      8B       |      4B       |
 +-------+-------+-------+-------+---------------+---------------+
 |                   PAYLOAD (PAYLOAD_LEN bytes)                 |
 +---------------------------------------------------------------+
```

Protocol invariants:

- Eight v1 `FrameType` variants: `Hello`, `HelloAck`, `Ping`, `Pong`, `InvokeRequest`, `InvokeResponse`, `Cancel`, and `Shutdown`. Control frames (`Hello`, `HelloAck`, `Shutdown`) require `request_id == 0`; `Cancel` requires `request_id != 0`; `InvokeResponse` allows status codes `200..=599` only (forbidding `1xx`).
- Pre-allocation OOM guard and full `1 MiB` payload headroom: Both peers validate the 20-byte header and `payload_len <= max_frame_bytes` before allocating payload buffers. `DEFAULT_MAX_FRAME_BYTES` is `1 MiB + 64 KiB` (`1088 KiB`), leaving `64 KiB` of header/metadata headroom above `DEFAULT_MAX_BODY_BYTES = 1 MiB` (hard ceiling `HARD_MAX_FRAME_BYTES = 16 MiB`). Outbound requests run `encode_frame_checked` before transmission: a single oversized request fails immediately with `IpcError::FrameTooLarge` (`413 Payload Too Large`) while keeping the active sidecar session and sibling in-flight requests intact.
- One-time `ScopedSessionToken`: Generated from 256 bits of `BCryptGenRandom` into `Zeroizing<[u8; 32]>`, compared via `subtle::ConstantTimeEq`, and consumed atomically once during handshake (`consume_for_handshake`). Replaying a token returns `IpcError::TokenReplayed` immediately.
- Request and response header scrubbing: Authentication executes inside Kastron's `AuthGate`. Only headers listed in `ProtocolBudgets::allowed_request_headers` (default `["accept", "content-type", "x-request-id"]`) plus a read-only `CallerSnapshot { subject, scheme, scopes }` cross into the sidecar; `authorization`, `proxy-authorization`, `x-api-key`, `cookie`, `x-kastron-*`, `trailer`, and static/dynamic `Connection` hop-by-hop headers cannot be allowlisted. Outbound responses strip hop-by-hop headers, `trailer`, `content-length`, `x-kastron-*`, and `set-cookie` (unless `IpcRouteConfig::with_allow_response_set_cookie(true)` is set).

## Watchdog, circuit breaker, cancellation, and hot reload

`IpcPluginClient` supervises the child lifecycle without risking head-of-line starvation or retry amplification:

- Full-duplex heartbeat watchdog: Sidecars send `Pong` and overload replies over a high-priority control write channel so slow handlers cannot starve heartbeats. The host starts the `heartbeat_timeout` timer (default `15s`, `heartbeat_interval = 5s`) from the actual wire write of each random `nonce` `Ping`. When a sidecar hangs, the supervisor fails in-flight requests, returns concurrency permits, terminates the entire Job Object process tree (`ActiveProcesses == 0`), and restarts with exponential backoff (`200ms` up to `10s`).
- Post-handshake stabilization circuit breaker: Completing a `HelloAck` handshake (`record_handshake_ready`) does not immediately clear failure counters or backoff state; the sidecar must stay healthy across its stabilization window before resetting. A sidecar that handshakes and crashes repeatedly trips `CircuitBreaker` into `BreakerState::Open` (default `5` failures within `30s`, `15s` cooldown), fast-failing traffic with `503 Service Unavailable` and `Retry-After` (`plugin_circuit_open`) while pausing restarts during cooldown.
- Ordered cancellation and zero automatic retries: Dropping a request future while queued removes the entry before wire write; dropping after wire write sends a `Cancel { ClientDisconnected }` frame (or `DeadlineExceeded` on timeout) that wakes `RequestContext::cancelled()` inside the sidecar. Requests already written to the pipe are never automatically retried after a crash, preserving at-most-once safety for non-idempotent `POST` handlers.
- Generation-isolated hot reload (`IpcPluginModule`, `feature = "reload"`): Follows a strict `Fresh -> Active -> Retired` atomic state machine, rejecting reuse of the same `Arc<IpcPluginModule>` across snapshots and terminating the retired generation's sidecar process once in-flight requests finish draining.

## Writing a sidecar binary and mounting it on the host

### Sidecar binary (`SidecarRuntime`)

```rust
use std::sync::Arc;
use kastron_plugin_ipc::{
    InvokeRequest, InvokeResponse, RequestContext, SidecarHandler, SidecarHandlerFuture,
    SidecarRuntime,
};

struct EchoWorker;

impl SidecarHandler for EchoWorker {
    fn handle<'a>(
        &'a self,
        req: InvokeRequest,
        mut ctx: RequestContext,
    ) -> SidecarHandlerFuture<'a> {
        Box::pin(async move {
            tokio::select! {
                _ = ctx.cancelled() => {
                    InvokeResponse::plain(req.request_id, 504, b"cancelled".to_vec())
                }
                () = async {} => {
                    InvokeResponse::plain(req.request_id, 200, req.body)
                }
            }
        })
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Reads one-shot SidecarBootstrap from stdin, closes stdin, verifies host PID, and loops
    SidecarRuntime::run_from_stdin(Arc::new(EchoWorker)).await?;
    Ok(())
}
```

### Host gateway wiring from `kastron.toml`

Enable `[ipc]` in `kastron.toml` (see [`config/kastron.example.en-US.toml`](../../config/kastron.example.en-US.toml) for the full replaceable block) and mount `ipc_proxy_handler`:

```rust
use std::sync::Arc;
use std::time::Duration;
use kastron::{AccessPolicy, KastronApp, RouteSpec};
use kastron_config::ConfigLoader;
use kastron_plugin_ipc::{IpcPluginClient, IpcRouteConfig, ipc_proxy_handler};

pub async fn mount_ipc_sidecar(config_path: &str) -> Result<KastronApp, Box<dyn std::error::Error>> {
    let file_cfg = ConfigLoader::new().load_file_with_process_env(config_path)?;
    let mut plugins = file_cfg
        .to_ipc_plugin_configs()?
        .ok_or("ipc.enabled must be true")?;
    let plugin_cfg = plugins.remove(0);

    let client = Arc::new(IpcPluginClient::start(plugin_cfg)?);
    client.wait_ready(Duration::from_secs(5)).await?;

    let app = KastronApp::builder()
        .route(
            RouteSpec::post("ipc.echo", "/plugins/echo", AccessPolicy::public()),
            ipc_proxy_handler(
                Arc::clone(&client),
                IpcRouteConfig::new().with_timeout(Duration::from_secs(5)),
            ),
        )
        .build()?;

    Ok(app)
}
```

## Related documentation

- [WebAssembly Component Plugins](plugins-wasm.md): Low-overhead in-process Component isolation for trusted first-party code.
- [Hot Reload and Module Lifecycle](hot-reload.md): Draining retired sidecar generations cleanly with `IpcPluginModule`.
- [Configuration Reference](../config/configuration-reference.md): Full `[ipc]`, `protocol_budgets`, `resource_policy`, and `supervisor` field reference.
