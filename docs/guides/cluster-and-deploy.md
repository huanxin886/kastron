English | [简体中文](cluster-and-deploy.zh-CN.md)

# Reverse-tunnel cluster and signed deployment

`kastron-cluster` and `kastron-deploy` divide distributed request routing and remote code delivery into two strictly separated layers:

- `kastron-cluster` connects zero-inbound Worker nodes to a reachable Master gateway over dual physical mTLS 1.3 + Yamux tunnels (`KRCL` v1), carrying only session lifecycle frames and bounded HTTP/1.1 traffic.
- `kastron-deploy` runs on Worker nodes on top of standard cluster data streams while treating the entire transport (including the Master node) as untrusted, requiring dual-role Ed25519 threshold signatures and enforcing a non-widening local capability ceiling before compiling raw WebAssembly Components.

Both crates enforce `#![forbid(unsafe_code)]`.

## Part 1: Reverse-tunnel cluster (`kastron-cluster`)

### Mandatory mTLS 1.3, SPIFFE identities, and live rotation

Every cluster connection enforces mutual TLS 1.3 with zero downgrade or replay shortcuts:

- TLS 1.3 only, 0-RTT and resumption disabled: Both `MasterTlsConfig` and `WorkerTlsConfig` disable early data (`max_early_data_size = 0`, `enable_early_data = false`) and session tickets/resumption (`NoServerSessionStorage`, `Resumption::disabled()`), forcing a full TLS 1.3 handshake on every connect and reconnect.
- Role-locked SPIFFE URI SANs: Certificates must carry a URI Subject Alternative Name formatted as `spiffe://kastron/<env>/<role>/<node_id>` (`SPIFFE_PREFIX = "spiffe://kastron/"`). `RevokingClientCertVerifier` on the Master accepts only `NodeRole::Worker` within `expected_environment`, while `RevokingServerCertVerifier` on the Worker requires WebPKI `ServerName` match, `NodeRole::Master`, matching environment, and identical Master `NodeIdentity` across both control and data sockets.
- Runtime certificate rotation and expiry cutoff: `DynamicTlsMaterial::rotate(&TlsCertBundle)` verifies public/private key pairing (`keys_match()`), SPIFFE role consistency, and non-expiration before atomically publishing a new `TlsMaterialSnapshot`. Both Master and Worker monitor `not_after_unix` on active sessions and call `abort_immediately()` as soon as either peer's leaf certificate expires.

### Dual physical Yamux channels and zero-inbound Workers

Workers open zero listening sockets (`control_bind_addr` and `data_bind_addr` are rejected on Worker configs) and dial outbound to two distinct TCP ports on the Master:

| Channel | ALPN | Default streams / window | Wire traffic |
| --- | --- | --- | --- |
| Control channel | `kastron-ctrl/1` | `16` streams / `4 MiB` | `SessionBind`, `SessionActivate`, `Heartbeat`, `HeartbeatAck`, `DrainNode`, `ResumeNode`, `SessionClose` |
| Data channel | `kastron-data/1` | `64` streams / `16 MiB` | `TunnelRequest`, `TunnelResponse`, `TunnelCancel` |

Running control and data over separate TCP connections prevents large HTTP bodies or slow downstream readers from stalling `Heartbeat` frames behind kernel socket send buffers (measured in [Benchmarks](../benchmarks.md)).

Session pairing and routing follow four invariants:

1. Control-first pairing and monotonic `SessionEpoch`: A Worker binds its control channel first; unsolicited data channels without a pending control reservation are rejected. Each paired session receives a globally monotonic `SessionEpoch(u64)`, and every heartbeat, disconnect, or eviction callback checks `(node_id, session_id, session_epoch)` so late close events from a superseded connection never evict a newly paired session and late heartbeats never resurrect an expired lease.
2. Persistent control-frame reader: Both peers read control frames on a dedicated task feeding a bounded `mpsc` channel, preventing `tokio::select!` heartbeat ticks from dropping partially read TLS records.
3. Master-observed scheduling: Dispatch selection uses Master-measured in-flight counts, EWMA latency, and consecutive transport failures rather than trusting Worker-reported `observed_inflight` or `cpu_milli` fields.
4. Bounded `KRCL` v1 framing and header sanitization: Every frame begins with a 20-byte big-endian header (`MAGIC = "KRCL"`, version `1`), capping control frames at `64 KiB` and data frames at `16 MiB` before allocating payload buffers. Before entering the tunnel, `SupportMatrix::v1_frozen()` rejects `Upgrade`, WebSocket, `SSE` (`text/event-stream`), and declared or actual chunked `Trailers` with `501 Not Implemented` (or configurable `426` for upgrades). `RequestHeaderPolicy::strict()` strips raw entry credentials (`authorization`, `cookie`, `x-api-key`, `proxy-authorization`, `x-kastron-*`, and hop-by-hop headers), forwarding only a read-only `TunnelCaller` derived from `AuthGate`. Client budget violations return `413 Payload Too Large`, whereas oversized Worker responses return `502 Bad Gateway` without tearing down the tunnel. Once request bytes begin streaming, failed requests are never auto-retried onto another Worker.

### Fixed-port hot reload and cross-generation `ClusterRevocationHub`

With the `reload` feature enabled on `kastron-cluster`, a Master gateway can hot-swap `RuntimeSnapshot` generations without dropping bound cluster ports by sharing `SharedClusterListeners::bind(control_addr, data_addr)` and a single `ClusterRevocationHub` across `MasterClusterModule` instances.

`MasterCluster::revocations()` exposes only a read-only `RevocationReader`. All revocation writes go through `ClusterRevocationHub::revoke_node(node_id)` or `revoke_cert_sha256(fingerprint)`, which execute an atomic three-step sequence across all live reload generations:

1. Append the node ID or certificate SHA-256 digest to the shared `RevocationList` and increment the revocation generation so new mTLS handshakes fail immediately.
2. Sweep every registered `NodeDirectory` (both active and draining snapshots), marking matching sessions `Revoked` so new dispatches fail with `503 Service Unavailable` + `Retry-After` and already-acquired `DispatchLease` handles fail `check_usable()` before opening streams or delivering responses.
3. Invoke `YamuxHandle::abort_immediately()` on both control and data channels to abort in-flight slow streams within milliseconds.

## Part 2: Signed remote deployment (`kastron-deploy`)

### Untrusted transport and `DeployWorkerHandler` bridge

`kastron-deploy` adds zero control-plane opcodes to `KRCL`. Instead, `DeployWorkerHandler` implements `kastron_cluster::WorkerHandler`, reserving a sanitized admin namespace (default `"/__kastron_deploy/apply"`, rejecting `..`, `.`, `//`, `\`, control characters, and percent-encoded path separators with `400`) while routing business prefixes to active `DeploymentScope` slots. Compromising the Master node or replaying tunnel traffic cannot load code or widen permissions on a Worker.

### TUF-style dual-role `LocalTrustRoot`

Each Worker holds a local `LocalTrustRoot` with two strictly disjoint Ed25519 key sets:

- `artifact_publishers`: Signs canonical JSON `ArtifactManifest` documents (`DOMAIN_ARTIFACT_MANIFEST_V1 = b"KASTRON-DEPLOY-ARTIFACT-MANIFEST-V1\0"`), attesting to `artifact_id`, `artifact_version`, `artifact_sha256`, `artifact_size_bytes`, `wit_interface` (`"kastron:plugin/host-api@1.0.0"`), `requested_capabilities`, and `requested_limits`.
- `deployment_authorizers`: Signs canonical JSON `DeploymentAuthorization` envelopes (`DOMAIN_DEPLOYMENT_AUTHORIZATION_V1 = b"KASTRON-DEPLOY-AUTHORIZATION-V1\0"`), binding target `DeploymentScope { env, node_group, module_id }`, monotonic `sequence`, and `DeployAction` (`Activate`, `Rollback`, `Start`, or `Stop {}`).

Key and signature verification rules:

- Public keys must use canonical RFC 8032 Ed25519 encoding (`y < 2^255 - 19`), pass `!verifying_key.is_weak()`, and satisfy `1 <= threshold <= min(keys.len(), 32)` with zero key overlap between publishers and authorizers.
- Signatures are counted once per unique unrevoked `KeyId` (`lowercase_hex(SHA-256(verifying_key))`) using strict Ed25519 verification (`verify_strict`). Rotating or revoking a key increments `LocalTrustRoot::trust_epoch()`.
- `Activate`, `Rollback`, and `Start` actions carry both `artifact_sha256` and `manifest_sha256` (the SHA-256 digest of the canonical `ArtifactManifest` JSON). `verify_artifact_binding` enforces `manifest.artifact_id == auth.scope.module_id` and constant-time equality on both digests. `DeployAction::Stop {}` is an empty struct variant under `#[serde(deny_unknown_fields)]`, and the canonical JSON serializer rejects duplicate map keys and non-finite floats.
- `TrustClockPolicy` enforces `issued_at <= now + max_clock_skew_secs`, an exclusive expiration boundary (`now < expires_at`), and role TTL caps (`90d` default for manifests, `24h` default for authorizations).

### Local capability ceiling and raw WASM Component validation

Every deployment is intersected against the Worker's immutable `LocalCapabilityCeiling` before staging or compilation:

- Raw WASM Component bytes only: `validate_raw_wasm_component_bytes` checks the 8-byte Component Model preamble (`\x00asm\x0d\x00\x01\x00`) and rejects core WASM modules (`\x00asm\x01\x00\x00\x00`), `.cwasm` precompiled objects, and native binaries. Because `DeployRequest::wasm_bytes` is lowercase hex-encoded in JSON (2 ASCII bytes per raw byte), the default `1 MiB` cluster `max_body_bytes` budget carries roughly `500 KiB` of raw WASM over the tunnel; raising `cluster.protocol_limits.max_body_bytes` to `16 MiB` supports nearly `8 MiB` inline, while larger components up to `16 MiB` can be pre-staged on disk.
- Fail-closed ceiling enforcement: If `manifest.requested_capabilities` or `manifest.requested_limits` exceed `LocalCapabilityCeiling`, `enforce_ceiling` rejects the deployment immediately even if `DeploymentAuthorization` attempts to narrow them. Effective capabilities must be a subset of both the manifest and the ceiling.
- Dual runtime enforcement via `BoundaryEnforcingHostIoProvider`:
  - KV prefixes match only on exact equality or `/` path-segment boundaries (`kv_key_matches_boundary_prefix`: granting `"tenant/a"` permits `"tenant/a"` and `"tenant/a/cfg"`, never `"tenant/ab"`).
  - Outbound HTTP allowlists enforce exact `(scheme, host, port)` inclusion (a portless `"api.example.com"` entry cannot be narrowed to `"api.example.com:443"` lest `http://api.example.com:443` slip through), and `allow_redirects == true` is unconditionally rejected.
  - Setting `max_log_entries == 0` or `max_log_bytes == 0` automatically forces `allow_log = false`.

### Monotonic sequences, rollback re-verification, zero-502 leases, and crash recovery

`DeployAgent` serializes mutations per `DeploymentScope` while keeping business invocations lock-free after slot lookup:

1. Scoped monotonic sequences and anti-equivocation: Each scope persists its committed sequence history and a permanent equivocation index. Re-submitting the exact same `(sequence, authorization_digest)` returns the stored `DeployReceipt` idempotently (including `DeployOutcome::RolledBack` when an activation probe failed, without re-running the probe). Submitting the same `sequence` with a different authorization digest fails with `DeployError::SequenceEquivocation`.
2. Rollback and `Start` re-verify current trust: `Rollback` and `Start` require fresh higher-sequence authorizations and re-verify the target artifact against the Worker's current `LocalTrustRoot` (rejecting newly revoked publisher or authorizer keys) and current `LocalCapabilityCeiling`. If an operator revokes a key while a candidate activation probe is running, `revalidate_before_commit` detects the `trust_epoch` change and aborts before cutover.
3. Per-generation `WasmRuntime` and zero-`502` cutover leases: Each activated generation builds its own `WasmRuntime` sized by `EffectiveLimits::apply_to_runtime_limits` and runs `run_activation_probe` without contending with live traffic permits. Live calls clone `Arc<ActiveGeneration>` under a brief read lock; swapping the slot to `v2` lets in-flight `v1` calls finish with zero `502` errors, and dropping the last `Arc<ActiveGeneration>` shuts down `v1`'s runtime and Epoch thread.
4. Controlled `Stop {}` and `Start`: Committing `DeployAction::Stop {}` removes the active slot, persists `ModuleRuntimeState::Stopped`, and calls `abort_immediately()` on the retired generation so in-flight calls cancel promptly and subsequent requests receive `503` until a signed `Start` or `Activate` arrives.
5. Uninterruptible commit section, two-tier retention, and startup quarantine: Acquiring a scope lock first runs `reconcile_orphan_pending` to roll back any leftover `in_progress` journal entry from an interrupted prior run. Once `revalidate_before_commit` passes, the scope lock, candidate generation, and slot map move into an uninterruptible background task so tunnel cancellation grace windows cannot split disk journal state from in-memory slots. `ArtifactRetentionTiers` protects active/stopped/pinned artifacts while evicting oldest soft-retained rollback targets and orphan `.manifest.json` files when `max_retained_artifacts` is reached. On restart, `DeployAgent::open_and_recover` re-verifies every persisted `Running` scope against current key revocations (`verify_deployment_authorization_signature_only`, ignoring historical TTL expiry) and `LocalCapabilityCeiling`; any scope that now violates trust or ceiling bounds is persisted as `Quarantined` via `mark_quarantined` and skipped on subsequent restarts.

## End-to-end Worker + Deploy wiring from `kastron.toml`

```rust
use std::sync::Arc;
use std::time::Duration;
use kastron_cluster::{TlsCertBundle, WorkerClient, WorkerTlsConfig};
use kastron_config::ConfigLoader;
use kastron_deploy::{DeployAgent, DeployWorkerHandler};
use kastron_plugin_wasm::NoopHostIoProvider;

pub async fn run_cluster_worker_with_deploy(
    config_path: &str,
    ca_pem: &[u8],
    worker_cert_pem: &[u8],
    worker_key_pem: &[u8],
) -> Result<(), Box<dyn std::error::Error>> {
    let file_cfg = ConfigLoader::new().load_file_with_process_env(config_path)?;

    let trust_root = file_cfg
        .to_deploy_trust_root()?
        .ok_or("deploy.enabled must be true")?;
    let ceiling = file_cfg
        .to_deploy_capability_ceiling()?
        .ok_or("deploy.enabled must be true")?;
    let agent_cfg = file_cfg
        .to_deploy_agent_config()?
        .ok_or("deploy.enabled must be true")?;
    let handler_cfg = file_cfg
        .to_deploy_worker_handler_config()?
        .ok_or("deploy.enabled must be true")?;

    let (agent, _recovery) = DeployAgent::open_and_recover(
        &file_cfg.deploy.state_dir,
        trust_root,
        ceiling,
        Arc::new(NoopHostIoProvider),
        agent_cfg,
    )
    .await?;

    let deploy_handler = Arc::new(DeployWorkerHandler::new(Arc::new(agent), handler_cfg)?);

    let bundle = TlsCertBundle::from_pem(worker_cert_pem, worker_key_pem)?;
    let worker_tls = WorkerTlsConfig::from_pem_ca(ca_pem, bundle, "master.kastron.internal")?;
    let worker_cfg = file_cfg.to_worker_cluster_config(worker_tls, None)?;

    let client = WorkerClient::start(worker_cfg, deploy_handler)?;
    let _session_id = client.wait_active(Duration::from_secs(10)).await?;
    Ok(())
}
```

## Related documentation

- [Architecture](../architecture.md): High-level trust boundaries between `kastron-cluster`, `kastron-deploy`, and plugin runtimes.
- [Benchmarks](../benchmarks.md): Control-plane heartbeat tail latency under saturated data streams for single-TCP vs. dual-TCP Yamux topologies.
- [WebAssembly Component Plugins](plugins-wasm.md): WIT `kastron:plugin@1.0.0` guest contract and `WasmRuntime` resource limits enforced inside each deployed generation.
- [Configuration Reference](../config/configuration-reference.md): Full `[cluster]` and `[deploy]` schema tables and replaceable TOML examples.
