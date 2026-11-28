English | [简体中文](benchmarks.zh-CN.md)

# Benchmarks

This document reports three reproducible measurements from the repository's benchmark and soak harnesses, along with the exact hardware, workload parameters, and scope boundaries of each experiment:

1. Same-host HTTP/1.1 keep-alive echo comparison between `kastron` and a policy-aligned native `axum` baseline.
2. Control-plane heartbeat latency under heavy Yamux stream backpressure across single-TCP and dual-TCP tunnel topologies.
3. Single-node SQLite WAL mixed read/write soak baseline under a 2-worker-thread budget (`kastron-pilot-hx`).

## Shared testbed environment

All measurements below were recorded on the same Windows workstation:

| Component | Specification |
| --- | --- |
| Operating system | Microsoft Windows 11 (`10.0.26200`, `x86_64-pc-windows-msvc`) |
| CPU | AMD Ryzen 9 7940HX with Radeon Graphics (`16` physical cores / `32` logical threads) |
| System memory | `32,732,036 KiB` (`~31.2 GiB`) |
| Rust toolchains | Stable `rustc 1.95.0 (59807616e 2026-04-14)` and MSRV `rustc 1.85.0 (4d91de4e4 2025-02-17)` |
| Build profile | `--release` (`opt-level = 3`) |

## 1. 32-connection HTTP/1.1 echo baseline (`kastron` vs. native `axum`)

### Workload and parity setup

Reproduce locally:

```powershell
cargo run --release --no-default-features --example axum_vs_kastron_bench
```

To measure framework abstraction overhead rather than comparing guarded code against an unguarded toy handler, the native `axum` harness in `examples/axum_vs_kastron_bench` aligns the policies exercised on the benchmark path:

- Wire-level framing inspection rejecting simultaneous `Transfer-Encoding` and `Content-Length` headers and chunk-size lines above `16 KiB`.
- Request-target canonicalization, `Host` validation, untrusted forwarding header stripping, and `x-request-id` generation.
- Strict RFC 6838 JSON `Content-Type` validation (`415` on wildcard subtypes), Bearer token verification (`401` with `WWW-Authenticate: Bearer`), `15s` inter-frame body read timeouts, `64 KiB` body caps, `1024` concurrency / `1024` wait-queue permits held until response body drop, and scoped panic redaction.

Before timing begins, both `--serve-kastron` and `--serve-axum` child processes must pass the same raw-TCP protocol preflight suite (`200`, `401`, `400`, `413`, `415`, `422`, and header stripping). The harness then alternates process launch order across three rounds (`32` HTTP/1.1 keep-alive connections, `TCP_NODELAY = true`, `POST /api/v1/echo` with Bearer header and `{"message":"kastron-bench-msg","repeat":3}`):

- Warmup per round: `32 x 150 = 4,800` requests.
- Sampled per round: `32 x 1,500 = 48,000` requests (`144,000` sampled requests per framework across 3 rounds).
- Memory metric: Windows `WorkingSet64` (idle after `READY` and post-load) and `PeakWorkingSet64` via `Get-Process`.

### Alternating round details

| Round and order | Target | Elapsed | Throughput (RPS) | p50 (us) | p95 (us) | p99 (us) | Idle RSS | Post-load RSS | Peak RSS |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Round 1 (first) | `kastron` | `0.703 s` | `68,261.0` | `453.7` | `689.0` | `824.6` | `7.26 MiB` | `10.04 MiB` | `10.73 MiB` |
| Round 1 (second) | Native `axum` (equiv policy) | `0.719 s` | `66,799.0` | `461.6` | `703.5` | `849.7` | `7.41 MiB` | `10.51 MiB` | `11.12 MiB` |
| Round 2 (first) | Native `axum` (equiv policy) | `0.740 s` | `64,900.6` | `475.0` | `723.7` | `869.7` | `7.40 MiB` | `10.26 MiB` | `11.26 MiB` |
| Round 2 (second) | `kastron` | `0.703 s` | `68,235.7` | `451.2` | `691.8` | `825.7` | `7.56 MiB` | `10.47 MiB` | `10.91 MiB` |
| Round 3 (first) | `kastron` | `0.753 s` | `63,760.5` | `484.3` | `734.8` | `883.8` | `7.57 MiB` | `10.32 MiB` | `11.09 MiB` |
| Round 3 (second) | Native `axum` (equiv policy) | `0.695 s` | `69,042.9` | `446.2` | `671.3` | `803.6` | `7.39 MiB` | `10.09 MiB` | `10.65 MiB` |

### Summary across 3 rounds

| Metric | `kastron` | Native `axum` (equiv policy) | Delta / ratio |
| --- | ---: | ---: | ---: |
| Median throughput (RPS) | `68,235.7` | `66,799.0` | `102.2%` |
| Mean throughput (RPS) | `66,752.4` | `66,914.1` | `99.8%` |
| Median `p50` latency | `453.7 us` | `461.6 us` | `-7.9 us` |
| Median `p95` latency | `691.8 us` | `703.5 us` | `-11.7 us` |
| Median `p99` latency | `825.7 us` | `849.7 us` | `-24.0 us` |
| Median idle RSS | `7.56 MiB` | `7.40 MiB` | `+0.16 MiB` |
| Median peak RSS | `10.91 MiB` | `11.12 MiB` | `-0.21 MiB` |

### Experimental boundary

These numbers reflect a controlled loopback HTTP/1.1 echo path with small JSON payloads and static in-memory token verification. Run-to-run variance (`~64k` to `~69k` RPS on both sides) exceeds the `0.2%` mean delta, showing that Kastron's edge validation, method-inner `AuthGate`, and two-phase error pipeline add no measurable hot-path overhead on this workload. Real services dominated by TLS, database I/O, or large payload serialization will be bounded by those subsystems instead.

## 2. Single-TCP vs. dual-TCP Yamux tunnel heartbeat latency

### Why test physical channel separation

`kastron-cluster` uses outbound Yamux (`0.14.1`) streams to tunnel HTTP traffic from zero-inbound Workers to a Master gateway. A key architectural question is whether reserving dedicated stream-concurrency permits for heartbeats on a single TCP connection is sufficient, or whether control and data frames must run over separate TCP sockets.

Reproduce locally:

```powershell
cargo run --example yamux_probe --locked --release
cargo +1.85.0 run --example yamux_probe --locked --release
```

### Equal-budget comparison design

All three topologies use an identical total outbound concurrency budget of `32` stream permits over real loopback TCP (`TCP_NODELAY = true`):

1. Dual physical TCP (`4` control + `28` data permits), running control heartbeats and data streams over two separate TCP/Yamux connections.
2. Single TCP with a shared semaphore (`32` shared permits), multiplexing heartbeats and data streams over one TCP/Yamux connection and one `32`-permit semaphore.
3. Single TCP with split semaphores (`4` control + `28` data permits), giving heartbeats a dedicated `4`-permit semaphore and data streams a `28`-permit semaphore on the same underlying TCP/Yamux connection.

Concurrent load consists of `8` over-window slow-reader streams (`1.00 MiB` each, `4x` Yamux's `256 KiB` initial window, pausing `2 ms` per `16 KiB` read) plus `28` normal streams (`128 KiB` each), transferring `11.50 MiB` across `36` streams while sampling `80` control heartbeats at `3 ms` intervals. Pure heartbeat RTT excludes any permit-rejection retry sleep (`hb_rejects` is counted separately).

### Measured heartbeat RTT under `11.50 MiB` backpressure load

| Topology and toolchain | Pure HB `min` | Pure HB `p50` | Pure HB `p95` | Pure HB `p99` | Pure HB `max` | Rejects (`hb` / `data`) | Data delivery and duration |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| Dual TCP `4 + 28` (`1.85` Rel #1) | `187 us` | `325 us` | `396 us` | `413 us` | `463 us` | `0` / `32` | `11.50 MiB / 0.846 s` (`13.60 MiB/s`) |
| Dual TCP `4 + 28` (`1.85` Rel #2) | `187 us` | `294 us` | `382 us` | `406 us` | `408 us` | `0` / `42` | `11.50 MiB / 0.891 s` (`12.91 MiB/s`) |
| Dual TCP `4 + 28` (`1.95` Rel) | `132 us` | `274 us` | `360 us` | `369 us` | `382 us` | `0` / `40` | `11.50 MiB / 0.874 s` (`13.16 MiB/s`) |
| Single TCP shared `32` (`1.85` Rel #1) | `183 us` | `332 us` | `1,535 us` | `2,525 us` | `17,369 us` | `5` / `21` | `11.50 MiB / 0.995 s` (`11.56 MiB/s`) |
| Single TCP shared `32` (`1.85` Rel #2) | `223 us` | `356 us` | `1,326 us` | `15,830 us` | `16,184 us` | `3` / `27` | `11.50 MiB / 0.964 s` (`11.93 MiB/s`) |
| Single TCP shared `32` (`1.95` Rel) | `189 us` | `306 us` | `1,550 us` | `5,316 us` | `16,291 us` | `2` / `18` | `11.50 MiB / 0.882 s` (`13.04 MiB/s`) |
| Single TCP split `4 + 28` (`1.85` Rel #1) | `210 us` | `331 us` | `1,657 us` | `15,237 us` | `16,435 us` | `0` / `32` | `11.50 MiB / 0.956 s` (`12.02 MiB/s`) |
| Single TCP split `4 + 28` (`1.85` Rel #2) | `199 us` | `322 us` | `15,685 us` | `16,866 us` | `31,584 us` | `0` / `32` | `11.50 MiB / 0.879 s` (`13.09 MiB/s`) |
| Single TCP split `4 + 28` (`1.95` Rel) | `147 us` | `282 us` | `15,783 us` | `16,460 us` | `26,179 us` | `0` / `40` | `11.50 MiB / 0.847 s` (`13.58 MiB/s`) |

### Findings and operational boundaries

Comparing Dual TCP `4 + 28` against Single TCP split `4 + 28` isolates transport head-of-line blocking from semaphore contention: even with `hb_rejects = 0`, sharing one TCP socket degrades heartbeat `p99` from `0.37..0.41 ms` to `15.2..16.9 ms` (`37x..45x`) and `max` up to `31.6 ms` (`77x`). Based on this result, `kastron-cluster` mandates separate physical TLS-TCP sockets for control (`kastron-ctrl/1`) and data (`kastron-data/1`).

Source inspection and bidirectional blind-write testing also confirm that upstream `yamux 0.14.1` (`libp2p/rust-yamux#227`) can still stall inbound reads if both peers stop reading simultaneously while saturating TCP write buffers and triggering control `Pong` frames. `kastron-cluster` mitigates this by requiring concurrent `select!` read/write loops on all proxied streams, bounded connection receive windows (`4 MiB` control / `16 MiB` data), per-phase hard timeouts, and independent control-channel liveness eviction.

## 3. Single-node SQLite WAL soak baseline (`kastron-pilot-hx`)

### Workload and budget constraints

Reproduce locally:

```powershell
cargo run -p kastron-pilot-hx --example hx_2c2g_soak --release
```

`kastron-pilot-hx` models a compact single-node API service constrained to a `2c2g` runtime profile. The runtime budget is pinned to `worker_threads = 2` (`max_connections = 256`, `max_concurrency = 64`, `max_wait_queue = 128`, `max_body_bytes = 256 KiB`, `peak_rss_target <= 128 MiB`). Both the `KastronServer` instance and the 16 or 64 keep-alive load-generator tasks share those same 2 Tokio worker threads inside one process, alongside one dedicated SQLite writer thread and one `25 ms` WAL file-size sampler thread.

Storage runs on `rusqlite 0.37` (`bundled` SQLite `>= 3.49.2`) with `read_pool_size = 4` (`SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only=ON`), a single serialized writer configured with dynamic `busy_timeout = 250 ms` and `write_wait_budget = 150 ms`, a `16 MiB` soft WAL checkpoint threshold (`PASSIVE` escalating to bounded `TRUNCATE`), and `500 ms` idempotent metric batch flushes.

Traffic follows a fixed request mix:
- `60%` public read endpoints (`GET /api/v1/example/yiyan` and zero-write `GET /api/v1/info/*` catalog queries).
- `20%` protected `POST /api/v1/example/echo` (single `IMMEDIATE` transaction verifying API key + 8-digit SHA-256 TOTP anti-replay + `ValidatedJson`).
- `15%` full session lifecycle (`create -> validate(cookie) -> validate(header) -> revoke` with CSPRNG tokens stored as SHA-256 hashes).
- `5%` deterministic fault probes (`401` replay/missing credentials, `403` unauthorized endpoint without burning valid TOTP, `404` missing category, `422` schema violation in a `1:1:1:2` ratio).

Each run triggers a live `v1 -> v2` snapshot hot reload and an online WAL checkpoint mid-flight. Two `8 s` soak modes run back to back: the real-clock mode (`16` connections) uses system UTC time with 256 pre-seeded API keys and live `upsert_api_key` expansion when a 30-second TOTP window saturates, while the virtual-clock write-stress mode (`64` connections) steps a shared virtual clock across 64 keys to saturate `max_concurrency = 64` against the single SQLite writer.

### Measured soak results

| Metric | SLO gate | Real clock (`16c`, `8 s`) | Virtual clock write stress (`64c`, `8 s`) |
| --- | --- | ---: | ---: |
| Duration / keep-alive connections | `8 s` | `8,001.5 ms` / `16` | `8,008.9 ms` / `64` |
| Total requests / normal request success | `>= 99.9%` | `88,121` / `83,716` (`100.00%`) | `125,709` / `119,424` (`100.00%`) |
| Expected fault probes / unexpected responses | `unexpected == 0` | `4,405` / `0` | `6,285` / `0` |
| Transport errors / disconnects / reconnects | `0` | `0` / `0` / `0` | `0` / `0` / `0` |
| Write wait timeouts / write queue overloads | `0` / `0` | `0` / `0` | `0` / `0` |
| Mixed throughput | `>= 1,000 req/s` | `11,013.1 req/s` | `15,696.2 req/s` |
| Latency `p50` / `mean` | Recorded | `0.938 ms` / `1.452 ms` | `3.563 ms` / `4.073 ms` |
| Latency `p95` | `<= 25.0 ms` | `3.596 ms` | `9.847 ms` |
| Latency `p99` | `<= 80.0 ms` | `6.762 ms` | `12.893 ms` |
| Latency `max` | Bounded tail | `17.335 ms` | `21.621 ms` |
| Peak OS RSS (`PeakWorkingSet64`) | `<= 128 MiB` | `20.05 MiB` (Private `11.40 MiB`) | `20.93 MiB` (Private `12.82 MiB`) |
| SQLite `-wal` peak -> post-shutdown size | `<= 16 MiB` -> `<= 1 MiB` | `3.97 MiB` -> `0 B` | `3.96 MiB` -> `0 B` |
| Live `v1 -> v2` snapshot drain | `<= 1,000 ms`, `Clean` | `1.314 ms` (`Clean`) | `8.055 ms` (`Clean`) |
| Independent read-only disk metric audit | `recorded == persisted` | `58,157 == 58,157` | `82,967 == 82,967` |

### Experimental boundary

Although the harness pins the Tokio runtime to `worker_threads(2)` and co-locates client load tasks on those same two threads, it runs on workstation cores and local NVMe storage without Linux `cgroup v2` CPU bandwidth throttling (`cpu.max`) or `memory.max = 2G` kernel enforcement. Cloud VMs with shared burstable vCPUs or network-attached block storage will exhibit higher `fsync` latency on SQLite `IMMEDIATE` write transactions; re-run `hx_2c2g_soak --release` inside your target VM or container to establish host-specific throughput numbers.
