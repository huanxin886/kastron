use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use kastron::{DrainOutcome, InMemoryAuditSink, KastronServer, ReloadConfig, SnapshotPublisher};
use rusqlite::{Connection, OpenFlags};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

use crate::auth::{HxApiKeyTotpVerifier, HxAuthPolicy};
use crate::bench::http_client::{HttpResponse, KeepAliveClient};
use crate::bench::totp_pool::SoakTotpPool;
use crate::bench::{LatencySummary, SoakReport, SoakWorkloadConfig, SoakWorkloadMix};
use crate::config::{
    DEFAULT_LOGIN_FAILURE_BAN_DURATION, DEFAULT_LOGIN_FAILURE_WINDOW, WalStorageConfig,
};
use crate::error::{PilotError, PilotResult, StorageErrorKind};
use crate::routes::{
    DEFAULT_SESSION_COOKIE_NAME, PATH_ECHO, PATH_HEALTH_WAL, PATH_INFO_LIST, PATH_SESSION_CREATE,
    PATH_SESSION_REVOKE, PATH_SESSION_VALIDATE, PATH_YIYAN, PilotRouteConfig, PilotState,
    build_pilot_candidate, default_pilot_catalog_items,
};
use crate::storage::{CheckpointMode, EndpointCatalogStore, SqliteWalStorage};

static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDbGuard {
    dir: Option<PathBuf>,
}

impl TempDbGuard {
    fn resolve_db_path(explicit: Option<PathBuf>) -> PilotResult<(PathBuf, Self)> {
        if let Some(path) = explicit {
            return Ok((path, Self { dir: None }));
        }
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "kastron_pilot_hx_soak_{}_{}_{}",
            std::process::id(),
            nanos,
            seq
        ));
        std::fs::create_dir_all(&dir)
            .map_err(|err| PilotError::invalid_config(format!("create soak temp dir: {err}")))?;
        let db_path = dir.join("pilot_soak.db");
        Ok((db_path, Self { dir: Some(dir) }))
    }
}

impl Drop for TempDbGuard {
    fn drop(&mut self) {
        if let Some(dir) = &self.dir {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

#[derive(Clone, Copy)]
enum WorkloadKind {
    Read,
    Echo,
    Session,
    Fault,
}

fn select_workload(seq: u64, mix: SoakWorkloadMix) -> WorkloadKind {
    let total = u64::from(mix.total_weight().max(1));
    let bucket = seq % total;
    let read_end = u64::from(mix.read_weight);
    let echo_end = read_end + u64::from(mix.echo_weight);
    let session_end = echo_end + u64::from(mix.session_weight);
    if bucket < read_end {
        WorkloadKind::Read
    } else if bucket < echo_end {
        WorkloadKind::Echo
    } else if bucket < session_end {
        WorkloadKind::Session
    } else {
        WorkloadKind::Fault
    }
}

#[derive(Default)]
struct WorkerStats {
    total: u64,
    normal_requests: u64,
    succeeded: u64,
    expected_faults: u64,
    unexpected_responses: u64,
    transport_errors: u64,
    initial_disconnects: u64,
    reconnects: u64,
    status_counts: BTreeMap<u16, u64>,
    latencies_us: Vec<u64>,
}

impl WorkerStats {
    fn record_normal_expect(
        &mut self,
        resp: &HttpResponse,
        expected_status: u16,
        extra_ok: bool,
        elapsed_us: u64,
    ) {
        self.total += 1;
        self.normal_requests += 1;
        *self.status_counts.entry(resp.status).or_insert(0) += 1;
        self.latencies_us.push(elapsed_us);
        if resp.status == expected_status && !resp.body.is_empty() && extra_ok {
            self.succeeded += 1;
        } else {
            self.unexpected_responses += 1;
        }
    }

    fn record_fault_expect(&mut self, resp: &HttpResponse, expected_status: u16, elapsed_us: u64) {
        self.total += 1;
        *self.status_counts.entry(resp.status).or_insert(0) += 1;
        self.latencies_us.push(elapsed_us);
        if resp.status == expected_status && !resp.body.is_empty() {
            self.expected_faults += 1;
        } else {
            self.unexpected_responses += 1;
        }
    }

    fn record_transport_err(&mut self, is_normal: bool, elapsed_us: u64) {
        self.total += 1;
        if is_normal {
            self.normal_requests += 1;
        }
        self.transport_errors += 1;
        self.latencies_us.push(elapsed_us);
    }

    fn merge_from(&mut self, other: Self) {
        self.total += other.total;
        self.normal_requests += other.normal_requests;
        self.succeeded += other.succeeded;
        self.expected_faults += other.expected_faults;
        self.unexpected_responses += other.unexpected_responses;
        self.transport_errors += other.transport_errors;
        self.initial_disconnects += other.initial_disconnects;
        self.reconnects += other.reconnects;
        for (code, count) in other.status_counts {
            *self.status_counts.entry(code).or_insert(0) += count;
        }
        self.latencies_us.extend(other.latencies_us);
    }
}

enum SessionStep {
    Create,
    ValidateCookie(String),
    ValidateHeader(String),
    Revoke(String),
}

struct WorkerShared {
    addr: SocketAddr,
    config: SoakWorkloadConfig,
    pool: Arc<SoakTotpPool>,
    claimed_requests: AtomicU64,
    deadline: Option<Instant>,
    stop_flag: AtomicBool,
}

impl WorkerShared {
    fn try_claim_next(&self) -> Option<u64> {
        if self.stop_flag.load(Ordering::Acquire) {
            return None;
        }
        if let Some(dl) = self.deadline {
            if Instant::now() >= dl {
                return None;
            }
        }
        let seq = self.claimed_requests.fetch_add(1, Ordering::AcqRel);
        if let Some(limit) = self.config.total_requests {
            if seq >= limit {
                return None;
            }
        }
        Some(seq)
    }
}

fn has_no_store_header(resp: &HttpResponse) -> bool {
    resp.header_ignore_case("cache-control")
        .is_some_and(|v| v.contains("no-store"))
}

async fn run_worker(worker_id: usize, shared: Arc<WorkerShared>) -> WorkerStats {
    let mut client = KeepAliveClient::new(shared.addr, shared.config.request_timeout);
    let mut stats = WorkerStats::default();
    let mut session_step = SessionStep::Create;

    while let Some(seq) = shared.try_claim_next() {
        let kind = select_workload(seq, shared.config.mix);
        let started = Instant::now();

        match kind {
            WorkloadKind::Read => {
                let res = match seq % 4 {
                    0 => {
                        client
                            .send("GET", &format!("{PATH_YIYAN}?c=a,b&encode=json"), &[], None)
                            .await
                    }
                    1 => {
                        client
                            .send("GET", &format!("{PATH_YIYAN}?encode=text"), &[], None)
                            .await
                    }
                    2 => client.send("GET", PATH_INFO_LIST, &[], None).await,
                    _ => {
                        let detail_uri =
                            format!("/api/v1/info/detail/{}", PATH_YIYAN.trim_start_matches('/'));
                        client.send("GET", &detail_uri, &[], None).await
                    }
                };
                let elapsed_us = started.elapsed().as_micros() as u64;
                match res {
                    Ok(resp) => stats.record_normal_expect(&resp, 200, true, elapsed_us),
                    Err(_) => stats.record_transport_err(true, elapsed_us),
                }
            }
            WorkloadKind::Echo => {
                let payload = format!(
                    r#"{{"message":"soak-{worker_id}-{seq}","repeat":2,"tags":["2c2g","pilot"]}}"#
                );
                let lease = match shared.pool.acquire_echo_lease().await {
                    Ok(l) => l,
                    Err(_) => {
                        stats.record_transport_err(true, started.elapsed().as_micros() as u64);
                        continue;
                    }
                };
                let res = client
                    .send(
                        "POST",
                        PATH_ECHO,
                        &[
                            ("content-type", "application/json"),
                            ("x-api-key", &lease.api_key_header),
                            ("x-totp-token", &lease.totp),
                        ],
                        Some(payload.as_bytes()),
                    )
                    .await;
                if let Ok(resp) = &res {
                    if resp.status == 200 {
                        shared
                            .pool
                            .record_consumed_sample(&lease.api_key_header, &lease.totp);
                    }
                }
                drop(lease);
                let elapsed_us = started.elapsed().as_micros() as u64;
                match res {
                    Ok(resp) => stats.record_normal_expect(&resp, 200, true, elapsed_us),
                    Err(_) => stats.record_transport_err(true, elapsed_us),
                }
            }
            WorkloadKind::Session => {
                let next_step = match std::mem::replace(&mut session_step, SessionStep::Create) {
                    SessionStep::Create => {
                        let body = format!(r#"{{"payload":"step={seq}","ttl_secs":300}}"#);
                        let res = client
                            .send(
                                "POST",
                                PATH_SESSION_CREATE,
                                &[("content-type", "application/json")],
                                Some(body.as_bytes()),
                            )
                            .await;
                        let elapsed_us = started.elapsed().as_micros() as u64;
                        match res {
                            Ok(resp) => {
                                let token = resp.set_cookie_value(DEFAULT_SESSION_COOKIE_NAME);
                                let extra_ok = token.is_some() && has_no_store_header(&resp);
                                stats.record_normal_expect(&resp, 201, extra_ok, elapsed_us);
                                match token {
                                    Some(t) if resp.status == 201 => SessionStep::ValidateCookie(t),
                                    _ => SessionStep::Create,
                                }
                            }
                            Err(_) => {
                                stats.record_transport_err(true, elapsed_us);
                                SessionStep::Create
                            }
                        }
                    }
                    SessionStep::ValidateCookie(token) => {
                        let cookie_hdr = format!("{DEFAULT_SESSION_COOKIE_NAME}={token}");
                        let res = client
                            .send(
                                "GET",
                                PATH_SESSION_VALIDATE,
                                &[("cookie", &cookie_hdr)],
                                None,
                            )
                            .await;
                        let elapsed_us = started.elapsed().as_micros() as u64;
                        match res {
                            Ok(resp) => {
                                stats.record_normal_expect(
                                    &resp,
                                    200,
                                    has_no_store_header(&resp),
                                    elapsed_us,
                                );
                                SessionStep::ValidateHeader(token)
                            }
                            Err(_) => {
                                stats.record_transport_err(true, elapsed_us);
                                SessionStep::Create
                            }
                        }
                    }
                    SessionStep::ValidateHeader(token) => {
                        let res = client
                            .send(
                                "GET",
                                PATH_SESSION_VALIDATE,
                                &[("x-hx-session", &token)],
                                None,
                            )
                            .await;
                        let elapsed_us = started.elapsed().as_micros() as u64;
                        match res {
                            Ok(resp) => {
                                stats.record_normal_expect(
                                    &resp,
                                    200,
                                    has_no_store_header(&resp),
                                    elapsed_us,
                                );
                                SessionStep::Revoke(token)
                            }
                            Err(_) => {
                                stats.record_transport_err(true, elapsed_us);
                                SessionStep::Create
                            }
                        }
                    }
                    SessionStep::Revoke(token) => {
                        let res = client
                            .send(
                                "POST",
                                PATH_SESSION_REVOKE,
                                &[("x-hx-session", &token)],
                                None,
                            )
                            .await;
                        let elapsed_us = started.elapsed().as_micros() as u64;
                        match res {
                            Ok(resp) => stats.record_normal_expect(
                                &resp,
                                200,
                                has_no_store_header(&resp),
                                elapsed_us,
                            ),
                            Err(_) => stats.record_transport_err(true, elapsed_us),
                        }
                        SessionStep::Create
                    }
                };
                session_step = next_step;
            }
            WorkloadKind::Fault => {
                let (expected_status, res) = match seq % 4 {
                    0 => {
                        // 探针 A：重放已消费 TOTP 或缺少凭据访问 `/echo`，严格期望 401。
                        let res = if let Some((api_key, used_totp)) = shared.pool.replay_sample() {
                            client
                                .send(
                                    "POST",
                                    PATH_ECHO,
                                    &[
                                        ("content-type", "application/json"),
                                        ("x-api-key", &api_key),
                                        ("x-totp-token", &used_totp),
                                    ],
                                    Some(br#"{"message":"replay","repeat":1}"#),
                                )
                                .await
                        } else {
                            client
                                .send(
                                    "POST",
                                    PATH_ECHO,
                                    &[("content-type", "application/json")],
                                    Some(br#"{"message":"no-auth","repeat":1}"#),
                                )
                                .await
                        };
                        (401, res)
                    }
                    1 => {
                        // 探针 B：受限 Key 越权访问 `/health/wal`（服务端 403 不耗 TOTP），严格期望 403。
                        let lease = shared.pool.acquire_restricted_probe_lease().await;
                        let res = client
                            .send(
                                "GET",
                                PATH_HEALTH_WAL,
                                &[
                                    ("x-api-key", &lease.api_key_header),
                                    ("x-totp-token", &lease.totp),
                                ],
                                None,
                            )
                            .await;
                        drop(lease);
                        (403, res)
                    }
                    2 => {
                        // 探针 C：查询不存在语录分类，严格期望 404。
                        let res = client
                            .send(
                                "GET",
                                &format!("{PATH_YIYAN}?c=nonexistent_category"),
                                &[],
                                None,
                            )
                            .await;
                        (404, res)
                    }
                    _ => {
                        // 探针 D：合法双因子凭据但越界 Schema（repeat=99），严格期望 422。
                        let lease = match shared.pool.acquire_echo_lease().await {
                            Ok(l) => l,
                            Err(_) => {
                                stats.record_transport_err(
                                    false,
                                    started.elapsed().as_micros() as u64,
                                );
                                continue;
                            }
                        };
                        let res = client
                            .send(
                                "POST",
                                PATH_ECHO,
                                &[
                                    ("content-type", "application/json"),
                                    ("x-api-key", &lease.api_key_header),
                                    ("x-totp-token", &lease.totp),
                                ],
                                Some(br#"{"message":"bad-schema","repeat":99}"#),
                            )
                            .await;
                        drop(lease);
                        (422, res)
                    }
                };
                let elapsed_us = started.elapsed().as_micros() as u64;
                match res {
                    Ok(resp) => stats.record_fault_expect(&resp, expected_status, elapsed_us),
                    Err(_) => stats.record_transport_err(false, elapsed_us),
                }
            }
        }
    }

    let (disconnects, reconnects) = client.disconnect_stats();
    stats.initial_disconnects = disconnects;
    stats.reconnects = reconnects;
    stats
}

fn summarize_latencies(mut samples_us: Vec<u64>) -> LatencySummary {
    if samples_us.is_empty() {
        return LatencySummary::default();
    }
    samples_us.sort_unstable();
    let len = samples_us.len();
    let percentile = |pct: f64| -> f64 {
        let rank = ((len as f64) * pct).ceil() as usize;
        let idx = rank.saturating_sub(1).min(len - 1);
        samples_us[idx] as f64 / 1000.0
    };
    let sum: u128 = samples_us.iter().map(|&v| u128::from(v)).sum();
    LatencySummary {
        p50_ms: percentile(0.50),
        p95_ms: percentile(0.95),
        p99_ms: percentile(0.99),
        max_ms: samples_us[len - 1] as f64 / 1000.0,
        mean_ms: (sum as f64 / len as f64) / 1000.0,
    }
}

/// 停机后通过独立只读 `rusqlite::Connection` 直接核对落盘 `endpoint_metrics` 累计总命中数。
fn read_persisted_metrics_on_disk(db_path: &Path) -> PilotResult<u64> {
    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|_| PilotError::storage_internal(StorageErrorKind::ReadFailed))?;
    let total: i64 = conn
        .query_row(
            "SELECT COALESCE(SUM(total_hits), 0) FROM endpoint_metrics",
            [],
            |row| row.get(0),
        )
        .map_err(|_| PilotError::storage_internal(StorageErrorKind::ReadFailed))?;
    Ok(u64::try_from(total.max(0)).unwrap_or(0))
}

/// 在真实本地 TCP `KastronServer::new_reloadable` 上执行 2C2G 混合压测与热发布演练。
///
/// 全程零 `unsafe`，依次验证：
/// 1. 真实时钟或虚拟时钟高频写压力下的并发 Keep-Alive 混合流量吞吐、延迟与精确状态码；
/// 2. 压测中途真实热发布 `v1 -> v2` 及旧快照排空耗时（不误关底层共享 `SqliteWalStorage`）；
/// 3. 主动 WAL checkpoint、完整优雅停机，以及停机后独立只读连接核盘 `metrics_persisted_on_disk == metrics_recorded`。
pub async fn run_2c2g_soak_drill(config: SoakWorkloadConfig) -> PilotResult<SoakReport> {
    config.validate()?;
    let (db_path, _temp_guard) = TempDbGuard::resolve_db_path(config.db_path.clone())?;

    let mut wal_cfg = WalStorageConfig::new(&db_path).with_login_failure_policy(
        DEFAULT_LOGIN_FAILURE_WINDOW,
        config.login_failure_ban_threshold,
        DEFAULT_LOGIN_FAILURE_BAN_DURATION,
    );
    if let Some(budget) = config.wal_write_wait_budget {
        wal_cfg = wal_cfg.with_write_wait_budget(budget);
    }
    if let Some(busy_timeout) = config.wal_busy_timeout {
        wal_cfg = wal_cfg.with_busy_timeout(busy_timeout);
    }
    let storage = Arc::new(SqliteWalStorage::open(wal_cfg)?);
    let catalog_items = default_pilot_catalog_items();
    storage.sync_endpoints(&catalog_items).await?;
    let (totp_pool, clock_fn) = SoakTotpPool::init(Arc::clone(&storage), config.clock_mode).await?;

    let wal_before = storage.wal_health();
    let shared_metric_counter = Arc::new(AtomicU64::new(0));

    let make_candidate = |release_tag: &str, reason: &str| -> PilotResult<_> {
        let route_cfg = PilotRouteConfig::default()
            .with_yiyan_rate_limit(config.yiyan_rate_limit_per_window, 60)
            .with_session_create_rate_limit(config.session_create_rate_limit_per_window, 60)
            .with_secure_cookie(config.secure_cookie)
            .with_release_tag(release_tag);
        let state = PilotState::from_sqlite(Arc::clone(&storage), route_cfg)
            .with_shared_metric_counter(Arc::clone(&shared_metric_counter));
        let verifier = HxApiKeyTotpVerifier::new(
            Arc::clone(state.auth_store()),
            HxAuthPolicy::from_storage_config(storage.config()),
        )
        .with_clock(Arc::clone(&clock_fn));
        build_pilot_candidate(state, verifier, &config.profile, Some(reason.to_owned()))
    };

    let v1_candidate = make_candidate("v1", "soak-bootstrap-v1")?;
    let audit_sink = Arc::new(InMemoryAuditSink::new());
    let reload_cfg = ReloadConfig::default().with_drain_timeout(config.profile.drain_grace_period);
    let publisher = SnapshotPublisher::bootstrap(v1_candidate, audit_sink, reload_cfg)
        .await
        .map_err(|err| PilotError::invalid_config(format!("bootstrap publisher failed: {err}")))?;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|err| PilotError::invalid_config(format!("bind soak tcp listener: {err}")))?;
    let addr = listener
        .local_addr()
        .map_err(|err| PilotError::invalid_config(format!("read soak local addr: {err}")))?;
    let server = KastronServer::new_reloadable(listener, publisher.service())
        .drain_timeout(config.profile.drain_grace_period);

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server_task = tokio::spawn(async move {
        server
            .run_with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            })
            .await
    });

    let started = Instant::now();
    let deadline = config.duration.map(|dur| started + dur);
    let shared = Arc::new(WorkerShared {
        addr,
        config: config.clone(),
        pool: Arc::clone(&totp_pool),
        claimed_requests: AtomicU64::new(0),
        deadline,
        stop_flag: AtomicBool::new(false),
    });

    let mut worker_handles = Vec::with_capacity(config.concurrency);
    for worker_id in 0..config.concurrency {
        let shared_clone = Arc::clone(&shared);
        worker_handles.push(tokio::spawn(run_worker(worker_id, shared_clone)));
    }

    let mut reload_executed = false;
    let mut reload_drain_ms = None;
    let mut reload_drain_clean = None;

    if config.trigger_hot_reload {
        let target_mid_requests = config.total_requests.map(|n| (n / 2).max(1));
        let target_mid_time = config.duration.map(|d| started + d / 2);

        loop {
            let reached_req = target_mid_requests
                .is_some_and(|mid| shared.claimed_requests.load(Ordering::Acquire) >= mid);
            let reached_time = target_mid_time.is_some_and(|t| Instant::now() >= t);
            let all_done = worker_handles.iter().all(|h| h.is_finished());
            if reached_req || reached_time || all_done {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        let v2_candidate = make_candidate("v2", "soak-hot-reload-v2")?;
        let publish_started = Instant::now();
        let handle = publisher.publish(v2_candidate).await.map_err(|err| {
            PilotError::invalid_config(format!("hot reload publish failed: {err}"))
        })?;
        let drain_report = handle.wait_drain().await;
        reload_executed = true;
        reload_drain_ms = Some(publish_started.elapsed().as_secs_f64() * 1000.0);
        reload_drain_clean = Some(matches!(drain_report.outcome, DrainOutcome::Clean));
    }

    let mut combined = WorkerStats::default();
    for handle in worker_handles {
        let worker_stat = handle
            .await
            .map_err(|err| PilotError::invalid_config(format!("soak worker panicked: {err}")))?;
        combined.merge_from(worker_stat);
    }

    let elapsed_secs = started.elapsed().as_secs_f64().max(1e-6);

    let checkpoint_result = if config.trigger_wal_checkpoint {
        Some(storage.run_checkpoint(CheckpointMode::Passive).await?)
    } else {
        None
    };

    // 优雅关闭 TCP 服务、发布器与共享 SQLite WAL 存储（不吞错），随后用独立只读连接核盘。
    let _ = shutdown_tx.send(());
    let _ = server_task.await;
    let _ = publisher.shutdown().await;
    let _shutdown_report = storage.shutdown().await?;
    let wal_after = storage.wal_health();

    let metrics_recorded = shared_metric_counter.load(Ordering::Acquire);
    let db_path_for_verify = db_path.clone();
    let metrics_persisted_on_disk =
        tokio::task::spawn_blocking(move || read_persisted_metrics_on_disk(&db_path_for_verify))
            .await
            .map_err(|_| PilotError::storage_internal(StorageErrorKind::ReadFailed))??;

    let latency = summarize_latencies(combined.latencies_us);
    let rps = combined.total as f64 / elapsed_secs;

    Ok(SoakReport {
        clock_mode: config.clock_mode,
        total_requests: combined.total,
        normal_requests: combined.normal_requests,
        succeeded_requests: combined.succeeded,
        expected_fault_responses: combined.expected_faults,
        unexpected_responses: combined.unexpected_responses,
        transport_errors: combined.transport_errors,
        initial_disconnects: combined.initial_disconnects,
        reconnects: combined.reconnects,
        status_counts: combined.status_counts,
        elapsed_ms: elapsed_secs * 1000.0,
        rps,
        p50_ms: latency.p50_ms,
        p95_ms: latency.p95_ms,
        p99_ms: latency.p99_ms,
        max_ms: latency.max_ms,
        latency,
        reload_executed,
        reload_drain_ms,
        reload_drain_clean,
        checkpoint_result,
        wal_before,
        wal_after,
        metrics_recorded,
        metrics_persisted: metrics_persisted_on_disk,
        metrics_persisted_on_disk,
        metrics_consistent: metrics_recorded == metrics_persisted_on_disk,
    })
}
