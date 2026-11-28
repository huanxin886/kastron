#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc as std_mpsc;
use std::time::Duration;

use http::{HeaderValue, Request, StatusCode};
use kastron::{AuthError, AuthVerifier, RouteId};
use kastron_pilot_hx::{
    ApiKeySeed, AuthCredentialStore, CheckpointMode, EndpointCatalogItem, EndpointCatalogStore,
    HxApiKeyTotpVerifier, HxAuthPolicy, MetricsStore, PilotError, RateLimitStore, SessionStore,
    SqliteWalStorage, WalStorageConfig, X_API_KEY_HEADER, X_TOTP_TOKEN_HEADER, compute_totp_token,
    hash_session_token, sha256_bytes,
};
use rusqlite::Connection;

struct TempDbGuard {
    dir: PathBuf,
    db_path: PathBuf,
}

impl TempDbGuard {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("kastron_pilot_hx_it_{label}_{pid}_{id}"));
        let _ = std::fs::create_dir_all(&dir);
        let db_path = dir.join("pilot.sqlite");
        Self { dir, db_path }
    }
}

impl Drop for TempDbGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn sample_catalog() -> Vec<EndpointCatalogItem> {
    vec![
        EndpointCatalogItem {
            path: "/api/v1/example/yiyan".to_owned(),
            method: "GET".to_owned(),
            name: "Yiyan".to_owned(),
            category: "example".to_owned(),
            description: "Read-only synthetic quote endpoint".to_owned(),
            is_public: true,
            enabled: true,
            rate_limit_per_min: 120,
        },
        EndpointCatalogItem {
            path: "/api/v1/info/list".to_owned(),
            method: "GET".to_owned(),
            name: "Info List".to_owned(),
            category: "info".to_owned(),
            description: "Read-only public endpoint catalog".to_owned(),
            is_public: true,
            enabled: true,
            rate_limit_per_min: 300,
        },
        EndpointCatalogItem {
            path: "/api/v1/health/wal".to_owned(),
            method: "GET".to_owned(),
            name: "WAL Health".to_owned(),
            category: "ops".to_owned(),
            description: "Protected WAL health summary".to_owned(),
            is_public: false,
            enabled: true,
            rate_limit_per_min: 60,
        },
        EndpointCatalogItem {
            path: "/api/v1/disabled".to_owned(),
            method: "GET".to_owned(),
            name: "Disabled".to_owned(),
            category: "internal".to_owned(),
            description: "Disabled public endpoint".to_owned(),
            is_public: true,
            enabled: false,
            rate_limit_per_min: 10,
        },
    ]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_concurrent_read_write_stress_and_zero_write_amplification() {
    let temp = TempDbGuard::new("rw_stress");
    let cfg = WalStorageConfig::new(&temp.db_path)
        .with_read_pool_size(4)
        .with_metrics_flush_interval(Duration::from_secs(60));
    let storage = Arc::new(SqliteWalStorage::open(cfg).expect("open wal storage"));

    let synced = storage
        .sync_endpoints(&sample_catalog())
        .await
        .expect("sync endpoints");
    assert_eq!(synced, 4);

    let seed = ApiKeySeed::from_secret("ak_rw", "secret_rw_value")
        .with_subject("svc-rw")
        .with_totp_secret(b"totp-rw-secret-32bytes-padded!!")
        .with_allowed_endpoints(["/api/v1/example/echo"]);
    storage.upsert_api_key(&seed).await.expect("upsert api key");

    // 先强制 truncate 一次，验证后续纯只读查询不会引起任何 WAL 写入或数据版本变化。
    let _ = storage
        .run_checkpoint(CheckpointMode::Truncate)
        .await
        .expect("initial truncate");
    let data_version_before: i64 = {
        let conn = Connection::open(&temp.db_path).expect("open raw");
        conn.query_row("PRAGMA data_version", [], |r| r.get(0))
            .expect("data_version")
    };
    let wal_before = storage.wal_health().wal_bytes;

    for _ in 0..32 {
        let list = storage.list_public_endpoints().await.expect("list public");
        assert_eq!(list.len(), 2);
        let detail = storage
            .get_endpoint_detail("/api/v1/example/yiyan")
            .await
            .expect("detail")
            .expect("present");
        assert_eq!(detail.method, "GET");
    }

    let wal_after_reads = storage.wal_health().wal_bytes;
    let data_version_after: i64 = {
        let conn = Connection::open(&temp.db_path).expect("open raw");
        conn.query_row("PRAGMA data_version", [], |r| r.get(0))
            .expect("data_version")
    };
    assert_eq!(
        wal_before, wal_after_reads,
        "read-only catalog queries must not write to WAL"
    );
    assert_eq!(data_version_before, data_version_after);

    // 16 个只读并发任务 + 16 个写入并发任务交织执行，验证 WAL 无死锁、零过载、限流原子准确。
    let barrier = Arc::new(tokio::sync::Barrier::new(32));
    let mut handles = Vec::with_capacity(32);

    for idx in 0..16 {
        let s = Arc::clone(&storage);
        let b = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            b.wait().await;
            for _ in 0..8 {
                let list = s.list_public_endpoints().await.expect("concurrent read");
                assert_eq!(list.len(), 2);
                let allowed = s
                    .is_endpoint_allowed("ak_rw", "/api/v1/example/echo")
                    .await
                    .expect("endpoint check");
                assert!(allowed);
                let key = s.lookup_api_key("ak_rw").await.expect("lookup");
                assert!(key.is_some());
            }
            let missing = s
                .get_endpoint_detail(&format!("/missing/{idx}"))
                .await
                .expect("missing detail");
            assert!(missing.is_none());
        }));
    }

    for idx in 0..16 {
        let s = Arc::clone(&storage);
        let b = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            b.wait().await;
            let scope = format!("rl-worker-{idx}");
            for attempt in 1..=6u64 {
                let decision = s
                    .check_and_consume(&scope, 5, 60)
                    .await
                    .expect("rate limit consume");
                if attempt <= 5 {
                    assert!(decision.allowed);
                    assert_eq!(decision.current_count, attempt);
                    assert_eq!(decision.remaining, 5 - attempt);
                } else {
                    assert!(!decision.allowed);
                    assert_eq!(decision.remaining, 0);
                    assert!(decision.retry_after_secs >= 1);
                }
            }
            let created = s
                .create_session(&format!("user-{idx}"), r#"{"tier":"pilot"}"#, 120)
                .await
                .expect("create session");
            let record = s
                .validate_and_touch_session(created.token_hash)
                .await
                .expect("validate")
                .expect("valid session");
            assert_eq!(record.user_id, format!("user-{idx}"));
        }));
    }

    for handle in handles {
        handle.await.expect("join rw worker");
    }

    let health = storage.wal_health();
    assert_eq!(health.write_overloads, 0);
    assert_eq!(health.write_wait_timeouts, 0);
    assert!(!health.is_shutdown);

    let report = storage.shutdown().await.expect("shutdown");
    assert!(!report.already_shutdown);
    assert!(report.final_checkpoint.is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn write_wait_budget_timeout_and_queue_overload_fail_fast_under_lock_contention() {
    let temp = TempDbGuard::new("lock_contention");
    let cfg = WalStorageConfig::new(&temp.db_path)
        .with_read_pool_size(2)
        // busy_timeout 必须显著大于 write_wait_budget，外部锁才能真实阻塞单写者并触发预算超时与队列满。
        .with_busy_timeout(Duration::from_millis(450))
        .with_write_wait_budget(Duration::from_millis(60))
        .with_max_write_queue(2)
        .with_metrics_flush_interval(Duration::from_secs(60));
    let storage = Arc::new(SqliteWalStorage::open(cfg).expect("open wal storage"));

    storage
        .sync_endpoints(&sample_catalog())
        .await
        .expect("seed catalog");

    // 启动外部 SQLite 连接持有 BEGIN IMMEDIATE 写锁，模拟极端写争用。
    let (locked_tx, locked_rx) = std_mpsc::sync_channel::<()>(1);
    let (release_tx, release_rx) = std_mpsc::sync_channel::<()>(1);
    let db_path = temp.db_path.clone();
    let locker_thread = std::thread::spawn(move || {
        let conn = Connection::open(&db_path).expect("open external locker");
        conn.execute_batch("BEGIN IMMEDIATE;")
            .expect("acquire external write lock");
        let _ = locked_tx.send(());
        let _ = release_rx.recv();
        let _ = conn.execute_batch("ROLLBACK;");
    });
    locked_rx.recv().expect("external lock acquired");

    // WAL 模式下，外部写锁持有期间只读池必须仍然可并发读取而不被阻塞。
    let public_list = storage
        .list_public_endpoints()
        .await
        .expect("WAL readers must not block on external writer lock");
    assert_eq!(public_list.len(), 2);

    // 投递首个写任务占用单写者线程（卡在 SQLite busy_timeout 等待外部锁）。
    let stall_writer = {
        let s = Arc::clone(&storage);
        tokio::spawn(async move {
            let seed = ApiKeySeed::from_secret("ak_stalled_first", "sec_1");
            s.upsert_api_key(&seed).await
        })
    };
    tokio::time::sleep(Duration::from_millis(20)).await;

    // 紧接着发起 10 个并发写：前 2 个占满有界队列后超预算返 WriteWaitTimeout，其余立即返 Overloaded。
    let mut burst = Vec::with_capacity(10);
    for idx in 0..10 {
        let s = Arc::clone(&storage);
        burst.push(tokio::spawn(async move {
            let seed = ApiKeySeed::from_secret(format!("ak_burst_{idx}"), "sec_burst");
            s.upsert_api_key(&seed).await
        }));
    }

    let mut timeouts = 0usize;
    let mut overloads = 0usize;
    for task in burst {
        match task.await.expect("join burst") {
            Err(PilotError::WriteWaitTimeout { retry_after_secs }) => {
                assert!(retry_after_secs >= 1);
                let kastron_err =
                    PilotError::write_wait_timeout(retry_after_secs).into_kastron_error();
                assert_eq!(kastron_err.status(), StatusCode::SERVICE_UNAVAILABLE);
                assert_eq!(kastron_err.code(), "storage_write_timeout");
                timeouts += 1;
            }
            Err(PilotError::Overloaded { retry_after_secs }) => {
                assert!(retry_after_secs >= 1);
                let kastron_err = PilotError::overloaded(retry_after_secs).into_kastron_error();
                assert_eq!(kastron_err.status(), StatusCode::SERVICE_UNAVAILABLE);
                assert_eq!(kastron_err.code(), "storage_overloaded");
                overloads += 1;
            }
            other => {
                panic!("expected WriteWaitTimeout or Overloaded under contention, got {other:?}")
            }
        }
    }

    assert!(
        timeouts >= 1,
        "expected at least 1 WriteWaitTimeout from queued writes, got {timeouts}"
    );
    assert!(
        overloads >= 1,
        "expected at least 1 Overloaded fast-fail when max_write_queue=2 is full, got {overloads}"
    );

    // 首个写任务也会因超过 60ms 预算返回 WriteWaitTimeout。
    let first_res = stall_writer.await.expect("join first writer");
    assert!(
        matches!(first_res, Err(PilotError::WriteWaitTimeout { .. })),
        "expected first stalled write to time out, got {first_res:?}"
    );

    // 释放外部写锁，待单写者恢复并跳过所有已取消/超时任务。
    let _ = release_tx.send(());
    locker_thread.join().expect("join locker thread");
    tokio::time::sleep(Duration::from_millis(50)).await;

    // 确认首个已进入写线程的任务与所有已超时排队任务均回滚/跳过，绝未迟到落库。
    let stalled_first_persisted = storage
        .lookup_api_key("ak_stalled_first")
        .await
        .expect("lookup first timed-out key");
    assert!(
        stalled_first_persisted.is_none(),
        "first started write ak_stalled_first must roll back and never commit after WriteWaitTimeout"
    );
    for idx in 0..10 {
        let key = storage
            .lookup_api_key(&format!("ak_burst_{idx}"))
            .await
            .expect("lookup skipped key");
        assert!(
            key.is_none(),
            "timed-out or overloaded write ak_burst_{idx} must not be persisted"
        );
    }

    // 验证统计指标与后续写恢复正常。
    let health = storage.wal_health();
    assert!(health.write_wait_timeouts >= 1);
    assert!(health.write_overloads >= 1);

    let recovered = ApiKeySeed::from_secret("ak_recovered", "sec_ok");
    storage
        .upsert_api_key(&recovered)
        .await
        .expect("writes must recover after contention clears");
    assert!(
        storage
            .lookup_api_key("ak_recovered")
            .await
            .expect("lookup recovered")
            .is_some()
    );

    let _ = storage.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_growth_triggers_soft_threshold_checkpoint_and_truncate_reclaims() {
    let temp = TempDbGuard::new("wal_checkpoint");
    let cfg = WalStorageConfig::new(&temp.db_path)
        .with_read_pool_size(2)
        // 调高 SQLite 内置 autocheckpoint，确保先命中应用侧 64 KiB 软阈值主动 checkpoint。
        .with_wal_autocheckpoint_pages(10_000)
        .with_max_wal_bytes_soft(64 * 1024)
        .with_metrics_flush_interval(Duration::from_secs(60));
    let storage = SqliteWalStorage::open(cfg).expect("open wal storage");

    let payload = "x".repeat(4096);
    let mut peak_wal_bytes = 0u64;
    for i in 0..64 {
        let _ = storage
            .create_session(&format!("wal-user-{i}"), &payload, 3600)
            .await
            .expect("write session payload");
        peak_wal_bytes = peak_wal_bytes.max(storage.wal_health().wal_bytes);
    }

    assert!(
        peak_wal_bytes > 64 * 1024,
        "expected WAL file to grow past 64 KiB soft threshold, peak was {peak_wal_bytes}"
    );

    let mid_health = storage.wal_health();
    assert!(
        mid_health.checkpoint_runs >= 1,
        "soft WAL byte threshold must automatically trigger passive checkpoint"
    );
    assert!(mid_health.last_checkpoint_log_frames >= 0);
    assert!(mid_health.last_checkpoint_checkpointed_frames >= 0);

    // 显式执行 TRUNCATE checkpoint 回收 WAL 文件体积。
    let cp = storage
        .run_checkpoint(CheckpointMode::Truncate)
        .await
        .expect("truncate checkpoint");
    assert_eq!(cp.busy, 0);
    assert!(cp.checkpointed_frames >= 0);

    let after_health = storage.wal_health();
    assert!(after_health.checkpoint_runs > mid_health.checkpoint_runs);
    assert!(
        after_health.wal_bytes < peak_wal_bytes,
        "truncate checkpoint must reclaim WAL file size: before={peak_wal_bytes}, after={}",
        after_health.wal_bytes
    );

    let _ = storage.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sixteen_concurrent_same_totp_atomic_anti_replay_strictly_one_wins() {
    let temp = TempDbGuard::new("totp_replay");
    let cfg = WalStorageConfig::new(&temp.db_path)
        .with_read_pool_size(4)
        .with_metrics_flush_interval(Duration::from_secs(60));
    let storage = Arc::new(SqliteWalStorage::open(cfg).expect("open wal storage"));

    // 1. 直接压测存储层 consume_totp_once：16 并发同一三元组严格 1 成功 15 拒绝。
    let direct_hash = sha256_bytes(b"87654321");
    let barrier_a = Arc::new(tokio::sync::Barrier::new(16));
    let mut direct_tasks = Vec::with_capacity(16);
    for _ in 0..16 {
        let s = Arc::clone(&storage);
        let b = Arc::clone(&barrier_a);
        direct_tasks.push(tokio::spawn(async move {
            b.wait().await;
            s.consume_totp_once("ak_direct", 60_000, direct_hash, u64::MAX / 2)
                .await
                .expect("consume_totp_once")
        }));
    }
    let mut direct_ok = 0usize;
    let mut direct_rejected = 0usize;
    for t in direct_tasks {
        if t.await.expect("join") {
            direct_ok += 1;
        } else {
            direct_rejected += 1;
        }
    }
    assert_eq!(direct_ok, 1);
    assert_eq!(direct_rejected, 15);

    // 2. 端到端压测 HxApiKeyTotpVerifier：16 并发携同一合法 API Key + 8 位 TOTP，严格 1 放行 15 拒收。
    let fixed_now = 1_750_000_020u64;
    let totp_secret = b"hx-pilot-concurrent-totp-secret!";
    let seed = ApiKeySeed::from_secret("ak_e2e", "sec_e2e_999")
        .with_subject("pilot-caller")
        .with_scopes(["echo:write"])
        .with_totp_secret(totp_secret.to_vec())
        .with_allowed_endpoints(["/api/v1/example/echo"]);
    storage.upsert_api_key(&seed).await.expect("upsert key");

    let verifier = Arc::new(
        HxApiKeyTotpVerifier::new(
            Arc::clone(&storage) as Arc<dyn AuthCredentialStore>,
            HxAuthPolicy::default(),
        )
        .with_clock(Arc::new(move || fixed_now)),
    );
    let valid_totp = compute_totp_token(totp_secret, fixed_now);

    let barrier_b = Arc::new(tokio::sync::Barrier::new(16));
    let mut verify_tasks = Vec::with_capacity(16);
    for _ in 0..16 {
        let v = Arc::clone(&verifier);
        let b = Arc::clone(&barrier_b);
        let token = valid_totp.clone();
        verify_tasks.push(tokio::spawn(async move {
            let req = Request::builder()
                .method("POST")
                .uri("/api/v1/example/echo")
                .header(
                    X_API_KEY_HEADER,
                    HeaderValue::from_static("ak_e2e.sec_e2e_999"),
                )
                .header(
                    X_TOTP_TOKEN_HEADER,
                    HeaderValue::from_str(&token).expect("totp header"),
                )
                .body(())
                .expect("build request");
            let (parts, ()) = req.into_parts();
            let route_id = RouteId::from("example_echo");
            b.wait().await;
            v.verify(&parts, &route_id).await
        }));
    }

    let mut verified_ok = 0usize;
    let mut verified_401 = 0usize;
    for t in verify_tasks {
        match t.await.expect("join verifier") {
            Ok(caller) => {
                assert_eq!(caller.subject(), "pilot-caller");
                verified_ok += 1;
            }
            Err(AuthError::Unauthenticated { .. }) => {
                verified_401 += 1;
            }
            other => panic!("unexpected auth result during concurrent replay: {other:?}"),
        }
    }
    assert_eq!(verified_ok, 1, "strictly one caller may pass TOTP verifier");
    assert_eq!(verified_401, 15, "all 15 concurrent replays must get 401");

    let _ = storage.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn metrics_batch_flush_and_graceful_shutdown_zero_loss() {
    let temp = TempDbGuard::new("metrics_zero_loss");
    let cfg = WalStorageConfig::new(&temp.db_path)
        .with_read_pool_size(2)
        // 使用 80ms 短周期验证后台定时聚合批刷生效。
        .with_metrics_flush_interval(Duration::from_millis(80));
    let storage = Arc::new(SqliteWalStorage::open(cfg).expect("open wal storage"));

    let paths = [
        "/api/v1/example/yiyan",
        "/api/v1/example/echo",
        "/api/v1/info/list",
    ];
    let mut workers = Vec::with_capacity(8);
    for w in 0..8usize {
        let s = Arc::clone(&storage);
        workers.push(tokio::spawn(async move {
            for i in 0..100usize {
                let path = paths[(w + i) % paths.len()];
                s.record_hit(path, i % 4 != 0);
            }
        }));
    }
    for w in workers {
        w.await.expect("join metric producer");
    }

    // 等待后台定时批刷落盘（800 次总计次 -> pending 归零）。
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while storage.wal_health().pending_metric_hits > 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert_eq!(
        storage.wal_health().pending_metric_hits,
        0,
        "background metrics flusher must drain all 800 buffered hits"
    );

    // 停机前再注入 250 次纯内存增量，不调用 flush_now，直接 shutdown 验证零丢数。
    for i in 0..250usize {
        let path = paths[i % paths.len()];
        storage.record_hit(path, true);
    }
    let shutdown_report = storage.shutdown().await.expect("shutdown");
    assert!(!shutdown_report.already_shutdown);
    assert!(shutdown_report.final_checkpoint.is_some());

    // 重复调用 shutdown 必须幂等。
    let second_shutdown = storage.shutdown().await.expect("second shutdown");
    assert!(second_shutdown.already_shutdown);

    // 重新打开数据库核对持久化总数恰好等于 800 + 250 = 1050，且 ok/err 精确无丢。
    let reopened =
        SqliteWalStorage::open(WalStorageConfig::new(&temp.db_path)).expect("reopen storage");
    let mut persisted_total = 0u64;
    let mut persisted_ok = 0u64;
    let mut persisted_err = 0u64;
    for path in paths {
        let m = reopened
            .get_metrics(path)
            .await
            .expect("read metrics")
            .expect("path metrics persisted");
        assert!(m.last_flushed_at_unix.is_some());
        persisted_total += m.total_hits;
        persisted_ok += m.ok_hits;
        persisted_err += m.error_hits;
    }
    assert_eq!(persisted_total, 1050);
    assert_eq!(persisted_ok, 600 + 250);
    assert_eq!(persisted_err, 200);

    let _ = reopened.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn session_hash_only_expiry_revocation_and_ip_login_failure_ban() {
    let temp = TempDbGuard::new("session_ban");
    let cfg = WalStorageConfig::new(&temp.db_path)
        .with_read_pool_size(2)
        .with_login_failure_policy(Duration::from_secs(60), 4, Duration::from_secs(1))
        .with_metrics_flush_interval(Duration::from_secs(60));
    let storage = SqliteWalStorage::open(cfg).expect("open wal storage");

    // 1. Session 仅存 SHA-256 哈希，不存明文 token。
    let long_sess = storage
        .create_session("alice", r#"{"scope":"pilot"}"#, 3600)
        .await
        .expect("create long session");
    assert_eq!(
        hash_session_token(&long_sess.raw_token),
        long_sess.token_hash
    );

    let active = storage
        .validate_and_touch_session(long_sess.token_hash)
        .await
        .expect("validate active")
        .expect("session active");
    assert_eq!(active.user_id, "alice");
    assert_eq!(active.payload, r#"{"scope":"pilot"}"#);

    {
        let raw_conn = Connection::open(&temp.db_path).expect("raw inspect");
        let plaintext_hits: i64 = raw_conn
            .query_row(
                "SELECT COUNT(*) FROM sessions \
                 WHERE user_id = ?1 OR payload LIKE '%' || ?1 || '%' OR hex(token_hash) = upper(?1)",
                rusqlite::params![long_sess.raw_token],
                |r| r.get(0),
            )
            .expect("query raw token");
        assert_eq!(plaintext_hits, 0, "raw session token must never be stored");

        let stored_hash: Vec<u8> = raw_conn
            .query_row("SELECT token_hash FROM sessions LIMIT 1", [], |r| r.get(0))
            .expect("select hash");
        assert_eq!(stored_hash.as_slice(), long_sess.token_hash.as_slice());
    }

    // 2. 吊销后立即失效，重复吊销返回 false。
    assert!(
        storage
            .revoke_session(long_sess.token_hash)
            .await
            .expect("revoke")
    );
    assert!(
        !storage
            .revoke_session(long_sess.token_hash)
            .await
            .expect("revoke again")
    );
    assert!(
        storage
            .validate_and_touch_session(long_sess.token_hash)
            .await
            .expect("validate revoked")
            .is_none()
    );

    // 3. 短 TTL 会话到期后自动失效。
    let short_sess = storage
        .create_session("bob", r#"{"ephemeral":true}"#, 1)
        .await
        .expect("create short session");
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert!(
        storage
            .validate_and_touch_session(short_sess.token_hash)
            .await
            .expect("validate expired")
            .is_none(),
        "expired session must return None"
    );

    // 4. IP 连续登录失败达到阈值 4 触发封禁，不影响其他 IP，且封禁期满自动解除。
    let attacker_ip = "198.51.100.42";
    let clean_ip = "198.51.100.43";
    assert!(!storage.is_ip_banned(attacker_ip).await.expect("check init"));

    for attempt in 1..=3u32 {
        let status = storage
            .record_login_failure(attacker_ip)
            .await
            .expect("record failure");
        assert_eq!(status.failures, attempt);
        assert!(!status.banned);
        assert!(status.banned_until_unix.is_none());
    }
    let banned_status = storage
        .record_login_failure(attacker_ip)
        .await
        .expect("record 4th failure");
    assert_eq!(banned_status.failures, 4);
    assert!(banned_status.banned);
    assert!(banned_status.banned_until_unix.is_some());
    assert!(storage.is_ip_banned(attacker_ip).await.expect("is banned"));
    assert!(
        !storage
            .is_ip_banned(clean_ip)
            .await
            .expect("other ip unaffected")
    );

    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert!(
        !storage
            .is_ip_banned(attacker_ip)
            .await
            .expect("ban expired"),
        "IP ban must lift after ban_duration elapses"
    );

    let _ = storage.shutdown().await;
}
