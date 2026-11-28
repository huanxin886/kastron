use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use rusqlite::Connection;

use crate::auth::sha256_bytes;
use crate::config::WalStorageConfig;
use crate::error::PilotError;
use crate::storage::{
    ApiKeySeed, AuthCredentialStore, CheckpointMode, EndpointCatalogItem, EndpointCatalogStore,
    MetricsStore, RateLimitStore, SessionStore, SqliteWalStorage, hash_session_token,
};

struct TempDbGuard {
    dir: PathBuf,
    db_path: PathBuf,
}

impl TempDbGuard {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("kastron_pilot_hx_{label}_{pid}_{id}"));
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

#[test]
fn bundled_sqlite_version_includes_wal_reset_fix() {
    assert!(
        rusqlite::version_number() >= 3_049_002,
        "bundled SQLite must be >= 3.49.2, got {} ({})",
        rusqlite::version_number(),
        rusqlite::version()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn opening_same_db_path_twice_is_rejected_until_shutdown() {
    let temp = TempDbGuard::new("single_writer_lock");
    let s1 = SqliteWalStorage::open(WalStorageConfig::new(&temp.db_path)).expect("first open");
    let dup = SqliteWalStorage::open(WalStorageConfig::new(&temp.db_path));
    assert!(
        matches!(dup, Err(PilotError::Conflict(_))),
        "duplicate writable open on same db path must fail with Conflict"
    );

    let report = s1.shutdown().await.expect("shutdown s1");
    assert!(!report.already_shutdown);
    assert!(report.reader_drained);

    let s2 = SqliteWalStorage::open(WalStorageConfig::new(&temp.db_path))
        .expect("reopen after shutdown must succeed");
    let _ = s2.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_concurrent_reads_and_writes_and_checkpoint_monitoring() {
    let temp = TempDbGuard::new("wal_rw_cp");
    let cfg = WalStorageConfig::new(&temp.db_path)
        .with_read_pool_size(4)
        .with_wal_autocheckpoint_pages(1000)
        .with_metrics_flush_interval(Duration::from_secs(60));
    let storage = SqliteWalStorage::open(cfg).expect("open wal storage");

    let catalog = vec![
        EndpointCatalogItem {
            path: "/info/list".to_owned(),
            method: "GET".to_owned(),
            name: "Public Info List".to_owned(),
            category: "info".to_owned(),
            description: "List public endpoints".to_owned(),
            is_public: true,
            enabled: true,
            rate_limit_per_min: 120,
        },
        EndpointCatalogItem {
            path: "/admin/secret".to_owned(),
            method: "POST".to_owned(),
            name: "Admin Secret".to_owned(),
            category: "admin".to_owned(),
            description: "Private admin endpoint".to_owned(),
            is_public: false,
            enabled: true,
            rate_limit_per_min: 30,
        },
    ];
    let synced = storage.sync_endpoints(&catalog).await.expect("sync");
    assert_eq!(synced, 2);

    let mut handles = Vec::new();
    for i in 0..16 {
        let s = storage.clone();
        handles.push(tokio::spawn(async move {
            let public_list = s.list_public_endpoints().await.expect("list public");
            assert_eq!(public_list.len(), 1);
            assert_eq!(public_list[0].path, "/info/list");
            let detail = s
                .get_endpoint_detail("/info/list")
                .await
                .expect("detail")
                .expect("exists");
            assert_eq!(detail.rate_limit_per_min, 120);

            let decision = s
                .check_and_consume(&format!("scope-{i}"), 5, 60)
                .await
                .expect("rate limit");
            assert!(decision.allowed);
            assert_eq!(decision.remaining, 4);
        }));
    }
    for h in handles {
        h.await.expect("join worker");
    }

    let cp = storage
        .run_checkpoint(CheckpointMode::Passive)
        .await
        .expect("checkpoint");
    assert!(cp.log_frames >= 0);

    let health = storage.wal_health();
    assert!(health.checkpoint_runs >= 1);
    assert_eq!(health.checkpoint_failures, 0);
    assert_eq!(health.write_overloads, 0);
    assert_eq!(health.write_wait_timeouts, 0);
    assert!(health.uncheckpointed_frames >= 0);
    assert!(!health.is_shutdown);

    // 验证借出读连接时的停机排空与并发 shutdown 共享同一终态。
    let reader_holder = {
        let s = storage.clone();
        tokio::spawn(async move {
            s.hold_read_connection_for_test(Duration::from_millis(80))
                .await
        })
    };
    tokio::time::sleep(Duration::from_millis(15)).await;

    let (r1, r2) = tokio::join!(storage.shutdown(), storage.shutdown());
    let report1 = r1.expect("shutdown 1");
    let report2 = r2.expect("shutdown 2");
    assert!(report1.reader_drained);
    assert!(report2.reader_drained);
    assert!(report1.final_checkpoint.is_some());
    assert!(storage.wal_health().is_shutdown);
    let _ = reader_holder.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn write_wait_budget_timeout_and_queue_overload_fail_fast() {
    let temp = TempDbGuard::new("write_budget");
    let cfg = WalStorageConfig::new(&temp.db_path)
        .with_read_pool_size(2)
        .with_write_wait_budget(Duration::from_millis(60))
        .with_max_write_queue(2)
        .with_metrics_flush_interval(Duration::from_secs(60));
    let storage = SqliteWalStorage::open(cfg).expect("open wal storage");

    let blocker = {
        let s = storage.clone();
        tokio::spawn(async move {
            s.inject_writer_stall_for_test(Duration::from_millis(180))
                .await
        })
    };
    tokio::time::sleep(Duration::from_millis(15)).await;

    let timed_out_seed = ApiKeySeed::from_secret("k_should_not_persist", "secret_val");
    let timeout_res = storage.upsert_api_key(&timed_out_seed).await;
    assert!(
        matches!(timeout_res, Err(PilotError::WriteWaitTimeout { retry_after_secs }) if retry_after_secs >= 1),
        "expected WriteWaitTimeout, got {timeout_res:?}"
    );

    let mut burst = Vec::new();
    for idx in 0..8 {
        let s = storage.clone();
        burst.push(tokio::spawn(async move {
            s.check_and_consume(&format!("burst-{idx}"), 10, 60).await
        }));
    }
    let mut saw_overload_or_timeout = 0usize;
    for h in burst {
        if let Err(PilotError::Overloaded { .. } | PilotError::WriteWaitTimeout { .. }) =
            h.await.expect("join burst")
        {
            saw_overload_or_timeout += 1;
        }
    }
    assert!(saw_overload_or_timeout > 0);
    let _ = blocker.await;

    tokio::time::sleep(Duration::from_millis(40)).await;
    let persisted = storage
        .lookup_api_key("k_should_not_persist")
        .await
        .expect("lookup");
    assert!(persisted.is_none());

    let health = storage.wal_health();
    assert!(health.write_wait_timeouts >= 1);

    let _ = storage.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sixteen_concurrent_totp_replays_allow_strictly_one() {
    let temp = TempDbGuard::new("totp_replay_16");
    let cfg = WalStorageConfig::new(&temp.db_path)
        .with_read_pool_size(4)
        .with_metrics_flush_interval(Duration::from_secs(60));
    let storage = Arc::new(SqliteWalStorage::open(cfg).expect("open wal storage"));

    let token_hash = sha256_bytes(b"12345678");
    let barrier = Arc::new(tokio::sync::Barrier::new(16));
    let mut tasks = Vec::with_capacity(16);

    for _ in 0..16 {
        let s = Arc::clone(&storage);
        let b = Arc::clone(&barrier);
        tasks.push(tokio::spawn(async move {
            b.wait().await;
            s.consume_totp_once("key_concurrent", 55_000, token_hash, u64::MAX / 2)
                .await
                .expect("consume totp")
        }));
    }

    let mut accepted = 0usize;
    let mut rejected = 0usize;
    for t in tasks {
        if t.await.expect("join") {
            accepted += 1;
        } else {
            rejected += 1;
        }
    }
    assert_eq!(accepted, 1, "strictly one request may consume the TOTP");
    assert_eq!(rejected, 15, "all remaining 15 replays must be rejected");

    let _ = storage.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn metrics_aggregation_idempotent_batches_and_shutdown_flush_have_zero_loss() {
    let temp = TempDbGuard::new("metrics_flush");
    let cfg = WalStorageConfig::new(&temp.db_path)
        .with_read_pool_size(2)
        .with_metrics_flush_interval(Duration::from_secs(60));
    let storage = SqliteWalStorage::open(cfg).expect("open wal storage");

    for i in 0..250 {
        storage.record_hit("/api/v1/query", i % 5 != 0);
    }
    assert_eq!(storage.wal_health().pending_metric_hits, 250);

    let pre_flush = storage
        .get_metrics("/api/v1/query")
        .await
        .expect("get metrics")
        .expect("metrics present");
    assert_eq!(pre_flush.total_hits, 250);
    assert_eq!(pre_flush.ok_hits, 200);
    assert_eq!(pre_flush.error_hits, 50);
    assert!(pre_flush.last_flushed_at_unix.is_none());

    // 模拟调用方在 flush_now 执行前立即取消 Future，仍不得丢失任何指标。
    let _ = tokio::time::timeout(Duration::from_nanos(1), storage.flush_now()).await;
    let _ = storage.flush_now().await.expect("flush_now");
    assert_eq!(storage.wal_health().pending_metric_hits, 0);

    for _ in 0..75 {
        storage.record_hit("/api/v1/query", true);
    }
    let shutdown_report = storage.shutdown().await.expect("shutdown");
    assert_eq!(shutdown_report.metrics_flushed.hits_flushed, 75);

    let reopened =
        SqliteWalStorage::open(WalStorageConfig::new(&temp.db_path)).expect("reopen storage");
    let persisted = reopened
        .get_metrics("/api/v1/query")
        .await
        .expect("read persisted")
        .expect("metrics persisted");
    assert_eq!(persisted.total_hits, 325);
    assert_eq!(persisted.ok_hits, 275);
    assert_eq!(persisted.error_hits, 50);
    assert!(persisted.last_flushed_at_unix.is_some());

    let _ = reopened.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn session_stores_only_sha256_hash_and_rate_limit_and_ip_ban_work_atomically() {
    let temp = TempDbGuard::new("session_rl");
    let cfg = WalStorageConfig::new(&temp.db_path)
        .with_read_pool_size(2)
        .with_login_failure_policy(Duration::from_secs(600), 3, Duration::from_secs(600))
        .with_metrics_flush_interval(Duration::from_secs(60));
    let storage = SqliteWalStorage::open(cfg).expect("open wal storage");

    let created = storage
        .create_session("user_42", r#"{"role":"admin"}"#, 3600)
        .await
        .expect("create session");
    assert_eq!(created.raw_token.len(), 64);
    assert_eq!(hash_session_token(&created.raw_token), created.token_hash);

    let validated = storage
        .validate_and_touch_session(created.token_hash)
        .await
        .expect("validate")
        .expect("active session");
    assert_eq!(validated.user_id, "user_42");
    assert_eq!(validated.payload, r#"{"role":"admin"}"#);

    {
        let raw_conn = Connection::open(&temp.db_path).expect("raw inspect");
        let count_raw: i64 = raw_conn
            .query_row(
                "SELECT COUNT(*) FROM sessions WHERE payload LIKE '%' || ?1 || '%' OR user_id = ?1",
                rusqlite::params![created.raw_token],
                |r| r.get(0),
            )
            .expect("query raw");
        assert_eq!(count_raw, 0);
        let stored_hash: Vec<u8> = raw_conn
            .query_row("SELECT token_hash FROM sessions LIMIT 1", [], |r| r.get(0))
            .expect("select hash");
        assert_eq!(stored_hash.as_slice(), created.token_hash.as_slice());
    }

    assert!(
        storage
            .revoke_session(created.token_hash)
            .await
            .expect("revoke")
    );
    assert!(
        storage
            .validate_and_touch_session(created.token_hash)
            .await
            .expect("validate revoked")
            .is_none()
    );

    assert!(
        !storage
            .is_ip_banned("203.0.113.9")
            .await
            .expect("check ban")
    );
    let s1 = storage
        .record_login_failure("203.0.113.9")
        .await
        .expect("f1");
    assert!(!s1.banned);
    assert_eq!(s1.failures, 1);
    let s2 = storage
        .record_login_failure("203.0.113.9")
        .await
        .expect("f2");
    assert!(!s2.banned);
    let s3 = storage
        .record_login_failure("203.0.113.9")
        .await
        .expect("f3");
    assert!(s3.banned);
    assert!(s3.banned_until_unix.is_some());
    assert!(
        storage
            .is_ip_banned("203.0.113.9")
            .await
            .expect("now banned")
    );

    let barrier = Arc::new(tokio::sync::Barrier::new(10));
    let mut rl_tasks = Vec::new();
    for _ in 0..10 {
        let s = storage.clone();
        let b = Arc::clone(&barrier);
        rl_tasks.push(tokio::spawn(async move {
            b.wait().await;
            s.check_and_consume("ip:203.0.113.10:/api/v1/data", 3, 60)
                .await
                .expect("check rate limit")
        }));
    }
    let mut allowed_cnt = 0usize;
    let mut denied_cnt = 0usize;
    for t in rl_tasks {
        let dec = t.await.expect("join rl");
        if dec.allowed {
            allowed_cnt += 1;
        } else {
            denied_cnt += 1;
            assert_eq!(dec.remaining, 0);
            assert!(dec.retry_after_secs >= 1);
        }
    }
    assert_eq!(allowed_cnt, 3);
    assert_eq!(denied_cnt, 7);

    let _ = storage.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn write_wait_timeout_from_sqlite_busy_counts_exactly_once() {
    let temp = TempDbGuard::new("busy_timeout_count_once");
    // 故意让 SQLite busy_timeout(10ms) 远小于 write_wait_budget(2s)，
    // 确定性覆盖写线程先于 tokio timeout_at 返回 WriteWaitTimeout 的路径。
    let cfg = WalStorageConfig::new(&temp.db_path)
        .with_read_pool_size(2)
        .with_busy_timeout(Duration::from_millis(10))
        .with_write_wait_budget(Duration::from_secs(2))
        .with_metrics_flush_interval(Duration::from_secs(60));
    let storage = SqliteWalStorage::open(cfg).expect("open wal storage");

    let (locked_tx, locked_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let (release_tx, release_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let db_path = temp.db_path.clone();
    let locker = std::thread::spawn(move || {
        let conn = Connection::open(&db_path).expect("open external locker");
        conn.execute_batch("BEGIN IMMEDIATE;")
            .expect("acquire external write lock");
        let _ = locked_tx.send(());
        let _ = release_rx.recv();
        let _ = conn.execute_batch("ROLLBACK;");
    });
    locked_rx.recv().expect("external lock acquired");

    let seed = ApiKeySeed::from_secret("k_busy_only", "secret_busy");
    let res = storage.upsert_api_key(&seed).await;
    assert!(
        matches!(res, Err(PilotError::WriteWaitTimeout { retry_after_secs }) if retry_after_secs >= 1),
        "expected WriteWaitTimeout from SQLITE_BUSY, got {res:?}"
    );
    assert_eq!(
        storage.wal_health().write_wait_timeouts,
        1,
        "writer-side WriteWaitTimeout must be counted immediately and exactly once"
    );

    let _ = release_tx.send(());
    locker.join().expect("join locker");
    assert!(
        storage
            .lookup_api_key("k_busy_only")
            .await
            .expect("lookup")
            .is_none()
    );
    assert_eq!(storage.wal_health().write_wait_timeouts, 1);

    let _ = storage.shutdown().await;
}
