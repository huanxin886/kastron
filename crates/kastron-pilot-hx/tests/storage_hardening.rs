#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use kastron_pilot_hx::{
    EndpointCatalogItem, EndpointCatalogStore, MetricsStore, PilotError, SessionStore,
    SqliteWalStorage, StorageErrorKind, WalStorageConfig,
};
use rusqlite::{Connection, OpenFlags};

struct TempDbGuard {
    dir: PathBuf,
    db_path: PathBuf,
}

impl TempDbGuard {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("kastron_pilot_hx_hard_{label}_{pid}_{id}"));
        let _ = std::fs::create_dir_all(&dir);
        let db_path = dir.join("pilot_hardening.sqlite");
        Self { dir, db_path }
    }
}

impl Drop for TempDbGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sqlite_version_meets_wal_reset_fix_and_single_writer_file_exclusion_holds() {
    // 强制校验内置 SQLite 版本 >= 3.49.2（修复 WAL-reset 缺陷）。
    assert!(
        rusqlite::version_number() >= 3_049_002,
        "bundled SQLite must be >= 3.49.2, got {}",
        rusqlite::version()
    );

    let temp = TempDbGuard::new("single_writer");
    let storage =
        SqliteWalStorage::open(WalStorageConfig::new(&temp.db_path)).expect("first open succeeds");

    // 同一 DB 路径禁止重复可写打开，必须立即返回 PilotError::Conflict。
    let dup = SqliteWalStorage::open(WalStorageConfig::new(&temp.db_path));
    assert!(
        matches!(dup, Err(PilotError::Conflict(_))),
        "duplicate writable open on same DB path must return Conflict, got {}",
        dup.err()
            .map(|e| e.to_string())
            .unwrap_or_else(|| "Ok".to_owned())
    );

    // 优雅停机释放锁文件与进程内规范路径登记后，允许重新打开。
    let report = storage.shutdown().await.expect("shutdown first");
    assert!(!report.already_shutdown);
    assert!(report.reader_drained);

    let reopened =
        SqliteWalStorage::open(WalStorageConfig::new(&temp.db_path)).expect("reopen after close");
    let _ = reopened.shutdown().await.expect("shutdown reopened");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pinned_reader_blocks_wal_then_release_triggers_online_truncate_reclamation() {
    let temp = TempDbGuard::new("pinned_wal_truncate");
    let cfg = WalStorageConfig::new(&temp.db_path)
        .with_read_pool_size(2)
        // 调高 SQLite 内置 autocheckpoint，确保由应用侧 64 KiB 软阈值巡检触发 PASSIVE -> 有预算 TRUNCATE；
        // 放宽写等待预算，避免外部钉住读快照阻塞有预算 TRUNCATE 期间误触发常规写超时。
        .with_busy_timeout(Duration::from_millis(50))
        .with_write_wait_budget(Duration::from_secs(2))
        .with_wal_autocheckpoint_pages(10_000)
        .with_max_wal_bytes_soft(64 * 1024)
        .with_metrics_flush_interval(Duration::from_millis(120));
    let storage = SqliteWalStorage::open(cfg).expect("open wal storage");

    // 先写入一行初始化 WAL，再用独立只读连接开启读事务钉住旧快照，阻断 WAL 物理回收。
    let _ = storage
        .create_session("seed-user", "init", 3600)
        .await
        .expect("seed session");

    let pinned_reader = Connection::open_with_flags(
        &temp.db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .expect("open pinned external reader");
    pinned_reader
        .execute_batch("BEGIN DEFERRED;")
        .expect("begin read tx");
    let _seed_count: i64 = pinned_reader
        .query_row("SELECT COUNT(*) FROM sessions", [], |r| r.get(0))
        .expect("pin snapshot");

    // 在读快照钉住期间写入 > 128 KiB 数据，WAL 增长且存在无法回填的帧。
    let payload = "W".repeat(4096);
    for i in 0..48 {
        let _ = storage
            .create_session(&format!("pinned-user-{i}"), &payload, 3600)
            .await
            .expect("write while pinned");
    }

    let pinned_health = storage.wal_health();
    assert!(
        pinned_health.wal_bytes > 64 * 1024,
        "expected WAL to exceed 64 KiB while pinned reader holds snapshot, got {}",
        pinned_health.wal_bytes
    );
    assert!(
        pinned_health.peak_wal_bytes >= pinned_health.wal_bytes,
        "peak_wal_bytes must track observed WAL peak"
    );
    assert!(
        pinned_health.uncheckpointed_frames > 0 || pinned_health.last_checkpoint_busy > 0,
        "pinned reader should leave uncheckpointed frames or busy checkpoint: {pinned_health:?}"
    );
    let peak_before_release = pinned_health.wal_bytes;

    // 释放外部读快照，再触发在线软阈值巡检与少量写入，验证无需重启即可在线物理回收 WAL 体积。
    pinned_reader
        .execute_batch("COMMIT;")
        .expect("release pinned snapshot");
    drop(pinned_reader);

    for i in 0..16 {
        let _ = storage
            .create_session(&format!("post-release-{i}"), "ok", 3600)
            .await
            .expect("write after release");
    }

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let h = storage.wal_health();
        if h.wal_bytes < peak_before_release && h.uncheckpointed_frames == 0 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "online PASSIVE->TRUNCATE failed to reclaim WAL after reader released: before={peak_before_release}, now={h:?}"
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
    }

    let reclaimed = storage.wal_health();
    assert!(
        reclaimed.wal_bytes < peak_before_release,
        "expected online WAL reclamation: peak={peak_before_release}, after={}",
        reclaimed.wal_bytes
    );
    assert!(reclaimed.peak_wal_bytes >= peak_before_release);
    assert_eq!(reclaimed.checkpoint_failures, 0);

    let report = storage.shutdown().await.expect("shutdown");
    assert!(report.reader_drained);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn metrics_cancelled_and_retried_flushes_have_zero_loss_and_zero_duplicates() {
    let temp = TempDbGuard::new("metrics_cancel_idempotent");
    let cfg = WalStorageConfig::new(&temp.db_path)
        .with_read_pool_size(2)
        .with_metrics_flush_interval(Duration::from_secs(60));
    let storage = Arc::new(SqliteWalStorage::open(cfg).expect("open wal storage"));

    let path = "/api/v1/example/yiyan";
    let mut expected_ok = 0u64;
    let mut expected_err = 0u64;

    // 分 5 轮并发记录命中并主动取消部分调用方的 flush_now() future，验证批次不丢也不重计。
    for round in 0..5u64 {
        for i in 0..60u64 {
            let ok = (round + i) % 3 != 0;
            storage.record_hit(path, ok);
            if ok {
                expected_ok += 1;
            } else {
                expected_err += 1;
            }
        }

        // 启动一个立即被取消的 flush_now 调用与一个正常等待的 flush_now 调用。
        let cancelled = {
            let s = Arc::clone(&storage);
            tokio::spawn(async move {
                let _ = s.flush_now().await;
            })
        };
        cancelled.abort();
        let _ = cancelled.await;

        // 再紧接着重试一次 flush_now，确保同一批数据由后台串行刷盘器幂等提交。
        let _ = storage.flush_now().await.expect("retry flush_now");
    }

    // 停机前再注入 100 次不显式调用 flush_now 的增量。
    for i in 0..100u64 {
        let ok = i % 2 == 0;
        storage.record_hit(path, ok);
        if ok {
            expected_ok += 1;
        } else {
            expected_err += 1;
        }
    }

    let report = storage.shutdown().await.expect("shutdown must not fail");
    assert!(report.reader_drained);
    assert_eq!(storage.wal_health().pending_metric_hits, 0);

    // 停机后用独立只读 rusqlite::Connection 直接核查磁盘表精确数值。
    let ro_conn = Connection::open_with_flags(
        &temp.db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .expect("open readonly disk verifier");
    let (total_hits, ok_hits, error_hits): (i64, i64, i64) = ro_conn
        .query_row(
            "SELECT total_hits, ok_hits, error_hits FROM endpoint_metrics WHERE path = ?1",
            rusqlite::params![path],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .expect("query persisted metrics");

    let expected_total = expected_ok + expected_err;
    assert_eq!(total_hits as u64, expected_total);
    assert_eq!(ok_hits as u64, expected_ok);
    assert_eq!(error_hits as u64, expected_err);
    assert_eq!(total_hits, ok_hits + error_hits);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_reads_drain_cleanly_on_concurrent_shutdown_and_reject_post_close() {
    let temp = TempDbGuard::new("reader_drain_shutdown");
    let cfg = WalStorageConfig::new(&temp.db_path)
        .with_read_pool_size(4)
        .with_metrics_flush_interval(Duration::from_secs(60));
    let storage = Arc::new(SqliteWalStorage::open(cfg).expect("open wal storage"));

    storage
        .sync_endpoints(&[EndpointCatalogItem {
            path: "/api/v1/example/yiyan".to_owned(),
            method: "GET".to_owned(),
            name: "Yiyan".to_owned(),
            category: "example".to_owned(),
            description: "Synthetic quote".to_owned(),
            is_public: true,
            enabled: true,
            rate_limit_per_min: 120,
        }])
        .await
        .expect("seed catalog");

    // 并发 8 个读任务与 2 个并发 shutdown 同时推进，验证读池排空不 panic、无竞态死锁。
    let mut readers = Vec::with_capacity(8);
    for _ in 0..8 {
        let s = Arc::clone(&storage);
        readers.push(tokio::spawn(async move {
            for _ in 0..10 {
                match s.list_public_endpoints().await {
                    Ok(items) => assert_eq!(items.len(), 1),
                    Err(PilotError::StorageUnavailable {
                        kind: StorageErrorKind::Closed,
                        ..
                    }) => break,
                    Err(other) => panic!("unexpected read error during shutdown: {other:?}"),
                }
            }
        }));
    }

    let s1 = Arc::clone(&storage);
    let s2 = Arc::clone(&storage);
    let (r1, r2) = tokio::join!(s1.shutdown(), s2.shutdown());
    let rep1 = r1.expect("first concurrent shutdown");
    let rep2 = r2.expect("second concurrent shutdown");
    assert!(rep1.reader_drained);
    assert!(rep2.reader_drained);
    assert_ne!(
        rep1.already_shutdown, rep2.already_shutdown,
        "exactly one concurrent shutdown caller should lead while the other awaits terminal state"
    );

    for handle in readers {
        handle.await.expect("join reader");
    }

    // 停机后新的读/写请求必须清晰返回 StorageUnavailable(Closed)。
    let post_read = storage.list_public_endpoints().await;
    assert!(matches!(
        post_read,
        Err(PilotError::StorageUnavailable {
            kind: StorageErrorKind::Closed,
            ..
        })
    ));
    let post_write = storage.create_session("u", "p", 60).await;
    assert!(matches!(
        post_write,
        Err(PilotError::StorageUnavailable {
            kind: StorageErrorKind::Closed,
            ..
        })
    ));
}
