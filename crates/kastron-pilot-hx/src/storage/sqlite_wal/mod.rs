mod lock_stats;
mod metrics_buffer;
mod ops_auth;
mod ops_read;
mod ops_write;
mod reader;
mod schema;
mod writer;

#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::config::WalStorageConfig;
use crate::error::{PilotError, PilotResult, StorageErrorKind};
use crate::storage::models::{
    ApiKeySeed, AuthVerificationOutcome, AuthVerificationRequest, CheckpointMode, CheckpointResult,
    CreatedSession, EndpointCatalogItem, EndpointMetrics, LoginFailureStatus, MetricsFlushReport,
    RateLimitDecision, SessionRecord, ShutdownReport, StoredApiKey, WalHealthSnapshot,
};
use crate::storage::sqlite_wal::lock_stats::{WalStats, file_len_or_zero, wal_sidecar_paths};
use crate::storage::sqlite_wal::metrics_buffer::MetricsBuffer;
use crate::storage::sqlite_wal::ops_auth::{LoginFailurePolicy, write_verify_and_consume_auth};
use crate::storage::sqlite_wal::reader::ReadConnectionPool;
use crate::storage::sqlite_wal::writer::SingleWriter;
use crate::storage::traits::{
    AuthCredentialStore, EndpointCatalogStore, MetricsStore, PilotFuture, RateLimitStore,
    SessionStore,
};

const MAX_USAGE_DEBOUNCE_CACHE_ENTRIES: usize = 4096;
const DEFAULT_READ_DRAIN_TIMEOUT: Duration = Duration::from_secs(3);

/// 单机 SQLite WAL 领域窄存储实现。
///
/// 对业务路由仅通过 5 个对象安全领域 Trait 暴露能力，内部采用：
/// - 独立单写者线程 + 进程内/OS 文件独占锁 + 有界写队列 + 贯通事务边界的写等待预算；
/// - 独立有界只读连接池 (`SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only=ON`) 与停机排空；
/// - 单分类纯内存指标聚合器 + 单写者串行幂等批刷 (`batch_id` 去重)；
/// - WAL 软阈值在线 `PASSIVE -> TRUNCATE` 回收与取消安全共享终态停机。
#[derive(Clone)]
pub struct SqliteWalStorage {
    inner: Arc<SqliteWalInner>,
}

struct SqliteWalInner {
    config: WalStorageConfig,
    wal_path: PathBuf,
    shm_path: PathBuf,
    writer: SingleWriter,
    reader: ReadConnectionPool,
    metrics: Arc<MetricsBuffer>,
    stats: Arc<WalStats>,
    usage_debounce: Mutex<HashMap<String, Instant>>,
    flusher_stop_tx: watch::Sender<bool>,
    flusher_task: Mutex<Option<JoinHandle<()>>>,
    shutdown_started: AtomicBool,
    shutdown_state_tx: watch::Sender<Option<PilotResult<ShutdownReport>>>,
}

impl Drop for SqliteWalInner {
    fn drop(&mut self) {
        let _ = self.flusher_stop_tx.send(true);
        if let Ok(mut guard) = self.flusher_task.lock() {
            if let Some(handle) = guard.take() {
                handle.abort();
            }
        }
        self.reader.close_idle_only();
        self.writer.shutdown_blocking_on_drop();
    }
}

impl SqliteWalStorage {
    /// 打开（或初始化）单机 SQLite WAL 窄存储；若当前处于 Tokio 运行时内，自动启动后台指标批刷任务。
    pub fn open(config: WalStorageConfig) -> PilotResult<Self> {
        config.validate()?;
        let stats = Arc::new(WalStats::new());
        let metrics = Arc::new(MetricsBuffer::new());
        let writer = SingleWriter::spawn(&config, Arc::clone(&stats), Arc::clone(&metrics))?;
        let reader =
            ReadConnectionPool::open(&config.db_path, config.read_pool_size, config.busy_timeout)?;
        let (wal_path, shm_path) = wal_sidecar_paths(&config.db_path);
        stats.observe_wal_bytes(file_len_or_zero(&wal_path));
        let (flusher_stop_tx, _flusher_stop_rx) = watch::channel(false);
        let (shutdown_state_tx, _shutdown_state_rx) = watch::channel(None);

        let storage = Self {
            inner: Arc::new(SqliteWalInner {
                config,
                wal_path,
                shm_path,
                writer,
                reader,
                metrics,
                stats,
                usage_debounce: Mutex::new(HashMap::new()),
                flusher_stop_tx,
                flusher_task: Mutex::new(None),
                shutdown_started: AtomicBool::new(false),
                shutdown_state_tx,
            }),
        };

        if tokio::runtime::Handle::try_current().is_ok() {
            storage.start_background_flusher();
        }

        Ok(storage)
    }

    /// 幂等启动后台定时指标批刷与 WAL 软阈值巡检任务。
    pub fn start_background_flusher(&self) {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let Ok(mut guard) = self.inner.flusher_task.lock() else {
            return;
        };
        if guard.is_some() || self.inner.shutdown_started.load(Ordering::Acquire) {
            return;
        }

        let mut stop_rx = self.inner.flusher_stop_tx.subscribe();
        let weak_inner = Arc::downgrade(&self.inner);
        let flush_interval = self.inner.config.metrics_flush_interval;

        let task = handle.spawn(async move {
            let mut ticker = tokio::time::interval(flush_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;

            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        let Some(inner) = weak_inner.upgrade() else {
                            break;
                        };
                        let storage = SqliteWalStorage { inner };
                        let _ = storage
                            .inner
                            .writer
                            .flush_metrics(storage.inner.config.write_wait_budget.max(Duration::from_millis(250)))
                            .await;
                        storage.inner.writer.request_soft_wal_reclaim();
                    }
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                }
            }
        });
        *guard = Some(task);
    }

    pub fn config(&self) -> &WalStorageConfig {
        &self.inner.config
    }

    fn login_failure_policy(&self) -> LoginFailurePolicy {
        LoginFailurePolicy {
            window_secs: self.inner.config.login_failure_window.as_secs().max(1),
            ban_threshold: self.inner.config.login_failure_ban_threshold,
            ban_duration_secs: self
                .inner
                .config
                .login_failure_ban_duration
                .as_secs()
                .max(1),
        }
    }

    /// 启动期或受控管理接口写入/更新 API Key 凭据及其白名单路径。
    pub fn upsert_api_key<'a>(&'a self, seed: &'a ApiKeySeed) -> PilotFuture<'a, ()> {
        let seed_owned = seed.clone();
        Box::pin(async move {
            self.inner
                .writer
                .execute_write(move |conn, guard| {
                    ops_write::write_upsert_api_key(conn, &seed_owned, guard)
                })
                .await
        })
    }

    /// 更新指定 API Key 的允许端点白名单列表。
    pub fn set_allowed_endpoints<'a>(
        &'a self,
        key_id: &'a str,
        paths: &'a [String],
    ) -> PilotFuture<'a, ()> {
        let key_id_owned = key_id.to_owned();
        let paths_owned = paths.to_vec();
        Box::pin(async move {
            self.inner
                .writer
                .execute_write(move |conn, guard| {
                    ops_write::write_set_allowed_endpoints(conn, &key_id_owned, &paths_owned, guard)
                })
                .await
        })
    }

    /// 采集当前 WAL 体积、峰值体积、写队列深度、超时/过载次数、checkpoint 详情与待刷指标数。
    pub fn wal_health(&self) -> WalHealthSnapshot {
        let stats = &self.inner.stats;
        let wal_bytes = file_len_or_zero(&self.inner.wal_path);
        stats.observe_wal_bytes(wal_bytes);
        WalHealthSnapshot {
            wal_bytes,
            peak_wal_bytes: stats.peak_wal_bytes.load(Ordering::Acquire),
            shm_bytes: file_len_or_zero(&self.inner.shm_path),
            write_queue_depth: stats.write_queue_depth.load(Ordering::Acquire),
            max_write_queue: self.inner.writer.max_write_queue(),
            write_wait_timeouts: stats.write_wait_timeouts.load(Ordering::Acquire),
            write_overloads: stats.write_overloads.load(Ordering::Acquire),
            checkpoint_runs: stats.checkpoint_runs.load(Ordering::Acquire),
            checkpoint_failures: stats.checkpoint_failures.load(Ordering::Acquire),
            last_checkpoint_busy: stats.last_checkpoint_busy.load(Ordering::Acquire),
            last_checkpoint_log_frames: stats.last_checkpoint_log_frames.load(Ordering::Acquire),
            last_checkpoint_checkpointed_frames: stats
                .last_checkpoint_checkpointed_frames
                .load(Ordering::Acquire),
            uncheckpointed_frames: stats.uncheckpointed_frames.load(Ordering::Acquire),
            pending_metric_hits: self.inner.metrics.pending_total_hits(),
            is_shutdown: self.inner.shutdown_started.load(Ordering::Acquire)
                || !self.inner.writer.is_accepting(),
        }
    }

    /// 显式执行指定模式的 `PRAGMA wal_checkpoint(...)` 并刷新观测指标。
    pub fn run_checkpoint(&self, mode: CheckpointMode) -> PilotFuture<'_, CheckpointResult> {
        Box::pin(async move { self.inner.writer.run_checkpoint(mode).await })
    }

    /// 取消安全的优雅停机流程：
    /// 首次调用在后台独立任务驱动停机并广播共享 `watch` 终态，后续并发调用等待同一终态；
    /// 停机严格按序停止定时刷盘、停止新业务写、排空读池、执行不吞错的最终 Metrics 冲刷与收尾 checkpoint。
    pub fn shutdown(&self) -> PilotFuture<'_, ShutdownReport> {
        Box::pin(async move {
            let mut state_rx = self.inner.shutdown_state_tx.subscribe();
            let is_initiator = !self.inner.shutdown_started.swap(true, Ordering::AcqRel);

            if is_initiator {
                let inner = Arc::clone(&self.inner);
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    handle.spawn(async move {
                        let outcome = run_shutdown_sequence(&inner).await;
                        let _ = inner.shutdown_state_tx.send(Some(outcome));
                    });
                } else {
                    let outcome = run_shutdown_sequence(&inner).await;
                    let _ = inner.shutdown_state_tx.send(Some(outcome));
                }
            }

            loop {
                if let Some(res) = state_rx.borrow().clone() {
                    return match res {
                        Ok(mut report) => {
                            if !is_initiator {
                                report.already_shutdown = true;
                            }
                            Ok(report)
                        }
                        Err(err) => Err(err),
                    };
                }
                if state_rx.changed().await.is_err() {
                    return Err(PilotError::storage_unavailable(StorageErrorKind::Closed, 1));
                }
            }
        })
    }

    #[cfg(test)]
    pub(crate) async fn inject_writer_stall_for_test(&self, delay: Duration) -> PilotResult<()> {
        self.inner
            .writer
            .execute_write(move |_conn, _guard| {
                std::thread::sleep(delay);
                Ok(())
            })
            .await
    }

    #[cfg(test)]
    pub(crate) async fn hold_read_connection_for_test(&self, delay: Duration) -> PilotResult<()> {
        self.inner
            .reader
            .execute_read(move |_conn| {
                std::thread::sleep(delay);
                Ok(())
            })
            .await
    }
}

async fn run_shutdown_sequence(inner: &Arc<SqliteWalInner>) -> PilotResult<ShutdownReport> {
    let _ = inner.flusher_stop_tx.send(true);
    let flusher = inner
        .flusher_task
        .lock()
        .ok()
        .and_then(|mut guard| guard.take());
    if let Some(handle) = flusher {
        let _ = handle.await;
    }

    inner.writer.stop_accepting();
    let reader_drained = inner
        .reader
        .close_and_drain(DEFAULT_READ_DRAIN_TIMEOUT)
        .await;
    let (flush_res, final_checkpoint) = inner.writer.shutdown_and_join().await;

    // 绝不吞掉最终刷盘错误：若刷盘失败必须向上报错，同时写线程与独占锁已安全释放。
    let metrics_flushed = flush_res?;

    Ok(ShutdownReport {
        metrics_flushed,
        final_checkpoint,
        reader_drained,
        already_shutdown: false,
    })
}

impl AuthCredentialStore for SqliteWalStorage {
    fn lookup_api_key<'a>(&'a self, key_id: &'a str) -> PilotFuture<'a, Option<StoredApiKey>> {
        let key_id_owned = key_id.to_owned();
        Box::pin(async move {
            self.inner
                .reader
                .execute_read(move |conn| ops_read::read_lookup_api_key(conn, &key_id_owned))
                .await
        })
    }

    fn is_endpoint_allowed<'a>(&'a self, key_id: &'a str, path: &'a str) -> PilotFuture<'a, bool> {
        let key_id_owned = key_id.to_owned();
        let path_owned = path.to_owned();
        Box::pin(async move {
            self.inner
                .reader
                .execute_read(move |conn| {
                    ops_read::read_is_endpoint_allowed(conn, &key_id_owned, &path_owned)
                })
                .await
        })
    }

    fn consume_totp_once<'a>(
        &'a self,
        key_id: &'a str,
        time_step: u64,
        token_hash: [u8; 32],
        expires_at_unix: u64,
    ) -> PilotFuture<'a, bool> {
        let key_id_owned = key_id.to_owned();
        Box::pin(async move {
            self.inner
                .writer
                .execute_write(move |conn, guard| {
                    ops_write::write_consume_totp_once(
                        conn,
                        &key_id_owned,
                        time_step,
                        token_hash,
                        expires_at_unix,
                        guard,
                    )
                })
                .await
        })
    }

    fn verify_and_consume_auth<'a>(
        &'a self,
        req: &'a AuthVerificationRequest,
    ) -> PilotFuture<'a, AuthVerificationOutcome> {
        let req_owned = req.clone();
        let policy = self.login_failure_policy();
        Box::pin(async move {
            self.inner
                .writer
                .execute_write(move |conn, guard| {
                    write_verify_and_consume_auth(conn, &req_owned, policy, guard)
                })
                .await
        })
    }

    fn touch_key_usage_debounced<'a>(&'a self, key_id: &'a str) -> PilotFuture<'a, ()> {
        let key_id_owned = key_id.to_owned();
        Box::pin(async move {
            let debounce = self.inner.config.usage_touch_debounce;
            let should_write = if debounce.is_zero() {
                true
            } else {
                let now = Instant::now();
                let mut guard = match self.inner.usage_debounce.lock() {
                    Ok(g) => g,
                    Err(poisoned) => poisoned.into_inner(),
                };
                if guard.len() >= MAX_USAGE_DEBOUNCE_CACHE_ENTRIES
                    && !guard.contains_key(&key_id_owned)
                {
                    guard.retain(|_, seen| now.saturating_duration_since(*seen) < debounce);
                    if guard.len() >= MAX_USAGE_DEBOUNCE_CACHE_ENTRIES {
                        guard.clear();
                    }
                }
                match guard.get(&key_id_owned).copied() {
                    Some(last) if now.saturating_duration_since(last) < debounce => false,
                    _ => {
                        guard.insert(key_id_owned.clone(), now);
                        true
                    }
                }
            };

            if !should_write {
                return Ok(());
            }

            let now_secs = ops_write::now_unix_secs();
            self.inner
                .writer
                .execute_write(move |conn, guard| {
                    ops_write::write_touch_key_usage(conn, &key_id_owned, now_secs, guard)
                })
                .await
        })
    }

    fn revoke_api_key<'a>(&'a self, key_id: &'a str) -> PilotFuture<'a, bool> {
        let key_id_owned = key_id.to_owned();
        Box::pin(async move {
            self.inner
                .writer
                .execute_write(move |conn, guard| {
                    ops_write::write_revoke_api_key(conn, &key_id_owned, guard)
                })
                .await
        })
    }
}

impl EndpointCatalogStore for SqliteWalStorage {
    fn sync_endpoints<'a>(&'a self, items: &'a [EndpointCatalogItem]) -> PilotFuture<'a, usize> {
        let owned_items = items.to_vec();
        Box::pin(async move {
            self.inner
                .writer
                .execute_write(move |conn, guard| {
                    ops_write::write_sync_endpoints(conn, &owned_items, guard)
                })
                .await
        })
    }

    fn list_public_endpoints(&self) -> PilotFuture<'_, Vec<EndpointCatalogItem>> {
        Box::pin(async move {
            self.inner
                .reader
                .execute_read(ops_read::read_list_public_endpoints)
                .await
        })
    }

    fn get_endpoint_detail<'a>(
        &'a self,
        path: &'a str,
    ) -> PilotFuture<'a, Option<EndpointCatalogItem>> {
        let path_owned = path.to_owned();
        Box::pin(async move {
            self.inner
                .reader
                .execute_read(move |conn| ops_read::read_get_endpoint_detail(conn, &path_owned))
                .await
        })
    }
}

impl RateLimitStore for SqliteWalStorage {
    fn check_and_consume<'a>(
        &'a self,
        scope_key: &'a str,
        limit: u64,
        window_secs: u64,
    ) -> PilotFuture<'a, RateLimitDecision> {
        let scope_owned = scope_key.to_owned();
        Box::pin(async move {
            let now_secs = ops_write::now_unix_secs();
            self.inner
                .writer
                .execute_write(move |conn, guard| {
                    ops_write::write_check_and_consume_rate_limit(
                        conn,
                        &scope_owned,
                        limit,
                        window_secs,
                        now_secs,
                        guard,
                    )
                })
                .await
        })
    }
}

impl SessionStore for SqliteWalStorage {
    fn create_session<'a>(
        &'a self,
        user_id: &'a str,
        payload: &'a str,
        ttl_secs: u64,
    ) -> PilotFuture<'a, CreatedSession> {
        let user_owned = user_id.to_owned();
        let payload_owned = payload.to_owned();
        Box::pin(async move {
            self.inner
                .writer
                .execute_write(move |conn, guard| {
                    ops_write::write_create_session(
                        conn,
                        &user_owned,
                        &payload_owned,
                        ttl_secs,
                        guard,
                    )
                })
                .await
        })
    }

    fn validate_and_touch_session(
        &self,
        token_hash: [u8; 32],
    ) -> PilotFuture<'_, Option<SessionRecord>> {
        Box::pin(async move {
            self.inner
                .writer
                .execute_write(move |conn, guard| {
                    ops_write::write_validate_and_touch_session(conn, token_hash, guard)
                })
                .await
        })
    }

    fn revoke_session(&self, token_hash: [u8; 32]) -> PilotFuture<'_, bool> {
        Box::pin(async move {
            self.inner
                .writer
                .execute_write(move |conn, guard| {
                    ops_write::write_revoke_session(conn, token_hash, guard)
                })
                .await
        })
    }

    fn record_login_failure<'a>(&'a self, ip: &'a str) -> PilotFuture<'a, LoginFailureStatus> {
        let ip_owned = ip.to_owned();
        let policy = self.login_failure_policy();
        Box::pin(async move {
            self.inner
                .writer
                .execute_write(move |conn, guard| {
                    ops_write::write_record_login_failure(
                        conn,
                        &ip_owned,
                        policy.window_secs,
                        policy.ban_threshold,
                        policy.ban_duration_secs,
                        guard,
                    )
                })
                .await
        })
    }

    fn is_ip_banned<'a>(&'a self, ip: &'a str) -> PilotFuture<'a, bool> {
        let ip_owned = ip.to_owned();
        Box::pin(async move {
            let now_secs = ops_write::now_unix_secs();
            self.inner
                .reader
                .execute_read(move |conn| ops_read::read_is_ip_banned(conn, &ip_owned, now_secs))
                .await
        })
    }
}

impl MetricsStore for SqliteWalStorage {
    fn record_hit(&self, path: &str, ok: bool) {
        self.inner.metrics.record_hit(path, ok);
    }

    fn flush_now(&self) -> PilotFuture<'_, MetricsFlushReport> {
        Box::pin(async move {
            let budget = self
                .inner
                .config
                .write_wait_budget
                .max(Duration::from_millis(250));
            self.inner.writer.flush_metrics(budget).await
        })
    }

    fn get_metrics<'a>(&'a self, path: &'a str) -> PilotFuture<'a, Option<EndpointMetrics>> {
        let path_owned = path.to_owned();
        Box::pin(async move {
            let persisted = self
                .inner
                .reader
                .execute_read({
                    let path_for_read = path_owned.clone();
                    move |conn| ops_read::read_endpoint_metrics(conn, &path_for_read)
                })
                .await?;
            let (pending_total, pending_ok, pending_err) =
                self.inner.metrics.pending_for_path(&path_owned);

            match persisted {
                Some(mut m) => {
                    m.total_hits = m.total_hits.saturating_add(pending_total);
                    m.ok_hits = m.ok_hits.saturating_add(pending_ok);
                    m.error_hits = m.error_hits.saturating_add(pending_err);
                    Ok(Some(m))
                }
                None if pending_total > 0 => Ok(Some(EndpointMetrics {
                    path: path_owned,
                    total_hits: pending_total,
                    ok_hits: pending_ok,
                    error_hits: pending_err,
                    last_flushed_at_unix: None,
                })),
                None => Ok(None),
            }
        })
    }
}
