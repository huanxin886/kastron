use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rusqlite::{Connection, OpenFlags};
use tokio::sync::oneshot;

use crate::config::WalStorageConfig;
use crate::error::{PilotError, PilotResult, StorageErrorKind};
use crate::storage::models::{CheckpointMode, CheckpointResult, MetricsFlushReport};
use crate::storage::sqlite_wal::lock_stats::{
    WalStats, WriterPathLock, file_len_or_zero, wal_sidecar_paths,
};
use crate::storage::sqlite_wal::metrics_buffer::MetricsBuffer;
use crate::storage::sqlite_wal::ops_write::write_flush_metrics_batch;
use crate::storage::sqlite_wal::schema::initialize_schema;

const WAL_SIZE_CHECK_STRIDE: u64 = 16;

/// 贯通单笔写任务整个 SQLite 事务生命周期的截止时间与取消守卫。
///
/// 写线程在执行前以剩余时间收紧 `conn.busy_timeout(...)`，并在每次 `tx.commit()` 前强制调用
/// [`Self::check_before_commit`]，确保已超时或已取消的写任务只能回滚、绝不迟到提交。
#[derive(Clone)]
pub(crate) struct WriteDeadlineGuard {
    deadline: Instant,
    cancelled: Arc<AtomicBool>,
    bypass_deadline: bool,
    retry_after_secs: u64,
}

impl WriteDeadlineGuard {
    pub(crate) fn retry_after_secs(&self) -> u64 {
        self.retry_after_secs
    }

    pub(crate) fn remaining(&self) -> Option<Duration> {
        if self.cancelled.load(Ordering::Acquire) {
            return None;
        }
        if self.bypass_deadline {
            return Some(self.deadline.saturating_duration_since(Instant::now()));
        }
        let now = Instant::now();
        if now >= self.deadline {
            None
        } else {
            Some(self.deadline.saturating_duration_since(now))
        }
    }

    pub(crate) fn check_before_commit(&self) -> PilotResult<()> {
        if self.cancelled.load(Ordering::Acquire) {
            return Err(PilotError::write_wait_timeout(self.retry_after_secs));
        }
        if !self.bypass_deadline && Instant::now() >= self.deadline {
            return Err(PilotError::write_wait_timeout(self.retry_after_secs));
        }
        Ok(())
    }
}

type WriteTaskFn = Box<dyn FnOnce(&mut Connection, &WriteDeadlineGuard) + Send + 'static>;
type ExpiredNotifyFn = Box<dyn FnOnce() + Send + 'static>;

struct WriteTask {
    guard: WriteDeadlineGuard,
    notify_expired: ExpiredNotifyFn,
    exec: WriteTaskFn,
}

enum WriteCommand {
    Task(WriteTask),
    FlushMetrics {
        budget: Duration,
        bypass_deadline: bool,
        reply: oneshot::Sender<PilotResult<MetricsFlushReport>>,
    },
    Checkpoint {
        mode: CheckpointMode,
        budget: Duration,
        reply: oneshot::Sender<PilotResult<CheckpointResult>>,
    },
    SoftWalReclaim,
    Shutdown {
        final_flush_reply: oneshot::Sender<PilotResult<MetricsFlushReport>>,
        checkpoint_reply: oneshot::Sender<Option<CheckpointResult>>,
    },
}

struct QueueDepthGuard {
    stats: Arc<WalStats>,
}

impl Drop for QueueDepthGuard {
    fn drop(&mut self) {
        self.stats.decrement_write_queue_depth();
    }
}

/// 独立单写者线程、进程内/OS 独占锁与有界同步写队列。
pub(crate) struct SingleWriter {
    tx: mpsc::SyncSender<WriteCommand>,
    join_handle: Mutex<Option<JoinHandle<()>>>,
    path_lock: Mutex<Option<WriterPathLock>>,
    accepting_writes: AtomicBool,
    write_wait_budget: Duration,
    max_write_queue: usize,
    stats: Arc<WalStats>,
}

impl SingleWriter {
    pub(crate) fn spawn(
        config: &WalStorageConfig,
        stats: Arc<WalStats>,
        metrics: Arc<MetricsBuffer>,
    ) -> PilotResult<Self> {
        let path_lock = WriterPathLock::acquire(&config.db_path)?;

        let db_path = config.db_path.clone();
        let busy_timeout = config.busy_timeout;
        let wal_autocheckpoint_pages = config.wal_autocheckpoint_pages;
        let max_wal_bytes_soft = config.max_wal_bytes_soft;
        let max_write_queue = config.max_write_queue;
        let write_wait_budget = config.write_wait_budget;

        let (tx, rx) = mpsc::sync_channel::<WriteCommand>(max_write_queue);
        let (ready_tx, ready_rx) = mpsc::sync_channel::<PilotResult<()>>(1);
        let worker_stats = Arc::clone(&stats);

        let handle = thread::Builder::new()
            .name("kastron-pilot-wal-writer".to_owned())
            .spawn(move || {
                let mut conn = match open_writer_connection(
                    &db_path,
                    busy_timeout,
                    wal_autocheckpoint_pages,
                ) {
                    Ok(conn) => {
                        let _ = ready_tx.send(Ok(()));
                        conn
                    }
                    Err(err) => {
                        let _ = ready_tx.send(Err(err));
                        return;
                    }
                };

                writer_loop(
                    &mut conn,
                    &db_path,
                    busy_timeout,
                    write_wait_budget,
                    max_wal_bytes_soft,
                    rx,
                    worker_stats,
                    metrics,
                );
            })
            .map_err(|_| PilotError::storage_internal(StorageErrorKind::InitFailed))?;

        match ready_rx.recv() {
            Ok(Ok(())) => Ok(Self {
                tx,
                join_handle: Mutex::new(Some(handle)),
                path_lock: Mutex::new(Some(path_lock)),
                accepting_writes: AtomicBool::new(true),
                write_wait_budget,
                max_write_queue,
                stats,
            }),
            Ok(Err(err)) => {
                let _ = handle.join();
                drop(path_lock);
                Err(err)
            }
            Err(_) => {
                let _ = handle.join();
                drop(path_lock);
                Err(PilotError::storage_internal(StorageErrorKind::InitFailed))
            }
        }
    }

    pub(crate) fn max_write_queue(&self) -> usize {
        self.max_write_queue
    }

    pub(crate) fn is_accepting(&self) -> bool {
        self.accepting_writes.load(Ordering::Acquire)
    }

    pub(crate) fn stop_accepting(&self) {
        self.accepting_writes.store(false, Ordering::Release);
    }

    /// 向有界队列投递常规写任务；队列满立返 `Overloaded`，超等待预算前先置位取消并确认事务未提交/已回滚。
    pub(crate) async fn execute_write<T, F>(&self, op: F) -> PilotResult<T>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection, &WriteDeadlineGuard) -> PilotResult<T> + Send + 'static,
    {
        if !self.accepting_writes.load(Ordering::Acquire) {
            return Err(PilotError::storage_unavailable(StorageErrorKind::Closed, 1));
        }

        let deadline = Instant::now() + self.write_wait_budget;
        let retry_after_secs = retry_after_secs_from_budget(self.write_wait_budget);
        self.enqueue_task(op, deadline, false, retry_after_secs)
            .await
    }

    async fn enqueue_task<T, F>(
        &self,
        op: F,
        deadline: Instant,
        bypass_deadline: bool,
        retry_after_secs: u64,
    ) -> PilotResult<T>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection, &WriteDeadlineGuard) -> PilotResult<T> + Send + 'static,
    {
        let (reply_tx, mut reply_rx) = oneshot::channel::<PilotResult<T>>();
        let cancelled = Arc::new(AtomicBool::new(false));
        let timeout_counted = Arc::new(AtomicBool::new(false));
        let guard = WriteDeadlineGuard {
            deadline,
            cancelled: Arc::clone(&cancelled),
            bypass_deadline,
            retry_after_secs,
        };
        let reply_slot = Arc::new(Mutex::new(Some(reply_tx)));
        let expire_slot = Arc::clone(&reply_slot);
        let expire_counted = Arc::clone(&timeout_counted);
        let expire_stats = Arc::clone(&self.stats);
        let exec_counted = Arc::clone(&timeout_counted);
        let exec_stats = Arc::clone(&self.stats);

        let task = WriteTask {
            guard,
            notify_expired: Box::new(move || {
                record_write_wait_timeout_once(&expire_counted, &expire_stats);
                if let Ok(mut slot) = expire_slot.lock() {
                    if let Some(tx) = slot.take() {
                        let _ = tx.send(Err(PilotError::write_wait_timeout(retry_after_secs)));
                    }
                }
            }),
            exec: Box::new(move |conn: &mut Connection, g: &WriteDeadlineGuard| {
                let res = op(conn, g);
                if matches!(res, Err(PilotError::WriteWaitTimeout { .. })) {
                    record_write_wait_timeout_once(&exec_counted, &exec_stats);
                }
                if let Ok(mut slot) = reply_slot.lock() {
                    if let Some(tx) = slot.take() {
                        let _ = tx.send(res);
                    }
                }
            }),
        };

        self.stats.write_queue_depth.fetch_add(1, Ordering::AcqRel);
        match self.tx.try_send(WriteCommand::Task(task)) {
            Ok(()) => {}
            Err(mpsc::TrySendError::Full(_)) => {
                self.stats.decrement_write_queue_depth();
                self.stats.write_overloads.fetch_add(1, Ordering::AcqRel);
                return Err(PilotError::overloaded(retry_after_secs));
            }
            Err(mpsc::TrySendError::Disconnected(_)) => {
                self.stats.decrement_write_queue_depth();
                return Err(PilotError::storage_unavailable(StorageErrorKind::Closed, 1));
            }
        }

        match tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), &mut reply_rx).await
        {
            Ok(Ok(res)) => {
                if matches!(res, Err(PilotError::WriteWaitTimeout { .. })) {
                    record_write_wait_timeout_once(&timeout_counted, &self.stats);
                }
                res
            }
            Ok(Err(_)) => Err(PilotError::storage_unavailable(StorageErrorKind::Closed, 1)),
            Err(_elapsed) => {
                // 先置位取消并尝试短等写线程确认：若在置位前已物理提交则如实返回提交结果，
                // 确认未执行或已回滚才报告 WriteWaitTimeout，杜绝超时后迟到提交。
                cancelled.store(true, Ordering::Release);
                match tokio::time::timeout(Duration::from_millis(50), reply_rx).await {
                    Ok(Ok(Ok(committed))) => Ok(committed),
                    Ok(Ok(Err(err))) => {
                        if matches!(err, PilotError::WriteWaitTimeout { .. }) {
                            record_write_wait_timeout_once(&timeout_counted, &self.stats);
                        }
                        Err(err)
                    }
                    _ => {
                        record_write_wait_timeout_once(&timeout_counted, &self.stats);
                        Err(PilotError::write_wait_timeout(retry_after_secs))
                    }
                }
            }
        }
    }

    /// 委托单写者串行刷盘器执行一次幂等 Metrics 批刷；即使调用方取消 Future，
    /// 单写者仍独立完成或保留原 `batch_id` 供下次幂等重试。
    pub(crate) async fn flush_metrics(&self, budget: Duration) -> PilotResult<MetricsFlushReport> {
        if !self.accepting_writes.load(Ordering::Acquire) {
            return Err(PilotError::storage_unavailable(StorageErrorKind::Closed, 1));
        }
        let (reply_tx, reply_rx) = oneshot::channel();
        match self.tx.try_send(WriteCommand::FlushMetrics {
            budget,
            bypass_deadline: false,
            reply: reply_tx,
        }) {
            Ok(()) => {}
            Err(mpsc::TrySendError::Full(_)) => {
                self.stats.write_overloads.fetch_add(1, Ordering::AcqRel);
                return Err(PilotError::overloaded(1));
            }
            Err(mpsc::TrySendError::Disconnected(_)) => {
                return Err(PilotError::storage_unavailable(StorageErrorKind::Closed, 1));
            }
        }
        reply_rx
            .await
            .map_err(|_| PilotError::storage_unavailable(StorageErrorKind::Closed, 1))?
    }

    pub(crate) async fn run_checkpoint(
        &self,
        mode: CheckpointMode,
    ) -> PilotResult<CheckpointResult> {
        if !self.accepting_writes.load(Ordering::Acquire) {
            return Err(PilotError::storage_unavailable(StorageErrorKind::Closed, 1));
        }
        let (reply_tx, reply_rx) = oneshot::channel();
        match self.tx.try_send(WriteCommand::Checkpoint {
            mode,
            budget: self.write_wait_budget.max(Duration::from_millis(250)),
            reply: reply_tx,
        }) {
            Ok(()) => {}
            Err(mpsc::TrySendError::Full(_)) => {
                self.stats.write_overloads.fetch_add(1, Ordering::AcqRel);
                return Err(PilotError::overloaded(1));
            }
            Err(mpsc::TrySendError::Disconnected(_)) => {
                return Err(PilotError::storage_unavailable(StorageErrorKind::Closed, 1));
            }
        }

        reply_rx
            .await
            .map_err(|_| PilotError::storage_unavailable(StorageErrorKind::Closed, 1))?
    }

    pub(crate) fn request_soft_wal_reclaim(&self) {
        if self.accepting_writes.load(Ordering::Acquire) {
            let _ = self.tx.try_send(WriteCommand::SoftWalReclaim);
        }
    }

    /// 停机收尾：排空写队列、在单写者线程执行不吞错的最终 Metrics 冲刷与有预算最终 checkpoint、
    /// `join` 线程并立即释放进程内与 OS 独占写锁。
    pub(crate) async fn shutdown_and_join(
        &self,
    ) -> (PilotResult<MetricsFlushReport>, Option<CheckpointResult>) {
        self.accepting_writes.store(false, Ordering::Release);
        let (flush_tx, flush_rx) = oneshot::channel();
        let (cp_tx, cp_rx) = oneshot::channel();
        let tx = self.tx.clone();
        let sent = tokio::task::spawn_blocking(move || {
            tx.send(WriteCommand::Shutdown {
                final_flush_reply: flush_tx,
                checkpoint_reply: cp_tx,
            })
            .is_ok()
        })
        .await
        .unwrap_or(false);

        let flush_res = if sent {
            flush_rx.await.unwrap_or_else(|_| {
                Err(PilotError::storage_unavailable(StorageErrorKind::Closed, 1))
            })
        } else {
            Err(PilotError::storage_unavailable(StorageErrorKind::Closed, 1))
        };
        let checkpoint = if sent {
            cp_rx.await.ok().flatten()
        } else {
            None
        };

        let handle = self
            .join_handle
            .lock()
            .ok()
            .and_then(|mut guard| guard.take());
        if let Some(handle) = handle {
            let _ = tokio::task::spawn_blocking(move || {
                let _ = handle.join();
            })
            .await;
        }
        self.release_path_lock();
        (flush_res, checkpoint)
    }

    pub(crate) fn shutdown_blocking_on_drop(&self) {
        self.accepting_writes.store(false, Ordering::Release);
        let (flush_tx, _flush_rx) = oneshot::channel();
        let (cp_tx, _cp_rx) = oneshot::channel();
        let _ = self.tx.send(WriteCommand::Shutdown {
            final_flush_reply: flush_tx,
            checkpoint_reply: cp_tx,
        });
        if let Ok(mut guard) = self.join_handle.lock() {
            if let Some(handle) = guard.take() {
                let _ = handle.join();
            }
        }
        self.release_path_lock();
    }

    fn release_path_lock(&self) {
        if let Ok(mut guard) = self.path_lock.lock() {
            let _ = guard.take();
        }
    }
}

/// 单笔写任务可能由写线程（队列过期/SQLite BUSY）与调用方超时分支竞态触发超时，
/// 通过一次性原子标记确保计数在返回 `WriteWaitTimeout` 时立即可见且绝不重复累加。
fn record_write_wait_timeout_once(counted: &AtomicBool, stats: &WalStats) {
    if !counted.swap(true, Ordering::AcqRel) {
        stats.write_wait_timeouts.fetch_add(1, Ordering::AcqRel);
    }
}

fn retry_after_secs_from_budget(budget: Duration) -> u64 {
    let secs = budget.as_secs();
    if secs == 0 { 1 } else { secs }
}

fn open_writer_connection(
    db_path: &Path,
    busy_timeout: Duration,
    wal_autocheckpoint_pages: u32,
) -> PilotResult<Connection> {
    if let Some(parent) = db_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|_| PilotError::storage_internal(StorageErrorKind::InitFailed))?;
        }
    }

    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_CREATE
        | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(db_path, flags)
        .map_err(|_| PilotError::storage_internal(StorageErrorKind::InitFailed))?;
    conn.busy_timeout(busy_timeout)
        .map_err(|_| PilotError::storage_internal(StorageErrorKind::InitFailed))?;

    let busy_ms = busy_timeout.as_millis().clamp(1, i64::MAX as u128) as i64;
    let pragma_sql = format!(
        "PRAGMA journal_mode = WAL;\n\
         PRAGMA synchronous = NORMAL;\n\
         PRAGMA foreign_keys = ON;\n\
         PRAGMA busy_timeout = {busy_ms};\n\
         PRAGMA wal_autocheckpoint = {wal_autocheckpoint_pages};"
    );
    conn.execute_batch(&pragma_sql)
        .map_err(|_| PilotError::storage_internal(StorageErrorKind::InitFailed))?;

    let journal_mode: String = conn
        .query_row("PRAGMA journal_mode", [], |r| r.get(0))
        .map_err(|_| PilotError::storage_internal(StorageErrorKind::InitFailed))?;
    if !journal_mode.eq_ignore_ascii_case("wal") {
        return Err(PilotError::storage_internal(StorageErrorKind::InitFailed));
    }

    initialize_schema(&conn)?;
    Ok(conn)
}

fn run_checkpoint_on_conn(
    conn: &Connection,
    mode: CheckpointMode,
    budget: Duration,
    stats: &WalStats,
) -> PilotResult<CheckpointResult> {
    let _ = conn.busy_timeout(budget.max(Duration::from_millis(10)));
    match conn.query_row(mode.pragma_sql(), [], |r| {
        Ok(CheckpointResult {
            busy: r.get(0)?,
            log_frames: r.get(1)?,
            checkpointed_frames: r.get(2)?,
        })
    }) {
        Ok(res) => {
            stats.record_checkpoint(res);
            Ok(res)
        }
        Err(_) => {
            stats.record_checkpoint_failure();
            Err(PilotError::storage_internal(
                StorageErrorKind::CheckpointFailed,
            ))
        }
    }
}

/// 软阈值在线 WAL 物理回收：先尝试无阻塞 `PASSIVE`，若仍有未回填帧或 WAL 文件仍超阈值，
/// 再以有界超时预算执行一次 `TRUNCATE` 回收磁盘空间。
fn reclaim_wal_if_needed(
    conn: &Connection,
    wal_path: &Path,
    max_wal_bytes_soft: u64,
    truncate_budget: Duration,
    stats: &WalStats,
) {
    let wal_len = file_len_or_zero(wal_path);
    stats.observe_wal_bytes(wal_len);
    if wal_len <= max_wal_bytes_soft {
        return;
    }
    if let Ok(passive) =
        run_checkpoint_on_conn(conn, CheckpointMode::Passive, truncate_budget, stats)
    {
        let remaining_bytes = file_len_or_zero(wal_path);
        stats.observe_wal_bytes(remaining_bytes);
        let has_uncheckpointed = passive.log_frames > passive.checkpointed_frames;
        if passive.busy > 0 || has_uncheckpointed || remaining_bytes > max_wal_bytes_soft {
            let _ = run_checkpoint_on_conn(conn, CheckpointMode::Truncate, truncate_budget, stats);
            stats.observe_wal_bytes(file_len_or_zero(wal_path));
        }
    }
}

fn flush_metrics_on_writer(
    conn: &mut Connection,
    metrics: &MetricsBuffer,
    budget: Duration,
    bypass_deadline: bool,
) -> PilotResult<MetricsFlushReport> {
    let Some(batch) = metrics.prepare_next_batch() else {
        return Ok(MetricsFlushReport {
            paths_flushed: 0,
            hits_flushed: 0,
        });
    };
    let _ = conn.busy_timeout(budget.max(Duration::from_millis(10)));
    let guard = WriteDeadlineGuard {
        deadline: Instant::now() + budget,
        cancelled: Arc::new(AtomicBool::new(false)),
        bypass_deadline,
        retry_after_secs: 1,
    };
    let report = write_flush_metrics_batch(conn, &batch, &guard)?;
    metrics.confirm_batch_committed(batch.batch_id);
    Ok(report)
}

#[allow(clippy::too_many_arguments)]
fn writer_loop(
    conn: &mut Connection,
    db_path: &Path,
    base_busy_timeout: Duration,
    write_wait_budget: Duration,
    max_wal_bytes_soft: u64,
    rx: mpsc::Receiver<WriteCommand>,
    stats: Arc<WalStats>,
    metrics: Arc<MetricsBuffer>,
) {
    let (wal_path, _) = wal_sidecar_paths(db_path);
    let mut writes_since_check: u64 = 0;
    let truncate_budget = write_wait_budget.min(Duration::from_millis(200));

    while let Ok(cmd) = rx.recv() {
        match cmd {
            WriteCommand::Task(task) => {
                process_write_task(
                    conn,
                    task,
                    base_busy_timeout,
                    &wal_path,
                    max_wal_bytes_soft,
                    truncate_budget,
                    &stats,
                    &mut writes_since_check,
                );
            }
            WriteCommand::FlushMetrics {
                budget,
                bypass_deadline,
                reply,
            } => {
                let res = flush_metrics_on_writer(conn, &metrics, budget, bypass_deadline);
                let _ = reply.send(res);
                reclaim_wal_if_needed(conn, &wal_path, max_wal_bytes_soft, truncate_budget, &stats);
            }
            WriteCommand::Checkpoint {
                mode,
                budget,
                reply,
            } => {
                let res = run_checkpoint_on_conn(conn, mode, budget, &stats);
                stats.observe_wal_bytes(file_len_or_zero(&wal_path));
                let _ = reply.send(res);
            }
            WriteCommand::SoftWalReclaim => {
                reclaim_wal_if_needed(conn, &wal_path, max_wal_bytes_soft, truncate_budget, &stats);
            }
            WriteCommand::Shutdown {
                final_flush_reply,
                checkpoint_reply,
            } => {
                // 先排空 Shutdown 之前入队的普通写任务与刷盘命令。
                while let Ok(pending) = rx.try_recv() {
                    match pending {
                        WriteCommand::Task(task) => {
                            process_write_task(
                                conn,
                                task,
                                base_busy_timeout,
                                &wal_path,
                                max_wal_bytes_soft,
                                truncate_budget,
                                &stats,
                                &mut writes_since_check,
                            );
                        }
                        WriteCommand::FlushMetrics {
                            budget,
                            bypass_deadline,
                            reply,
                        } => {
                            let res =
                                flush_metrics_on_writer(conn, &metrics, budget, bypass_deadline);
                            let _ = reply.send(res);
                        }
                        WriteCommand::Checkpoint {
                            mode,
                            budget,
                            reply,
                        } => {
                            let res = run_checkpoint_on_conn(conn, mode, budget, &stats);
                            let _ = reply.send(res);
                        }
                        WriteCommand::SoftWalReclaim | WriteCommand::Shutdown { .. } => {}
                    }
                }

                // 执行最终 Metrics 冲刷（循环直至当前批次与残留增量全部落盘或返回真实错误，绝不吞错）。
                let final_flush = flush_all_metrics_for_shutdown(conn, &metrics);
                let _ = final_flush_reply.send(final_flush);

                let final_budget = Duration::from_secs(2);
                let final_cp =
                    run_checkpoint_on_conn(conn, CheckpointMode::Truncate, final_budget, &stats)
                        .or_else(|_| {
                            run_checkpoint_on_conn(
                                conn,
                                CheckpointMode::Passive,
                                final_budget,
                                &stats,
                            )
                        })
                        .ok();
                stats.observe_wal_bytes(file_len_or_zero(&wal_path));
                let _ = checkpoint_reply.send(final_cp);
                break;
            }
        }
    }
}

fn flush_all_metrics_for_shutdown(
    conn: &mut Connection,
    metrics: &MetricsBuffer,
) -> PilotResult<MetricsFlushReport> {
    let mut total_paths = 0usize;
    let mut total_hits = 0u64;
    // 最多两轮：第一轮落盘可能存在的在途重试批次，第二轮落盘停机前最后到达的内存增量。
    for _ in 0..2 {
        if metrics.pending_total_hits() == 0 {
            break;
        }
        let report = flush_metrics_on_writer(conn, metrics, Duration::from_secs(3), true)?;
        total_paths = total_paths.saturating_add(report.paths_flushed);
        total_hits = total_hits.saturating_add(report.hits_flushed);
    }
    Ok(MetricsFlushReport {
        paths_flushed: total_paths,
        hits_flushed: total_hits,
    })
}

#[allow(clippy::too_many_arguments)]
fn process_write_task(
    conn: &mut Connection,
    task: WriteTask,
    base_busy_timeout: Duration,
    wal_path: &Path,
    max_wal_bytes_soft: u64,
    truncate_budget: Duration,
    stats: &Arc<WalStats>,
    writes_since_check: &mut u64,
) {
    let _depth_guard = QueueDepthGuard {
        stats: Arc::clone(stats),
    };

    let Some(remaining) = task.guard.remaining() else {
        (task.notify_expired)();
        return;
    };

    // 将单笔任务的剩余写等待预算动态传入 SQLite `busy_timeout`，杜绝锁等待越过预算边界。
    let effective_busy = remaining
        .min(base_busy_timeout)
        .max(Duration::from_millis(1));
    let _ = conn.busy_timeout(effective_busy);

    (task.exec)(conn, &task.guard);

    *writes_since_check = writes_since_check.saturating_add(1);
    if *writes_since_check >= WAL_SIZE_CHECK_STRIDE {
        *writes_since_check = 0;
        reclaim_wal_if_needed(conn, wal_path, max_wal_bytes_soft, truncate_budget, stats);
    }
}
