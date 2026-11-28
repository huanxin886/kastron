use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rusqlite::{Connection, ErrorCode, OpenFlags};
use tokio::sync::{Notify, Semaphore};

use crate::error::{PilotError, PilotResult, StorageErrorKind};

/// 有界只读 SQLite 连接池。
///
/// 每条连接以 `SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only=ON` 打开，
/// 在 `spawn_blocking` 中与单写者线程彻底解耦，并在停机时显式等待所有借出连接归还后关闭。
pub(crate) struct ReadConnectionPool {
    semaphore: Arc<Semaphore>,
    connections: Arc<Mutex<Vec<Connection>>>,
    closed: Arc<AtomicBool>,
    active_readers: Arc<AtomicUsize>,
    drained_notify: Arc<Notify>,
    acquire_timeout: Duration,
}

struct PooledReadGuard {
    conn: Option<Connection>,
    connections: Arc<Mutex<Vec<Connection>>>,
    closed: Arc<AtomicBool>,
    active_readers: Arc<AtomicUsize>,
    drained_notify: Arc<Notify>,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

impl PooledReadGuard {
    fn conn_ref(&self) -> &Connection {
        self.conn
            .as_ref()
            .expect("pooled read connection must remain present until drop")
    }
}

impl Drop for PooledReadGuard {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take() {
            // 先判断停机态再决定归还或立即关闭，并与 `close_and_drain` 在锁内严格串行，消除归还竞态。
            if let Ok(mut guard) = self.connections.lock() {
                if self.closed.load(Ordering::Acquire) {
                    drop(conn);
                } else {
                    guard.push(conn);
                }
            } else {
                drop(conn);
            }
        }

        let prev = self.active_readers.fetch_sub(1, Ordering::AcqRel);
        if prev == 1 && self.closed.load(Ordering::Acquire) {
            self.drained_notify.notify_waiters();
        }
    }
}

pub(crate) fn map_read_sqlite_err(err: rusqlite::Error) -> PilotError {
    if let rusqlite::Error::SqliteFailure(ffi_err, _) = err {
        if matches!(
            ffi_err.code,
            ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked
        ) {
            return PilotError::overloaded(1);
        }
    }
    PilotError::storage_internal(StorageErrorKind::ReadFailed)
}

impl ReadConnectionPool {
    pub(crate) fn open(
        db_path: &Path,
        pool_size: usize,
        busy_timeout: Duration,
    ) -> PilotResult<Self> {
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let busy_ms = busy_timeout.as_millis().clamp(1, i64::MAX as u128) as i64;
        let mut connections = Vec::with_capacity(pool_size);

        for _ in 0..pool_size {
            let conn = Connection::open_with_flags(db_path, flags)
                .map_err(|_| PilotError::storage_internal(StorageErrorKind::InitFailed))?;
            conn.busy_timeout(busy_timeout)
                .map_err(|_| PilotError::storage_internal(StorageErrorKind::InitFailed))?;
            conn.execute_batch(&format!(
                "PRAGMA query_only = ON; PRAGMA busy_timeout = {busy_ms};"
            ))
            .map_err(|_| PilotError::storage_internal(StorageErrorKind::InitFailed))?;
            connections.push(conn);
        }

        Ok(Self {
            semaphore: Arc::new(Semaphore::new(pool_size)),
            connections: Arc::new(Mutex::new(connections)),
            closed: Arc::new(AtomicBool::new(false)),
            active_readers: Arc::new(AtomicUsize::new(0)),
            drained_notify: Arc::new(Notify::new()),
            acquire_timeout: busy_timeout.max(Duration::from_millis(50)),
        })
    }

    pub(crate) async fn execute_read<T, F>(&self, op: F) -> PilotResult<T>
    where
        T: Send + 'static,
        F: FnOnce(&Connection) -> PilotResult<T> + Send + 'static,
    {
        if self.closed.load(Ordering::Acquire) {
            return Err(PilotError::storage_unavailable(StorageErrorKind::Closed, 1));
        }

        let permit = tokio::time::timeout(
            self.acquire_timeout,
            Arc::clone(&self.semaphore).acquire_owned(),
        )
        .await
        .map_err(|_| PilotError::storage_unavailable(StorageErrorKind::PoolExhausted, 1))?
        .map_err(|_| PilotError::storage_unavailable(StorageErrorKind::Closed, 1))?;

        let conn = {
            let mut guard = self
                .connections
                .lock()
                .map_err(|_| PilotError::storage_internal(StorageErrorKind::ReadFailed))?;
            if self.closed.load(Ordering::Acquire) {
                return Err(PilotError::storage_unavailable(StorageErrorKind::Closed, 1));
            }
            guard
                .pop()
                .ok_or_else(|| PilotError::storage_unavailable(StorageErrorKind::Closed, 1))?
        };

        self.active_readers.fetch_add(1, Ordering::AcqRel);
        let pooled = PooledReadGuard {
            conn: Some(conn),
            connections: Arc::clone(&self.connections),
            closed: Arc::clone(&self.closed),
            active_readers: Arc::clone(&self.active_readers),
            drained_notify: Arc::clone(&self.drained_notify),
            _permit: permit,
        };

        tokio::task::spawn_blocking(move || op(pooled.conn_ref()))
            .await
            .map_err(|_| PilotError::storage_internal(StorageErrorKind::ReadFailed))?
    }

    /// 停机时标记关闭、清空空闲连接，并等待所有在途只读任务归还并关闭连接，
    /// 避免 Windows 读句柄阻断最终 `TRUNCATE` checkpoint，也修复归还竞态。
    pub(crate) async fn close_and_drain(&self, timeout: Duration) -> bool {
        self.close_idle_only();
        if self.active_readers.load(Ordering::Acquire) == 0 {
            return true;
        }
        let wait_drained = async {
            loop {
                let notified = self.drained_notify.notified();
                if self.active_readers.load(Ordering::Acquire) == 0 {
                    break;
                }
                notified.await;
            }
        };
        tokio::time::timeout(timeout, wait_drained).await.is_ok()
    }

    /// `Drop` 路径无异步上下文时同步释放所有空闲连接并禁止新借出。
    pub(crate) fn close_idle_only(&self) {
        self.closed.store(true, Ordering::Release);
        self.semaphore.close();
        if let Ok(mut guard) = self.connections.lock() {
            guard.clear();
        }
    }
}
