use std::collections::HashSet;
use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};

use crate::error::{PilotError, PilotResult, StorageErrorKind};
use crate::storage::models::CheckpointResult;

static ACTIVE_DB_PATHS: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();

fn active_db_paths() -> &'static Mutex<HashSet<PathBuf>> {
    ACTIVE_DB_PATHS.get_or_init(|| Mutex::new(HashSet::new()))
}

fn canonical_db_key(db_path: &Path) -> PilotResult<PathBuf> {
    if let Some(parent) = db_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|_| PilotError::storage_internal(StorageErrorKind::InitFailed))?;
        }
    }
    let abs = if db_path.is_absolute() {
        db_path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|_| PilotError::storage_internal(StorageErrorKind::InitFailed))?
            .join(db_path)
    };
    let parent = abs
        .parent()
        .map(|p| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf()))
        .unwrap_or_default();
    let file_name = abs.file_name().unwrap_or_else(|| abs.as_os_str());
    Ok(parent.join(file_name))
}

fn writer_lock_path(db_path: &Path) -> PathBuf {
    let mut lock_os = OsString::from(db_path.as_os_str());
    lock_os.push(".writer.lock");
    PathBuf::from(lock_os)
}

fn open_exclusive_lock_file(lock_path: &Path) -> PilotResult<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // Windows `share_mode(0)` 由内核保证独占打开，进程退出或崩溃后由 OS 自动释放。
        opts.share_mode(0);
    }
    opts.open(lock_path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::PermissionDenied || err.raw_os_error() == Some(32) {
            PilotError::conflict("sqlite database file is locked by another writer process")
        } else {
            PilotError::storage_internal(StorageErrorKind::InitFailed)
        }
    })
}

/// 进程内规范路径 + OS 独占锁文件守卫，禁止同一 SQLite 文件被重复打开为可写单写者实例。
pub(crate) struct WriterPathLock {
    canonical_key: PathBuf,
    _lock_file: File,
}

impl WriterPathLock {
    pub(crate) fn acquire(db_path: &Path) -> PilotResult<Self> {
        let canonical_key = canonical_db_key(db_path)?;
        {
            let mut guard = active_db_paths()
                .lock()
                .map_err(|_| PilotError::storage_internal(StorageErrorKind::InitFailed))?;
            if guard.contains(&canonical_key) {
                return Err(PilotError::conflict(
                    "sqlite database path is already open by another writer instance",
                ));
            }
            guard.insert(canonical_key.clone());
        }

        let lock_file_res = open_exclusive_lock_file(&writer_lock_path(&canonical_key));
        match lock_file_res {
            Ok(file) => Ok(Self {
                canonical_key,
                _lock_file: file,
            }),
            Err(err) => {
                if let Ok(mut guard) = active_db_paths().lock() {
                    guard.remove(&canonical_key);
                }
                Err(err)
            }
        }
    }
}

impl Drop for WriterPathLock {
    fn drop(&mut self) {
        if let Ok(mut guard) = active_db_paths().lock() {
            guard.remove(&self.canonical_key);
        }
    }
}

/// WAL 引擎运行期原子观测指标。
pub(crate) struct WalStats {
    pub(crate) write_queue_depth: AtomicUsize,
    pub(crate) write_wait_timeouts: AtomicU64,
    pub(crate) write_overloads: AtomicU64,
    pub(crate) checkpoint_runs: AtomicU64,
    pub(crate) checkpoint_failures: AtomicU64,
    pub(crate) last_checkpoint_busy: AtomicI64,
    pub(crate) last_checkpoint_log_frames: AtomicI64,
    pub(crate) last_checkpoint_checkpointed_frames: AtomicI64,
    pub(crate) uncheckpointed_frames: AtomicI64,
    pub(crate) peak_wal_bytes: AtomicU64,
}

impl WalStats {
    pub(crate) fn new() -> Self {
        Self {
            write_queue_depth: AtomicUsize::new(0),
            write_wait_timeouts: AtomicU64::new(0),
            write_overloads: AtomicU64::new(0),
            checkpoint_runs: AtomicU64::new(0),
            checkpoint_failures: AtomicU64::new(0),
            last_checkpoint_busy: AtomicI64::new(0),
            last_checkpoint_log_frames: AtomicI64::new(0),
            last_checkpoint_checkpointed_frames: AtomicI64::new(0),
            uncheckpointed_frames: AtomicI64::new(0),
            peak_wal_bytes: AtomicU64::new(0),
        }
    }

    pub(crate) fn decrement_write_queue_depth(&self) {
        let mut cur = self.write_queue_depth.load(Ordering::Acquire);
        loop {
            let next = cur.saturating_sub(1);
            match self.write_queue_depth.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
    }

    pub(crate) fn observe_wal_bytes(&self, bytes: u64) {
        self.peak_wal_bytes.fetch_max(bytes, Ordering::AcqRel);
    }

    pub(crate) fn record_checkpoint(&self, res: CheckpointResult) {
        self.checkpoint_runs.fetch_add(1, Ordering::AcqRel);
        self.last_checkpoint_busy.store(res.busy, Ordering::Release);
        self.last_checkpoint_log_frames
            .store(res.log_frames, Ordering::Release);
        self.last_checkpoint_checkpointed_frames
            .store(res.checkpointed_frames, Ordering::Release);
        let uncheckpointed = res
            .log_frames
            .saturating_sub(res.checkpointed_frames)
            .max(0);
        self.uncheckpointed_frames
            .store(uncheckpointed, Ordering::Release);
    }

    pub(crate) fn record_checkpoint_failure(&self) {
        self.checkpoint_failures.fetch_add(1, Ordering::AcqRel);
    }
}

pub(crate) fn wal_sidecar_paths(db_path: &Path) -> (PathBuf, PathBuf) {
    let mut wal = OsString::from(db_path.as_os_str());
    wal.push("-wal");
    let mut shm = OsString::from(db_path.as_os_str());
    shm.push("-shm");
    (PathBuf::from(wal), PathBuf::from(shm))
}

pub(crate) fn file_len_or_zero(path: &Path) -> u64 {
    std::fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}
