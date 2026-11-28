use std::collections::HashMap;
use std::fs::File;
#[cfg(not(unix))]
use std::fs::OpenOptions;
#[cfg(all(not(windows), not(unix)))]
use std::io::Write;
use std::path::{Path, PathBuf};
#[cfg(all(not(windows), not(unix)))]
use std::sync::atomic::AtomicU64;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex as StdMutex, OnceLock};
use std::time::{Duration, Instant};

use crate::audit::AuditError;

/// 等待已 drop 正在异步收尾的旧写者释放句柄与 OS 锁的最长宽限时间。
const CLOSING_WRITER_WAIT_TIMEOUT: Duration = Duration::from_secs(5);

#[cfg(unix)]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) enum WriterIdentity {
    DevIno(u64, u64),
}

#[cfg(not(unix))]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) enum WriterIdentity {
    CanonicalPath(PathBuf),
}

struct WriterSlot {
    closing: Arc<AtomicBool>,
    finished: Arc<(StdMutex<bool>, Condvar)>,
}

/// 进程内唯一写者注册表（配合 OS 级独占锁共同防止同进程与跨进程/硬链接双开）。
static ACTIVE_WRITERS: OnceLock<StdMutex<HashMap<WriterIdentity, WriterSlot>>> = OnceLock::new();

fn active_writers() -> &'static StdMutex<HashMap<WriterIdentity, WriterSlot>> {
    ACTIVE_WRITERS.get_or_init(|| StdMutex::new(HashMap::new()))
}

pub(super) struct WriterRegistryGuard {
    identity: WriterIdentity,
    finished: Arc<(StdMutex<bool>, Condvar)>,
}

impl WriterRegistryGuard {
    pub(super) fn acquire(
        identity: WriterIdentity,
        display_path: &Path,
    ) -> Result<(Self, Arc<AtomicBool>), AuditError> {
        let deadline = Instant::now() + CLOSING_WRITER_WAIT_TIMEOUT;
        loop {
            let wait_target = {
                let mut guard = active_writers()
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if let Some(existing) = guard.get(&identity) {
                    if !existing.closing.load(Ordering::Acquire) {
                        return Err(AuditError::DuplicateWriter {
                            path: display_path.display().to_string(),
                        });
                    }
                    Some(Arc::clone(&existing.finished))
                } else {
                    let closing = Arc::new(AtomicBool::new(false));
                    let finished = Arc::new((StdMutex::new(false), Condvar::new()));
                    guard.insert(
                        identity.clone(),
                        WriterSlot {
                            closing: Arc::clone(&closing),
                            finished: Arc::clone(&finished),
                        },
                    );
                    return Ok((Self { identity, finished }, closing));
                }
            };

            if let Some(fin) = wait_target {
                let (lock, cvar) = &*fin;
                let mut done = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                while !*done {
                    let now = Instant::now();
                    if now >= deadline {
                        return Err(AuditError::DuplicateWriter {
                            path: display_path.display().to_string(),
                        });
                    }
                    let (next_guard, res) = cvar
                        .wait_timeout(done, deadline.saturating_duration_since(now))
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    done = next_guard;
                    if res.timed_out() && !*done {
                        return Err(AuditError::DuplicateWriter {
                            path: display_path.display().to_string(),
                        });
                    }
                }
            }
        }
    }
}

impl Drop for WriterRegistryGuard {
    fn drop(&mut self) {
        {
            let mut guard = active_writers()
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.remove(&self.identity);
        }
        let (lock, cvar) = &*self.finished;
        let mut done = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        *done = true;
        cvar.notify_all();
    }
}

#[cfg(any(windows, unix))]
fn wait_for_any_closing_writer_briefly() -> bool {
    let wait_targets: Vec<Arc<(StdMutex<bool>, Condvar)>> = {
        let guard = active_writers()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard
            .values()
            .filter(|slot| slot.closing.load(Ordering::Acquire))
            .map(|slot| Arc::clone(&slot.finished))
            .collect()
    };
    if wait_targets.is_empty() {
        return false;
    }
    let deadline = Instant::now() + CLOSING_WRITER_WAIT_TIMEOUT;
    for fin in wait_targets {
        let (lock, cvar) = &*fin;
        let mut done = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        while !*done {
            let now = Instant::now();
            if now >= deadline {
                return true;
            }
            let (next_guard, res) = cvar
                .wait_timeout(done, deadline.saturating_duration_since(now))
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            done = next_guard;
            if res.timed_out() {
                return true;
            }
        }
    }
    true
}

/// 跨进程与硬链接 OS 级独占锁守卫（0 `unsafe`，完全兼容 MSRV 1.85.0）。
///
/// - Windows：优先在目标文件的 NTFS 备用数据流 `<canonical_path>:kastron_writer_lock` 上以 `share_mode(0)` 打开独占句柄
///   （同一底层 MFT 文件的任意硬链接共享同一 ADS 流，跨进程与硬链接双开立即触发 `ERROR_SHARING_VIOLATION (32)`，
///   同时零目录垃圾文件、进程退出自动释放，且不影响主数据流只读扫描或外部追加探测）；
///   非 NTFS 文件系统不支持 ADS 时自动降级至同目录伴随 `.lock` 文件（`share_mode(0)`）；
/// - Unix：基于内核托管 fd 生命周期的 `UnixListener`，按 `(dev, ino)` 在 `std::env::temp_dir()` 下绑定确定性短路径 `.sock`
///   （跨目录硬链接映射同一路径）；若 `AddrInUse` 则经 `UnixStream::connect` 探测：`ConnectionRefused` 证明前任崩溃且内核已回收 fd，
///   清理陈旧残骸重绑并用自连接归属核验消除并发清理 TOCTOU，彻底杜绝 `SIGKILL` 后自锁死。
pub(super) struct OsWriterLockGuard {
    #[cfg(windows)]
    _lock_handle: File,
    #[cfg(windows)]
    fallback_lock_file: Option<PathBuf>,
    #[cfg(unix)]
    _listener: std::os::unix::net::UnixListener,
    #[cfg(unix)]
    sock_path: PathBuf,
    #[cfg(all(not(windows), not(unix)))]
    lock_file_path: PathBuf,
}

#[cfg(windows)]
impl OsWriterLockGuard {
    pub(super) fn acquire(canonical_path: &Path, _file: &File) -> Result<Self, AuditError> {
        use std::os::windows::fs::OpenOptionsExt;

        const ERROR_SHARING_VIOLATION: i32 = 32;

        let mut ads_os = canonical_path.as_os_str().to_os_string();
        ads_os.push(":kastron_writer_lock");
        let ads_path = PathBuf::from(ads_os);

        for attempt in 0..2 {
            match OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(false)
                .share_mode(0)
                .open(&ads_path)
            {
                Ok(handle) => {
                    return Ok(Self {
                        _lock_handle: handle,
                        fallback_lock_file: None,
                    });
                }
                Err(e) if e.raw_os_error() == Some(ERROR_SHARING_VIOLATION) => {
                    if attempt == 0 && wait_for_any_closing_writer_briefly() {
                        continue;
                    }
                    return Err(AuditError::DuplicateWriter {
                        path: canonical_path.display().to_string(),
                    });
                }
                Err(_) => break,
            }
        }

        // 非 NTFS 卷（如 FAT32/exFAT）不支持 ADS，降级为同目录独占伴随 `.lock` 文件。
        let mut fallback_os = canonical_path.as_os_str().to_os_string();
        fallback_os.push(".lock");
        let fallback_path = PathBuf::from(fallback_os);
        for attempt in 0..2 {
            match OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(false)
                .share_mode(0)
                .open(&fallback_path)
            {
                Ok(handle) => {
                    return Ok(Self {
                        _lock_handle: handle,
                        fallback_lock_file: Some(fallback_path),
                    });
                }
                Err(e) if e.raw_os_error() == Some(ERROR_SHARING_VIOLATION) => {
                    if attempt == 0 && wait_for_any_closing_writer_briefly() {
                        continue;
                    }
                    return Err(AuditError::DuplicateWriter {
                        path: canonical_path.display().to_string(),
                    });
                }
                Err(e) => {
                    return Err(AuditError::io(format!(
                        "acquire exclusive audit writer lock failed: {e}"
                    )));
                }
            }
        }

        Err(AuditError::DuplicateWriter {
            path: canonical_path.display().to_string(),
        })
    }
}

#[cfg(windows)]
impl Drop for OsWriterLockGuard {
    fn drop(&mut self) {
        if let Some(path) = self.fallback_lock_file.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

#[cfg(unix)]
fn resolve_unix_lock_sock_path(canonical_path: &Path, file: &File) -> Result<PathBuf, AuditError> {
    use std::fs::DirBuilder;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};

    /// Unix domain socket `sun_path` 保守安全字节上限（兼容 macOS 104 字节与 Linux 108 字节）。
    const MAX_UNIX_SOCK_PATH_BYTES: usize = 100;

    let meta = file
        .metadata()
        .map_err(|e| AuditError::io(format!("stat audit file for lock identity failed: {e}")))?;
    let uid = meta.uid();
    let sock_name = format!("a-{:x}-{:x}.sock", meta.dev(), meta.ino());

    // 优先在用户专属 0700 子目录下绑定，防止 /tmp sticky-bit (1777) 被同机低权限用户预占 DoS，
    // 且不同目录下的硬链接仍映射至同一 (dev, ino) 套接字路径。
    let user_lock_dir = std::env::temp_dir().join(format!("kastron-audit-locks-{uid}"));
    let _ = DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(&user_lock_dir);

    let dir_trusted = std::fs::symlink_metadata(&user_lock_dir).is_ok_and(|dir_meta| {
        dir_meta.is_dir()
            && !dir_meta.file_type().is_symlink()
            && dir_meta.uid() == uid
            && (dir_meta.mode() & 0o077) == 0
    });
    if dir_trusted {
        let candidate = user_lock_dir.join(&sock_name);
        if candidate.as_os_str().as_bytes().len() <= MAX_UNIX_SOCK_PATH_BYTES {
            return Ok(candidate);
        }
    }

    // 若专属目录被异常抢占或路径超 100 字节上限，安全回退至审计文件所在目录短名。
    let parent = canonical_path.parent().unwrap_or_else(|| Path::new("."));
    Ok(parent.join(format!(
        ".kastron-aud-{:x}-{:x}.sock",
        meta.dev(),
        meta.ino()
    )))
}

#[cfg(unix)]
impl OsWriterLockGuard {
    pub(super) fn acquire(canonical_path: &Path, file: &File) -> Result<Self, AuditError> {
        use std::io::ErrorKind;
        use std::os::unix::net::{UnixListener, UnixStream};

        let sock_path = resolve_unix_lock_sock_path(canonical_path, file)?;

        for _attempt in 0..4 {
            match UnixListener::bind(&sock_path) {
                Ok(listener) => {
                    let _ = listener.set_nonblocking(true);
                    // 自连接归属核验：确认 sock_path 确实指向本 listener，杜绝并发清理陈旧残骸时的 TOCTOU 竞争。
                    if UnixStream::connect(&sock_path).is_ok() && listener.accept().is_ok() {
                        return Ok(Self {
                            _listener: listener,
                            sock_path,
                        });
                    }
                    drop(listener);
                }
                Err(e) if e.kind() == ErrorKind::AddrInUse => {
                    if wait_for_any_closing_writer_briefly() {
                        continue;
                    }
                    match UnixStream::connect(&sock_path) {
                        Ok(_) => {
                            return Err(AuditError::DuplicateWriter {
                                path: canonical_path.display().to_string(),
                            });
                        }
                        Err(conn_err) if conn_err.kind() == ErrorKind::ConnectionRefused => {
                            // 内核确认无活进程监听（前任已崩溃/SIGKILL 且 fd 被内核回收），安全移除残骸并重试。
                            let _ = std::fs::remove_file(&sock_path);
                        }
                        Err(conn_err) if conn_err.kind() == ErrorKind::NotFound => {}
                        Err(_) => {
                            return Err(AuditError::DuplicateWriter {
                                path: canonical_path.display().to_string(),
                            });
                        }
                    }
                }
                Err(e) => {
                    return Err(AuditError::io(format!(
                        "bind unix audit writer lock socket failed: {e}"
                    )));
                }
            }
        }

        Err(AuditError::DuplicateWriter {
            path: canonical_path.display().to_string(),
        })
    }
}

#[cfg(unix)]
impl Drop for OsWriterLockGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.sock_path);
    }
}

#[cfg(all(not(windows), not(unix)))]
impl OsWriterLockGuard {
    pub(super) fn acquire(canonical_path: &Path, _file: &File) -> Result<Self, AuditError> {
        static LOCK_INSTANCE_SEQ: AtomicU64 = AtomicU64::new(1);
        let mut os = canonical_path.as_os_str().to_os_string();
        os.push(".lock");
        let lock_file_path = PathBuf::from(os);
        let mut lock_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_file_path)
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::AlreadyExists {
                    AuditError::DuplicateWriter {
                        path: canonical_path.display().to_string(),
                    }
                } else {
                    AuditError::io(format!("create audit lock file failed: {e}"))
                }
            })?;
        let instance = LOCK_INSTANCE_SEQ.fetch_add(1, Ordering::Relaxed);
        let _ = writeln!(lock_file, "pid={}\ninstance={instance}", std::process::id());
        let _ = lock_file.flush();
        Ok(Self { lock_file_path })
    }
}

#[cfg(all(not(windows), not(unix)))]
impl Drop for OsWriterLockGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.lock_file_path);
    }
}

pub(super) fn compute_writer_identity(
    canonical_path: &Path,
    file: &File,
) -> Result<WriterIdentity, AuditError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let _ = canonical_path;
        let meta = file
            .metadata()
            .map_err(|e| AuditError::io(format!("stat audit file identity failed: {e}")))?;
        Ok(WriterIdentity::DevIno(meta.dev(), meta.ino()))
    }
    #[cfg(not(unix))]
    {
        let _ = file;
        Ok(WriterIdentity::CanonicalPath(canonical_path.to_path_buf()))
    }
}
