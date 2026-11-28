//! 有界原子暂存、原始 WASM Component 校验、单写者目录锁与崩溃可恢复提交日志。

use std::collections::{BTreeMap, HashSet};
#[cfg(unix)]
use std::fs::File;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use crate::error::{DeployError, DeployResult};

pub mod guards;
mod rules;
pub mod staging;
pub mod store;
pub mod types;

pub use guards::{
    ArtifactPinGuard, StagedArtifactGuard, WASM_COMPONENT_MAGIC, WASM_CORE_MODULE_MAGIC,
    validate_raw_wasm_component_bytes,
};
pub use staging::{ArtifactStagingStore, MAX_STORED_MANIFEST_BYTES, StoredArtifactRecord};
pub use store::DeployJournalStore;
pub use types::{
    ArtifactManifestRef, ArtifactRetentionTiers, CommitPhase, CommittedRecord,
    DEFAULT_MAX_COMMITTED_HISTORY, DEFAULT_MAX_ROLLBACK_TARGETS, DeployOutcome, DeployReceipt,
    ModuleRuntimeState, PendingDeployRecord, RolledBackTransaction, RunningScopeRecord,
    SCOPE_JOURNAL_SCHEMA_VERSION, ScopeJournalState, SequenceDecision, StartupRecoveryReport,
};

static ATOMIC_FILE_COUNTER: AtomicU64 = AtomicU64::new(1);

fn process_lock_registry() -> &'static Mutex<HashSet<PathBuf>> {
    static REGISTRY: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashSet::new()))
}

/// 0 `unsafe` 单写者目录锁：组合进程内规范路径互斥表与磁盘 `create_new(true)` 独占锁文件。
#[derive(Debug)]
pub(crate) struct DirectoryLockGuard {
    lock_path: PathBuf,
    canonical_key: PathBuf,
}

impl DirectoryLockGuard {
    pub(crate) fn acquire(dir: &Path, lock_file_name: &str) -> DeployResult<Self> {
        fs::create_dir_all(dir)
            .map_err(|err| DeployError::io("create_lock_dir", dir.display().to_string(), err))?;
        let canonical_dir = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
        let canonical_key = canonical_dir.join(lock_file_name);
        let lock_path = dir.join(lock_file_name);

        {
            let mut reg = process_lock_registry()
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if !reg.insert(canonical_key.clone()) {
                return Err(DeployError::StoreLocked(format!(
                    "directory `{}` is already open in this process",
                    canonical_dir.display()
                )));
            }
        }

        let create_res = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)
            .and_then(|mut f| {
                writeln!(f, "pid={}", std::process::id())?;
                f.sync_all()
            });

        if let Err(err) = create_res {
            let mut reg = process_lock_registry()
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            reg.remove(&canonical_key);
            if err.kind() == std::io::ErrorKind::AlreadyExists {
                return Err(DeployError::StoreLocked(format!(
                    "lock file `{}` already exists (another writer holds the store)",
                    lock_path.display()
                )));
            }
            return Err(DeployError::io(
                "create_lock_file",
                lock_path.display().to_string(),
                err,
            ));
        }

        Ok(Self {
            lock_path,
            canonical_key,
        })
    }
}

impl Drop for DirectoryLockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.lock_path);
        let mut reg = process_lock_registry()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        reg.remove(&self.canonical_key);
    }
}

/// 持久化父目录元数据（Unix 执行 `File::open(dir)?.sync_all()`；Windows 目录不支持 `sync_all`）。
pub(crate) fn sync_parent_dir(dir: &Path) -> DeployResult<()> {
    #[cfg(unix)]
    {
        let dir_handle = File::open(dir)
            .map_err(|err| DeployError::io("open_parent_dir", dir.display().to_string(), err))?;
        dir_handle
            .sync_all()
            .map_err(|err| DeployError::io("sync_parent_dir", dir.display().to_string(), err))?;
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

/// 跨平台 0 `unsafe` 崩溃安全原子写入与替换目标文件（独占创建临时文件 + `sync_all()` + 父目录刷盘）。
pub(crate) fn atomic_write_bytes(dest: &Path, data: &[u8]) -> DeployResult<()> {
    let parent = dest.parent().ok_or_else(|| {
        DeployError::InvalidConfig(format!(
            "destination `{}` has no parent dir",
            dest.display()
        ))
    })?;
    fs::create_dir_all(parent)
        .map_err(|err| DeployError::io("create_dir_all", parent.display().to_string(), err))?;

    let tmp = sibling_temp_path(dest, "tmp");
    {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|err| DeployError::io("create_temp", tmp.display().to_string(), err))?;
        if let Err(err) = file.write_all(data).and_then(|()| file.sync_all()) {
            drop(file);
            let _ = fs::remove_file(&tmp);
            return Err(DeployError::io(
                "write_sync_temp",
                tmp.display().to_string(),
                err,
            ));
        }
    }

    replace_file_crash_safe(&tmp, dest)
}

/// 将已 `sync_all()` 并关闭句柄的临时文件崩溃安全地替换到目标路径。
///
/// 入口先清理该目标残留的 `.bak.*`（若主文件缺失却有 `.bak.*` 直接拒绝覆盖；若删除残留 `.bak.*`
/// 失败直接返回错误拒绝覆盖主文件），避免多重故障累积无法区分的旧备份。
pub(crate) fn replace_file_crash_safe(tmp: &Path, dest: &Path) -> DeployResult<()> {
    let parent = dest.parent().ok_or_else(|| {
        DeployError::InvalidConfig(format!(
            "destination `{}` has no parent dir",
            dest.display()
        ))
    })?;

    if let Err(err) = clean_stale_backups_before_replace(dest) {
        let _ = fs::remove_file(tmp);
        return Err(err);
    }

    match fs::rename(tmp, dest) {
        Ok(()) => {
            sync_parent_dir(parent)?;
            Ok(())
        }
        Err(first_err) => {
            if !dest.exists() {
                let _ = fs::remove_file(tmp);
                return Err(DeployError::io(
                    "rename_to_dest",
                    dest.display().to_string(),
                    first_err,
                ));
            }
            // Windows 上 `fs::rename` 覆盖已存在文件可能失败；采用 `.bak` 事务中转并严格校验回迁结果。
            let backup = sibling_temp_path(dest, "bak");
            if let Err(err) = fs::rename(dest, &backup) {
                let _ = fs::remove_file(tmp);
                return Err(DeployError::io(
                    "backup_existing_dest",
                    dest.display().to_string(),
                    err,
                ));
            }
            match fs::rename(tmp, dest) {
                Ok(()) => {
                    sync_parent_dir(parent)?;
                    remove_file_strict(&backup, "remove_backup_after_replace")?;
                    Ok(())
                }
                Err(replace_err) => {
                    if let Err(restore_err) = fs::rename(&backup, dest) {
                        let _ = fs::remove_file(tmp);
                        return Err(DeployError::JournalCorrupted(format!(
                            "replace `{}` failed ({replace_err}) AND restoring backup `{}` failed ({restore_err})",
                            dest.display(),
                            backup.display()
                        )));
                    }
                    let _ = fs::remove_file(tmp);
                    Err(DeployError::io(
                        "replace_dest_from_temp",
                        dest.display().to_string(),
                        replace_err,
                    ))
                }
            }
        }
    }
}

fn clean_stale_backups_before_replace(dest: &Path) -> DeployResult<()> {
    let stale = find_backups_for_dest(dest)?;
    if stale.is_empty() {
        return Ok(());
    }
    if !dest.exists() {
        return Err(DeployError::JournalCorrupted(format!(
            "cannot overwrite `{}` while primary file is missing and {} unrecovered `.bak` file(s) exist",
            dest.display(),
            stale.len()
        )));
    }
    for bak in stale {
        remove_file_strict(&bak, "remove_stale_backup_before_replace")?;
    }
    Ok(())
}

fn find_backups_for_dest(dest: &Path) -> DeployResult<Vec<PathBuf>> {
    let Some(parent) = dest.parent() else {
        return Ok(Vec::new());
    };
    if !parent.exists() {
        return Ok(Vec::new());
    }
    let Some(file_name) = dest.file_name().and_then(|n| n.to_str()) else {
        return Ok(Vec::new());
    };
    let prefix = format!("{file_name}.bak.");
    let mut found = Vec::new();
    for entry in fs::read_dir(parent)
        .map_err(|err| DeployError::io("scan_backup_dir", parent.display().to_string(), err))?
    {
        let entry = entry.map_err(|err| {
            DeployError::io("scan_backup_entry", parent.display().to_string(), err)
        })?;
        if let Some(name) = entry.file_name().to_str() {
            if name.starts_with(&prefix) && entry.path().is_file() {
                found.push(entry.path());
            }
        }
    }
    Ok(found)
}

/// 检查目标文件同目录是否存在未恢复的 `<file_name>.bak.*`（防止缺失主文件被误判为新 scope）。
pub(crate) fn has_unrecovered_backup(dest: &Path) -> DeployResult<bool> {
    Ok(!find_backups_for_dest(dest)?.is_empty())
}

/// 解析 `<orig_name>.bak.<pid>.<seq>` 后缀，返回 `(orig_name, seq)`。
fn parse_backup_filename(name: &str) -> DeployResult<Option<(&str, u64)>> {
    let Some(idx) = name.find(".bak.") else {
        return Ok(None);
    };
    let orig_name = &name[..idx];
    let suffix = &name[idx + 5..];
    if orig_name.is_empty() {
        return Err(DeployError::JournalCorrupted(format!(
            "malformed backup filename `{name}`: empty base name"
        )));
    }
    let Some((pid_str, seq_str)) = suffix.split_once('.') else {
        return Err(DeployError::JournalCorrupted(format!(
            "malformed backup filename `{name}`: expected `.bak.<pid>.<seq>`"
        )));
    };
    if pid_str.parse::<u32>().is_err() {
        return Err(DeployError::JournalCorrupted(format!(
            "malformed backup filename `{name}`: invalid pid `{pid_str}`"
        )));
    }
    let seq = seq_str.parse::<u64>().map_err(|_| {
        DeployError::JournalCorrupted(format!(
            "malformed backup filename `{name}`: invalid seq `{seq_str}`"
        ))
    })?;
    Ok(Some((orig_name, seq)))
}

/// 开机恢复指定目录中遗留的 `.tmp.*` 与 `.bak.<pid>.<seq>` 文件。
///
/// 规则：
/// - 全部 `.tmp.*` 严格删除（失败报错不吞）；
/// - 同目标存在多个 `.bak.*` 且主文件缺失时，按唯一最大 `<seq>` 确定性恢复并严格删除其余旧备份；
///   若后缀不可解析或最大 `<seq>` 并列无法区分，返回 `DeployError::JournalCorrupted`；
/// - 主文件已存在时，严格删除该目标全部冗余 `.bak.*`。
pub(crate) fn recover_atomic_dir(dir: &Path) -> DeployResult<usize> {
    if !dir.exists() {
        return Ok(0);
    }
    let mut cleaned = 0usize;
    let entries = fs::read_dir(dir)
        .map_err(|err| DeployError::io("read_dir", dir.display().to_string(), err))?;

    let mut backups_by_target: BTreeMap<String, Vec<(u64, PathBuf)>> = BTreeMap::new();
    for entry in entries {
        let entry = entry
            .map_err(|err| DeployError::io("read_dir_entry", dir.display().to_string(), err))?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.contains(".tmp.") || name.ends_with(".tmp") {
            if remove_file_strict(&path, "remove_orphan_tmp")? {
                cleaned += 1;
            }
        } else if let Some((orig_name, seq)) = parse_backup_filename(name)? {
            backups_by_target
                .entry(orig_name.to_string())
                .or_default()
                .push((seq, path));
        }
    }

    for (orig_name, mut group) in backups_by_target {
        let orig_path = dir.join(&orig_name);
        if orig_path.exists() {
            for (_, bak_path) in group {
                if remove_file_strict(&bak_path, "remove_redundant_backup")? {
                    cleaned += 1;
                }
            }
            continue;
        }

        // 主文件缺失：按 seq 降序排序并校验唯一最大 seq，防止无法区分的同名冲突静默选错。
        group.sort_by_key(|entry| std::cmp::Reverse(entry.0));
        if group.len() >= 2 && group[0].0 == group[1].0 {
            return Err(DeployError::JournalCorrupted(format!(
                "ambiguous backups for `{}` share identical max seq {}",
                orig_path.display(),
                group[0].0
            )));
        }
        let (_, latest_bak) = group.remove(0);
        fs::rename(&latest_bak, &orig_path).map_err(|err| {
            DeployError::io("restore_backup", latest_bak.display().to_string(), err)
        })?;
        cleaned += 1;
        for (_, older_bak) in group {
            if remove_file_strict(&older_bak, "remove_older_backup")? {
                cleaned += 1;
            }
        }
    }

    if cleaned > 0 {
        sync_parent_dir(dir)?;
    }
    Ok(cleaned)
}

pub(crate) fn remove_file_strict(path: &Path, op: &'static str) -> DeployResult<bool> {
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(DeployError::io(op, path.display().to_string(), err)),
    }
}

fn sibling_temp_path(dest: &Path, kind: &str) -> PathBuf {
    let seq = ATOMIC_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = dest.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    dest.with_file_name(format!("{file_name}.{kind}.{pid}.{seq}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn atomic_write_overwrites_cleans_stale_backup_and_recovers_highest_seq() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("scope.json");

        atomic_write_bytes(&target, b"v1").unwrap();
        // 残留旧 .bak 在下次替换前自动清理，替换正常成功。
        let stale_bak = dir.path().join("scope.json.bak.100.1");
        fs::write(&stale_bak, b"old-stale").unwrap();
        atomic_write_bytes(&target, b"v2").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"v2");
        assert!(!stale_bak.exists());

        // 主文件缺失且存在多个 .bak.<pid>.<seq>：确定性恢复最大 seq=7 并清理 seq=3 与 .tmp。
        fs::remove_file(&target).unwrap();
        let bak3 = dir.path().join("scope.json.bak.10.3");
        let bak7 = dir.path().join("scope.json.bak.10.7");
        let tmp = dir.path().join("scope.json.tmp.10.8");
        fs::write(&bak3, b"older-v3").unwrap();
        fs::write(&bak7, b"latest-v7").unwrap();
        fs::write(&tmp, b"partial").unwrap();

        let cleaned = recover_atomic_dir(dir.path()).unwrap();
        assert_eq!(cleaned, 3);
        assert_eq!(fs::read(&target).unwrap(), b"latest-v7");
        assert!(!bak3.exists() && !bak7.exists() && !tmp.exists());

        // 同 seq 冲突或畸形后缀必须报 JournalCorrupted。
        fs::remove_file(&target).unwrap();
        fs::write(dir.path().join("scope.json.bak.11.9"), b"a").unwrap();
        fs::write(dir.path().join("scope.json.bak.12.9"), b"b").unwrap();
        assert!(matches!(
            recover_atomic_dir(dir.path()),
            Err(DeployError::JournalCorrupted(_))
        ));
    }

    #[test]
    fn directory_lock_rejects_second_independent_writer_until_dropped() {
        let dir = tempdir().unwrap();
        let guard1 = DirectoryLockGuard::acquire(dir.path(), ".test.lock").unwrap();
        assert!(matches!(
            DirectoryLockGuard::acquire(dir.path(), ".test.lock"),
            Err(DeployError::StoreLocked(_))
        ));
        drop(guard1);
        let _guard2 = DirectoryLockGuard::acquire(dir.path(), ".test.lock").unwrap();
    }
}
