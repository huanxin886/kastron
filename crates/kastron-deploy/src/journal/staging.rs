//! 有界暂存区与不可变内容寻址制品库管理器（`ArtifactStagingStore`）。
//!
//! 制品与清单独立内容寻址（`artifacts/<artifact_sha256>.wasm` 与 `artifacts/<manifest_sha256>.manifest.json`），
//! 采用两级保留淘汰（硬保护 + Pin 占满返 `StagingQuotaExceeded`，软保留历史回滚目标按最老优先滚动淘汰），
//! 并在淘汰 `.wasm` 后同步清理孤儿 `.manifest.json`。

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use crate::ceiling::LocalCapabilityCeiling;
use crate::error::{DeployError, DeployResult};
use crate::journal::guards::{
    ArtifactPinGuard, PinRegistry, StagedArtifactGuard, StagingQuota,
    validate_raw_wasm_component_bytes,
};
use crate::journal::types::{ArtifactManifestRef, ArtifactRetentionTiers};
use crate::journal::{
    DirectoryLockGuard, atomic_write_bytes, recover_atomic_dir, remove_file_strict,
    replace_file_crash_safe, sync_parent_dir,
};
use crate::trust::canonical::{
    canonical_json_bytes, constant_time_eq_hex32, hex_decode_lower_fixed, hex_encode_lower,
    sha256_bytes,
};
use crate::trust::verify::SignedArtifactManifest;

/// 本地落盘签名清单文件的读取硬上限（1 MiB），防止恶意畸形文件耗尽内存。
pub const MAX_STORED_MANIFEST_BYTES: u64 = 1024 * 1024;

const STAGING_LOCK_FILE: &str = ".staging.lock";

/// 成功落地到不可变内容寻址目录的制品与清单记录。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredArtifactRecord {
    pub sha256_hex: String,
    pub manifest_sha256_hex: String,
    pub wasm_path: PathBuf,
    pub manifest_path: PathBuf,
    pub size_bytes: u64,
    pub pruned_artifacts: Vec<String>,
}

/// 有界暂存区与不可变内容寻址制品库管理器（持有单写者目录锁与 Pin 注册表）。
#[derive(Clone, Debug)]
pub struct ArtifactStagingStore {
    base_dir: PathBuf,
    staging_dir: PathBuf,
    artifacts_dir: PathBuf,
    max_artifact_bytes: u64,
    max_staging_bytes: u64,
    max_retained_artifacts: usize,
    quota: Arc<StagingQuota>,
    pins: Arc<PinRegistry>,
    gc_lock: Arc<Mutex<()>>,
    _dir_lock: Arc<DirectoryLockGuard>,
}

impl ArtifactStagingStore {
    /// 以显式配额打开本地暂存区与内容寻址制品目录（独占持有目录锁，防同目录双开）。
    pub fn open(
        base_dir: impl Into<PathBuf>,
        max_artifact_bytes: u64,
        max_staging_bytes: u64,
        max_retained_artifacts: usize,
    ) -> DeployResult<Self> {
        if max_artifact_bytes < 1024 {
            return Err(DeployError::InvalidConfig(
                "max_artifact_bytes must be >= 1024".to_string(),
            ));
        }
        if max_staging_bytes < max_artifact_bytes {
            return Err(DeployError::InvalidConfig(
                "max_staging_bytes must be >= max_artifact_bytes".to_string(),
            ));
        }
        if max_retained_artifacts == 0 {
            return Err(DeployError::InvalidConfig(
                "max_retained_artifacts must be >= 1".to_string(),
            ));
        }
        let base_dir = base_dir.into();
        let staging_dir = base_dir.join("staging");
        let artifacts_dir = base_dir.join("artifacts");
        fs::create_dir_all(&staging_dir).map_err(|err| {
            DeployError::io("create_staging_dir", staging_dir.display().to_string(), err)
        })?;
        fs::create_dir_all(&artifacts_dir).map_err(|err| {
            DeployError::io(
                "create_artifacts_dir",
                artifacts_dir.display().to_string(),
                err,
            )
        })?;
        let dir_lock = DirectoryLockGuard::acquire(&staging_dir, STAGING_LOCK_FILE)?;

        Ok(Self {
            base_dir,
            staging_dir,
            artifacts_dir,
            max_artifact_bytes,
            max_staging_bytes,
            max_retained_artifacts,
            quota: Arc::new(StagingQuota::new(max_staging_bytes)),
            pins: Arc::new(PinRegistry::default()),
            gc_lock: Arc::new(Mutex::new(())),
            _dir_lock: Arc::new(dir_lock),
        })
    }

    /// 直接从 `LocalCapabilityCeiling` 继承配额打开制品库（推荐唯一配额来源）。
    pub fn open_with_ceiling(
        base_dir: impl Into<PathBuf>,
        ceiling: &LocalCapabilityCeiling,
    ) -> DeployResult<Self> {
        ceiling.validate()?;
        Self::open(
            base_dir,
            ceiling.max_artifact_bytes,
            ceiling.max_staging_bytes,
            ceiling.max_retained_artifacts,
        )
    }

    pub fn base_dir(&self) -> &Path {
        &self.base_dir
    }
    pub fn staging_dir(&self) -> &Path {
        &self.staging_dir
    }
    pub fn artifacts_dir(&self) -> &Path {
        &self.artifacts_dir
    }
    pub fn max_artifact_bytes(&self) -> u64 {
        self.max_artifact_bytes
    }
    pub fn max_staging_bytes(&self) -> u64 {
        self.max_staging_bytes
    }
    pub fn max_retained_artifacts(&self) -> usize {
        self.max_retained_artifacts
    }
    pub fn current_staging_bytes(&self) -> u64 {
        self.quota.current_used()
    }

    /// 获取 `(artifact_sha256, manifest_sha256)` 的 RAII Pin 守卫，阻止并发 GC 回收。
    pub fn pin_artifact(
        &self,
        artifact_sha256: &str,
        manifest_sha256: Option<&str>,
    ) -> DeployResult<ArtifactPinGuard> {
        hex_decode_lower_fixed::<32>(artifact_sha256)
            .map_err(|r| DeployError::InvalidEnvelope(format!("invalid artifact_sha256: {r}")))?;
        if let Some(m) = manifest_sha256 {
            hex_decode_lower_fixed::<32>(m).map_err(|r| {
                DeployError::InvalidEnvelope(format!("invalid manifest_sha256: {r}"))
            })?;
        }
        self.pins.pin(artifact_sha256, manifest_sha256);
        Ok(ArtifactPinGuard {
            artifact_sha256: artifact_sha256.to_string(),
            manifest_sha256: manifest_sha256.map(ToOwned::to_owned),
            registry: Arc::clone(&self.pins),
        })
    }

    /// 校验原始 WASM Component 头部与字节配额后，独占创建暂存临时文件并返回 RAII 守卫。
    pub fn stage_raw_component(&self, wasm_bytes: &[u8]) -> DeployResult<StagedArtifactGuard> {
        let size_bytes = wasm_bytes.len() as u64;
        if size_bytes > self.max_artifact_bytes {
            return Err(DeployError::ArtifactTooLarge {
                actual: size_bytes,
                max: self.max_artifact_bytes,
            });
        }
        validate_raw_wasm_component_bytes(wasm_bytes)?;
        self.quota.try_reserve(size_bytes)?;

        let seq = self.quota.next_seq();
        let temp_path = self
            .staging_dir
            .join(format!("stage-{}-{seq}.wasm.tmp", std::process::id()));
        let sha256 = sha256_bytes(wasm_bytes);
        let sha256_hex = hex_encode_lower(&sha256);

        let guard = StagedArtifactGuard {
            temp_path: temp_path.clone(),
            sha256,
            sha256_hex,
            size_bytes,
            quota: Arc::clone(&self.quota),
            released: false,
        };

        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_path)
            .map_err(|err| {
                DeployError::io("create_staged_file", temp_path.display().to_string(), err)
            })?;
        file.write_all(wasm_bytes)
            .and_then(|()| file.sync_all())
            .map_err(|err| {
                DeployError::io("write_staged_file", temp_path.display().to_string(), err)
            })?;
        drop(file);

        Ok(guard)
    }

    /// 以单级硬保护集合提交暂存制品（兼容包装，内部委托 `commit_staged_tiered`）。
    pub fn commit_staged(
        &self,
        guard: StagedArtifactGuard,
        signed_manifest: &SignedArtifactManifest,
        protected_refs: &BTreeSet<ArtifactManifestRef>,
    ) -> DeployResult<(StoredArtifactRecord, ArtifactPinGuard)> {
        let tiers = ArtifactRetentionTiers {
            hard_protected: protected_refs.clone(),
            soft_ordered_oldest_first: Vec::new(),
        };
        self.commit_staged_tiered(guard, signed_manifest, &tiers)
    }

    /// 按两级保护策略（硬保护 + 软保留历史回滚）不可变落盘暂存制品与清单，
    /// 淘汰 `.wasm` 后同步清理孤儿 `.manifest.json`，并返回落地记录与 RAII Pin 守卫。
    pub fn commit_staged_tiered(
        &self,
        mut guard: StagedArtifactGuard,
        signed_manifest: &SignedArtifactManifest,
        tiers: &ArtifactRetentionTiers,
    ) -> DeployResult<(StoredArtifactRecord, ArtifactPinGuard)> {
        let digest_ok = constant_time_eq_hex32(
            &signed_manifest.manifest.artifact_sha256,
            guard.sha256_bytes(),
        )
        .map_err(|reason| {
            DeployError::InvalidEnvelope(format!("invalid manifest.artifact_sha256: {reason}"))
        })?;
        if !digest_ok {
            return Err(DeployError::ArtifactDigestMismatch {
                expected: signed_manifest.manifest.artifact_sha256.clone(),
                actual: guard.sha256_hex().to_string(),
            });
        }
        if signed_manifest.manifest.artifact_size_bytes != guard.size_bytes() {
            return Err(DeployError::ArtifactSizeMismatch {
                expected: signed_manifest.manifest.artifact_size_bytes,
                actual: guard.size_bytes(),
            });
        }

        let sha256_hex = guard.sha256_hex().to_string();
        let manifest_sha256_hex = signed_manifest.manifest.manifest_digest_hex()?;
        let wasm_path = self.artifact_wasm_path(&sha256_hex)?;
        let manifest_path = self.artifact_manifest_path(&manifest_sha256_hex)?;

        let pin = self.pin_artifact(&sha256_hex, Some(&manifest_sha256_hex))?;
        let _gc_guard = self.gc_lock.lock().unwrap_or_else(|e| e.into_inner());

        let already_exists = wasm_path.is_file();
        let pruned_artifacts = self.ensure_retention_capacity_locked(
            tiers,
            &sha256_hex,
            usize::from(!already_exists),
        )?;

        let manifest_bytes = canonical_json_bytes(signed_manifest)?;
        if manifest_path.is_file() {
            let existing = read_file_bounded(
                &manifest_path,
                MAX_STORED_MANIFEST_BYTES,
                "read_existing_manifest",
            )?;
            if existing != manifest_bytes {
                return Err(DeployError::ArtifactConflict(format!(
                    "immutable manifest `{manifest_sha256_hex}` already exists with different content"
                )));
            }
        } else {
            atomic_write_bytes(&manifest_path, &manifest_bytes)?;
        }

        if already_exists {
            let existing_wasm = read_file_bounded(
                &wasm_path,
                self.max_artifact_bytes,
                "verify_existing_artifact",
            )?;
            if sha256_bytes(&existing_wasm) != *guard.sha256_bytes() {
                return Err(DeployError::ArtifactConflict(format!(
                    "immutable artifact `{sha256_hex}` on disk is corrupted"
                )));
            }
            remove_file_strict(guard.temp_path(), "remove_duplicate_staged_temp")?;
        } else {
            replace_file_crash_safe(guard.temp_path(), &wasm_path)?;
        }

        let size_bytes = guard.size_bytes();
        guard.mark_committed();

        if !pruned_artifacts.is_empty() {
            self.prune_orphan_manifests_locked(tiers)?;
        }

        Ok((
            StoredArtifactRecord {
                sha256_hex,
                manifest_sha256_hex,
                wasm_path,
                manifest_path,
                size_bytes,
                pruned_artifacts,
            },
            pin,
        ))
    }

    /// 先获取 RAII Pin 再限长读取本地 `(artifact_sha256, manifest_sha256)` 原始字节与签名清单。
    pub fn load_artifact_pair(
        &self,
        artifact_sha256: &str,
        manifest_sha256: &str,
    ) -> DeployResult<(Vec<u8>, SignedArtifactManifest, ArtifactPinGuard)> {
        let wasm_path = self.artifact_wasm_path(artifact_sha256)?;
        let manifest_path = self.artifact_manifest_path(manifest_sha256)?;
        let pin = self.pin_artifact(artifact_sha256, Some(manifest_sha256))?;

        if !wasm_path.is_file() {
            return Err(DeployError::ArtifactNotFound(format!(
                "artifact `{artifact_sha256}` not found"
            )));
        }
        if !manifest_path.is_file() {
            return Err(DeployError::ArtifactNotFound(format!(
                "manifest `{manifest_sha256}` not found"
            )));
        }

        let wasm_bytes =
            read_file_bounded(&wasm_path, self.max_artifact_bytes, "read_artifact_wasm")?;
        validate_raw_wasm_component_bytes(&wasm_bytes)?;
        let actual_art = sha256_bytes(&wasm_bytes);
        if !constant_time_eq_hex32(artifact_sha256, &actual_art)
            .map_err(|r| DeployError::InvalidEnvelope(format!("invalid artifact_sha256: {r}")))?
        {
            return Err(DeployError::ArtifactDigestMismatch {
                expected: artifact_sha256.to_string(),
                actual: hex_encode_lower(&actual_art),
            });
        }

        let manifest_raw = read_file_bounded(
            &manifest_path,
            MAX_STORED_MANIFEST_BYTES,
            "read_artifact_manifest",
        )?;
        let signed_manifest: SignedArtifactManifest = serde_json::from_slice(&manifest_raw)
            .map_err(|err| {
                DeployError::JournalCorrupted(format!(
                    "corrupted stored manifest `{}`: {err}",
                    manifest_path.display()
                ))
            })?;
        let actual_man = signed_manifest.manifest.manifest_digest()?;
        if !constant_time_eq_hex32(manifest_sha256, &actual_man)
            .map_err(|r| DeployError::InvalidEnvelope(format!("invalid manifest_sha256: {r}")))?
        {
            return Err(DeployError::ArtifactDigestMismatch {
                expected: manifest_sha256.to_string(),
                actual: hex_encode_lower(&actual_man),
            });
        }

        Ok((wasm_bytes, signed_manifest, pin))
    }

    /// 检查指定 `(artifact_sha256, manifest_sha256)` 是否均已落盘。
    pub fn has_artifact_pair(&self, artifact_sha256: &str, manifest_sha256: &str) -> bool {
        let Ok(wp) = self.artifact_wasm_path(artifact_sha256) else {
            return false;
        };
        let Ok(mp) = self.artifact_manifest_path(manifest_sha256) else {
            return false;
        };
        wp.is_file() && mp.is_file()
    }

    /// 检查指定独立清单文件是否仍在磁盘上。
    pub fn has_manifest(&self, manifest_sha256: &str) -> bool {
        self.artifact_manifest_path(manifest_sha256)
            .is_ok_and(|p| p.is_file())
    }

    /// 按单级硬保护集合回收多余制品及孤儿清单（兼容包装）。
    pub fn prune_unreferenced(
        &self,
        protected_refs: &BTreeSet<ArtifactManifestRef>,
    ) -> DeployResult<Vec<String>> {
        let tiers = ArtifactRetentionTiers {
            hard_protected: protected_refs.clone(),
            soft_ordered_oldest_first: Vec::new(),
        };
        self.prune_unreferenced_tiered(&tiers)
    }

    /// 按两级保护策略回收超出 `max_retained_artifacts` 的制品及孤儿 `.manifest.json`。
    pub fn prune_unreferenced_tiered(
        &self,
        tiers: &ArtifactRetentionTiers,
    ) -> DeployResult<Vec<String>> {
        let _gc_guard = self.gc_lock.lock().unwrap_or_else(|e| e.into_inner());
        let pruned = self.ensure_retention_capacity_locked(tiers, "", 0)?;
        self.prune_orphan_manifests_locked(tiers)?;
        Ok(pruned)
    }

    /// 列出当前保留在内容寻址目录中的所有 `.wasm` 制品 SHA-256。
    pub fn list_retained_artifacts(&self) -> DeployResult<Vec<String>> {
        let mut out: Vec<String> = self
            .scan_wasm_entries()?
            .into_iter()
            .map(|(_, sha)| sha)
            .collect();
        out.sort();
        Ok(out)
    }

    /// 清理暂存区孤儿临时文件（跳过目录锁文件）及制品目录残余原子替换文件；仅成功删除才计数。
    pub fn cleanup_orphan_staging(&self) -> DeployResult<usize> {
        let mut cleaned = 0usize;
        if self.staging_dir.exists() {
            let dir_str = self.staging_dir.display().to_string();
            for entry in fs::read_dir(&self.staging_dir)
                .map_err(|err| DeployError::io("read_staging_dir", &dir_str, err))?
            {
                let path = entry
                    .map_err(|err| DeployError::io("read_staging_entry", &dir_str, err))?
                    .path();
                if !path.is_file()
                    || path.file_name().and_then(|n| n.to_str()) == Some(STAGING_LOCK_FILE)
                {
                    continue;
                }
                if remove_file_strict(&path, "remove_orphan_staging")? {
                    cleaned += 1;
                }
            }
        }
        cleaned += recover_atomic_dir(&self.artifacts_dir)?;
        Ok(cleaned)
    }

    /// 两级保留淘汰：先清理无引用孤儿，再按最老优先淘汰非硬保护软保留历史回滚目标；
    /// 仅当硬保护 + Pin 占满 `max_retained_artifacts` 时返回 `StagingQuotaExceeded`。
    fn ensure_retention_capacity_locked(
        &self,
        tiers: &ArtifactRetentionTiers,
        incoming_sha: &str,
        additional_slots: usize,
    ) -> DeployResult<Vec<String>> {
        let records = self.scan_wasm_entries()?;
        let target_total = records.len() + additional_slots;
        if target_total <= self.max_retained_artifacts {
            return Ok(Vec::new());
        }

        let pinned_arts = self.pins.pinned_artifacts();
        let hard_arts: BTreeSet<&str> = tiers
            .hard_protected
            .iter()
            .map(|r| r.artifact_sha256.as_str())
            .chain(pinned_arts.iter().map(String::as_str))
            .collect();

        let mut soft_rank: BTreeMap<&str, usize> = BTreeMap::new();
        for (idx, r) in tiers.soft_ordered_oldest_first.iter().enumerate() {
            if !hard_arts.contains(r.artifact_sha256.as_str()) {
                soft_rank.entry(r.artifact_sha256.as_str()).or_insert(idx);
            }
        }

        let mut orphans: Vec<(SystemTime, String)> = Vec::new();
        let mut soft_candidates: Vec<(usize, SystemTime, String)> = Vec::new();
        for (mtime, sha) in records {
            if sha == incoming_sha || hard_arts.contains(sha.as_str()) {
                continue;
            }
            if let Some(&rank) = soft_rank.get(sha.as_str()) {
                soft_candidates.push((rank, mtime, sha));
            } else {
                orphans.push((mtime, sha));
            }
        }

        orphans.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        soft_candidates.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| a.1.cmp(&b.1))
                .then_with(|| a.2.cmp(&b.2))
        });

        let mut remaining = target_total;
        let mut pruned = Vec::new();
        for sha in orphans
            .into_iter()
            .map(|(_, s)| s)
            .chain(soft_candidates.into_iter().map(|(_, _, s)| s))
        {
            if remaining <= self.max_retained_artifacts {
                break;
            }
            let wasm_path = self.artifact_wasm_path(&sha)?;
            if remove_file_strict(&wasm_path, "prune_retained_artifact")? {
                remaining -= 1;
                pruned.push(sha);
            }
        }

        if remaining > self.max_retained_artifacts {
            return Err(DeployError::StagingQuotaExceeded {
                requested: additional_slots as u64,
                used: remaining.saturating_sub(additional_slots) as u64,
                max: self.max_retained_artifacts as u64,
            });
        }
        if !pruned.is_empty() {
            sync_parent_dir(&self.artifacts_dir)?;
        }
        Ok(pruned)
    }

    fn prune_orphan_manifests_locked(&self, tiers: &ArtifactRetentionTiers) -> DeployResult<()> {
        let retained_arts: BTreeSet<String> = self
            .scan_wasm_entries()?
            .into_iter()
            .map(|(_, s)| s)
            .collect();
        let hard_mans: BTreeSet<&str> = tiers
            .hard_protected
            .iter()
            .map(|r| r.manifest_sha256.as_str())
            .collect();
        let pinned_mans = self.pins.pinned_manifests();
        let dir_str = self.artifacts_dir.display().to_string();
        let mut removed_any = false;

        for entry in fs::read_dir(&self.artifacts_dir)
            .map_err(|err| DeployError::io("read_artifacts_dir", &dir_str, err))?
        {
            let path = entry
                .map_err(|err| DeployError::io("read_artifacts_entry", &dir_str, err))?
                .path();
            let Some(stem) = path
                .file_name()
                .and_then(|n| n.to_str())
                .and_then(|n| n.strip_suffix(".manifest.json"))
            else {
                continue;
            };
            if hex_decode_lower_fixed::<32>(stem).is_err()
                || hard_mans.contains(stem)
                || pinned_mans.contains(stem)
            {
                continue;
            }
            let keep = read_file_bounded(&path, MAX_STORED_MANIFEST_BYTES, "inspect_manifest")
                .ok()
                .and_then(|raw| serde_json::from_slice::<SignedArtifactManifest>(&raw).ok())
                .is_some_and(|m| retained_arts.contains(&m.manifest.artifact_sha256));
            if !keep && remove_file_strict(&path, "prune_orphan_manifest")? {
                removed_any = true;
            }
        }
        if removed_any {
            sync_parent_dir(&self.artifacts_dir)?;
        }
        Ok(())
    }

    fn scan_wasm_entries(&self) -> DeployResult<Vec<(SystemTime, String)>> {
        let mut records = Vec::new();
        let dir_str = self.artifacts_dir.display().to_string();
        for entry in fs::read_dir(&self.artifacts_dir)
            .map_err(|err| DeployError::io("read_artifacts_dir", &dir_str, err))?
        {
            let entry =
                entry.map_err(|err| DeployError::io("read_artifacts_entry", &dir_str, err))?;
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(stem) = path
                .file_name()
                .and_then(|n| n.to_str())
                .and_then(|n| n.strip_suffix(".wasm"))
            else {
                continue;
            };
            if hex_decode_lower_fixed::<32>(stem).is_ok() {
                let mtime = entry
                    .metadata()
                    .and_then(|m| m.modified())
                    .unwrap_or(SystemTime::UNIX_EPOCH);
                records.push((mtime, stem.to_string()));
            }
        }
        Ok(records)
    }

    fn artifact_wasm_path(&self, sha256_hex: &str) -> DeployResult<PathBuf> {
        hex_decode_lower_fixed::<32>(sha256_hex).map_err(|reason| {
            DeployError::InvalidEnvelope(format!("invalid artifact sha256 path key: {reason}"))
        })?;
        Ok(self.artifacts_dir.join(format!("{sha256_hex}.wasm")))
    }

    fn artifact_manifest_path(&self, manifest_sha256_hex: &str) -> DeployResult<PathBuf> {
        hex_decode_lower_fixed::<32>(manifest_sha256_hex).map_err(|reason| {
            DeployError::InvalidEnvelope(format!("invalid manifest sha256 path key: {reason}"))
        })?;
        Ok(self
            .artifacts_dir
            .join(format!("{manifest_sha256_hex}.manifest.json")))
    }
}

/// 使用 `Read::take(max_bytes + 1)` 限长读取磁盘文件，绝不将超限大文件先全部读入内存。
fn read_file_bounded(path: &Path, max_bytes: u64, op: &'static str) -> DeployResult<Vec<u8>> {
    let file =
        File::open(path).map_err(|err| DeployError::io(op, path.display().to_string(), err))?;
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|err| DeployError::io(op, path.display().to_string(), err))?;
    if buf.len() as u64 > max_bytes {
        return Err(DeployError::ArtifactTooLarge {
            actual: buf.len() as u64,
            max: max_bytes,
        });
    }
    Ok(buf)
}

#[cfg(test)]
#[path = "staging_tests.rs"]
mod tests;
