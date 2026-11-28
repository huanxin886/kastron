//! 原始 WASM Component 魔数头硬校验、暂存配额 RAII 守卫与不可变制品 Pin 引用守卫。

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::error::{DeployError, DeployResult};
use crate::trust::canonical::hex_encode_lower;

/// 标准 WebAssembly Component Model 二进制魔数头（layer = 0x01, version = 0x0d）。
pub const WASM_COMPONENT_MAGIC: [u8; 8] = [0x00, b'a', b's', b'm', 0x0d, 0x00, 0x01, 0x00];

/// 核心 WebAssembly Module 二进制魔数头（version = 1），必须拒绝。
pub const WASM_CORE_MODULE_MAGIC: [u8; 8] = [0x00, b'a', b's', b'm', 0x01, 0x00, 0x00, 0x00];

/// 校验字节切片为原始 WASM Component，显式拒绝核心 module 与预编译 `.cwasm`/ELF/PE/Mach-O。
pub fn validate_raw_wasm_component_bytes(bytes: &[u8]) -> DeployResult<()> {
    if bytes.len() < 8 {
        return Err(DeployError::InvalidWasmComponent(format!(
            "artifact too short ({} bytes): expected at least 8-byte WASM Component header",
            bytes.len()
        )));
    }
    if bytes.starts_with(b"\x7fELF")
        || bytes.starts_with(b"MZ")
        || matches!(
            &bytes[..4],
            [0xfe, 0xed, 0xfa, 0xce]
                | [0xfe, 0xed, 0xfa, 0xcf]
                | [0xce, 0xfa, 0xed, 0xfe]
                | [0xcf, 0xfa, 0xed, 0xfe]
                | [0xca, 0xfe, 0xba, 0xbe]
        )
    {
        return Err(DeployError::InvalidWasmComponent(
            "precompiled .cwasm or native executable binary (ELF/PE/Mach-O) is strictly forbidden; only raw WASM Component bytes are accepted"
                .to_string(),
        ));
    }
    if bytes[..8] == WASM_CORE_MODULE_MAGIC {
        return Err(DeployError::InvalidWasmComponent(
            "core WASM module header (\\x00asm\\x01\\x00\\x00\\x00) is rejected; expected WASM Component header (\\x00asm\\x0d\\x00\\x01\\x00)"
                .to_string(),
        ));
    }
    if bytes[..8] != WASM_COMPONENT_MAGIC {
        return Err(DeployError::InvalidWasmComponent(format!(
            "unexpected binary header `{}`; expected raw WASM Component magic `0061736d0d000100`",
            hex_encode_lower(&bytes[..8])
        )));
    }
    Ok(())
}

#[derive(Debug)]
pub(crate) struct StagingQuota {
    used_bytes: Mutex<u64>,
    max_staging_bytes: u64,
    next_seq: AtomicU64,
}

impl StagingQuota {
    pub(crate) fn new(max_staging_bytes: u64) -> Self {
        Self {
            used_bytes: Mutex::new(0),
            max_staging_bytes,
            next_seq: AtomicU64::new(1),
        }
    }

    pub(crate) fn next_seq(&self) -> u64 {
        self.next_seq.fetch_add(1, Ordering::Relaxed)
    }

    pub(crate) fn try_reserve(&self, bytes: u64) -> DeployResult<()> {
        let mut used = self.used_bytes.lock().unwrap_or_else(|e| e.into_inner());
        let next = used
            .checked_add(bytes)
            .ok_or(DeployError::StagingQuotaExceeded {
                requested: bytes,
                used: *used,
                max: self.max_staging_bytes,
            })?;
        if next > self.max_staging_bytes {
            return Err(DeployError::StagingQuotaExceeded {
                requested: bytes,
                used: *used,
                max: self.max_staging_bytes,
            });
        }
        *used = next;
        Ok(())
    }

    pub(crate) fn release(&self, bytes: u64) {
        let mut used = self.used_bytes.lock().unwrap_or_else(|e| e.into_inner());
        *used = used.saturating_sub(bytes);
    }

    pub(crate) fn current_used(&self) -> u64 {
        *self.used_bytes.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[derive(Debug, Default)]
pub(crate) struct PinRegistry {
    artifacts: Mutex<BTreeMap<String, usize>>,
    manifests: Mutex<BTreeMap<String, usize>>,
}

impl PinRegistry {
    pub(crate) fn pin(&self, artifact_sha256: &str, manifest_sha256: Option<&str>) {
        let mut arts = self.artifacts.lock().unwrap_or_else(|e| e.into_inner());
        *arts.entry(artifact_sha256.to_string()).or_insert(0) += 1;
        drop(arts);
        if let Some(man) = manifest_sha256 {
            let mut mans = self.manifests.lock().unwrap_or_else(|e| e.into_inner());
            *mans.entry(man.to_string()).or_insert(0) += 1;
        }
    }

    pub(crate) fn unpin(&self, artifact_sha256: &str, manifest_sha256: Option<&str>) {
        let mut arts = self.artifacts.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(cnt) = arts.get_mut(artifact_sha256) {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                arts.remove(artifact_sha256);
            }
        }
        drop(arts);
        if let Some(man) = manifest_sha256 {
            let mut mans = self.manifests.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(cnt) = mans.get_mut(man) {
                *cnt = cnt.saturating_sub(1);
                if *cnt == 0 {
                    mans.remove(man);
                }
            }
        }
    }

    pub(crate) fn pinned_artifacts(&self) -> BTreeSet<String> {
        self.artifacts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .cloned()
            .collect()
    }

    pub(crate) fn pinned_manifests(&self) -> BTreeSet<String> {
        self.manifests
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .cloned()
            .collect()
    }
}

/// RAII 制品引用固定守卫：在持有期间阻止并发 GC 删除对应的 `.wasm` 与 `.manifest.json`。
#[derive(Debug)]
pub struct ArtifactPinGuard {
    pub(crate) artifact_sha256: String,
    pub(crate) manifest_sha256: Option<String>,
    pub(crate) registry: Arc<PinRegistry>,
}

impl ArtifactPinGuard {
    pub fn artifact_sha256(&self) -> &str {
        &self.artifact_sha256
    }

    pub fn manifest_sha256(&self) -> Option<&str> {
        self.manifest_sha256.as_deref()
    }
}

impl Drop for ArtifactPinGuard {
    fn drop(&mut self) {
        self.registry
            .unpin(&self.artifact_sha256, self.manifest_sha256.as_deref());
    }
}

/// RAII 暂存守卫：若未提交落地，Drop 时删除暂存临时文件；仅在实际删除成功后释放字节配额。
#[derive(Debug)]
pub struct StagedArtifactGuard {
    pub(crate) temp_path: PathBuf,
    pub(crate) sha256: [u8; 32],
    pub(crate) sha256_hex: String,
    pub(crate) size_bytes: u64,
    pub(crate) quota: Arc<StagingQuota>,
    pub(crate) released: bool,
}

impl StagedArtifactGuard {
    pub fn temp_path(&self) -> &Path {
        &self.temp_path
    }
    pub fn sha256_bytes(&self) -> &[u8; 32] {
        &self.sha256
    }
    pub fn sha256_hex(&self) -> &str {
        &self.sha256_hex
    }
    pub fn size_bytes(&self) -> u64 {
        self.size_bytes
    }

    pub(crate) fn mark_committed(&mut self) {
        if !self.released {
            self.quota.release(self.size_bytes);
            self.released = true;
        }
    }
}

impl Drop for StagedArtifactGuard {
    fn drop(&mut self) {
        if !self.released {
            // 仅在文件确实已被删除（或本就不存在）时才释放暂存字节配额，防止删除失败虚释放。
            let removed = match fs::remove_file(&self.temp_path) {
                Ok(()) => true,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => true,
                Err(_) => false,
            };
            if removed {
                self.quota.release(self.size_bytes);
                self.released = true;
            }
        }
    }
}
