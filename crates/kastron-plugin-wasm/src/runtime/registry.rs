use std::collections::HashMap;
use std::sync::Arc;

use tokio::sync::watch;

use crate::config::{PluginCapabilities, TenantTrustLevel};
use crate::error::{WasmError, WasmResult};
use crate::host::provider::HostIoProvider;
use crate::host::state::InvocationState;
use crate::runtime::bindings::KastronHandlerPre;
use crate::runtime::types::{CompiledPluginHandle, RegistrationId};

/// 单条已注册插件的不可变快照（绑定唯一 `RegistrationId`）。
pub(crate) struct RegisteredPlugin {
    pub(crate) handle: CompiledPluginHandle,
    pub(crate) instance_pre: Arc<KastronHandlerPre<InvocationState>>,
    pub(crate) capabilities: Arc<PluginCapabilities>,
    pub(crate) host_io: Arc<dyn HostIoProvider>,
    pub(crate) trust_level: TenantTrustLevel,
}

#[derive(Clone)]
pub(crate) enum InFlightResult {
    Ready,
    Failed(InFlightError),
}

#[derive(Clone, Debug)]
pub(crate) enum InFlightError {
    CompileFailed(String),
    LinkFailed(String),
    EngineError(String),
    Cancelled,
    Shutdown,
}

impl InFlightError {
    pub(crate) fn from_wasm_error(err: &WasmError) -> Self {
        match err {
            WasmError::CompileFailed { reason } => Self::CompileFailed(reason.clone()),
            WasmError::LinkFailed { reason } => Self::LinkFailed(reason.clone()),
            WasmError::Cancelled => Self::Cancelled,
            WasmError::RuntimeShutdown => Self::Shutdown,
            other => Self::EngineError(other.to_string()),
        }
    }

    pub(crate) fn into_wasm_error(self) -> WasmError {
        match self {
            Self::CompileFailed(reason) => WasmError::CompileFailed { reason },
            Self::LinkFailed(reason) => WasmError::LinkFailed { reason },
            Self::Cancelled => WasmError::Cancelled,
            Self::Shutdown => WasmError::RuntimeShutdown,
            Self::EngineError(reason) => WasmError::EngineError { reason },
        }
    }
}

struct CachedArtifact {
    instance_pre: Arc<KastronHandlerPre<InvocationState>>,
    size_bytes: usize,
    ref_count: usize,
    pending_claimers: usize,
}

struct InFlightEntry {
    size_bytes: usize,
    tx: watch::Sender<Option<InFlightResult>>,
    pending_claimers: usize,
}

pub(crate) enum AcquireArtifactOutcome {
    /// 已在缓存命中并已预留 claimer 计数，防止注册前被并发淘汰。
    Hit,
    /// 同一 SHA-256 已有在途编译，加入 singleflight 等待队列并已预留 claimer 计数。
    WaitInFlight(watch::Receiver<Option<InFlightResult>>),
    /// 本调用成为该 SHA-256 编译 leader，已在预算内预留缓存条数与字节配额。
    Leader,
}

/// 统一单锁编译缓存与代际注册表。
///
/// 不变量：
/// 1. 所有存活编译产物（被活注册引用 + 等待认领 + 在途编译）统一计入条数与字节预算；
/// 2. 缓存命中、singleflight 合并、产物提交、代际注册与精确注销均在单锁内原子完成，消除窗口竞态；
/// 3. 每个注册拥有单调递增的唯一 `RegistrationId`，`logical_index` 仅用于旧按名接口，绝不影响句柄代际隔离。
pub(crate) struct CompileRegistry {
    next_reg_id: u64,
    artifacts: HashMap<[u8; 32], CachedArtifact>,
    in_flight: HashMap<[u8; 32], InFlightEntry>,
    registrations: HashMap<RegistrationId, Arc<RegisteredPlugin>>,
    logical_index: HashMap<String, RegistrationId>,
}

impl CompileRegistry {
    pub(crate) fn new() -> Self {
        Self {
            next_reg_id: 1,
            artifacts: HashMap::new(),
            in_flight: HashMap::new(),
            registrations: HashMap::new(),
            logical_index: HashMap::new(),
        }
    }

    pub(crate) fn live_artifact_count(&self) -> usize {
        self.artifacts.len() + self.in_flight.len()
    }

    pub(crate) fn live_artifact_bytes(&self) -> usize {
        let cached: usize = self
            .artifacts
            .values()
            .map(|a| a.size_bytes)
            .fold(0usize, usize::saturating_add);
        let inflight: usize = self
            .in_flight
            .values()
            .map(|e| e.size_bytes)
            .fold(0usize, usize::saturating_add);
        cached.saturating_add(inflight)
    }

    pub(crate) fn registered_count(&self) -> usize {
        self.registrations.len()
    }

    /// 原子查询缓存或登记 singleflight / leader，并在预留预算前严格执行条数与字节双重上限。
    pub(crate) fn acquire_or_start_compile(
        &mut self,
        sha256: [u8; 32],
        size_bytes: usize,
        max_count: usize,
        max_bytes: usize,
    ) -> WasmResult<AcquireArtifactOutcome> {
        if let Some(artifact) = self.artifacts.get_mut(&sha256) {
            artifact.pending_claimers += 1;
            return Ok(AcquireArtifactOutcome::Hit);
        }

        if let Some(entry) = self.in_flight.get_mut(&sha256) {
            entry.pending_claimers += 1;
            return Ok(AcquireArtifactOutcome::WaitInFlight(entry.tx.subscribe()));
        }

        if self.live_artifact_count() >= max_count {
            return Err(WasmError::ComponentCacheFull { max: max_count });
        }
        let used_bytes = self.live_artifact_bytes();
        let projected_bytes = used_bytes.saturating_add(size_bytes);
        if projected_bytes > max_bytes {
            return Err(WasmError::ComponentCacheBytesExceeded {
                used_bytes,
                required_bytes: size_bytes,
                max_bytes,
            });
        }

        let (tx, _rx) = watch::channel(None);
        self.in_flight.insert(
            sha256,
            InFlightEntry {
                size_bytes,
                tx,
                pending_claimers: 1,
            },
        );
        Ok(AcquireArtifactOutcome::Leader)
    }

    /// 编译后台任务完成时单锁原子提交产物并广播 singleflight 结果。
    pub(crate) fn complete_in_flight(
        &mut self,
        sha256: [u8; 32],
        outcome: Result<Arc<KastronHandlerPre<InvocationState>>, InFlightError>,
    ) {
        let Some(entry) = self.in_flight.remove(&sha256) else {
            return;
        };
        match outcome {
            Ok(instance_pre) => {
                // 若所有等待者均已超时/取消离开，则直接丢弃编译产物，不占用缓存配额。
                if entry.pending_claimers > 0 {
                    self.artifacts.insert(
                        sha256,
                        CachedArtifact {
                            instance_pre,
                            size_bytes: entry.size_bytes,
                            ref_count: 0,
                            pending_claimers: entry.pending_claimers,
                        },
                    );
                }
                let _ = entry.tx.send_replace(Some(InFlightResult::Ready));
            }
            Err(err) => {
                let _ = entry.tx.send_replace(Some(InFlightResult::Failed(err)));
            }
        }
    }

    /// 释放未转化为正式注册的 claimer 预留（超时、取消或失败时由 RAII 守卫调用）。
    pub(crate) fn release_claimer(&mut self, sha256: [u8; 32]) {
        if let Some(entry) = self.in_flight.get_mut(&sha256) {
            entry.pending_claimers = entry.pending_claimers.saturating_sub(1);
            return;
        }
        if let Some(artifact) = self.artifacts.get_mut(&sha256) {
            artifact.pending_claimers = artifact.pending_claimers.saturating_sub(1);
            if artifact.ref_count == 0 && artifact.pending_claimers == 0 {
                self.artifacts.remove(&sha256);
            }
        }
    }

    /// 将已持有的 claimer 预留原子转化为正式代际注册。
    ///
    /// - `bind_logical == false`：代际隔离句柄模式（`compile_and_register_handle`），不触碰 `logical_index`；
    /// - `bind_logical == true`：传统按名覆盖模式（`compile_and_register`），替换旧逻辑绑定并回收其引用计数。
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn commit_registration(
        &mut self,
        plugin_id: String,
        sha256: [u8; 32],
        sha256_hex: String,
        wasm_size_bytes: usize,
        trust_level: TenantTrustLevel,
        capabilities: PluginCapabilities,
        host_io: Arc<dyn HostIoProvider>,
        bind_logical: bool,
    ) -> WasmResult<CompiledPluginHandle> {
        let instance_pre = {
            let Some(artifact) = self.artifacts.get_mut(&sha256) else {
                return Err(WasmError::EngineError {
                    reason: "compiled artifact missing during registration commit".to_string(),
                });
            };
            artifact.pending_claimers = artifact.pending_claimers.saturating_sub(1);
            artifact.ref_count += 1;
            Arc::clone(&artifact.instance_pre)
        };

        let reg_id = RegistrationId(self.next_reg_id);
        self.next_reg_id = self.next_reg_id.saturating_add(1);

        let handle = CompiledPluginHandle {
            registration_id: reg_id,
            plugin_id: plugin_id.clone(),
            sha256,
            sha256_hex,
            wasm_size_bytes,
            trust_level,
            capabilities: capabilities.clone(),
        };

        let registered = Arc::new(RegisteredPlugin {
            handle: handle.clone(),
            instance_pre,
            capabilities: Arc::new(capabilities),
            host_io,
            trust_level,
        });

        self.registrations.insert(reg_id, registered);

        if bind_logical {
            if let Some(previous_reg_id) = self.logical_index.insert(plugin_id, reg_id) {
                self.remove_registration_only(previous_reg_id);
            }
        }

        Ok(handle)
    }

    pub(crate) fn get_by_registration(
        &self,
        reg_id: RegistrationId,
    ) -> Option<Arc<RegisteredPlugin>> {
        self.registrations.get(&reg_id).cloned()
    }

    pub(crate) fn get_by_logical_id(&self, plugin_id: &str) -> Option<Arc<RegisteredPlugin>> {
        let reg_id = *self.logical_index.get(plugin_id)?;
        self.registrations.get(&reg_id).cloned()
    }

    pub(crate) fn has_logical_id(&self, plugin_id: &str) -> bool {
        self.logical_index.contains_key(plugin_id)
    }

    pub(crate) fn has_registration(&self, reg_id: RegistrationId) -> bool {
        self.registrations.contains_key(&reg_id)
    }

    pub(crate) fn list_handles(&self) -> Vec<CompiledPluginHandle> {
        self.registrations
            .values()
            .map(|r| r.handle.clone())
            .collect()
    }

    /// 按精确 `RegistrationId` 注销并释放对应产物引用计数，绝不误删其他代际或同 SHA 注册。
    pub(crate) fn unregister_by_id(&mut self, reg_id: RegistrationId) -> bool {
        let Some(removed) = self.remove_registration_only(reg_id) else {
            return false;
        };
        if self.logical_index.get(&removed.handle.plugin_id) == Some(&reg_id) {
            self.logical_index.remove(&removed.handle.plugin_id);
        }
        true
    }

    /// 仅注销逻辑名表中的当前绑定，不影响任何 `PluginRegistrationHandle` 持有的独立代际注册。
    pub(crate) fn unregister_logical(&mut self, plugin_id: &str) -> bool {
        let Some(reg_id) = self.logical_index.remove(plugin_id) else {
            return false;
        };
        self.remove_registration_only(reg_id).is_some()
    }

    fn remove_registration_only(
        &mut self,
        reg_id: RegistrationId,
    ) -> Option<Arc<RegisteredPlugin>> {
        let removed = self.registrations.remove(&reg_id)?;
        let sha = removed.handle.sha256;
        if let Some(artifact) = self.artifacts.get_mut(&sha) {
            artifact.ref_count = artifact.ref_count.saturating_sub(1);
            if artifact.ref_count == 0 && artifact.pending_claimers == 0 {
                self.artifacts.remove(&sha);
            }
        }
        Some(removed)
    }
}
