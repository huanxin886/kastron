//! 每部署代际独立的配额专用 `WasmRuntime` 与 `Arc<ActiveGeneration>` 在途租约。
//!
//! 设计要点（闭合 Critical #1 + High #4）：
//! 1. 每个代际依据 `EnforcedDeploymentPlan::limits.apply_to_runtime_limits(&base_runtime_config.limits)`
//!    构造独立的 `WasmRuntime`，确保全部六项资源配额真实进入 Wasm Store（覆盖探活、业务与恢复）；
//! 2. 业务调用在短读锁内仅克隆 `Arc<ActiveGeneration>` 租约，并发切流替换槽位绝不提前析构
//!    仍被在途请求持有的旧代运行时，彻底消除切流窗口 `502`；
//! 3. `Stop` 调用 `abort_immediately()` 立即触发代际取消令牌并关闭该代 `WasmRuntime`，
//!    毫秒级中断正在执行的在途请求；
//! 4. 最后一个 `Arc<ActiveGeneration>` 释放时在 `Drop` 中调用 `runtime.shutdown()` 回收 Epoch 线程。

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use kastron_plugin_wasm::{
    AllocationStrategy, CancellationSignal, CancellationToken, DnsResolver, HostIoProvider,
    PluginRegistrationHandle, TenantTrustLevel, WasmInvokeInput, WasmInvokeOutput, WasmRuntime,
    WasmRuntimeConfig,
};
use tokio::time::Instant;

use crate::agent::probe::run_activation_probe;
use crate::agent::provider::BoundaryEnforcingHostIoProvider;
use crate::agent::types::ActiveSlotInfo;
use crate::ceiling::{EffectiveLimits, EnforcedDeploymentPlan};
use crate::error::{DeployError, DeployResult};
use crate::trust::DeploymentScope;

/// 单个活跃部署代际的不可变执行租约。
pub(crate) struct ActiveGeneration {
    runtime: WasmRuntime,
    handle: PluginRegistrationHandle,
    cancel_token: CancellationToken,
    artifact_id: String,
    artifact_version: String,
    artifact_sha256: String,
    manifest_sha256: String,
    deploy_seq: u64,
    activated_at_unix_secs: u64,
    limits: EffectiveLimits,
}

impl ActiveGeneration {
    /// 为目标部署计划构造独立配额 `WasmRuntime`、在线编译原始字节并执行无凭据探活。
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn build_and_probe(
        base_runtime_config: &WasmRuntimeConfig,
        dns_resolver: &Arc<dyn DnsResolver>,
        host_io: &Arc<dyn HostIoProvider>,
        plan: &EnforcedDeploymentPlan,
        raw_wasm: Bytes,
        deploy_seq: u64,
        activated_at_unix_secs: u64,
        probe_path: &str,
        probe_expected_status: u16,
        probe_timeout: Duration,
        cancel: Option<CancellationSignal>,
    ) -> DeployResult<Self> {
        let runtime_cfg = build_generation_runtime_config(base_runtime_config, &plan.limits)?;
        let runtime = WasmRuntime::with_dns_resolver(runtime_cfg, Arc::clone(dns_resolver))
            .map_err(|err| DeployError::Runtime(format!("init generation runtime: {err}")))?;

        let wrapped_host_io: Arc<dyn HostIoProvider> = Arc::new(
            BoundaryEnforcingHostIoProvider::new(Arc::clone(host_io), &plan.capabilities),
        );

        let compile_fut = runtime.compile_and_register_handle(
            &plan.scope.module_id,
            raw_wasm,
            TenantTrustLevel::TrustedInProcess,
            plan.capabilities.clone(),
            wrapped_host_io,
        );
        let handle = match cancel.clone() {
            Some(mut sig) => {
                tokio::select! {
                    biased;
                    () = sig.cancelled() => {
                        runtime.shutdown();
                        return Err(DeployError::Runtime("deployment cancelled during compile".to_string()));
                    }
                    res = compile_fut => res.map_err(|err| DeployError::Runtime(err.to_string()))?,
                }
            }
            None => compile_fut
                .await
                .map_err(|err| DeployError::Runtime(err.to_string()))?,
        };

        let effective_probe_timeout = probe_timeout.min(plan.limits.invocation_timeout());
        if let Err(err) = run_activation_probe(
            &runtime,
            handle.id(),
            probe_path,
            probe_expected_status,
            effective_probe_timeout,
            cancel,
        )
        .await
        {
            drop(handle);
            runtime.shutdown();
            return Err(err);
        }

        Ok(Self {
            runtime,
            handle,
            cancel_token: CancellationToken::new(),
            artifact_id: plan.artifact_id.clone(),
            artifact_version: plan.artifact_version.clone(),
            artifact_sha256: plan.artifact_sha256.clone(),
            manifest_sha256: plan.manifest_sha256.clone(),
            deploy_seq,
            activated_at_unix_secs,
            limits: plan.limits,
        })
    }

    pub(crate) fn info(&self, scope: &DeploymentScope) -> ActiveSlotInfo {
        ActiveSlotInfo {
            scope: scope.clone(),
            registration_id: self.handle.id(),
            artifact_id: self.artifact_id.clone(),
            artifact_version: self.artifact_version.clone(),
            artifact_sha256: self.artifact_sha256.clone(),
            manifest_sha256: self.manifest_sha256.clone(),
            deploy_seq: self.deploy_seq,
            activated_at_unix_secs: self.activated_at_unix_secs,
            limits: self.limits,
        }
    }

    pub(crate) fn artifact_sha256(&self) -> &str {
        &self.artifact_sha256
    }

    pub(crate) fn manifest_sha256(&self) -> &str {
        &self.manifest_sha256
    }

    /// `Stop` 触发：立即取消本代所有在途请求并关闭本代运行时。
    pub(crate) fn abort_immediately(&self) {
        self.cancel_token.cancel();
        self.runtime.shutdown();
    }

    /// 使用本代独立配额运行时执行一次业务调用，联动代际 `Stop` 取消信号与外层调用取消信号。
    pub(crate) async fn invoke(
        &self,
        mut input: WasmInvokeInput,
        external_deadline: Option<Instant>,
    ) -> DeployResult<WasmInvokeOutput> {
        let timeout = clamp_invocation_timeout(input.timeout, self.limits.invocation_timeout());
        let local_deadline = Instant::now() + timeout;
        let deadline = match external_deadline {
            Some(ext) if ext < local_deadline => ext,
            _ => local_deadline,
        };
        input.timeout = Some(timeout);

        let caller_cancel = input.cancel.take();
        let combined_token = CancellationToken::new();
        input.cancel = Some(combined_token.signal());

        let mut gen_sig = self.cancel_token.signal();
        let invoke_fut =
            self.runtime
                .invoke_by_registration_with_deadline(self.handle.id(), input, deadline);
        tokio::pin!(invoke_fut);

        match caller_cancel {
            Some(mut ext_sig) => {
                tokio::select! {
                    biased;
                    () = gen_sig.cancelled() => {
                        combined_token.cancel();
                        Err(DeployError::Runtime("module generation stopped".to_string()))
                    }
                    () = ext_sig.cancelled() => {
                        combined_token.cancel();
                        Err(DeployError::Runtime("invocation cancelled by caller".to_string()))
                    }
                    res = &mut invoke_fut => res.map_err(|err| DeployError::Runtime(err.to_string())),
                }
            }
            None => {
                tokio::select! {
                    biased;
                    () = gen_sig.cancelled() => {
                        combined_token.cancel();
                        Err(DeployError::Runtime("module generation stopped".to_string()))
                    }
                    res = &mut invoke_fut => res.map_err(|err| DeployError::Runtime(err.to_string())),
                }
            }
        }
    }
}

impl Drop for ActiveGeneration {
    fn drop(&mut self) {
        // 最后一个租约释放时立即关闭本代运行时以回收 Epoch 线程。
        self.cancel_token.cancel();
        self.runtime.shutdown();
    }
}

fn build_generation_runtime_config(
    base: &WasmRuntimeConfig,
    limits: &EffectiveLimits,
) -> DeployResult<WasmRuntimeConfig> {
    let applied_limits = limits.apply_to_runtime_limits(&base.limits)?;
    let mut cfg = base.clone();
    cfg.limits = applied_limits;
    // 单代际运行时仅服务单一组件，收紧缓存条数上限避免冗余配额声明。
    cfg.limits.max_cached_components = cfg.limits.max_cached_components.clamp(1, 2);
    if let AllocationStrategy::Pooling(ref mut pooling) = cfg.allocation_strategy {
        pooling.max_memory_size = pooling.max_memory_size.max(cfg.limits.max_memory_bytes);
    }
    cfg.validate().map_err(|err| {
        DeployError::CapabilityCeilingExceeded(format!(
            "effective deployment limits cannot be enforced by wasm runtime: {err}"
        ))
    })?;
    Ok(cfg)
}

fn clamp_invocation_timeout(requested: Option<Duration>, limit: Duration) -> Duration {
    match requested {
        Some(custom) if !custom.is_zero() => custom.min(limit),
        _ => limit,
    }
}

pub(crate) fn validate_action_input_and_target(
    action: &crate::trust::DeployAction,
    scope_state: &crate::journal::ScopeJournalState,
    target_art: &str,
    target_man: &str,
    has_manifest: bool,
    has_wasm_bytes: bool,
) -> DeployResult<()> {
    use crate::journal::ModuleRuntimeState;
    use crate::trust::{DeployAction, constant_time_eq_hex32_pair};

    match action {
        DeployAction::Start { .. } => {
            if has_wasm_bytes || has_manifest {
                return Err(DeployError::InvalidEnvelope(
                    "Start action must not carry wasm_bytes or manifest; it starts the stopped version from local store".to_string(),
                ));
            }
            match &scope_state.module_state {
                ModuleRuntimeState::Stopped {
                    last_artifact_sha256: Some(last_art),
                    last_manifest_sha256: Some(last_man),
                    ..
                } => {
                    let art_ok = constant_time_eq_hex32_pair(last_art, target_art)
                        .map_err(|r| DeployError::InvalidEnvelope(r.to_string()))?;
                    let man_ok = constant_time_eq_hex32_pair(last_man, target_man)
                        .map_err(|r| DeployError::InvalidEnvelope(r.to_string()))?;
                    if !art_ok || !man_ok {
                        return Err(DeployError::InvalidEnvelope(
                            "Start target does not match persisted stopped artifact/manifest"
                                .to_string(),
                        ));
                    }
                    Ok(())
                }
                _ => Err(DeployError::InvalidEnvelope(
                    "Start action requires scope to be in Stopped state with a prior version"
                        .to_string(),
                )),
            }
        }
        DeployAction::Rollback { .. } => {
            if has_wasm_bytes || has_manifest {
                return Err(DeployError::InvalidEnvelope(
                    "Rollback action must not carry wasm_bytes or manifest; target must come from persisted history".to_string(),
                ));
            }
            if !scope_state.contains_rollback_target(target_art, target_man) {
                return Err(DeployError::ArtifactNotFound(
                    "rollback target (artifact_sha256, manifest_sha256) not found in scope history"
                        .to_string(),
                ));
            }
            Ok(())
        }
        DeployAction::Activate { .. } => {
            if has_wasm_bytes && !has_manifest {
                return Err(DeployError::InvalidEnvelope(
                    "Activate with wasm_bytes requires signed manifest".to_string(),
                ));
            }
            Ok(())
        }
        DeployAction::Stop {} => Ok(()),
    }
}

pub(crate) fn ensure_limits_not_widened(
    approved: &EffectiveLimits,
    candidate: &EffectiveLimits,
) -> DeployResult<()> {
    for (name, cand, prev) in [
        (
            "max_memory_bytes",
            candidate.max_memory_bytes as u64,
            approved.max_memory_bytes as u64,
        ),
        (
            "max_invocation_timeout_ms",
            candidate.max_invocation_timeout_ms,
            approved.max_invocation_timeout_ms,
        ),
        (
            "max_host_io_calls",
            candidate.max_host_io_calls as u64,
            approved.max_host_io_calls as u64,
        ),
        (
            "max_host_alloc_bytes",
            candidate.max_host_alloc_bytes as u64,
            approved.max_host_alloc_bytes as u64,
        ),
        (
            "max_log_entries",
            candidate.max_log_entries as u64,
            approved.max_log_entries as u64,
        ),
        (
            "max_log_bytes",
            candidate.max_log_bytes as u64,
            approved.max_log_bytes as u64,
        ),
    ] {
        if cand > prev {
            return Err(DeployError::CapabilityCeilingExceeded(format!(
                "recovery {name} ({cand}) widens approved limit ({prev})"
            )));
        }
    }
    Ok(())
}
