use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;
use sha2::{Digest, Sha256};
use tokio::sync::watch;
use tokio::time::Instant;

use crate::config::{PluginCapabilities, TenantTrustLevel, validate_plugin_id};
use crate::error::{WasmError, WasmResult};
use crate::host::provider::HostIoProvider;
use crate::runtime::engine::WasmRuntime;
use crate::runtime::guards::{
    AbortBeforeStartGuard, ActiveCompileGuard, ClaimerGuard, CompileQueueGuard,
    LeaderInFlightCleanup, compile_and_prelink_component, encode_hex,
};
use crate::runtime::registry::{AcquireArtifactOutcome, InFlightError, InFlightResult};
use crate::runtime::types::CompiledPluginHandle;

impl WasmRuntime {
    pub(crate) async fn compile_and_register_inner(
        &self,
        plugin_id: String,
        wasm_bytes: Bytes,
        trust_level: TenantTrustLevel,
        capabilities: PluginCapabilities,
        host_io: Arc<dyn HostIoProvider>,
        bind_logical: bool,
    ) -> WasmResult<CompiledPluginHandle> {
        if self.inner.shutdown_flag.load(Ordering::Acquire) {
            return Err(WasmError::RuntimeShutdown);
        }

        validate_plugin_id(&plugin_id)?;
        capabilities.validate()?;

        // 硬安全红线：不受信任多租户代码严禁进入进程内编译器与执行器，必须走独立 OS 隔离进程。
        if trust_level == TenantTrustLevel::UntrustedMultiTenant {
            return Err(WasmError::RequiresOsProcessIsolation { plugin_id });
        }

        let max_bytes = self.inner.config.limits.max_component_bytes;
        if wasm_bytes.is_empty() {
            return Err(WasmError::CompileFailed {
                reason: "wasm component bytes must not be empty".to_string(),
            });
        }
        if wasm_bytes.len() > max_bytes {
            return Err(WasmError::ComponentTooLarge {
                size: wasm_bytes.len(),
                max: max_bytes,
            });
        }

        let sha256: [u8; 32] = Sha256::digest(&wasm_bytes).into();
        let sha256_hex = encode_hex(&sha256);
        let wasm_len = wasm_bytes.len();
        let compile_timeout = self.inner.config.limits.compile_timeout;
        let deadline = Instant::now() + compile_timeout;

        let mut pending_bytes = Some(wasm_bytes);
        let mut claim_guard = loop {
            if self.inner.shutdown_flag.load(Ordering::Acquire) {
                return Err(WasmError::RuntimeShutdown);
            }
            if Instant::now() >= deadline {
                return Err(WasmError::CompileTimeout {
                    timeout: compile_timeout,
                });
            }

            let outcome = {
                let mut reg = self
                    .inner
                    .registry
                    .lock()
                    .map_err(|_| WasmError::EngineError {
                        reason: "compile registry lock poisoned".to_string(),
                    })?;
                reg.acquire_or_start_compile(
                    sha256,
                    wasm_len,
                    self.inner.config.limits.max_cached_components,
                    self.inner.config.limits.max_cached_component_bytes,
                )?
            };

            let claim_guard = ClaimerGuard::new(Arc::clone(&self.inner), sha256);

            match outcome {
                AcquireArtifactOutcome::Hit => {
                    // 缓存命中时立即释放调用方持有的原始字节，消除无谓内存滞留。
                    drop(pending_bytes.take());
                    break claim_guard;
                }
                AcquireArtifactOutcome::WaitInFlight(rx) => {
                    // 跟随者等待期间将自身仍保留的 `wasm_bytes` 计入编译等待队列名额与字节预算。
                    let follower_queue_guard =
                        CompileQueueGuard::try_enter(Arc::clone(&self.inner), wasm_len)?;
                    match self
                        .wait_for_singleflight(rx, deadline, compile_timeout)
                        .await
                    {
                        Ok(()) => {
                            drop(follower_queue_guard);
                            drop(pending_bytes.take());
                            break claim_guard;
                        }
                        Err(WasmError::Cancelled)
                            if !self.inner.shutdown_flag.load(Ordering::Acquire)
                                && Instant::now() < deadline =>
                        {
                            // 原 Leader 在启动前取消时，释放旧守卫并重试以允许活跃跟随者晋升为新 Leader。
                            drop(follower_queue_guard);
                            drop(claim_guard);
                            continue;
                        }
                        Err(err) => return Err(err),
                    }
                }
                AcquireArtifactOutcome::Leader => {
                    let bytes = pending_bytes.take().ok_or_else(|| WasmError::EngineError {
                        reason: "wasm bytes missing when promoting compile leader".to_string(),
                    })?;
                    self.run_leader_compile(sha256, bytes, deadline, compile_timeout)
                        .await?;
                    break claim_guard;
                }
            }
        };

        if self.inner.shutdown_flag.load(Ordering::Acquire) {
            return Err(WasmError::RuntimeShutdown);
        }

        let handle = {
            let mut reg = self
                .inner
                .registry
                .lock()
                .map_err(|_| WasmError::EngineError {
                    reason: "compile registry lock poisoned".to_string(),
                })?;
            let committed = reg.commit_registration(
                plugin_id,
                sha256,
                sha256_hex,
                wasm_len,
                trust_level,
                capabilities,
                host_io,
                bind_logical,
            )?;
            claim_guard.disarm();
            committed
        };

        Ok(handle)
    }

    async fn wait_for_singleflight(
        &self,
        mut rx: watch::Receiver<Option<InFlightResult>>,
        deadline: Instant,
        compile_timeout: Duration,
    ) -> WasmResult<()> {
        let mut shutdown_sig = self.inner.shutdown_token.signal();
        loop {
            if let Some(res) = rx.borrow().clone() {
                return match res {
                    InFlightResult::Ready => Ok(()),
                    InFlightResult::Failed(err) => Err(err.into_wasm_error()),
                };
            }
            tokio::select! {
                biased;
                () = shutdown_sig.cancelled() => return Err(WasmError::RuntimeShutdown),
                () = tokio::time::sleep_until(deadline) => {
                    return Err(WasmError::CompileTimeout { timeout: compile_timeout });
                }
                changed = rx.changed() => {
                    if changed.is_err() {
                        return Err(WasmError::EngineError {
                            reason: "in-flight compile channel closed unexpectedly".to_string(),
                        });
                    }
                }
            }
        }
    }

    async fn run_leader_compile(
        &self,
        sha256: [u8; 32],
        wasm_bytes: Bytes,
        deadline: Instant,
        compile_timeout: Duration,
    ) -> WasmResult<()> {
        let mut leader_cleanup = LeaderInFlightCleanup::new(Arc::clone(&self.inner), sha256);
        let mut shutdown_sig = self.inner.shutdown_token.signal();

        let compile_permit = match Arc::clone(&self.inner.compile_semaphore).try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                let _queue_guard =
                    CompileQueueGuard::try_enter(Arc::clone(&self.inner), wasm_bytes.len())?;
                tokio::select! {
                    biased;
                    () = shutdown_sig.cancelled() => {
                        leader_cleanup.fail_now(InFlightError::Shutdown);
                        return Err(WasmError::RuntimeShutdown);
                    }
                    () = tokio::time::sleep_until(deadline) => {
                        leader_cleanup.fail_now(InFlightError::Cancelled);
                        return Err(WasmError::CompileTimeout { timeout: compile_timeout });
                    }
                    permit = Arc::clone(&self.inner.compile_semaphore).acquire_owned() => {
                        permit.map_err(|_| {
                            leader_cleanup.fail_now(InFlightError::Shutdown);
                            WasmError::RuntimeShutdown
                        })?
                    }
                }
            }
        };

        if self.inner.shutdown_flag.load(Ordering::Acquire) {
            leader_cleanup.fail_now(InFlightError::Shutdown);
            return Err(WasmError::RuntimeShutdown);
        }
        if Instant::now() >= deadline {
            leader_cleanup.fail_now(InFlightError::Cancelled);
            return Err(WasmError::CompileTimeout {
                timeout: compile_timeout,
            });
        }

        // 将 `ActiveCompileGuard`（内含 `OwnedSemaphorePermit`）与 `leader_cleanup` 一并移入阻塞线程：
        // 即使外层等待方超时或 Drop，许可与 `active_compiles` 也绝不提前归还，直到 Cranelift 实际退出。
        let active_guard = ActiveCompileGuard::enter(Arc::clone(&self.inner), compile_permit);
        let cancelled_before_start = Arc::new(AtomicBool::new(false));
        let cancel_check = Arc::clone(&cancelled_before_start);
        let inner_bg = Arc::clone(&self.inner);
        let observer = self
            .inner
            .compile_observer
            .lock()
            .ok()
            .and_then(|g| g.clone());

        leader_cleanup.disarm();
        let bg_cleanup = LeaderInFlightCleanup::new(Arc::clone(&self.inner), sha256);

        let mut join_handle = tokio::task::spawn_blocking(move || -> WasmResult<()> {
            let _active_guard = active_guard;
            let mut bg_cleanup = bg_cleanup;
            if cancel_check.load(Ordering::Acquire)
                || inner_bg.shutdown_flag.load(Ordering::Acquire)
            {
                let err = if inner_bg.shutdown_flag.load(Ordering::Acquire) {
                    WasmError::RuntimeShutdown
                } else {
                    WasmError::Cancelled
                };
                bg_cleanup.fail_now(InFlightError::from_wasm_error(&err));
                return Err(err);
            }

            if let Some(obs) = observer {
                obs(&sha256);
            }

            let compile_res =
                compile_and_prelink_component(&inner_bg.engine, &inner_bg.linker, &wasm_bytes);
            match compile_res {
                Ok(handler_pre) => {
                    if let Ok(mut reg) = inner_bg.registry.lock() {
                        reg.complete_in_flight(sha256, Ok(handler_pre));
                    }
                    bg_cleanup.disarm();
                    Ok(())
                }
                Err(err) => {
                    bg_cleanup.fail_now(InFlightError::from_wasm_error(&err));
                    Err(err)
                }
            }
        });

        let mut abort_guard = AbortBeforeStartGuard {
            cancelled_before_start,
            abort_handle: Some(join_handle.abort_handle()),
        };

        tokio::select! {
            biased;
            () = shutdown_sig.cancelled() => {
                abort_guard.trigger_abort();
                Err(WasmError::RuntimeShutdown)
            }
            () = tokio::time::sleep_until(deadline) => {
                abort_guard.trigger_abort();
                Err(WasmError::CompileTimeout { timeout: compile_timeout })
            }
            joined = &mut join_handle => {
                abort_guard.disarm();
                match joined {
                    Ok(inner_res) => inner_res,
                    Err(join_err) => Err(WasmError::EngineError {
                        reason: format!("compile blocking task failed: {join_err}"),
                    }),
                }
            }
        }
    }
}
