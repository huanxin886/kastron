use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;
use wasmtime::component::Linker;
use wasmtime::{AsContextMut, Config, Engine, InstanceAllocationStrategy, Store};

use crate::config::{AllocationStrategy, PluginCapabilities, TenantTrustLevel, WasmRuntimeConfig};
use crate::error::{WasmError, WasmResult};
use crate::host::cancellation::{CancellationToken, CombinedCancellation};
use crate::host::headers::{
    sanitize_inbound_headers, sanitize_outbound_headers, validate_response_status,
};
use crate::host::network::{DnsResolver, SystemDnsResolver};
use crate::host::provider::HostIoProvider;
use crate::host::state::{InvocationState, WitHeaderReadError, read_checked_wit_headers};
use crate::limits::ResourceLimitViolation;
use crate::runtime::bindings::{
    LowerHeader, LowerPluginRequest, RawPluginError, RawPluginResponse, add_kastron_host_to_linker,
};
use crate::runtime::epoch::EpochTicker;
use crate::runtime::guards::{
    ActiveInvocationGuard, CompileObserver, PluginRegistrationHandle, QueueSlotGuard,
    WasmRuntimeInner, build_pooling_config, classify_store_resource_limit_error,
    is_pool_exhausted_error,
};
use crate::runtime::registry::{CompileRegistry, RegisteredPlugin};
use crate::runtime::types::{
    CompiledPluginHandle, RegistrationId, WasmInvokeInput, WasmInvokeOutput, WasmRuntimeStats,
};

const MAX_PLUGIN_ERROR_CODE_BYTES: usize = 128;
const MAX_PLUGIN_ERROR_MESSAGE_BYTES: usize = 1024;

/// 无状态 WASM Component 隔离运行时。
///
/// 核心安全不变量：
/// 1. 仅接受原始 WASM Component 字节在线编译，严禁调用 `Component::deserialize*`；
/// 2. 进程内运行时在编译与执行双入口强制拒绝 `TenantTrustLevel::UntrustedMultiTenant`；
/// 3. 单锁 `CompileRegistry` 统一管理存活编译产物的条数/字节预算、同 SHA singleflight 与唯一 `RegistrationId` 代际注册；
/// 4. Guest -> Host 全部 WIT 入参与 `handle` 返回值均基于 `WasmStr`/`WasmList` 零堆分配预检，彻底封死指针别名 OOM 放大；
/// 5. 停机期间保持 Epoch 线程持续运行直至最后一个活跃 `Store` 退出，避免纯 CPU 自旋 Guest 卡死。
#[derive(Clone)]
pub struct WasmRuntime {
    pub(crate) inner: Arc<WasmRuntimeInner>,
}

impl std::fmt::Debug for WasmRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WasmRuntime")
            .field("stats", &self.stats())
            .finish()
    }
}

impl WasmRuntime {
    /// 使用默认系统异步 DNS 解析器创建无状态 WASM 运行时与后台 Epoch 驱动线程。
    pub fn new(config: WasmRuntimeConfig) -> WasmResult<Self> {
        Self::with_dns_resolver(config, Arc::new(SystemDnsResolver))
    }

    /// 使用自定义异步 [`DnsResolver`] 创建无状态 WASM 运行时。
    pub fn with_dns_resolver(
        config: WasmRuntimeConfig,
        dns_resolver: Arc<dyn DnsResolver>,
    ) -> WasmResult<Self> {
        config.validate()?;

        let mut engine_cfg = Config::new();
        engine_cfg.async_support(true);
        engine_cfg.wasm_component_model(true);
        engine_cfg.epoch_interruption(true);
        if let AllocationStrategy::Pooling(ref pooling) = config.allocation_strategy {
            let pool_cfg = build_pooling_config(pooling);
            engine_cfg.allocation_strategy(InstanceAllocationStrategy::Pooling(pool_cfg));
        }

        let engine = Engine::new(&engine_cfg).map_err(|err| WasmError::EngineError {
            reason: format!("failed to initialize wasmtime engine: {err}"),
        })?;

        let mut linker: Linker<InvocationState> = Linker::new(&engine);
        add_kastron_host_to_linker(&mut linker).map_err(|err| WasmError::LinkFailed {
            reason: format!("failed to register host WIT interface: {err}"),
        })?;

        let epoch_ticker = EpochTicker::spawn(engine.clone(), config.limits.epoch_tick_interval)?;

        let inner = WasmRuntimeInner {
            compile_semaphore: Arc::new(Semaphore::new(config.limits.max_concurrent_compiles)),
            invocation_semaphore: Arc::new(Semaphore::new(
                config.limits.max_concurrent_invocations,
            )),
            config,
            engine,
            linker: Arc::new(linker),
            dns_resolver,
            epoch_ticker: Mutex::new(Some(epoch_ticker)),
            registry: Mutex::new(CompileRegistry::new()),
            compile_observer: Mutex::new(None),
            shutdown_flag: AtomicBool::new(false),
            shutdown_token: CancellationToken::new(),
            drain_notify: Notify::new(),
            active_compiles: AtomicUsize::new(0),
            queued_compiles: AtomicUsize::new(0),
            queued_compile_bytes: AtomicUsize::new(0),
            active_invocations: AtomicUsize::new(0),
            queued_invocations: AtomicUsize::new(0),
            total_invocations: AtomicU64::new(0),
            total_timeouts: AtomicU64::new(0),
            total_traps: AtomicU64::new(0),
            total_overloaded: AtomicU64::new(0),
        };

        Ok(Self {
            inner: Arc::new(inner),
        })
    }

    /// 内部测试观测钩子：当阻塞编译线程实际进入编译时同步回调（生产默认 `None`）。
    #[doc(hidden)]
    pub fn set_compile_observer(&self, observer: Option<CompileObserver>) {
        if let Ok(mut guard) = self.inner.compile_observer.lock() {
            *guard = observer;
        }
    }

    pub fn config(&self) -> &WasmRuntimeConfig {
        &self.inner.config
    }

    /// 校验、在线编译并注册至传统逻辑名索引（覆盖同逻辑名旧绑定，绝不干扰句柄式代际注册）。
    pub async fn compile_and_register(
        &self,
        plugin_id: impl Into<String>,
        wasm_bytes: impl Into<Bytes>,
        trust_level: TenantTrustLevel,
        capabilities: PluginCapabilities,
        host_io: Arc<dyn HostIoProvider>,
    ) -> WasmResult<CompiledPluginHandle> {
        self.compile_and_register_inner(
            plugin_id.into(),
            wasm_bytes.into(),
            trust_level,
            capabilities,
            host_io,
            true,
        )
        .await
    }

    /// 校验、在线编译并返回代际隔离的 RAII [`PluginRegistrationHandle`]。
    ///
    /// 该注册仅通过不可变 [`RegistrationId`] 绑定，不会覆盖共享运行时中的在线旧代逻辑名绑定；
    /// 句柄被显式 `unregister` 或 `Drop`（含初始化中途取消/失败）时精准回收自身 `RegistrationId`。
    pub async fn compile_and_register_handle(
        &self,
        plugin_id: impl Into<String>,
        wasm_bytes: impl Into<Bytes>,
        trust_level: TenantTrustLevel,
        capabilities: PluginCapabilities,
        host_io: Arc<dyn HostIoProvider>,
    ) -> WasmResult<PluginRegistrationHandle> {
        let handle = self
            .compile_and_register_inner(
                plugin_id.into(),
                wasm_bytes.into(),
                trust_level,
                capabilities,
                host_io,
                false,
            )
            .await?;
        Ok(PluginRegistrationHandle {
            inner: Arc::clone(&self.inner),
            handle,
            active: AtomicBool::new(true),
        })
    }

    /// 注销传统逻辑名索引中的当前绑定（绝不误删句柄式代际注册）。
    pub fn unregister(&self, plugin_id: &str) -> bool {
        self.inner
            .registry
            .lock()
            .map(|mut reg| reg.unregister_logical(plugin_id))
            .unwrap_or(false)
    }

    /// 按精确 `RegistrationId` 注销指定代际注册。
    pub fn unregister_by_id(&self, reg_id: RegistrationId) -> bool {
        self.inner
            .registry
            .lock()
            .map(|mut reg| reg.unregister_by_id(reg_id))
            .unwrap_or(false)
    }

    pub fn has_plugin(&self, plugin_id: &str) -> bool {
        self.inner
            .registry
            .lock()
            .map(|reg| reg.has_logical_id(plugin_id))
            .unwrap_or(false)
    }

    pub fn has_registration(&self, reg_id: RegistrationId) -> bool {
        self.inner
            .registry
            .lock()
            .map(|reg| reg.has_registration(reg_id))
            .unwrap_or(false)
    }

    pub fn list_plugins(&self) -> Vec<CompiledPluginHandle> {
        self.inner
            .registry
            .lock()
            .map(|reg| reg.list_handles())
            .unwrap_or_default()
    }

    /// 按逻辑插件名执行单次无状态调用。
    pub async fn invoke(
        &self,
        plugin_id: &str,
        input: WasmInvokeInput,
    ) -> WasmResult<WasmInvokeOutput> {
        self.invoke_logical_inner(plugin_id, input, None).await
    }

    /// 按逻辑插件名执行调用，并与外层调用方共享单一单调时钟 `deadline`。
    pub async fn invoke_with_deadline(
        &self,
        plugin_id: &str,
        input: WasmInvokeInput,
        deadline: Instant,
    ) -> WasmResult<WasmInvokeOutput> {
        self.invoke_logical_inner(plugin_id, input, Some(deadline))
            .await
    }

    /// 按不可变代际 [`RegistrationId`] 执行无状态调用。
    pub async fn invoke_by_registration(
        &self,
        reg_id: RegistrationId,
        input: WasmInvokeInput,
    ) -> WasmResult<WasmInvokeOutput> {
        self.invoke_registration_inner(reg_id, input, None).await
    }

    /// 按不可变代际 [`RegistrationId`] 执行调用，并与外层调用方共享单一单调时钟 `deadline`。
    pub async fn invoke_by_registration_with_deadline(
        &self,
        reg_id: RegistrationId,
        input: WasmInvokeInput,
        deadline: Instant,
    ) -> WasmResult<WasmInvokeOutput> {
        self.invoke_registration_inner(reg_id, input, Some(deadline))
            .await
    }

    /// 触发非阻塞停机：立即拒绝新请求与新编译并广播取消，但保持 Epoch 驱动线程运行直至所有活跃 `Store` 退出。
    pub fn shutdown(&self) {
        self.inner.shutdown_flag.store(true, Ordering::SeqCst);
        self.inner.shutdown_token.cancel();
        self.inner.signal_epoch_stop_if_drained();
    }

    /// 触发停机并等待活跃调用与在途编译排空（受 `timeout` 限制），随后回收 Epoch 线程句柄。
    pub async fn shutdown_and_drain(&self, timeout: Duration) -> bool {
        self.shutdown();
        let deadline = Instant::now() + timeout;
        let drained = loop {
            let notified = self.inner.drain_notify.notified();
            if self.inner.active_invocations.load(Ordering::SeqCst) == 0
                && self.inner.active_compiles.load(Ordering::SeqCst) == 0
            {
                break true;
            }
            if Instant::now() >= deadline {
                break false;
            }
            tokio::select! {
                biased;
                () = tokio::time::sleep_until(deadline) => break false,
                () = notified => {}
            }
        };
        if drained {
            if let Ok(mut guard) = self.inner.epoch_ticker.lock() {
                if let Some(mut ticker) = guard.take() {
                    ticker.stop_and_join();
                }
            }
        }
        drained
    }

    pub fn stats(&self) -> WasmRuntimeStats {
        let (cached_components, cached_component_bytes, registered_plugins) = self
            .inner
            .registry
            .lock()
            .map(|reg| {
                (
                    reg.live_artifact_count(),
                    reg.live_artifact_bytes(),
                    reg.registered_count(),
                )
            })
            .unwrap_or((0, 0, 0));
        WasmRuntimeStats {
            cached_components,
            cached_component_bytes,
            registered_plugins,
            active_compiles: self.inner.active_compiles.load(Ordering::Acquire),
            queued_compiles: self.inner.queued_compiles.load(Ordering::Acquire),
            queued_compile_bytes: self.inner.queued_compile_bytes.load(Ordering::Acquire),
            active_invocations: self.inner.active_invocations.load(Ordering::Acquire),
            queued_invocations: self.inner.queued_invocations.load(Ordering::Acquire),
            total_invocations: self.inner.total_invocations.load(Ordering::Relaxed),
            total_timeouts: self.inner.total_timeouts.load(Ordering::Relaxed),
            total_traps: self.inner.total_traps.load(Ordering::Relaxed),
            total_overloaded: self.inner.total_overloaded.load(Ordering::Relaxed),
            is_shutdown: self.inner.shutdown_flag.load(Ordering::Acquire),
        }
    }

    async fn invoke_logical_inner(
        &self,
        plugin_id: &str,
        input: WasmInvokeInput,
        external_deadline: Option<Instant>,
    ) -> WasmResult<WasmInvokeOutput> {
        if self.inner.shutdown_flag.load(Ordering::Acquire) {
            return Err(WasmError::RuntimeShutdown);
        }
        let plugin = {
            let reg = self
                .inner
                .registry
                .lock()
                .map_err(|_| WasmError::EngineError {
                    reason: "compile registry lock poisoned".to_string(),
                })?;
            reg.get_by_logical_id(plugin_id)
                .ok_or_else(|| WasmError::PluginNotFound {
                    plugin_id: plugin_id.to_string(),
                })?
        };
        self.invoke_plugin(plugin, input, external_deadline).await
    }

    async fn invoke_registration_inner(
        &self,
        reg_id: RegistrationId,
        input: WasmInvokeInput,
        external_deadline: Option<Instant>,
    ) -> WasmResult<WasmInvokeOutput> {
        if self.inner.shutdown_flag.load(Ordering::Acquire) {
            return Err(WasmError::RuntimeShutdown);
        }
        let plugin = {
            let reg = self
                .inner
                .registry
                .lock()
                .map_err(|_| WasmError::EngineError {
                    reason: "compile registry lock poisoned".to_string(),
                })?;
            reg.get_by_registration(reg_id)
                .ok_or_else(|| WasmError::PluginNotFound {
                    plugin_id: reg_id.to_string(),
                })?
        };
        self.invoke_plugin(plugin, input, external_deadline).await
    }

    async fn invoke_plugin(
        &self,
        plugin: Arc<RegisteredPlugin>,
        input: WasmInvokeInput,
        external_deadline: Option<Instant>,
    ) -> WasmResult<WasmInvokeOutput> {
        if self.inner.shutdown_flag.load(Ordering::Acquire) {
            return Err(WasmError::RuntimeShutdown);
        }
        // 执行入口显式双保险复核：严禁不受信任多租户注册在宿主进程内运行。
        if plugin.trust_level == TenantTrustLevel::UntrustedMultiTenant {
            return Err(WasmError::RequiresOsProcessIsolation {
                plugin_id: plugin.handle.plugin_id.clone(),
            });
        }

        let started_at = Instant::now();
        let limits = &self.inner.config.limits;
        if input.body.len() > limits.max_request_body_bytes {
            return Err(WasmError::RequestLimitExceeded {
                kind: "body",
                size: input.body.len(),
                max: limits.max_request_body_bytes,
            });
        }
        let sanitized_req_headers =
            sanitize_inbound_headers(&input.headers, limits.max_headers, limits.max_header_bytes)?;

        let effective_timeout = match input.timeout {
            Some(custom) if custom > Duration::ZERO => {
                custom.min(limits.default_invocation_timeout)
            }
            _ => limits.default_invocation_timeout,
        };
        let local_deadline = started_at + effective_timeout;
        let deadline = match external_deadline {
            Some(ext) if ext < local_deadline => ext,
            _ => local_deadline,
        };
        if Instant::now() >= deadline {
            self.inner.total_timeouts.fetch_add(1, Ordering::Relaxed);
            return Err(WasmError::ExecutionTimeout {
                timeout: effective_timeout,
            });
        }

        let mut outer_cancel =
            CombinedCancellation::new(self.inner.shutdown_token.signal(), input.cancel.clone());
        if outer_cancel.is_cancelled() {
            return Err(WasmError::Cancelled);
        }

        let permit = self
            .acquire_invocation_permit(deadline, effective_timeout, &mut outer_cancel)
            .await?;
        let _active_guard = ActiveInvocationGuard::enter(Arc::clone(&self.inner), permit);
        self.inner.total_invocations.fetch_add(1, Ordering::Relaxed);

        let store_cancel =
            CombinedCancellation::new(self.inner.shutdown_token.signal(), input.cancel);
        let state = InvocationState::new(
            limits.clone(),
            Arc::clone(&plugin.capabilities),
            Arc::clone(&plugin.host_io),
            Arc::clone(&self.inner.dns_resolver),
            deadline,
            store_cancel,
        );

        let mut store = Store::new(&self.inner.engine, state);
        store.limiter(|s| &mut s.limiter);
        // 每 1 个 Epoch 节拍强制异步让出控制权，使外层 `select!` 在超时或外部取消时毫秒级中断 Guest。
        store.set_epoch_deadline(1);
        store.epoch_deadline_async_yield_and_update(1);

        let wit_request = LowerPluginRequest {
            method: input.method,
            path: input.path,
            query: input.query,
            headers: sanitized_req_headers
                .into_iter()
                .map(|(name, value)| LowerHeader { name, value })
                .collect(),
            body: input.body.to_vec(),
            caller_subject: input.caller_subject,
            caller_scheme: input.caller_scheme,
        };

        let call_outcome = tokio::select! {
            biased;
            () = outer_cancel.cancelled() => {
                return Err(WasmError::Cancelled);
            }
            () = tokio::time::sleep_until(deadline) => {
                self.inner.total_timeouts.fetch_add(1, Ordering::Relaxed);
                return Err(WasmError::ExecutionTimeout {
                    timeout: effective_timeout,
                });
            }
            res = async {
                let handle_fn = plugin.instance_pre.instantiate_handle(&mut store).await?;
                let (raw_res,) = handle_fn.call_async(&mut store, (wit_request,)).await?;
                Ok::<_, wasmtime::Error>((handle_fn, raw_res))
            } => res,
        };

        let (handle_fn, raw_res) = match call_outcome {
            Ok(pair) => pair,
            Err(wasm_err) => {
                return Err(self.classify_execution_error(&store, wasm_err, effective_timeout));
            }
        };

        let allow_set_cookie = input
            .allow_response_set_cookie
            .unwrap_or(self.inner.config.allow_response_set_cookie);

        // 在 `post_return_async` 与 `Store` 析构前完成全部借用切片的零堆分配预检与有界拷贝。
        let parsed_output = match raw_res {
            Ok(raw_resp) => {
                extract_checked_response(&mut store, raw_resp, limits, allow_set_cookie)?
            }
            Err(raw_err) => {
                let err = extract_checked_plugin_error(&mut store, raw_err)?;
                let _ = run_post_return(
                    handle_fn,
                    &mut store,
                    &mut outer_cancel,
                    deadline,
                    effective_timeout,
                )
                .await;
                drop(store);
                return Err(err);
            }
        };

        if let Err(err) = run_post_return(
            handle_fn,
            &mut store,
            &mut outer_cancel,
            deadline,
            effective_timeout,
        )
        .await
        {
            if matches!(err, WasmError::ExecutionTimeout { .. }) {
                self.inner.total_timeouts.fetch_add(1, Ordering::Relaxed);
            }
            return Err(err);
        }

        let logs = std::mem::take(&mut store.data_mut().logs);
        drop(store);

        // 返回成功前复核单调时钟截止时间，避免边界时刻放行已过期的响应。
        if Instant::now() >= deadline {
            self.inner.total_timeouts.fetch_add(1, Ordering::Relaxed);
            return Err(WasmError::ExecutionTimeout {
                timeout: effective_timeout,
            });
        }

        Ok(WasmInvokeOutput {
            status: parsed_output.0,
            headers: parsed_output.1,
            body: parsed_output.2,
            logs,
            elapsed: started_at.elapsed(),
        })
    }

    async fn acquire_invocation_permit(
        &self,
        deadline: Instant,
        effective_timeout: Duration,
        cancel: &mut CombinedCancellation,
    ) -> WasmResult<OwnedSemaphorePermit> {
        if let Ok(permit) = Arc::clone(&self.inner.invocation_semaphore).try_acquire_owned() {
            return Ok(permit);
        }

        let max_queue = self.inner.config.limits.max_wait_queue;
        let _queue_guard = QueueSlotGuard::try_enter(Arc::clone(&self.inner), max_queue)?;

        tokio::select! {
            biased;
            () = cancel.cancelled() => Err(WasmError::Cancelled),
            () = tokio::time::sleep_until(deadline) => {
                self.inner.total_timeouts.fetch_add(1, Ordering::Relaxed);
                Err(WasmError::ExecutionTimeout {
                    timeout: effective_timeout,
                })
            }
            acquired = Arc::clone(&self.inner.invocation_semaphore).acquire_owned() => {
                acquired.map_err(|_| WasmError::RuntimeShutdown)
            }
        }
    }

    fn classify_execution_error(
        &self,
        store: &Store<InvocationState>,
        wasm_err: wasmtime::Error,
        effective_timeout: Duration,
    ) -> WasmError {
        let data = store.data();
        if data.cancelled_in_host {
            return WasmError::Cancelled;
        }
        if data.timed_out_in_host {
            self.inner.total_timeouts.fetch_add(1, Ordering::Relaxed);
            return WasmError::ExecutionTimeout {
                timeout: effective_timeout,
            };
        }
        if is_pool_exhausted_error(&wasm_err) {
            self.inner.total_overloaded.fetch_add(1, Ordering::Relaxed);
            return WasmError::Overloaded {
                retry_after: Duration::from_secs(1),
            };
        }
        if let Some(violation) = data.limiter.violation() {
            self.inner.total_traps.fetch_add(1, Ordering::Relaxed);
            return match violation {
                ResourceLimitViolation::Memory { limit_bytes } => {
                    WasmError::MemoryLimitExceeded { limit_bytes }
                }
                ResourceLimitViolation::Table { limit_elements } => {
                    WasmError::TableLimitExceeded { limit_elements }
                }
            };
        }
        if let Some(res_err) = classify_store_resource_limit_error(&wasm_err, &data.limiter) {
            self.inner.total_traps.fetch_add(1, Ordering::Relaxed);
            return res_err;
        }
        self.inner.total_traps.fetch_add(1, Ordering::Relaxed);
        WasmError::GuestTrap {
            reason: format!("{wasm_err:#}"),
        }
    }
}

fn extract_checked_response(
    store: &mut Store<InvocationState>,
    raw_resp: RawPluginResponse,
    limits: &crate::config::WasmResourceLimits,
    allow_set_cookie: bool,
) -> WasmResult<(http::StatusCode, http::HeaderMap, Bytes)> {
    let status = validate_response_status(raw_resp.status)?;
    let body_len = raw_resp.body.len();
    if body_len > limits.max_response_body_bytes {
        return Err(WasmError::ResponseLimitExceeded {
            kind: "body",
            size: body_len,
            max: limits.max_response_body_bytes,
        });
    }
    let (raw_headers, hdr_bytes) = read_checked_wit_headers(
        store.as_context_mut(),
        &raw_resp.headers,
        limits.max_headers,
        limits.max_header_bytes,
        body_len,
    )
    .map_err(|err| match err {
        WitHeaderReadError::TooManyHeaders { count, max } => WasmError::ResponseLimitExceeded {
            kind: "headers",
            size: count,
            max,
        },
        WitHeaderReadError::HeaderBytesExceeded { size, max } => WasmError::ResponseLimitExceeded {
            kind: "header_bytes",
            size,
            max,
        },
        WitHeaderReadError::HostAllocExceeded => WasmError::HostQuotaExceeded {
            resource: "host_alloc_bytes",
        },
        WitHeaderReadError::InvalidEncoding => WasmError::GuestTrap {
            reason: "invalid utf-8 in plugin response headers".to_string(),
        },
    })?;

    let total_alloc = body_len.saturating_add(hdr_bytes);
    store.data_mut().budget.try_charge_alloc(total_alloc)?;
    let body = Bytes::copy_from_slice(raw_resp.body.as_le_slice(&*store));
    let headers = sanitize_outbound_headers(
        &raw_headers,
        allow_set_cookie,
        limits.max_headers,
        limits.max_header_bytes,
    )?;
    Ok((status, headers, body))
}

fn extract_checked_plugin_error(
    store: &mut Store<InvocationState>,
    raw_err: RawPluginError,
) -> WasmResult<WasmError> {
    let (code_owned, msg_owned) = {
        let code_borrowed = raw_err
            .code
            .to_str(&*store)
            .map_err(|_| WasmError::GuestTrap {
                reason: "invalid utf-8 in plugin error code".to_string(),
            })?;
        if code_borrowed.len() > MAX_PLUGIN_ERROR_CODE_BYTES {
            return Err(WasmError::ResponseLimitExceeded {
                kind: "error_code",
                size: code_borrowed.len(),
                max: MAX_PLUGIN_ERROR_CODE_BYTES,
            });
        }
        let msg_borrowed = raw_err
            .message
            .to_str(&*store)
            .map_err(|_| WasmError::GuestTrap {
                reason: "invalid utf-8 in plugin error message".to_string(),
            })?;
        if msg_borrowed.len() > MAX_PLUGIN_ERROR_MESSAGE_BYTES {
            return Err(WasmError::ResponseLimitExceeded {
                kind: "error_message",
                size: msg_borrowed.len(),
                max: MAX_PLUGIN_ERROR_MESSAGE_BYTES,
            });
        }
        let total_err_bytes = code_borrowed.len().saturating_add(msg_borrowed.len());
        if !store.data().budget.can_charge_alloc(total_err_bytes) {
            return Err(WasmError::HostQuotaExceeded {
                resource: "host_alloc_bytes",
            });
        }
        (code_borrowed.into_owned(), msg_borrowed.into_owned())
    };

    let total_err_bytes = code_owned.len().saturating_add(msg_owned.len());
    store.data_mut().budget.try_charge_alloc(total_err_bytes)?;
    Ok(WasmError::PluginReturnedError {
        status: raw_err.status,
        code: code_owned,
        message: msg_owned,
    })
}

async fn run_post_return(
    handle_fn: crate::runtime::bindings::HandleTypedFunc,
    store: &mut Store<InvocationState>,
    cancel: &mut CombinedCancellation,
    deadline: Instant,
    effective_timeout: Duration,
) -> WasmResult<()> {
    tokio::select! {
        biased;
        () = cancel.cancelled() => Err(WasmError::Cancelled),
        () = tokio::time::sleep_until(deadline) => Err(WasmError::ExecutionTimeout {
            timeout: effective_timeout,
        }),
        res = handle_fn.post_return_async(store) => res.map_err(|err| WasmError::GuestTrap {
            reason: format!("{err:#}"),
        }),
    }
}
