use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
use wasmtime::component::{Component, Linker};
use wasmtime::{Engine, PoolConcurrencyLimitError, PoolingAllocationConfig};

use crate::config::{PoolingConfig, WasmRuntimeConfig};
use crate::error::{WasmError, WasmResult};
use crate::host::cancellation::CancellationToken;
use crate::host::network::DnsResolver;
use crate::host::state::InvocationState;
use crate::limits::InvocationLimiter;
use crate::runtime::bindings::KastronHandlerPre;
use crate::runtime::epoch::EpochTicker;
use crate::runtime::registry::{CompileRegistry, InFlightError};
use crate::runtime::types::{CompiledPluginHandle, RegistrationId};

const EXPECTED_WIT_HOST_API: &str = "kastron:plugin/host-api@1.0.0";
const EXPECTED_WIT_TYPES: &str = "kastron:plugin/types@1.0.0";

pub type CompileObserver = Arc<dyn Fn(&[u8; 32]) + Send + Sync>;

/// 代际隔离的 RAII 插件注册句柄。
///
/// 绑定全局单调唯一的 [`RegistrationId`]，在显式调用 [`PluginRegistrationHandle::unregister`]
/// 或被 [`Drop`] 时仅在单锁内按精确 `RegistrationId` 注销自身，绝不误删新/旧代际的同名或同 SHA 注册。
pub struct PluginRegistrationHandle {
    pub(crate) inner: Arc<WasmRuntimeInner>,
    pub(crate) handle: CompiledPluginHandle,
    pub(crate) active: AtomicBool,
}

impl std::fmt::Debug for PluginRegistrationHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PluginRegistrationHandle")
            .field("registration_id", &self.handle.registration_id)
            .field("plugin_id", &self.handle.plugin_id)
            .field("sha256_hex", &self.handle.sha256_hex)
            .field("active", &self.active.load(Ordering::Acquire))
            .finish()
    }
}

impl PluginRegistrationHandle {
    pub fn id(&self) -> RegistrationId {
        self.handle.registration_id
    }

    pub fn plugin_id(&self) -> &str {
        &self.handle.plugin_id
    }

    pub fn sha256(&self) -> [u8; 32] {
        self.handle.sha256
    }

    pub fn sha256_hex(&self) -> &str {
        &self.handle.sha256_hex
    }

    pub fn compiled_handle(&self) -> &CompiledPluginHandle {
        &self.handle
    }

    /// 显式按精确 `RegistrationId` 注销该代际注册。
    pub fn unregister(self) {
        self.unregister_inner();
    }

    fn unregister_inner(&self) {
        if self.active.swap(false, Ordering::AcqRel) {
            if let Ok(mut reg) = self.inner.registry.lock() {
                reg.unregister_by_id(self.handle.registration_id);
            }
        }
    }
}

impl Drop for PluginRegistrationHandle {
    fn drop(&mut self) {
        self.unregister_inner();
    }
}

pub(crate) struct WasmRuntimeInner {
    pub(crate) config: WasmRuntimeConfig,
    pub(crate) engine: Engine,
    pub(crate) linker: Arc<Linker<InvocationState>>,
    pub(crate) dns_resolver: Arc<dyn DnsResolver>,
    pub(crate) epoch_ticker: Mutex<Option<EpochTicker>>,
    pub(crate) registry: Mutex<CompileRegistry>,
    pub(crate) compile_observer: Mutex<Option<CompileObserver>>,
    pub(crate) compile_semaphore: Arc<Semaphore>,
    pub(crate) invocation_semaphore: Arc<Semaphore>,
    pub(crate) shutdown_flag: AtomicBool,
    pub(crate) shutdown_token: CancellationToken,
    pub(crate) drain_notify: Notify,
    pub(crate) active_compiles: AtomicUsize,
    pub(crate) queued_compiles: AtomicUsize,
    pub(crate) queued_compile_bytes: AtomicUsize,
    pub(crate) active_invocations: AtomicUsize,
    pub(crate) queued_invocations: AtomicUsize,
    pub(crate) total_invocations: AtomicU64,
    pub(crate) total_timeouts: AtomicU64,
    pub(crate) total_traps: AtomicU64,
    pub(crate) total_overloaded: AtomicU64,
}

impl WasmRuntimeInner {
    pub(crate) fn signal_epoch_stop_if_drained(&self) {
        if self.shutdown_flag.load(Ordering::SeqCst)
            && self.active_invocations.load(Ordering::SeqCst) == 0
        {
            if let Ok(guard) = self.epoch_ticker.lock() {
                if let Some(ticker) = guard.as_ref() {
                    ticker.signal_stop();
                }
            }
        }
    }

    pub(crate) fn notify_if_drained(&self) {
        if self.active_invocations.load(Ordering::SeqCst) == 0
            && self.active_compiles.load(Ordering::SeqCst) == 0
        {
            self.drain_notify.notify_waiters();
        }
    }
}

impl Drop for WasmRuntimeInner {
    fn drop(&mut self) {
        self.shutdown_flag.store(true, Ordering::SeqCst);
        self.shutdown_token.cancel();
        if let Ok(mut guard) = self.epoch_ticker.lock() {
            if let Some(mut ticker) = guard.take() {
                ticker.stop_and_join();
            }
        }
    }
}

pub(crate) fn compile_and_prelink_component(
    engine: &Engine,
    linker: &Linker<InvocationState>,
    wasm_bytes: &[u8],
) -> WasmResult<Arc<KastronHandlerPre<InvocationState>>> {
    // 严禁调用 `Component::deserialize*`，仅从原始 WASM Component 字节在线编译与验证。
    let component = Component::new(engine, wasm_bytes).map_err(|err| WasmError::CompileFailed {
        reason: format!("{err:#}"),
    })?;
    validate_component_wit_versions(&component, engine)?;
    let instance_pre = linker
        .instantiate_pre(&component)
        .map_err(|err| WasmError::LinkFailed {
            reason: format!("{err:#}"),
        })?;
    let handler_pre =
        KastronHandlerPre::new(instance_pre).map_err(|err| WasmError::LinkFailed {
            reason: format!("{err:#}"),
        })?;
    Ok(Arc::new(handler_pre))
}

/// 精确校验 Component 导入的 Kastron WIT 接口版本必须严格等于 `@1.0.0`，防止 Wasmtime 宽松 SemVer 匹配绕过契约。
fn validate_component_wit_versions(component: &Component, engine: &Engine) -> WasmResult<()> {
    for (import_name, _) in component.component_type().imports(engine) {
        if import_name == "kastron:plugin/host-api"
            || import_name.starts_with("kastron:plugin/host-api@")
        {
            if import_name != EXPECTED_WIT_HOST_API {
                return Err(WasmError::LinkFailed {
                    reason: format!(
                        "unsupported WIT host-api version `{import_name}`, expected exact `{EXPECTED_WIT_HOST_API}`"
                    ),
                });
            }
        } else if (import_name == "kastron:plugin/types"
            || import_name.starts_with("kastron:plugin/types@"))
            && import_name != EXPECTED_WIT_TYPES
        {
            return Err(WasmError::LinkFailed {
                reason: format!(
                    "unsupported WIT types version `{import_name}`, expected exact `{EXPECTED_WIT_TYPES}`"
                ),
            });
        }
    }
    Ok(())
}

pub(crate) fn is_pool_exhausted_error(err: &wasmtime::Error) -> bool {
    if err.downcast_ref::<PoolConcurrencyLimitError>().is_some() {
        return true;
    }
    err.chain().any(|cause| {
        if cause.downcast_ref::<PoolConcurrencyLimitError>().is_some() {
            return true;
        }
        let msg = cause.to_string();
        msg.contains("maximum concurrent limit of") && msg.contains("reached")
    })
}

pub(crate) fn classify_store_resource_limit_error(
    err: &wasmtime::Error,
    limiter: &InvocationLimiter,
) -> Option<WasmError> {
    let full = format!("{err:#}");
    if full.contains("resource limit exceeded: instance count too high") {
        return Some(WasmError::ResourceLimitExceeded {
            resource: "instances",
            limit: limiter.max_instances(),
        });
    }
    if full.contains("resource limit exceeded: table count too high") {
        return Some(WasmError::ResourceLimitExceeded {
            resource: "tables",
            limit: limiter.max_tables(),
        });
    }
    if full.contains("resource limit exceeded: memory count too high") {
        return Some(WasmError::ResourceLimitExceeded {
            resource: "memories",
            limit: limiter.max_memories(),
        });
    }
    None
}

pub(crate) struct ClaimerGuard {
    inner: Arc<WasmRuntimeInner>,
    sha256: [u8; 32],
    armed: bool,
}

impl ClaimerGuard {
    pub(crate) fn new(inner: Arc<WasmRuntimeInner>, sha256: [u8; 32]) -> Self {
        Self {
            inner,
            sha256,
            armed: true,
        }
    }

    pub(crate) fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for ClaimerGuard {
    fn drop(&mut self) {
        if self.armed {
            if let Ok(mut reg) = self.inner.registry.lock() {
                reg.release_claimer(self.sha256);
            }
        }
    }
}

pub(crate) struct LeaderInFlightCleanup {
    inner: Arc<WasmRuntimeInner>,
    sha256: [u8; 32],
    armed: bool,
}

impl LeaderInFlightCleanup {
    pub(crate) fn new(inner: Arc<WasmRuntimeInner>, sha256: [u8; 32]) -> Self {
        Self {
            inner,
            sha256,
            armed: true,
        }
    }

    pub(crate) fn disarm(&mut self) {
        self.armed = false;
    }

    pub(crate) fn fail_now(&mut self, err: InFlightError) {
        if self.armed {
            self.armed = false;
            if let Ok(mut reg) = self.inner.registry.lock() {
                reg.complete_in_flight(self.sha256, Err(err));
            }
        }
    }
}

impl Drop for LeaderInFlightCleanup {
    fn drop(&mut self) {
        if self.armed {
            self.armed = false;
            if let Ok(mut reg) = self.inner.registry.lock() {
                reg.complete_in_flight(self.sha256, Err(InFlightError::Cancelled));
            }
        }
    }
}

pub(crate) struct AbortBeforeStartGuard {
    pub(crate) cancelled_before_start: Arc<AtomicBool>,
    pub(crate) abort_handle: Option<tokio::task::AbortHandle>,
}

impl AbortBeforeStartGuard {
    pub(crate) fn trigger_abort(&mut self) {
        self.cancelled_before_start.store(true, Ordering::Release);
        if let Some(handle) = self.abort_handle.take() {
            handle.abort();
        }
    }

    pub(crate) fn disarm(&mut self) {
        self.abort_handle = None;
    }
}

impl Drop for AbortBeforeStartGuard {
    fn drop(&mut self) {
        self.trigger_abort();
    }
}

pub(crate) struct CompileQueueGuard {
    inner: Arc<WasmRuntimeInner>,
    bytes: usize,
}

impl CompileQueueGuard {
    pub(crate) fn try_enter(inner: Arc<WasmRuntimeInner>, bytes: usize) -> WasmResult<Self> {
        let max_q = inner.config.limits.max_compile_wait_queue;
        let max_bytes = inner.config.limits.max_compile_queued_bytes;

        let mut cur_q = inner.queued_compiles.load(Ordering::Acquire);
        loop {
            if cur_q >= max_q {
                inner.total_overloaded.fetch_add(1, Ordering::Relaxed);
                return Err(WasmError::Overloaded {
                    retry_after: Duration::from_secs(1),
                });
            }
            match inner.queued_compiles.compare_exchange_weak(
                cur_q,
                cur_q + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(obs) => cur_q = obs,
            }
        }

        let mut cur_b = inner.queued_compile_bytes.load(Ordering::Acquire);
        loop {
            let next_b = cur_b.saturating_add(bytes);
            if next_b > max_bytes {
                inner.queued_compiles.fetch_sub(1, Ordering::AcqRel);
                inner.total_overloaded.fetch_add(1, Ordering::Relaxed);
                return Err(WasmError::Overloaded {
                    retry_after: Duration::from_secs(1),
                });
            }
            match inner.queued_compile_bytes.compare_exchange_weak(
                cur_b,
                next_b,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(Self { inner, bytes }),
                Err(obs) => cur_b = obs,
            }
        }
    }
}

impl Drop for CompileQueueGuard {
    fn drop(&mut self) {
        self.inner.queued_compiles.fetch_sub(1, Ordering::AcqRel);
        self.inner
            .queued_compile_bytes
            .fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

pub(crate) struct ActiveCompileGuard {
    inner: Arc<WasmRuntimeInner>,
    _permit: OwnedSemaphorePermit,
}

impl ActiveCompileGuard {
    pub(crate) fn enter(inner: Arc<WasmRuntimeInner>, permit: OwnedSemaphorePermit) -> Self {
        inner.active_compiles.fetch_add(1, Ordering::SeqCst);
        Self {
            inner,
            _permit: permit,
        }
    }
}

impl Drop for ActiveCompileGuard {
    fn drop(&mut self) {
        self.inner.active_compiles.fetch_sub(1, Ordering::SeqCst);
        self.inner.notify_if_drained();
    }
}

pub(crate) struct ActiveInvocationGuard {
    inner: Arc<WasmRuntimeInner>,
    _permit: OwnedSemaphorePermit,
}

impl ActiveInvocationGuard {
    pub(crate) fn enter(inner: Arc<WasmRuntimeInner>, permit: OwnedSemaphorePermit) -> Self {
        inner.active_invocations.fetch_add(1, Ordering::SeqCst);
        Self {
            inner,
            _permit: permit,
        }
    }
}

impl Drop for ActiveInvocationGuard {
    fn drop(&mut self) {
        let prev = self.inner.active_invocations.fetch_sub(1, Ordering::SeqCst);
        if prev == 1 {
            self.inner.signal_epoch_stop_if_drained();
            self.inner.notify_if_drained();
        }
    }
}

pub(crate) struct QueueSlotGuard {
    inner: Arc<WasmRuntimeInner>,
}

impl QueueSlotGuard {
    pub(crate) fn try_enter(inner: Arc<WasmRuntimeInner>, max_queue: usize) -> WasmResult<Self> {
        let mut current = inner.queued_invocations.load(Ordering::Acquire);
        loop {
            if current >= max_queue {
                inner.total_overloaded.fetch_add(1, Ordering::Relaxed);
                return Err(WasmError::Overloaded {
                    retry_after: Duration::from_secs(1),
                });
            }
            match inner.queued_invocations.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(Self { inner }),
                Err(observed) => current = observed,
            }
        }
    }
}

impl Drop for QueueSlotGuard {
    fn drop(&mut self) {
        self.inner.queued_invocations.fetch_sub(1, Ordering::AcqRel);
    }
}

pub(crate) fn build_pooling_config(cfg: &PoolingConfig) -> PoolingAllocationConfig {
    let mut pool = PoolingAllocationConfig::default();
    pool.total_component_instances(cfg.total_component_instances);
    pool.total_core_instances(cfg.total_core_instances);
    pool.total_memories(cfg.total_memories);
    pool.total_tables(cfg.total_tables);
    pool.total_stacks(cfg.total_stacks);
    pool.max_memory_size(cfg.max_memory_size);
    pool.table_elements(cfg.table_elements);
    pool.max_memories_per_component(cfg.max_memories_per_component);
    pool.max_tables_per_component(cfg.max_tables_per_component);
    pool.max_core_instances_per_component(cfg.max_core_instances_per_component);
    pool
}

pub(crate) fn encode_hex(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
