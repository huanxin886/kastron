//! Kastron M6: 0 `unsafe` 无状态 WebAssembly Component 隔离运行时。
//!
//! 提供基于 `wasmtime 32` 的无状态 Component 缓存、每调用独立 `Store`、版本化 WIT 窄接口、
//! 六维资源预算、独立后台 Epoch 中断以及可取消异步宿主 I/O。

#![forbid(unsafe_code)]

pub mod config;
pub mod error;
pub mod gateway;
pub mod host;
pub mod limits;
pub mod runtime;

pub use config::{
    AllocationStrategy, DEFAULT_COMPILE_TIMEOUT, DEFAULT_EPOCH_TICK_INTERVAL,
    DEFAULT_HOST_IO_CALL_TIMEOUT, DEFAULT_INVOCATION_TIMEOUT, DEFAULT_MAX_CACHED_COMPONENT_BYTES,
    DEFAULT_MAX_CACHED_COMPONENTS, DEFAULT_MAX_COMPILE_QUEUED_BYTES,
    DEFAULT_MAX_COMPILE_WAIT_QUEUE, DEFAULT_MAX_COMPONENT_BYTES, DEFAULT_MAX_CONCURRENT_COMPILES,
    DEFAULT_MAX_CONCURRENT_INVOCATIONS, DEFAULT_MAX_HEADER_BYTES, DEFAULT_MAX_HEADERS,
    DEFAULT_MAX_HOST_ALLOC_BYTES, DEFAULT_MAX_HOST_HANDLES, DEFAULT_MAX_HOST_IO_CALLS,
    DEFAULT_MAX_INSTANCES, DEFAULT_MAX_LOG_BYTES, DEFAULT_MAX_LOG_ENTRIES, DEFAULT_MAX_MEMORIES,
    DEFAULT_MAX_MEMORY_BYTES, DEFAULT_MAX_REQUEST_BODY_BYTES, DEFAULT_MAX_RESPONSE_BODY_BYTES,
    DEFAULT_MAX_TABLE_ELEMENTS, DEFAULT_MAX_TABLES, DEFAULT_MAX_WAIT_QUEUE,
    HARD_MAX_CACHED_COMPONENT_BYTES, HARD_MAX_CACHED_COMPONENTS, HARD_MAX_COMPILE_QUEUED_BYTES,
    HARD_MAX_COMPILE_TIMEOUT, HARD_MAX_COMPILE_WAIT_QUEUE, HARD_MAX_COMPONENT_BYTES,
    HARD_MAX_CONCURRENT_COMPILES, HARD_MAX_CONCURRENT_INVOCATIONS, HARD_MAX_HEADER_BYTES,
    HARD_MAX_HEADERS, HARD_MAX_HOST_ALLOC_BYTES, HARD_MAX_HOST_HANDLES, HARD_MAX_HOST_IO_CALLS,
    HARD_MAX_INSTANCES, HARD_MAX_LOG_BYTES, HARD_MAX_LOG_ENTRIES, HARD_MAX_MEMORIES,
    HARD_MAX_MEMORY_BYTES, HARD_MAX_REQUEST_BODY_BYTES, HARD_MAX_RESPONSE_BODY_BYTES,
    HARD_MAX_TABLE_ELEMENTS, HARD_MAX_TABLES, HARD_MAX_WAIT_QUEUE, OutboundHttpPolicy,
    PluginCapabilities, PoolingConfig, TenantTrustLevel, WasmResourceLimits, WasmRuntimeConfig,
    validate_kv_key, validate_kv_prefix, validate_plugin_id,
};
pub use error::{WasmError, WasmResult};
pub use gateway::{
    DEFAULT_SAFE_FORWARD_HEADERS, RequestHeaderForwardPolicy, UnknownLengthEmptyBody,
    WasmGatewayBody, WasmProxyFuture, WasmProxyResponse, WasmRouteConfig, forward_raw_request,
    forward_raw_request_by_registration, wasm_proxy_handler, wasm_proxy_handler_by_registration,
};
#[cfg(feature = "reload")]
pub use gateway::{WASM_RUNTIME_SERVICE, WasmPluginModule, WasmPluginRegistration};
pub use host::{
    CancellationSignal, CancellationToken, DnsResolveFuture, DnsResolver, FORBIDDEN_HEADER_PREFIX,
    FORBIDDEN_REQUEST_HEADERS, FORBIDDEN_RESPONSE_HEADERS, HostHttpRequest, HostHttpResponse,
    HostIoError, HostIoFuture, HostIoProvider, InMemoryKvHostProvider, NoopHostIoProvider,
    PluginLogEntry, PluginLogLevel, StaticDnsResolver, SystemDnsResolver, ValidatedHttpTarget,
    is_forbidden_ip, is_forbidden_request_header, is_forbidden_response_header,
    sanitize_host_http_headers, sanitize_inbound_headers, sanitize_outbound_headers,
    validate_response_status,
};
pub use limits::{HostBudgetTracker, HostHandleGuard, InvocationLimiter, ResourceLimitViolation};
pub use runtime::{
    CompileObserver, CompiledPluginHandle, PluginRegistrationHandle, RegistrationId,
    WasmInvokeInput, WasmInvokeOutput, WasmRuntime, WasmRuntimeStats,
};
