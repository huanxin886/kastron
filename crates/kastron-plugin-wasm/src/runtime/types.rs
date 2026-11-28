use std::fmt;
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, StatusCode};

use crate::config::{PluginCapabilities, TenantTrustLevel};
use crate::host::cancellation::CancellationSignal;
use crate::host::state::PluginLogEntry;

/// 运行时内全局单调唯一的插件代际注册标识。
///
/// 热发布或并发注册同一逻辑 `plugin_id` 时，每次注册都会获得独立的 `RegistrationId`，
/// 路由直接绑定不可变 `RegistrationId`，彻底消除切流前的代际覆盖与跨代误注销。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RegistrationId(pub(crate) u64);

impl RegistrationId {
    pub fn as_u64(self) -> u64 {
        self.0
    }
}

impl fmt::Display for RegistrationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "reg#{}", self.0)
    }
}

/// 已编译并注册到无状态运行时中的插件句柄元信息。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompiledPluginHandle {
    pub registration_id: RegistrationId,
    pub plugin_id: String,
    pub sha256: [u8; 32],
    pub sha256_hex: String,
    pub wasm_size_bytes: usize,
    pub trust_level: TenantTrustLevel,
    pub capabilities: PluginCapabilities,
}

/// 单次 WASM 插件调用入参（不含任何原始认证凭据）。
#[derive(Clone, Debug)]
pub struct WasmInvokeInput {
    pub method: String,
    pub path: String,
    pub query: Option<String>,
    pub headers: Vec<(String, String)>,
    pub body: Bytes,
    pub caller_subject: Option<String>,
    pub caller_scheme: Option<String>,
    /// 可选单次调用超时覆盖；最终有效超时始终受 `limits.default_invocation_timeout` 钳制。
    pub timeout: Option<Duration>,
    /// 可选覆盖是否允许插件返回 `Set-Cookie`（默认沿用 `WasmRuntimeConfig::allow_response_set_cookie`）。
    pub allow_response_set_cookie: Option<bool>,
    /// 可选调用方外部取消信号（如 HTTP 客户端断连信号）。
    pub cancel: Option<CancellationSignal>,
}

impl WasmInvokeInput {
    pub fn new(method: impl Into<String>, path: impl Into<String>) -> Self {
        Self {
            method: method.into(),
            path: path.into(),
            query: None,
            headers: Vec::new(),
            body: Bytes::new(),
            caller_subject: None,
            caller_scheme: None,
            timeout: None,
            allow_response_set_cookie: None,
            cancel: None,
        }
    }

    pub fn with_query(mut self, query: impl Into<String>) -> Self {
        self.query = Some(query.into());
        self
    }

    pub fn with_headers(mut self, headers: Vec<(String, String)>) -> Self {
        self.headers = headers;
        self
    }

    pub fn with_body(mut self, body: impl Into<Bytes>) -> Self {
        self.body = body.into();
        self
    }

    pub fn with_caller(mut self, subject: impl Into<String>, scheme: impl Into<String>) -> Self {
        self.caller_subject = Some(subject.into());
        self.caller_scheme = Some(scheme.into());
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    pub fn with_allow_response_set_cookie(mut self, allow: bool) -> Self {
        self.allow_response_set_cookie = Some(allow);
        self
    }

    pub fn with_cancellation(mut self, signal: CancellationSignal) -> Self {
        self.cancel = Some(signal);
        self
    }
}

/// 单次 WASM 插件调用经安全清洗后的出参。
#[derive(Clone, Debug)]
pub struct WasmInvokeOutput {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
    pub logs: Vec<PluginLogEntry>,
    pub elapsed: Duration,
}

/// 只读运行时运行态与预算统计快照。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WasmRuntimeStats {
    pub cached_components: usize,
    pub cached_component_bytes: usize,
    pub registered_plugins: usize,
    pub active_compiles: usize,
    pub queued_compiles: usize,
    pub queued_compile_bytes: usize,
    pub active_invocations: usize,
    pub queued_invocations: usize,
    pub total_invocations: u64,
    pub total_timeouts: u64,
    pub total_traps: u64,
    pub total_overloaded: u64,
    pub is_shutdown: bool,
}
