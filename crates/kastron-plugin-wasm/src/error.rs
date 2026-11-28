use std::fmt;
use std::time::Duration;

use http::{HeaderValue, StatusCode};
use kastron::KastronError;

pub type WasmResult<T> = Result<T, WasmError>;

/// WASM Component 隔离运行时统一结构化错误。
///
/// 内部保留足够排障上下文供宿主侧日志与审计记录；
/// 通过 [`WasmError::into_kastron_error`] 转为对外 [`KastronError`] 时强制脱敏，
/// 绝不暴露宿主文件路径、Wasmtime 内部 trap 堆栈、内存地址或敏感配置细节。
#[derive(Debug)]
pub enum WasmError {
    /// 静态配置参数非法或突破安全硬上限。
    InvalidConfig(String),
    /// 多租户不可信代码必须运行在受 OS 限额隔离的独立进程中，严禁进程内编译或执行。
    RequiresOsProcessIsolation { plugin_id: String },
    /// 请求编译的 WASM Component 字节数超过编译预算。
    ComponentTooLarge { size: usize, max: usize },
    /// 缓存组件数量已达上限。
    ComponentCacheFull { max: usize },
    /// 缓存组件总字节数已达上限。
    ComponentCacheBytesExceeded {
        used_bytes: usize,
        required_bytes: usize,
        max_bytes: usize,
    },
    /// WASM Component 编译失败（仅宿主侧可见详情）。
    CompileFailed { reason: String },
    /// WASM Component 编译超时。
    CompileTimeout { timeout: Duration },
    /// 预链接 Component 到宿主 WIT 接口失败。
    LinkFailed { reason: String },
    /// 未注册目标插件（或目标代际注册句柄已失效）。
    PluginNotFound { plugin_id: String },
    /// 运行时已进入关闭状态，拒绝新的编译或调用。
    RuntimeShutdown,
    /// 请求入参（头数量、头总字节或 Body 字节）超过预算。
    RequestLimitExceeded {
        kind: &'static str,
        size: usize,
        max: usize,
    },
    /// 插件出参（头数量、头总字节、Body 字节或非法状态码）超过预算或违反 HTTP 边界约束。
    ResponseLimitExceeded {
        kind: &'static str,
        size: usize,
        max: usize,
    },
    /// 并发调用、等待队列、编译等待队列或分配池已满，触发有界过载保护。
    Overloaded { retry_after: Duration },
    /// 单次调用或 Epoch 中断达到截止时间。
    ExecutionTimeout { timeout: Duration },
    /// 调用方主动取消或运行时停机触发取消。
    Cancelled,
    /// Guest 线性内存增长被 `ResourceLimiter` 拦截。
    MemoryLimitExceeded { limit_bytes: usize },
    /// Guest 表元素增长被 `ResourceLimiter` 拦截。
    TableLimitExceeded { limit_elements: usize },
    /// Guest 实例/表/内存等通用资源上限被 `ResourceLimiter` 拦截。
    ResourceLimitExceeded {
        resource: &'static str,
        limit: usize,
    },
    /// 宿主侧资源配额超限（分配字节、句柄数、I/O 调用次数或日志配额）。
    HostQuotaExceeded { resource: &'static str },
    /// 插件尝试访问未授权的宿主能力。
    PermissionDenied { capability: String },
    /// Guest 执行期触发 Trap 或非预期运行时故障。
    GuestTrap { reason: String },
    /// Guest 通过 WIT `result::err(plugin-error)` 显式返回业务错误。
    PluginReturnedError {
        status: u16,
        code: String,
        message: String,
    },
    /// 运行时引擎初始化或底层任务调度失败。
    EngineError { reason: String },
}

impl WasmError {
    /// 将内部运行时错误映射为对外脱敏的 [`KastronError`]。
    ///
    /// 映射契约：
    /// - 过载/池耗尽/编译队列满 -> `503 Service Unavailable` + 向上取整 `Retry-After`
    /// - 执行超时/Epoch 中断/编译超时/取消 -> `504 Gateway Timeout`
    /// - 请求入参超限/Component 字节超限 -> `413 Payload Too Large`
    /// - 权限拒绝/不可信多租户进程内拒绝 -> `403 Forbidden`
    /// - 插件未找到 -> `404 Not Found`
    /// - 响应超限/Guest Trap/内存或表或资源超限/宿主配额超限 -> `502 Bad Gateway`
    /// - Guest 显式返回的合法 4xx/5xx `PluginReturnedError` -> 脱敏状态码与通用消息
    /// - 静态配置/缓存满/编译或引擎故障 -> `500 Internal Server Error`
    pub fn into_kastron_error(&self) -> KastronError {
        match self {
            Self::Overloaded { retry_after } => {
                KastronError::service_unavailable("wasm plugin runtime overloaded")
                    .with_code("wasm_overloaded")
                    .with_retry_after(duration_to_retry_after(*retry_after))
            }
            Self::RuntimeShutdown => {
                KastronError::service_unavailable("wasm plugin runtime shutting down")
                    .with_code("wasm_runtime_shutdown")
                    .with_retry_after(HeaderValue::from_static("1"))
            }
            Self::ExecutionTimeout { .. } | Self::CompileTimeout { .. } | Self::Cancelled => {
                KastronError::gateway_timeout("wasm plugin execution timed out")
                    .with_code("wasm_execution_timeout")
            }
            Self::RequestLimitExceeded { .. } | Self::ComponentTooLarge { .. } => {
                KastronError::payload_too_large("wasm plugin payload limit exceeded")
                    .with_code("wasm_payload_too_large")
            }
            Self::PermissionDenied { .. } | Self::RequiresOsProcessIsolation { .. } => {
                KastronError::forbidden("wasm plugin operation forbidden")
                    .with_code("wasm_permission_denied")
            }
            Self::PluginNotFound { .. } => {
                KastronError::not_found("wasm plugin not found").with_code("wasm_plugin_not_found")
            }
            Self::ResponseLimitExceeded { .. }
            | Self::MemoryLimitExceeded { .. }
            | Self::TableLimitExceeded { .. }
            | Self::ResourceLimitExceeded { .. }
            | Self::HostQuotaExceeded { .. }
            | Self::GuestTrap { .. } => KastronError::new(
                StatusCode::BAD_GATEWAY,
                "wasm_plugin_failed",
                "wasm plugin execution failed",
            ),
            Self::PluginReturnedError { status, .. } => {
                let mapped_status = (200..=599)
                    .contains(status)
                    .then(|| StatusCode::from_u16(*status).ok())
                    .flatten()
                    .filter(|s| s.is_client_error() || s.is_server_error())
                    .unwrap_or(StatusCode::BAD_GATEWAY);
                if mapped_status.is_client_error() {
                    KastronError::new(
                        mapped_status,
                        "wasm_plugin_rejected",
                        "request rejected by plugin",
                    )
                } else {
                    KastronError::new(
                        StatusCode::BAD_GATEWAY,
                        "wasm_plugin_failed",
                        "wasm plugin execution failed",
                    )
                }
            }
            Self::InvalidConfig(_)
            | Self::ComponentCacheFull { .. }
            | Self::ComponentCacheBytesExceeded { .. }
            | Self::CompileFailed { .. }
            | Self::LinkFailed { .. }
            | Self::EngineError { .. } => {
                KastronError::internal("wasm plugin runtime misconfigured")
                    .with_code("wasm_runtime_error")
            }
        }
    }
}

impl From<WasmError> for KastronError {
    fn from(value: WasmError) -> Self {
        value.into_kastron_error()
    }
}

impl fmt::Display for WasmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => write!(f, "invalid wasm runtime config: {msg}"),
            Self::RequiresOsProcessIsolation { plugin_id } => write!(
                f,
                "plugin `{plugin_id}` is marked untrusted multi-tenant and requires OS process isolation"
            ),
            Self::ComponentTooLarge { size, max } => {
                write!(f, "wasm component size {size} exceeds limit {max}")
            }
            Self::ComponentCacheFull { max } => {
                write!(f, "wasm component cache reached maximum capacity {max}")
            }
            Self::ComponentCacheBytesExceeded {
                used_bytes,
                required_bytes,
                max_bytes,
            } => write!(
                f,
                "wasm component cache byte budget exceeded (used={used_bytes}, required={required_bytes}, max={max_bytes})"
            ),
            Self::CompileFailed { reason } => write!(f, "wasm component compile failed: {reason}"),
            Self::CompileTimeout { timeout } => {
                write!(
                    f,
                    "wasm component compile timed out after {}ms",
                    timeout.as_millis()
                )
            }
            Self::LinkFailed { reason } => write!(f, "wasm component link failed: {reason}"),
            Self::PluginNotFound { plugin_id } => write!(f, "wasm plugin `{plugin_id}` not found"),
            Self::RuntimeShutdown => write!(f, "wasm runtime has been shut down"),
            Self::RequestLimitExceeded { kind, size, max } => {
                write!(f, "wasm request {kind} ({size}) exceeds limit {max}")
            }
            Self::ResponseLimitExceeded { kind, size, max } => {
                write!(f, "wasm response {kind} ({size}) exceeds limit {max}")
            }
            Self::Overloaded { retry_after } => write!(
                f,
                "wasm runtime overloaded, retry after {}s",
                ceil_seconds(*retry_after)
            ),
            Self::ExecutionTimeout { timeout } => {
                write!(
                    f,
                    "wasm plugin execution timed out after {}ms",
                    timeout.as_millis()
                )
            }
            Self::Cancelled => write!(f, "wasm plugin invocation cancelled"),
            Self::MemoryLimitExceeded { limit_bytes } => {
                write!(
                    f,
                    "wasm guest linear memory exceeded limit of {limit_bytes} bytes"
                )
            }
            Self::TableLimitExceeded { limit_elements } => {
                write!(
                    f,
                    "wasm guest table elements exceeded limit of {limit_elements}"
                )
            }
            Self::ResourceLimitExceeded { resource, limit } => {
                write!(f, "wasm guest resource `{resource}` exceeded limit {limit}")
            }
            Self::HostQuotaExceeded { resource } => {
                write!(f, "wasm host quota exceeded for `{resource}`")
            }
            Self::PermissionDenied { capability } => {
                write!(f, "wasm plugin permission denied for `{capability}`")
            }
            Self::GuestTrap { reason } => write!(f, "wasm guest trapped: {reason}"),
            Self::PluginReturnedError {
                status,
                code,
                message,
            } => write!(f, "wasm plugin returned error {status} ({code}): {message}"),
            Self::EngineError { reason } => write!(f, "wasm engine error: {reason}"),
        }
    }
}

impl std::error::Error for WasmError {}

pub(crate) fn ceil_seconds(duration: Duration) -> u64 {
    let secs = duration.as_secs();
    let rounded = if duration.subsec_nanos() > 0 {
        secs.saturating_add(1)
    } else {
        secs
    };
    rounded.max(1)
}

pub(crate) fn duration_to_retry_after(duration: Duration) -> HeaderValue {
    let secs = ceil_seconds(duration);
    HeaderValue::from_str(&secs.to_string()).unwrap_or_else(|_| HeaderValue::from_static("1"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_kastron_error_mappings() {
        let overloaded = WasmError::Overloaded {
            retry_after: Duration::from_millis(1200),
        }
        .into_kastron_error();
        assert_eq!(overloaded.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(overloaded.code(), "wasm_overloaded");

        let timeout = WasmError::ExecutionTimeout {
            timeout: Duration::from_secs(2),
        }
        .into_kastron_error();
        assert_eq!(timeout.status(), StatusCode::GATEWAY_TIMEOUT);

        let req_limit = WasmError::RequestLimitExceeded {
            kind: "body",
            size: 2048,
            max: 1024,
        }
        .into_kastron_error();
        assert_eq!(req_limit.status(), StatusCode::PAYLOAD_TOO_LARGE);

        let res_limit = WasmError::ResourceLimitExceeded {
            resource: "instances",
            limit: 8,
        }
        .into_kastron_error();
        assert_eq!(res_limit.status(), StatusCode::BAD_GATEWAY);

        let bad_plugin_status = WasmError::PluginReturnedError {
            status: 600,
            code: "weird".to_string(),
            message: "secret".to_string(),
        }
        .into_kastron_error();
        assert_eq!(bad_plugin_status.status(), StatusCode::BAD_GATEWAY);

        let trap = WasmError::GuestTrap {
            reason: r"C:\internal\secret.wasm wasm backtrace: 0xdeadbeef".to_string(),
        }
        .into_kastron_error();
        assert_eq!(trap.status(), StatusCode::BAD_GATEWAY);
        assert!(!trap.message().contains("secret"));
        assert!(!trap.message().contains("0xdeadbeef"));

        let multi_tenant = WasmError::RequiresOsProcessIsolation {
            plugin_id: "tenant-a".to_string(),
        }
        .into_kastron_error();
        assert_eq!(multi_tenant.status(), StatusCode::FORBIDDEN);
        assert!(!multi_tenant.message().contains("tenant-a"));
    }
}
