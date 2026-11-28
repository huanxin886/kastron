//! 激活前真实探活模块。
//!
//! 候选 WASM Component 在独立配额 `WasmRuntime` 的独立 `RegistrationId` 上编译注册后，
//! 必须通过无凭据 `GET` 探活并返回精确预期状态码后才允许切换线上活跃槽位；
//! 探活过程与在线旧代完全隔离（零许可争用），且支持响应外部部署取消信号。

use std::time::Duration;

use kastron_plugin_wasm::{CancellationSignal, RegistrationId, WasmInvokeInput, WasmRuntime};
use tokio::time::Instant;

use crate::error::{DeployError, DeployResult};

/// 默认单次激活前探活超时时间。
pub const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// 探活超时硬上限，防止异常配置长时间阻塞同一作用域的部署串行锁。
pub const HARD_MAX_PROBE_TIMEOUT: Duration = Duration::from_secs(30);

/// 激活前探活成功后的只读结果摘要。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeOutcome {
    pub path: String,
    pub expected_status: u16,
    pub actual_status: u16,
    pub elapsed: Duration,
}

/// 对候选 `RegistrationId` 执行一次无凭据 `GET` 探活并严格比对预期 HTTP 状态码。
pub async fn run_activation_probe(
    runtime: &WasmRuntime,
    registration_id: RegistrationId,
    probe_path: &str,
    expected_status: u16,
    timeout: Duration,
    cancel: Option<CancellationSignal>,
) -> DeployResult<ProbeOutcome> {
    if timeout.is_zero() {
        return Err(DeployError::InvalidConfig(
            "probe timeout must be > 0".to_string(),
        ));
    }
    let effective_timeout = timeout.min(HARD_MAX_PROBE_TIMEOUT);
    // 探活请求绝不携带任何业务凭据头或调用方身份，避免向未就绪模块暴露敏感信息。
    let mut input = WasmInvokeInput::new("GET", probe_path).with_timeout(effective_timeout);
    if let Some(signal) = cancel {
        input = input.with_cancellation(signal);
    }
    let deadline = Instant::now() + effective_timeout;

    let output = runtime
        .invoke_by_registration_with_deadline(registration_id, input, deadline)
        .await
        .map_err(|err| {
            DeployError::ProbeFailed(format!(
                "probe GET `{probe_path}` on {registration_id} failed: {err}"
            ))
        })?;

    let actual_status = output.status.as_u16();
    if actual_status != expected_status {
        return Err(DeployError::ProbeFailed(format!(
            "probe GET `{probe_path}` on {registration_id} returned status {actual_status}, expected {expected_status}"
        )));
    }

    Ok(ProbeOutcome {
        path: probe_path.to_string(),
        expected_status,
        actual_status,
        elapsed: output.elapsed,
    })
}
