//! Worker 本地不可变能力上限（`LocalCapabilityCeiling`）与 fail-closed 裁决。
//!
//! 安全不变量：
//! - 制品清单自身声明的能力与配额越界即直接拒绝，即使授权尝试收窄也不放行；
//! - 授权 `effective_capabilities` 仅可收窄清单声明，不可放宽；
//! - KV 前缀在裁决与运行期宿主拦截统一使用 `/` 路径段边界语义（`kv_key_matches_boundary_prefix`）；
//! - HTTP 白名单严格对齐 M6 `(scheme, host, port)` 语义，禁止无端口收窄为显式 `:80`/`:443`；
//! - 在实现逐跳重定向策略重验前，`allow_redirects == true` 一律 fail-closed 拒绝。

use std::collections::BTreeSet;
use std::time::Duration;

use kastron_plugin_wasm::config as wasm_cfg;
use kastron_plugin_wasm::{
    OutboundHttpPolicy, PluginCapabilities, WasmResourceLimits, validate_kv_prefix,
};
use serde::{Deserialize, Serialize};

use crate::error::{DeployError, DeployResult};
use crate::trust::verify::{
    ArtifactManifest, DeploymentAuthorization, DeploymentScope, RequestedCapabilities,
};

mod matcher;
#[cfg(test)]
mod tests;

pub use matcher::{
    is_http_target_allowed_by_plan, kv_key_matches_boundary_prefix, parse_canonical_http_host,
};

use matcher::{is_http_host_covered, is_kv_prefix_covered, normalize_canonical_hosts};

/// 默认本地暂存区总字节上限（16 MiB）。
pub const DEFAULT_MAX_STAGING_BYTES: u64 = 16 * 1024 * 1024;
/// 不可突破的本地暂存区总字节硬上限（256 MiB）。
pub const HARD_MAX_STAGING_BYTES: u64 = 256 * 1024 * 1024;
/// 默认本地内容寻址目录最大保留制品数。
pub const DEFAULT_MAX_RETAINED_ARTIFACTS: usize = 8;
/// 不可突破的本地保留制品数硬上限。
pub const HARD_MAX_RETAINED_ARTIFACTS: usize = 256;

/// Worker 本地预置的能力与资源硬上限，永不可被远端发布消息放宽。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalCapabilityCeiling {
    pub allowed_env: String,
    pub allowed_node_group: String,
    pub allow_log: bool,
    pub allow_clock: bool,
    pub allowed_kv_prefixes: Vec<String>,
    pub allowed_http_hosts: Vec<String>,
    pub allow_private_ips: bool,
    /// 当前阶段必须为 `false`（在支持逐跳重定向重验前禁止开启）。
    pub allow_redirects: bool,
    pub max_memory_bytes: u64,
    pub max_invocation_timeout_ms: u64,
    pub max_host_io_calls: u32,
    pub max_host_alloc_bytes: u64,
    pub max_log_entries: u32,
    pub max_log_bytes: u64,
    pub max_artifact_bytes: u64,
    pub max_staging_bytes: u64,
    pub max_retained_artifacts: usize,
}

impl LocalCapabilityCeiling {
    /// 构造默认最小权限上限（禁止日志、时钟、KV、出站 HTTP、私网与重定向）。
    pub fn restrictive(
        allowed_env: impl Into<String>,
        allowed_node_group: impl Into<String>,
    ) -> DeployResult<Self> {
        let ceiling = Self {
            allowed_env: allowed_env.into(),
            allowed_node_group: allowed_node_group.into(),
            allow_log: false,
            allow_clock: false,
            allowed_kv_prefixes: Vec::new(),
            allowed_http_hosts: Vec::new(),
            allow_private_ips: false,
            allow_redirects: false,
            max_memory_bytes: wasm_cfg::DEFAULT_MAX_MEMORY_BYTES as u64,
            max_invocation_timeout_ms: wasm_cfg::DEFAULT_INVOCATION_TIMEOUT.as_millis() as u64,
            max_host_io_calls: wasm_cfg::DEFAULT_MAX_HOST_IO_CALLS as u32,
            max_host_alloc_bytes: wasm_cfg::DEFAULT_MAX_HOST_ALLOC_BYTES as u64,
            max_log_entries: wasm_cfg::DEFAULT_MAX_LOG_ENTRIES as u32,
            max_log_bytes: wasm_cfg::DEFAULT_MAX_LOG_BYTES as u64,
            max_artifact_bytes: wasm_cfg::DEFAULT_MAX_COMPONENT_BYTES as u64,
            max_staging_bytes: DEFAULT_MAX_STAGING_BYTES,
            max_retained_artifacts: DEFAULT_MAX_RETAINED_ARTIFACTS,
        };
        ceiling.validate()?;
        Ok(ceiling)
    }

    /// 校验本地上限配置本身合法且不突破 M6 全局硬上限。
    pub fn validate(&self) -> DeployResult<()> {
        kastron_cluster::validate_identifier(&self.allowed_env, "ceiling.allowed_env")
            .map_err(|err| DeployError::InvalidConfig(err.to_string()))?;
        kastron_cluster::validate_identifier(
            &self.allowed_node_group,
            "ceiling.allowed_node_group",
        )
        .map_err(|err| DeployError::InvalidConfig(err.to_string()))?;
        if self.allow_redirects {
            return Err(DeployError::InvalidConfig(
                "ceiling.allow_redirects=true is forbidden until hop-by-hop redirect re-validation is supported"
                    .to_string(),
            ));
        }
        for prefix in &self.allowed_kv_prefixes {
            validate_kv_prefix(prefix).map_err(|r| {
                DeployError::InvalidConfig(format!("invalid kv prefix `{prefix}`: {r}"))
            })?;
        }
        for host in &self.allowed_http_hosts {
            parse_canonical_http_host(host).map_err(|r| {
                DeployError::InvalidConfig(format!("invalid http host `{host}`: {r}"))
            })?;
        }
        let max_to = wasm_cfg::HARD_MAX_INVOCATION_TIMEOUT.as_millis() as u64;
        check_u64_range(
            "max_memory_bytes",
            self.max_memory_bytes,
            64 * 1024,
            wasm_cfg::HARD_MAX_MEMORY_BYTES as u64,
        )?;
        check_u64_range(
            "max_invocation_timeout_ms",
            self.max_invocation_timeout_ms,
            5,
            max_to,
        )?;
        check_u64_range(
            "max_host_io_calls",
            u64::from(self.max_host_io_calls),
            0,
            wasm_cfg::HARD_MAX_HOST_IO_CALLS as u64,
        )?;
        check_u64_range(
            "max_host_alloc_bytes",
            self.max_host_alloc_bytes,
            1024,
            wasm_cfg::HARD_MAX_HOST_ALLOC_BYTES as u64,
        )?;
        check_u64_range(
            "max_log_entries",
            u64::from(self.max_log_entries),
            0,
            wasm_cfg::HARD_MAX_LOG_ENTRIES as u64,
        )?;
        check_u64_range(
            "max_log_bytes",
            self.max_log_bytes,
            0,
            wasm_cfg::HARD_MAX_LOG_BYTES as u64,
        )?;
        check_u64_range(
            "max_artifact_bytes",
            self.max_artifact_bytes,
            1024,
            wasm_cfg::HARD_MAX_COMPONENT_BYTES as u64,
        )?;
        check_u64_range(
            "max_staging_bytes",
            self.max_staging_bytes,
            self.max_artifact_bytes,
            HARD_MAX_STAGING_BYTES,
        )?;
        check_u64_range(
            "max_retained_artifacts",
            self.max_retained_artifacts as u64,
            1,
            HARD_MAX_RETAINED_ARTIFACTS as u64,
        )?;
        Ok(())
    }
}

/// 经本地能力上限裁决后的最终有效资源配额。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EffectiveLimits {
    pub max_memory_bytes: usize,
    pub max_invocation_timeout_ms: u64,
    pub max_host_io_calls: usize,
    pub max_host_alloc_bytes: usize,
    pub max_log_entries: usize,
    pub max_log_bytes: usize,
}

impl EffectiveLimits {
    pub fn invocation_timeout(&self) -> Duration {
        Duration::from_millis(self.max_invocation_timeout_ms)
    }

    /// 将批准的六项资源配额精确投影到 M6 `WasmResourceLimits`。
    ///
    /// 若任一配额超过 `base` 承载上限或低于 M6 硬下界（无法在运行期真实兑现），
    /// 立即 fail-closed 返回 `Err(DeployError::CapabilityCeilingExceeded)` 拒绝激活。
    pub fn apply_to_runtime_limits(
        &self,
        base: &WasmResourceLimits,
    ) -> DeployResult<WasmResourceLimits> {
        base.validate().map_err(|err| {
            DeployError::InvalidConfig(format!("invalid base WasmResourceLimits: {err}"))
        })?;

        let req_timeout = self.invocation_timeout();
        for (name, actual, max) in [
            (
                "max_memory_bytes",
                self.max_memory_bytes as u64,
                base.max_memory_bytes as u64,
            ),
            (
                "invocation_timeout_ms",
                self.max_invocation_timeout_ms,
                base.default_invocation_timeout.as_millis() as u64,
            ),
            (
                "max_host_io_calls",
                self.max_host_io_calls as u64,
                base.max_host_io_calls as u64,
            ),
            (
                "max_host_alloc_bytes",
                self.max_host_alloc_bytes as u64,
                base.max_host_alloc_bytes as u64,
            ),
            (
                "max_log_entries",
                self.max_log_entries as u64,
                base.max_log_entries as u64,
            ),
            (
                "max_log_bytes",
                self.max_log_bytes as u64,
                base.max_log_bytes as u64,
            ),
        ] {
            if actual > max {
                return Err(DeployError::CapabilityCeilingExceeded(format!(
                    "effective {name} ({actual}) exceeds base runtime limit ({max})"
                )));
            }
        }
        let mut next = base.clone();
        next.max_memory_bytes = self.max_memory_bytes;
        next.default_invocation_timeout = req_timeout;
        next.max_host_io_calls = self.max_host_io_calls;
        next.max_host_alloc_bytes = self.max_host_alloc_bytes;
        next.max_log_entries = self.max_log_entries;
        next.max_log_bytes = self.max_log_bytes;
        next.validate().map_err(|err| {
            DeployError::CapabilityCeilingExceeded(format!(
                "effective limits cannot be enforced by M6 runtime: {err}"
            ))
        })?;
        Ok(next)
    }
}

/// 经上限裁决并可直接交付配额专用 `WasmRuntime` 与宿主拦截器执行的最终部署计划。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnforcedDeploymentPlan {
    pub scope: DeploymentScope,
    pub artifact_id: String,
    pub artifact_version: String,
    pub artifact_sha256: String,
    pub manifest_sha256: String,
    pub capabilities: PluginCapabilities,
    /// 规范化后的可序列化最终批准能力，供持久化日志存档并在重启恢复时校验不扩权。
    pub approved_capabilities: RequestedCapabilities,
    pub limits: EffectiveLimits,
}

/// 校验部署授权的作用域是否匹配当前 Worker 的 `allowed_env` 与 `allowed_node_group`。
pub fn enforce_scope_ceiling(
    auth: &DeploymentAuthorization,
    ceiling: &LocalCapabilityCeiling,
) -> DeployResult<()> {
    ceiling.validate()?;
    auth.scope.validate()?;
    for (field, actual, expected) in [
        ("scope.env", &auth.scope.env, &ceiling.allowed_env),
        (
            "scope.node_group",
            &auth.scope.node_group,
            &ceiling.allowed_node_group,
        ),
    ] {
        if actual != expected {
            return Err(DeployError::CapabilityCeilingExceeded(format!(
                "{field} `{actual}` does not match local allowed `{expected}`"
            )));
        }
    }
    Ok(())
}

/// 裁决制品清单、部署授权与本地能力上限，产出合法的 `PluginCapabilities` 与 `EffectiveLimits`。
pub fn enforce_ceiling(
    manifest: &ArtifactManifest,
    auth: &DeploymentAuthorization,
    ceiling: &LocalCapabilityCeiling,
) -> DeployResult<EnforcedDeploymentPlan> {
    enforce_scope_ceiling(auth, ceiling)?;
    manifest.validate_structure()?;
    if manifest.artifact_size_bytes > ceiling.max_artifact_bytes {
        return Err(DeployError::ArtifactTooLarge {
            actual: manifest.artifact_size_bytes,
            max: ceiling.max_artifact_bytes,
        });
    }

    // 清单本身越界即 fail-closed 拒绝，不允许靠授权收窄掩盖越权清单。
    enforce_capabilities_against_ceiling(&manifest.requested_capabilities, ceiling)?;
    let limits = enforce_limits_against_ceiling(manifest, ceiling)?;

    let effective = match &auth.effective_capabilities {
        Some(narrowed) => {
            ensure_narrowed_capabilities(&manifest.requested_capabilities, narrowed)?;
            enforce_capabilities_against_ceiling(narrowed, ceiling)?;
            narrowed
        }
        None => &manifest.requested_capabilities,
    };

    let normalized_kv: Vec<String> = effective
        .allowed_kv_prefixes
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let normalized_hosts = normalize_canonical_hosts(&effective.allowed_http_hosts)?;
    let effective_allow_log =
        effective.allow_log && limits.max_log_entries > 0 && limits.max_log_bytes > 0;

    let approved_capabilities = RequestedCapabilities {
        allow_log: effective_allow_log,
        allow_clock: effective.allow_clock,
        allowed_kv_prefixes: normalized_kv.clone(),
        allow_host_http: effective.allow_host_http,
        allowed_http_hosts: normalized_hosts.clone(),
        allow_private_ips: effective.allow_private_ips,
        allow_redirects: false,
    };
    let capabilities = PluginCapabilities {
        allow_log: effective_allow_log,
        allowed_kv_prefixes: normalized_kv,
        allow_host_http: effective.allow_host_http,
        allowed_http_hosts: normalized_hosts,
        http_policy: OutboundHttpPolicy {
            allow_private_ips: effective.allow_private_ips,
            allow_redirects: false,
        },
        allow_clock: effective.allow_clock,
    };
    capabilities.validate().map_err(|err| {
        DeployError::CapabilityCeilingExceeded(format!("PluginCapabilities invalid: {err}"))
    })?;

    Ok(EnforcedDeploymentPlan {
        scope: auth.scope.clone(),
        artifact_id: manifest.artifact_id.clone(),
        artifact_version: manifest.artifact_version.clone(),
        artifact_sha256: manifest.artifact_sha256.clone(),
        manifest_sha256: manifest.manifest_digest_hex()?,
        capabilities,
        approved_capabilities,
        limits,
    })
}

/// 校验 `RequestedCapabilities` 内部语法合法性与语义一致性。
pub fn validate_requested_capabilities_syntax(caps: &RequestedCapabilities) -> DeployResult<()> {
    for prefix in &caps.allowed_kv_prefixes {
        validate_kv_prefix(prefix).map_err(|reason| {
            DeployError::InvalidEnvelope(format!(
                "invalid allowed_kv_prefixes entry `{prefix}`: {reason}"
            ))
        })?;
    }
    if !caps.allow_host_http && !caps.allowed_http_hosts.is_empty() {
        return Err(DeployError::InvalidEnvelope(
            "allowed_http_hosts must be empty when allow_host_http is false".to_string(),
        ));
    }
    if !caps.allow_host_http && (caps.allow_private_ips || caps.allow_redirects) {
        return Err(DeployError::InvalidEnvelope(
            "allow_private_ips and allow_redirects require allow_host_http=true".to_string(),
        ));
    }
    for host in &caps.allowed_http_hosts {
        parse_canonical_http_host(host).map_err(|reason| {
            DeployError::InvalidEnvelope(format!(
                "invalid allowed_http_hosts entry `{host}`: {reason}"
            ))
        })?;
    }
    Ok(())
}

/// 校验候选能力 `candidate` 是否严格不超过既有批准能力 `approved`（用于重启恢复不扩权断言）。
pub fn ensure_capabilities_not_widened(
    approved: &RequestedCapabilities,
    candidate: &RequestedCapabilities,
) -> DeployResult<()> {
    ensure_narrowed_capabilities(approved, candidate)
}

fn check_bool_flags(flags: &[(&str, bool, bool)], msg: &str) -> DeployResult<()> {
    for &(name, requested, allowed) in flags {
        if requested && !allowed {
            return Err(DeployError::CapabilityCeilingExceeded(format!(
                "{name} {msg}"
            )));
        }
    }
    Ok(())
}

fn ensure_narrowed_capabilities(
    m: &RequestedCapabilities,
    a: &RequestedCapabilities,
) -> DeployResult<()> {
    validate_requested_capabilities_syntax(a)?;
    check_bool_flags(
        &[
            ("allow_log", a.allow_log, m.allow_log),
            ("allow_clock", a.allow_clock, m.allow_clock),
            ("allow_host_http", a.allow_host_http, m.allow_host_http),
            (
                "allow_private_ips",
                a.allow_private_ips,
                m.allow_private_ips,
            ),
            ("allow_redirects", a.allow_redirects, m.allow_redirects),
        ],
        "cannot be enabled beyond baseline capabilities",
    )?;
    for p in &a.allowed_kv_prefixes {
        if !is_kv_prefix_covered(p, &m.allowed_kv_prefixes) {
            return Err(DeployError::CapabilityCeilingExceeded(format!(
                "kv prefix `{p}` widens baseline prefixes"
            )));
        }
    }
    for h in &a.allowed_http_hosts {
        if !is_http_host_covered(h, &m.allowed_http_hosts)? {
            return Err(DeployError::CapabilityCeilingExceeded(format!(
                "http host `{h}` widens baseline hosts"
            )));
        }
    }
    Ok(())
}

fn enforce_capabilities_against_ceiling(
    caps: &RequestedCapabilities,
    c: &LocalCapabilityCeiling,
) -> DeployResult<()> {
    if caps.allow_redirects {
        return Err(DeployError::CapabilityCeilingExceeded(
            "allow_redirects=true is forbidden until hop-by-hop redirect re-validation is supported"
                .to_string(),
        ));
    }
    check_bool_flags(
        &[
            ("allow_log", caps.allow_log, c.allow_log),
            ("allow_clock", caps.allow_clock, c.allow_clock),
            (
                "allow_private_ips",
                caps.allow_private_ips,
                c.allow_private_ips,
            ),
        ],
        "is forbidden by local capability ceiling",
    )?;
    for p in &caps.allowed_kv_prefixes {
        if !is_kv_prefix_covered(p, &c.allowed_kv_prefixes) {
            return Err(DeployError::CapabilityCeilingExceeded(format!(
                "kv prefix `{p}` exceeds local ceiling"
            )));
        }
    }
    if caps.allow_host_http {
        if c.allowed_http_hosts.is_empty() || caps.allowed_http_hosts.is_empty() {
            return Err(DeployError::CapabilityCeilingExceeded(
                "allow_host_http requires non-empty local and requested allowed_http_hosts"
                    .to_string(),
            ));
        }
        for h in &caps.allowed_http_hosts {
            if !is_http_host_covered(h, &c.allowed_http_hosts)? {
                return Err(DeployError::CapabilityCeilingExceeded(format!(
                    "http host `{h}` is not permitted by local ceiling"
                )));
            }
        }
    }
    Ok(())
}

fn enforce_limits_against_ceiling(
    manifest: &ArtifactManifest,
    c: &LocalCapabilityCeiling,
) -> DeployResult<EffectiveLimits> {
    let r = &manifest.requested_limits;
    for (name, actual, max) in [
        ("max_memory_bytes", r.max_memory_bytes, c.max_memory_bytes),
        (
            "max_invocation_timeout_ms",
            r.max_invocation_timeout_ms,
            c.max_invocation_timeout_ms,
        ),
        (
            "max_host_io_calls",
            u64::from(r.max_host_io_calls),
            u64::from(c.max_host_io_calls),
        ),
        (
            "max_host_alloc_bytes",
            r.max_host_alloc_bytes,
            c.max_host_alloc_bytes,
        ),
        (
            "max_log_entries",
            u64::from(r.max_log_entries),
            u64::from(c.max_log_entries),
        ),
        ("max_log_bytes", r.max_log_bytes, c.max_log_bytes),
    ] {
        if actual > max {
            return Err(DeployError::CapabilityCeilingExceeded(format!(
                "requested {name} ({actual}) exceeds local ceiling ({max})"
            )));
        }
    }
    let to_usize = |name: &str, v: u64| {
        usize::try_from(v)
            .map_err(|_| DeployError::CapabilityCeilingExceeded(format!("{name} overflows usize")))
    };
    Ok(EffectiveLimits {
        max_memory_bytes: to_usize("max_memory_bytes", r.max_memory_bytes)?,
        max_invocation_timeout_ms: r.max_invocation_timeout_ms,
        max_host_io_calls: r.max_host_io_calls as usize,
        max_host_alloc_bytes: to_usize("max_host_alloc_bytes", r.max_host_alloc_bytes)?,
        max_log_entries: r.max_log_entries as usize,
        max_log_bytes: to_usize("max_log_bytes", r.max_log_bytes)?,
    })
}

fn check_u64_range(name: &str, value: u64, min: u64, max: u64) -> DeployResult<()> {
    if value < min || value > max {
        return Err(DeployError::InvalidConfig(format!(
            "{name} ({value}) must be within {min}..={max}"
        )));
    }
    Ok(())
}
