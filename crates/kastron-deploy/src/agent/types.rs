//! `DeployAgent` 公开配置、远端部署请求信封、活跃槽位快照与恢复报告数据结构。

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use kastron_plugin_wasm::{DnsResolver, RegistrationId, WasmRuntimeConfig};
use serde::{Deserialize, Serialize};

use crate::agent::probe::{DEFAULT_PROBE_TIMEOUT, HARD_MAX_PROBE_TIMEOUT};
use crate::ceiling::EffectiveLimits;
use crate::error::{DeployError, DeployResult};
use crate::journal::{DEFAULT_MAX_COMMITTED_HISTORY, StartupRecoveryReport};
use crate::trust::{DeploymentScope, SignedArtifactManifest, SignedDeploymentAuthorization};

/// 默认允许同时在线运行的最大部署作用域（独立配额运行时）数。
pub const DEFAULT_MAX_ACTIVE_SCOPES: usize = 64;
/// 不可突破的最大并发在线作用域硬上限。
pub const HARD_MAX_ACTIVE_SCOPES: usize = 512;
/// 默认允许同时在途的受控部署作用域串行锁上限。
pub const DEFAULT_MAX_SCOPE_LOCKS: usize = 128;

/// 可注入 UTC 时钟函数类型（返回 Unix 秒；生产默认使用系统实时时钟）。
pub type DeployClock = Arc<dyn Fn() -> u64 + Send + Sync>;

/// `DeployAgent` 运行时与存储统一配置。
///
/// `DeployAgent::open_and_recover` 直接据此配置与 `LocalCapabilityCeiling` 内部装配
/// `ArtifactStagingStore` 与 `DeployJournalStore`，防止外部传入配额失配的存储实例。
#[derive(Clone)]
pub struct DeployAgentConfig {
    /// 每个部署代际独立 `WasmRuntime` 所基于的基础运行时模板。
    pub base_runtime_config: WasmRuntimeConfig,
    /// 激活前探活默认超时，受 `HARD_MAX_PROBE_TIMEOUT` 及模块自身 `invocation_timeout` 钳制。
    pub probe_timeout: Duration,
    /// 同时允许处于在线 `Running` 态的最大作用域数量（控制每代际独立运行时与 Epoch 线程预算）。
    pub max_active_scopes: usize,
    /// 同时允许在途持锁的作用域串行锁数量上限。
    pub max_scope_locks: usize,
    /// 每个 scope 回执缓存保留的近期已提交记录条数（不影响永不裁剪的防歧义映射）。
    pub max_committed_history: usize,
    /// 可选自定义异步 DNS 解析器（生产默认 `SystemDnsResolver`）。
    pub dns_resolver: Option<Arc<dyn DnsResolver>>,
    /// 可选自定义 UTC 时钟源（生产默认 `SystemTime::now()`，每次执行现取）。
    pub clock: Option<DeployClock>,
}

impl fmt::Debug for DeployAgentConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeployAgentConfig")
            .field("base_runtime_config", &self.base_runtime_config)
            .field("probe_timeout", &self.probe_timeout)
            .field("max_active_scopes", &self.max_active_scopes)
            .field("max_scope_locks", &self.max_scope_locks)
            .field("max_committed_history", &self.max_committed_history)
            .field("has_custom_dns", &self.dns_resolver.is_some())
            .field("has_custom_clock", &self.clock.is_some())
            .finish()
    }
}

impl Default for DeployAgentConfig {
    fn default() -> Self {
        Self {
            base_runtime_config: WasmRuntimeConfig::default(),
            probe_timeout: DEFAULT_PROBE_TIMEOUT,
            max_active_scopes: DEFAULT_MAX_ACTIVE_SCOPES,
            max_scope_locks: DEFAULT_MAX_SCOPE_LOCKS,
            max_committed_history: DEFAULT_MAX_COMMITTED_HISTORY,
            dns_resolver: None,
            clock: None,
        }
    }
}

impl DeployAgentConfig {
    pub fn with_base_runtime_config(mut self, base_runtime_config: WasmRuntimeConfig) -> Self {
        self.base_runtime_config = base_runtime_config;
        self
    }

    pub fn with_probe_timeout(mut self, probe_timeout: Duration) -> Self {
        self.probe_timeout = probe_timeout;
        self
    }

    pub fn with_max_active_scopes(mut self, max_active_scopes: usize) -> Self {
        self.max_active_scopes = max_active_scopes;
        self
    }

    pub fn with_max_scope_locks(mut self, max_scope_locks: usize) -> Self {
        self.max_scope_locks = max_scope_locks;
        self
    }

    pub fn with_max_committed_history(mut self, max_committed_history: usize) -> Self {
        self.max_committed_history = max_committed_history;
        self
    }

    pub fn with_dns_resolver(mut self, dns_resolver: Arc<dyn DnsResolver>) -> Self {
        self.dns_resolver = Some(dns_resolver);
        self
    }

    pub fn with_clock(mut self, clock: DeployClock) -> Self {
        self.clock = Some(clock);
        self
    }

    pub fn validate(&self) -> DeployResult<()> {
        self.base_runtime_config.validate().map_err(|err| {
            DeployError::InvalidConfig(format!("invalid base_runtime_config: {err}"))
        })?;
        if self.probe_timeout.is_zero() || self.probe_timeout > HARD_MAX_PROBE_TIMEOUT {
            return Err(DeployError::InvalidConfig(format!(
                "probe_timeout must be within 1ms..={}s",
                HARD_MAX_PROBE_TIMEOUT.as_secs()
            )));
        }
        if self.max_active_scopes == 0 || self.max_active_scopes > HARD_MAX_ACTIVE_SCOPES {
            return Err(DeployError::InvalidConfig(format!(
                "max_active_scopes must be within 1..={HARD_MAX_ACTIVE_SCOPES}"
            )));
        }
        if self.max_scope_locks == 0 || self.max_scope_locks > HARD_MAX_ACTIVE_SCOPES * 4 {
            return Err(DeployError::InvalidConfig(format!(
                "max_scope_locks must be within 1..={}",
                HARD_MAX_ACTIVE_SCOPES * 4
            )));
        }
        if self.max_committed_history == 0 {
            return Err(DeployError::InvalidConfig(
                "max_committed_history must be >= 1".to_string(),
            ));
        }
        Ok(())
    }
}

/// 远端经传输通道递交的受控部署请求载荷。
///
/// 传输层仅承担搬运职责；完整性、角色阈值签名、有效期、序号单调与能力上限均由
/// `DeployAgent` 依据本地信任根与本地能力上限独立强制校验。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeployRequest {
    pub authorization: SignedDeploymentAuthorization,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest: Option<SignedArtifactManifest>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "option_bytes_hex"
    )]
    pub wasm_bytes: Option<Bytes>,
}

impl DeployRequest {
    pub fn activate(
        authorization: SignedDeploymentAuthorization,
        manifest: SignedArtifactManifest,
        wasm_bytes: impl Into<Bytes>,
    ) -> Self {
        Self {
            authorization,
            manifest: Some(manifest),
            wasm_bytes: Some(wasm_bytes.into()),
        }
    }

    pub fn rollback(authorization: SignedDeploymentAuthorization) -> Self {
        Self {
            authorization,
            manifest: None,
            wasm_bytes: None,
        }
    }

    pub fn start(authorization: SignedDeploymentAuthorization) -> Self {
        Self {
            authorization,
            manifest: None,
            wasm_bytes: None,
        }
    }

    pub fn stop(authorization: SignedDeploymentAuthorization) -> Self {
        Self {
            authorization,
            manifest: None,
            wasm_bytes: None,
        }
    }

    pub fn with_artifact(
        mut self,
        manifest: SignedArtifactManifest,
        wasm_bytes: impl Into<Bytes>,
    ) -> Self {
        self.manifest = Some(manifest);
        self.wasm_bytes = Some(wasm_bytes.into());
        self
    }
}

/// 在线活跃模块槽位的只读元数据快照。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveSlotInfo {
    pub scope: DeploymentScope,
    pub registration_id: RegistrationId,
    pub artifact_id: String,
    pub artifact_version: String,
    pub artifact_sha256: String,
    pub manifest_sha256: String,
    pub deploy_seq: u64,
    pub activated_at_unix_secs: u64,
    pub limits: EffectiveLimits,
}

/// 开机崩溃恢复期间因信任根变更、过期、制品损坏或探活失败而被拒绝自动启动并持久化隔离的作用域。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuarantinedScope {
    pub scope: DeploymentScope,
    pub artifact_sha256: String,
    pub manifest_sha256: String,
    pub deploy_seq: u64,
    pub reason: String,
}

/// `DeployAgent::open_and_recover` 的完整恢复摘要。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentRecoverySummary {
    pub journal_report: StartupRecoveryReport,
    pub extra_cleaned_staging_files: usize,
    pub restored_scopes: Vec<DeploymentScope>,
    pub quarantined_scopes: Vec<QuarantinedScope>,
}

mod option_bytes_hex {
    use bytes::Bytes;
    use serde::{Deserialize, Deserializer, Serializer};

    use crate::trust::canonical::hex_encode_lower;

    pub fn serialize<S>(value: &Option<Bytes>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match value {
            Some(bytes) => serializer.serialize_some(&hex_encode_lower(bytes)),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<Bytes>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let opt = Option::<String>::deserialize(deserializer)?;
        match opt {
            None => Ok(None),
            Some(hex) => decode_hex_bytes(&hex)
                .map(|bytes| Some(Bytes::from(bytes)))
                .map_err(serde::de::Error::custom),
        }
    }

    fn decode_hex_bytes(hex: &str) -> Result<Vec<u8>, String> {
        let raw = hex.as_bytes();
        if raw.len() % 2 != 0 {
            return Err("wasm_bytes hex must have even length".to_string());
        }
        let mut out = Vec::with_capacity(raw.len() / 2);
        for pair in raw.chunks_exact(2) {
            let hi = decode_nibble(pair[0])?;
            let lo = decode_nibble(pair[1])?;
            out.push((hi << 4) | lo);
        }
        Ok(out)
    }

    fn decode_nibble(byte: u8) -> Result<u8, String> {
        match byte {
            b'0'..=b'9' => Ok(byte - b'0'),
            b'a'..=b'f' => Ok(byte - b'a' + 10),
            b'A'..=b'F' => Ok(byte - b'A' + 10),
            _ => Err(format!("invalid hex byte 0x{byte:02x}")),
        }
    }
}
