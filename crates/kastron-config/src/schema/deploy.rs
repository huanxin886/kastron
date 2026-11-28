use std::path::PathBuf;
use std::time::Duration;

use kastron_deploy::{
    DEFAULT_DEPLOY_ENDPOINT_PATH, DEFAULT_MAX_ACTIVE_SCOPES, DEFAULT_MAX_ARTIFACT_TTL_SECS,
    DEFAULT_MAX_AUTH_TTL_SECS, DEFAULT_MAX_CLOCK_SKEW_SECS, DEFAULT_MAX_COMMITTED_HISTORY,
    DEFAULT_MAX_RETAINED_ARTIFACTS, DEFAULT_MAX_SCOPE_LOCKS, DEFAULT_MAX_STAGING_BYTES,
    DEFAULT_PROBE_TIMEOUT, DeployAgentConfig, DeployWorkerHandlerConfig, DeploymentScope, KeyId,
    LocalCapabilityCeiling, LocalTrustRoot, RoleKeySet, TrustClockPolicy,
};
use kastron_plugin_wasm::{WasmResourceLimits, WasmRuntimeConfig};
use serde::{Deserialize, Serialize};

use crate::duration::{HumanBytes, HumanDuration};
use crate::error::{ConfigError, ConfigResult};
use crate::schema::cluster::validate_safe_path;
use crate::schema::core::validate_bounded_ms_timeout;

pub const DEFAULT_DEPLOY_STATE_DIR: &str = "data/deploy";
pub const DEFAULT_MAX_DEPLOY_BODY_BYTES: u64 = 16 * 1024 * 1024;

/// `[[deploy.routes]]` 业务路径前缀到部署作用域的映射条目。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeployRouteMapping {
    pub prefix: String,
    pub env: String,
    pub node_group: String,
    pub module_id: String,
}

/// `[deploy.trust_root]` 本地独立信任根与有效期策略配置。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DeployTrustRootSectionConfig {
    pub artifact_publisher_threshold: usize,
    pub artifact_publisher_pubkeys_hex: Vec<String>,
    pub deployment_authorizer_threshold: usize,
    pub deployment_authorizer_pubkeys_hex: Vec<String>,
    pub revoked_key_ids: Vec<String>,
    pub max_clock_skew: HumanDuration,
    pub max_artifact_ttl: HumanDuration,
    pub max_auth_ttl: HumanDuration,
}

impl Default for DeployTrustRootSectionConfig {
    fn default() -> Self {
        Self {
            artifact_publisher_threshold: 1,
            artifact_publisher_pubkeys_hex: Vec::new(),
            deployment_authorizer_threshold: 1,
            deployment_authorizer_pubkeys_hex: Vec::new(),
            revoked_key_ids: Vec::new(),
            max_clock_skew: HumanDuration::from_secs(DEFAULT_MAX_CLOCK_SKEW_SECS),
            max_artifact_ttl: HumanDuration::from_secs(DEFAULT_MAX_ARTIFACT_TTL_SECS),
            max_auth_ttl: HumanDuration::from_secs(DEFAULT_MAX_AUTH_TTL_SECS),
        }
    }
}

impl DeployTrustRootSectionConfig {
    pub fn to_clock_policy(&self) -> ConfigResult<TrustClockPolicy> {
        let policy = TrustClockPolicy {
            max_clock_skew_secs: duration_whole_secs(
                "deploy.trust_root",
                "max_clock_skew",
                self.max_clock_skew.as_duration(),
                true,
            )?,
            max_artifact_ttl_secs: duration_whole_secs(
                "deploy.trust_root",
                "max_artifact_ttl",
                self.max_artifact_ttl.as_duration(),
                false,
            )?,
            max_auth_ttl_secs: duration_whole_secs(
                "deploy.trust_root",
                "max_auth_ttl",
                self.max_auth_ttl.as_duration(),
                false,
            )?,
        };
        policy
            .validate()
            .map_err(|_| ConfigError::conversion("deploy.trust_root", "invalid clock policy"))?;
        Ok(policy)
    }

    pub fn to_local_trust_root(&self) -> ConfigResult<LocalTrustRoot> {
        let publishers = RoleKeySet::from_hex_keys(
            self.artifact_publisher_threshold,
            &self.artifact_publisher_pubkeys_hex,
        )
        .map_err(|_| {
            ConfigError::validation(
                "deploy.trust_root",
                "artifact_publisher_pubkeys_hex",
                "invalid publisher Ed25519 key set or threshold",
            )
        })?;
        let authorizers = RoleKeySet::from_hex_keys(
            self.deployment_authorizer_threshold,
            &self.deployment_authorizer_pubkeys_hex,
        )
        .map_err(|_| {
            ConfigError::validation(
                "deploy.trust_root",
                "deployment_authorizer_pubkeys_hex",
                "invalid authorizer Ed25519 key set or threshold",
            )
        })?;

        let mut revoked = Vec::with_capacity(self.revoked_key_ids.len());
        for (idx, raw_id) in self.revoked_key_ids.iter().enumerate() {
            let key_id = KeyId::parse(raw_id.clone()).map_err(|_| {
                ConfigError::validation(
                    "deploy.trust_root",
                    format!("revoked_key_ids[{idx}]"),
                    "invalid 64-character lowercase hex key_id",
                )
            })?;
            revoked.push(key_id);
        }

        let clock_policy = self.to_clock_policy()?;
        let root = LocalTrustRoot::new(publishers, authorizers)
            .map_err(|_| {
                ConfigError::conversion(
                    "deploy.trust_root",
                    "trust root validation failed (check role separation and key uniqueness)",
                )
            })?
            .with_clock_policy(clock_policy)
            .map_err(|_| {
                ConfigError::conversion("deploy.trust_root", "trust root clock policy invalid")
            })?
            .with_revoked_keys(revoked);
        root.validate()
            .map_err(|_| ConfigError::conversion("deploy.trust_root", "invalid trust root"))?;
        if !root.has_quorum() {
            return Err(ConfigError::validation(
                "deploy.trust_root",
                "revoked_key_ids",
                "active non-revoked keys do not satisfy threshold quorum",
            ));
        }
        Ok(root)
    }
}

/// `[deploy.capability_ceiling]` Worker 本地不可变能力与资源硬上限配置。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DeployCapabilityCeilingSectionConfig {
    pub allowed_env: String,
    pub allowed_node_group: String,
    pub allow_log: bool,
    pub allow_clock: bool,
    pub allowed_kv_prefixes: Vec<String>,
    pub allowed_http_hosts: Vec<String>,
    pub allow_private_ips: bool,
    pub allow_redirects: bool,
    pub max_memory_bytes: HumanBytes,
    pub max_invocation_timeout: HumanDuration,
    pub max_host_io_calls: u32,
    pub max_host_alloc_bytes: HumanBytes,
    pub max_log_entries: u32,
    pub max_log_bytes: HumanBytes,
    pub max_artifact_bytes: HumanBytes,
    pub max_staging_bytes: HumanBytes,
    pub max_retained_artifacts: usize,
}

impl Default for DeployCapabilityCeilingSectionConfig {
    fn default() -> Self {
        let limits = WasmResourceLimits::default();
        Self {
            allowed_env: "dev".to_string(),
            allowed_node_group: "default".to_string(),
            allow_log: false,
            allow_clock: false,
            allowed_kv_prefixes: Vec::new(),
            allowed_http_hosts: Vec::new(),
            allow_private_ips: false,
            allow_redirects: false,
            max_memory_bytes: HumanBytes::from_bytes(limits.max_memory_bytes as u64),
            max_invocation_timeout: HumanDuration::from_duration(limits.default_invocation_timeout),
            max_host_io_calls: limits.max_host_io_calls as u32,
            max_host_alloc_bytes: HumanBytes::from_bytes(limits.max_host_alloc_bytes as u64),
            max_log_entries: limits.max_log_entries as u32,
            max_log_bytes: HumanBytes::from_bytes(limits.max_log_bytes as u64),
            max_artifact_bytes: HumanBytes::from_bytes(limits.max_component_bytes as u64),
            max_staging_bytes: HumanBytes::from_bytes(DEFAULT_MAX_STAGING_BYTES),
            max_retained_artifacts: DEFAULT_MAX_RETAINED_ARTIFACTS,
        }
    }
}

impl DeployCapabilityCeilingSectionConfig {
    pub fn to_local_capability_ceiling(&self) -> ConfigResult<LocalCapabilityCeiling> {
        let timeout_dur = self.max_invocation_timeout.as_duration();
        if timeout_dur.subsec_nanos() % 1_000_000 != 0 {
            return Err(ConfigError::validation(
                "deploy.capability_ceiling",
                "max_invocation_timeout",
                "must be an exact multiple of 1ms",
            ));
        }
        let max_invocation_timeout_ms = validate_bounded_ms_timeout(
            "deploy.capability_ceiling",
            "max_invocation_timeout",
            self.max_invocation_timeout,
        )?;

        let ceiling = LocalCapabilityCeiling {
            allowed_env: self.allowed_env.clone(),
            allowed_node_group: self.allowed_node_group.clone(),
            allow_log: self.allow_log,
            allow_clock: self.allow_clock,
            allowed_kv_prefixes: self.allowed_kv_prefixes.clone(),
            allowed_http_hosts: self.allowed_http_hosts.clone(),
            allow_private_ips: self.allow_private_ips,
            allow_redirects: self.allow_redirects,
            max_memory_bytes: self.max_memory_bytes.as_u64(),
            max_invocation_timeout_ms,
            max_host_io_calls: self.max_host_io_calls,
            max_host_alloc_bytes: self.max_host_alloc_bytes.as_u64(),
            max_log_entries: self.max_log_entries,
            max_log_bytes: self.max_log_bytes.as_u64(),
            max_artifact_bytes: self.max_artifact_bytes.as_u64(),
            max_staging_bytes: self.max_staging_bytes.as_u64(),
            max_retained_artifacts: self.max_retained_artifacts,
        };
        ceiling.validate().map_err(|_| {
            ConfigError::conversion(
                "deploy.capability_ceiling",
                "capability ceiling validation failed (check bounds, allow_redirects, and allowlists)",
            )
        })?;
        Ok(ceiling)
    }
}

/// `[deploy]` 签名远程 WASM 发布与崩溃可恢复生命周期配置。
///
/// `admin_path` 在 TOML 中以空串 `""`（或 JSON `null` / 空环境变量）显式表示禁用部署管理端点（`None`），
/// 序列化 `None` 时固定写出 `""`，确保 TOML 往返不会重新启用已关闭的管理端点。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DeploySectionConfig {
    pub enabled: bool,
    pub state_dir: PathBuf,
    #[serde(default = "default_admin_path", with = "nullable_admin_path")]
    pub admin_path: Option<String>,
    pub max_deploy_body_bytes: HumanBytes,
    pub routes: Vec<DeployRouteMapping>,
    pub probe_timeout: HumanDuration,
    pub max_active_scopes: usize,
    pub max_scope_locks: usize,
    pub max_committed_history: usize,
    pub trust_root: DeployTrustRootSectionConfig,
    pub capability_ceiling: DeployCapabilityCeilingSectionConfig,
}

fn default_admin_path() -> Option<String> {
    Some(DEFAULT_DEPLOY_ENDPOINT_PATH.to_string())
}

impl Default for DeploySectionConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            state_dir: PathBuf::from(DEFAULT_DEPLOY_STATE_DIR),
            admin_path: default_admin_path(),
            max_deploy_body_bytes: HumanBytes::from_bytes(DEFAULT_MAX_DEPLOY_BODY_BYTES),
            routes: Vec::new(),
            probe_timeout: HumanDuration::from_duration(DEFAULT_PROBE_TIMEOUT),
            max_active_scopes: DEFAULT_MAX_ACTIVE_SCOPES,
            max_scope_locks: DEFAULT_MAX_SCOPE_LOCKS,
            max_committed_history: DEFAULT_MAX_COMMITTED_HISTORY,
            trust_root: DeployTrustRootSectionConfig::default(),
            capability_ceiling: DeployCapabilityCeilingSectionConfig::default(),
        }
    }
}

mod nullable_admin_path {
    use std::fmt;

    use serde::de::{self, Visitor};
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(
        value: &Option<String>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(path) => serializer.serialize_str(path),
            None => serializer.serialize_str(""),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<String>, D::Error> {
        struct AdminPathVisitor;

        impl<'de> Visitor<'de> for AdminPathVisitor {
            type Value = Option<String>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a deploy admin path string, empty string \"\", or null")
            }

            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(None)
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(None)
            }

            fn visit_some<D2: Deserializer<'de>>(
                self,
                deserializer: D2,
            ) -> Result<Self::Value, D2::Error> {
                deserialize(deserializer)
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                if v.trim().is_empty() {
                    Ok(None)
                } else {
                    Ok(Some(v.to_string()))
                }
            }
        }

        deserializer.deserialize_any(AdminPathVisitor)
    }
}

impl DeploySectionConfig {
    pub fn to_trust_root(&self) -> ConfigResult<LocalTrustRoot> {
        self.trust_root.to_local_trust_root()
    }

    pub fn to_capability_ceiling(&self) -> ConfigResult<LocalCapabilityCeiling> {
        self.capability_ceiling.to_local_capability_ceiling()
    }

    pub fn to_deploy_agent_config(
        &self,
        base_runtime_config: WasmRuntimeConfig,
    ) -> ConfigResult<DeployAgentConfig> {
        let _ = validate_bounded_ms_timeout("deploy", "probe_timeout", self.probe_timeout)?;
        let cfg = DeployAgentConfig::default()
            .with_base_runtime_config(base_runtime_config)
            .with_probe_timeout(self.probe_timeout.as_duration())
            .with_max_active_scopes(self.max_active_scopes)
            .with_max_scope_locks(self.max_scope_locks)
            .with_max_committed_history(self.max_committed_history);
        cfg.validate()
            .map_err(|_| ConfigError::conversion("deploy", "invalid DeployAgentConfig"))?;
        Ok(cfg)
    }

    pub fn to_worker_handler_config(&self) -> ConfigResult<DeployWorkerHandlerConfig> {
        let max_deploy_body_bytes = self
            .max_deploy_body_bytes
            .as_usize("deploy.max_deploy_body_bytes")
            .map_err(|r| ConfigError::validation("deploy", "max_deploy_body_bytes", r))?;
        let mut cfg = DeployWorkerHandlerConfig::new()
            .with_deploy_endpoint(self.admin_path.clone())
            .with_max_deploy_body_bytes(max_deploy_body_bytes);
        for (idx, route) in self.routes.iter().enumerate() {
            let scope = DeploymentScope::new(
                route.env.clone(),
                route.node_group.clone(),
                route.module_id.clone(),
            )
            .map_err(|_| {
                ConfigError::validation(
                    "deploy",
                    format!("routes[{idx}]"),
                    "invalid deployment scope identifiers",
                )
            })?;
            cfg = cfg.with_route(route.prefix.clone(), scope);
        }
        cfg.validate()
            .map_err(|_| ConfigError::conversion("deploy", "invalid DeployWorkerHandlerConfig"))?;
        Ok(cfg)
    }

    pub fn validate(&self, base_wasm: &WasmRuntimeConfig) -> ConfigResult<()> {
        if !self.enabled {
            return Ok(());
        }
        validate_safe_path("deploy", "state_dir", &self.state_dir)?;
        let _ = self.to_worker_handler_config()?;
        let _ = self.to_deploy_agent_config(base_wasm.clone())?;
        let _ = self.to_trust_root()?;
        let _ = self.to_capability_ceiling()?;
        Ok(())
    }
}

fn duration_whole_secs(
    section: &'static str,
    field: &str,
    duration: Duration,
    allow_zero: bool,
) -> ConfigResult<u64> {
    if !allow_zero && duration.is_zero() {
        return Err(ConfigError::validation(
            section,
            field,
            "must be at least 1s",
        ));
    }
    if duration.subsec_nanos() != 0 {
        return Err(ConfigError::validation(
            section,
            field,
            "must be a whole number of seconds",
        ));
    }
    Ok(duration.as_secs())
}
