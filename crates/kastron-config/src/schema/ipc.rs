use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use kastron_plugin_ipc::{
    DEFAULT_ACTIVE_PROCESS_LIMIT, DEFAULT_MEMORY_LIMIT_BYTES, PluginBinarySpec, PluginConfig,
    PrivilegeMode, ProtocolBudgets, ResourcePolicy, SupervisorConfig,
};
use serde::{Deserialize, Serialize};

use crate::duration::{HumanBytes, HumanDuration};
use crate::error::{ConfigError, ConfigResult};
use crate::schema::core::validate_bounded_ms_timeout;

/// `[ipc]` 进程外沙箱插件侧车配置。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct IpcSectionConfig {
    pub enabled: bool,
    pub plugins: Vec<IpcPluginSectionConfig>,
}

impl IpcSectionConfig {
    pub fn validate(&self) -> ConfigResult<()> {
        if !self.enabled {
            return Ok(());
        }
        let _ = self.to_plugin_configs()?;
        Ok(())
    }

    pub fn to_plugin_configs(&self) -> ConfigResult<Vec<PluginConfig>> {
        let mut seen_ids = BTreeSet::new();
        let mut out = Vec::with_capacity(self.plugins.len());
        for (idx, plugin) in self.plugins.iter().enumerate() {
            if !seen_ids.insert(plugin.plugin_id.clone()) {
                return Err(ConfigError::validation(
                    "ipc",
                    format!("plugins[{idx}].plugin_id"),
                    "duplicate IPC plugin_id",
                ));
            }
            out.push(plugin.to_plugin_config()?);
        }
        Ok(out)
    }
}

/// `[[ipc.plugins]].privilege_mode` 侧车权限隔离模式。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpcPrivilegeModeKind {
    #[default]
    RestrictedCurrentUser,
    ExternalLowPrivilegeSid,
}

/// `[[ipc.plugins]]` 单个受管进程外插件配置。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IpcPluginSectionConfig {
    pub plugin_id: String,
    pub executable_path: PathBuf,
    #[serde(default)]
    pub expected_sha256: Option<String>,
    pub working_dir: PathBuf,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub privilege_mode: IpcPrivilegeModeKind,
    #[serde(default)]
    pub allowed_peer_sid: Option<String>,
    #[serde(default)]
    pub protocol_budgets: IpcProtocolBudgetsConfig,
    #[serde(default)]
    pub resource_policy: IpcResourcePolicyConfig,
    #[serde(default)]
    pub supervisor: IpcSupervisorConfig,
}

impl IpcPluginSectionConfig {
    pub fn to_plugin_config(&self) -> ConfigResult<PluginConfig> {
        let mut binary =
            PluginBinarySpec::new(self.executable_path.clone()).with_args(self.args.clone());
        if let Some(hex) = &self.expected_sha256 {
            let digest = decode_sha256_hex(hex).map_err(|reason| {
                ConfigError::validation("ipc", "plugins.expected_sha256", reason)
            })?;
            binary = binary.with_expected_sha256(digest);
        }

        let privilege = match self.privilege_mode {
            IpcPrivilegeModeKind::RestrictedCurrentUser => {
                if self.allowed_peer_sid.is_some() {
                    return Err(ConfigError::validation(
                        "ipc",
                        "plugins.allowed_peer_sid",
                        "allowed_peer_sid is only valid when privilege_mode = \"external_low_privilege_sid\"",
                    ));
                }
                PrivilegeMode::RestrictedCurrentUser
            }
            IpcPrivilegeModeKind::ExternalLowPrivilegeSid => {
                let sid = self.allowed_peer_sid.clone().ok_or_else(|| {
                    ConfigError::validation(
                        "ipc",
                        "plugins.allowed_peer_sid",
                        "required when privilege_mode = \"external_low_privilege_sid\"",
                    )
                })?;
                PrivilegeMode::ExternalLowPrivilegeSid { allowed_sid: sid }
            }
        };

        let resources = self
            .resource_policy
            .to_resource_policy(self.working_dir.clone())?;
        let budgets = self.protocol_budgets.to_protocol_budgets()?;
        let supervisor = self.supervisor.to_supervisor_config()?;

        let cfg = PluginConfig {
            plugin_id: self.plugin_id.clone(),
            binary,
            privilege,
            resources,
            budgets,
            supervisor,
        };
        cfg.validate()
            .map_err(|_| ConfigError::conversion("ipc", "invalid IPC plugin configuration"))?;
        Ok(cfg)
    }
}

/// `[[ipc.plugins]].protocol_budgets` IPC 线协议与并发预算配置。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct IpcProtocolBudgetsConfig {
    pub max_frame_bytes: HumanBytes,
    pub max_headers: usize,
    pub max_header_bytes: HumanBytes,
    pub max_body_bytes: HumanBytes,
    pub max_inflight: usize,
    pub max_queue: usize,
    pub handshake_timeout: HumanDuration,
    pub default_request_timeout: HumanDuration,
    pub allowed_request_headers: Vec<String>,
}

impl Default for IpcProtocolBudgetsConfig {
    fn default() -> Self {
        let d = ProtocolBudgets::default();
        Self {
            max_frame_bytes: HumanBytes::from_bytes(d.max_frame_bytes as u64),
            max_headers: d.max_headers,
            max_header_bytes: HumanBytes::from_bytes(d.max_header_bytes as u64),
            max_body_bytes: HumanBytes::from_bytes(d.max_body_bytes as u64),
            max_inflight: d.max_inflight,
            max_queue: d.max_queue,
            handshake_timeout: HumanDuration::from_duration(d.handshake_timeout),
            default_request_timeout: HumanDuration::from_duration(d.default_request_timeout),
            allowed_request_headers: d.allowed_request_headers,
        }
    }
}

impl IpcProtocolBudgetsConfig {
    pub fn to_protocol_budgets(&self) -> ConfigResult<ProtocolBudgets> {
        let max_frame_bytes = self
            .max_frame_bytes
            .as_usize("ipc.plugins.protocol_budgets.max_frame_bytes")
            .map_err(|r| ConfigError::validation("ipc", "protocol_budgets.max_frame_bytes", r))?;
        let max_header_bytes = self
            .max_header_bytes
            .as_usize("ipc.plugins.protocol_budgets.max_header_bytes")
            .map_err(|r| ConfigError::validation("ipc", "protocol_budgets.max_header_bytes", r))?;
        let max_body_bytes = self
            .max_body_bytes
            .as_usize("ipc.plugins.protocol_budgets.max_body_bytes")
            .map_err(|r| ConfigError::validation("ipc", "protocol_budgets.max_body_bytes", r))?;

        let _ = validate_bounded_ms_timeout(
            "ipc",
            "protocol_budgets.handshake_timeout",
            self.handshake_timeout,
        )?;
        let _ = validate_bounded_ms_timeout(
            "ipc",
            "protocol_budgets.default_request_timeout",
            self.default_request_timeout,
        )?;

        let budgets = ProtocolBudgets {
            max_frame_bytes,
            max_headers: self.max_headers,
            max_header_bytes,
            max_body_bytes,
            max_inflight: self.max_inflight,
            max_queue: self.max_queue,
            handshake_timeout: self.handshake_timeout.as_duration(),
            default_request_timeout: self.default_request_timeout.as_duration(),
            allowed_request_headers: self.allowed_request_headers.clone(),
        };
        budgets
            .validate()
            .map_err(|_| ConfigError::conversion("ipc", "invalid IPC protocol_budgets"))?;
        Ok(budgets)
    }
}

/// `[[ipc.plugins]].resource_policy` 插件进程环境变量与 Job Object 资源限制。
///
/// `memory_limit_bytes` 在 TOML 中以 `"0B"`（或 `0` / `"unlimited"` / JSON `null`）显式表示无限制（`None`），
/// 序列化 `None` 时固定写出 `"0B"`，确保 TOML 往返不会重新复活默认 `256MiB`。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct IpcResourcePolicyConfig {
    pub allowed_env: BTreeMap<String, String>,
    #[serde(default = "default_memory_limit_bytes", with = "nullable_memory_limit")]
    pub memory_limit_bytes: Option<HumanBytes>,
    pub active_process_limit: u32,
    pub inherit_stdio: bool,
}

fn default_memory_limit_bytes() -> Option<HumanBytes> {
    Some(HumanBytes::from_bytes(DEFAULT_MEMORY_LIMIT_BYTES as u64))
}

impl Default for IpcResourcePolicyConfig {
    fn default() -> Self {
        Self {
            allowed_env: BTreeMap::new(),
            memory_limit_bytes: default_memory_limit_bytes(),
            active_process_limit: DEFAULT_ACTIVE_PROCESS_LIMIT,
            inherit_stdio: false,
        }
    }
}

impl IpcResourcePolicyConfig {
    pub fn to_resource_policy(&self, working_dir: PathBuf) -> ConfigResult<ResourcePolicy> {
        let memory_limit_bytes = match self.memory_limit_bytes {
            Some(bytes) => Some(
                bytes
                    .as_usize("ipc.plugins.resource_policy.memory_limit_bytes")
                    .map_err(|r| {
                        ConfigError::validation("ipc", "resource_policy.memory_limit_bytes", r)
                    })?,
            ),
            None => None,
        };
        let policy = ResourcePolicy {
            working_dir,
            allowed_env: self.allowed_env.clone(),
            memory_limit_bytes,
            active_process_limit: self.active_process_limit,
            inherit_stdio: self.inherit_stdio,
        };
        policy
            .validate()
            .map_err(|_| ConfigError::conversion("ipc", "invalid IPC resource_policy"))?;
        Ok(policy)
    }
}

mod nullable_memory_limit {
    use std::fmt;

    use serde::de::{self, Visitor};
    use serde::{Deserializer, Serializer};

    use crate::duration::HumanBytes;

    pub fn serialize<S: Serializer>(
        value: &Option<HumanBytes>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(bytes) => serializer.serialize_str(&bytes.to_string()),
            None => serializer.serialize_str("0B"),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<HumanBytes>, D::Error> {
        struct MemoryLimitVisitor;

        impl<'de> Visitor<'de> for MemoryLimitVisitor {
            type Value = Option<HumanBytes>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(
                    "a byte size string (e.g. \"256MiB\"), non-negative integer bytes, or \"0B\"/0/null for unlimited",
                )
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

            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                if v == 0 {
                    Ok(None)
                } else {
                    Ok(Some(HumanBytes(v)))
                }
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                if v < 0 {
                    return Err(E::custom("memory_limit_bytes cannot be negative"));
                }
                self.visit_u64(v as u64)
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                let trimmed = v.trim();
                if trimmed.is_empty()
                    || trimmed.eq_ignore_ascii_case("unlimited")
                    || trimmed.eq_ignore_ascii_case("none")
                    || trimmed.eq_ignore_ascii_case("null")
                {
                    return Ok(None);
                }
                let parsed = HumanBytes::parse_str(trimmed).map_err(E::custom)?;
                if parsed.as_u64() == 0 {
                    Ok(None)
                } else {
                    Ok(Some(parsed))
                }
            }
        }

        deserializer.deserialize_any(MemoryLimitVisitor)
    }
}

/// `[[ipc.plugins]].supervisor` 侧车监督器心跳、退避重启与熔断配置。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct IpcSupervisorConfig {
    pub heartbeat_interval: HumanDuration,
    pub heartbeat_timeout: HumanDuration,
    pub restart_backoff_initial: HumanDuration,
    pub restart_backoff_max: HumanDuration,
    pub restart_backoff_multiplier: u32,
    pub circuit_window: HumanDuration,
    pub circuit_failure_threshold: u32,
    pub circuit_cooldown: HumanDuration,
    pub shutdown_grace: HumanDuration,
    pub session_token_ttl: HumanDuration,
}

impl Default for IpcSupervisorConfig {
    fn default() -> Self {
        let d = SupervisorConfig::default();
        Self {
            heartbeat_interval: HumanDuration::from_duration(d.heartbeat_interval),
            heartbeat_timeout: HumanDuration::from_duration(d.heartbeat_timeout),
            restart_backoff_initial: HumanDuration::from_duration(d.restart_backoff_initial),
            restart_backoff_max: HumanDuration::from_duration(d.restart_backoff_max),
            restart_backoff_multiplier: d.restart_backoff_multiplier,
            circuit_window: HumanDuration::from_duration(d.circuit_window),
            circuit_failure_threshold: d.circuit_failure_threshold,
            circuit_cooldown: HumanDuration::from_duration(d.circuit_cooldown),
            shutdown_grace: HumanDuration::from_duration(d.shutdown_grace),
            session_token_ttl: HumanDuration::from_duration(d.session_token_ttl),
        }
    }
}

impl IpcSupervisorConfig {
    pub fn to_supervisor_config(&self) -> ConfigResult<SupervisorConfig> {
        let hb_interval_ms = validate_bounded_ms_timeout(
            "ipc",
            "supervisor.heartbeat_interval",
            self.heartbeat_interval,
        )?;
        let hb_timeout_ms = validate_bounded_ms_timeout(
            "ipc",
            "supervisor.heartbeat_timeout",
            self.heartbeat_timeout,
        )?;
        if hb_timeout_ms <= hb_interval_ms {
            return Err(ConfigError::validation(
                "ipc",
                "supervisor.heartbeat_timeout",
                "must strictly exceed supervisor.heartbeat_interval at millisecond precision",
            ));
        }
        let backoff_init_ms = validate_bounded_ms_timeout(
            "ipc",
            "supervisor.restart_backoff_initial",
            self.restart_backoff_initial,
        )?;
        let backoff_max_ms = validate_bounded_ms_timeout(
            "ipc",
            "supervisor.restart_backoff_max",
            self.restart_backoff_max,
        )?;
        if backoff_max_ms < backoff_init_ms {
            return Err(ConfigError::validation(
                "ipc",
                "supervisor.restart_backoff_max",
                "must be >= supervisor.restart_backoff_initial at millisecond precision",
            ));
        }
        let _ =
            validate_bounded_ms_timeout("ipc", "supervisor.circuit_window", self.circuit_window)?;
        let _ = validate_bounded_ms_timeout(
            "ipc",
            "supervisor.circuit_cooldown",
            self.circuit_cooldown,
        )?;
        let _ =
            validate_bounded_ms_timeout("ipc", "supervisor.shutdown_grace", self.shutdown_grace)?;
        let _ = validate_bounded_ms_timeout(
            "ipc",
            "supervisor.session_token_ttl",
            self.session_token_ttl,
        )?;

        let cfg = SupervisorConfig {
            heartbeat_interval: self.heartbeat_interval.as_duration(),
            heartbeat_timeout: self.heartbeat_timeout.as_duration(),
            restart_backoff_initial: self.restart_backoff_initial.as_duration(),
            restart_backoff_max: self.restart_backoff_max.as_duration(),
            restart_backoff_multiplier: self.restart_backoff_multiplier,
            circuit_window: self.circuit_window.as_duration(),
            circuit_failure_threshold: self.circuit_failure_threshold,
            circuit_cooldown: self.circuit_cooldown.as_duration(),
            shutdown_grace: self.shutdown_grace.as_duration(),
            session_token_ttl: self.session_token_ttl.as_duration(),
        };
        cfg.validate()
            .map_err(|_| ConfigError::conversion("ipc", "invalid IPC supervisor configuration"))?;
        Ok(cfg)
    }
}

fn decode_sha256_hex(hex: &str) -> Result<[u8; 32], String> {
    if hex.len() != 64 {
        return Err("expected 64-character lowercase hex SHA-256 digest".to_string());
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; 32];
    for idx in 0..32 {
        let hi = decode_lower_nibble(bytes[idx * 2])?;
        let lo = decode_lower_nibble(bytes[idx * 2 + 1])?;
        out[idx] = (hi << 4) | lo;
    }
    Ok(out)
}

fn decode_lower_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err("expected lowercase hexadecimal characters (0-9, a-f)".to_string()),
    }
}
