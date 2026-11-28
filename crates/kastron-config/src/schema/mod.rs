pub mod cluster;
pub mod core;
pub mod deploy;
pub mod ipc;
pub mod openapi;
pub mod storage;
pub mod wasm;

use kastron::{
    AccessPolicy, ApiKeyHeaderSource, KastronConfig, LoggingConfig, OpenApiConfig, OpenApiInfo,
    ReloadConfig,
};
use kastron_cluster::{
    ClusterProtocolLimits, ClusterRevocationHub, ClusterTransportConfig, MasterClusterConfig,
    MasterTlsConfig, RevocationReader, WorkerClusterConfig, WorkerTlsConfig,
};
use kastron_deploy::{
    DeployAgentConfig, DeployWorkerHandlerConfig, LocalCapabilityCeiling, LocalTrustRoot,
};
use kastron_pilot_hx::{HxAuthPolicy, PilotConfig, RuntimeProfile, WalStorageConfig};
use kastron_plugin_ipc::PluginConfig;
use kastron_plugin_wasm::{PluginCapabilities, WasmRuntimeConfig};
use serde::{Deserialize, Serialize};

use crate::error::{ConfigError, ConfigResult};

pub use cluster::{
    ClusterProtocolLimitsSectionConfig, ClusterRoleChoice, ClusterSectionConfig,
    ClusterTransportSectionConfig, REQUIRED_CLUSTER_TRUST_DOMAIN, YamuxSectionConfig,
};
pub use core::{
    AuthConfig, DEFAULT_API_KEY_HEADER, DEFAULT_BIND_ADDR, DEFAULT_TOTP_HEADER, LogFormatChoice,
    LogLevelChoice, LoggingSectionConfig, MAX_LOG_QUEUE_CAPACITY, ReloadSectionConfig,
    ServerConfig, ServerPreset, TimeoutsConfig,
};
pub use deploy::{
    DEFAULT_DEPLOY_STATE_DIR, DEFAULT_MAX_DEPLOY_BODY_BYTES, DeployCapabilityCeilingSectionConfig,
    DeployRouteMapping, DeploySectionConfig, DeployTrustRootSectionConfig,
};
pub use ipc::{
    IpcPluginSectionConfig, IpcPrivilegeModeKind, IpcProtocolBudgetsConfig,
    IpcResourcePolicyConfig, IpcSectionConfig, IpcSupervisorConfig,
};
pub use openapi::{OpenApiDocsUiMode, OpenApiSectionConfig, OpenApiServerConfig};
pub use storage::{DEFAULT_SQLITE_DB_PATH, SqliteWalSectionConfig, StorageSectionConfig};
pub use wasm::{
    WasmAllocationStrategyKind, WasmCapabilitiesSectionConfig, WasmLimitsSectionConfig,
    WasmPoolingSectionConfig, WasmSectionConfig,
};

/// Kastron M0–M7 全模块统一声明式配置文件 Schema（对应 `kastron.toml` / `kastron.json`）。
///
/// 所有子结构体均启用 `#[serde(deny_unknown_fields)]`，防止字段拼写错误被静默忽略。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct KastronFileConfig {
    pub server: ServerConfig,
    pub timeouts: TimeoutsConfig,
    pub auth: AuthConfig,
    pub logging: LoggingSectionConfig,
    pub openapi: OpenApiSectionConfig,
    pub reload: ReloadSectionConfig,
    pub storage: StorageSectionConfig,
    pub wasm: WasmSectionConfig,
    pub ipc: IpcSectionConfig,
    pub cluster: ClusterSectionConfig,
    pub deploy: DeploySectionConfig,
}

impl KastronFileConfig {
    /// 按指定 `[server].preset` 快捷规格构造默认配置基线。
    pub fn with_preset(preset: ServerPreset) -> Self {
        Self {
            server: ServerConfig::from_preset(preset),
            timeouts: TimeoutsConfig::from_preset(preset),
            ..Self::default()
        }
    }

    /// 执行全模块字段校验与跨段不变量校验。
    pub fn validate(&self) -> ConfigResult<()> {
        self.server.validate(&self.timeouts)?;
        self.auth.validate()?;
        self.logging.validate()?;
        self.openapi.validate()?;
        self.reload.validate()?;
        self.storage.validate()?;
        self.wasm.validate()?;
        self.ipc.validate()?;
        self.cluster.validate()?;

        // 跨段校验 1：启用双因子 TOTP 且启用 SQLite WAL 时，强制窗口步长一致防止漂移。
        if self.auth.enabled
            && self.auth.require_totp
            && self.storage.sqlite_wal.enabled
            && self.auth.totp_window_steps != self.storage.sqlite_wal.totp_window_steps
        {
            return Err(ConfigError::validation(
                "auth",
                "totp_window_steps",
                format!(
                    "must match storage.sqlite_wal.totp_window_steps ({} != {}) when both auth.require_totp and storage.sqlite_wal are enabled",
                    self.auth.totp_window_steps, self.storage.sqlite_wal.totp_window_steps
                ),
            ));
        }

        // 跨段校验 2：启用远程部署时，以生效的 WASM 基础配置验证 DeployAgent 并核对集群角色/环境绑定。
        if self.deploy.enabled {
            let base_wasm = if self.wasm.enabled {
                self.wasm.to_wasm_runtime_config()?
            } else {
                WasmRuntimeConfig::default()
            };
            self.deploy.validate(&base_wasm)?;

            if self.cluster.enabled && self.cluster.role == ClusterRoleChoice::Worker {
                if self.deploy.capability_ceiling.allowed_env != self.cluster.env {
                    return Err(ConfigError::validation(
                        "deploy.capability_ceiling",
                        "allowed_env",
                        "must match cluster.env on a worker node",
                    ));
                }
                if self.deploy.capability_ceiling.allowed_node_group != self.cluster.node_group {
                    return Err(ConfigError::validation(
                        "deploy.capability_ceiling",
                        "allowed_node_group",
                        "must match cluster.node_group on a worker node",
                    ));
                }
            }
        }

        Ok(())
    }

    /// 转换为核心框架 [`KastronConfig`]。
    pub fn to_kastron_config(&self) -> ConfigResult<KastronConfig> {
        self.server.to_kastron_config(&self.timeouts)
    }

    /// 转换为通用单机运行规格 [`RuntimeProfile`]。
    pub fn to_runtime_profile(&self) -> ConfigResult<RuntimeProfile> {
        self.server.to_runtime_profile(&self.timeouts)
    }

    /// 转换为 API Key 请求头提取策略（`auth.enabled == false` 时返回 `Ok(None)`）。
    pub fn to_api_key_header_source(&self) -> ConfigResult<Option<ApiKeyHeaderSource>> {
        if !self.auth.enabled {
            return Ok(None);
        }
        Ok(Some(self.auth.to_api_key_header_source()?))
    }

    /// 转换为双因子鉴权策略（`auth.enabled == false` 时返回 `Ok(None)`）。
    pub fn to_hx_auth_policy(&self) -> ConfigResult<Option<HxAuthPolicy>> {
        if !self.auth.enabled {
            return Ok(None);
        }
        Ok(Some(self.auth.to_hx_auth_policy()?))
    }

    /// 转换为结构化日志订阅器配置（`logging.enabled == false` 时返回 `Ok(None)`）。
    pub fn to_logging_config(&self) -> ConfigResult<Option<LoggingConfig>> {
        if !self.logging.enabled {
            return Ok(None);
        }
        Ok(Some(self.logging.to_logging_config()?))
    }

    /// 转换为 OpenAPI 3.1 元信息（`openapi.enabled == false` 时返回 `Ok(None)`）。
    pub fn to_openapi_info(&self) -> ConfigResult<Option<OpenApiInfo>> {
        if !self.openapi.enabled {
            return Ok(None);
        }
        Ok(Some(self.openapi.to_openapi_info()?))
    }

    /// 转换为 OpenAPI 3.1 挂载配置，显式要求调用方传入 [`AccessPolicy`] 防止文档路由意外匿名暴露。
    pub fn to_openapi_config(&self, access: AccessPolicy) -> ConfigResult<Option<OpenApiConfig>> {
        if !self.openapi.enabled {
            return Ok(None);
        }
        Ok(Some(self.openapi.to_openapi_config(access)?))
    }

    /// 转换为热发布排空配置（`reload.enabled == false` 时返回 `Ok(None)`）。
    pub fn to_reload_config(&self) -> ConfigResult<Option<ReloadConfig>> {
        if !self.reload.enabled {
            return Ok(None);
        }
        Ok(Some(self.reload.to_reload_config()?))
    }

    /// 转换为单机 SQLite WAL 存储配置（`storage.sqlite_wal.enabled == false` 时返回 `Ok(None)`）。
    pub fn to_wal_storage_config(&self) -> ConfigResult<Option<WalStorageConfig>> {
        if !self.storage.sqlite_wal.enabled {
            return Ok(None);
        }
        Ok(Some(self.storage.sqlite_wal.to_wal_storage_config()?))
    }

    /// 转换为聚合试点配置（`storage.sqlite_wal.enabled == false` 时返回 `Ok(None)`）。
    pub fn to_pilot_config(&self) -> ConfigResult<Option<PilotConfig>> {
        if !self.storage.sqlite_wal.enabled {
            return Ok(None);
        }
        let profile = self.to_runtime_profile()?;
        Ok(Some(self.storage.sqlite_wal.to_pilot_config(profile)?))
    }

    /// 转换为 WASM 运行时配置（`wasm.enabled == false` 时返回 `Ok(None)`）。
    pub fn to_wasm_runtime_config(&self) -> ConfigResult<Option<WasmRuntimeConfig>> {
        if !self.wasm.enabled {
            return Ok(None);
        }
        Ok(Some(self.wasm.to_wasm_runtime_config()?))
    }

    /// 转换为 WASM 默认最小权限能力集合（`wasm.enabled == false` 时返回 `Ok(None)`）。
    pub fn to_wasm_default_capabilities(&self) -> ConfigResult<Option<PluginCapabilities>> {
        if !self.wasm.enabled {
            return Ok(None);
        }
        Ok(Some(self.wasm.to_default_capabilities()?))
    }

    /// 转换为受管 IPC 侧车插件配置列表（`ipc.enabled == false` 时返回 `Ok(None)`）。
    pub fn to_ipc_plugin_configs(&self) -> ConfigResult<Option<Vec<PluginConfig>>> {
        if !self.ipc.enabled {
            return Ok(None);
        }
        Ok(Some(self.ipc.to_plugin_configs()?))
    }

    /// 转换为集群双通道传输配置（`cluster.enabled == false` 时返回 `Ok(None)`）。
    pub fn to_cluster_transport_config(&self) -> ConfigResult<Option<ClusterTransportConfig>> {
        if !self.cluster.enabled {
            return Ok(None);
        }
        Ok(Some(self.cluster.to_transport_config()?))
    }

    /// 转换为集群线协议预算配置（`cluster.enabled == false` 时返回 `Ok(None)`）。
    pub fn to_cluster_protocol_limits(&self) -> ConfigResult<Option<ClusterProtocolLimits>> {
        if !self.cluster.enabled {
            return Ok(None);
        }
        Ok(Some(self.cluster.to_protocol_limits()?))
    }

    /// 转换为 Master 集群网关配置（`cluster.enabled == false` 时返回 `Ok(None)`）。
    pub fn to_master_cluster_config(
        &self,
        tls: MasterTlsConfig,
        revocation_hub: Option<ClusterRevocationHub>,
    ) -> ConfigResult<Option<MasterClusterConfig>> {
        if !self.cluster.enabled {
            return Ok(None);
        }
        Ok(Some(
            self.cluster.to_master_cluster_config(tls, revocation_hub)?,
        ))
    }

    /// 转换为零入站 Worker 客户端配置（`cluster.enabled == false` 时返回 `Ok(None)`）。
    pub fn to_worker_cluster_config(
        &self,
        tls: WorkerTlsConfig,
        revocation_reader: Option<RevocationReader>,
    ) -> ConfigResult<Option<WorkerClusterConfig>> {
        if !self.cluster.enabled {
            return Ok(None);
        }
        Ok(Some(
            self.cluster
                .to_worker_cluster_config(tls, revocation_reader)?,
        ))
    }

    /// 转换为 M7 本地独立发布信任根（`deploy.enabled == false` 时返回 `Ok(None)`）。
    pub fn to_deploy_trust_root(&self) -> ConfigResult<Option<LocalTrustRoot>> {
        if !self.deploy.enabled {
            return Ok(None);
        }
        Ok(Some(self.deploy.to_trust_root()?))
    }

    /// 转换为 M7 本地不可变能力上限（`deploy.enabled == false` 时返回 `Ok(None)`）。
    pub fn to_deploy_capability_ceiling(&self) -> ConfigResult<Option<LocalCapabilityCeiling>> {
        if !self.deploy.enabled {
            return Ok(None);
        }
        Ok(Some(self.deploy.to_capability_ceiling()?))
    }

    /// 转换为 M7 `DeployAgentConfig`（`deploy.enabled == false` 时返回 `Ok(None)`）。
    pub fn to_deploy_agent_config(&self) -> ConfigResult<Option<DeployAgentConfig>> {
        if !self.deploy.enabled {
            return Ok(None);
        }
        let base_wasm = if self.wasm.enabled {
            self.wasm.to_wasm_runtime_config()?
        } else {
            WasmRuntimeConfig::default()
        };
        Ok(Some(self.deploy.to_deploy_agent_config(base_wasm)?))
    }

    /// 转换为 M7 `DeployWorkerHandlerConfig`（`deploy.enabled == false` 时返回 `Ok(None)`）。
    pub fn to_deploy_worker_handler_config(
        &self,
    ) -> ConfigResult<Option<DeployWorkerHandlerConfig>> {
        if !self.deploy.enabled {
            return Ok(None);
        }
        Ok(Some(self.deploy.to_worker_handler_config()?))
    }
}
