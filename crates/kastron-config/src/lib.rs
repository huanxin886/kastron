//! Kastron M0–M7 全模块统一声明式配置加载与强校验库。
//!
//! 本 crate 独立于根 `kastron` 核心框架，提供：
//! - 严格无歧义的人性化时长（[`HumanDuration`]）与字节大小（[`HumanBytes`]）反序列化；
//! - 覆盖 `[server]`、`[timeouts]`、`[auth]`、`[logging]`、`[openapi]`、`[reload]`、
//!   `[storage.sqlite_wal]`、`[wasm]`、`[ipc]`、`[cluster]`、`[deploy]` 全模块 Schema（全员 `deny_unknown_fields`）；
//! - 严格分层加载优先级：默认值 → `[server].preset` 快捷预设 → TOML/JSON 显式字段 → `KASTRON__*` 环境变量覆盖 → 全量跨段 `validate()`；
//! - 面向 M0–M7 真实运行时配置结构体的强类型转换方法。

#![forbid(unsafe_code)]

pub mod duration;
mod env_schema;
pub mod error;
pub mod loader;
mod parser;
pub mod schema;

#[cfg(test)]
mod tests;

pub use duration::{HumanBytes, HumanDuration};
pub use error::{ConfigError, ConfigResult, is_sensitive_key, redact_for_key, sanitize_file_name};
pub use loader::{ConfigFormat, ConfigLoader, DEFAULT_ENV_PREFIX, MAX_CONFIG_FILE_BYTES};
pub use schema::{
    AuthConfig, ClusterProtocolLimitsSectionConfig, ClusterRoleChoice, ClusterSectionConfig,
    ClusterTransportSectionConfig, DEFAULT_API_KEY_HEADER, DEFAULT_BIND_ADDR,
    DEFAULT_DEPLOY_STATE_DIR, DEFAULT_MAX_DEPLOY_BODY_BYTES, DEFAULT_SQLITE_DB_PATH,
    DEFAULT_TOTP_HEADER, DeployCapabilityCeilingSectionConfig, DeployRouteMapping,
    DeploySectionConfig, DeployTrustRootSectionConfig, IpcPluginSectionConfig,
    IpcPrivilegeModeKind, IpcProtocolBudgetsConfig, IpcResourcePolicyConfig, IpcSectionConfig,
    IpcSupervisorConfig, KastronFileConfig, LogFormatChoice, LogLevelChoice, LoggingSectionConfig,
    MAX_LOG_QUEUE_CAPACITY, OpenApiDocsUiMode, OpenApiSectionConfig, OpenApiServerConfig,
    REQUIRED_CLUSTER_TRUST_DOMAIN, ReloadSectionConfig, ServerConfig, ServerPreset,
    SqliteWalSectionConfig, StorageSectionConfig, TimeoutsConfig, WasmAllocationStrategyKind,
    WasmCapabilitiesSectionConfig, WasmLimitsSectionConfig, WasmPoolingSectionConfig,
    WasmSectionConfig, YamuxSectionConfig,
};
