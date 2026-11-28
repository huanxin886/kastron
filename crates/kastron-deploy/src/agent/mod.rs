//! 受控远程部署控制器、代际独立运行时、宿主边界拦截器、激活前探活与零修改 M4 集群桥接。

pub mod cluster_bridge;
pub mod controller;
pub(crate) mod generation;
pub mod probe;
pub mod provider;
pub(crate) mod recovery;
pub mod types;

pub use cluster_bridge::{
    DEFAULT_DEPLOY_ENDPOINT_PATH, DeployWorkerHandler, DeployWorkerHandlerConfig,
};
pub use controller::DeployAgent;
pub use probe::{
    DEFAULT_PROBE_TIMEOUT, HARD_MAX_PROBE_TIMEOUT, ProbeOutcome, run_activation_probe,
};
pub use provider::BoundaryEnforcingHostIoProvider;
pub use types::{
    ActiveSlotInfo, AgentRecoverySummary, DEFAULT_MAX_ACTIVE_SCOPES, DEFAULT_MAX_SCOPE_LOCKS,
    DeployAgentConfig, DeployRequest, HARD_MAX_ACTIVE_SCOPES, QuarantinedScope,
};
