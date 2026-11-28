//! 独立节点目录、跨代唯一吊销中心与强会话所有权管理模块。

mod entries;
mod hub;
mod scheduler;
mod store;
mod types;

#[cfg(test)]
mod tests;

pub use hub::ClusterRevocationHub;
pub use store::NodeDirectory;
pub use types::{
    ActivatedSession, ChannelRegistration, ControlDeliveryStatus, DirectoryConfig, DispatchLease,
    NodeHealthMetrics, NodeSessionSummary, PairOutcome, RevocationReport, RouteAuthorizationPolicy,
    SessionEpoch, SessionId, SessionState, SessionTeardown,
};
