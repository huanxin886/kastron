//! Master 集群运行时、L1 有限请求/响应业务隧道与 Kastron 路由网关集成。

mod config;
mod conn;
#[cfg(feature = "reload")]
mod module;
mod proxy;
mod runtime;
mod tunnel;

#[cfg(test)]
mod tests;

pub use config::{ClusterRouteConfig, MasterClusterConfig, SharedClusterListeners};
#[cfg(feature = "reload")]
pub use module::{MASTER_CLUSTER_SERVICE_KEY, MasterClusterModule};
pub use proxy::{ClusterProxyFuture, cluster_proxy_handler, dispatch_kastron_raw_request};
pub use runtime::{MasterCluster, MasterStats};
pub use tunnel::{TunnelDispatchInput, TunnelResponse};
