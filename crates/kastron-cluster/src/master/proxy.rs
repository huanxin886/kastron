use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use bytes::Bytes;
use http::{HeaderMap, StatusCode};
use kastron::{KastronError, KastronResult, RawRequest};
use tokio::time::Instant;

use crate::error::ClusterError;
use crate::master::config::ClusterRouteConfig;
use crate::master::runtime::MasterCluster;
use crate::master::tunnel::TunnelDispatchInput;
use crate::protocol::{TunnelCaller, sanitize_request_header_map};

/// [`cluster_proxy_handler`] 返回的异步响应 Future 别名。
pub type ClusterProxyFuture =
    Pin<Box<dyn Future<Output = KastronResult<(StatusCode, HeaderMap, Bytes)>> + Send>>;

/// 构造可直接挂入 `KastronAppBuilder::route` 的方法内侧集群反向代理处理器。
pub fn cluster_proxy_handler(
    master: Arc<MasterCluster>,
    route_cfg: ClusterRouteConfig,
) -> impl Fn(RawRequest) -> ClusterProxyFuture + Clone + Send + Sync + 'static {
    move |req: RawRequest| {
        let master = Arc::clone(&master);
        let cfg = route_cfg.clone();
        Box::pin(async move { dispatch_kastron_raw_request(&master, &cfg, req).await })
    }
}

/// 在已有 `MasterCluster` 实例上桥接一次 Kastron `RawRequest`（覆盖 Critical #2 / High #11/#12/#13/#14）。
pub async fn dispatch_kastron_raw_request(
    master: &MasterCluster,
    route_cfg: &ClusterRouteConfig,
    req: RawRequest,
) -> KastronResult<(StatusCode, HeaderMap, Bytes)> {
    route_cfg.validate().map_err(|e| e.into_kastron_error())?;

    // 1. 先于头清洗与读体执行原始头支持矩阵检测（High #12）。
    master
        .support_matrix()
        .check_request(req.method(), req.headers())
        .map_err(|e| e.into_kastron_error())?;

    let request_timeout = route_cfg
        .request_timeout
        .unwrap_or(master.inner.transport.default_request_timeout);
    if request_timeout.is_zero() {
        return Err(ClusterError::Timeout {
            operation: "tunnel_request",
            timeout: request_timeout,
        }
        .into_kastron_error());
    }
    // 2. 单一绝对截止时间贯穿读体、选路、开流、写帧与读响应全链路（High #13）。
    let overall_deadline = Instant::now() + request_timeout;

    // 3. 在读取请求体之前先预留全局并发许可并校验定长上限（High #11）。
    let global_permit = master
        .try_acquire_global_inflight()
        .map_err(|e| e.into_kastron_error())?;
    let effective_body_limit = route_cfg
        .max_body_bytes
        .min(master.limits().max_body_bytes)
        .min(req.effective_hard_limit());
    let _ = req.check_content_length(effective_body_limit)?;

    let method = req.method().as_str().to_string();
    let forwarded_path = route_cfg.rewrite_path(req.uri().path());
    let query = req.uri().query().map(str::to_string);
    // 方向化请求头清洗：默认强剥离 Authorization/Cookie/x-api-key 等敏感入口凭据（Critical #2）。
    let headers = sanitize_request_header_map(req.headers(), &route_cfg.request_headers);
    let caller = req.caller().map(TunnelCaller::from_verified_caller);
    let idempotent = route_cfg.is_idempotent(&method);

    let (body, saw_trailers) = match tokio::time::timeout_at(
        overall_deadline,
        req.into_limited_bytes_with_trailers(effective_body_limit),
    )
    .await
    {
        Ok(Ok(res)) => res,
        Ok(Err(err)) => return Err(err),
        Err(_) => {
            return Err(KastronError::gateway_timeout(
                "request body read exceeded cluster deadline",
            )
            .with_code("cluster_gateway_timeout"));
        }
    };
    // High #C：即使请求头未预声明 Trailer/TE，真实 chunked 尾随 trailers 帧仍须按 L1 支持矩阵返回 501。
    if saw_trailers {
        master
            .support_matrix()
            .reject_trailers()
            .map_err(|e| e.into_kastron_error())?;
    }

    let input = TunnelDispatchInput {
        method: method.clone(),
        path: forwarded_path,
        query,
        headers,
        body,
        caller,
        timeout: Some(request_timeout),
        target_node: route_cfg.target_node.clone(),
        idempotent,
        request_headers: route_cfg.request_headers.clone(),
        response_headers: route_cfg.response_headers,
    };

    let response = master
        .dispatch_with_permit(input, global_permit, overall_deadline, request_timeout)
        .await
        .map_err(|e| e.into_kastron_error())?;
    response
        .into_http_parts_for_method(&method)
        .map_err(|e| e.into_kastron_error())
}
