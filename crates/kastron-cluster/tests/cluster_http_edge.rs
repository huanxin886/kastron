//! `kastron-cluster` HTTP/1.1 边缘协议边界与方向化头白名单端到端集成测试（High #C + Medium #2）。
//!
//! 覆盖：
//! - 真实原始 TCP 发送无预声明 `Trailer`/`TE` 头的 `Transfer-Encoding: chunked` 尾随 trailers 请求，
//!   验证 `RawRequest::into_limited_bytes_with_trailers` 精准拦截并返回 `501 Not Implemented`
//!   （绝不进入 Worker 隧道、不破坏后续正常请求）；
//! - 路由显式白名单 `RequestHeaderPolicy::strict().with_allowed_sensitive_headers(["x-api-key"])`
//!   放行指定敏感头完整抵达 Worker，同时未授权的 `Authorization`/`Cookie`/`X-Forwarded-User`
//!   及永久禁止的 `x-kastron-*`/动态 `Connection` 逐跳头仍 100% 剥离。

#![forbid(unsafe_code)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use kastron::{AccessPolicy, KastronAppBuilder, RouteSpec};
use kastron_cluster::{
    ClusterRouteConfig, MasterCluster, MasterClusterConfig, RequestHeaderPolicy, WorkerClient,
    WorkerClusterConfig, WorkerHandler, WorkerHandlerFuture, WorkerRequestContext,
    WorkerTunnelRequest, WorkerTunnelResponse, cluster_proxy_handler,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use common::{
    RunningTcpServer, TestClusterPki, default_worker_routes, ephemeral_loopback,
    fast_transport_config, send_http,
};

struct HeaderEchoHandler {
    handled: Arc<AtomicUsize>,
}

impl WorkerHandler for HeaderEchoHandler {
    fn handle(
        &self,
        _ctx: WorkerRequestContext,
        req: WorkerTunnelRequest,
    ) -> WorkerHandlerFuture<'_> {
        let handled = Arc::clone(&self.handled);
        Box::pin(async move {
            handled.fetch_add(1, Ordering::AcqRel);
            let payload = serde_json::json!({
                "path": req.path,
                "body": String::from_utf8_lossy(&req.body),
                "headers": req.headers,
            });
            WorkerTunnelResponse::ok(Bytes::from(payload.to_string()))
                .with_header("content-type", "application/json")
        })
    }
}

async fn send_raw_http_bytes(addr: std::net::SocketAddr, raw: &[u8]) -> (u16, String) {
    tokio::time::timeout(Duration::from_secs(5), async move {
        let mut tcp = TcpStream::connect(addr).await.expect("connect kastron tcp");
        let _ = tcp.write_all(raw).await;
        let _ = tcp.flush().await;
        let mut resp = Vec::new();
        tcp.read_to_end(&mut resp).await.expect("read raw response");
        let text = String::from_utf8_lossy(&resp).into_owned();
        let status = text
            .lines()
            .next()
            .expect("status line")
            .split_whitespace()
            .nth(1)
            .expect("status code")
            .parse::<u16>()
            .expect("numeric status");
        (status, text)
    })
    .await
    .expect("raw tcp http exchange timeout")
}

/// High #C：真实原始 TCP 发送无预声明 `Trailer`/`TE` 头的 `chunked` 尾随 trailers 请求，
/// 验证网关在体解码期精准识别并返回 `501 Not Implemented`，绝不进入 Worker 隧道。
#[tokio::test]
async fn raw_tcp_undeclared_chunked_trailers_rejected_with_501_without_entering_tunnel() {
    let pki = TestClusterPki::new();
    let (_wb, w_mat) = pki.issue_worker_material("worker-chunked-trailer");
    let master = Arc::new(
        MasterCluster::bind(
            MasterClusterConfig::new(
                ephemeral_loopback(),
                ephemeral_loopback(),
                pki.master_tls_config(),
            )
            .with_revocation_hub(pki.hub.clone())
            .with_transport(fast_transport_config()),
        )
        .await
        .expect("bind master"),
    );

    let handled = Arc::new(AtomicUsize::new(0));
    let worker = WorkerClient::start(
        WorkerClusterConfig::new(
            master.control_addr(),
            master.data_addr(),
            pki.worker_tls_config(w_mat),
            "worker-chunked-trailer",
        )
        .with_routes(default_worker_routes())
        .with_transport(fast_transport_config()),
        Arc::new(HeaderEchoHandler {
            handled: Arc::clone(&handled),
        }),
    )
    .expect("start worker");
    worker.wait_active(Duration::from_secs(3)).await.unwrap();

    let route_cfg = ClusterRouteConfig::default().with_path_prefix_strip("/cluster");
    let app = KastronAppBuilder::new()
        .route(
            RouteSpec::post("edge.echo", "/cluster/v1/echo", AccessPolicy::public()),
            cluster_proxy_handler(Arc::clone(&master), route_cfg),
        )
        .build()
        .expect("build app");
    let server = RunningTcpServer::spawn(app).await;

    // 1. 原始 TCP 发送 chunked 请求，刻意不含 Trailer/TE 头，但在 0\r\n 后附带真实尾随 trailer 行
    let undeclared_trailer_req = concat!(
        "POST /cluster/v1/echo HTTP/1.1\r\n",
        "Host: 127.0.0.1\r\n",
        "Connection: close\r\n",
        "Transfer-Encoding: chunked\r\n",
        "\r\n",
        "5\r\n",
        "hello\r\n",
        "0\r\n",
        "X-Undeclared-Checksum: deadbeef\r\n",
        "\r\n",
    );
    let (status, raw_resp) =
        send_raw_http_bytes(server.addr, undeclared_trailer_req.as_bytes()).await;
    assert_eq!(
        status, 501,
        "undeclared chunked trailers must be rejected with 501; raw={raw_resp}"
    );
    assert_eq!(
        handled.load(Ordering::Acquire),
        0,
        "chunked request with trailers must never reach worker"
    );

    // 2. 无 trailers 的正常 chunked 请求必须成功 200 OK，证明通道完好无损
    let clean_chunked_req = concat!(
        "POST /cluster/v1/echo HTTP/1.1\r\n",
        "Host: 127.0.0.1\r\n",
        "Connection: close\r\n",
        "Transfer-Encoding: chunked\r\n",
        "\r\n",
        "5\r\n",
        "hello\r\n",
        "0\r\n",
        "\r\n",
    );
    let (ok_status, ok_raw) = send_raw_http_bytes(server.addr, clean_chunked_req.as_bytes()).await;
    assert_eq!(ok_status, 200, "clean chunked must succeed; raw={ok_raw}");
    assert!(ok_raw.contains("\"body\":\"hello\""));
    assert_eq!(handled.load(Ordering::Acquire), 1);

    server.shutdown().await;
    worker.shutdown().await;
    master.shutdown().await;
}

/// Medium #2：路由显式白名单放行指定敏感头完整抵达 Worker，其余敏感头与永久禁止头仍 100% 剥离。
#[tokio::test]
async fn explicit_route_whitelist_forwards_authorized_sensitive_header_while_stripping_others() {
    let pki = TestClusterPki::new();
    let (_wb, w_mat) = pki.issue_worker_material("worker-whitelist");
    let master = Arc::new(
        MasterCluster::bind(
            MasterClusterConfig::new(
                ephemeral_loopback(),
                ephemeral_loopback(),
                pki.master_tls_config(),
            )
            .with_revocation_hub(pki.hub.clone())
            .with_transport(fast_transport_config()),
        )
        .await
        .expect("bind master"),
    );

    let handled = Arc::new(AtomicUsize::new(0));
    let worker = WorkerClient::start(
        WorkerClusterConfig::new(
            master.control_addr(),
            master.data_addr(),
            pki.worker_tls_config(w_mat),
            "worker-whitelist",
        )
        .with_routes(default_worker_routes())
        .with_transport(fast_transport_config()),
        Arc::new(HeaderEchoHandler {
            handled: Arc::clone(&handled),
        }),
    )
    .expect("start worker");
    worker.wait_active(Duration::from_secs(3)).await.unwrap();

    // 路由 A：显式授权透传 x-api-key（同时试图放行 x-kastron-bad 与 connection 也绝不会被允许）
    let whitelisted_cfg = ClusterRouteConfig::default()
        .with_path_prefix_strip("/cluster")
        .with_request_header_policy(
            RequestHeaderPolicy::strict()
                .with_allowed_sensitive_headers(["x-api-key", "x-kastron-bad"]),
        );
    // 路由 B：默认严格策略（全剥离所有敏感头）
    let strict_cfg = ClusterRouteConfig::default().with_path_prefix_strip("/cluster");

    let app = KastronAppBuilder::new()
        .route(
            RouteSpec::get("edge.allow", "/cluster/v1/allow", AccessPolicy::public()),
            cluster_proxy_handler(Arc::clone(&master), whitelisted_cfg),
        )
        .route(
            RouteSpec::get("edge.strict", "/cluster/v1/strict", AccessPolicy::public()),
            cluster_proxy_handler(Arc::clone(&master), strict_cfg),
        )
        .build()
        .expect("build app");
    let server = RunningTcpServer::spawn(app).await;

    let req_headers = [
        ("X-Api-Key", "partner-key-999"),
        ("Authorization", "Bearer top-secret"),
        ("Cookie", "sid=top-secret"),
        ("X-Forwarded-User", "forged-admin"),
        ("X-Kastron-Bad", "forged-internal"),
        ("Connection", "x-dyn-hop"),
        ("X-Dyn-Hop", "must-strip"),
        ("X-Trace", "trace-1"),
    ];

    // 1. 白名单路由：x-api-key 与 x-trace 完整抵达 Worker，其余敏感头/逐跳头/x-kastron-* 100% 剥离
    let r_allow = send_http(server.addr, "GET", "/cluster/v1/allow", &req_headers, b"").await;
    assert_eq!(r_allow.status, 200);
    let allow_headers = r_allow.json()["headers"].as_array().unwrap().clone();
    let has_pair = |arr: &[serde_json::Value], k: &str, v: &str| {
        arr.iter()
            .any(|item| item[0].as_str() == Some(k) && item[1].as_str() == Some(v))
    };
    let has_key =
        |arr: &[serde_json::Value], k: &str| arr.iter().any(|item| item[0].as_str() == Some(k));
    assert!(
        has_pair(&allow_headers, "x-api-key", "partner-key-999"),
        "whitelisted x-api-key must reach worker: {allow_headers:?}"
    );
    assert!(has_pair(&allow_headers, "x-trace", "trace-1"));
    for forbidden in [
        "authorization",
        "cookie",
        "x-forwarded-user",
        "x-kastron-bad",
        "x-dyn-hop",
        "connection",
    ] {
        assert!(
            !has_key(&allow_headers, forbidden),
            "forbidden header `{forbidden}` must be stripped: {allow_headers:?}"
        );
    }

    // 2. 默认严格路由：x-api-key 也必须被剥离，仅普通业务头 x-trace 到达 Worker
    let r_strict = send_http(server.addr, "GET", "/cluster/v1/strict", &req_headers, b"").await;
    assert_eq!(r_strict.status, 200);
    let strict_headers = r_strict.json()["headers"].as_array().unwrap().clone();
    assert!(!has_key(&strict_headers, "x-api-key"));
    assert!(!has_key(&strict_headers, "authorization"));
    assert!(has_pair(&strict_headers, "x-trace", "trace-1"));
    assert_eq!(handled.load(Ordering::Acquire), 2);

    server.shutdown().await;
    worker.shutdown().await;
    master.shutdown().await;
}
