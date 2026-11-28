//! `kastron-cluster` 真实环回 mTLS 1.3 + 双 TLS-TCP/Yamux 端到端集成测试（C1、C2、C3）。
//!
//! 覆盖：
//! - C1：双连接原子激活 + 真实 TCP `KastronServer`（`AuthGate` 401 短路 + `RawRequest` 413 限额
//!   不断连 + 多值头保留 + `TunnelCaller` 透传 + `SupportMatrix` 明确拒收 Upgrade/SSE/Trailers）；
//! - C2a：活跃在途三步即时热吊销（按 `node_id` 与按 `cert_sha256` 两种维度），验证在途流毫秒级强断、
//!   旧目录句柄快照即时失效与新派发返 503、已吊销证书 mTLS 重连握手被拒；
//! - C2b：待激活半配对态热吊销，验证仅建控制通道期间触发吊销后业务通道到达时被拒绝不激活；
//! - C3：同一 `NodeId` 重复接入 `Session-1` / `Session-2`，验证 `Session-1` 迟到关闭/超时
//!   绝不误摘除 `Session-2`，业务持续正常服务。

#![forbid(unsafe_code)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use kastron::{AccessPolicy, KastronAppBuilder, RouteSpec, StaticTokenVerifier, VerifiedCaller};
use kastron_cluster::{
    ChannelKind, CloseReason, ClusterError, ClusterRouteConfig, ControlFrame, DynamicTlsMaterial,
    MasterCluster, MasterClusterConfig, SessionId, SupportMatrix, TunnelDispatchInput,
    WorkerClient, WorkerClusterConfig, WorkerHandler, WorkerHandlerFuture, WorkerRequestContext,
    WorkerState, WorkerTunnelRequest, WorkerTunnelResponse, YamuxChannelConfig, YamuxDriver,
    cluster_proxy_handler, extract_node_identity, read_control_frame_timeout,
    write_control_frame_timeout,
};
use tokio::net::TcpStream;
use tokio::sync::Notify;

use common::{
    DEFAULT_ENV, RunningTcpServer, TestClusterPki, default_master_server_name,
    default_worker_routes, ephemeral_loopback, fast_transport_config, send_http, wait_until,
};

struct C1GatewayHandler {
    handled: Arc<AtomicUsize>,
}

impl WorkerHandler for C1GatewayHandler {
    fn handle(
        &self,
        _ctx: WorkerRequestContext,
        req: WorkerTunnelRequest,
    ) -> WorkerHandlerFuture<'_> {
        let handled = Arc::clone(&self.handled);
        Box::pin(async move {
            handled.fetch_add(1, Ordering::AcqRel);
            let caller_sub = req
                .caller
                .as_ref()
                .map(|c| c.subject.as_str())
                .unwrap_or("anon");
            let x_multi: Vec<&str> = req
                .headers
                .iter()
                .filter(|(k, _)| k == "x-multi")
                .map(|(_, v)| v.as_str())
                .collect();
            let leaked_sensitive: Vec<&str> = req
                .headers
                .iter()
                .filter(|(k, _)| {
                    k.starts_with("x-kastron-")
                        || matches!(
                            k.as_str(),
                            "authorization"
                                | "proxy-authorization"
                                | "cookie"
                                | "x-api-key"
                                | "x-forwarded-user"
                                | "x-auth-user"
                                | "x-remote-user"
                        )
                })
                .map(|(k, _)| k.as_str())
                .collect();
            let payload = serde_json::json!({
                "method": req.method,
                "path": req.path,
                "query": req.query,
                "caller": caller_sub,
                "body_len": req.body.len(),
                "x_multi": x_multi,
                "leaked_sensitive": leaked_sensitive,
            });
            WorkerTunnelResponse::ok(Bytes::from(payload.to_string()))
                .with_header("content-type", "application/json")
                // 故意伪造冲突 Content-Length，验证网关剥离并重算真实长度（High #14）
                .with_header("content-length", "99999")
                .with_header("set-cookie", "k1=v1; Path=/")
                .with_header("set-cookie", "k2=v2; HttpOnly")
                .with_header("x-multi-resp", "r1")
                .with_header("x-multi-resp", "r2")
                .with_header("x-kastron-forged", "must-strip")
        })
    }
}

/// C1：零入站 Worker 双通道原子激活 + 真实 TCP `KastronServer`（AuthGate 401 + 413 + 多值头 + SupportMatrix）。
#[tokio::test]
async fn c1_dual_channel_atomic_activation_and_real_tcp_kastron_server_tunnel() {
    let pki = TestClusterPki::new();
    let (_w_bundle, w_material) = pki.issue_worker_material("worker-c1");

    let master_cfg = MasterClusterConfig::new(
        ephemeral_loopback(),
        ephemeral_loopback(),
        pki.master_tls_config(),
    )
    .with_transport(fast_transport_config())
    .with_support_matrix(SupportMatrix::v1_frozen().with_upgrade_status(426));
    let master = Arc::new(MasterCluster::bind(master_cfg).await.expect("bind master"));

    let handled = Arc::new(AtomicUsize::new(0));
    let worker_cfg = WorkerClusterConfig::new(
        master.control_addr(),
        master.data_addr(),
        pki.worker_tls_config(w_material),
        "worker-c1",
    )
    .with_routes(default_worker_routes())
    .with_transport(fast_transport_config());
    let worker = WorkerClient::start(
        worker_cfg,
        Arc::new(C1GatewayHandler {
            handled: Arc::clone(&handled),
        }),
    )
    .expect("start worker");

    let session_id = worker
        .wait_active(Duration::from_secs(3))
        .await
        .expect("worker atomic activation");
    assert_eq!(master.stats().active_nodes, 1);
    assert_eq!(
        master
            .directory()
            .get_node("worker-c1")
            .expect("node in directory")
            .session_id,
        session_id
    );

    // 构造真实 TCP KastronServer（配方法内侧 AuthGate 与小体限额验证 413 不断连）
    let caller = VerifiedCaller::new("svc-gateway-user", "bearer")
        .with_log_subject("svc-gateway-user")
        .with_scopes(["orders:write"]);
    let verifier = StaticTokenVerifier::bearer("bearer").with_caller("valid-token", caller);
    let route_cfg = ClusterRouteConfig::default()
        .with_path_prefix_strip("/cluster")
        .with_max_body_bytes(256)
        .with_allow_response_set_cookie(true);
    let strict_cookie_cfg = ClusterRouteConfig::default()
        .with_path_prefix_strip("/cluster")
        .with_max_body_bytes(256);

    let app = KastronAppBuilder::new()
        .auth_verifier("bearer", verifier)
        .route(
            RouteSpec::post(
                "cluster.orders",
                "/cluster/v1/orders",
                AccessPolicy::protected("bearer"),
            )
            .max_body_bytes(256),
            cluster_proxy_handler(Arc::clone(&master), route_cfg),
        )
        .route(
            RouteSpec::get(
                "cluster.events",
                "/cluster/v1/events",
                AccessPolicy::protected("bearer"),
            ),
            cluster_proxy_handler(Arc::clone(&master), strict_cookie_cfg),
        )
        .build()
        .expect("build kastron app");
    let server = RunningTcpServer::spawn(app).await;

    // 1. 缺鉴权凭据必须在方法内侧 AuthGate 401 短路，绝不触达 Worker
    let unauth = send_http(server.addr, "POST", "/cluster/v1/orders", &[], b"hi").await;
    assert_eq!(unauth.status, 401);
    assert!(unauth.header("www-authenticate").is_some());
    assert_eq!(handled.load(Ordering::Acquire), 0);

    // 2. 合法鉴权 + 入口凭据/敏感头（Authorization/Cookie/X-Api-Key/Proxy-Authorization/X-Forwarded-User）
    //    必须 100% 剥离绝不透传到 Worker（Critical #2），且伪造 Content-Length: 99999 被网关安全重算（High #14）
    let ok = send_http(
        server.addr,
        "POST",
        "/cluster/v1/orders?region=cn",
        &[
            ("Authorization", "Bearer valid-token"),
            ("Cookie", "session=topsecret"),
            ("X-Api-Key", "raw-api-key"),
            ("Proxy-Authorization", "Basic Zm9vOmJhcg=="),
            ("X-Forwarded-User", "forged-admin"),
            ("X-Multi", "m1"),
            ("X-Multi", "m2"),
            ("X-Kastron-Spoof", "evil"),
        ],
        b"order-payload",
    )
    .await;
    assert_eq!(ok.status, 200);
    assert_eq!(
        ok.header("content-length"),
        Some(ok.body.len().to_string().as_str()),
        "gateway must override forged upstream Content-Length with real body length"
    );
    assert_eq!(
        ok.headers_all("set-cookie"),
        vec!["k1=v1; Path=/", "k2=v2; HttpOnly"]
    );
    assert_eq!(ok.headers_all("x-multi-resp"), vec!["r1", "r2"]);
    assert!(ok.header("x-kastron-forged").is_none());
    let json = ok.json();
    assert_eq!(json["path"], "/v1/orders");
    assert_eq!(json["query"], "region=cn");
    assert_eq!(json["caller"], "svc-gateway-user");
    assert_eq!(json["body_len"], 13);
    assert_eq!(json["x_multi"], serde_json::json!(["m1", "m2"]));
    assert_eq!(json["leaked_sensitive"], serde_json::json!([]));
    assert_eq!(handled.load(Ordering::Acquire), 1);

    // 3. 超限请求体返回 413 Payload Too Large，且绝不撕毁活跃集群隧道
    let big_body = vec![b'z'; 512];
    let too_large = send_http(
        server.addr,
        "POST",
        "/cluster/v1/orders",
        &[("Authorization", "Bearer valid-token")],
        &big_body,
    )
    .await;
    assert_eq!(too_large.status, 413);
    assert_eq!(handled.load(Ordering::Acquire), 1);

    // 4. SupportMatrix 显式拒绝 WebSocket Upgrade（426）与 SSE（501），均不进入隧道
    let ws_resp = send_http(
        server.addr,
        "GET",
        "/cluster/v1/events",
        &[
            ("Authorization", "Bearer valid-token"),
            ("Upgrade", "websocket"),
            ("Connection", "Upgrade"),
        ],
        b"",
    )
    .await;
    assert_eq!(ws_resp.status, 426);

    let sse_resp = send_http(
        server.addr,
        "GET",
        "/cluster/v1/events",
        &[
            ("Authorization", "Bearer valid-token"),
            ("Accept", "text/event-stream"),
        ],
        b"",
    )
    .await;
    assert_eq!(sse_resp.status, 501);
    assert_eq!(handled.load(Ordering::Acquire), 1);

    // 5. 413 与矩阵拒绝后，集群通道仍然健康可用；且默认未授权 set-cookie 的路由自动剥离 set-cookie
    let after_ok = send_http(
        server.addr,
        "GET",
        "/cluster/v1/events",
        &[("Authorization", "Bearer valid-token")],
        b"",
    )
    .await;
    assert_eq!(after_ok.status, 200);
    assert!(after_ok.headers_all("set-cookie").is_empty());
    assert_eq!(handled.load(Ordering::Acquire), 2);

    server.shutdown().await;
    worker.shutdown().await;
    master.shutdown().await;
}

struct BlockingSlowHandler {
    started: Arc<Notify>,
    cancelled: Arc<AtomicBool>,
}

impl WorkerHandler for BlockingSlowHandler {
    fn handle(
        &self,
        mut ctx: WorkerRequestContext,
        _req: WorkerTunnelRequest,
    ) -> WorkerHandlerFuture<'_> {
        let started = Arc::clone(&self.started);
        let cancelled = Arc::clone(&self.cancelled);
        Box::pin(async move {
            started.notify_one();
            tokio::select! {
                _ = ctx.cancelled() => {
                    cancelled.store(true, Ordering::Release);
                    WorkerTunnelResponse::with_status(499, Bytes::from_static(b"cancelled"))
                }
                _ = tokio::time::sleep(Duration::from_secs(10)) => {
                    WorkerTunnelResponse::ok(Bytes::from_static(b"too-late"))
                }
            }
        })
    }
}

async fn run_c2a_revocation_scenario(revoke_by_cert: bool) {
    let pki = TestClusterPki::new();
    let node_id = if revoke_by_cert {
        "worker-c2a-cert"
    } else {
        "worker-c2a-node"
    };
    let (w_bundle, w_material) = pki.issue_worker_material(node_id);
    let w_identity = extract_node_identity(&w_bundle.cert_chain[0]).expect("worker identity");

    let master_cfg = MasterClusterConfig::new(
        ephemeral_loopback(),
        ephemeral_loopback(),
        pki.master_tls_config(),
    )
    .with_transport(fast_transport_config());
    let master = Arc::new(MasterCluster::bind(master_cfg).await.expect("bind master"));

    let started = Arc::new(Notify::new());
    let cancelled = Arc::new(AtomicBool::new(false));
    let worker_cfg = WorkerClusterConfig::new(
        master.control_addr(),
        master.data_addr(),
        pki.worker_tls_config(w_material.clone()),
        node_id,
    )
    .with_routes(default_worker_routes())
    .with_transport(fast_transport_config())
    .with_stop_on_revoked(true);
    let worker = WorkerClient::start(
        worker_cfg,
        Arc::new(BlockingSlowHandler {
            started: Arc::clone(&started),
            cancelled: Arc::clone(&cancelled),
        }),
    )
    .expect("start worker");
    worker
        .wait_active(Duration::from_secs(3))
        .await
        .expect("worker active");

    // 先获取一份旧目录快照句柄（模拟在吊销瞬间已取出句柄的调用方）
    let stale_lease = master
        .directory()
        .select_for_dispatch("GET", "/v1/slow", Some(node_id))
        .expect("acquire stale lease before revocation");

    // 发起一条在途慢请求并等待其真正到达 Worker
    let master_for_req = Arc::clone(&master);
    let inflight_task = tokio::spawn(async move {
        let mut input = TunnelDispatchInput::new("GET", "/v1/slow");
        input.timeout = Some(Duration::from_secs(8));
        master_for_req.dispatch(input).await
    });
    tokio::time::timeout(Duration::from_secs(2), started.notified())
        .await
        .expect("slow request must reach worker");

    // 触发三步即时热吊销并计时验证毫秒级强断
    let revoke_at = Instant::now();
    let report = if revoke_by_cert {
        master.revoke_cert_sha256(w_identity.cert_sha256)
    } else {
        master.revoke_node(node_id)
    };
    assert_eq!(report.revoked_active_sessions.len(), 1);

    // ① 在途慢请求毫秒级被强断返回错误（绝不拖满 8s/10s 超时）
    let inflight_err = tokio::time::timeout(Duration::from_secs(2), inflight_task)
        .await
        .expect("inflight request must terminate promptly on revocation")
        .expect("join inflight task")
        .expect_err("inflight request must fail after revocation");
    assert!(
        revoke_at.elapsed() < Duration::from_secs(1),
        "inflight revocation took too long: {:?}",
        revoke_at.elapsed()
    );
    assert!(
        !matches!(inflight_err, ClusterError::Timeout { .. }),
        "revocation must abort stream immediately, not timeout: {inflight_err:?}"
    );
    wait_until(Duration::from_secs(2), "worker handler cancelled", || {
        let flag = Arc::clone(&cancelled);
        async move { flag.load(Ordering::Acquire) }
    })
    .await;

    // ② 旧快照持有的 DispatchLease 立即失效，且新派发直接返回 NodeUnavailable (503 + Retry-After)
    assert!(stale_lease.check_usable().is_err());
    drop(stale_lease);
    assert_eq!(master.stats().active_nodes, 0);
    let new_err = master
        .dispatch(TunnelDispatchInput::new("GET", "/v1/slow"))
        .await
        .expect_err("dispatch after revocation must fail");
    assert!(matches!(new_err, ClusterError::NodeUnavailable { .. }));
    assert_eq!(new_err.into_kastron_error().status().as_u16(), 503);

    // ③ 已吊销证书重新发起真实 mTLS 握手直接被 Master 拒绝
    let reconnect_connector = pki
        .worker_tls_config(w_material)
        .build_connector(ChannelKind::Control)
        .expect("build connector");
    let tcp = TcpStream::connect(master.control_addr())
        .await
        .expect("tcp connect");
    let tls_res = reconnect_connector
        .connect(default_master_server_name(), tcp)
        .await;
    // TLS 1.3 服务端拒绝客户端证书可能在客户端侧表现为握手失败或首读报错
    if let Ok(mut stream) = tls_res {
        use tokio::io::AsyncReadExt;
        let mut byte = [0u8; 1];
        let read_res = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut byte))
            .await
            .expect("revoked tls stream must close promptly");
        assert!(
            matches!(read_res, Ok(0) | Err(_)),
            "revoked client must not establish live mTLS channel: {read_res:?}"
        );
    }

    worker.shutdown().await;
    master.shutdown().await;
}

/// C2a：活跃在途三步即时热吊销（分别覆盖按 `node_id` 与按 `cert_sha256` 两种维度）。
#[tokio::test]
async fn c2a_three_step_hot_revocation_aborts_inflight_evicts_directory_and_blocks_reconnect() {
    run_c2a_revocation_scenario(false).await;
    run_c2a_revocation_scenario(true).await;
}

/// C2b：待激活半配对态热吊销——仅建好控制通道期间触发吊销，随后业务通道到达被拒绝不激活。
#[tokio::test]
async fn c2b_revocation_during_pending_pair_rejects_late_data_channel_and_never_activates() {
    let pki = TestClusterPki::new();
    let (w_bundle, w_material) = pki.issue_worker_material("worker-c2b");
    let w_id = extract_node_identity(&w_bundle.cert_chain[0]).expect("worker identity");

    let master_cfg = MasterClusterConfig::new(
        ephemeral_loopback(),
        ephemeral_loopback(),
        pki.master_tls_config(),
    )
    .with_transport(fast_transport_config());
    let master = Arc::new(MasterCluster::bind(master_cfg).await.expect("bind master"));

    // 1. 仅主动连接控制通道并发送 SessionBind，使会话停留在 PendingPair 半配对态
    let ctrl_connector = pki
        .worker_tls_config(w_material.clone())
        .build_connector(ChannelKind::Control)
        .unwrap();
    let ctrl_tcp = TcpStream::connect(master.control_addr()).await.unwrap();
    let ctrl_tls = ctrl_connector
        .connect(default_master_server_name(), ctrl_tcp)
        .await
        .expect("control mTLS handshake");
    let ctrl_driver = YamuxDriver::spawn(
        ctrl_tls,
        yamux::Mode::Client,
        ChannelKind::Control,
        &YamuxChannelConfig::control_default(),
    )
    .expect("spawn control yamux");

    let session_id = SessionId::generate();
    let limits = *master.limits();
    let mut ctrl_stream = ctrl_driver
        .open_stream(Duration::from_secs(2))
        .await
        .expect("open control stream");
    let bind_ctrl = ControlFrame::SessionBind {
        session_id: session_id.as_str().to_string(),
        channel: ChannelKind::Control,
        declared_node_id: "worker-c2b".to_string(),
        route_version: 1,
        routes: default_worker_routes(),
        max_data_streams: 16,
        max_frame_bytes: limits.max_frame_bytes as u32,
    };
    write_control_frame_timeout(
        &mut ctrl_stream,
        &bind_ctrl,
        &limits,
        Duration::from_secs(2),
    )
    .await
    .expect("send control SessionBind");

    wait_until(Duration::from_secs(2), "pending pair registered", || {
        let m = Arc::clone(&master);
        async move { m.stats().pending_pairs == 1 && m.stats().active_nodes == 0 }
    })
    .await;

    // 2. 在半配对期间执行按证书指纹热吊销
    let report = master.revoke_cert_sha256(w_id.cert_sha256);
    assert_eq!(report.revoked_pending_sessions.len(), 1);
    assert_eq!(master.stats().pending_pairs, 0);
    assert_eq!(master.stats().active_nodes, 0);

    // 3. 随后用同一证书尝试连业务通道：在 mTLS 握手或 SessionBind 阶段被直接拒收，绝不激活
    let data_connector = pki
        .worker_tls_config(w_material)
        .build_connector(ChannelKind::Data)
        .unwrap();
    let data_tcp = TcpStream::connect(master.data_addr()).await.unwrap();
    if let Ok(data_tls) = data_connector
        .connect(default_master_server_name(), data_tcp)
        .await
    {
        if let Ok(data_driver) = YamuxDriver::spawn(
            data_tls,
            yamux::Mode::Client,
            ChannelKind::Data,
            &YamuxChannelConfig::data_default(),
        ) {
            if let Ok(mut data_stream) = data_driver.open_stream(Duration::from_secs(1)).await {
                let bind_data = ControlFrame::SessionBind {
                    session_id: session_id.as_str().to_string(),
                    channel: ChannelKind::Data,
                    declared_node_id: "worker-c2b".to_string(),
                    route_version: 1,
                    routes: default_worker_routes(),
                    max_data_streams: 16,
                    max_frame_bytes: limits.max_frame_bytes as u32,
                };
                let _ = write_control_frame_timeout(
                    &mut data_stream,
                    &bind_data,
                    &limits,
                    Duration::from_millis(500),
                )
                .await;
            }
            let _ = data_driver.close().await;
        }
    }

    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(master.stats().active_nodes, 0);
    assert_eq!(master.stats().pending_pairs, 0);
    // 原控制流也绝不会收到 SessionActivate
    let ctrl_read =
        read_control_frame_timeout(&mut ctrl_stream, &limits, Duration::from_millis(300)).await;
    assert!(
        !matches!(ctrl_read, Ok(ControlFrame::SessionActivate { .. })),
        "revoked pending session must never activate: {ctrl_read:?}"
    );

    drop(ctrl_stream);
    let _ = ctrl_driver.close().await;
    master.shutdown().await;
}

struct TaggedSessionHandler {
    tag: &'static str,
}

impl WorkerHandler for TaggedSessionHandler {
    fn handle(
        &self,
        ctx: WorkerRequestContext,
        _req: WorkerTunnelRequest,
    ) -> WorkerHandlerFuture<'_> {
        let tag = self.tag;
        Box::pin(async move {
            let body = format!("{tag}:{}", ctx.session_id());
            WorkerTunnelResponse::ok(Bytes::from(body))
        })
    }
}

/// C3：同一 `NodeId` 先后接入 `Session-1` 和 `Session-2`，验证 `Session-1` 迟到关闭/超时
/// 绝不误摘除 `Session-2`，流量持续由 `Session-2` 正常服务。
#[tokio::test]
async fn c3_duplicate_node_session_takeover_ignores_stale_session_late_close() {
    let pki = TestClusterPki::new();
    let (_w_bundle, w_material) = pki.issue_worker_material("worker-c3");

    let master_cfg = MasterClusterConfig::new(
        ephemeral_loopback(),
        ephemeral_loopback(),
        pki.master_tls_config(),
    )
    .with_transport(fast_transport_config());
    let master = Arc::new(MasterCluster::bind(master_cfg).await.expect("bind master"));

    // 1. 先接入 Session-1 并验证其正常服务
    let w1_cfg = WorkerClusterConfig::new(
        master.control_addr(),
        master.data_addr(),
        pki.worker_tls_config(w_material.clone()),
        "worker-c3",
    )
    .with_routes(default_worker_routes())
    .with_transport(fast_transport_config())
    // 禁止 w1 在被取代后自动重连反客为主，从而精确观测迟到关闭事件
    .with_stop_on_revoked(true);
    let worker_1 = WorkerClient::start(w1_cfg, Arc::new(TaggedSessionHandler { tag: "session-1" }))
        .expect("start worker 1");
    let sid_1 = worker_1
        .wait_active(Duration::from_secs(3))
        .await
        .expect("session 1 active");
    let epoch_1 = master
        .directory()
        .get_node("worker-c3")
        .expect("session 1 in directory")
        .session_epoch;

    let r1 = master
        .dispatch(TunnelDispatchInput::new("GET", "/v1/ping"))
        .await
        .expect("dispatch to session 1");
    assert_eq!(r1.session_id, sid_1);
    assert!(
        std::str::from_utf8(&r1.body)
            .unwrap()
            .starts_with("session-1:")
    );

    // 2. 使用同一 NodeId 启动 Session-2 接管目录（先保留 worker_1 句柄模拟迟到断开）
    let w2_cfg = WorkerClusterConfig::new(
        master.control_addr(),
        master.data_addr(),
        pki.worker_tls_config(
            DynamicTlsMaterial::from_bundle(&pki.primary_ca.issue_worker(DEFAULT_ENV, "worker-c3"))
                .unwrap(),
        ),
        "worker-c3",
    )
    .with_routes(default_worker_routes())
    .with_transport(fast_transport_config());
    let worker_2 = WorkerClient::start(w2_cfg, Arc::new(TaggedSessionHandler { tag: "session-2" }))
        .expect("start worker 2");
    let sid_2 = worker_2
        .wait_active(Duration::from_secs(3))
        .await
        .expect("session 2 active");
    assert_ne!(sid_1, sid_2);

    wait_until(
        Duration::from_secs(2),
        "directory switched to session-2",
        || {
            let m = Arc::clone(&master);
            let expected = sid_2.clone();
            async move {
                m.directory()
                    .get_node("worker-c3")
                    .is_some_and(|s| s.session_id == expected)
            }
        },
    )
    .await;

    // 3. 故意延迟关闭 Session-1 并注入迟到的目录关闭/心跳超时回调
    worker_1.shutdown().await;
    let stale_close = master.directory().on_session_closed(
        "worker-c3",
        &sid_1,
        epoch_1,
        CloseReason::HeartbeatTimeout,
    );
    assert!(
        stale_close.is_none(),
        "late close event for superseded Session-1 must be ignored"
    );

    // 4. 验证 Session-2 完好无损并持续正常服务
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(worker_2.stats().state, WorkerState::Active);
    let summary = master
        .directory()
        .get_node("worker-c3")
        .expect("session-2 must remain active");
    assert_eq!(summary.session_id, sid_2);

    for _ in 0..3 {
        let resp = master
            .dispatch(TunnelDispatchInput::new("GET", "/v1/ping"))
            .await
            .expect("session-2 must keep serving");
        assert_eq!(resp.status, 200);
        assert_eq!(resp.session_id, sid_2);
        assert_eq!(resp.body, Bytes::from(format!("session-2:{sid_2}")));
    }

    worker_2.shutdown().await;
    master.shutdown().await;
}
