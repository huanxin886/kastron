//! `kastron-cluster` 容错恢复、控制面隔离、取消传播与热发布集成测试（C4、C5、C6、C7）。
//!
//! 覆盖：
//! - C4：单通道（业务通道 / 控制通道分别）断开联动清理 + 指数退避自动重连恢复 + 跨新 CA 证书热轮换不断服；
//! - C5：业务通道满载慢读饱和期间，控制面独立预算保心跳低延迟不饿死；
//! - C6：超时与客户端提前 Drop 触发 `TunnelCancel` 并 100% 归还在途计数与许可；非幂等 `POST`
//!   送达产生副作用后 Worker 断连绝不自动重试，副作用计数器严格为 1；
//! - C7：节点 Drain / Resume 摘挂（存量完成、新请求不入）与优雅停机 + `#[cfg(feature = "reload")]`
//!   `MasterClusterModule` 热发布与跨代复用拒绝。

#![forbid(unsafe_code)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use kastron_cluster::{
    ClusterError, ClusterTransportConfig, ControlDeliveryStatus, MasterCluster,
    MasterClusterConfig, SessionState, TunnelCancelReason, TunnelDispatchInput, WorkerClient,
    WorkerClusterConfig, WorkerHandler, WorkerHandlerFuture, WorkerRequestContext, WorkerState,
    WorkerTunnelRequest, WorkerTunnelResponse, YamuxChannelConfig, extract_node_identity,
};
use tokio::sync::{Mutex, Notify};

use common::{
    DEFAULT_ENV, DEFAULT_MASTER_DNS, KillableTcpRelay, TestClusterPki, default_worker_routes,
    ephemeral_loopback, fast_transport_config, wait_until,
};

fn new_fast_master_cfg(pki: &TestClusterPki) -> MasterClusterConfig {
    MasterClusterConfig::new(
        ephemeral_loopback(),
        ephemeral_loopback(),
        pki.master_tls_config(),
    )
    .with_transport(fast_transport_config())
}

fn start_fast_worker(
    pki: &TestClusterPki,
    ctrl: std::net::SocketAddr,
    data: std::net::SocketAddr,
    mat: kastron_cluster::DynamicTlsMaterial,
    node_id: &str,
    handler: Arc<dyn WorkerHandler>,
) -> WorkerClient {
    WorkerClient::start(
        WorkerClusterConfig::new(ctrl, data, pki.worker_tls_config(mat), node_id)
            .with_routes(default_worker_routes())
            .with_transport(fast_transport_config()),
        handler,
    )
    .expect("start worker")
}

struct SimpleOkHandler {
    label: &'static str,
}

impl WorkerHandler for SimpleOkHandler {
    fn handle(
        &self,
        _ctx: WorkerRequestContext,
        req: WorkerTunnelRequest,
    ) -> WorkerHandlerFuture<'_> {
        let label = self.label;
        Box::pin(
            async move { WorkerTunnelResponse::ok(Bytes::from(format!("{label}:{}", req.path))) },
        )
    }
}

/// C4：分别切断单条业务通道或单条控制通道触发联动清理与自动重连恢复，再执行 Master/Worker 跨 CA 热轮换。
#[tokio::test]
async fn c4_single_channel_drop_recovers_and_cert_hot_rotation_switches_fingerprint() {
    let pki = TestClusterPki::new();
    let (_w_bundle, w_material) = pki.issue_worker_material("worker-c4");
    let orig_worker_fp = w_material.current_leaf_sha256().expect("v1 worker fp");
    let master = Arc::new(
        MasterCluster::bind(new_fast_master_cfg(&pki))
            .await
            .expect("bind master"),
    );

    // 通过可编程单通道中继连接控制面与业务面，实现精确单通道断开注入
    let ctrl_relay = KillableTcpRelay::start(master.control_addr()).await;
    let data_relay = KillableTcpRelay::start(master.data_addr()).await;

    let worker = start_fast_worker(
        &pki,
        ctrl_relay.listen_addr,
        data_relay.listen_addr,
        w_material,
        "worker-c4",
        Arc::new(SimpleOkHandler { label: "c4" }),
    );

    let sid1 = worker.wait_active(Duration::from_secs(3)).await.unwrap();
    let r1 = master
        .dispatch(TunnelDispatchInput::new("GET", "/v1/before"))
        .await
        .expect("initial dispatch ok");
    assert_eq!(r1.body, Bytes::from_static(b"c4:/v1/before"));

    // 分别切断业务通道 TCP 与控制通道 TCP（每次只断一条），验证联动清理 + 自动重连换新 SessionId 恢复
    let mut prev_sid = sid1;
    for (desc, path, relay) in [
        ("data channel drop", "/v1/after-data-cut", &data_relay),
        ("control channel drop", "/v1/after-ctrl-cut", &ctrl_relay),
    ] {
        relay.cut_active_connections();
        wait_until(Duration::from_secs(4), desc, || {
            let m = Arc::clone(&master);
            let old = prev_sid.clone();
            async move {
                m.directory()
                    .get_node("worker-c4")
                    .is_some_and(|s| s.state == SessionState::Active && s.session_id != old)
            }
        })
        .await;
        let next_sid = master.directory().get_node("worker-c4").unwrap().session_id;
        assert_ne!(prev_sid, next_sid);
        prev_sid = next_sid;
        let resp = master
            .dispatch(TunnelDispatchInput::new("GET", path))
            .await
            .expect("dispatch after single-channel cut recovery");
        assert_eq!(resp.body, Bytes::from(format!("c4:{path}")));
    }

    // 3. 运行时热轮换 Master & Worker 至新 CA 签发的新证书，并吊销旧 Worker 证书指纹
    let master_v2 = pki
        .rotated_ca
        .issue_master(DEFAULT_ENV, "master-01", DEFAULT_MASTER_DNS);
    assert_eq!(master.rotate_master_cert(&master_v2).unwrap(), 2);

    let worker_v2 = pki.rotated_ca.issue_worker(DEFAULT_ENV, "worker-c4");
    let new_worker_fp = extract_node_identity(&worker_v2.cert_chain[0])
        .unwrap()
        .cert_sha256;
    assert_ne!(orig_worker_fp, new_worker_fp);
    assert_eq!(worker.rotate_worker_cert(&worker_v2).unwrap(), 2);
    master.revoke_cert_sha256(orig_worker_fp);
    worker.trigger_reconnect();

    wait_until(
        Duration::from_secs(4),
        "worker reconnected with rotated cert fingerprint",
        || {
            let m = Arc::clone(&master);
            async move {
                m.directory().get_node("worker-c4").is_some_and(|s| {
                    s.state == SessionState::Active && s.cert_sha256 == new_worker_fp
                })
            }
        },
    )
    .await;
    let r4 = master
        .dispatch(TunnelDispatchInput::new("GET", "/v1/after-rotate"))
        .await
        .expect("dispatch after cert hot rotation");
    assert_eq!(r4.status, 200);
    assert_eq!(r4.body, Bytes::from_static(b"c4:/v1/after-rotate"));

    worker.shutdown().await;
    master.shutdown().await;
    ctrl_relay.shutdown().await;
    data_relay.shutdown().await;
}

struct HeavySlowHandler;

impl WorkerHandler for HeavySlowHandler {
    fn handle(
        &self,
        _ctx: WorkerRequestContext,
        req: WorkerTunnelRequest,
    ) -> WorkerHandlerFuture<'_> {
        Box::pin(async move {
            // 模拟业务侧慢消费并回传大块数据以持续压满业务通道流与窗口预算
            tokio::time::sleep(Duration::from_millis(450)).await;
            WorkerTunnelResponse::ok(req.body)
        })
    }
}

/// C5：业务通道满载慢读饱和期间，物理独立的控制面心跳持续低延迟往返、零断连。
#[tokio::test]
async fn c5_control_plane_heartbeat_stays_responsive_under_saturated_data_channel() {
    let pki = TestClusterPki::new();
    let (_w_bundle, w_material) = pki.issue_worker_material("worker-c5");

    let mut transport = ClusterTransportConfig {
        heartbeat_interval: Duration::from_millis(80),
        heartbeat_timeout: Duration::from_millis(250),
        heartbeat_miss_limit: 2,
        lease_ttl: Duration::from_millis(600),
        default_request_timeout: Duration::from_secs(5),
        ..fast_transport_config()
    };
    transport.data = YamuxChannelConfig {
        max_num_streams: 16,
        max_connection_receive_window: 16 * 256 * 1024,
        ..YamuxChannelConfig::data_default()
    };

    let master_cfg = MasterClusterConfig::new(
        ephemeral_loopback(),
        ephemeral_loopback(),
        pki.master_tls_config(),
    )
    .with_transport(transport.clone());
    let master = Arc::new(MasterCluster::bind(master_cfg).await.expect("bind master"));

    let worker_cfg = WorkerClusterConfig::new(
        master.control_addr(),
        master.data_addr(),
        pki.worker_tls_config(w_material),
        "worker-c5",
    )
    .with_routes(default_worker_routes())
    .with_transport(transport)
    .with_max_concurrent_requests(16);
    let worker = WorkerClient::start(worker_cfg, Arc::new(HeavySlowHandler)).expect("start worker");
    let sid = worker.wait_active(Duration::from_secs(3)).await.unwrap();

    let acks_before = worker.stats().heartbeat_acks;
    let payload = Bytes::from(vec![0x5Au8; 128 * 1024]);

    // 连续并发发起 16 条 128 KiB 慢处理业务流打满业务通道并发流预算
    let mut handles = Vec::with_capacity(16);
    for _ in 0..16 {
        let m = Arc::clone(&master);
        let body = payload.clone();
        handles.push(tokio::spawn(async move {
            let mut input = TunnelDispatchInput::new("POST", "/v1/saturate");
            input.body = body;
            input.timeout = Some(Duration::from_secs(5));
            m.dispatch(input).await
        }));
    }

    // 在业务通道饱和期间持续采样控制面心跳健康度与租约活跃度
    let mut max_observed_hb_age_ms = 0u64;
    for _ in 0..5 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let summary = master
            .directory()
            .get_node("worker-c5")
            .expect("node must remain active under data saturation");
        assert_eq!(summary.session_id, sid, "control session must not drop");
        assert_eq!(summary.state, SessionState::Active);
        if let Some(age) = summary.metrics.last_heartbeat_age_ms {
            max_observed_hb_age_ms = max_observed_hb_age_ms.max(age);
        }
    }

    for h in handles {
        let resp = h.await.expect("join saturate task").expect("saturate ok");
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body.len(), payload.len());
    }

    let stats_after = worker.stats();
    assert_eq!(stats_after.state, WorkerState::Active);
    assert_eq!(
        stats_after.sessions_activated, 1,
        "zero reconnects expected"
    );
    assert!(
        stats_after.heartbeat_acks >= acks_before + 3,
        "control heartbeats must keep flowing during data saturation: before={acks_before}, after={}",
        stats_after.heartbeat_acks
    );
    assert!(
        max_observed_hb_age_ms < 500,
        "control heartbeat age stayed low: {max_observed_hb_age_ms}ms"
    );

    worker.shutdown().await;
    master.shutdown().await;
}

struct CancelAndSideEffectHandler {
    wait_arrivals: Arc<AtomicUsize>,
    reached: Arc<Notify>,
    last_cancel_reason: Arc<Mutex<Option<TunnelCancelReason>>>,
    side_effects: Arc<AtomicUsize>,
    cut_on_charge: Option<Arc<KillableTcpRelay>>,
}

impl WorkerHandler for CancelAndSideEffectHandler {
    fn handle(
        &self,
        mut ctx: WorkerRequestContext,
        req: WorkerTunnelRequest,
    ) -> WorkerHandlerFuture<'_> {
        let wait_arrivals = Arc::clone(&self.wait_arrivals);
        let reached = Arc::clone(&self.reached);
        let last_reason = Arc::clone(&self.last_cancel_reason);
        let side_effects = Arc::clone(&self.side_effects);
        let cut_relay = self.cut_on_charge.clone();
        Box::pin(async move {
            if req.path == "/v1/charge" {
                // 模拟非幂等 POST 已产生真实副作用，随后在回传响应前业务通道骤断
                side_effects.fetch_add(1, Ordering::AcqRel);
                if let Some(relay) = cut_relay {
                    relay.cut_active_connections();
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
                return WorkerTunnelResponse::ok(Bytes::from_static(b"charged"));
            }
            if req.path == "/v1/wait-cancel" {
                wait_arrivals.fetch_add(1, Ordering::AcqRel);
                reached.notify_waiters();
                let reason = tokio::select! {
                    r = ctx.cancelled() => Some(r),
                    _ = tokio::time::sleep(Duration::from_secs(5)) => None,
                };
                *last_reason.lock().await = reason;
                return WorkerTunnelResponse::with_status(499, Bytes::from_static(b"cancelled"));
            }
            WorkerTunnelResponse::ok(Bytes::from_static(b"ok"))
        })
    }
}

/// C6：验证截止时间超时、客户端提前 Drop 取消传播与在途归还，以及非幂等 POST 断连绝不自动重试。
#[tokio::test]
async fn c6_cancellation_propagation_reclaims_permits_and_never_retries_non_idempotent_post() {
    let pki = TestClusterPki::new();
    let (_wa_bundle, wa_mat) = pki.issue_worker_material("worker-c6-a");
    let (_wb_bundle, wb_mat) = pki.issue_worker_material("worker-c6-b");

    let master = Arc::new(
        MasterCluster::bind(new_fast_master_cfg(&pki))
            .await
            .expect("bind master"),
    );

    let data_relay_a = Arc::new(KillableTcpRelay::start(master.data_addr()).await);
    let wait_arrivals = Arc::new(AtomicUsize::new(0));
    let reached = Arc::new(Notify::new());
    let last_reason = Arc::new(Mutex::new(None));
    let side_effects = Arc::new(AtomicUsize::new(0));

    let worker_a = start_fast_worker(
        &pki,
        master.control_addr(),
        data_relay_a.listen_addr,
        wa_mat,
        "worker-c6-a",
        Arc::new(CancelAndSideEffectHandler {
            wait_arrivals: Arc::clone(&wait_arrivals),
            reached: Arc::clone(&reached),
            last_cancel_reason: Arc::clone(&last_reason),
            side_effects: Arc::clone(&side_effects),
            cut_on_charge: Some(Arc::clone(&data_relay_a)),
        }),
    );
    worker_a.wait_active(Duration::from_secs(3)).await.unwrap();

    // 1. 截止时间超时 -> Master 返回 Timeout，Worker 收到 TunnelCancel(DeadlineExceeded)
    let mut timeout_req = TunnelDispatchInput::new("GET", "/v1/wait-cancel");
    timeout_req.target_node = Some("worker-c6-a".into());
    timeout_req.timeout = Some(Duration::from_millis(160));
    let err = master
        .dispatch(timeout_req)
        .await
        .expect_err("must time out");
    assert!(matches!(err, ClusterError::Timeout { .. }));
    wait_until(
        Duration::from_secs(2),
        "worker received DeadlineExceeded",
        || {
            let lr = Arc::clone(&last_reason);
            async move { *lr.lock().await == Some(TunnelCancelReason::DeadlineExceeded) }
        },
    )
    .await;

    // 2. 客户端提前 Drop Future -> CancelOnDropGuard 发送 TunnelCancel(ClientDisconnected) 并归还在途计数
    *last_reason.lock().await = None;
    let target_arrival = wait_arrivals.load(Ordering::Acquire) + 1;
    {
        let mut drop_req = TunnelDispatchInput::new("GET", "/v1/wait-cancel");
        drop_req.target_node = Some("worker-c6-a".into());
        drop_req.timeout = Some(Duration::from_secs(5));
        let mut fut = Box::pin(master.dispatch(drop_req));
        loop {
            if wait_arrivals.load(Ordering::Acquire) >= target_arrival {
                break;
            }
            let notified = reached.notified();
            tokio::select! {
                _ = &mut fut => panic!("slow request should not finish before drop"),
                _ = notified => {}
            }
        }
        // 在此处 Drop fut，模拟客户端断开
    }
    wait_until(
        Duration::from_secs(2),
        "worker received ClientDisconnected and reclaimed inflight",
        || {
            let lr = Arc::clone(&last_reason);
            let m = Arc::clone(&master);
            async move {
                *lr.lock().await == Some(TunnelCancelReason::ClientDisconnected)
                    && m.directory()
                        .get_node("worker-c6-a")
                        .is_some_and(|s| s.metrics.inflight == 0)
            }
        },
    )
    .await;
    assert_eq!(worker_a.stats().active_inflight, 0);

    // 3. 启动备用健康 Worker-B（两节点均配业务中继），不固定 target_node 让调度器自然选路：
    //    任一被选中的节点执行副作用 (+1) 后强断自身业务通道，验证 Master 绝不跨节点重试到另一健康节点！
    let data_relay_b = Arc::new(KillableTcpRelay::start(master.data_addr()).await);
    let worker_b = start_fast_worker(
        &pki,
        master.control_addr(),
        data_relay_b.listen_addr,
        wb_mat,
        "worker-c6-b",
        Arc::new(CancelAndSideEffectHandler {
            wait_arrivals: Arc::new(AtomicUsize::new(0)),
            reached: Arc::new(Notify::new()),
            last_cancel_reason: Arc::new(Mutex::new(None)),
            side_effects: Arc::clone(&side_effects),
            cut_on_charge: Some(Arc::clone(&data_relay_b)),
        }),
    );
    worker_b.wait_active(Duration::from_secs(3)).await.unwrap();
    assert_eq!(master.stats().active_nodes, 2);

    let mut charge_req = TunnelDispatchInput::new("POST", "/v1/charge");
    charge_req.idempotent = false;
    charge_req.body = Bytes::from_static(b"amount=100");
    let charge_err = master
        .dispatch(charge_req)
        .await
        .expect_err("mid-flight connection drop must return error without cross-node retry");
    assert!(
        matches!(
            charge_err,
            ClusterError::ConnectionClosed | ClusterError::UnexpectedEof | ClusterError::Io(_)
        ),
        "expected transport failure error, got: {charge_err:?}"
    );
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(
        side_effects.load(Ordering::Acquire),
        1,
        "non-idempotent POST must NEVER be retried across nodes after delivery"
    );

    worker_a.shutdown().await;
    worker_b.shutdown().await;
    master.shutdown().await;
    if let Ok(relay) = Arc::try_unwrap(data_relay_a) {
        relay.shutdown().await;
    }
    if let Ok(relay) = Arc::try_unwrap(data_relay_b) {
        relay.shutdown().await;
    }
}

struct DrainableSlowHandler {
    started: Arc<Notify>,
    release: Arc<Notify>,
}

impl WorkerHandler for DrainableSlowHandler {
    fn handle(
        &self,
        _ctx: WorkerRequestContext,
        req: WorkerTunnelRequest,
    ) -> WorkerHandlerFuture<'_> {
        let started = Arc::clone(&self.started);
        let release = Arc::clone(&self.release);
        Box::pin(async move {
            if req.path == "/v1/inflight" {
                started.notify_one();
                let _ = tokio::time::timeout(Duration::from_secs(3), release.notified()).await;
                return WorkerTunnelResponse::ok(Bytes::from_static(b"drained-ok"));
            }
            WorkerTunnelResponse::ok(Bytes::from_static(b"fast-ok"))
        })
    }
}

/// C7a：节点 Drain / Resume 摘挂（存量完成、新请求拒绝）与幂等优雅停机。
#[tokio::test]
async fn c7a_drain_resume_preserves_inflight_and_graceful_shutdown_is_clean() {
    let pki = TestClusterPki::new();
    let (_w_bundle, w_material) = pki.issue_worker_material("worker-c7");

    let master = Arc::new(
        MasterCluster::bind(new_fast_master_cfg(&pki))
            .await
            .expect("bind master"),
    );

    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let worker = start_fast_worker(
        &pki,
        master.control_addr(),
        master.data_addr(),
        w_material,
        "worker-c7",
        Arc::new(DrainableSlowHandler {
            started: Arc::clone(&started),
            release: Arc::clone(&release),
        }),
    );
    worker.wait_active(Duration::from_secs(3)).await.unwrap();

    // 发起一条存量在途请求
    let m_inflight = Arc::clone(&master);
    let inflight_task = tokio::spawn(async move {
        m_inflight
            .dispatch(TunnelDispatchInput::new("GET", "/v1/inflight"))
            .await
    });
    tokio::time::timeout(Duration::from_secs(2), started.notified())
        .await
        .expect("inflight started");

    // 摘流 Drain：新请求不再路由到该节点，存量在途继续正常完成
    assert_eq!(
        master.drain_node("worker-c7", "maintenance").unwrap(),
        ControlDeliveryStatus::Delivered
    );
    assert_eq!(
        master.directory().get_node("worker-c7").unwrap().state,
        SessionState::Draining
    );
    wait_until(
        Duration::from_secs(2),
        "worker observed Draining state",
        || {
            let s = worker.stats().state;
            async move { s == WorkerState::Draining }
        },
    )
    .await;

    let rejected_while_draining = master
        .dispatch(TunnelDispatchInput::new("GET", "/v1/fast"))
        .await
        .expect_err("draining node must reject new traffic");
    assert!(matches!(
        rejected_while_draining,
        ClusterError::NodeUnavailable { .. }
    ));

    // 放行存量在途请求：必须 200 OK 顺利返回
    release.notify_one();
    let inflight_resp = inflight_task
        .await
        .unwrap()
        .expect("inflight request must complete during drain");
    assert_eq!(inflight_resp.status, 200);
    assert_eq!(inflight_resp.body, Bytes::from_static(b"drained-ok"));

    // 恢复 Resume：重新接纳新流量
    assert_eq!(
        master.resume_node("worker-c7").unwrap(),
        ControlDeliveryStatus::Delivered
    );
    wait_until(
        Duration::from_secs(2),
        "worker resumed Active state",
        || {
            let s = worker.stats().state;
            async move { s == WorkerState::Active }
        },
    )
    .await;
    let resumed_resp = master
        .dispatch(TunnelDispatchInput::new("GET", "/v1/fast"))
        .await
        .expect("resumed node serves traffic");
    assert_eq!(resumed_resp.body, Bytes::from_static(b"fast-ok"));

    // 优雅停机幂等验证
    let shut_start = Instant::now();
    worker.shutdown().await;
    worker.shutdown().await;
    master.shutdown().await;
    master.shutdown().await;
    assert!(shut_start.elapsed() < Duration::from_secs(3));
    assert!(master.is_shutting_down());
    assert!(
        master
            .dispatch(TunnelDispatchInput::new("GET", "/v1/fast"))
            .await
            .is_err()
    );
}

/// C7b（`reload` 特性）：`MasterClusterModule` 固定端口热发布连续服务（`SharedClusterListeners` +
/// 共享 `ClusterRevocationHub`）+ `module_shutdown.is_clean()` + 跨代复用拒绝（Medium #2）。
#[cfg(feature = "reload")]
#[tokio::test]
async fn c7b_master_cluster_module_hot_reload_and_cross_generation_reuse_rejection() {
    use common::{RunningReloadableTcpServer, send_http};
    use kastron::{
        AccessPolicy, DrainOutcome, InMemoryAuditSink, KastronApp, ReloadConfig, RouteSpec,
        SnapshotCandidate, SnapshotPublisher,
    };
    use kastron_cluster::{ClusterRouteConfig, MasterClusterModule, SharedClusterListeners};

    let pki = TestClusterPki::new();
    let (_w_b, w_mat) = pki.issue_worker_material("worker-fixed-port");
    let shared_listeners = SharedClusterListeners::bind(ephemeral_loopback(), ephemeral_loopback())
        .await
        .expect("bind shared fixed listeners");
    let fixed_ctrl = shared_listeners.control_addr();
    let fixed_data = shared_listeners.data_addr();

    let route_spec = RouteSpec::get("cluster.ping", "/cluster/v1/ping", AccessPolicy::public());
    let route_cfg = ClusterRouteConfig::default().with_path_prefix_strip("/cluster");

    let mod_v1 = Arc::new(
        MasterClusterModule::with_name("cluster-master-v1", new_fast_master_cfg(&pki))
            .with_shared_resources(pki.hub.clone(), shared_listeners.clone())
            .with_proxy_route(route_spec.clone(), route_cfg.clone()),
    );
    let mod_v2 = Arc::new(
        MasterClusterModule::with_name("cluster-master-v2", new_fast_master_cfg(&pki))
            .with_shared_resources(pki.hub.clone(), shared_listeners)
            .with_proxy_route(route_spec, route_cfg),
    );

    let audit = Arc::new(InMemoryAuditSink::new());
    let reload_cfg = ReloadConfig::new()
        .with_drain_timeout(Duration::from_secs(3))
        .with_module_shutdown_timeout(Duration::from_secs(3));
    let cand = |m: &Arc<MasterClusterModule>, r: &str| {
        SnapshotCandidate::new(KastronApp::builder())
            .with_module_arc(Arc::clone(m) as Arc<dyn kastron::KastronModule>)
            .with_reason(r)
    };
    let publisher = Arc::new(
        SnapshotPublisher::bootstrap(cand(&mod_v1, "bootstrap cluster v1"), audit, reload_cfg)
            .await
            .expect("bootstrap v1"),
    );

    let server = RunningReloadableTcpServer::spawn(&publisher).await;
    let m1 = mod_v1.active_cluster().expect("v1 active cluster");
    assert_eq!(
        (m1.control_addr(), m1.data_addr()),
        (fixed_ctrl, fixed_data)
    );

    // 单一零入站 Worker 固定连接同一对监听端口，热发布期间不修改端口配置自动切换至 v2
    let worker = start_fast_worker(
        &pki,
        fixed_ctrl,
        fixed_data,
        w_mat,
        "worker-fixed-port",
        Arc::new(SimpleOkHandler { label: "fixed" }),
    );
    worker.wait_active(Duration::from_secs(3)).await.unwrap();

    let r1 = send_http(server.addr, "GET", "/cluster/v1/ping", &[], b"").await;
    assert_eq!(
        (r1.status, r1.body.as_slice()),
        (200, &b"fixed:/v1/ping"[..])
    );

    // 固定端口热发布 v2：旧 v1 优雅排空退出且 module_shutdown.is_clean()，v2 同端口接管服务
    let publish_handle = publisher
        .publish(cand(&mod_v2, "hot publish cluster v2 on fixed ports"))
        .await
        .expect("publish v2");
    let drain = publish_handle.wait_drain().await;
    assert_eq!(drain.outcome, DrainOutcome::Clean);
    assert!(drain.module_shutdown.is_clean());
    assert!(mod_v1.active_cluster().is_none(), "v1 must be retired");

    let m2 = mod_v2.active_cluster().expect("v2 active cluster");
    assert_eq!(
        (m2.control_addr(), m2.data_addr()),
        (fixed_ctrl, fixed_data)
    );
    wait_until(
        Duration::from_secs(4),
        "worker reconnected to v2 on fixed ports",
        || {
            let m = Arc::clone(&m2);
            async move { m.stats().active_nodes == 1 }
        },
    )
    .await;

    let r2 = send_http(server.addr, "GET", "/cluster/v1/ping", &[], b"").await;
    assert_eq!(
        (r2.status, r2.body.as_slice()),
        (200, &b"fixed:/v1/ping"[..])
    );

    // 跨代复用 Retired v1 或 Active v2 均必须被拒，且不影响在线 v2 服务
    assert!(
        publisher
            .publish(cand(&mod_v1, "illegal reuse retired v1"))
            .await
            .is_err()
    );
    assert!(
        publisher
            .publish(cand(&mod_v2, "illegal reuse active v2"))
            .await
            .is_err()
    );

    let r3 = send_http(server.addr, "GET", "/cluster/v1/ping", &[], b"").await;
    assert_eq!(
        (r3.status, r3.body.as_slice()),
        (200, &b"fixed:/v1/ping"[..])
    );

    server.shutdown().await;
    worker.shutdown().await;
    let shutdown_report = publisher.shutdown().await;
    assert_eq!(shutdown_report.outcome, DrainOutcome::Clean);
    assert!(shutdown_report.module_shutdown.is_clean());
    assert!(mod_v2.active_cluster().is_none());
}
