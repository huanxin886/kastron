//! Codex M4 安全与并发审查回归验证套件（H1–H6）。
//!
//! 覆盖：
//! - H1（High #4）：跨心跳 tick 的分片控制帧读取不断连；
//! - H2（Critical #1 + High #1）：跨热发布代际共享 `ClusterRevocationHub` 吊销同步截断旧/新代际
//!   并立即中止并发开流与在途流；
//! - H3（High #3）：活跃会话短期证书自然到期后自动触发强断并摘除目录；
//! - H4（High #7 + High #9）：`SessionId` 重用下凭 `SessionEpoch` 防误删、过期心跳不可复活、
//!   业务通道连续失败摘除静默半开会话；
//! - H5（Low #1 + Low #2）：先激活后调用 `wait_active()` 立即就绪 + `drain_node`/`resume_node`
//!   非法参数与 `NotFound` 返回明确 `ControlDeliveryStatus`；
//! - H6（High #14 + Medium #1）：`204`/`HEAD` 伪造冲突 `Content-Length` 安全修正与上游响应超限返回 `502`。

#![forbid(unsafe_code)]

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use kastron::{AccessPolicy, KastronAppBuilder, RouteSpec};
use kastron_cluster::{
    ChannelKind, ChannelRegistration, CloseReason, ClusterError, ClusterProtocolLimits,
    ClusterRouteConfig, ClusterTransportConfig, ControlDeliveryStatus, DirectoryConfig,
    DynamicTlsMaterial, MasterCluster, MasterClusterConfig, NodeDirectory, PairOutcome, SessionId,
    SessionState, TunnelDispatchInput, WorkerClient, WorkerClusterConfig, WorkerHandler,
    WorkerHandlerFuture, WorkerRequestContext, WorkerState, WorkerTunnelRequest,
    WorkerTunnelResponse, YamuxChannelConfig, YamuxDriver, cluster_proxy_handler,
    extract_node_identity,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;

use common::{
    DEFAULT_ENV, RunningTcpServer, TestClusterPki, default_worker_routes, ephemeral_loopback,
    fast_transport_config, send_http, wait_until,
};

struct FixedBodyHandler {
    body: &'static [u8],
}

impl WorkerHandler for FixedBodyHandler {
    fn handle(
        &self,
        _ctx: WorkerRequestContext,
        _req: WorkerTunnelRequest,
    ) -> WorkerHandlerFuture<'_> {
        let body = self.body;
        Box::pin(async move { WorkerTunnelResponse::ok(Bytes::from_static(body)) })
    }
}

async fn forward_fragmented<R, W>(
    mut reader: R,
    mut writer: W,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
    activate_at: Instant,
    split_delay: Duration,
) where
    R: AsyncReadExt + Unpin,
    W: AsyncWriteExt + Unpin,
{
    let mut buf = [0u8; 4096];
    loop {
        let n = tokio::select! {
            _ = shutdown_rx.changed() => break,
            res = reader.read(&mut buf) => match res {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            }
        };
        if Instant::now() > activate_at && n > 12 {
            let mid = n / 2;
            if writer.write_all(&buf[..mid]).await.is_err() {
                break;
            }
            let _ = writer.flush().await;
            tokio::time::sleep(split_delay).await;
            if writer.write_all(&buf[mid..n]).await.is_err() {
                break;
            }
            let _ = writer.flush().await;
        } else if writer.write_all(&buf[..n]).await.is_err() {
            break;
        }
    }
}

/// 将转发字节切成小分片并跨过心跳间隔暂停后再发剩余字节，以实测控制流持久 reader 不丢字节（High #4）。
struct FragmentingTcpRelay {
    listen_addr: SocketAddr,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl FragmentingTcpRelay {
    async fn start(upstream: SocketAddr, split_delay: Duration) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listener.local_addr().unwrap();
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);

        let task = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => break,
                    res = listener.accept() => res,
                };
                let Ok((client, _)) = accepted else {
                    break;
                };
                let Ok(server) = TcpStream::connect(upstream).await else {
                    continue;
                };
                let _ = client.set_nodelay(true);
                let _ = server.set_nodelay(true);
                let (cr, cw) = client.into_split();
                let (sr, sw) = server.into_split();
                let activate_at = Instant::now() + Duration::from_millis(250);
                tokio::spawn(forward_fragmented(
                    cr,
                    sw,
                    shutdown_rx.clone(),
                    activate_at,
                    split_delay,
                ));
                tokio::spawn(forward_fragmented(
                    sr,
                    cw,
                    shutdown_rx.clone(),
                    activate_at,
                    split_delay,
                ));
            }
        });

        Self {
            listen_addr,
            shutdown_tx,
            task,
        }
    }

    async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), self.task).await;
    }
}

/// H1（High #4）：控制面字节流跨 `heartbeat_interval` 分片到达时，独立持久 reader 不丢字节不断连。
#[tokio::test]
async fn h1_fragmented_control_frames_across_heartbeat_ticks_never_disconnect() {
    let pki = TestClusterPki::new();
    let (_wb, w_mat) = pki.issue_worker_material("worker-h1");
    let transport = ClusterTransportConfig {
        heartbeat_interval: Duration::from_millis(80),
        heartbeat_timeout: Duration::from_millis(600),
        heartbeat_miss_limit: 3,
        lease_ttl: Duration::from_millis(1200),
        ..fast_transport_config()
    };

    let master_cfg = MasterClusterConfig::new(
        ephemeral_loopback(),
        ephemeral_loopback(),
        pki.master_tls_config(),
    )
    .with_transport(transport.clone());
    let master = Arc::new(MasterCluster::bind(master_cfg).await.unwrap());

    // 分片间隔 110ms > heartbeat_interval (80ms)，确保控制帧读取跨越心跳发送 tick
    let ctrl_relay =
        FragmentingTcpRelay::start(master.control_addr(), Duration::from_millis(110)).await;
    let worker = WorkerClient::start(
        WorkerClusterConfig::new(
            ctrl_relay.listen_addr,
            master.data_addr(),
            pki.worker_tls_config(w_mat),
            "worker-h1",
        )
        .with_routes(default_worker_routes())
        .with_transport(transport),
        Arc::new(FixedBodyHandler { body: b"h1-ok" }),
    )
    .unwrap();
    let sid = worker.wait_active(Duration::from_secs(3)).await.unwrap();

    // 持续运行超过 6 个心跳周期并穿插 Drain/Resume 控制下行帧与业务派发
    tokio::time::sleep(Duration::from_millis(550)).await;
    assert_eq!(
        master.drain_node("worker-h1", "frag-check").unwrap(),
        ControlDeliveryStatus::Delivered
    );
    wait_until(
        Duration::from_secs(2),
        "worker observed Draining over fragmented ctrl",
        || {
            let s = worker.stats().state;
            async move { s == WorkerState::Draining }
        },
    )
    .await;
    assert_eq!(
        master.resume_node("worker-h1").unwrap(),
        ControlDeliveryStatus::Delivered
    );
    wait_until(
        Duration::from_secs(2),
        "worker resumed Active over fragmented ctrl",
        || {
            let s = worker.stats().state;
            async move { s == WorkerState::Active }
        },
    )
    .await;

    let stats = worker.stats();
    assert_eq!(
        stats.sessions_activated, 1,
        "fragmented ctrl must never drop session"
    );
    assert_eq!(stats.current_session_id.as_ref(), Some(&sid));
    let resp = master
        .dispatch(TunnelDispatchInput::new("GET", "/v1/ping"))
        .await
        .expect("dispatch ok after fragmented control traffic");
    assert_eq!(resp.body, Bytes::from_static(b"h1-ok"));

    worker.shutdown().await;
    master.shutdown().await;
    ctrl_relay.shutdown().await;
}

struct SlowWaitHandler {
    started: Arc<Notify>,
}

impl WorkerHandler for SlowWaitHandler {
    fn handle(
        &self,
        mut ctx: WorkerRequestContext,
        _req: WorkerTunnelRequest,
    ) -> WorkerHandlerFuture<'_> {
        let started = Arc::clone(&self.started);
        Box::pin(async move {
            started.notify_one();
            tokio::select! {
                _ = ctx.cancelled() => WorkerTunnelResponse::with_status(499, Bytes::from_static(b"cancelled")),
                _ = tokio::time::sleep(Duration::from_secs(8)) => WorkerTunnelResponse::ok(Bytes::from_static(b"late")),
            }
        })
    }
}

/// H2（Critical #1 + High #1）：跨热发布代际共享 `ClusterRevocationHub` 一次吊销同步截断两代集群与在途流。
#[tokio::test]
async fn h2_shared_revocation_hub_cuts_all_live_generations_and_inflight_streams() {
    let pki = TestClusterPki::new();
    let (w_bundle, w_mat) = pki.issue_worker_material("worker-shared-rev");
    let w_fp = extract_node_identity(&w_bundle.cert_chain[0])
        .unwrap()
        .cert_sha256;

    // 模拟热发布期间 v1 旧代次与 v2 新代次 MasterCluster 同时存活并共享同一 ClusterRevocationHub
    let master_v1 = Arc::new(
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
        .unwrap(),
    );
    let master_v2 = Arc::new(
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
        .unwrap(),
    );

    let started_v1 = Arc::new(Notify::new());
    let started_v2 = Arc::new(Notify::new());
    let spawn_rev_worker = |m: &MasterCluster, mat: DynamicTlsMaterial, notify: &Arc<Notify>| {
        WorkerClient::start(
            WorkerClusterConfig::new(
                m.control_addr(),
                m.data_addr(),
                pki.worker_tls_config(mat),
                "worker-shared-rev",
            )
            .with_routes(default_worker_routes())
            .with_transport(fast_transport_config())
            .with_stop_on_revoked(true),
            Arc::new(SlowWaitHandler {
                started: Arc::clone(notify),
            }),
        )
        .unwrap()
    };
    let worker_v1 = spawn_rev_worker(&master_v1, w_mat.clone(), &started_v1);
    let worker_v2 = spawn_rev_worker(&master_v2, w_mat, &started_v2);

    worker_v1.wait_active(Duration::from_secs(3)).await.unwrap();
    worker_v2.wait_active(Duration::from_secs(3)).await.unwrap();

    // 先在 v1 拿住一份旧目录句柄快照，并在 v1 与 v2 同时发起在途慢请求
    let stale_v1_lease = master_v1
        .directory()
        .select_for_dispatch("GET", "/v1/slow", None)
        .unwrap();
    let m1_req = tokio::spawn({
        let m1 = Arc::clone(&master_v1);
        async move {
            m1.dispatch(TunnelDispatchInput::new("GET", "/v1/slow"))
                .await
        }
    });
    let m2_req = tokio::spawn({
        let m2 = Arc::clone(&master_v2);
        async move {
            m2.dispatch(TunnelDispatchInput::new("GET", "/v1/slow"))
                .await
        }
    });
    tokio::time::timeout(Duration::from_secs(2), started_v1.notified())
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), started_v2.notified())
        .await
        .unwrap();

    // 通过跨代唯一中心按证书指纹执行一次热吊销
    let report = pki.hub.revoke_cert_sha256(w_fp);
    assert_eq!(report.revoked_active_sessions.len(), 2);
    assert!(master_v1.revocations().is_cert_revoked(&w_fp));
    assert!(master_v2.revocations().is_cert_revoked(&w_fp));
    assert!(stale_v1_lease.check_usable().is_err());
    assert!(stale_v1_lease.data_handle().is_aborted());
    drop(stale_v1_lease);

    // 两代目录同步清零，两代在途流均毫秒级强断绝不返回延迟响应
    assert_eq!(master_v1.stats().active_nodes, 0);
    assert_eq!(master_v2.stats().active_nodes, 0);
    assert!(
        tokio::time::timeout(Duration::from_secs(2), m1_req)
            .await
            .unwrap()
            .unwrap()
            .is_err()
    );
    assert!(
        tokio::time::timeout(Duration::from_secs(2), m2_req)
            .await
            .unwrap()
            .unwrap()
            .is_err()
    );

    worker_v1.shutdown().await;
    worker_v2.shutdown().await;
    master_v1.shutdown().await;
    master_v2.shutdown().await;
}

/// H3（High #3）：活跃会话短期证书到期后，Master 自动强断并摘除存量会话。
#[tokio::test]
async fn h3_active_session_with_short_lived_cert_aborts_automatically_on_expiry() {
    let pki = TestClusterPki::new();
    // 签发 2 秒后自然过期的真实短期 Worker 证书
    let short_bundle = pki.primary_ca.issue_short_lived_worker(
        DEFAULT_ENV,
        "worker-short",
        Duration::from_secs(2),
    );
    let short_mat = DynamicTlsMaterial::from_bundle(&short_bundle).unwrap();

    let master_cfg = MasterClusterConfig::new(
        ephemeral_loopback(),
        ephemeral_loopback(),
        pki.master_tls_config(),
    )
    .with_transport(fast_transport_config())
    .with_reap_interval(Duration::from_millis(100));
    let master = Arc::new(MasterCluster::bind(master_cfg).await.unwrap());

    let worker = WorkerClient::start(
        WorkerClusterConfig::new(
            master.control_addr(),
            master.data_addr(),
            pki.worker_tls_config(short_mat),
            "worker-short",
        )
        .with_routes(default_worker_routes())
        .with_transport(fast_transport_config()),
        Arc::new(FixedBodyHandler { body: b"short-ok" }),
    )
    .unwrap();
    worker.wait_active(Duration::from_secs(2)).await.unwrap();

    // 有效期内正常派发 200 OK
    let ok = master
        .dispatch(TunnelDispatchInput::new("GET", "/v1/ping"))
        .await
        .expect("dispatch before expiry");
    assert_eq!(ok.body, Bytes::from_static(b"short-ok"));

    // 等待证书自然到期：Master reaper 与派发前检查必须自动强断存量会话且新握手也被拒
    wait_until(
        Duration::from_secs(5),
        "expired short-lived worker evicted from directory",
        || {
            let m = Arc::clone(&master);
            async move { m.stats().active_nodes == 0 }
        },
    )
    .await;
    let after_err = master
        .dispatch(TunnelDispatchInput::new("GET", "/v1/ping"))
        .await
        .expect_err("expired worker must no longer serve requests");
    assert!(matches!(after_err, ClusterError::NodeUnavailable { .. }));

    worker.shutdown().await;
    master.shutdown().await;
}

/// H4（High #7 + High #9）：同 `SessionId` 重用凭 `SessionEpoch` 防误删、过期心跳禁复活、业务连续失败摘除。
#[tokio::test]
async fn h4_session_epoch_guards_reused_id_forbids_expired_resurrection_and_evicts_bad_data() {
    let pki = TestClusterPki::new();
    let (w_bundle, _) = pki.issue_worker_material("worker-h4");
    let identity = extract_node_identity(&w_bundle.cert_chain[0]).unwrap();

    let dir_cfg = DirectoryConfig {
        lease_ttl: Duration::from_millis(120),
        unhealthy_consecutive_failures: 2,
        ..DirectoryConfig::default()
    };
    let dir = NodeDirectory::new(pki.hub.reader(), dir_cfg).unwrap();

    let register_pair = |sid: &SessionId| {
        let (a1, b1) = tokio::io::duplex(4096);
        let (a2, b2) = tokio::io::duplex(4096);
        let ctrl = YamuxDriver::spawn(
            a1,
            yamux::Mode::Server,
            ChannelKind::Control,
            &YamuxChannelConfig::control_default(),
        )
        .unwrap();
        let data = YamuxDriver::spawn(
            a2,
            yamux::Mode::Server,
            ChannelKind::Data,
            &YamuxChannelConfig::data_default(),
        )
        .unwrap();
        let (tx, _rx) = tokio::sync::mpsc::channel(8);
        let mk = |channel, handle, control_tx| ChannelRegistration {
            session_id: sid.clone(),
            identity: identity.clone(),
            channel,
            route_version: 1,
            routes: default_worker_routes(),
            max_data_streams: 16,
            max_frame_bytes: 64 * 1024,
            handle,
            control_tx,
        };
        assert!(matches!(
            dir.register_channel(mk(ChannelKind::Control, ctrl.handle(), Some(tx)))
                .unwrap(),
            PairOutcome::Pending { .. }
        ));
        let epoch = match dir
            .register_channel(mk(ChannelKind::Data, data.handle(), None))
            .unwrap()
        {
            PairOutcome::ReadyToActivate { session, .. } => {
                dir.confirm_activated("worker-h4", sid, session.session_epoch)
                    .unwrap();
                session.session_epoch
            }
            _ => panic!("expected ReadyToActivate"),
        };
        (epoch, ctrl, data, b1, b2)
    };

    // 1. 故意使用完全相同的 SessionId 连续注册两代会话，验证不可复用 SessionEpoch 隔离
    let reused_sid = SessionId::new("reused-session-id").unwrap();
    let (epoch_1, _cd1, _dd1, _b11, _b12) = register_pair(&reused_sid);
    let (epoch_2, _cd2, _dd2, _b21, _b22) = register_pair(&reused_sid);
    assert_ne!(epoch_1, epoch_2);

    // 迟到的旧 epoch_1 关闭事件绝不能误删同 SessionId 的新 epoch_2 会话
    assert!(
        dir.on_session_closed(
            "worker-h4",
            &reused_sid,
            epoch_1,
            CloseReason::HeartbeatTimeout
        )
        .is_none()
    );
    assert_eq!(dir.get_node("worker-h4").unwrap().session_epoch, epoch_2);

    // 2. 业务通道连续两次独立派发传输失败达阈值（2 次）立即摘除并 abort_immediately()
    let mut lease_1 = dir
        .select_for_dispatch("GET", "/v1/test", Some("worker-h4"))
        .unwrap();
    assert_eq!(lease_1.record_transport_failure(), 1);
    drop(lease_1);
    let mut lease_2 = dir
        .select_for_dispatch("GET", "/v1/test", Some("worker-h4"))
        .unwrap();
    let failures = lease_2.record_transport_failure();
    assert_eq!(failures, 2);
    let evicted = dir
        .evict_unhealthy_data_channel("worker-h4", &reused_sid, epoch_2, failures)
        .expect("unhealthy data channel must be evicted");
    assert!(evicted.data_handle.as_ref().unwrap().is_aborted());
    assert_eq!(dir.active_count(), 0);
    drop(lease_2);

    // 3. 租约过期后迟到心跳严禁复活会话
    let sid_3 = SessionId::new("expiring-session").unwrap();
    let (epoch_3, _cd3, _dd3, _b31, _b32) = register_pair(&sid_3);
    tokio::time::sleep(Duration::from_millis(180)).await;
    let hb_res = dir.on_heartbeat("worker-h4", &sid_3, epoch_3, 0, None);
    assert!(
        hb_res.is_err(),
        "expired session must not be resurrected by late heartbeat"
    );
    assert_eq!(dir.active_count(), 0);
}

/// H5（Low #1 + Low #2）：先激活后调用 `wait_active()` 立即返回 + `drain_node`/`resume_node` 参数校验与明确状态。
#[tokio::test]
async fn h5_late_wait_active_succeeds_and_control_delivery_status_is_explicit() {
    let pki = TestClusterPki::new();
    let (_wb, w_mat) = pki.issue_worker_material("worker-h5");
    let master = Arc::new(
        MasterCluster::bind(
            MasterClusterConfig::new(
                ephemeral_loopback(),
                ephemeral_loopback(),
                pki.master_tls_config(),
            )
            .with_transport(fast_transport_config()),
        )
        .await
        .unwrap(),
    );

    let worker = WorkerClient::start(
        WorkerClusterConfig::new(
            master.control_addr(),
            master.data_addr(),
            pki.worker_tls_config(w_mat),
            "worker-h5",
        )
        .with_routes(default_worker_routes())
        .with_transport(fast_transport_config()),
        Arc::new(FixedBodyHandler { body: b"h5" }),
    )
    .unwrap();

    // 故意先在 Master 侧等 Worker 完成激活，再首次调用 worker.wait_active()（Low #1）
    wait_until(
        Duration::from_secs(3),
        "master sees worker-h5 active",
        || {
            let m = Arc::clone(&master);
            async move { m.stats().active_nodes == 1 }
        },
    )
    .await;
    let sid = worker
        .wait_active(Duration::from_millis(200))
        .await
        .expect("late wait_active must not miss send_replace notification");
    assert_eq!(
        master.directory().get_node("worker-h5").unwrap().session_id,
        sid
    );

    // 非法 node_id / 超长 reason 返回 InvalidConfig；不存在节点返回 NotFound（Low #2）
    assert!(matches!(
        master.drain_node("../bad", "ok"),
        Err(ClusterError::InvalidConfig(_))
    ));
    assert!(matches!(
        master.drain_node("worker-h5", "x".repeat(600)),
        Err(ClusterError::InvalidConfig(_))
    ));
    assert_eq!(
        master.drain_node("ghost-node", "ok").unwrap(),
        ControlDeliveryStatus::NotFound
    );
    assert_eq!(
        master.resume_node("ghost-node").unwrap(),
        ControlDeliveryStatus::NotFound
    );

    worker.shutdown().await;
    master.shutdown().await;
}

struct FramingAndOversizedRespHandler;

impl WorkerHandler for FramingAndOversizedRespHandler {
    fn handle(
        &self,
        _ctx: WorkerRequestContext,
        req: WorkerTunnelRequest,
    ) -> WorkerHandlerFuture<'_> {
        Box::pin(async move {
            match req.path.as_str() {
                "/v1/no-content" => {
                    WorkerTunnelResponse::with_status(204, Bytes::from_static(b"illegal-body"))
                        .with_header("content-length", "9999")
                }
                "/v1/huge-resp" => WorkerTunnelResponse::ok(Bytes::from(vec![b'R'; 2048])),
                _ => WorkerTunnelResponse::ok(Bytes::from_static(b"real-body"))
                    .with_header("content-length", "123456"),
            }
        })
    }
}

/// H6（High #14 + Medium #1）：网关安全修正 `204`/伪造 `Content-Length` 与上游响应超限返 `502` 且不断连。
#[tokio::test]
async fn h6_gateway_fixes_forged_content_length_204_and_maps_oversized_response_to_502() {
    let pki = TestClusterPki::new();
    let (_wb, w_mat) = pki.issue_worker_material("worker-h6");
    let small_limits = ClusterProtocolLimits {
        max_frame_bytes: 2048,
        max_headers: 32,
        max_header_bytes: 512,
        max_body_bytes: 512,
    };
    let transport = ClusterTransportConfig {
        protocol: small_limits,
        ..fast_transport_config()
    };

    let master = Arc::new(
        MasterCluster::bind(
            MasterClusterConfig::new(
                ephemeral_loopback(),
                ephemeral_loopback(),
                pki.master_tls_config(),
            )
            .with_transport(transport.clone()),
        )
        .await
        .unwrap(),
    );
    let worker = WorkerClient::start(
        WorkerClusterConfig::new(
            master.control_addr(),
            master.data_addr(),
            pki.worker_tls_config(w_mat),
            "worker-h6",
        )
        .with_routes(default_worker_routes())
        .with_transport(transport),
        Arc::new(FramingAndOversizedRespHandler),
    )
    .unwrap();
    worker.wait_active(Duration::from_secs(3)).await.unwrap();

    let route_cfg = ClusterRouteConfig::default().with_path_prefix_strip("/cluster");
    let app = KastronAppBuilder::new()
        .route(
            RouteSpec::get("h6.normal", "/cluster/v1/normal", AccessPolicy::public()),
            cluster_proxy_handler(Arc::clone(&master), route_cfg.clone()),
        )
        .route(
            RouteSpec::get(
                "h6.nocontent",
                "/cluster/v1/no-content",
                AccessPolicy::public(),
            ),
            cluster_proxy_handler(Arc::clone(&master), route_cfg.clone()),
        )
        .route(
            RouteSpec::get("h6.huge", "/cluster/v1/huge-resp", AccessPolicy::public()),
            cluster_proxy_handler(Arc::clone(&master), route_cfg),
        )
        .build()
        .unwrap();
    let server = RunningTcpServer::spawn(app).await;

    // 1. 伪造 Content-Length: 123456 被修正为真实体长度 9
    let normal = send_http(server.addr, "GET", "/cluster/v1/normal", &[], b"").await;
    assert_eq!(normal.status, 200);
    assert_eq!(normal.body, b"real-body");
    assert_eq!(normal.header("content-length"), Some("9"));

    // 2. 204 No Content 携带非法体与伪造 Content-Length: 9999 被网关安全清空，符合 RFC 9110
    let no_content = send_http(server.addr, "GET", "/cluster/v1/no-content", &[], b"").await;
    assert_eq!(no_content.status, 204);
    assert!(no_content.body.is_empty());

    // 3. 上游返回超限 2048B 响应（超过 512B 预算）-> 网关返回 502 Bad Gateway 而非 413，且通道持续存活
    let huge = send_http(server.addr, "GET", "/cluster/v1/huge-resp", &[], b"").await;
    assert_eq!(huge.status, 502);
    assert_eq!(
        master.directory().get_node("worker-h6").unwrap().state,
        SessionState::Active
    );

    let after = send_http(server.addr, "GET", "/cluster/v1/normal", &[], b"").await;
    assert_eq!(
        (after.status, after.body.as_slice()),
        (200, &b"real-body"[..])
    );

    server.shutdown().await;
    worker.shutdown().await;
    master.shutdown().await;
}
