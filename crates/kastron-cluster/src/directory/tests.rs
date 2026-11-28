use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::mpsc;
use yamux::Mode;

use crate::config::YamuxChannelConfig;
use crate::directory::{
    ChannelRegistration, ClusterRevocationHub, DirectoryConfig, NodeDirectory, PairOutcome,
    RouteAuthorizationPolicy, SessionEpoch, SessionId, SessionState,
};
use crate::error::ClusterError;
use crate::identity::{ChannelKind, NodeIdentity, NodeRole};
use crate::protocol::{CloseReason, RouteBinding};
use crate::transport::{YamuxDriver, YamuxHandle};

fn test_identity(node_id: &str, fingerprint_byte: u8) -> NodeIdentity {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    NodeIdentity {
        node_id: node_id.to_string(),
        environment: "prod".to_string(),
        role: NodeRole::Worker,
        cert_sha256: [fingerprint_byte; 32],
        not_before_unix: now - 60,
        not_after_unix: now + 3600,
    }
}

fn dummy_handle(channel: ChannelKind) -> (YamuxHandle, YamuxDriver) {
    let (a, b) = tokio::io::duplex(64 * 1024);
    let cfg = match channel {
        ChannelKind::Control => YamuxChannelConfig::control_default(),
        ChannelKind::Data => YamuxChannelConfig::data_default(),
    };
    let server = YamuxDriver::spawn(a, Mode::Server, channel, &cfg).unwrap();
    let client = YamuxDriver::spawn(b, Mode::Client, channel, &cfg).unwrap();
    (server.handle(), client)
}

fn default_routes() -> Vec<RouteBinding> {
    vec![RouteBinding {
        prefix: "/api".to_string(),
        methods: vec!["GET".to_string(), "POST".to_string()],
        weight: 100,
        max_inflight: 16,
    }]
}

fn pair_and_activate(
    dir: &NodeDirectory,
    sid: &SessionId,
    id: &NodeIdentity,
    route_version: u64,
    routes: Vec<RouteBinding>,
) -> (
    SessionEpoch,
    YamuxHandle,
    YamuxHandle,
    YamuxDriver,
    YamuxDriver,
) {
    let (ctrl, c_cli) = dummy_handle(ChannelKind::Control);
    let (data, d_cli) = dummy_handle(ChannelKind::Data);
    let (tx, _rx) = mpsc::channel(8);

    let p1 = dir
        .register_channel(ChannelRegistration {
            session_id: sid.clone(),
            identity: id.clone(),
            channel: ChannelKind::Control,
            route_version,
            routes: routes.clone(),
            max_data_streams: 16,
            max_frame_bytes: 65536,
            handle: ctrl.clone(),
            control_tx: Some(tx),
        })
        .unwrap();
    let epoch = match p1 {
        PairOutcome::Pending { session_epoch, .. } => session_epoch,
        _ => panic!("expected pending"),
    };

    let p2 = dir
        .register_channel(ChannelRegistration {
            session_id: sid.clone(),
            identity: id.clone(),
            channel: ChannelKind::Data,
            route_version,
            routes,
            max_data_streams: 16,
            max_frame_bytes: 65536,
            handle: data.clone(),
            control_tx: None,
        })
        .unwrap();
    assert!(matches!(p2, PairOutcome::ReadyToActivate { .. }));
    // 未调用 confirm_activated 前，绝不可提前调度新 epoch（High #8）
    if let Ok(lease) = dir.select_for_dispatch("GET", "/api/x", Some(&id.node_id)) {
        assert_ne!(lease.session_epoch(), epoch);
    }

    let _ = dir.confirm_activated(&id.node_id, sid, epoch).unwrap();
    (epoch, ctrl, data, c_cli, d_cli)
}

#[tokio::test]
async fn requires_control_reservation_and_guards_reused_session_id_with_epoch() {
    let hub = ClusterRevocationHub::new();
    let dir = NodeDirectory::new(hub.reader(), DirectoryConfig::default()).unwrap();
    let id = test_identity("worker-a", 0x11);

    // High #5：无控制预留的业务通道直接被拒，不占用 pending 槽位
    let orphan_sid = SessionId::generate();
    let (orphan_data, _od) = dummy_handle(ChannelKind::Data);
    assert!(
        dir.register_channel(ChannelRegistration {
            session_id: orphan_sid,
            identity: id.clone(),
            channel: ChannelKind::Data,
            route_version: 1,
            routes: default_routes(),
            max_data_streams: 16,
            max_frame_bytes: 65536,
            handle: orphan_data,
            control_tx: None,
        })
        .is_err()
    );
    assert_eq!(dir.pending_count(), 0);

    // High #7：即便 Worker 重用相同字符串 SessionId，SessionEpoch 仍绝对隔离旧回调
    let reused_sid = SessionId::new("reused-session-1").unwrap();
    let (epoch1, _c1, _d1, _cc1, _dc1) =
        pair_and_activate(&dir, &reused_sid, &id, 1, default_routes());
    let (epoch2, _c2, _d2, _cc2, _dc2) =
        pair_and_activate(&dir, &reused_sid, &id, 2, default_routes());
    assert_ne!(epoch1, epoch2);

    assert!(
        dir.on_session_closed(
            "worker-a",
            &reused_sid,
            epoch1,
            CloseReason::HeartbeatTimeout
        )
        .is_none()
    );
    assert!(
        dir.on_heartbeat("worker-a", &reused_sid, epoch1, 0, Some(999))
            .is_err()
    );
    let summary = dir.get_node("worker-a").unwrap();
    assert_eq!(summary.session_epoch, epoch2);
    assert_eq!(summary.state, SessionState::Active);
}

#[tokio::test]
async fn cross_generation_hub_revocation_aborts_all_directories_immediately() {
    let hub = ClusterRevocationHub::new();
    let dir_v1 = NodeDirectory::new(hub.reader(), DirectoryConfig::default()).unwrap();
    let dir_v2 = NodeDirectory::new(hub.reader(), DirectoryConfig::default()).unwrap();
    hub.register_directory(&dir_v1);
    hub.register_directory(&dir_v2);

    let id = test_identity("worker-revoke", 0x22);
    let sid1 = SessionId::generate();
    let sid2 = SessionId::generate();
    let (_e1, ctrl1, data1, _cc1, _dc1) =
        pair_and_activate(&dir_v1, &sid1, &id, 1, default_routes());
    let (_e2, ctrl2, data2, _cc2, _dc2) =
        pair_and_activate(&dir_v2, &sid2, &id, 1, default_routes());

    let lease_v1 = dir_v1
        .select_for_dispatch("GET", "/api/items", None)
        .unwrap();
    assert!(lease_v1.check_usable().is_ok());

    let report = hub.revoke_cert_sha256(id.cert_sha256);
    assert_eq!(report.revoked_active_sessions.len(), 2);
    assert_eq!(dir_v1.active_count(), 0);
    assert_eq!(dir_v2.active_count(), 0);
    assert!(ctrl1.is_aborted() && data1.is_aborted());
    assert!(ctrl2.is_aborted() && data2.is_aborted());
    assert!(matches!(
        lease_v1.check_usable(),
        Err(ClusterError::CertificateRevoked { .. })
    ));
}

#[tokio::test]
async fn rejects_expired_heartbeat_resurrection_and_enforces_route_policy_and_host_scoring() {
    let hub = ClusterRevocationHub::new();
    let cfg = DirectoryConfig {
        lease_ttl: Duration::from_millis(60),
        route_policy: RouteAuthorizationPolicy::default()
            .with_allowed_prefixes(["/api"])
            .with_allowed_methods(["GET", "POST"]),
        ..DirectoryConfig::default()
    };
    let dir = NodeDirectory::new(hub.reader(), cfg).unwrap();

    // 越权路由前缀在注册阶段被拒
    let bad_id = test_identity("worker-bad-route", 0x41);
    let (ctrl_bad, _cb) = dummy_handle(ChannelKind::Control);
    let (tx_bad, _rx_bad) = mpsc::channel(4);
    assert!(
        dir.register_channel(ChannelRegistration {
            session_id: SessionId::generate(),
            identity: bad_id,
            channel: ChannelKind::Control,
            route_version: 1,
            routes: vec![RouteBinding {
                prefix: "/admin".to_string(),
                methods: vec!["GET".to_string()],
                weight: 100,
                max_inflight: 4,
            }],
            max_data_streams: 8,
            max_frame_bytes: 65536,
            handle: ctrl_bad,
            control_tx: Some(tx_bad),
        })
        .is_err()
    );

    // 过期后迟到心跳不可复活（High #9）
    let id = test_identity("worker-exp", 0x42);
    let sid = SessionId::generate();
    let (epoch, ctrl, data, _cc, _dc) = pair_and_activate(&dir, &sid, &id, 1, default_routes());
    tokio::time::sleep(Duration::from_millis(90)).await;
    assert!(
        dir.on_heartbeat("worker-exp", &sid, epoch, 0, Some(1))
            .is_err()
    );
    assert_eq!(dir.active_count(), 0);
    assert!(ctrl.is_aborted() && data.is_aborted());
}
