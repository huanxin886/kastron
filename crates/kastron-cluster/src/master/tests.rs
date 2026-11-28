use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, ExtendedKeyUsagePurpose,
    IsCa, KeyPair, KeyUsagePurpose, SanType,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};

use crate::config::{ClusterProtocolLimits, ClusterTransportConfig};
use crate::directory::{ClusterRevocationHub, ControlDeliveryStatus, SessionState};
use crate::error::ClusterError;
use crate::identity::{DynamicTlsMaterial, TlsCertBundle, WorkerTlsConfig};
use crate::master::{
    ClusterRouteConfig, MasterCluster, MasterClusterConfig, TunnelDispatchInput,
    cluster_proxy_handler,
};
use crate::protocol::{ResponseHeaderPolicy, RouteBinding, TunnelCaller};
use crate::worker::{
    WorkerClient, WorkerClusterConfig, WorkerHandler, WorkerHandlerFuture, WorkerRequestContext,
    WorkerState, WorkerTunnelRequest, WorkerTunnelResponse,
};

struct TestCa {
    cert: Certificate,
    key: KeyPair,
}

impl TestCa {
    fn generate() -> Self {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let mut dn = DistinguishedName::new();
        dn.push(rcgen::DnType::CommonName, "kastron-test-ca");
        params.distinguished_name = dn;
        let key = KeyPair::generate().expect("generate ca key");
        let cert = params.self_signed(&key).expect("self sign ca");
        Self { cert, key }
    }

    fn der(&self) -> CertificateDer<'static> {
        self.cert.der().clone()
    }

    fn issue_leaf(&self, dns: &[&str], spiffe_uri: &str) -> TlsCertBundle {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        for name in dns {
            params
                .subject_alt_names
                .push(SanType::DnsName((*name).try_into().expect("valid dns")));
        }
        params
            .subject_alt_names
            .push(SanType::URI(spiffe_uri.try_into().expect("valid spiffe")));
        let key = KeyPair::generate().expect("generate leaf key");
        let cert = params
            .signed_by(&key, &self.cert, &self.key)
            .expect("sign leaf");
        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        TlsCertBundle::new(vec![cert.der().clone()], private_key)
    }
}

struct EchoAndSlowHandler {
    cancel_observed: Arc<AtomicBool>,
    leaked_auth_seen: Arc<AtomicBool>,
}

impl WorkerHandler for EchoAndSlowHandler {
    fn handle(
        &self,
        mut ctx: WorkerRequestContext,
        req: WorkerTunnelRequest,
    ) -> WorkerHandlerFuture<'_> {
        let cancel_flag = Arc::clone(&self.cancel_observed);
        let auth_flag = Arc::clone(&self.leaked_auth_seen);
        Box::pin(async move {
            if req.headers.iter().any(|(k, _)| {
                k.eq_ignore_ascii_case("authorization")
                    || k.eq_ignore_ascii_case("cookie")
                    || k.eq_ignore_ascii_case("x-api-key")
            }) {
                auth_flag.store(true, Ordering::Release);
            }
            if req.path == "/api/slow" {
                tokio::select! {
                    _ = ctx.cancelled() => {
                        cancel_flag.store(true, Ordering::Release);
                        return WorkerTunnelResponse::with_status(499, Bytes::from_static(b"cancelled"));
                    }
                    _ = tokio::time::sleep(Duration::from_secs(5)) => {
                        return WorkerTunnelResponse::ok(Bytes::from_static(b"slow-done"));
                    }
                }
            }
            let subject = req
                .caller
                .as_ref()
                .map(|c| c.subject.as_str())
                .unwrap_or("anon");
            let body = format!("{}:{}:{}", req.method, req.path, subject);
            WorkerTunnelResponse::ok(Bytes::from(body))
                .with_header("set-cookie", "a=1; Path=/")
                .with_header("set-cookie", "b=2; HttpOnly")
                .with_header("content-length", "99999")
                .with_header("x-kastron-forged", "must-strip")
        })
    }
}

fn fast_transport() -> ClusterTransportConfig {
    ClusterTransportConfig {
        protocol: ClusterProtocolLimits {
            max_frame_bytes: 64 * 1024,
            max_headers: 32,
            max_header_bytes: 8 * 1024,
            max_body_bytes: 32 * 1024,
        },
        heartbeat_interval: Duration::from_millis(80),
        heartbeat_timeout: Duration::from_millis(250),
        heartbeat_miss_limit: 2,
        lease_ttl: Duration::from_millis(400),
        reconnect_initial_backoff: Duration::from_millis(40),
        reconnect_max_backoff: Duration::from_millis(200),
        ..ClusterTransportConfig::default()
    }
}

#[tokio::test]
async fn end_to_end_mtls_tunnel_dispatch_cancel_drain_and_hot_revocation() {
    let ca = TestCa::generate();
    let master_bundle = ca.issue_leaf(
        &["master.kastron.local"],
        "spiffe://kastron/prod/master/m-1",
    );
    let worker_bundle = ca.issue_leaf(
        &["worker-1.kastron.local"],
        "spiffe://kastron/prod/worker/w-1",
    );
    let master_material = DynamicTlsMaterial::from_bundle(&master_bundle).unwrap();
    let worker_material = DynamicTlsMaterial::from_bundle(&worker_bundle).unwrap();
    let hub = ClusterRevocationHub::new();

    let master_tls = hub
        .master_tls_config(vec![ca.der()], master_material)
        .with_expected_environment("prod");
    let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let master_cfg = MasterClusterConfig::new(loopback, loopback, master_tls)
        .with_revocation_hub(hub.clone())
        .with_transport(fast_transport())
        .with_reap_interval(Duration::from_millis(50));
    let master = Arc::new(MasterCluster::bind(master_cfg).await.unwrap());

    let worker_tls = WorkerTlsConfig::new(
        vec![ca.der()],
        worker_material,
        ServerName::try_from("master.kastron.local").unwrap(),
    )
    .with_expected_master_environment("prod");
    let worker_cfg =
        WorkerClusterConfig::new(master.control_addr(), master.data_addr(), worker_tls, "w-1")
            .with_transport(fast_transport())
            .with_routes(vec![RouteBinding {
                prefix: "/api".to_string(),
                methods: vec!["GET".to_string(), "POST".to_string()],
                weight: 100,
                max_inflight: 16,
            }]);

    let cancel_observed = Arc::new(AtomicBool::new(false));
    let leaked_auth_seen = Arc::new(AtomicBool::new(false));
    let handler = Arc::new(EchoAndSlowHandler {
        cancel_observed: Arc::clone(&cancel_observed),
        leaked_auth_seen: Arc::clone(&leaked_auth_seen),
    });
    let worker = WorkerClient::start(worker_cfg, handler).unwrap();
    let sid = worker.wait_active(Duration::from_secs(5)).await.unwrap();
    assert_eq!(master.stats().active_nodes, 1);

    // 1. 正常派发：剥离敏感凭据 + 授权多值 set-cookie + 修正上游伪造 Content-Length + 剥离 x-kastron-*
    let mut input = TunnelDispatchInput::new("GET", "/api/orders");
    input.headers.push((
        "authorization".to_string(),
        "Bearer super-secret-token".to_string(),
    ));
    input
        .headers
        .push(("cookie".to_string(), "sid=secret".to_string()));
    input
        .headers
        .push(("x-api-key".to_string(), "secret-key".to_string()));
    input.response_headers = ResponseHeaderPolicy::strict().with_allow_set_cookie(true);
    input.caller = Some(TunnelCaller {
        subject: "alice".to_string(),
        scheme: "bearer".to_string(),
        scopes: vec!["orders:read".to_string()],
    });
    let resp = master.dispatch(input).await.unwrap();
    assert!(!leaked_auth_seen.load(Ordering::Acquire));
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, Bytes::from_static(b"GET:/api/orders:alice"));
    assert_eq!(resp.session_id, sid);
    let (_, header_map, body) = resp.into_http_parts_for_method("GET").unwrap();
    assert_eq!(header_map.get_all("set-cookie").iter().count(), 2);
    assert!(header_map.get("x-kastron-forged").is_none());
    assert_eq!(
        header_map.get("content-length").unwrap().to_str().unwrap(),
        body.len().to_string()
    );

    // 2. 协议支持矩阵拒绝 Upgrade/WebSocket（返回 501）
    let mut ws_req = TunnelDispatchInput::new("GET", "/api/ws");
    ws_req
        .headers
        .push(("upgrade".to_string(), "websocket".to_string()));
    assert!(matches!(
        master.dispatch(ws_req).await,
        Err(ClusterError::UnsupportedProtocol {
            kind: "websocket",
            status: 501,
            ..
        })
    ));

    // 3. 超体上限返回 BodyTooLarge (413) 且绝不撕毁底层连接
    let mut big_req = TunnelDispatchInput::new("POST", "/api/orders");
    big_req.body = Bytes::from(vec![b'x'; 40 * 1024]);
    assert!(matches!(
        master.dispatch(big_req).await,
        Err(ClusterError::BodyTooLarge { .. })
    ));
    assert_eq!(master.stats().active_nodes, 1);

    // 4. 调用方 Drop future 传播取消并 100% 归还在途计数
    let slow_input = TunnelDispatchInput::new("GET", "/api/slow");
    let master_for_slow = Arc::clone(&master);
    let slow_handle = tokio::spawn(async move { master_for_slow.dispatch(slow_input).await });
    tokio::time::sleep(Duration::from_millis(60)).await;
    slow_handle.abort();
    let _ = slow_handle.await;
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(
        master.directory().get_node("w-1").unwrap().metrics.inflight,
        0
    );
    assert!(cancel_observed.load(Ordering::Acquire));

    // 5. Drain / Resume 明确投递状态闭环
    assert_eq!(
        master.drain_node("w-1", "maintenance").unwrap(),
        ControlDeliveryStatus::Delivered
    );
    assert_eq!(
        master.directory().get_node("w-1").unwrap().state,
        SessionState::Draining
    );
    assert!(matches!(
        master
            .dispatch(TunnelDispatchInput::new("GET", "/api/orders"))
            .await,
        Err(ClusterError::NodeUnavailable { .. })
    ));
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(worker.stats().state, WorkerState::Draining);

    assert_eq!(
        master.resume_node("w-1").unwrap(),
        ControlDeliveryStatus::Delivered
    );
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(worker.stats().state, WorkerState::Active);

    // 6. 构造 Kastron 路由代理处理器
    let _app = kastron::KastronAppBuilder::new()
        .route(
            kastron::RouteSpec::get("cluster_orders", "/orders", kastron::AccessPolicy::Public),
            cluster_proxy_handler(
                Arc::clone(&master),
                ClusterRouteConfig::default().with_path_prefix_strip("/cluster"),
            ),
        )
        .build()
        .unwrap();

    // 7. 三步即时热吊销：经跨代中心立即摘除并强中止，阻断重连
    let report = master.revoke_node("w-1");
    assert_eq!(report.revoked_active_sessions.len(), 1);
    assert_eq!(master.stats().active_nodes, 0);
    assert!(master.revocations().is_node_revoked("w-1"));
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(master.stats().active_nodes, 0);

    worker.shutdown().await;
    master.shutdown().await;
}

#[cfg(feature = "reload")]
#[tokio::test]
async fn master_cluster_module_enforces_fresh_active_retired_lifecycle_with_shared_listeners() {
    use crate::master::{MASTER_CLUSTER_SERVICE_KEY, MasterClusterModule, SharedClusterListeners};
    use kastron::ServiceContainer;

    let ca = TestCa::generate();
    let master_bundle = ca.issue_leaf(
        &["master.kastron.local"],
        "spiffe://kastron/prod/master/m-mod",
    );
    let master_material = DynamicTlsMaterial::from_bundle(&master_bundle).unwrap();
    let hub = ClusterRevocationHub::new();
    let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let listeners = SharedClusterListeners::bind(loopback, loopback)
        .await
        .unwrap();

    let cfg_v1 = MasterClusterConfig::new(
        loopback,
        loopback,
        hub.master_tls_config(vec![ca.der()], master_material.clone()),
    );
    let cfg_v2 = MasterClusterConfig::new(
        loopback,
        loopback,
        hub.master_tls_config(vec![ca.der()], master_material),
    );

    let mod_v1 = Arc::new(
        MasterClusterModule::new(cfg_v1).with_shared_resources(hub.clone(), listeners.clone()),
    );
    let mod_v2 =
        Arc::new(MasterClusterModule::new(cfg_v2).with_shared_resources(hub, listeners.clone()));

    let services1 = ServiceContainer::new();
    let init1 = kastron::InitializedModules::initialize(
        1,
        vec![mod_v1.clone()],
        services1.clone(),
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    assert_eq!(
        mod_v1.active_cluster().unwrap().control_addr(),
        listeners.control_addr()
    );
    assert!(
        services1
            .get::<MasterCluster>(MASTER_CLUSTER_SERVICE_KEY)
            .is_some()
    );

    // 固定端口热发布：v2 在 v1 仍在线时于相同固定端口初始化成功！
    let services2 = ServiceContainer::new();
    let init2 = kastron::InitializedModules::initialize(
        2,
        vec![mod_v2.clone()],
        services2.clone(),
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    assert_eq!(
        mod_v2.active_cluster().unwrap().control_addr(),
        listeners.control_addr()
    );

    let report1 = init1.shutdown(Duration::from_secs(2)).await;
    assert!(report1.is_clean());
    assert!(mod_v1.active_cluster().is_none());

    // Retired 模块严禁再次初始化复用
    let reinit = kastron::InitializedModules::initialize(
        3,
        vec![mod_v1],
        ServiceContainer::new(),
        Duration::from_secs(2),
    )
    .await;
    assert!(reinit.is_err());

    let report2 = init2.shutdown(Duration::from_secs(2)).await;
    assert!(report2.is_clean());
}
