//! D3：真实 `kastron-cluster` mTLS 1.3 (`MasterCluster` + `WorkerClient` + SPIFFE SAN)
//! + `DeployWorkerHandler` + 代际隔离 `WasmRuntime` 端到端全链路验收测试。
//!
//! 覆盖：
//! - 业务请求经 mTLS 命中 v1 -> 伪造单签部署被 Worker 本地拒返 403 且 v1 无损；
//! - 歧义路径（`..` / `%2e%2e`）返 400、管理子路径（`/__kastron_deploy/apply/sub`）返 404 不跌落业务路由、
//!   错误响应严格脱敏不回显本地路径；
//! - 带同步 `Barrier` 的真实 mTLS **切流期间并行在线业务请求零 502**；
//! - 合法双签 `Stop {}` 后 Master 收到受控 `503`；
//! - 合法双签 `Rollback` 恢复 v1。

#![forbid(unsafe_code)]

mod common;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use kastron_cluster::{
    ClusterRevocationHub, ClusterTransportConfig, DynamicTlsMaterial, MasterCluster,
    MasterClusterConfig, MasterTlsConfig, RevocationList, RouteBinding, TlsCertBundle,
    TunnelDispatchInput, WorkerClient, WorkerClusterConfig, WorkerTlsConfig,
};
use kastron_deploy::{
    DEFAULT_DEPLOY_ENDPOINT_PATH, DeployAction, DeployAgent, DeployAgentConfig, DeployReceipt,
    DeployRequest, DeployWorkerHandler, DeployWorkerHandlerConfig, ModuleRuntimeState,
};
use kastron_plugin_wasm::{
    HostHttpRequest, HostHttpResponse, HostIoError, HostIoFuture, HostIoProvider,
};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, ExtendedKeyUsagePurpose,
    IsCa, KeyPair, KeyUsagePurpose, SanType,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tokio::sync::Barrier;

use common::{
    DEFAULT_ENV, DEFAULT_MODULE_ID, TestTrustSuite, host_kv_get_component, now_unix_secs,
    static_status_component,
};

const MASTER_DNS: &str = "master.kastron.local";

struct EphemeralClusterPki {
    ca_cert: Certificate,
    ca_key: KeyPair,
}

impl EphemeralClusterPki {
    fn new() -> Self {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let mut dn = DistinguishedName::new();
        dn.push(rcgen::DnType::CommonName, "kastron-m7-test-ca");
        params.distinguished_name = dn;
        let ca_key = KeyPair::generate().expect("generate test CA key");
        let ca_cert = params.self_signed(&ca_key).expect("self-sign test CA");
        Self { ca_cert, ca_key }
    }

    fn ca_der(&self) -> CertificateDer<'static> {
        self.ca_cert.der().clone()
    }

    fn issue_leaf(&self, dns_names: &[&str], uris: &[&str]) -> TlsCertBundle {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        for dns in dns_names {
            params
                .subject_alt_names
                .push(SanType::DnsName((*dns).try_into().expect("valid DNS SAN")));
        }
        for uri in uris {
            params
                .subject_alt_names
                .push(SanType::URI((*uri).try_into().expect("valid URI SAN")));
        }
        let key = KeyPair::generate().expect("generate leaf key");
        let cert = params
            .signed_by(&key, &self.ca_cert, &self.ca_key)
            .expect("sign leaf cert");
        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        TlsCertBundle::new(vec![cert.der().clone()], private_key)
    }

    fn master_tls_config(&self, hub: &ClusterRevocationHub) -> MasterTlsConfig {
        let spiffe = format!("spiffe://kastron/{DEFAULT_ENV}/master/master-m7");
        let bundle = self.issue_leaf(&[MASTER_DNS], &[&spiffe]);
        let material = DynamicTlsMaterial::from_bundle(&bundle).expect("master material");
        hub.master_tls_config(vec![self.ca_der()], material)
            .with_expected_environment(DEFAULT_ENV)
    }

    fn worker_tls_config(&self, node_id: &str) -> WorkerTlsConfig {
        let spiffe = format!("spiffe://kastron/{DEFAULT_ENV}/worker/{node_id}");
        let bundle = self.issue_leaf(&[], &[&spiffe]);
        let material = DynamicTlsMaterial::from_bundle(&bundle).expect("worker material");
        WorkerTlsConfig::new(
            vec![self.ca_der()],
            material,
            ServerName::try_from(MASTER_DNS).expect("valid master server name"),
        )
        .with_expected_master_environment(DEFAULT_ENV)
    }
}

struct CutoverBarrierProvider {
    barrier: Arc<Barrier>,
}

impl HostIoProvider for CutoverBarrierProvider {
    fn kv_get<'a>(
        &'a self,
        _key: &'a str,
        _max_value_bytes: usize,
    ) -> HostIoFuture<'a, Option<Bytes>> {
        let barrier = Arc::clone(&self.barrier);
        Box::pin(async move {
            barrier.wait().await;
            Ok(Some(Bytes::from_static(b"cluster-v1-inflight")))
        })
    }

    fn http_call(&self, _req: HostHttpRequest) -> HostIoFuture<'_, HostHttpResponse> {
        Box::pin(async { Err(HostIoError::UpstreamFailed("unused".to_string())) })
    }
}

fn ephemeral_loopback() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

fn fast_transport_config() -> ClusterTransportConfig {
    ClusterTransportConfig {
        handshake_timeout: Duration::from_secs(3),
        heartbeat_interval: Duration::from_millis(250),
        heartbeat_timeout: Duration::from_millis(500),
        lease_ttl: Duration::from_secs(5),
        ..ClusterTransportConfig::default()
    }
}

#[tokio::test]
async fn d3_mtls_cluster_signed_deploy_parallel_cutover_stop_and_rollback_e2e() {
    let suite = TestTrustSuite::new();
    let ceiling = suite.default_ceiling();
    let scope = suite.default_scope();
    let now = now_unix_secs();

    let inflight_parallel = 2usize;
    let cutover_barrier = Arc::new(Barrier::new(inflight_parallel + 1));
    let provider = Arc::new(CutoverBarrierProvider {
        barrier: Arc::clone(&cutover_barrier),
    });

    // 1. 初始化 Worker 本地部署控制器并激活 v1（空体 GET 直接返 200 "probe-ok"，非空体 POST 经 Barrier 返 "cluster-v1-inflight"）。
    let dir = tempfile::tempdir().expect("tempdir");
    let (agent, _summary) = DeployAgent::open_and_recover(
        dir.path(),
        suite.trust_root(),
        ceiling,
        provider,
        DeployAgentConfig::default(),
    )
    .await
    .expect("open deploy agent");
    let agent = Arc::new(agent);

    let wasm_v1 = host_kv_get_component("tenant/a/e2e", 1, true);
    let mut manifest_v1 = suite.build_manifest(DEFAULT_MODULE_ID, "1.0.0", &wasm_v1, now);
    manifest_v1.requested_capabilities.allowed_kv_prefixes = vec!["tenant/a".to_string()];
    let auth_v1 = suite.build_auth(
        scope.clone(),
        1,
        TestTrustSuite::activate_action(&manifest_v1),
        now,
    );
    agent
        .apply_deploy(DeployRequest::activate(
            suite.sign_auth(auth_v1),
            suite.sign_manifest(manifest_v1.clone()),
            wasm_v1,
        ))
        .await
        .expect("initial v1 activation");

    // 2. 启动真实 mTLS 1.3 MasterCluster 与零入站 WorkerClient + DeployWorkerHandler（含宽业务前缀 `/` 验证管理空间隔离）。
    let pki = EphemeralClusterPki::new();
    let hub = ClusterRevocationHub::from_list(RevocationList::new());
    let master_cfg = MasterClusterConfig::new(
        ephemeral_loopback(),
        ephemeral_loopback(),
        pki.master_tls_config(&hub),
    )
    .with_revocation_hub(hub)
    .with_transport(fast_transport_config());
    let master = Arc::new(MasterCluster::bind(master_cfg).await.expect("bind master"));

    let handler_cfg = DeployWorkerHandlerConfig::new()
        .with_deploy_endpoint(Some(DEFAULT_DEPLOY_ENDPOINT_PATH.to_string()))
        .with_route("/", scope.clone());
    let handler = Arc::new(
        DeployWorkerHandler::new(Arc::clone(&agent), handler_cfg).expect("build worker handler"),
    );

    let worker_cfg = WorkerClusterConfig::new(
        master.control_addr(),
        master.data_addr(),
        pki.worker_tls_config("worker-edge-01"),
        "worker-edge-01",
    )
    .with_routes(vec![
        RouteBinding {
            prefix: "/".to_string(),
            methods: vec!["GET".to_string(), "POST".to_string()],
            weight: 100,
            max_inflight: 64,
        },
        RouteBinding {
            prefix: DEFAULT_DEPLOY_ENDPOINT_PATH.to_string(),
            methods: vec!["GET".to_string(), "POST".to_string()],
            weight: 100,
            max_inflight: 8,
        },
    ])
    .with_transport(fast_transport_config());

    let worker = WorkerClient::start(worker_cfg, handler).expect("start worker");
    worker
        .wait_active(Duration::from_secs(5))
        .await
        .expect("worker mTLS dual-channel active");
    assert_eq!(master.stats().active_nodes, 1);

    // 3. 路径安全与管理命名空间隔离：歧义路径返 400、管理子路径返 404 不落入宽业务前缀 `/`！
    for bad_path in ["/api/../secret", "/api/%2e%2e/secret", "/api//double"] {
        let resp = master
            .dispatch(TunnelDispatchInput::new("GET", bad_path))
            .await
            .expect("dispatch bad path");
        assert_eq!(resp.status, 400, "bad path `{bad_path}` must return 400");
    }
    let admin_sub = master
        .dispatch(TunnelDispatchInput::new(
            "GET",
            format!("{DEFAULT_DEPLOY_ENDPOINT_PATH}/sub"),
        ))
        .await
        .expect("dispatch admin subpath");
    assert_eq!(admin_sub.status, 404);

    // 4. 伪造单签部署被 Worker 独立拒返 403 且响应严格脱敏（绝不泄漏本地文件路径）。
    let wasm_v2 = static_status_component(200, "cluster-wasm-v2");
    let manifest_v2 = suite.build_manifest(DEFAULT_MODULE_ID, "2.0.0", &wasm_v2, now);
    let auth_v2 = suite.build_auth(
        scope.clone(),
        2,
        TestTrustSuite::activate_action(&manifest_v2),
        now,
    );
    let forged_req = DeployRequest::activate(
        suite.sign_auth_with(auth_v2.clone(), &[0]),
        suite.sign_manifest(manifest_v2.clone()),
        wasm_v2.clone(),
    );
    let mut forged_input = TunnelDispatchInput::new("POST", DEFAULT_DEPLOY_ENDPOINT_PATH);
    forged_input.body = Bytes::from(serde_json::to_vec(&forged_req).unwrap());
    let forged_resp = master
        .dispatch(forged_input)
        .await
        .expect("dispatch forged deploy");
    assert_eq!(forged_resp.status, 403);
    let forged_text = String::from_utf8_lossy(&forged_resp.body);
    assert!(!forged_text.contains(&dir.path().display().to_string()));

    // 5. 带同步屏障的真实 mTLS 切流期间并行业务请求零 502！
    let mut inflight_tasks = Vec::new();
    for _ in 0..inflight_parallel {
        let m = Arc::clone(&master);
        inflight_tasks.push(tokio::spawn(async move {
            let mut req = TunnelDispatchInput::new("POST", "/api/billing/hold");
            req.body = Bytes::from_static(b"hold");
            m.dispatch(req).await
        }));
    }
    tokio::time::sleep(Duration::from_millis(50)).await;

    let activate_v2_req = DeployRequest::activate(
        suite.sign_auth(auth_v2),
        suite.sign_manifest(manifest_v2),
        wasm_v2,
    );
    let mut v2_input = TunnelDispatchInput::new("POST", DEFAULT_DEPLOY_ENDPOINT_PATH);
    v2_input.body = Bytes::from(serde_json::to_vec(&activate_v2_req).unwrap());
    let deploy_v2_resp = master
        .dispatch(v2_input)
        .await
        .expect("dispatch signed activate v2 during inflight traffic");
    assert_eq!(deploy_v2_resp.status, 200);
    let receipt_v2: DeployReceipt =
        serde_json::from_slice(&deploy_v2_resp.body).expect("parse v2 receipt");
    assert_eq!(receipt_v2.deploy_seq, 2);

    // 释放切流屏障：旧代在途请求全部 200 完成，绝无 502！
    cutover_barrier.wait().await;
    for t in inflight_tasks {
        let resp = t.await.expect("join").expect("mTLS inflight response");
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body.as_ref(), b"cluster-v1-inflight");
    }

    // 新业务请求命中 v2。
    let resp_v2 = master
        .dispatch(TunnelDispatchInput::new("GET", "/api/billing/status"))
        .await
        .expect("dispatch business v2");
    assert_eq!(resp_v2.status, 200);
    assert_eq!(resp_v2.body.as_ref(), b"cluster-wasm-v2");

    // 6. 合法双签 Stop {} (seq=3) -> Master 收到受控 503。
    let stop_req = DeployRequest::stop(suite.sign_auth(suite.build_auth(
        scope.clone(),
        3,
        DeployAction::Stop {},
        now,
    )));
    let mut stop_input = TunnelDispatchInput::new("POST", DEFAULT_DEPLOY_ENDPOINT_PATH);
    stop_input.body = Bytes::from(serde_json::to_vec(&stop_req).unwrap());
    let stop_resp = master.dispatch(stop_input).await.expect("dispatch stop");
    assert_eq!(stop_resp.status, 200);
    let stop_receipt: DeployReceipt =
        serde_json::from_slice(&stop_resp.body).expect("parse stop receipt");
    assert!(matches!(
        stop_receipt.resulting_state,
        ModuleRuntimeState::Stopped { .. }
    ));

    let resp_503 = master
        .dispatch(TunnelDispatchInput::new("GET", "/api/billing/status"))
        .await
        .expect("dispatch while stopped");
    assert_eq!(resp_503.status, 503);

    // 7. 合法双签 Rollback 回 v1 (seq=4，不重传字节) -> 业务恢复命中 v1。
    let rb_req = DeployRequest::rollback(suite.sign_auth(suite.build_auth(
        scope.clone(),
        4,
        TestTrustSuite::rollback_action(&manifest_v1),
        now,
    )));
    let mut rb_input = TunnelDispatchInput::new("POST", DEFAULT_DEPLOY_ENDPOINT_PATH);
    rb_input.body = Bytes::from(serde_json::to_vec(&rb_req).unwrap());
    let rb_resp = master.dispatch(rb_input).await.expect("dispatch rollback");
    assert_eq!(rb_resp.status, 200);

    let resp_back_v1 = master
        .dispatch(TunnelDispatchInput::new("GET", "/api/billing/status"))
        .await
        .expect("dispatch after rollback to v1");
    assert_eq!(resp_back_v1.status, 200);
    assert_eq!(resp_back_v1.body.as_ref(), b"probe-ok");

    worker.shutdown().await;
    master.shutdown().await;
}
