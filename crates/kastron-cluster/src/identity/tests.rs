use std::sync::Arc;
use std::time::Duration;

use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, ExtendedKeyUsagePurpose,
    IsCa, KeyPair, KeyUsagePurpose, SanType,
};
use rustls::{ClientConfig, ProtocolVersion, RootCertStore};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::error::ClusterError;
use crate::identity::{
    ChannelKind, DynamicTlsMaterial, MasterTlsConfig, NodeRole, RevocationList, TlsCertBundle,
    WorkerTlsConfig, extract_node_identity, parse_spiffe_uri, verify_accepted_server_tls,
    verify_connected_client_tls,
};

struct TestCa {
    cert: Certificate,
    key: KeyPair,
}

impl TestCa {
    fn generate(cn: &str) -> Self {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let mut dn = DistinguishedName::new();
        dn.push(rcgen::DnType::CommonName, cn);
        params.distinguished_name = dn;
        let key = KeyPair::generate().expect("generate ca key");
        let cert = params.self_signed(&key).expect("self sign ca");
        Self { cert, key }
    }

    fn der(&self) -> CertificateDer<'static> {
        self.cert.der().clone()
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
                .push(SanType::DnsName((*dns).try_into().expect("valid dns")));
        }
        for uri in uris {
            params
                .subject_alt_names
                .push(SanType::URI((*uri).try_into().expect("valid uri")));
        }
        let key = KeyPair::generate().expect("generate leaf key");
        let cert = params
            .signed_by(&key, &self.cert, &self.key)
            .expect("sign leaf cert");
        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        TlsCertBundle::new(vec![cert.der().clone()], private_key)
    }
}

async fn run_tls_pair(
    acceptor: TlsAcceptor,
    connector: TlsConnector,
    server_name: ServerName<'static>,
) -> (
    std::io::Result<tokio_rustls::server::TlsStream<TcpStream>>,
    std::io::Result<tokio_rustls::client::TlsStream<TcpStream>>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");

    let server_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await?;
        acceptor.accept(tcp).await
    });
    let client_task = tokio::spawn(async move {
        let tcp = TcpStream::connect(addr).await?;
        connector.connect(server_name, tcp).await
    });

    let (srv, cli) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(server_task, client_task)
    })
    .await
    .expect("tls handshake should not hang");
    (srv.expect("server join"), cli.expect("client join"))
}

#[test]
fn spiffe_uri_parser_enforces_strict_format_and_uniqueness() {
    let (env, role, node) =
        parse_spiffe_uri("spiffe://kastron/prod/worker/node-01").expect("valid spiffe");
    assert_eq!(env, "prod");
    assert_eq!(role, NodeRole::Worker);
    assert_eq!(node, "node-01");

    for bad in [
        "https://kastron/prod/worker/node-01",
        "spiffe://other/prod/worker/node-01",
        "spiffe://kastron/prod/admin/node-01",
        "spiffe://kastron/prod/worker/node-01/extra",
        "spiffe://kastron/prod/worker/",
        "spiffe://kastron/prod/worker/node-01?x=1",
        "spiffe://kastron/prod/worker/node-01#frag",
        "spiffe://kastron/../worker/node-01",
    ] {
        assert!(parse_spiffe_uri(bad).is_err(), "{bad} must be rejected");
    }

    let ca = TestCa::generate("kastron-ca");
    let no_uri = ca.issue_leaf(&["worker.local"], &[]);
    assert!(extract_node_identity(&no_uri.cert_chain[0]).is_err());

    let dup_uri = ca.issue_leaf(
        &[],
        &[
            "spiffe://kastron/prod/worker/node-01",
            "spiffe://kastron/prod/worker/node-02",
        ],
    );
    assert!(extract_node_identity(&dup_uri.cert_chain[0]).is_err());
}

#[tokio::test]
async fn enforces_mtls_13_alpn_disables_0rtt_and_resumption() {
    let ca = TestCa::generate("kastron-ca");
    let master_bundle = ca.issue_leaf(
        &["master.kastron.local"],
        &["spiffe://kastron/prod/master/master-01"],
    );
    let worker_bundle = ca.issue_leaf(&[], &["spiffe://kastron/prod/worker/worker-01"]);

    let revocations = RevocationList::new();
    let master_material = DynamicTlsMaterial::from_bundle(&master_bundle).unwrap();
    let worker_material = DynamicTlsMaterial::from_bundle(&worker_bundle).unwrap();

    let master_cfg = MasterTlsConfig::new(vec![ca.der()], master_material, revocations.clone())
        .with_expected_environment("prod");
    let server_cfg = master_cfg
        .build_server_config(ChannelKind::Control)
        .unwrap();
    assert_eq!(server_cfg.max_early_data_size, 0);
    assert_eq!(server_cfg.send_tls13_tickets, 0);

    let server_name = ServerName::try_from("master.kastron.local").unwrap();
    let worker_cfg = WorkerTlsConfig::new(vec![ca.der()], worker_material, server_name.clone())
        .with_expected_master_environment("prod");
    let client_cfg = worker_cfg
        .build_client_config(ChannelKind::Control)
        .unwrap();
    assert!(!client_cfg.enable_early_data);

    let (srv, cli) = run_tls_pair(
        TlsAcceptor::from(server_cfg),
        TlsConnector::from(client_cfg),
        server_name,
    )
    .await;
    let srv_stream = srv.expect("server handshake ok");
    let cli_stream = cli.expect("client handshake ok");

    assert_eq!(
        srv_stream.get_ref().1.protocol_version(),
        Some(ProtocolVersion::TLSv1_3)
    );
    assert_eq!(
        cli_stream.get_ref().1.protocol_version(),
        Some(ProtocolVersion::TLSv1_3)
    );

    assert_eq!(
        cli_stream.get_ref().1.handshake_kind(),
        Some(rustls::HandshakeKind::Full)
    );
    assert_eq!(
        srv_stream.get_ref().1.handshake_kind(),
        Some(rustls::HandshakeKind::Full)
    );

    let worker_id =
        verify_accepted_server_tls(srv_stream.get_ref().1, ChannelKind::Control, &revocations)
            .expect("worker identity verified");
    assert_eq!(worker_id.node_id, "worker-01");
    assert_eq!(worker_id.environment, "prod");
    assert_eq!(worker_id.role, NodeRole::Worker);
    assert!(worker_id.verify_declared_node_id("worker-01").is_ok());
    assert!(matches!(
        worker_id.verify_declared_node_id("worker-forged"),
        Err(ClusterError::IdentityMismatch { .. })
    ));

    let master_id = verify_connected_client_tls(cli_stream.get_ref().1, ChannelKind::Control)
        .expect("client verify ok")
        .expect("master spiffe present");
    assert_eq!(master_id.node_id, "master-01");
    assert_eq!(master_id.role, NodeRole::Master);
}

#[tokio::test]
async fn rejects_unauthenticated_client_wrong_alpn_wrong_san_and_revoked_peer() {
    let ca = TestCa::generate("kastron-ca");
    let master_bundle = ca.issue_leaf(
        &["master.kastron.local"],
        &["spiffe://kastron/prod/master/master-01"],
    );
    let worker_bundle = ca.issue_leaf(&[], &["spiffe://kastron/prod/worker/worker-01"]);

    let revocations = RevocationList::new();
    let master_material = DynamicTlsMaterial::from_bundle(&master_bundle).unwrap();
    let worker_material = DynamicTlsMaterial::from_bundle(&worker_bundle).unwrap();
    let master_cfg = MasterTlsConfig::new(vec![ca.der()], master_material, revocations.clone())
        .with_expected_environment("prod");
    let server_name = ServerName::try_from("master.kastron.local").unwrap();

    // 1. 裸客户端（无客户端证书）必须被 mTLS 拒连
    let mut roots = RootCertStore::empty();
    roots.add(ca.der()).unwrap();
    let mut no_auth_client =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
    no_auth_client.alpn_protocols = vec![ChannelKind::Control.alpn().to_vec()];
    let (srv, _cli) = run_tls_pair(
        master_cfg.build_acceptor(ChannelKind::Control).unwrap(),
        TlsConnector::from(Arc::new(no_auth_client)),
        server_name.clone(),
    )
    .await;
    assert!(srv.is_err(), "client without cert must be rejected");

    // 2. ALPN 不匹配（控制面连业务面）必须拒连
    let worker_cfg =
        WorkerTlsConfig::new(vec![ca.der()], worker_material.clone(), server_name.clone());
    let (srv_alpn, cli_alpn) = run_tls_pair(
        master_cfg.build_acceptor(ChannelKind::Control).unwrap(),
        worker_cfg.build_connector(ChannelKind::Data).unwrap(),
        server_name.clone(),
    )
    .await;
    assert!(
        srv_alpn.is_err() || cli_alpn.is_err(),
        "ALPN mismatch must fail"
    );

    // 3. ServerName 与服务端 SAN 不匹配必须拒连
    let wrong_name = ServerName::try_from("evil.kastron.local").unwrap();
    let (srv_san, cli_san) = run_tls_pair(
        master_cfg.build_acceptor(ChannelKind::Control).unwrap(),
        worker_cfg.build_connector(ChannelKind::Control).unwrap(),
        wrong_name,
    )
    .await;
    assert!(
        cli_san.is_err() && srv_san.is_err(),
        "wrong ServerName SAN must fail"
    );

    // 4. 错误环境或非 Worker 角色证书必须被拒连
    let staging_worker = ca.issue_leaf(&[], &["spiffe://kastron/staging/worker/worker-02"]);
    let staging_cfg = WorkerTlsConfig::new(
        vec![ca.der()],
        DynamicTlsMaterial::from_bundle(&staging_worker).unwrap(),
        server_name.clone(),
    );
    let (srv_env, _cli_env) = run_tls_pair(
        master_cfg.build_acceptor(ChannelKind::Control).unwrap(),
        staging_cfg.build_connector(ChannelKind::Control).unwrap(),
        server_name.clone(),
    )
    .await;
    assert!(srv_env.is_err(), "wrong environment SPIFFE SAN must fail");

    // 5. 实时按 node_id 与按 cert_sha256 吊销均即时阻断新握手
    let worker_id = extract_node_identity(&worker_bundle.cert_chain[0]).unwrap();
    let gen1 = revocations.revoke_cert_sha256(worker_id.cert_sha256);
    assert_eq!(gen1, 1);
    let (srv_revoked_cert, _) = run_tls_pair(
        master_cfg.build_acceptor(ChannelKind::Control).unwrap(),
        worker_cfg.build_connector(ChannelKind::Control).unwrap(),
        server_name.clone(),
    )
    .await;
    assert!(srv_revoked_cert.is_err(), "revoked cert_sha256 must fail");

    assert!(revocations.unrevoke_cert_sha256(&worker_id.cert_sha256));
    let gen3 = revocations.revoke_node("worker-01");
    assert_eq!(gen3, 3);
    let (srv_revoked_node, _) = run_tls_pair(
        master_cfg.build_acceptor(ChannelKind::Control).unwrap(),
        worker_cfg.build_connector(ChannelKind::Control).unwrap(),
        server_name,
    )
    .await;
    assert!(srv_revoked_node.is_err(), "revoked node_id must fail");
}

#[tokio::test]
async fn rotates_certificates_at_runtime_without_rebuilding_acceptor_or_connector() {
    let ca = TestCa::generate("kastron-ca");
    let master_v1 = ca.issue_leaf(
        &["master.kastron.local"],
        &["spiffe://kastron/prod/master/master-01"],
    );
    let master_v2 = ca.issue_leaf(
        &["master.kastron.local"],
        &["spiffe://kastron/prod/master/master-01"],
    );
    let worker_v1 = ca.issue_leaf(&[], &["spiffe://kastron/prod/worker/worker-01"]);
    let worker_v2 = ca.issue_leaf(&[], &["spiffe://kastron/prod/worker/worker-01"]);

    let revocations = RevocationList::new();
    let master_material = DynamicTlsMaterial::from_bundle(&master_v1).unwrap();
    let worker_material = DynamicTlsMaterial::from_bundle(&worker_v1).unwrap();

    let server_name = ServerName::try_from("master.kastron.local").unwrap();
    let master_cfg =
        MasterTlsConfig::new(vec![ca.der()], master_material.clone(), revocations.clone());
    let worker_cfg =
        WorkerTlsConfig::new(vec![ca.der()], worker_material.clone(), server_name.clone());

    // 仅构造一次 acceptor 与 connector，后续热轮换不再重建 TLS 配置
    let acceptor = master_cfg.build_acceptor(ChannelKind::Data).unwrap();
    let connector = worker_cfg.build_connector(ChannelKind::Data).unwrap();

    let (srv1, cli1) = run_tls_pair(acceptor.clone(), connector.clone(), server_name.clone()).await;
    let id1 =
        verify_accepted_server_tls(srv1.unwrap().get_ref().1, ChannelKind::Data, &revocations)
            .unwrap();
    let master_id1 = verify_connected_client_tls(cli1.unwrap().get_ref().1, ChannelKind::Data)
        .unwrap()
        .unwrap();
    assert_eq!(Some(id1.cert_sha256), worker_material.current_leaf_sha256());
    assert_eq!(
        Some(master_id1.cert_sha256),
        master_material.current_leaf_sha256()
    );

    // 吊销旧 Worker 证书指纹并热轮换 Master & Worker 证书
    revocations.revoke_cert_sha256(id1.cert_sha256);
    assert_eq!(master_material.rotate(&master_v2).unwrap(), 2);
    assert_eq!(worker_material.rotate(&worker_v2).unwrap(), 2);

    let (srv2, cli2) = run_tls_pair(acceptor, connector, server_name).await;
    let srv2 = srv2.unwrap();
    let cli2 = cli2.unwrap();
    let id2 =
        verify_accepted_server_tls(srv2.get_ref().1, ChannelKind::Data, &revocations).unwrap();
    let master_id2 = verify_connected_client_tls(cli2.get_ref().1, ChannelKind::Data)
        .unwrap()
        .unwrap();

    assert_ne!(id1.cert_sha256, id2.cert_sha256);
    assert_ne!(master_id1.cert_sha256, master_id2.cert_sha256);
    assert_eq!(Some(id2.cert_sha256), worker_material.current_leaf_sha256());
    assert_eq!(
        Some(master_id2.cert_sha256),
        master_material.current_leaf_sha256()
    );
    assert_eq!(
        cli2.get_ref().1.handshake_kind(),
        Some(rustls::HandshakeKind::Full),
        "session resumption must stay disabled across reconnects"
    );
}

#[tokio::test]
async fn runs_yamux_driver_directly_over_mtls_13_tcp_streams() {
    use crate::config::{ClusterProtocolLimits, YamuxChannelConfig};
    use crate::protocol::{ControlFrame, RouteBinding};
    use crate::transport::{YamuxDriver, read_control_frame_timeout, write_control_frame_timeout};

    let ca = TestCa::generate("kastron-ca");
    let master_bundle = ca.issue_leaf(
        &["master.kastron.local"],
        &["spiffe://kastron/prod/master/master-01"],
    );
    let worker_bundle = ca.issue_leaf(&[], &["spiffe://kastron/prod/worker/worker-07"]);
    let revocations = RevocationList::new();

    let server_name = ServerName::try_from("master.kastron.local").unwrap();
    let master_cfg = MasterTlsConfig::new(
        vec![ca.der()],
        DynamicTlsMaterial::from_bundle(&master_bundle).unwrap(),
        revocations.clone(),
    );
    let worker_cfg = WorkerTlsConfig::new(
        vec![ca.der()],
        DynamicTlsMaterial::from_bundle(&worker_bundle).unwrap(),
        server_name.clone(),
    );

    let (srv_tls, cli_tls) = run_tls_pair(
        master_cfg.build_acceptor(ChannelKind::Control).unwrap(),
        worker_cfg.build_connector(ChannelKind::Control).unwrap(),
        server_name,
    )
    .await;
    let srv_tls = srv_tls.expect("server mtls ok");
    let cli_tls = cli_tls.expect("client mtls ok");

    let peer_identity =
        verify_accepted_server_tls(srv_tls.get_ref().1, ChannelKind::Control, &revocations)
            .expect("peer identity ok");

    let ctrl_cfg = YamuxChannelConfig::control_default();
    let mut master_driver = YamuxDriver::spawn(
        srv_tls,
        yamux::Mode::Server,
        ChannelKind::Control,
        &ctrl_cfg,
    )
    .unwrap();
    let worker_driver = YamuxDriver::spawn(
        cli_tls,
        yamux::Mode::Client,
        ChannelKind::Control,
        &ctrl_cfg,
    )
    .unwrap();

    let limits = ClusterProtocolLimits::default();
    let mut worker_stream = worker_driver
        .open_stream(Duration::from_secs(2))
        .await
        .unwrap();
    let bind = ControlFrame::SessionBind {
        session_id: "sess-tls-01".into(),
        channel: ChannelKind::Control,
        declared_node_id: "worker-07".into(),
        route_version: 1,
        routes: vec![RouteBinding {
            prefix: "/v1/items".into(),
            methods: vec!["GET".into()],
            weight: 10,
            max_inflight: 16,
        }],
        max_data_streams: 32,
        max_frame_bytes: limits.max_frame_bytes as u32,
    };
    write_control_frame_timeout(&mut worker_stream, &bind, &limits, Duration::from_secs(2))
        .await
        .unwrap();

    let mut master_stream =
        tokio::time::timeout(Duration::from_secs(2), master_driver.accept_stream())
            .await
            .unwrap()
            .unwrap();
    let got = read_control_frame_timeout(&mut master_stream, &limits, Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(got, bind);
    assert!(got.verify_bind_identity(&peer_identity).is_ok());

    drop(worker_stream);
    drop(master_stream);
    assert!(worker_driver.close().await);
    assert!(master_driver.close().await);
}

#[tokio::test]
async fn rejects_mismatched_key_rotation_expired_rotation_and_enforces_bidirectional_spiffe() {
    let ca = TestCa::generate("kastron-ca");
    let master_ok = ca.issue_leaf(
        &["master.kastron.local"],
        &["spiffe://kastron/prod/master/master-01"],
    );
    let worker_ok = ca.issue_leaf(&[], &["spiffe://kastron/prod/worker/worker-01"]);

    // 1. 公私钥不匹配在 from_bundle 与 rotate 均必须拒绝
    let mismatched = TlsCertBundle::new(
        master_ok.cert_chain.clone(),
        worker_ok.private_key.clone_key(),
    );
    assert!(DynamicTlsMaterial::from_bundle(&mismatched).is_err());

    let mat = DynamicTlsMaterial::from_bundle(&worker_ok).unwrap();
    let old_snap = mat.current_material_snapshot();
    assert!(mat.rotate(&mismatched).is_err());
    assert_eq!(mat.generation(), old_snap.generation());
    assert_eq!(mat.current_leaf_sha256(), Some(old_snap.leaf_sha256()));

    // 2. 过期证书热轮换必须拒绝且不污染现有快照
    let mut exp_params = CertificateParams::default();
    exp_params.is_ca = IsCa::NoCa;
    exp_params.not_before = rcgen::date_time_ymd(2020, 1, 1);
    exp_params.not_after = rcgen::date_time_ymd(2020, 1, 2);
    exp_params.subject_alt_names.push(SanType::URI(
        "spiffe://kastron/prod/worker/worker-01".try_into().unwrap(),
    ));
    let exp_key = KeyPair::generate().unwrap();
    let exp_cert = exp_params.signed_by(&exp_key, &ca.cert, &ca.key).unwrap();
    let expired_bundle = TlsCertBundle::new(
        vec![exp_cert.der().clone()],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(exp_key.serialize_der())),
    );
    assert!(mat.rotate(&expired_bundle).is_err());
    assert_eq!(mat.generation(), 1);

    // 3. 禁止跨角色热轮换（Worker -> Master）与跨环境热轮换（prod -> staging）
    assert!(mat.rotate(&master_ok).is_err());
    let staging_worker = ca.issue_leaf(&[], &["spiffe://kastron/staging/worker/worker-01"]);
    assert!(
        mat.rotate(&staging_worker).is_err(),
        "cross-environment rotation must be rejected"
    );
    assert_eq!(mat.generation(), 1);

    // 3b. build_acceptor_with_reader 绑定外部共享 RevocationReader 实时生效
    let shared_hub_list = RevocationList::new();
    let master_shared_cfg = MasterTlsConfig::with_environment(
        vec![ca.der()],
        DynamicTlsMaterial::from_bundle(&master_ok).unwrap(),
        RevocationList::new(), // 独立未吊销本地列表，验证真正生效的是传入的 shared_hub_list.reader()
        "prod",
    );
    let shared_acceptor = master_shared_cfg
        .build_acceptor_with_reader(ChannelKind::Control, shared_hub_list.reader())
        .unwrap();
    shared_hub_list.revoke_node("worker-01");
    let shared_sn = ServerName::try_from("master.kastron.local").unwrap();
    let shared_worker_cfg = WorkerTlsConfig::new(vec![ca.der()], mat.clone(), shared_sn.clone());
    let (srv_shared, _) = run_tls_pair(
        shared_acceptor,
        shared_worker_cfg
            .build_connector(ChannelKind::Control)
            .unwrap(),
        shared_sn,
    )
    .await;
    assert!(
        srv_shared.is_err(),
        "external shared RevocationReader must reject revoked worker during TLS handshake"
    );

    // 4. Worker 默认强制校验 Master 唯一 SPIFFE、Master 角色及环境边界
    let server_name = ServerName::try_from("master.kastron.local").unwrap();
    let worker_cfg = WorkerTlsConfig::new(vec![ca.der()], mat.clone(), server_name.clone());
    let snap = mat.current_material_snapshot();
    let connector = worker_cfg
        .build_connector_with_snapshot(ChannelKind::Control, snap)
        .unwrap();

    // 4a. 无 SPIFFE 的 Master 证书即便 DNS SAN 合法也必须被 Worker 拒绝
    let no_spiffe_master = ca.issue_leaf(&["master.kastron.local"], &[]);
    let revocations = RevocationList::new();
    let master_no_spiffe = MasterTlsConfig::with_environment(
        vec![ca.der()],
        DynamicTlsMaterial::from_bundle(&no_spiffe_master).unwrap(),
        revocations.clone(),
        "prod",
    );
    let (_, cli_no_spiffe) = run_tls_pair(
        master_no_spiffe
            .build_acceptor(ChannelKind::Control)
            .unwrap(),
        connector.clone(),
        server_name.clone(),
    )
    .await;
    assert!(cli_no_spiffe.is_err(), "master without SPIFFE must fail");

    // 4b. staging 环境的 Master 必须被 prod Worker 拒绝
    let staging_master = ca.issue_leaf(
        &["master.kastron.local"],
        &["spiffe://kastron/staging/master/master-stg"],
    );
    let master_staging_cfg = MasterTlsConfig::with_environment(
        vec![ca.der()],
        DynamicTlsMaterial::from_bundle(&staging_master).unwrap(),
        revocations.clone(),
        "prod",
    );
    let (_, cli_wrong_env) = run_tls_pair(
        master_staging_cfg
            .build_acceptor(ChannelKind::Control)
            .unwrap(),
        connector,
        server_name,
    )
    .await;
    assert!(cli_wrong_env.is_err(), "master in wrong env must fail");

    // 5. RevocationReader 只读视图与变更广播联动
    let reader = revocations.reader();
    let mut sub = reader.subscribe();
    assert_eq!(*sub.borrow(), 0);
    let next = revocations.revoke_node("worker-99");
    assert_eq!(next, 1);
    sub.changed().await.unwrap();
    assert_eq!(*sub.borrow(), 1);
    assert!(reader.is_node_revoked("worker-99"));
}
