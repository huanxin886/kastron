//! `kastron-cluster` mTLS 1.3 强制认证、证书热轮换与冻结 v1 二进制线协议集成测试。
//!
//! 覆盖：
//! - mTLS 1.3 强制校验（合法 SPIFFE、无客户端证书、非法/冲突多 SAN、过期证书、错误 Master SAN、
//!   ALPN 不匹配、确认 TLS 1.3 且无 0-RTT/会话恢复）；
//! - Master 与 Worker 运行时无重启证书热轮换（含同 CA 与跨新 CA 信任根切换）；
//! - 冻结 v1 二进制协议魔数/版本/帧上限防 OOM、头数/头字节/体字节限制、多值头保留、
//!   动态 `Connection` 逐跳头与非 UTF-8 `obs-text` 清洗、`SupportMatrix` 显式拒绝 501/426。

#![forbid(unsafe_code)]

mod common;

use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use kastron_cluster::{
    CLUSTER_MAGIC, CLUSTER_PROTOCOL_VERSION, ChannelKind, ClusterError, ClusterFailureAction,
    ClusterProtocolLimits, ControlFrame, DataFrame, DynamicTlsMaterial, FrameType, MasterTlsConfig,
    NodeRole, PostCommitAction, RequestHeaderPolicy, ResponseHeaderPolicy, ResponsePhase,
    RouteBinding, SupportMatrix, TlsCertBundle, TunnelCaller, TunnelCancelReason, WorkerTlsConfig,
    YamuxChannelConfig, YamuxDriver, check_request_supported, check_response_supported,
    decode_frame_header, encode_control_checked, encode_data_checked, extract_node_identity,
    read_control_frame, read_control_frame_timeout, read_data_frame, read_data_frame_timeout,
    sanitize_request_header_map, sanitize_response_header_map, sanitize_tunnel_headers_from_raw,
    verify_accepted_server_tls, verify_connected_master_tls, write_control_frame_timeout,
    write_data_frame_timeout,
};
use rustls::{HandshakeKind, ProtocolVersion};
use rustls_pki_types::ServerName;
use tokio_rustls::TlsAcceptor;

use common::{
    DEFAULT_ENV, DEFAULT_MASTER_DNS, TestCa, TestClusterPki, assert_unsupported,
    assert_worker_bundle_rejected, build_custom_alpn_worker_connector,
    build_no_client_auth_connector, build_raw_header, default_master_server_name,
    run_mtls_handshake,
};

#[tokio::test]
async fn mtls_13_valid_spiffe_and_no_0rtt_no_session_resumption() {
    let pki = TestClusterPki::new();
    let (_bundle, worker_material) = pki.issue_worker_material("worker-alpha");
    let master_cfg = pki.master_tls_config();
    let worker_cfg = pki.worker_tls_config(worker_material);

    for channel in [ChannelKind::Control, ChannelKind::Data] {
        let srv_cfg = master_cfg.build_server_config(channel).expect("server cfg");
        let cli_cfg = worker_cfg.build_client_config(channel).expect("client cfg");
        assert_eq!(srv_cfg.max_early_data_size, 0, "0-RTT must be disabled");
        assert_eq!(srv_cfg.send_tls13_tickets, 0, "tickets must be disabled");
        assert!(!cli_cfg.enable_early_data, "client 0-RTT must be disabled");

        let acceptor = TlsAcceptor::from(srv_cfg);
        let connector = tokio_rustls::TlsConnector::from(cli_cfg);

        // 连续两次真实握手，均须为完整握手（HandshakeKind::Full）而非会话恢复。
        for attempt in 0..2 {
            let (srv, cli) = run_mtls_handshake(
                acceptor.clone(),
                connector.clone(),
                default_master_server_name(),
            )
            .await;
            let (srv, cli) = (srv.expect("server ok"), cli.expect("client ok"));
            let (sc, cc) = (srv.get_ref().1, cli.get_ref().1);
            assert_eq!(
                (sc.protocol_version(), cc.protocol_version()),
                (
                    Some(ProtocolVersion::TLSv1_3),
                    Some(ProtocolVersion::TLSv1_3)
                )
            );
            assert_eq!(
                (sc.handshake_kind(), cc.handshake_kind()),
                (Some(HandshakeKind::Full), Some(HandshakeKind::Full)),
                "attempt {attempt}"
            );
            assert_eq!(
                (sc.alpn_protocol(), cc.alpn_protocol()),
                (Some(channel.alpn()), Some(channel.alpn()))
            );

            let peer = verify_accepted_server_tls(sc, channel, &pki.revocations).unwrap();
            assert_eq!(
                (peer.node_id.as_str(), peer.environment.as_str(), peer.role),
                ("worker-alpha", DEFAULT_ENV, NodeRole::Worker)
            );
            assert!(peer.verify_declared_node_id("worker-alpha").is_ok());
            assert!(matches!(
                peer.verify_declared_node_id("worker-spoofed"),
                Err(ClusterError::IdentityMismatch { .. })
            ));

            let master_peer =
                verify_connected_master_tls(cc, channel, Some(DEFAULT_ENV), None).unwrap();
            assert_eq!(
                (master_peer.node_id.as_str(), master_peer.role),
                ("master-01", NodeRole::Master)
            );
        }
    }
}

#[tokio::test]
async fn mtls_rejects_missing_cert_invalid_or_conflicting_san_expired_wrong_master_and_alpn() {
    let pki = TestClusterPki::new();
    let master_cfg = pki.master_tls_config();
    let ctrl_acceptor = master_cfg.build_acceptor(ChannelKind::Control).unwrap();
    let server_name = default_master_server_name();

    // 1. 无客户端证书必须被拒
    let no_auth = build_no_client_auth_connector(&pki.dual_ca_roots(), ChannelKind::Control.alpn());
    let (srv, _) = run_mtls_handshake(ctrl_acceptor.clone(), no_auth, server_name.clone()).await;
    assert!(srv.is_err(), "client without certificate must be rejected");

    // 2. 无 SPIFFE SAN / 冲突双 SPIFFE SAN / 错角色 / 错环境 / 已过期 Worker 证书全拒
    let conflict =
        pki.primary_ca
            .issue_conflicting_spiffe_worker(DEFAULT_ENV, "worker-a", "worker-b");
    assert!(extract_node_identity(&conflict.cert_chain[0]).is_err());
    for (bundle, msg) in [
        (
            pki.primary_ca.issue_leaf(&["worker.local"], &[]),
            "missing SPIFFE SAN",
        ),
        (conflict, "conflicting SPIFFE SAN"),
        (
            pki.primary_ca
                .issue_master(DEFAULT_ENV, "master-impostor", "impostor.local"),
            "wrong SPIFFE role",
        ),
        (
            pki.primary_ca.issue_worker("staging", "worker-staging"),
            "wrong SPIFFE env",
        ),
        (
            pki.primary_ca
                .issue_expired_worker(DEFAULT_ENV, "worker-expired"),
            "expired worker cert",
        ),
    ] {
        assert_worker_bundle_rejected(&pki, &ctrl_acceptor, &bundle, msg).await;
    }

    // 3. 已过期 Master 证书与错误 Master DNS SAN / ServerName 必须被 Worker 拒绝
    let (_ok_bundle, ok_worker_mat) = pki.issue_worker_material("worker-valid");
    let ok_connector = pki
        .worker_tls_config(ok_worker_mat.clone())
        .build_connector(ChannelKind::Control)
        .unwrap();
    let mk_acceptor = |bundle: &TlsCertBundle| {
        MasterTlsConfig::new(
            pki.dual_ca_roots(),
            DynamicTlsMaterial::from_bundle(bundle).unwrap(),
            pki.revocations.clone(),
        )
        .build_acceptor(ChannelKind::Control)
        .unwrap()
    };
    let exp_master =
        pki.primary_ca
            .issue_expired_master(DEFAULT_ENV, "master-exp", DEFAULT_MASTER_DNS);
    let (_, cli) = run_mtls_handshake(
        mk_acceptor(&exp_master),
        ok_connector.clone(),
        server_name.clone(),
    )
    .await;
    assert!(cli.is_err(), "expired master cert must be rejected");

    let wrong_master =
        pki.primary_ca
            .issue_master(DEFAULT_ENV, "master-wrong-san", "other.kastron.local");
    let (srv, cli) = run_mtls_handshake(
        mk_acceptor(&wrong_master),
        ok_connector.clone(),
        server_name.clone(),
    )
    .await;
    assert!(
        cli.is_err() && srv.is_err(),
        "mismatched master DNS SAN must fail"
    );

    let wrong_sni = ServerName::try_from("wrong-sni.kastron.local").unwrap();
    let (srv, cli) = run_mtls_handshake(ctrl_acceptor.clone(), ok_connector, wrong_sni).await;
    assert!(
        cli.is_err() && srv.is_err(),
        "mismatched ServerName must fail"
    );

    // 4. ALPN 不匹配（业务 ALPN 连控制端口 / 非集群 ALPN）必须被拒
    let data_connector = pki
        .worker_tls_config(ok_worker_mat.clone())
        .build_connector(ChannelKind::Data)
        .unwrap();
    let (srv, cli) =
        run_mtls_handshake(ctrl_acceptor.clone(), data_connector, server_name.clone()).await;
    assert!(srv.is_err() || cli.is_err(), "cross-channel ALPN must fail");

    let bad_alpn = build_custom_alpn_worker_connector(
        &pki.dual_ca_roots(),
        ok_worker_mat,
        vec![b"http/1.1".to_vec()],
    );
    let (srv, cli) = run_mtls_handshake(ctrl_acceptor.clone(), bad_alpn, server_name.clone()).await;
    assert!(srv.is_err() || cli.is_err(), "non-cluster ALPN must fail");

    // 5. 非受信任 CA 签发的 Worker 证书必须被拒
    let rogue_ca = TestCa::generate("rogue-ca");
    let rogue_worker = rogue_ca.issue_worker(DEFAULT_ENV, "worker-rogue");
    let rogue_connector = WorkerTlsConfig::new(
        pki.dual_ca_roots(),
        DynamicTlsMaterial::from_bundle(&rogue_worker).unwrap(),
        server_name.clone(),
    )
    .build_connector(ChannelKind::Control)
    .unwrap();
    let (srv, _) = run_mtls_handshake(ctrl_acceptor, rogue_connector, server_name).await;
    assert!(srv.is_err(), "untrusted CA cert must be rejected");
}

#[tokio::test]
async fn runtime_cert_hot_rotation_across_new_ca_takes_effect_immediately_without_restart() {
    let pki = TestClusterPki::new();
    let (_w1_bundle, worker_material) = pki.issue_worker_material("worker-rotate-01");

    // 仅构造一次 acceptor / connector，后续无重启跨新 CA 热轮换
    let acceptor = pki
        .master_tls_config()
        .build_acceptor(ChannelKind::Data)
        .unwrap();
    let connector = pki
        .worker_tls_config(worker_material.clone())
        .build_connector(ChannelKind::Data)
        .unwrap();

    let (srv1, cli1) = run_mtls_handshake(
        acceptor.clone(),
        connector.clone(),
        default_master_server_name(),
    )
    .await;
    let w_id1 = verify_accepted_server_tls(
        srv1.expect("v1 srv").get_ref().1,
        ChannelKind::Data,
        &pki.revocations,
    )
    .unwrap();
    let m_id1 = verify_connected_master_tls(
        cli1.expect("v1 cli").get_ref().1,
        ChannelKind::Data,
        Some(DEFAULT_ENV),
        None,
    )
    .unwrap();
    assert_eq!(
        Some(w_id1.cert_sha256),
        worker_material.current_leaf_sha256()
    );
    assert_eq!(
        Some(m_id1.cert_sha256),
        pki.master_material.current_leaf_sha256()
    );

    // rotate() 必须拒绝公私钥不匹配与已过期证书，保持旧材料完整（High #3）
    let other_worker = pki.rotated_ca.issue_worker(DEFAULT_ENV, "worker-rotate-01");
    let mismatched = TlsCertBundle::new(
        other_worker.cert_chain.clone(),
        pki.master_bundle.private_key.clone_key(),
    );
    assert!(worker_material.rotate(&mismatched).is_err());
    let expired = pki
        .rotated_ca
        .issue_expired_worker(DEFAULT_ENV, "worker-rotate-01");
    assert!(worker_material.rotate(&expired).is_err());

    // Master 与 Worker 无重启切换至新 CA (`rotated_ca`) 签发的新证书，并吊销旧 Worker 指纹
    let master_v2 = pki
        .rotated_ca
        .issue_master(DEFAULT_ENV, "master-01", DEFAULT_MASTER_DNS);
    assert_eq!(pki.master_material.rotate(&master_v2).unwrap(), 2);
    pki.revocations.revoke_cert_sha256(w_id1.cert_sha256);
    assert_eq!(worker_material.rotate(&other_worker).unwrap(), 2);

    let (srv2, cli2) = run_mtls_handshake(acceptor, connector, default_master_server_name()).await;
    let (srv2, cli2) = (srv2.expect("v2 srv"), cli2.expect("v2 cli"));
    let w_id2 =
        verify_accepted_server_tls(srv2.get_ref().1, ChannelKind::Data, &pki.revocations).unwrap();
    let m_id2 =
        verify_connected_master_tls(cli2.get_ref().1, ChannelKind::Data, Some(DEFAULT_ENV), None)
            .unwrap();

    assert_ne!(w_id1.cert_sha256, w_id2.cert_sha256);
    assert_ne!(m_id1.cert_sha256, m_id2.cert_sha256);
    assert_eq!(
        Some(w_id2.cert_sha256),
        worker_material.current_leaf_sha256()
    );
    assert_eq!(
        Some(m_id2.cert_sha256),
        pki.master_material.current_leaf_sha256()
    );
    assert_eq!(cli2.get_ref().1.handshake_kind(), Some(HandshakeKind::Full));
}

#[tokio::test]
async fn protocol_v1_rejects_bad_magic_version_flags_and_oversized_frame_before_oom() {
    let limits = ClusterProtocolLimits {
        max_frame_bytes: 2048,
        max_headers: 4,
        max_header_bytes: 256,
        max_body_bytes: 512,
    };

    let hb_t = FrameType::Heartbeat as u8;
    let bad_magic = build_raw_header(*b"NOPE", CLUSTER_PROTOCOL_VERSION, hb_t, 0, 0, 0);
    assert!(matches!(
        decode_frame_header(&bad_magic, 2048),
        Err(ClusterError::InvalidMagic)
    ));
    let bad_ver = build_raw_header(CLUSTER_MAGIC, 2, hb_t, 0, 0, 0);
    assert!(matches!(
        decode_frame_header(&bad_ver, 2048),
        Err(ClusterError::UnsupportedVersion {
            found: 2,
            expected: 1
        })
    ));
    let bad_flags = build_raw_header(CLUSTER_MAGIC, CLUSTER_PROTOCOL_VERSION, hb_t, 0x01, 0, 0);
    assert!(matches!(
        decode_frame_header(&bad_flags, 2048),
        Err(ClusterError::ProtocolViolation(_))
    ));
    // 仅发送 20B 帧头声称 512 MiB 负载：必须在分配前返回 FrameTooLarge 防 OOM
    let huge = build_raw_header(
        CLUSTER_MAGIC,
        1,
        FrameType::TunnelRequest as u8,
        0,
        1,
        512 << 20,
    );
    let err = read_data_frame(&mut &huge[..], &limits).await.unwrap_err();
    assert!(matches!(err, ClusterError::FrameTooLarge { size, max: 2048 } if size == (512 << 20)));

    // 控制帧与业务帧跨通道类型混淆拦截
    let encoded_ctrl = encode_control_checked(
        &ControlFrame::Heartbeat {
            session_id: "sess-1".into(),
            nonce: 9,
            observed_inflight: 0,
            cpu_milli: None,
        },
        &limits,
    )
    .unwrap();
    assert!(matches!(
        read_data_frame(&mut &encoded_ctrl[..], &limits).await,
        Err(ClusterError::ProtocolViolation(_))
    ));

    let encoded_data = encode_data_checked(
        &DataFrame::TunnelCancel {
            request_id: 7,
            reason: TunnelCancelReason::ClientDisconnected,
        },
        &limits,
    )
    .unwrap();
    assert!(matches!(
        read_control_frame(&mut &encoded_data[..], &limits).await,
        Err(ClusterError::ProtocolViolation(_))
    ));
}

#[tokio::test]
async fn protocol_v1_enforces_header_body_limits_preserves_multi_headers_and_sanitizes_obs_text() {
    let limits = ClusterProtocolLimits {
        max_frame_bytes: 4096,
        max_headers: 6,
        max_header_bytes: 512,
        max_body_bytes: 256,
    };

    let make_req = |id, headers, body| DataFrame::TunnelRequest {
        request_id: id,
        method: "POST".into(),
        path: "/v1/test".into(),
        query: None,
        headers,
        body,
        caller: None,
        deadline_ms: 1000,
        idempotent: false,
    };

    let too_many = (0..7).map(|i| (format!("x-h-{i}"), "v".into())).collect();
    assert!(matches!(
        encode_data_checked(&make_req(1, too_many, Bytes::new()), &limits),
        Err(ClusterError::TooManyHeaders { count: 7, max: 6 })
    ));
    assert!(matches!(
        encode_data_checked(
            &make_req(2, vec![("x-big".into(), "a".repeat(600))], Bytes::new()),
            &limits
        ),
        Err(ClusterError::HeadersTooLarge { .. })
    ));
    assert!(matches!(
        encode_data_checked(&make_req(3, vec![], Bytes::from(vec![b'x'; 257])), &limits),
        Err(ClusterError::BodyTooLarge {
            size: 257,
            max: 256
        })
    ));

    // 请求方向默认强剥离敏感鉴权凭据，响应方向剥离伪造 Content-Length 并按授权保留多值 set-cookie
    let mut header_map = HeaderMap::new();
    for (k, v) in [
        ("x-multi", "first"),
        ("x-multi", "second"),
        ("authorization", "Bearer secret"),
        ("cookie", "sid=secret"),
        ("x-api-key", "k-123"),
        ("content-length", "99999"),
        ("set-cookie", "sid=1; Path=/"),
        ("set-cookie", "pref=dark; HttpOnly"),
        ("x-kastron-auth", "spoofed"),
        ("keep-alive", "timeout=5"),
        ("transfer-encoding", "chunked"),
        ("x-dynamic-hop", "must-strip"),
    ] {
        header_map.append(HeaderName::from_static(k), HeaderValue::from_static(v));
    }
    header_map.append(
        HeaderName::from_static("connection"),
        HeaderValue::from_bytes(b"keep-alive, \xfe-obs, x-dynamic-hop, \x80").unwrap(),
    );
    header_map.append(
        HeaderName::from_static("x-bad-utf8"),
        HeaderValue::from_bytes(b"abc\xffdef").unwrap(),
    );

    let req_cleaned = sanitize_request_header_map(&header_map, &RequestHeaderPolicy::strict());
    assert!(
        !req_cleaned.iter().any(|(k, _)| matches!(
            k.as_str(),
            "authorization" | "cookie" | "x-api-key" | "x-kastron-auth" | "x-dynamic-hop"
        )),
        "strict request policy must strip credentials and hop-by-hop headers: {req_cleaned:?}"
    );
    let resp_strict = sanitize_response_header_map(&header_map, &ResponseHeaderPolicy::strict());
    assert!(
        !resp_strict
            .iter()
            .any(|(k, _)| k == "content-length" || k == "set-cookie")
    );
    let sanitized = sanitize_response_header_map(
        &header_map,
        &ResponseHeaderPolicy::strict().with_allow_set_cookie(true),
    );
    let multi_headers: Vec<(String, String)> = sanitized
        .iter()
        .filter(|(k, _)| k == "x-multi" || k == "set-cookie")
        .cloned()
        .collect();
    assert_eq!(
        multi_headers,
        vec![
            ("x-multi".to_string(), "first".to_string()),
            ("x-multi".to_string(), "second".to_string()),
            ("set-cookie".to_string(), "sid=1; Path=/".to_string()),
            ("set-cookie".to_string(), "pref=dark; HttpOnly".to_string()),
        ]
    );
    assert!(!sanitized.iter().any(|(k, _)| k == "content-length"));
    // 7 条响应头超过 max_headers=6 时必须映射 UpstreamResponseTooLarge -> 502 Bad Gateway
    let too_many_resp = DataFrame::TunnelResponse {
        request_id: 41,
        status: 200,
        headers: sanitized,
        body: Bytes::new(),
    };
    let resp_err = encode_data_checked(&too_many_resp, &limits).unwrap_err();
    assert!(matches!(
        resp_err,
        ClusterError::UpstreamResponseTooLarge { .. }
    ));
    assert_eq!(
        resp_err.into_kastron_error().status(),
        StatusCode::BAD_GATEWAY
    );

    let raw_cleaned = sanitize_tunnel_headers_from_raw([
        ("Connection", &b"\xff, X-Private-Hop"[..]),
        ("X-Private-Hop", &b"secret"[..]),
        ("X-Multi", &b"v1"[..]),
        ("X-Multi", &b"v2"[..]),
    ]);
    assert_eq!(
        raw_cleaned,
        vec![
            ("x-multi".into(), "v1".into()),
            ("x-multi".into(), "v2".into())
        ]
    );

    // 经完整编解码往返后多值头保持不丢失、不合并
    let resp = DataFrame::TunnelResponse {
        request_id: 42,
        status: 200,
        headers: multi_headers,
        body: Bytes::from_static(b"ok"),
    };
    let encoded = encode_data_checked(&resp, &limits).unwrap();
    let decoded = read_data_frame(&mut &encoded[..], &limits).await.unwrap();
    assert_eq!(decoded, resp);
}

#[test]
fn support_matrix_and_error_phase_mapping_enforce_v1_boundaries() {
    let default_matrix = SupportMatrix::v1_frozen();
    let matrix_426 = SupportMatrix::v1_frozen().with_upgrade_status(426);
    let single_hdr = |k: &'static str, v: &'static str| {
        let mut map = HeaderMap::new();
        map.insert(k, HeaderValue::from_static(v));
        map
    };

    assert!(
        check_request_supported(&Method::POST, &single_hdr("accept", "application/json")).is_ok()
    );

    let mut ws = single_hdr("upgrade", "websocket");
    ws.insert("connection", HeaderValue::from_static("Upgrade"));
    assert_unsupported(
        default_matrix.check_request(&Method::GET, &ws),
        "websocket",
        501,
    );
    assert_unsupported(
        matrix_426.check_request(&Method::GET, &ws),
        "websocket",
        426,
    );

    let h2c = single_hdr("upgrade", "h2c");
    assert_unsupported(matrix_426.check_request(&Method::GET, &h2c), "upgrade", 426);
    assert_unsupported(
        default_matrix.check_request(&Method::CONNECT, &HeaderMap::new()),
        "upgrade",
        501,
    );

    let mut obs_upgrade = HeaderMap::new();
    obs_upgrade.insert(
        HeaderName::from_static("connection"),
        HeaderValue::from_bytes(b"keep-alive, \xfe, upgrade").unwrap(),
    );
    assert_unsupported(
        check_request_supported(&Method::GET, &obs_upgrade),
        "upgrade",
        501,
    );

    let sse = single_hdr("accept", "text/event-stream; charset=utf-8");
    assert_unsupported(
        check_request_supported(&Method::GET, &sse),
        "sse_streaming",
        501,
    );
    assert_unsupported(
        check_response_supported(
            200,
            &[(
                "content-type".into(),
                "text/event-stream; charset=utf-8".into(),
            )],
        ),
        "sse_streaming",
        501,
    );

    assert_unsupported(
        check_request_supported(&Method::POST, &single_hdr("trailer", "x-digest")),
        "http_trailers",
        501,
    );
    assert_unsupported(
        check_request_supported(&Method::POST, &single_hdr("te", "gzip, trailers")),
        "http_trailers",
        501,
    );
    assert_unsupported(check_response_supported(101, &[]), "upgrade", 501);

    // 响应头提交前后故障动作语义验证
    let timeout = ClusterError::Timeout {
        operation: "dispatch",
        timeout: Duration::from_secs(1),
    };
    assert!(matches!(
        timeout.into_failure_action(ResponsePhase::BeforeHeadersCommitted),
        ClusterFailureAction::Respond(err) if err.status() == StatusCode::GATEWAY_TIMEOUT
    ));
    assert!(matches!(
        timeout.into_failure_action(ResponsePhase::AfterHeadersCommitted),
        ClusterFailureAction::PostCommit(PostCommitAction::AbortStream)
    ));
    let revoked = ClusterError::CertificateRevoked {
        reason: "cert-fp-secret".into(),
    };
    let sanitized_err = revoked.into_kastron_error();
    assert_eq!(sanitized_err.status(), StatusCode::BAD_GATEWAY);
    assert!(!sanitized_err.message().contains("cert-fp-secret"));
    assert!(matches!(
        revoked.into_failure_action(ResponsePhase::AfterHeadersCommitted),
        ClusterFailureAction::PostCommit(PostCommitAction::CloseConnection)
    ));
}

#[tokio::test]
async fn yamux_over_mtls_13_exchanges_control_and_data_frames_with_full_1mib_body() {
    let pki = TestClusterPki::new();
    let (_bundle, worker_material) = pki.issue_worker_material("worker-yamux");
    let acceptor = pki
        .master_tls_config()
        .build_acceptor(ChannelKind::Data)
        .unwrap();
    let connector = pki
        .worker_tls_config(worker_material)
        .build_connector(ChannelKind::Data)
        .unwrap();
    let (srv_tls, cli_tls) =
        run_mtls_handshake(acceptor, connector, default_master_server_name()).await;

    let data_cfg = YamuxChannelConfig::data_default();
    let mut master = YamuxDriver::spawn(
        srv_tls.unwrap(),
        yamux::Mode::Server,
        ChannelKind::Data,
        &data_cfg,
    )
    .unwrap();
    let worker = YamuxDriver::spawn(
        cli_tls.unwrap(),
        yamux::Mode::Client,
        ChannelKind::Data,
        &data_cfg,
    )
    .unwrap();

    let limits = ClusterProtocolLimits::default();
    let mut w_bind = worker.open_stream(Duration::from_secs(2)).await.unwrap();
    let bind = ControlFrame::SessionBind {
        session_id: "sess-ymx-01".into(),
        channel: ChannelKind::Data,
        declared_node_id: "worker-yamux".into(),
        route_version: 1,
        routes: vec![RouteBinding {
            prefix: "/api/v1".into(),
            methods: vec!["POST".into()],
            weight: 100,
            max_inflight: 32,
        }],
        max_data_streams: 64,
        max_frame_bytes: limits.max_frame_bytes as u32,
    };
    write_control_frame_timeout(&mut w_bind, &bind, &limits, Duration::from_secs(2))
        .await
        .unwrap();
    let mut m_bind = tokio::time::timeout(Duration::from_secs(2), master.accept_stream())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        read_control_frame_timeout(&mut m_bind, &limits, Duration::from_secs(2))
            .await
            .unwrap(),
        bind
    );

    // Yamux 单流初始窗口 256 KiB，写满 1 MiB Body 须由对端并发读取驱动 WindowUpdate。
    let mut m_req = master.open_stream(Duration::from_secs(2)).await.unwrap();
    let req = DataFrame::TunnelRequest {
        request_id: 101,
        method: "POST".into(),
        path: "/api/v1/upload".into(),
        query: Some("mode=fast".into()),
        headers: vec![
            ("x-multi".into(), "a".into()),
            ("x-multi".into(), "b".into()),
        ],
        body: Bytes::from(vec![0xABu8; limits.max_body_bytes]),
        caller: Some(TunnelCaller {
            subject: "svc-frontend".into(),
            scheme: "api_key".into(),
            scopes: vec!["cluster:write".into()],
        }),
        deadline_ms: 5000,
        idempotent: false,
    };
    let expected_req = req.clone();
    let expected_resp = DataFrame::TunnelResponse {
        request_id: 101,
        status: 201,
        headers: vec![
            ("set-cookie".into(), "c1=v1".into()),
            ("set-cookie".into(), "c2=v2".into()),
        ],
        body: Bytes::from_static(b"created"),
    };
    let resp_to_send = expected_resp.clone();

    let (_w_handle, mut w_inbound) = worker.into_parts();
    let worker_task = tokio::spawn(async move {
        let mut w_req = tokio::time::timeout(Duration::from_secs(2), w_inbound.accept_stream())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            read_data_frame_timeout(&mut w_req, &limits, Duration::from_secs(5))
                .await
                .unwrap(),
            expected_req
        );
        write_data_frame_timeout(&mut w_req, &resp_to_send, &limits, Duration::from_secs(2))
            .await
            .unwrap();
    });

    write_data_frame_timeout(&mut m_req, &req, &limits, Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(
        read_data_frame_timeout(&mut m_req, &limits, Duration::from_secs(5))
            .await
            .unwrap(),
        expected_resp
    );
    worker_task.await.unwrap();
    drop((w_bind, m_bind, m_req));
    assert!(master.close().await);
}
