use bytes::Bytes;

use crate::config::{
    ClusterProtocolLimits, DEFAULT_MAX_BODY_BYTES, HARD_MAX_CONTROL_FRAME_BYTES, MAX_CALLER_SCOPES,
    MAX_DRAIN_REASON_BYTES, MAX_REQUEST_PATH_BYTES, MAX_REQUEST_QUERY_BYTES, MAX_ROUTE_BINDINGS,
};
use crate::error::ClusterError;
use crate::identity::ChannelKind;
use crate::protocol::codec::{
    decode_frame_header, encode_control_checked, encode_data_checked, encode_frame_header,
    read_control_frame, read_data_frame, write_encoded_frame,
};
use crate::protocol::frames::{
    CloseReason, ControlFrame, DataFrame, FrameType, RouteBinding, TunnelCaller, TunnelCancelReason,
};

#[tokio::test]
async fn roundtrips_control_and_data_frames_with_1mib_body_and_multi_headers() {
    let limits = ClusterProtocolLimits::default();
    let (a, b) = tokio::io::duplex(2 * 1024 * 1024);
    let (mut ra, mut wa) = tokio::io::split(a);
    let (mut rb, mut wb) = tokio::io::split(b);

    let bind = ControlFrame::SessionBind {
        session_id: "sess-001".into(),
        channel: ChannelKind::Control,
        declared_node_id: "worker-01".into(),
        route_version: 3,
        routes: vec![RouteBinding {
            prefix: "/api/orders".into(),
            methods: vec!["GET".into(), "POST".into()],
            weight: 100,
            max_inflight: 32,
        }],
        max_data_streams: 64,
        max_frame_bytes: limits.max_frame_bytes as u32,
    };
    let encoded_bind = encode_control_checked(&bind, &limits).unwrap();
    write_encoded_frame(&mut wa, &encoded_bind).await.unwrap();
    assert_eq!(read_control_frame(&mut rb, &limits).await.unwrap(), bind);

    let close = ControlFrame::SessionClose {
        session_id: "sess-001".into(),
        reason: CloseReason::Drained,
    };
    let encoded_close = encode_control_checked(&close, &limits).unwrap();
    write_encoded_frame(&mut wb, &encoded_close).await.unwrap();
    assert_eq!(read_control_frame(&mut ra, &limits).await.unwrap(), close);

    let req = DataFrame::TunnelRequest {
        request_id: 42,
        method: "POST".into(),
        path: "/api/orders".into(),
        query: Some("dry_run=1".into()),
        headers: vec![
            ("x-multi".into(), "one".into()),
            ("x-multi".into(), "two".into()),
            ("authorization".into(), "Bearer must-strip".into()),
            ("cookie".into(), "sid=strip".into()),
            ("x-api-key".into(), "secret".into()),
            ("connection".into(), "x-drop-me".into()),
            ("x-drop-me".into(), "secret".into()),
            ("x-kastron-internal".into(), "forged".into()),
        ],
        body: Bytes::from(vec![0x5a; DEFAULT_MAX_BODY_BYTES]),
        caller: Some(TunnelCaller {
            subject: "user-1".into(),
            scheme: "api_key".into(),
            scopes: vec!["orders:write".into()],
        }),
        deadline_ms: 5000,
        idempotent: false,
    };
    let encoded_req = encode_data_checked(&req, &limits).unwrap();
    let writer_task = tokio::spawn(async move {
        write_encoded_frame(&mut wa, &encoded_req).await.unwrap();
    });
    let got_req = read_data_frame(&mut rb, &limits).await.unwrap();
    writer_task.await.unwrap();

    match got_req {
        DataFrame::TunnelRequest {
            request_id,
            headers,
            body,
            ..
        } => {
            assert_eq!(request_id, 42);
            assert_eq!(body.len(), DEFAULT_MAX_BODY_BYTES);
            assert_eq!(
                headers,
                vec![
                    ("x-multi".to_string(), "one".to_string()),
                    ("x-multi".to_string(), "two".to_string()),
                ]
            );
        }
        other => panic!("unexpected frame: {other:?}"),
    }

    // 响应方向自动剥离伪造 content-length / transfer-encoding / trailer / x-kastron-*
    let resp = DataFrame::TunnelResponse {
        request_id: 42,
        status: 200,
        headers: vec![
            ("content-length".into(), "9999".into()),
            ("x-kastron-debug".into(), "1".into()),
            ("x-multi".into(), "a".into()),
            ("x-multi".into(), "b".into()),
        ],
        body: Bytes::from_static(b"ok"),
    };
    let encoded_resp = encode_data_checked(&resp, &limits).unwrap();
    let got_resp = read_data_frame(&mut &encoded_resp[..], &limits)
        .await
        .unwrap();
    match got_resp {
        DataFrame::TunnelResponse { headers, .. } => {
            assert_eq!(
                headers,
                vec![
                    ("x-multi".to_string(), "a".to_string()),
                    ("x-multi".to_string(), "b".to_string()),
                ]
            );
        }
        other => panic!("unexpected resp: {other:?}"),
    }
}

#[tokio::test]
async fn rejects_oversized_before_alloc_1xx_channel_confusion_field_caps_and_upstream_502() {
    let limits = ClusterProtocolLimits::default();

    // 1. 分类型帧上限：控制帧 > 64 KiB 在分配前即拒收，哪怕 max_frame_bytes 更大
    let ctrl_over_64k = encode_frame_header(
        FrameType::Heartbeat,
        1,
        (HARD_MAX_CONTROL_FRAME_BYTES + 1) as u32,
    );
    assert!(matches!(
        decode_frame_header(&ctrl_over_64k, limits.max_frame_bytes),
        Err(ClusterError::FrameTooLarge { max, .. }) if max == HARD_MAX_CONTROL_FRAME_BYTES
    ));

    // 上游 TunnelResponse 帧超限必须归类为 UpstreamResponseTooLarge (502) 而非 413
    let resp_over = encode_frame_header(
        FrameType::TunnelResponse,
        1,
        (limits.max_frame_bytes + 1) as u32,
    );
    assert!(matches!(
        decode_frame_header(&resp_over, limits.max_frame_bytes),
        Err(ClusterError::UpstreamResponseTooLarge { kind: "frame", .. })
    ));

    let resp_body_over = DataFrame::TunnelResponse {
        request_id: 7,
        status: 200,
        headers: vec![],
        body: Bytes::from(vec![0u8; limits.max_body_bytes + 1]),
    };
    assert!(matches!(
        encode_data_checked(&resp_body_over, &limits),
        Err(ClusterError::UpstreamResponseTooLarge { kind: "body", .. })
    ));

    // 2. 非法魔数 / 版本 / flags / 1xx / CRLF
    let mut bad_magic = ctrl_over_64k;
    bad_magic[0] = b'X';
    assert!(matches!(
        decode_frame_header(&bad_magic, limits.max_frame_bytes),
        Err(ClusterError::InvalidMagic)
    ));
    let mut bad_ver = encode_frame_header(FrameType::Heartbeat, 1, 8);
    bad_ver[5] = 9;
    assert!(matches!(
        decode_frame_header(&bad_ver, limits.max_frame_bytes),
        Err(ClusterError::UnsupportedVersion {
            found: 9,
            expected: 1
        })
    ));
    let mut bad_flags = encode_frame_header(FrameType::Heartbeat, 1, 8);
    bad_flags[7] = 1;
    assert!(matches!(
        decode_frame_header(&bad_flags, limits.max_frame_bytes),
        Err(ClusterError::ProtocolViolation(_))
    ));

    let resp_101 = DataFrame::TunnelResponse {
        request_id: 7,
        status: 101,
        headers: vec![],
        body: Bytes::new(),
    };
    assert!(matches!(
        encode_data_checked(&resp_101, &limits),
        Err(ClusterError::ProtocolViolation(_))
    ));

    // 3. 独立字段上限：path > 4 KiB、query > 8 KiB、caller.scopes > 32、routes > 128、DrainNode.reason > 512B
    let long_path = DataFrame::TunnelRequest {
        request_id: 1,
        method: "GET".into(),
        path: format!("/{}", "a".repeat(MAX_REQUEST_PATH_BYTES)),
        query: None,
        headers: vec![],
        body: Bytes::new(),
        caller: None,
        deadline_ms: 1000,
        idempotent: true,
    };
    assert!(matches!(
        encode_data_checked(&long_path, &limits),
        Err(ClusterError::ProtocolViolation(_))
    ));

    let long_query = DataFrame::TunnelRequest {
        request_id: 2,
        method: "GET".into(),
        path: "/ok".into(),
        query: Some("q=".to_string() + &"b".repeat(MAX_REQUEST_QUERY_BYTES)),
        headers: vec![],
        body: Bytes::new(),
        caller: None,
        deadline_ms: 1000,
        idempotent: true,
    };
    assert!(matches!(
        encode_data_checked(&long_query, &limits),
        Err(ClusterError::ProtocolViolation(_))
    ));

    let too_many_scopes = DataFrame::TunnelRequest {
        request_id: 3,
        method: "GET".into(),
        path: "/ok".into(),
        query: None,
        headers: vec![],
        body: Bytes::new(),
        caller: Some(TunnelCaller {
            subject: "u".into(),
            scheme: "api_key".into(),
            scopes: vec!["s".into(); MAX_CALLER_SCOPES + 1],
        }),
        deadline_ms: 1000,
        idempotent: true,
    };
    assert!(matches!(
        encode_data_checked(&too_many_scopes, &limits),
        Err(ClusterError::ProtocolViolation(_))
    ));

    let too_many_routes = ControlFrame::SessionBind {
        session_id: "sess-1".into(),
        channel: ChannelKind::Control,
        declared_node_id: "worker-1".into(),
        route_version: 1,
        routes: vec![
            RouteBinding {
                prefix: "/r".into(),
                methods: vec!["GET".into()],
                weight: 1,
                max_inflight: 1,
            };
            MAX_ROUTE_BINDINGS + 1
        ],
        max_data_streams: 16,
        max_frame_bytes: 4096,
    };
    assert!(matches!(
        encode_control_checked(&too_many_routes, &limits),
        Err(ClusterError::ProtocolViolation(_))
    ));

    let long_drain = ControlFrame::DrainNode {
        session_id: "sess-1".into(),
        reason: "x".repeat(MAX_DRAIN_REASON_BYTES + 1),
    };
    assert!(matches!(
        encode_control_checked(&long_drain, &limits),
        Err(ClusterError::ProtocolViolation(_))
    ));

    // 4. 控制帧发到业务读取器、业务帧发到控制读取器必须拒绝
    let hb = ControlFrame::Heartbeat {
        session_id: "sess-1".into(),
        nonce: 11,
        observed_inflight: 0,
        cpu_milli: Some(250),
    };
    let encoded_hb = encode_control_checked(&hb, &limits).unwrap();
    assert!(matches!(
        read_data_frame(&mut &encoded_hb[..], &limits).await,
        Err(ClusterError::ProtocolViolation(_))
    ));

    let cancel = DataFrame::TunnelCancel {
        request_id: 5,
        reason: TunnelCancelReason::DeadlineExceeded,
    };
    let encoded_cancel = encode_data_checked(&cancel, &limits).unwrap();
    assert!(matches!(
        read_control_frame(&mut &encoded_cancel[..], &limits).await,
        Err(ClusterError::ProtocolViolation(_))
    ));
}

#[tokio::test]
async fn decodes_and_matches_independent_fixed_wire_byte_vectors() {
    let limits = ClusterProtocolLimits::default();

    // 固定向量 1：ControlFrame::HeartbeatAck (type = 4, nonce = 0x0102030405060708)
    let ctrl_json = br#"{"HeartbeatAck":{"session_id":"sess-vec","nonce":72623859790382856}}"#;
    let ctrl_len = (ctrl_json.len() as u32).to_be_bytes();
    let mut ctrl_wire = Vec::new();
    ctrl_wire.extend_from_slice(b"KRCL"); // magic
    ctrl_wire.extend_from_slice(&[0x00, 0x01]); // version = 1 (BE)
    ctrl_wire.push(0x04); // frame_type = HeartbeatAck (4)
    ctrl_wire.push(0x00); // flags = 0
    ctrl_wire.extend_from_slice(&[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]); // nonce (BE)
    ctrl_wire.extend_from_slice(&ctrl_len); // payload_len (BE)
    ctrl_wire.extend_from_slice(ctrl_json);

    let decoded_ctrl = read_control_frame(&mut &ctrl_wire[..], &limits)
        .await
        .expect("decode fixed control wire vector");
    let expected_ctrl = ControlFrame::HeartbeatAck {
        session_id: "sess-vec".into(),
        nonce: 0x0102_0304_0506_0708,
    };
    assert_eq!(decoded_ctrl, expected_ctrl);
    assert_eq!(
        encode_control_checked(&expected_ctrl, &limits)
            .unwrap()
            .as_ref(),
        ctrl_wire.as_slice()
    );

    // 固定向量 2：DataFrame::TunnelResponse (type = 17, request_id = 0x000000000000002a = 42)
    let resp_meta = br#"{"status":201,"headers":[["x-vec","ok"]]}"#;
    let resp_body = b"hello-v1";
    let total_payload_len = (4 + resp_meta.len() + resp_body.len()) as u32;
    let mut data_wire = Vec::new();
    data_wire.extend_from_slice(b"KRCL");
    data_wire.extend_from_slice(&[0x00, 0x01]);
    data_wire.push(0x11); // frame_type = TunnelResponse (17 = 0x11)
    data_wire.push(0x00); // flags = 0
    data_wire.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2a]); // request_id = 42
    data_wire.extend_from_slice(&total_payload_len.to_be_bytes());
    data_wire.extend_from_slice(&(resp_meta.len() as u32).to_be_bytes());
    data_wire.extend_from_slice(resp_meta);
    data_wire.extend_from_slice(resp_body);

    let decoded_data = read_data_frame(&mut &data_wire[..], &limits)
        .await
        .expect("decode fixed data wire vector");
    let expected_data = DataFrame::TunnelResponse {
        request_id: 42,
        status: 201,
        headers: vec![("x-vec".into(), "ok".into())],
        body: Bytes::from_static(b"hello-v1"),
    };
    assert_eq!(decoded_data, expected_data);
    assert_eq!(
        encode_data_checked(&expected_data, &limits)
            .unwrap()
            .as_ref(),
        data_wire.as_slice()
    );
}
