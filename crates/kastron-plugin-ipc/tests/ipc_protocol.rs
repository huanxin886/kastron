#![forbid(unsafe_code)]

//! Kastron M3 协议编解码、安全预算、敏感头过滤、作用域令牌、宽泛 SID 与二进制策略集成测试。

mod common;

use std::fs;
use std::time::{Duration, Instant};

use bytes::Bytes;
use kastron_plugin_ipc::config::{
    DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_FRAME_BYTES, HARD_MAX_BODY_BYTES, HARD_MAX_FRAME_BYTES,
    HARD_MAX_INFLIGHT, HARD_MAX_QUEUE, validate_allowed_peer_sid,
};
use kastron_plugin_ipc::platform::build_restricted_pipe_sddl;
use kastron_plugin_ipc::protocol::{decode_frame_header, encode_frame_checked};
use kastron_plugin_ipc::{
    CallerSnapshot, Cancel, CancelReason, CodecLimits, FRAME_HEADER_LEN, Frame, FrameType, Hello,
    HelloAck, InvokeRequest, InvokeResponse, IpcError, MAGIC, PROTOCOL_VERSION, PeerAuthPolicy,
    Ping, PluginBinarySpec, Pong, PrivilegeMode, ProtocolBudgets, ScopedSessionToken,
    SecurePipeServer, Shutdown, SidecarBootstrap, TokenOperation, compute_file_sha256,
    connect_pipe, constant_time_eq, current_process_user_sid, is_forbidden_request_header,
    read_frame, verify_binary_policy, write_frame,
};
use tokio::io::AsyncWriteExt;

fn raw_frame_header(
    magic: [u8; 4],
    version: u16,
    frame_type: u8,
    flags: u8,
    request_id: u64,
    payload_len: u32,
) -> [u8; FRAME_HEADER_LEN] {
    let mut buf = [0u8; FRAME_HEADER_LEN];
    buf[0..4].copy_from_slice(&magic);
    buf[4..6].copy_from_slice(&version.to_be_bytes());
    buf[6] = frame_type;
    buf[7] = flags;
    buf[8..16].copy_from_slice(&request_id.to_be_bytes());
    buf[16..20].copy_from_slice(&payload_len.to_be_bytes());
    buf
}

#[tokio::test]
async fn rejects_bad_magic_version_flags_and_oversized_frame_without_oom() {
    let limits = CodecLimits {
        max_frame_bytes: 4096,
        ..CodecLimits::default()
    };

    // 1) 错误魔数直接拒收
    let bad_magic = raw_frame_header(*b"EVIL", PROTOCOL_VERSION, FrameType::Ping as u8, 0, 1, 8);
    assert!(matches!(
        decode_frame_header(&bad_magic, limits.max_frame_bytes),
        Err(IpcError::InvalidMagic)
    ));

    // 2) 不兼容协议版本直接拒收
    let bad_ver = raw_frame_header(MAGIC, PROTOCOL_VERSION + 1, FrameType::Ping as u8, 0, 1, 8);
    assert!(matches!(
        decode_frame_header(&bad_ver, limits.max_frame_bytes),
        Err(IpcError::UnsupportedVersion {
            found: 2,
            expected: 1
        })
    ));

    // 3) 非零未知 flags 拒收
    let bad_flags = raw_frame_header(MAGIC, PROTOCOL_VERSION, FrameType::Ping as u8, 0x01, 1, 8);
    assert!(matches!(
        decode_frame_header(&bad_flags, limits.max_frame_bytes),
        Err(IpcError::ProtocolViolation(_))
    ));

    // 4) 未知帧类型字节拒收
    let bad_type = raw_frame_header(MAGIC, PROTOCOL_VERSION, 0xff, 0, 1, 8);
    assert!(matches!(
        decode_frame_header(&bad_type, limits.max_frame_bytes),
        Err(IpcError::ProtocolViolation(_))
    ));

    // 5) 声明 u32::MAX 负载的恶意帧头必须在任何 payload 内存分配前立即拒收（防 OOM）
    let (mut client, mut server) = tokio::io::duplex(256);
    let evil_oom = raw_frame_header(
        MAGIC,
        PROTOCOL_VERSION,
        FrameType::InvokeRequest as u8,
        0,
        9,
        u32::MAX,
    );
    client.write_all(&evil_oom).await.unwrap();
    drop(client);

    let err = read_frame(&mut server, &limits).await.unwrap_err();
    assert!(matches!(
        err,
        IpcError::FrameTooLarge {
            size,
            max: 4096
        } if size == u32::MAX as usize
    ));
}

#[tokio::test]
async fn enforces_header_body_hard_caps_1xx_and_request_id_invariants() {
    // 默认帧上限严格大于默认 Body 上限，满 1 MiB Body + 头整帧编码通过。
    const {
        assert!(DEFAULT_MAX_FRAME_BYTES > DEFAULT_MAX_BODY_BYTES);
    }
    let default_limits = CodecLimits::default();
    let full_1mib = Frame::InvokeRequest(InvokeRequest {
        request_id: 77,
        method: "POST".into(),
        path: "/echo".into(),
        query: Some("raw=1".into()),
        headers: vec![("content-type".into(), "application/octet-stream".into())],
        body: Bytes::from(vec![b'Z'; DEFAULT_MAX_BODY_BYTES]),
        caller: None,
        deadline_ms: 5000,
        idempotent: true,
    });
    let encoded = encode_frame_checked(&full_1mib, &default_limits)
        .expect("full 1 MiB body must fit within default max_frame_bytes");
    assert!(encoded.len() > DEFAULT_MAX_BODY_BYTES);

    // 突破全局硬上限的预算配置必须被拒绝。
    let over_frame = ProtocolBudgets {
        max_frame_bytes: HARD_MAX_FRAME_BYTES + 1,
        ..ProtocolBudgets::default()
    };
    assert!(matches!(
        over_frame.validate(),
        Err(IpcError::InvalidConfig(_))
    ));

    let over_body = ProtocolBudgets {
        max_frame_bytes: HARD_MAX_FRAME_BYTES,
        max_body_bytes: HARD_MAX_BODY_BYTES + 1,
        ..ProtocolBudgets::default()
    };
    assert!(matches!(
        over_body.validate(),
        Err(IpcError::InvalidConfig(_))
    ));

    let over_inflight = ProtocolBudgets {
        max_inflight: HARD_MAX_INFLIGHT + 1,
        ..ProtocolBudgets::default()
    };
    assert!(matches!(
        over_inflight.validate(),
        Err(IpcError::InvalidConfig(_))
    ));

    let over_queue = ProtocolBudgets {
        max_queue: HARD_MAX_QUEUE + 1,
        ..ProtocolBudgets::default()
    };
    assert!(matches!(
        over_queue.validate(),
        Err(IpcError::InvalidConfig(_))
    ));

    // 禁止 1xx 信息状态码响应与零 request_id 的 Cancel 帧。
    let mut sink = Vec::new();
    let resp_101 = Frame::InvokeResponse(InvokeResponse {
        request_id: 1,
        status: 101,
        headers: vec![],
        body: Bytes::new(),
    });
    assert!(matches!(
        write_frame(&mut sink, &resp_101, &default_limits).await,
        Err(IpcError::ProtocolViolation(_))
    ));

    let zero_cancel = Frame::Cancel(Cancel {
        request_id: 0,
        reason: CancelReason::ClientDisconnected,
    });
    assert!(matches!(
        write_frame(&mut sink, &zero_cancel, &default_limits).await,
        Err(IpcError::ProtocolViolation(_))
    ));

    // Hello 携带非零 request_id 时读取端必须拒绝。
    let hello_payload = serde_json::to_vec(&Hello {
        protocol_version: PROTOCOL_VERSION,
        plugin_id: "echo".into(),
        session_token: "a".repeat(64),
        max_frame_bytes: 65536,
        max_inflight: 4,
    })
    .unwrap();
    let bad_hello_hdr = raw_frame_header(
        MAGIC,
        PROTOCOL_VERSION,
        FrameType::Hello as u8,
        0,
        99,
        hello_payload.len() as u32,
    );
    let (mut w, mut r) = tokio::io::duplex(1024);
    w.write_all(&bad_hello_hdr).await.unwrap();
    w.write_all(&hello_payload).await.unwrap();
    drop(w);
    assert!(matches!(
        read_frame(&mut r, &default_limits).await,
        Err(IpcError::ProtocolViolation(_))
    ));

    // 头数、头字节、Body 字节超限与 CRLF 注入双向拒绝。
    let tight = CodecLimits {
        max_frame_bytes: 8192,
        max_headers: 2,
        max_header_bytes: 256,
        max_body_bytes: 24,
    };
    let too_many_headers = Frame::InvokeRequest(InvokeRequest {
        request_id: 10,
        method: "GET".into(),
        path: "/echo".into(),
        query: None,
        headers: vec![
            ("x-a".into(), "1".into()),
            ("x-b".into(), "2".into()),
            ("x-c".into(), "3".into()),
        ],
        body: Bytes::new(),
        caller: None,
        deadline_ms: 1000,
        idempotent: true,
    });
    assert!(matches!(
        write_frame(&mut sink, &too_many_headers, &tight).await,
        Err(IpcError::TooManyHeaders { count: 3, max: 2 })
    ));

    let headers_too_large = Frame::InvokeRequest(InvokeRequest {
        request_id: 11,
        method: "GET".into(),
        path: "/echo".into(),
        query: None,
        headers: vec![
            ("x-first".into(), "a".repeat(140)),
            ("x-second".into(), "b".repeat(140)),
        ],
        body: Bytes::new(),
        caller: None,
        deadline_ms: 1000,
        idempotent: true,
    });
    assert!(matches!(
        write_frame(&mut sink, &headers_too_large, &tight).await,
        Err(IpcError::HeadersTooLarge { max: 256, .. })
    ));

    let body_too_large = Frame::InvokeRequest(InvokeRequest {
        request_id: 12,
        method: "POST".into(),
        path: "/echo".into(),
        query: None,
        headers: vec![],
        body: Bytes::from(vec![b'A'; 25]),
        caller: None,
        deadline_ms: 1000,
        idempotent: false,
    });
    assert!(matches!(
        write_frame(&mut sink, &body_too_large, &tight).await,
        Err(IpcError::BodyTooLarge { size: 25, max: 24 })
    ));

    let loose = CodecLimits {
        max_frame_bytes: 8192,
        max_headers: 16,
        max_header_bytes: 1024,
        max_body_bytes: 1024,
    };
    let (mut writer, mut reader) = tokio::io::duplex(4096);
    write_frame(&mut writer, &body_too_large, &loose)
        .await
        .unwrap();
    drop(writer);
    assert!(matches!(
        read_frame(&mut reader, &tight).await,
        Err(IpcError::BodyTooLarge { size: 25, max: 24 })
    ));

    let crlf_header = Frame::InvokeRequest(InvokeRequest {
        request_id: 13,
        method: "GET".into(),
        path: "/echo".into(),
        query: None,
        headers: vec![("x-test".into(), "val\r\nX-Evil: 1".into())],
        body: Bytes::new(),
        caller: None,
        deadline_ms: 1000,
        idempotent: true,
    });
    assert!(matches!(
        write_frame(&mut sink, &crlf_header, &loose).await,
        Err(IpcError::ProtocolViolation(_))
    ));
}

#[tokio::test]
async fn roundtrips_all_v1_frames_with_full_duplex_split() {
    let limits = CodecLimits::default();
    let (host_io, sidecar_io) = tokio::io::duplex(64 * 1024);
    let (mut host_r, mut host_w) = tokio::io::split(host_io);
    let (mut sidecar_r, mut sidecar_w) = tokio::io::split(sidecar_io);

    let frames = vec![
        Frame::Hello(Hello {
            protocol_version: PROTOCOL_VERSION,
            plugin_id: "echo.v1".into(),
            session_token: "f".repeat(64),
            max_frame_bytes: 65536,
            max_inflight: 8,
        }),
        Frame::HelloAck(HelloAck {
            protocol_version: PROTOCOL_VERSION,
            max_frame_bytes: 65536,
            max_inflight: 8,
            heartbeat_interval_ms: 5000,
        }),
        Frame::InvokeRequest(InvokeRequest {
            request_id: 101,
            method: "POST".into(),
            path: "/echo".into(),
            query: Some("a=1&b=2".into()),
            headers: vec![("content-type".into(), "application/json".into())],
            body: Bytes::from_static(b"{\"hello\":\"world\"}"),
            caller: Some(CallerSnapshot {
                subject: "svc-caller".into(),
                scheme: "api-key".into(),
                scopes: vec!["plugins:invoke".into()],
            }),
            deadline_ms: 5000,
            idempotent: false,
        }),
        Frame::InvokeResponse(InvokeResponse {
            request_id: 101,
            status: 200,
            headers: vec![("x-sidecar-echo".into(), "ok".into())],
            body: Bytes::from_static(b"{\"ok\":true}"),
        }),
        Frame::Cancel(Cancel {
            request_id: 101,
            reason: CancelReason::DeadlineExceeded,
        }),
        Frame::Ping(Ping { nonce: 42 }),
        Frame::Pong(Pong { nonce: 42 }),
        Frame::Shutdown(Shutdown { grace_ms: 1500 }),
    ];

    let send = frames.clone();
    let tx_task = tokio::spawn(async move {
        for frame in &send {
            write_frame(&mut host_w, frame, &limits).await.unwrap();
        }
    });

    let mut received = Vec::with_capacity(frames.len());
    for _ in 0..frames.len() {
        received.push(read_frame(&mut sidecar_r, &limits).await.unwrap());
    }
    tx_task.await.unwrap();
    assert_eq!(received, frames);

    write_frame(&mut sidecar_w, &Frame::Pong(Pong { nonce: 9001 }), &limits)
        .await
        .unwrap();
    assert_eq!(
        read_frame(&mut host_r, &limits).await.unwrap(),
        Frame::Pong(Pong { nonce: 9001 })
    );
}

#[test]
fn filters_forbidden_headers_trailer_and_dynamic_connection_hop_by_hop_headers() {
    for forbidden in [
        "authorization",
        "Authorization",
        "proxy-authorization",
        "x-api-key",
        "X-API-KEY",
        "cookie",
        "Cookie",
        "set-cookie",
        "x-kastron-caller",
        "X-Kastron-Internal",
        "connection",
        "transfer-encoding",
        "upgrade",
        "trailer",
    ] {
        assert!(
            is_forbidden_request_header(forbidden),
            "{forbidden} must be recognized as forbidden"
        );
        let budgets = ProtocolBudgets {
            allowed_request_headers: vec![forbidden.to_string()],
            ..ProtocolBudgets::default()
        };
        assert!(
            matches!(budgets.validate(), Err(IpcError::InvalidConfig(_))),
            "allowlist containing `{forbidden}` must fail validation"
        );
    }

    let budgets = ProtocolBudgets {
        allowed_request_headers: vec![
            "content-type".into(),
            "x-request-id".into(),
            "x-custom-safe".into(),
            "x-dynamic-hop".into(),
        ],
        ..ProtocolBudgets::default()
    };
    assert!(budgets.validate().is_ok());

    let filtered = budgets.filter_request_headers([
        ("Authorization", "Bearer top-secret"),
        ("X-Api-Key", "kastron-secret-key"),
        ("Cookie", "session=secret"),
        ("X-Kastron-Caller", "spoofed"),
        ("Connection", "keep-alive, X-Dynamic-Hop"),
        ("X-Dynamic-Hop", "must-be-dropped-as-hop-by-hop"),
        ("Trailer", "x-custom-safe"),
        ("Content-Type", "application/json"),
        ("X-Request-Id", "req-99"),
        ("X-Custom-Safe", "hello"),
        ("X-Unlisted", "dropped"),
    ]);
    assert_eq!(
        filtered,
        vec![
            ("content-type".to_string(), "application/json".to_string()),
            ("x-request-id".to_string(), "req-99".to_string()),
            ("x-custom-safe".to_string(), "hello".to_string()),
        ]
    );
}

#[test]
fn enforces_scoped_session_token_expiry_audience_ops_replay_and_constant_time_eq() {
    let token = ScopedSessionToken::issue(
        "echo-plugin",
        [TokenOperation::Handshake, TokenOperation::Ping],
        Duration::from_secs(10),
    )
    .expect("issue scoped token");
    let wire = token.to_wire_token();
    assert_eq!(wire.len(), 64);

    // 脱敏校验
    assert!(!format!("{token:?}").contains(&wire));
    assert!(!format!("{token}").contains(&wire));

    // 正常核验通过
    assert!(
        token
            .verify(&wire, "echo-plugin", TokenOperation::Handshake)
            .is_ok()
    );
    assert!(token.allows_operation(TokenOperation::Ping));
    assert!(!token.allows_operation(TokenOperation::Invoke));

    // 受众不匹配 / 操作越权 / 过期 / 单字符篡改均拒绝
    assert!(matches!(
        token.verify(&wire, "other-plugin", TokenOperation::Handshake),
        Err(IpcError::TokenAudienceMismatch)
    ));
    assert!(matches!(
        token.verify(&wire, "echo-plugin", TokenOperation::Shutdown),
        Err(IpcError::TokenScopeDenied)
    ));
    assert!(matches!(
        token.verify_at(
            &wire,
            "echo-plugin",
            TokenOperation::Handshake,
            token.expires_at()
        ),
        Err(IpcError::TokenExpired)
    ));
    assert!(
        token
            .verify_at(
                &wire,
                "echo-plugin",
                TokenOperation::Handshake,
                Instant::now()
            )
            .is_ok()
    );

    let mut flipped = wire.clone();
    let last_char = if flipped.ends_with('a') { "b" } else { "a" };
    flipped.replace_range(63..64, last_char);
    assert!(matches!(
        token.verify(&flipped, "echo-plugin", TokenOperation::Handshake),
        Err(IpcError::TokenInvalid)
    ));

    // 一次性握手消费：首次成功，二次重放必须返回 TokenReplayed。
    assert!(!token.is_consumed());
    assert!(token.consume_for_handshake(&wire, "echo-plugin").is_ok());
    assert!(token.is_consumed());
    assert!(matches!(
        token.consume_for_handshake(&wire, "echo-plugin"),
        Err(IpcError::TokenReplayed)
    ));

    // 常量时间比较边界测试
    assert!(constant_time_eq(b"", b""));
    assert!(constant_time_eq(b"kastron-secret-32", b"kastron-secret-32"));
    assert!(!constant_time_eq(
        b"kastron-secret-32",
        b"kastron-secret-33"
    ));
    assert!(!constant_time_eq(b"kastron-secret-32", b"kastron-secret-3"));
}

#[test]
fn rejects_relative_paths_traversal_sha256_tampering_and_broad_sids() {
    assert!(matches!(
        verify_binary_policy(&PluginBinarySpec::new("echo_sidecar.exe")),
        Err(IpcError::InvalidConfig(_))
    ));
    assert!(matches!(
        verify_binary_policy(&PluginBinarySpec::new(r"C:\plugins\..\evil.exe")),
        Err(IpcError::InvalidConfig(_))
    ));

    for broad_sid in [
        "S-1-1-0",
        "S-1-5-2",
        "S-1-5-7",
        "S-1-5-11",
        "S-1-5-32-544",
        "S-1-5-32-545",
    ] {
        assert!(
            matches!(
                validate_allowed_peer_sid(broad_sid),
                Err(IpcError::InvalidConfig(_))
            ),
            "broad/builtin SID `{broad_sid}` must be rejected"
        );
        assert!(
            PrivilegeMode::ExternalLowPrivilegeSid {
                allowed_sid: broad_sid.to_string(),
            }
            .validate()
            .is_err()
        );
    }

    let workdir = common::TempWorkDir::new("binary-policy");
    let bin_path = workdir.path().join("plugin.bin");
    fs::write(&bin_path, b"original-trusted-binary-v1").unwrap();

    let digest = compute_file_sha256(&bin_path).unwrap();
    let spec = PluginBinarySpec::new(&bin_path).with_expected_sha256(digest);
    assert!(verify_binary_policy(&spec).is_ok());

    fs::write(&bin_path, b"original-trusted-binary-v2").unwrap();
    assert!(matches!(
        verify_binary_policy(&spec),
        Err(IpcError::BinaryPolicyViolation(_))
    ));

    let bootstrap = SidecarBootstrap {
        pipe_name: r"\\.\pipe\kastron-ipc-proto-check".to_string(),
        plugin_id: "proto-check".to_string(),
        session_token: "c".repeat(64),
        max_frame_bytes: 65536,
        max_inflight: 4,
        expected_host_pid: Some(std::process::id()),
    };
    assert!(!format!("{bootstrap:?}").contains(&bootstrap.session_token));
    let wire = bootstrap.to_json_line().unwrap();
    let decoded = SidecarBootstrap::from_json_line(&wire).unwrap();
    assert_eq!(decoded, bootstrap);
}

#[tokio::test]
async fn named_pipe_enforces_sddl_low_integrity_first_instance_and_pid_policy() {
    let host_sid = current_process_user_sid().expect("query current user sid");
    let sddl = build_restricted_pipe_sddl(&host_sid, None).expect("build pipe sddl");
    assert!(sddl.starts_with("D:P("));
    assert!(sddl.contains(&host_sid));
    assert!(sddl.ends_with("S:(ML;;NW;;;LW)"));
    assert!(!sddl.contains(";;;WD)"));
    assert!(!sddl.contains(";;;AN)"));
    assert!(!sddl.contains(";;;SY)"));

    // 外部低权限 SID 使用最小数据读写掩码（排除 FILE_CREATE_PIPE_INSTANCE）
    let ext_sid = "S-1-5-21-3623811015-3361044348-30300820-1013";
    let ext_sddl = build_restricted_pipe_sddl(&host_sid, Some(ext_sid)).expect("build ext sddl");
    assert!(ext_sddl.contains(&format!("(A;;0x0012019b;;;{ext_sid})")));
    assert!(ext_sddl.ends_with("S:(ML;;NW;;;LW)"));

    let mut server = SecurePipeServer::bind("squat-test", &PrivilegeMode::RestrictedCurrentUser)
        .expect("bind first pipe instance");
    let pipe_name = server.pipe_name().to_string();

    let dup =
        SecurePipeServer::bind_named(pipe_name.clone(), &PrivilegeMode::RestrictedCurrentUser);
    assert!(
        dup.is_err(),
        "duplicate named pipe binding must be blocked by first_pipe_instance"
    );

    let wrong_pid = std::process::id().wrapping_add(7).max(1);
    let accept_task = tokio::spawn(async move {
        server
            .accept_verified(&PeerAuthPolicy::ExactPid(wrong_pid))
            .await
    });

    let rogue_client = connect_pipe(&pipe_name).expect("rogue client connects");
    let err = accept_task
        .await
        .unwrap()
        .err()
        .expect("mismatched pid must be rejected");
    assert!(matches!(err, IpcError::UnauthorizedPeer { .. }));
    drop(rogue_client);
}
