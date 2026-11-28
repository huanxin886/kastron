#![forbid(unsafe_code)]

//! Kastron M3 真实 OS 端到端与核心安全/故障注入集成测试（T1–T4）。
//!
//! 所有受管用例均启动独立编译的 `echo_sidecar.exe` 低权限子进程（`CreateRestrictedToken` +
//! Low Integrity `S-1-16-4096` + Job Object + SDDL 保护 Named Pipe + 内核 PID/SID 核验），
//! 在真实 TCP `KastronServer` 与真实操作系统对象上实证安全与容错不变量。

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::{
    MinimalOkHandler, RunningTcpServer, TempWorkDir, make_echo_plugin_config,
    make_external_plugin_config, send_http, send_http_chunked, wait_for_marker_file, wait_until,
};
use kastron::{AccessPolicy, KastronApp, RouteSpec, StaticTokenVerifier, VerifiedCaller};
use kastron_plugin_ipc::protocol::PROTOCOL_VERSION;
use kastron_plugin_ipc::{
    CodecLimits, ExternalSidecarEndpoint, Frame, Hello, InvokeInput, IpcError, IpcPluginClient,
    IpcRouteConfig, PeerAuthPolicy, PrivilegeMode, ScopedSessionToken, SecurePipeServer,
    SidecarBootstrap, SidecarRuntime, connect_pipe, current_process_user_sid, generate_pipe_name,
    ipc_proxy_handler, is_process_alive, read_frame, write_frame,
};

/// T1：真实 TCP `KastronServer` + `AuthGate` + 低权限（Low Integrity）侧车端到端验证。
///
/// 覆盖：未鉴权 401 短路不触侧车、合法鉴权只读 `CallerSnapshot` 透传、双向动态 `Connection`
/// 逐跳头/`Set-Cookie`/`x-kastron-*` 清洗、固定宿主 env 哨兵零泄露、Low Integrity 写宿主私有目录
/// 返回 `PermissionDenied`、定长与 chunked 请求体的路由/IPC Body 上限 413。
#[tokio::test]
async fn t1_e2e_tcp_auth_gate_header_env_low_integrity_and_body_limits() {
    // 确认 Cargo 固定注入宿主进程的环境变量哨兵存在，杜绝条件跳过导致的假绿。
    assert!(
        std::env::var_os("CARGO_MANIFEST_DIR").is_some(),
        "host sentinel env CARGO_MANIFEST_DIR must exist"
    );
    assert!(
        std::env::var_os("CARGO_PKG_NAME").is_some(),
        "host sentinel env CARGO_PKG_NAME must exist"
    );

    let workdir = TempWorkDir::new("t1-e2e");
    let host_private_dir = TempWorkDir::new("t1-host-private");
    let mut config = make_echo_plugin_config("t1-echo", workdir.path());
    config.resources = config
        .resources
        .with_env("KASTRON_ALLOWED_PLUGIN_VAR", "sandbox-ok");
    // IPC 层上限 320B，路由 /echo 上限 256B，路由 /echo-ipc-cap 不设路由上限直触 IPC 320B。
    config.budgets.max_body_bytes = 320;
    config
        .budgets
        .allowed_request_headers
        .push("x-dynamic-hop".to_string());

    let client = Arc::new(IpcPluginClient::start(config).expect("start t1 sidecar"));
    client
        .wait_ready(Duration::from_secs(5))
        .await
        .expect("t1 sidecar ready");

    let secret_bearer = "kastron-secret-bearer-token-t1";
    let caller = VerifiedCaller::new("alice-operator", "bearer")
        .with_scopes(["plugins:invoke", "plugins:read"]);
    let verifier = StaticTokenVerifier::bearer("bearer").with_caller(secret_bearer, caller);

    let app = KastronApp::builder()
        .auth_verifier("bearer", verifier)
        .route(
            RouteSpec::post("plugin.echo", "/echo", AccessPolicy::protected("bearer")),
            ipc_proxy_handler(
                Arc::clone(&client),
                IpcRouteConfig::new().with_max_body_bytes(256),
            ),
        )
        .route(
            RouteSpec::post(
                "plugin.echo_ipc_cap",
                "/echo-ipc-cap",
                AccessPolicy::protected("bearer"),
            ),
            ipc_proxy_handler(
                Arc::clone(&client),
                IpcRouteConfig::new().with_path_override("/echo"),
            ),
        )
        .route(
            RouteSpec::get(
                "plugin.env_probe",
                "/env-probe",
                AccessPolicy::protected("bearer"),
            ),
            ipc_proxy_handler(Arc::clone(&client), IpcRouteConfig::new()),
        )
        .route(
            RouteSpec::post(
                "plugin.probe_write",
                "/probe-write",
                AccessPolicy::protected("bearer"),
            ),
            ipc_proxy_handler(Arc::clone(&client), IpcRouteConfig::new()),
        )
        .route(
            RouteSpec::get("plugin.stats", "/stats", AccessPolicy::protected("bearer")),
            ipc_proxy_handler(Arc::clone(&client), IpcRouteConfig::new()),
        )
        .build()
        .expect("build t1 kastron app");

    let server = RunningTcpServer::spawn(app).await;
    let auth_header = format!("Bearer {secret_bearer}");

    // 1) 未鉴权请求必须在方法内侧 AuthGate 401 短路，侧车计数零增长。
    let stats_before = send_http(
        server.addr,
        "GET",
        "/stats",
        &[("Authorization", auth_header.as_str())],
        b"",
    )
    .await;
    assert_eq!(stats_before.status, 200);
    let count_before = stats_before.json()["total_requests"].as_u64().unwrap();

    for _ in 0..2 {
        let unauth = send_http(server.addr, "POST", "/echo", &[], b"blocked").await;
        assert_eq!(unauth.status, 401);
    }

    let stats_after_unauth = send_http(
        server.addr,
        "GET",
        "/stats",
        &[("Authorization", auth_header.as_str())],
        b"",
    )
    .await;
    assert_eq!(stats_after_unauth.status, 200);
    assert_eq!(
        stats_after_unauth.json()["total_requests"]
            .as_u64()
            .unwrap(),
        count_before + 1
    );

    // 2) 合法鉴权调用 `/echo?inject_bad_headers=1`：校验只读 CallerSnapshot 与双边头清洗。
    let echo_resp = send_http(
        server.addr,
        "POST",
        "/echo?inject_bad_headers=1",
        &[
            ("Authorization", auth_header.as_str()),
            ("X-Api-Key", "host-api-key-must-drop"),
            ("Cookie", "session=host-cookie-must-drop"),
            ("X-Kastron-Internal", "internal-must-drop"),
            ("Connection", "close, X-Dynamic-Hop"),
            ("X-Dynamic-Hop", "hop-must-not-reach-sidecar"),
            ("Content-Type", "application/json"),
            ("X-Request-Id", "req-t1-001"),
        ],
        br#"{"msg":"hello-m3"}"#,
    )
    .await;
    assert_eq!(echo_resp.status, 200);
    assert_eq!(echo_resp.headers_all("x-sidecar-echo"), vec!["ok"]);
    for stripped in ["x-kastron-forged", "x-hop-secret", "set-cookie", "trailer"] {
        assert!(
            echo_resp.headers_all(stripped).is_empty(),
            "forbidden/dynamic-hop response header `{stripped}` must be stripped by gateway"
        );
    }

    let echo_json = echo_resp.json();
    assert_eq!(echo_json["method"], "POST");
    assert_eq!(echo_json["path"], "/echo");
    assert_eq!(echo_json["body"], r#"{"msg":"hello-m3"}"#);
    assert_eq!(echo_json["caller"]["subject"], "alice-operator");
    assert_eq!(echo_json["caller"]["scheme"], "bearer");
    let scopes: Vec<&str> = echo_json["caller"]["scopes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(scopes, vec!["plugins:invoke", "plugins:read"]);

    let raw_echo_text = String::from_utf8_lossy(&echo_resp.body);
    assert!(!raw_echo_text.contains(secret_bearer));
    assert!(!raw_echo_text.contains("host-api-key-must-drop"));
    assert!(!raw_echo_text.contains("hop-must-not-reach-sidecar"));
    let seen_header_names: Vec<String> = echo_json["headers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|pair| pair[0].as_str().unwrap().to_ascii_lowercase())
        .collect();
    assert!(seen_header_names.contains(&"content-type".to_string()));
    assert!(seen_header_names.contains(&"x-request-id".to_string()));
    for forbidden in [
        "authorization",
        "x-api-key",
        "cookie",
        "x-kastron-internal",
        "x-dynamic-hop",
    ] {
        assert!(
            !seen_header_names.contains(&forbidden.to_string()),
            "sensitive/hop header `{forbidden}` leaked to sidecar"
        );
    }

    // 3) 环境变量隔离探针：白名单可见，固定宿主哨兵零泄露。
    let env_resp = send_http(
        server.addr,
        "GET",
        "/env-probe",
        &[("Authorization", auth_header.as_str())],
        b"",
    )
    .await;
    assert_eq!(env_resp.status, 200);
    let env_keys: Vec<String> = env_resp.json()["env_keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_ascii_uppercase())
        .collect();
    assert!(env_keys.contains(&"KASTRON_ALLOWED_PLUGIN_VAR".to_string()));
    for sentinel in [
        "CARGO_MANIFEST_DIR",
        "CARGO_PKG_NAME",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        "USERNAME",
    ] {
        assert!(
            !env_keys.contains(&sentinel.to_string()),
            "host env sentinel `{sentinel}` leaked to sidecar: {env_keys:?}"
        );
    }

    // 4) Low Integrity MIC 实证：写宿主 Medium Integrity 私有目录被拒，写授权 working_dir 成功。
    let escape_target = host_private_dir.path().join("escape.txt");
    let escape_resp = send_http(
        server.addr,
        "POST",
        "/probe-write",
        &[("Authorization", auth_header.as_str())],
        escape_target.to_string_lossy().as_bytes(),
    )
    .await;
    assert_eq!(escape_resp.status, 200);
    let escape_json = escape_resp.json();
    assert_eq!(escape_json["ok"], false);
    assert_eq!(escape_json["error_kind"], "PermissionDenied");
    assert!(!escape_target.exists());

    let allowed_target = workdir.path().join("allowed.txt");
    let allowed_resp = send_http(
        server.addr,
        "POST",
        "/probe-write",
        &[("Authorization", auth_header.as_str())],
        allowed_target.to_string_lossy().as_bytes(),
    )
    .await;
    assert_eq!(allowed_resp.status, 200);
    assert_eq!(allowed_resp.json()["ok"], true);
    assert!(allowed_target.is_file());

    // 5) 定长与 chunked 请求体：合法 chunked 成功、超路由上限(256B)返 413、超 IPC 上限(320B)返 413。
    let chunked_ok = send_http_chunked(
        server.addr,
        "POST",
        "/echo",
        &[
            ("Authorization", auth_header.as_str()),
            ("Content-Type", "text/plain"),
        ],
        &[b"hello-", b"chunked-", b"kastron"],
    )
    .await;
    assert_eq!(chunked_ok.status, 200);
    assert_eq!(chunked_ok.json()["body"], "hello-chunked-kastron");

    let route_413 = send_http(
        server.addr,
        "POST",
        "/echo",
        &[("Authorization", auth_header.as_str())],
        &vec![b'x'; 260],
    )
    .await;
    assert_eq!(route_413.status, 413);

    // 300B <= IPC 320B 在 /echo-ipc-cap?raw=1 成功；chunked 360B > IPC 320B 返回 413。
    let ipc_ok = send_http(
        server.addr,
        "POST",
        "/echo-ipc-cap?raw=1",
        &[("Authorization", auth_header.as_str())],
        &vec![b'y'; 300],
    )
    .await;
    assert_eq!(ipc_ok.status, 200);
    assert_eq!(ipc_ok.body.len(), 300);

    let chunked_ipc_413 = send_http_chunked(
        server.addr,
        "POST",
        "/echo-ipc-cap",
        &[("Authorization", auth_header.as_str())],
        &[&[b'z'; 180], &[b'z'; 180]],
    )
    .await;
    assert_eq!(chunked_ipc_413.status, 413);

    server.shutdown().await;
    client.shutdown().await;
}

/// T2：非授权对端拦截（PID 拒断、过期/错误令牌拒绝、单次消费防重放 `TokenReplayed`、`first_pipe_instance`）。
#[tokio::test]
async fn t2_rejects_unauthorized_peer_pid_bad_expired_or_replayed_token_and_pipe_squatting() {
    // 1) PID 不匹配立即被 GetNamedPipeClientProcessId 拒断 + 重复管道名防蹲守。
    let mut pipe_server =
        SecurePipeServer::bind("t2-auth", &PrivilegeMode::RestrictedCurrentUser).unwrap();
    let guarded_pipe = pipe_server.pipe_name().to_string();

    assert!(
        SecurePipeServer::bind_named(guarded_pipe.clone(), &PrivilegeMode::RestrictedCurrentUser)
            .is_err(),
        "first_pipe_instance must block duplicate pipe squatting"
    );

    let expected_other_pid = std::process::id().wrapping_add(11).max(1);
    let accept_handle = tokio::spawn(async move {
        pipe_server
            .accept_verified(&PeerAuthPolicy::ExactPid(expected_other_pid))
            .await
    });
    let rogue_conn = connect_pipe(&guarded_pipe).expect("connect as unauthorized pid");
    let accept_err = accept_handle
        .await
        .unwrap()
        .err()
        .expect("mismatched pid must fail");
    assert!(matches!(accept_err, IpcError::UnauthorizedPeer { .. }));
    drop(rogue_conn);

    // 2) 过期作用域令牌在启动外部接入端时立即被拒绝。
    let sid = current_process_user_sid().expect("current user sid");
    let workdir = TempWorkDir::new("t2-ext");
    let expired_token =
        ScopedSessionToken::issue_for_handshake("t2-ext", Duration::from_millis(20)).unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;
    let cfg = make_external_plugin_config("t2-ext", sid, workdir.path());
    let expired_pipe = generate_pipe_name("t2-ext").unwrap();
    let expired_res = IpcPluginClient::start_external(
        cfg.clone(),
        ExternalSidecarEndpoint::new(expired_pipe, expired_token),
    );
    assert!(matches!(expired_res, Err(IpcError::TokenExpired)));

    // 3) 错误令牌 Hello 被拒断；随后正确令牌携带 expected_host_pid 握手成功并原子消费。
    let valid_token =
        ScopedSessionToken::issue_for_handshake("t2-ext", Duration::from_secs(30)).unwrap();
    let ext_pipe = generate_pipe_name("t2-ext").unwrap();
    let client = IpcPluginClient::start_external(
        cfg.clone(),
        ExternalSidecarEndpoint::new(ext_pipe.clone(), valid_token.clone()),
    )
    .expect("start external client");

    let bad_stream = loop {
        match connect_pipe(&ext_pipe) {
            Ok(s) => break s,
            Err(_) => tokio::time::sleep(Duration::from_millis(15)).await,
        }
    };
    let (mut bad_r, mut bad_w) = tokio::io::split(bad_stream);
    let limits = CodecLimits::default();
    let bad_hello = Frame::Hello(Hello {
        protocol_version: PROTOCOL_VERSION,
        plugin_id: "t2-ext".to_string(),
        session_token: "0".repeat(64),
        max_frame_bytes: 65536,
        max_inflight: 4,
    });
    write_frame(&mut bad_w, &bad_hello, &limits).await.unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(2), read_frame(&mut bad_r, &limits))
        .await
        .expect("host must promptly close unauthorized handshake");
    assert!(
        reply.is_err(),
        "wrong token must not receive HelloAck, got: {reply:?}"
    );
    assert!(!client.stats().ready);
    drop(bad_r);
    drop(bad_w);

    let bootstrap = SidecarBootstrap {
        pipe_name: ext_pipe.clone(),
        plugin_id: "t2-ext".to_string(),
        session_token: valid_token.to_wire_token(),
        max_frame_bytes: cfg.budgets.max_frame_bytes,
        max_inflight: cfg.budgets.max_inflight,
        expected_host_pid: Some(std::process::id()),
    };
    let sidecar_task = tokio::spawn(async move {
        loop {
            match SidecarRuntime::run(bootstrap.clone(), Arc::new(MinimalOkHandler)).await {
                Ok(()) => break,
                Err(_) => tokio::time::sleep(Duration::from_millis(30)).await,
            }
        }
    });

    client
        .wait_ready(Duration::from_secs(3))
        .await
        .expect("valid token handshake should succeed");
    assert!(valid_token.is_consumed());

    // 4) 成功握手后重放同一已消费令牌：令牌消费 API 返 TokenReplayed，且真实 Named Pipe 重放 Hello 被立即拒连。
    assert!(matches!(
        valid_token.consume_for_handshake(&valid_token.to_wire_token(), "t2-ext"),
        Err(IpcError::TokenReplayed)
    ));
    let replay_pipe = generate_pipe_name("t2-ext").unwrap();
    let replay_client = IpcPluginClient::start_external(
        cfg.clone(),
        ExternalSidecarEndpoint::new(replay_pipe.clone(), valid_token.clone()),
    )
    .expect("start external endpoint for replay probe");
    let replay_stream = loop {
        match connect_pipe(&replay_pipe) {
            Ok(s) => break s,
            Err(_) => tokio::time::sleep(Duration::from_millis(15)).await,
        }
    };
    let (mut rep_r, mut rep_w) = tokio::io::split(replay_stream);
    let replay_hello = Frame::Hello(Hello {
        protocol_version: PROTOCOL_VERSION,
        plugin_id: "t2-ext".to_string(),
        session_token: valid_token.to_wire_token(),
        max_frame_bytes: 65536,
        max_inflight: 4,
    });
    write_frame(&mut rep_w, &replay_hello, &limits)
        .await
        .unwrap();
    let replay_reply =
        tokio::time::timeout(Duration::from_secs(2), read_frame(&mut rep_r, &limits))
            .await
            .expect("host must promptly close replayed token handshake");
    assert!(
        replay_reply.is_err(),
        "replayed session token must not receive HelloAck, got: {replay_reply:?}"
    );
    assert!(!replay_client.stats().ready);
    drop(rep_r);
    drop(rep_w);
    replay_client.shutdown().await;

    let resp = client
        .invoke(InvokeInput::new("GET", "/ping"))
        .await
        .expect("invoke after valid handshake");
    assert_eq!(resp.status, 200);

    client.shutdown().await;
    let _ = tokio::time::timeout(Duration::from_secs(2), sidecar_task).await;
}

/// T3：取消传播、截止时间超时 504 与并发/排队许可 100% 归零验证。
#[tokio::test]
async fn t3_cancel_propagation_deadline_and_zero_permit_leak() {
    let workdir = TempWorkDir::new("t3-cancel");
    let mut config = make_echo_plugin_config("t3-cancel", workdir.path());
    config.budgets.max_inflight = 2;
    config.budgets.max_queue = 2;
    config.budgets.default_request_timeout = Duration::from_secs(5);

    let client = Arc::new(IpcPluginClient::start(config).expect("start t3 sidecar"));
    client
        .wait_ready(Duration::from_secs(5))
        .await
        .expect("t3 sidecar ready");

    // 1) 调用方提前 Drop Future -> 立即发 Cancel { ClientDisconnected } 至侧车并归还许可。
    let drop_marker = workdir.path().join("drop.cancel");
    let client_for_drop = Arc::clone(&client);
    let inflight_task = tokio::spawn(async move {
        client_for_drop
            .invoke(
                InvokeInput::new("GET", "/slow")
                    .with_query("ms=5000&cancel_file=drop.cancel")
                    .with_timeout(Duration::from_secs(5)),
            )
            .await
    });

    assert!(
        wait_until(Duration::from_secs(2), || client.stats().inflight == 1).await,
        "slow request must enter inflight"
    );
    tokio::time::sleep(Duration::from_millis(60)).await;
    inflight_task.abort();
    let _ = inflight_task.await;

    let drop_reason = wait_for_marker_file(&drop_marker, Duration::from_secs(2))
        .await
        .expect("sidecar must observe Cancel frame on client drop");
    assert_eq!(drop_reason, "ClientDisconnected");
    assert_eq!(client.stats().inflight, 0);
    assert_eq!(client.stats().queued, 0);
    assert!(client.stats().total_cancellations >= 1);

    // 2) 通过真实 TCP 网关触发 deadline 超时 -> 快速返 504，侧车提前中止，许可 100% 归零。
    let timeout_marker = workdir.path().join("timeout.cancel");
    let app = KastronApp::builder()
        .route(
            RouteSpec::get("plugin.slow", "/slow", AccessPolicy::public()),
            ipc_proxy_handler(
                Arc::clone(&client),
                IpcRouteConfig::new().with_timeout(Duration::from_millis(180)),
            ),
        )
        .build()
        .expect("build t3 app");
    let server = RunningTcpServer::spawn(app).await;

    let started = Instant::now();
    let resp = send_http(
        server.addr,
        "GET",
        "/slow?ms=5000&cancel_file=timeout.cancel",
        &[],
        b"",
    )
    .await;
    assert_eq!(resp.status, 504);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "deadline timeout must fail promptly rather than waiting full 5s"
    );

    let timeout_reason = wait_for_marker_file(&timeout_marker, Duration::from_secs(2))
        .await
        .expect("sidecar must abort request promptly on deadline exceeded");
    assert!(
        timeout_reason == "DeadlineExceeded" || timeout_reason == "SidecarDeadlineDropped",
        "unexpected timeout termination marker: {timeout_reason}"
    );
    assert_eq!(client.stats().inflight, 0);
    assert_eq!(client.stats().queued, 0);
    assert!(client.stats().total_timeouts >= 1);
    assert!(client.stats().total_cancellations >= 2);

    server.shutdown().await;
    client.shutdown().await;
}

/// T4：侧车卡死 + 真实孙子进程树连坐回收 + 精确心跳超时错误断言 + 自动恢复。
#[tokio::test]
async fn t4_hung_sidecar_kills_grandchild_tree_releases_permits_and_recovers() {
    let workdir = TempWorkDir::new("t4-hang-tree");
    let mut config = make_echo_plugin_config("t4-hang", workdir.path());
    config.budgets.default_request_timeout = Duration::from_secs(10);
    config.supervisor.heartbeat_interval = Duration::from_millis(120);
    config.supervisor.heartbeat_timeout = Duration::from_millis(420);
    config.supervisor.restart_backoff_initial = Duration::from_millis(100);
    config.supervisor.restart_backoff_max = Duration::from_millis(400);

    let client = Arc::new(IpcPluginClient::start(config).expect("start t4 sidecar"));
    client
        .wait_ready(Duration::from_secs(5))
        .await
        .expect("t4 sidecar ready");

    let initial_pid = client
        .stats()
        .active_pid
        .expect("active sidecar pid must be recorded");
    assert!(is_process_alive(initial_pid));

    let pid_file = workdir.path().join("grandchild.pid");
    let hang_client = Arc::clone(&client);
    let hang_task = tokio::spawn(async move {
        hang_client
            .invoke(
                InvokeInput::new("POST", "/spawn-grandchild-and-hang")
                    .with_query("pid_file=grandchild.pid&sleep_secs=60")
                    .with_timeout(Duration::from_secs(10)),
            )
            .await
    });

    let grandchild_pid: u32 = wait_for_marker_file(&pid_file, Duration::from_secs(4))
        .await
        .expect("sidecar must write grandchild pid marker before hanging")
        .parse()
        .expect("numeric grandchild pid");
    assert_ne!(grandchild_pid, initial_pid);
    assert!(is_process_alive(grandchild_pid));

    // 等待看门狗心跳超时主动强杀，精确断言错误来源于 heartbeat timeout。
    let hang_err = tokio::time::timeout(Duration::from_secs(5), hang_task)
        .await
        .expect("watchdog must abort hung request well before 10s deadline")
        .expect("join hang task")
        .expect_err("hung request must fail after heartbeat timeout");
    assert!(
        matches!(&hang_err, IpcError::SidecarUnavailable(msg) if msg.contains("heartbeat")),
        "expected heartbeat timeout error, got: {hang_err:?}"
    );
    assert_eq!(client.stats().inflight, 0);
    assert_eq!(client.stats().queued, 0);

    // 100% OS 级实证：父侧车与孙子进程双双被 TerminateJobObject 连坐清零。
    assert!(
        wait_until(Duration::from_secs(2), || {
            !is_process_alive(initial_pid) && !is_process_alive(grandchild_pid)
        })
        .await,
        "both sidecar ({initial_pid}) and grandchild ({grandchild_pid}) must be dead after TerminateJobObject"
    );

    // 自动重启恢复后新请求再次成功。
    assert!(
        wait_until(Duration::from_secs(5), || {
            let s = client.stats();
            s.ready && s.active_pid.is_some_and(|pid| pid != initial_pid)
        })
        .await,
        "supervisor must automatically recover a fresh sidecar instance"
    );

    let recovered = client
        .invoke(InvokeInput::new("GET", "/echo"))
        .await
        .expect("invoke after auto recovery");
    assert_eq!(recovered.status, 200);
    let recovered_json: serde_json::Value = serde_json::from_slice(&recovered.body).unwrap();
    let new_pid = recovered_json["pid"].as_u64().unwrap() as u32;
    assert_ne!(new_pid, initial_pid);
    assert!(client.stats().total_restarts >= 1);

    client.shutdown().await;
    assert!(wait_until(Duration::from_secs(2), || !is_process_alive(new_pid)).await);
}
