use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;

use super::*;
use crate::config::{PluginBinarySpec, ProtocolBudgets, ResourcePolicy, SupervisorConfig};
use crate::platform::{connect_pipe, current_process_user_sid, generate_pipe_name};
use crate::protocol::{
    CodecLimits, Frame, Hello, PROTOCOL_VERSION, SidecarBootstrap, read_frame, write_frame,
};
use crate::sidecar::{RequestContext, SidecarHandler, SidecarRuntime};

struct EchoHandler;

impl SidecarHandler for EchoHandler {
    fn handle(
        &self,
        _ctx: RequestContext,
        req: InvokeRequest,
    ) -> Pin<Box<dyn Future<Output = InvokeResponse> + Send + '_>> {
        Box::pin(async move {
            let mut resp = InvokeResponse::plain(req.request_id, 200, req.body);
            resp.headers.extend(req.headers);
            resp
        })
    }
}

#[tokio::test]
async fn external_mode_roundtrips_filters_headers_and_releases_permits() {
    let sid = current_process_user_sid().expect("current user sid");
    let pipe_name = generate_pipe_name("ext-unit").expect("pipe name");
    let token = ScopedSessionToken::issue_for_handshake("ext-unit", Duration::from_secs(30))
        .expect("issue token");

    let mut config = PluginConfig {
        plugin_id: "ext-unit".to_string(),
        binary: PluginBinarySpec::new(r"C:\Windows\System32\cmd.exe"),
        privilege: PrivilegeMode::ExternalLowPrivilegeSid { allowed_sid: sid },
        resources: ResourcePolicy::new(std::env::temp_dir()),
        budgets: ProtocolBudgets {
            max_inflight: 2,
            max_queue: 2,
            default_request_timeout: Duration::from_secs(5),
            ..ProtocolBudgets::default()
        },
        supervisor: SupervisorConfig {
            heartbeat_interval: Duration::from_millis(100),
            heartbeat_timeout: Duration::from_millis(500),
            shutdown_grace: Duration::from_millis(500),
            ..SupervisorConfig::default()
        },
    };
    config
        .budgets
        .allowed_request_headers
        .push("x-trace-id".to_string());

    let bootstrap = SidecarBootstrap {
        pipe_name: pipe_name.clone(),
        plugin_id: "ext-unit".to_string(),
        session_token: token.to_wire_token(),
        max_frame_bytes: config.budgets.max_frame_bytes,
        max_inflight: config.budgets.max_inflight,
        expected_host_pid: Some(std::process::id()),
    };

    let client =
        IpcPluginClient::start_external(config, ExternalSidecarEndpoint::new(pipe_name, token))
            .expect("start external client");

    let sidecar_task =
        tokio::spawn(async move { SidecarRuntime::run(bootstrap, Arc::new(EchoHandler)).await });

    client
        .wait_ready(Duration::from_secs(3))
        .await
        .expect("wait ready");

    let resp = client
        .invoke(
            InvokeInput::new("POST", "/echo")
                .with_header("Authorization", "Bearer secret-should-drop")
                .with_header("X-Kastron-Internal", "should-drop")
                .with_header("X-Trace-Id", "trace-7")
                .with_body("hello-ipc"),
        )
        .await
        .expect("invoke echo");

    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, Bytes::from_static(b"hello-ipc"));
    assert!(
        resp.headers
            .iter()
            .any(|(k, v)| k == "x-trace-id" && v == "trace-7")
    );
    assert!(
        !resp
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("authorization"))
    );
    assert!(
        !resp
            .headers
            .iter()
            .any(|(k, _)| k.to_ascii_lowercase().starts_with("x-kastron-"))
    );

    let stats = client.stats();
    assert_eq!(stats.inflight, 0);
    assert_eq!(stats.queued, 0);
    assert!(stats.ready);
    assert_eq!(stats.active_pid, Some(std::process::id()));

    // 并发多次 shutdown 共享同一终态且干净退出。
    let c1 = client.clone();
    let c2 = client.clone();
    tokio::join!(c1.shutdown(), c2.shutdown());
    let _ = sidecar_task.await;
    assert!(!client.stats().ready);
}

struct SlowCancelHandler {
    cancel_seen: Arc<AtomicBool>,
    release: Arc<tokio::sync::Notify>,
}

impl SidecarHandler for SlowCancelHandler {
    fn handle(
        &self,
        mut ctx: RequestContext,
        req: InvokeRequest,
    ) -> Pin<Box<dyn Future<Output = InvokeResponse> + Send + '_>> {
        let cancel_seen = Arc::clone(&self.cancel_seen);
        let release = Arc::clone(&self.release);
        Box::pin(async move {
            tokio::select! {
                _ = ctx.cancelled() => {
                    cancel_seen.store(true, Ordering::Release);
                    InvokeResponse::plain(req.request_id, 499, "cancelled")
                }
                () = release.notified() => {
                    InvokeResponse::plain(req.request_id, 200, "done")
                }
            }
        })
    }
}

#[tokio::test]
async fn overload_rejects_excess_and_drop_propagates_cancel_with_zero_leaked_permits() {
    let sid = current_process_user_sid().expect("sid");
    let pipe_name = generate_pipe_name("cancel-ovl").expect("pipe");
    let token = ScopedSessionToken::issue_for_handshake("cancel-ovl", Duration::from_secs(30))
        .expect("token");
    let config = PluginConfig {
        plugin_id: "cancel-ovl".to_string(),
        binary: PluginBinarySpec::new(r"C:\Windows\System32\cmd.exe"),
        privilege: PrivilegeMode::ExternalLowPrivilegeSid { allowed_sid: sid },
        resources: ResourcePolicy::new(std::env::temp_dir()),
        budgets: ProtocolBudgets {
            max_inflight: 1,
            max_queue: 1,
            default_request_timeout: Duration::from_secs(5),
            ..ProtocolBudgets::default()
        },
        supervisor: SupervisorConfig {
            heartbeat_interval: Duration::from_millis(100),
            heartbeat_timeout: Duration::from_millis(500),
            shutdown_grace: Duration::from_millis(500),
            ..SupervisorConfig::default()
        },
    };
    let bootstrap = SidecarBootstrap {
        pipe_name: pipe_name.clone(),
        plugin_id: "cancel-ovl".to_string(),
        session_token: token.to_wire_token(),
        max_frame_bytes: config.budgets.max_frame_bytes,
        max_inflight: config.budgets.max_inflight,
        expected_host_pid: Some(std::process::id()),
    };
    let cancel_seen = Arc::new(AtomicBool::new(false));
    let release = Arc::new(tokio::sync::Notify::new());
    let handler = Arc::new(SlowCancelHandler {
        cancel_seen: Arc::clone(&cancel_seen),
        release: Arc::clone(&release),
    });

    let client =
        IpcPluginClient::start_external(config, ExternalSidecarEndpoint::new(pipe_name, token))
            .expect("start external");
    let sidecar_task = tokio::spawn(async move { SidecarRuntime::run(bootstrap, handler).await });
    client
        .wait_ready(Duration::from_secs(3))
        .await
        .expect("ready");

    // 1) 占满 1 inflight + 1 queue，第 3 个请求必须立即返回 Overloaded。
    let c1 = client.clone();
    let req1 = tokio::spawn(async move { c1.invoke(InvokeInput::new("GET", "/slow")).await });
    tokio::time::sleep(Duration::from_millis(40)).await;

    let c2 = client.clone();
    let req2 = tokio::spawn(async move { c2.invoke(InvokeInput::new("GET", "/slow")).await });
    tokio::time::sleep(Duration::from_millis(40)).await;

    let err3 = client
        .invoke(InvokeInput::new("GET", "/slow"))
        .await
        .expect_err("3rd request must be rejected as overloaded");
    assert!(matches!(err3, IpcError::Overloaded { .. }));

    // 2) 中止 req1 与 req2（模拟调用方 drop Future），侧车应收到 Cancel 且全部许可归零。
    req1.abort();
    req2.abort();
    let _ = req1.await;
    let _ = req2.await;

    for _ in 0..40 {
        if cancel_seen.load(Ordering::Acquire)
            && client.stats().inflight == 0
            && client.stats().queued == 0
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(cancel_seen.load(Ordering::Acquire));
    let stats = client.stats();
    assert_eq!(stats.inflight, 0);
    assert_eq!(stats.queued, 0);
    assert!(stats.total_cancellations >= 1);

    client.shutdown().await;
    let _ = sidecar_task.await;
}

#[tokio::test]
async fn heartbeat_timeout_fails_inflight_without_retry_and_clears_permits() {
    let sid = current_process_user_sid().expect("sid");
    let pipe_name = generate_pipe_name("hb-hang").expect("pipe");
    let token =
        ScopedSessionToken::issue_for_handshake("hb-hang", Duration::from_secs(30)).expect("token");
    let wire_token = token.to_wire_token();
    let config = PluginConfig {
        plugin_id: "hb-hang".to_string(),
        binary: PluginBinarySpec::new(r"C:\Windows\System32\cmd.exe"),
        privilege: PrivilegeMode::ExternalLowPrivilegeSid { allowed_sid: sid },
        resources: ResourcePolicy::new(std::env::temp_dir()),
        budgets: ProtocolBudgets {
            max_inflight: 2,
            max_queue: 2,
            default_request_timeout: Duration::from_secs(5),
            ..ProtocolBudgets::default()
        },
        supervisor: SupervisorConfig {
            heartbeat_interval: Duration::from_millis(50),
            heartbeat_timeout: Duration::from_millis(120),
            restart_backoff_initial: Duration::from_millis(50),
            restart_backoff_max: Duration::from_millis(200),
            circuit_failure_threshold: 5,
            shutdown_grace: Duration::from_millis(200),
            ..SupervisorConfig::default()
        },
    };

    let client = IpcPluginClient::start_external(
        config,
        ExternalSidecarEndpoint::new(pipe_name.clone(), token),
    )
    .expect("start external");

    // 模拟握手成功后彻底卡死的侧车（永不回复 Pong 与 InvokeResponse）。
    let frozen_peer = tokio::spawn(async move {
        let mut pipe = connect_pipe(&pipe_name).expect("connect pipe");
        let limits = CodecLimits::default();
        write_frame(
            &mut pipe,
            &Frame::Hello(Hello {
                protocol_version: PROTOCOL_VERSION,
                plugin_id: "hb-hang".to_string(),
                session_token: wire_token,
                max_frame_bytes: limits.max_frame_bytes as u32,
                max_inflight: 2,
            }),
            &limits,
        )
        .await
        .expect("write hello");
        let ack = read_frame(&mut pipe, &limits).await.expect("read ack");
        assert!(matches!(ack, Frame::HelloAck(_)));
        // 保持连接句柄打开但完全停止读取与回复，模拟死锁挂起。
        tokio::time::sleep(Duration::from_secs(2)).await;
        drop(pipe);
    });

    client
        .wait_ready(Duration::from_secs(2))
        .await
        .expect("ready");

    let err = client
        .invoke(InvokeInput::new("POST", "/non-idempotent"))
        .await
        .expect_err("hung sidecar must fail inflight request on heartbeat timeout");
    assert!(matches!(err, IpcError::SidecarUnavailable(_)));
    let stats = client.stats();
    assert_eq!(stats.inflight, 0);
    assert_eq!(stats.queued, 0);
    assert!(!stats.ready);

    client.shutdown().await;
    frozen_peer.abort();
}

#[tokio::test]
async fn oversized_outbound_frame_returns_413_without_tearing_down_connection() {
    let sid = current_process_user_sid().expect("sid");
    let pipe_name = generate_pipe_name("precheck-413").expect("pipe");
    let token = ScopedSessionToken::issue_for_handshake("precheck-413", Duration::from_secs(30))
        .expect("token");
    let config = PluginConfig {
        plugin_id: "precheck-413".to_string(),
        binary: PluginBinarySpec::new(r"C:\Windows\System32\cmd.exe"),
        privilege: PrivilegeMode::ExternalLowPrivilegeSid { allowed_sid: sid },
        resources: ResourcePolicy::new(std::env::temp_dir()),
        budgets: ProtocolBudgets {
            // 令 max_frame_bytes == max_body_bytes = 2048，满 2048B Body 叠加帧元数据后必超帧上限。
            max_frame_bytes: 2048,
            max_body_bytes: 2048,
            max_header_bytes: 512,
            max_inflight: 2,
            max_queue: 2,
            default_request_timeout: Duration::from_secs(5),
            ..ProtocolBudgets::default()
        },
        supervisor: SupervisorConfig {
            heartbeat_interval: Duration::from_millis(100),
            heartbeat_timeout: Duration::from_millis(500),
            shutdown_grace: Duration::from_millis(500),
            ..SupervisorConfig::default()
        },
    };
    let bootstrap = SidecarBootstrap {
        pipe_name: pipe_name.clone(),
        plugin_id: "precheck-413".to_string(),
        session_token: token.to_wire_token(),
        max_frame_bytes: config.budgets.max_frame_bytes,
        max_inflight: config.budgets.max_inflight,
        expected_host_pid: Some(std::process::id()),
    };
    let client =
        IpcPluginClient::start_external(config, ExternalSidecarEndpoint::new(pipe_name, token))
            .expect("start external");
    let sidecar_task =
        tokio::spawn(async move { SidecarRuntime::run(bootstrap, Arc::new(EchoHandler)).await });
    client
        .wait_ready(Duration::from_secs(3))
        .await
        .expect("ready");

    // 1) 发送编码后超帧上限的单个请求：必须本地预检直返 FrameTooLarge（HTTP 413），不破坏连接。
    let err = client
        .invoke(InvokeInput::new("POST", "/big").with_body(vec![b'a'; 2040]))
        .await
        .expect_err("oversized encoded frame must fail with FrameTooLarge");
    assert!(matches!(err, IpcError::FrameTooLarge { .. }));
    assert_eq!(
        err.into_kastron_error().status(),
        http::StatusCode::PAYLOAD_TOO_LARGE
    );

    // 2) 同一连接上后续正常请求继续成功且零重启。
    let ok = client
        .invoke(InvokeInput::new("POST", "/echo").with_body("still-healthy"))
        .await
        .expect("connection must remain healthy after single-request 413");
    assert_eq!(ok.status, 200);
    assert_eq!(ok.body, Bytes::from_static(b"still-healthy"));
    assert_eq!(client.stats().total_restarts, 0);

    client.shutdown().await;
    let _ = sidecar_task.await;
}

#[tokio::test]
async fn handshake_consumes_token_and_enforces_invoke_operation_scope() {
    let sid = current_process_user_sid().expect("sid");
    let pipe_name = generate_pipe_name("scope-check").expect("pipe");
    // 故意仅授予 Handshake 权限，不授予 Invoke。
    let token = ScopedSessionToken::issue(
        "scope-check",
        [TokenOperation::Handshake, TokenOperation::Shutdown],
        Duration::from_secs(30),
    )
    .expect("issue token");
    let token_observer = token.clone();
    let config = PluginConfig {
        plugin_id: "scope-check".to_string(),
        binary: PluginBinarySpec::new(r"C:\Windows\System32\cmd.exe"),
        privilege: PrivilegeMode::ExternalLowPrivilegeSid { allowed_sid: sid },
        resources: ResourcePolicy::new(std::env::temp_dir()),
        budgets: ProtocolBudgets::default(),
        supervisor: SupervisorConfig {
            heartbeat_interval: Duration::from_millis(100),
            heartbeat_timeout: Duration::from_millis(500),
            shutdown_grace: Duration::from_millis(500),
            ..SupervisorConfig::default()
        },
    };
    let bootstrap = SidecarBootstrap {
        pipe_name: pipe_name.clone(),
        plugin_id: "scope-check".to_string(),
        session_token: token.to_wire_token(),
        max_frame_bytes: config.budgets.max_frame_bytes,
        max_inflight: config.budgets.max_inflight,
        expected_host_pid: Some(std::process::id()),
    };
    let client =
        IpcPluginClient::start_external(config, ExternalSidecarEndpoint::new(pipe_name, token))
            .expect("start external");
    let sidecar_task =
        tokio::spawn(async move { SidecarRuntime::run(bootstrap, Arc::new(EchoHandler)).await });
    client
        .wait_ready(Duration::from_secs(3))
        .await
        .expect("ready");

    // 握手成功后令牌已被原子消费（禁止重放）。
    assert!(token_observer.is_consumed());
    assert!(matches!(
        token_observer.consume_for_handshake(&token_observer.to_wire_token(), "scope-check"),
        Err(IpcError::TokenReplayed)
    ));

    // 会话缺少 Invoke 操作授权时必须返回 TokenScopeDenied。
    let err = client
        .invoke(InvokeInput::new("GET", "/echo"))
        .await
        .expect_err("invoke without Invoke scope must be denied");
    assert!(matches!(err, IpcError::TokenScopeDenied));

    client.shutdown().await;
    let _ = sidecar_task.await;
}
