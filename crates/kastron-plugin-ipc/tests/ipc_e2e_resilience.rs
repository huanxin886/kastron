#![forbid(unsafe_code)]

//! Kastron M3 熔断过载、热发布代际隔离、满帧预算与 OS 进程树确认集成测试（T5–T9）。

mod common;

use std::fs;
use std::sync::Arc;
use std::time::Duration;

use common::{
    RunningTcpServer, TempWorkDir, make_echo_plugin_config, send_http, wait_for_marker_file,
    wait_until,
};
use kastron::{AccessPolicy, KastronApp, RouteSpec};
use kastron_plugin_ipc::{
    BreakerState, CodecLimits, DEFAULT_MAX_BODY_BYTES, Frame, Hello, HelloAck, InvokeInput,
    InvokeRequest, IpcError, IpcPluginClient, IpcRouteConfig, LaunchSpec, PROTOCOL_VERSION,
    PeerAuthPolicy, PrivilegeMode, ScopedSessionToken, SecurePipeServer, SidecarBootstrap,
    SidecarLauncher, ipc_proxy_handler, is_process_alive, read_frame, write_frame,
};

#[cfg(feature = "reload")]
use common::RunningReloadableTcpServer;
#[cfg(feature = "reload")]
use kastron::{
    DrainOutcome, InMemoryAuditSink, ReloadConfig, SnapshotCandidate, SnapshotPublisher,
};
#[cfg(feature = "reload")]
use kastron_plugin_ipc::IpcPluginModule;

/// T5：启动快速崩溃 + 握手成功后立即崩溃 双路径均触发指数退避与熔断器 `503 + Retry-After`。
#[tokio::test]
async fn t5_crash_storm_fail_fast_and_post_handshake_triggers_circuit_breaker_503() {
    // 分支 A：启动期快速失败（KASTRON_SIDECAR_FAIL_FAST=1）触发熔断器 Open。
    let workdir_a = TempWorkDir::new("t5-fail-fast");
    let mut cfg_a = make_echo_plugin_config("t5-fail-fast", workdir_a.path());
    cfg_a.resources = cfg_a.resources.with_env("KASTRON_SIDECAR_FAIL_FAST", "1");
    cfg_a.budgets.handshake_timeout = Duration::from_secs(2);
    cfg_a.supervisor.restart_backoff_initial = Duration::from_millis(80);
    cfg_a.supervisor.restart_backoff_max = Duration::from_millis(400);
    cfg_a.supervisor.restart_backoff_multiplier = 2;
    cfg_a.supervisor.circuit_window = Duration::from_secs(10);
    cfg_a.supervisor.circuit_failure_threshold = 3;
    cfg_a.supervisor.circuit_cooldown = Duration::from_secs(3);

    let client_a = Arc::new(IpcPluginClient::start(cfg_a).expect("start t5a"));
    let app_a = KastronApp::builder()
        .route(
            RouteSpec::get("plugin.echo", "/echo", AccessPolicy::public()),
            ipc_proxy_handler(Arc::clone(&client_a), IpcRouteConfig::new()),
        )
        .build()
        .expect("build t5a app");
    let server_a = RunningTcpServer::spawn(app_a).await;

    assert!(
        wait_until(Duration::from_secs(8), || {
            matches!(client_a.stats().breaker_state, BreakerState::Open { .. })
        })
        .await,
        "fail-fast storm must open circuit breaker, stats={:?}",
        client_a.stats()
    );

    let resp_a = send_http(server_a.addr, "GET", "/echo", &[], b"").await;
    assert_eq!(resp_a.status, 503);
    let retry_a: u64 = resp_a
        .header("retry-after")
        .expect("503 circuit open must include Retry-After")
        .parse()
        .expect("numeric Retry-After");
    assert!(retry_a >= 1);
    assert_eq!(resp_a.json()["error"]["code"], "plugin_circuit_open");

    let restarts_at_open = client_a.stats().total_restarts;
    tokio::time::sleep(Duration::from_millis(450)).await;
    assert_eq!(
        client_a.stats().total_restarts,
        restarts_at_open,
        "no restart storm may occur while circuit breaker is open"
    );

    server_a.shutdown().await;
    client_a.shutdown().await;

    // 分支 B：握手成功后立即崩溃（绝不能靠握手成功清零窗口绕过熔断器）。
    let workdir_b = TempWorkDir::new("t5-post-handshake");
    let mut cfg_b = make_echo_plugin_config("t5-post-hs", workdir_b.path());
    cfg_b.supervisor.heartbeat_interval = Duration::from_millis(200);
    cfg_b.supervisor.heartbeat_timeout = Duration::from_millis(800);
    cfg_b.supervisor.restart_backoff_initial = Duration::from_millis(60);
    cfg_b.supervisor.restart_backoff_max = Duration::from_millis(300);
    cfg_b.supervisor.circuit_window = Duration::from_secs(15);
    cfg_b.supervisor.circuit_failure_threshold = 3;
    cfg_b.supervisor.circuit_cooldown = Duration::from_secs(3);

    let client_b = Arc::new(IpcPluginClient::start(cfg_b).expect("start t5b"));
    let mut seen_pids = Vec::new();
    for _ in 0..3 {
        client_b
            .wait_ready(Duration::from_secs(5))
            .await
            .expect("t5b sidecar must handshake cleanly before crashing");
        let pid = client_b.stats().active_pid.expect("active pid");
        seen_pids.push(pid);
        let crash_res = client_b
            .invoke(InvokeInput::new("POST", "/crash-now"))
            .await;
        assert!(crash_res.is_err());
    }
    assert_eq!(seen_pids.len(), 3);

    assert!(
        wait_until(Duration::from_secs(4), || {
            matches!(client_b.stats().breaker_state, BreakerState::Open { .. })
        })
        .await,
        "repeated post-handshake crashes must open circuit breaker, stats={:?}",
        client_b.stats()
    );
    assert!(matches!(
        client_b.invoke(InvokeInput::new("GET", "/echo")).await,
        Err(IpcError::CircuitOpen { .. })
    ));

    client_b.shutdown().await;
}

/// T6：有界并发与等待队列过载快速拒绝（返 `503 + Retry-After` 且在途结束后许可归零）。
#[tokio::test]
async fn t6_bounded_concurrency_and_queue_overload_returns_503_and_drains_cleanly() {
    let workdir = TempWorkDir::new("t6-overload");
    let mut config = make_echo_plugin_config("t6-overload", workdir.path());
    config.budgets.max_inflight = 1;
    config.budgets.max_queue = 1;
    config.budgets.default_request_timeout = Duration::from_secs(5);

    let client = Arc::new(IpcPluginClient::start(config).expect("start t6 sidecar"));
    client
        .wait_ready(Duration::from_secs(5))
        .await
        .expect("t6 sidecar ready");

    let app = KastronApp::builder()
        .route(
            RouteSpec::get("plugin.slow", "/slow", AccessPolicy::public()),
            ipc_proxy_handler(Arc::clone(&client), IpcRouteConfig::new()),
        )
        .route(
            RouteSpec::get("plugin.echo", "/echo", AccessPolicy::public()),
            ipc_proxy_handler(Arc::clone(&client), IpcRouteConfig::new()),
        )
        .build()
        .expect("build t6 app");
    let server = RunningTcpServer::spawn(app).await;
    let addr = server.addr;

    let req1 = tokio::spawn(async move { send_http(addr, "GET", "/slow?ms=450", &[], b"").await });
    let req2 = tokio::spawn(async move { send_http(addr, "GET", "/slow?ms=450", &[], b"").await });

    assert!(
        wait_until(Duration::from_secs(2), || {
            let s = client.stats();
            s.inflight == 1 && s.queued == 1
        })
        .await,
        "expected inflight=1 and queued=1, got {:?}",
        client.stats()
    );

    let overloaded = send_http(addr, "GET", "/echo", &[], b"").await;
    assert_eq!(overloaded.status, 503);
    let retry_after: u64 = overloaded
        .header("retry-after")
        .expect("503 overloaded must include Retry-After header")
        .parse()
        .expect("numeric Retry-After");
    assert!(retry_after >= 1);
    assert_eq!(overloaded.json()["error"]["code"], "plugin_overloaded");

    assert_eq!(req1.await.unwrap().status, 200);
    assert_eq!(req2.await.unwrap().status, 200);
    assert_eq!(client.stats().inflight, 0);
    assert_eq!(client.stats().queued, 0);

    let after_drain = send_http(addr, "GET", "/echo", &[], b"").await;
    assert_eq!(after_drain.status, 200);

    server.shutdown().await;
    client.shutdown().await;
}

/// T7：`KastronModule` 热发布在途排空、共享 `Arc<IpcPluginModule>` 跨代拒绝与停机清理验证。
#[cfg(feature = "reload")]
#[tokio::test]
async fn t7_reload_module_inflight_drain_generation_isolation_and_shutdown() {
    let workdir_v1 = TempWorkDir::new("t7-v1");
    let workdir_v2 = TempWorkDir::new("t7-v2");

    let cfg_v1 = make_echo_plugin_config("t7-echo-v1", workdir_v1.path());
    let cfg_v2 = make_echo_plugin_config("t7-echo-v2", workdir_v2.path());

    let module_v1 = IpcPluginModule::new(cfg_v1)
        .with_module_name("ipc-echo-v1")
        .with_route(
            RouteSpec::get("plugin.echo", "/plugin/echo", AccessPolicy::public()),
            IpcRouteConfig::new().with_path_override("/echo"),
        )
        .with_route(
            RouteSpec::get("plugin.slow", "/plugin/slow", AccessPolicy::public()),
            IpcRouteConfig::new().with_path_override("/slow"),
        );
    let module_v2 = Arc::new(
        IpcPluginModule::new(cfg_v2)
            .with_module_name("ipc-echo-v2")
            .with_route(
                RouteSpec::get("plugin.echo", "/plugin/echo", AccessPolicy::public()),
                IpcRouteConfig::new().with_path_override("/echo"),
            ),
    );

    let audit = Arc::new(InMemoryAuditSink::new());
    let reload_cfg = ReloadConfig::new()
        .with_drain_timeout(Duration::from_secs(3))
        .with_module_shutdown_timeout(Duration::from_secs(3));

    let publisher = Arc::new(
        SnapshotPublisher::bootstrap(
            SnapshotCandidate::new(KastronApp::builder())
                .with_module(module_v1)
                .with_reason("bootstrap ipc v1"),
            audit,
            reload_cfg,
        )
        .await
        .expect("bootstrap v1 ipc module"),
    );

    let server = RunningReloadableTcpServer::spawn(&publisher).await;
    let addr = server.addr;

    // 1) v1 流量正常命中并记录 PID。
    let r1 = send_http(addr, "GET", "/plugin/echo", &[], b"").await;
    assert_eq!(r1.status, 200);
    let v1_pid = r1.json()["pid"].as_u64().unwrap() as u32;
    assert!(is_process_alive(v1_pid));

    // 2) 在 v1 存在真实在途慢请求期间触发热发布 v2：在途请求完整返回 200，排空后旧 v1 侧车终止。
    let inflight_v1 =
        tokio::spawn(async move { send_http(addr, "GET", "/plugin/slow?ms=350", &[], b"").await });
    tokio::time::sleep(Duration::from_millis(80)).await;

    let publish_handle = publisher
        .publish(
            SnapshotCandidate::new(KastronApp::builder())
                .with_module_arc(Arc::clone(&module_v2) as Arc<dyn kastron::KastronModule>)
                .with_reason("hot publish ipc v2"),
        )
        .await
        .expect("publish v2 ipc module");

    assert_eq!(
        inflight_v1.await.unwrap().status,
        200,
        "v1 inflight request must drain cleanly during hot publish"
    );
    let drain_report = publish_handle.wait_drain().await;
    assert_eq!(drain_report.outcome, DrainOutcome::Clean);

    let r2 = send_http(addr, "GET", "/plugin/echo", &[], b"").await;
    assert_eq!(r2.status, 200);
    let v2_pid = r2.json()["pid"].as_u64().unwrap() as u32;
    assert_ne!(v2_pid, v1_pid);
    assert!(is_process_alive(v2_pid));
    assert!(
        wait_until(Duration::from_secs(2), || !is_process_alive(v1_pid)).await,
        "old v1 sidecar pid {v1_pid} must be terminated after hot reload drain"
    );

    // 3) 跨代共享复用同一 `Arc<IpcPluginModule>` 必须被 `on_init` 拒绝，且不破坏在线 v2 侧车。
    let reuse_err = publisher
        .publish(
            SnapshotCandidate::new(KastronApp::builder())
                .with_module_arc(Arc::clone(&module_v2) as Arc<dyn kastron::KastronModule>)
                .with_reason("attempt forbidden reuse of v2 module"),
        )
        .await;
    assert!(
        reuse_err.is_err(),
        "reusing the same Arc<IpcPluginModule> across snapshots must be rejected"
    );
    let still_v2 = send_http(addr, "GET", "/plugin/echo", &[], b"").await;
    assert_eq!(still_v2.status, 200);
    assert_eq!(still_v2.json()["pid"].as_u64().unwrap() as u32, v2_pid);

    // 4) 整机停机：v2 侧车进程树被彻底终止。
    server.shutdown().await;
    let shutdown_report = publisher.shutdown().await;
    assert_eq!(shutdown_report.outcome, DrainOutcome::Clean);
    assert!(wait_until(Duration::from_secs(2), || !is_process_alive(v2_pid)).await);
}

/// T8：满 1 MiB Body 默认配置合法往返（零重启）+ 超单帧上限单请求 413 不破坏活跃连接与并发正常请求。
#[tokio::test]
async fn t8_full_1mib_body_roundtrips_and_oversized_single_request_413_preserves_session() {
    // 1) 默认预算（max_body = 1 MiB, max_frame = 1 MiB + 64 KiB）满 1 MiB Body 往返零重启。
    let workdir_full = TempWorkDir::new("t8-1mib");
    let cfg_full = make_echo_plugin_config("t8-1mib", workdir_full.path());
    let client_full = Arc::new(IpcPluginClient::start(cfg_full).expect("start t8 1mib"));
    client_full
        .wait_ready(Duration::from_secs(5))
        .await
        .expect("t8 1mib ready");
    let pid_before = client_full.stats().active_pid.expect("active pid");

    let payload_1mib = vec![0x5Au8; DEFAULT_MAX_BODY_BYTES];
    let resp = client_full
        .invoke(
            InvokeInput::new("POST", "/echo")
                .with_query("raw=1")
                .with_body(payload_1mib.clone()),
        )
        .await
        .expect("full 1 MiB body must succeed without hitting max_frame_bytes");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body.len(), DEFAULT_MAX_BODY_BYTES);
    assert_eq!(resp.body.as_ref(), payload_1mib.as_slice());
    assert_eq!(client_full.stats().total_restarts, 0);
    assert_eq!(client_full.stats().active_pid, Some(pid_before));
    client_full.shutdown().await;

    // 2) 构造 `max_frame_bytes == max_body_bytes == 1024`，使 1020B Body + JSON 元数据编码超单帧上限：
    //    预编码检查必须直接对单请求返回 413（FrameTooLarge），绝不重启侧车或影响并发正常请求。
    let workdir_cap = TempWorkDir::new("t8-cap");
    let mut cfg_cap = make_echo_plugin_config("t8-cap", workdir_cap.path());
    cfg_cap.budgets.max_frame_bytes = 1024;
    cfg_cap.budgets.max_header_bytes = 512;
    cfg_cap.budgets.max_body_bytes = 1024;
    let client_cap = Arc::new(IpcPluginClient::start(cfg_cap).expect("start t8 cap"));
    client_cap
        .wait_ready(Duration::from_secs(5))
        .await
        .expect("t8 cap ready");
    let cap_pid = client_cap.stats().active_pid.expect("cap pid");

    let app = KastronApp::builder()
        .route(
            RouteSpec::post("plugin.echo", "/echo", AccessPolicy::public()),
            ipc_proxy_handler(Arc::clone(&client_cap), IpcRouteConfig::new()),
        )
        .route(
            RouteSpec::get("plugin.slow", "/slow", AccessPolicy::public()),
            ipc_proxy_handler(Arc::clone(&client_cap), IpcRouteConfig::new()),
        )
        .build()
        .expect("build t8 cap app");
    let server = RunningTcpServer::spawn(app).await;
    let addr = server.addr;

    // 并发一条在途慢请求，同时打入触发 FrameTooLarge 的单请求。
    let normal_req =
        tokio::spawn(async move { send_http(addr, "GET", "/slow?ms=250", &[], b"").await });
    assert!(wait_until(Duration::from_secs(2), || client_cap.stats().inflight == 1).await);

    let frame_oversized = send_http(addr, "POST", "/echo", &[], &vec![b'Q'; 1020]).await;
    assert_eq!(frame_oversized.status, 413);

    // 并发正常请求与后续请求均正常通过，侧车 PID 不变且零重启。
    assert_eq!(normal_req.await.unwrap().status, 200);
    let follow_up = send_http(addr, "POST", "/echo", &[], b"still-healthy").await;
    assert_eq!(follow_up.status, 200);
    assert_eq!(follow_up.json()["pid"].as_u64().unwrap() as u32, cap_pid);
    assert_eq!(client_cap.stats().total_restarts, 0);
    assert_eq!(client_cap.stats().inflight, 0);
    assert_eq!(client_cap.stats().queued, 0);

    server.shutdown().await;
    client_cap.shutdown().await;
}

/// T9：非幂等请求侧车崩溃后绝不自动重试（副作用严格 1 次）+ Job `ActiveProcesses == 0` 确认。
#[tokio::test]
async fn t9_non_idempotent_crash_never_auto_retries_and_job_active_processes_reaches_zero() {
    // 1) 非幂等 POST /crash-now 崩溃后恢复，副作用文件严格仅记录 1 次执行。
    let workdir = TempWorkDir::new("t9-no-retry");
    let mut config = make_echo_plugin_config("t9-no-retry", workdir.path());
    config.supervisor.restart_backoff_initial = Duration::from_millis(80);
    config.supervisor.restart_backoff_max = Duration::from_millis(300);

    let client = IpcPluginClient::start(config).expect("start t9 sidecar");
    client
        .wait_ready(Duration::from_secs(5))
        .await
        .expect("t9 sidecar ready");
    let pid1 = client.stats().active_pid.expect("initial pid");

    let side_effect_path = workdir.path().join("once.log");
    let res = client
        .invoke(
            InvokeInput::new("POST", "/crash-now")
                .with_query("side_effect_file=once.log")
                .with_idempotent(false),
        )
        .await;
    assert!(res.is_err(), "crashed non-idempotent request must fail");
    assert_eq!(client.stats().inflight, 0);
    assert_eq!(client.stats().queued, 0);

    // 等待自动重启新侧车恢复服务后，再次确认副作用文件仍严格只有 1 行（绝无自动重试）。
    assert!(
        wait_until(Duration::from_secs(5), || {
            let s = client.stats();
            s.ready && s.active_pid.is_some_and(|p| p != pid1)
        })
        .await
    );
    let ok = client
        .invoke(InvokeInput::new("GET", "/echo"))
        .await
        .expect("new sidecar ready");
    assert_eq!(ok.status, 200);

    let raw_log = fs::read_to_string(&side_effect_path).expect("read side_effect marker");
    let lines: Vec<&str> = raw_log.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(
        lines.len(),
        1,
        "non-idempotent request must execute at most once (never auto-retried): {lines:?}"
    );
    client.shutdown().await;

    // 2) 直接验证 `SidecarLauncher::launch_with_timeout` + 孙子进程 + `terminate_tree_async`
    //    实证 Job Object `ActiveProcesses == 0` 且孙子进程彻底退出。
    let job_dir = TempWorkDir::new("t9-job-zero");
    let mut pipe_server =
        SecurePipeServer::bind("t9-job", &PrivilegeMode::RestrictedCurrentUser).unwrap();
    let token = ScopedSessionToken::issue_for_handshake("t9-job", Duration::from_secs(30)).unwrap();
    let bootstrap = SidecarBootstrap {
        pipe_name: pipe_server.pipe_name().to_string(),
        plugin_id: "t9-job".to_string(),
        session_token: token.to_wire_token(),
        max_frame_bytes: 65536,
        max_inflight: 4,
        expected_host_pid: Some(std::process::id()),
    };
    let spec = LaunchSpec {
        binary: common::echo_sidecar_binary_spec(),
        privilege: PrivilegeMode::RestrictedCurrentUser,
        resources: kastron_plugin_ipc::ResourcePolicy::new(job_dir.path()),
        bootstrap,
    };

    let sidecar = SidecarLauncher::launch_with_timeout(spec, Duration::from_secs(5))
        .await
        .expect("launch sidecar with timeout");
    let sidecar_pid = sidecar.pid();
    let peer = pipe_server
        .accept_verified(&PeerAuthPolicy::ExactPid(sidecar_pid))
        .await
        .expect("accept sidecar");
    let (mut r, mut w) = peer.split();
    let limits = CodecLimits::default();

    let hello = read_frame(&mut r, &limits).await.expect("read hello");
    assert!(matches!(hello, Frame::Hello(Hello { .. })));
    write_frame(
        &mut w,
        &Frame::HelloAck(HelloAck {
            protocol_version: PROTOCOL_VERSION,
            max_frame_bytes: 65536,
            max_inflight: 4,
            heartbeat_interval_ms: 5000,
        }),
        &limits,
    )
    .await
    .unwrap();

    // 触发派生孙子进程并挂起
    write_frame(
        &mut w,
        &Frame::InvokeRequest(InvokeRequest {
            request_id: 1,
            method: "POST".into(),
            path: "/spawn-grandchild-and-hang".into(),
            query: Some("pid_file=job_gc.pid&sleep_secs=60".into()),
            headers: vec![],
            body: bytes::Bytes::new(),
            caller: None,
            deadline_ms: 10_000,
            idempotent: false,
        }),
        &limits,
    )
    .await
    .unwrap();

    let gc_pid: u32 =
        wait_for_marker_file(&job_dir.path().join("job_gc.pid"), Duration::from_secs(4))
            .await
            .expect("grandchild pid marker")
            .parse()
            .expect("numeric grandchild pid");
    assert!(is_process_alive(gc_pid));
    assert!(
        sidecar.active_processes().expect("query active processes") >= 2,
        "job object must track both sidecar and grandchild"
    );

    sidecar
        .terminate_tree_async(Duration::from_secs(3))
        .await
        .expect("terminate_tree_async must confirm ActiveProcesses == 0");
    assert_eq!(sidecar.active_processes().unwrap(), 0);
    assert!(!is_process_alive(sidecar_pid));
    assert!(!is_process_alive(gc_pid));
}
