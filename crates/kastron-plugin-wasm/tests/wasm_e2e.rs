//! Kastron M6 真实 TCP `KastronServer` 网关集成与可取消宿主 I/O 端到端验收测试（W1 / W3-TCP / W4 / W5-TCP）。

#![forbid(unsafe_code)]

mod common;

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::request::Parts;
use kastron::{
    AccessPolicy, AuthError, AuthFuture, AuthVerifier, KastronApp, RouteId, RouteSpec,
    VerifiedCaller,
};
use kastron_plugin_wasm::{
    AllocationStrategy, HostIoProvider, NoopHostIoProvider, PluginCapabilities, TenantTrustLevel,
    WasmResourceLimits, WasmRouteConfig, WasmRuntime, WasmRuntimeConfig, wasm_proxy_handler,
};
use tokio::net::TcpStream;

use common::{
    BlockingCancellableHostProvider, ChannelGatedKvProvider, RunningTcpServer,
    echo_inspect_component, host_http_call_component, host_kv_get_component,
    infinite_loop_component, memory_bomb_component, send_http, send_raw_http_bytes,
    static_status_component, test_public_dns, wait_until, write_all_tcp,
};

/// 模拟读取自定义凭据头 `X-Custom-Corp-Key` 的业务鉴权器（验证 High #4）。
struct CustomCorpHeaderVerifier;

impl AuthVerifier for CustomCorpHeaderVerifier {
    fn verify<'a>(&'a self, parts: &'a Parts, _route_id: &'a RouteId) -> AuthFuture<'a> {
        let token = parts
            .headers
            .get("x-custom-corp-key")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        Box::pin(async move {
            match token.as_deref() {
                Some("corp-key-super-secret") => {
                    Ok(VerifiedCaller::new("alice-corp", "corp-header"))
                }
                _ => Err(AuthError::unauthenticated(
                    "missing or invalid custom corp key",
                )),
            }
        })
    }
}

/// W1：真实 TCP `KastronServer` + 自定义头 `AuthGate` + `Connection: content-type` 剥离 + 隐式 `HEAD` 长度语义 + `204`/`205`/`304`/`600` + `413` + `501`。
#[tokio::test]
async fn w1_real_tcp_auth_gate_custom_header_connection_head_205_600_413_and_501() {
    let runtime = Arc::new(WasmRuntime::new(WasmRuntimeConfig::default()).expect("runtime"));
    let noop: Arc<dyn HostIoProvider> = Arc::new(NoopHostIoProvider);

    for (id, bytes) in [
        ("inspect", echo_inspect_component()),
        ("doc", static_status_component(200, "get-and-head-body")),
        ("empty-head", static_status_component(200, "")),
        ("status-204", static_status_component(204, "drop-204")),
        ("status-205", static_status_component(205, "drop-205")),
        ("status-304", static_status_component(304, "drop-304")),
        ("status-600", static_status_component(600, "invalid-600")),
    ] {
        runtime
            .compile_and_register(
                id,
                bytes,
                TenantTrustLevel::TrustedInProcess,
                PluginCapabilities::deny_all(),
                Arc::clone(&noop),
            )
            .await
            .expect("register w1 plugin");
    }

    let app = KastronApp::builder()
        .auth_verifier("corp", CustomCorpHeaderVerifier)
        .route(
            RouteSpec::post(
                "wasm.inspect",
                "/wasm/inspect",
                AccessPolicy::protected("corp"),
            ),
            wasm_proxy_handler(
                Arc::clone(&runtime),
                WasmRouteConfig::new("inspect")
                    .with_max_body_bytes(128)
                    .with_path_override("/rewritten/inspect")
                    .with_allowed_request_header("x-trace-id"),
            ),
        )
        .route(
            RouteSpec::get("wasm.doc", "/wasm/doc", AccessPolicy::public()),
            wasm_proxy_handler(Arc::clone(&runtime), WasmRouteConfig::new("doc")),
        )
        .route(
            RouteSpec::head(
                "wasm.empty_head",
                "/wasm/empty-head",
                AccessPolicy::public(),
            ),
            wasm_proxy_handler(Arc::clone(&runtime), WasmRouteConfig::new("empty-head")),
        )
        .route(
            RouteSpec::get("wasm.no_content", "/wasm/204", AccessPolicy::public()),
            wasm_proxy_handler(Arc::clone(&runtime), WasmRouteConfig::new("status-204")),
        )
        .route(
            RouteSpec::post("wasm.reset_content", "/wasm/205", AccessPolicy::public()),
            wasm_proxy_handler(Arc::clone(&runtime), WasmRouteConfig::new("status-205")),
        )
        .route(
            RouteSpec::get("wasm.not_modified", "/wasm/304", AccessPolicy::public()),
            wasm_proxy_handler(Arc::clone(&runtime), WasmRouteConfig::new("status-304")),
        )
        .route(
            RouteSpec::get("wasm.invalid_600", "/wasm/600", AccessPolicy::public()),
            wasm_proxy_handler(Arc::clone(&runtime), WasmRouteConfig::new("status-600")),
        )
        .build()
        .expect("build kastron app");

    let server = RunningTcpServer::spawn(app).await;
    let addr = server.addr;

    // 1. 未鉴权请求必须在方法内侧 `AuthGate` 401 短路，绝不触达 WASM。
    let unauth = send_http(addr, "POST", "/wasm/inspect", &[], b"hello").await;
    assert_eq!(unauth.status, 401);
    assert!(unauth.header("www-authenticate").is_some());
    assert_eq!(runtime.stats().total_invocations, 0);

    // 2. 自定义鉴权头 `X-Custom-Corp-Key` 通过 `AuthGate`，并由 `SafeAuto` 白名单彻底剥离；
    //    同时 `Connection: content-type` 经 Edge `ConnectionNominatedProtectedHeaders` 传递并在 WIT 边界剥离！
    let ok = send_http(
        addr,
        "POST",
        "/wasm/inspect",
        &[
            ("X-Custom-Corp-Key", "corp-key-super-secret"),
            ("Content-Type", "application/json"),
            ("Connection", "close, content-type, x-dyn-hop"),
            ("x-dyn-hop", "must-strip"),
            ("Authorization", "Bearer leak-me-not"),
            ("Cookie", "sid=secret-cookie"),
            ("X-Api-Key", "k_live_secret"),
            ("X-Kastron-Caller", "forged-caller"),
            ("X-Trace-Id", "trace-w1"),
        ],
        b"ping-w1",
    )
    .await;
    assert_eq!(ok.status, 200);
    let body_text = ok.body_text();
    assert!(
        body_text.contains("subject=alice-corp\n"),
        "got: {body_text}"
    );
    assert!(
        body_text.contains("scheme=corp-header\n"),
        "got: {body_text}"
    );
    assert!(
        body_text.contains("path=/rewritten/inspect\n"),
        "got: {body_text}"
    );
    assert!(body_text.contains("body=ping-w1\n"), "got: {body_text}");
    assert!(
        body_text.contains("hdr:x-trace-id=trace-w1\n"),
        "got: {body_text}"
    );
    for forbidden in [
        "x-custom-corp-key",
        "corp-key-super-secret",
        "hdr:content-type=",
        "authorization",
        "cookie",
        "x-api-key",
        "x-kastron-caller",
        "x-dyn-hop",
    ] {
        assert!(
            !body_text.to_ascii_lowercase().contains(forbidden),
            "forbidden token `{forbidden}` leaked into WASM: {body_text}"
        );
    }
    assert_eq!(ok.header("x-plugin-ok"), Some("yes"));
    assert_eq!(
        ok.headers_all("content-length"),
        vec![ok.body.len().to_string().as_str()]
    );
    assert!(ok.header("x-kastron-forged").is_none());
    assert!(ok.header("set-cookie").is_none());
    assert!(ok.header("x-hop-resp").is_none());
    assert!(ok.header("x-request-id").is_some());

    // 3. 同一路由 `GET` + 隐式 `HEAD` 真实线上头与唯一 `Content-Length` 断言（Medium #5）。
    let get_doc = send_http(addr, "GET", "/wasm/doc", &[], b"").await;
    assert_eq!(get_doc.status, 200);
    assert_eq!(get_doc.body.as_slice(), b"get-and-head-body");
    assert_eq!(get_doc.headers_all("content-length"), vec!["17"]);

    let head_doc = send_http(addr, "HEAD", "/wasm/doc", &[], b"").await;
    assert_eq!(head_doc.status, 200);
    assert!(head_doc.body.is_empty());
    assert_eq!(
        head_doc.headers_all("content-length"),
        vec!["17"],
        "implicit HEAD must preserve unique GET representation length"
    );

    // Guest 对 HEAD 返回空体时无法确定对应 GET 长度，必须省略 Content-Length（绝不伪造 0）。
    let head_empty = send_http(addr, "HEAD", "/wasm/empty-head", &[], b"").await;
    assert_eq!(head_empty.status, 200);
    assert!(head_empty.body.is_empty());
    assert!(
        head_empty.headers_all("content-length").is_empty(),
        "HEAD with unknown representation length must omit Content-Length; got {:?}",
        head_empty.headers
    );

    // 4. `204`/`304` 空体无 `Content-Length`、`205` 空体且 `Content-Length: 0`、`600` 拒返 `502`（Medium #7）。
    for (path, expected_status) in [("/wasm/204", 204u16), ("/wasm/304", 304)] {
        let resp = send_http(addr, "GET", path, &[], b"").await;
        assert_eq!(resp.status, expected_status);
        assert!(resp.body.is_empty());
        assert!(resp.headers_all("content-length").is_empty());
    }
    let resp_205 = send_http(addr, "POST", "/wasm/205", &[], b"").await;
    assert_eq!(resp_205.status, 205);
    assert!(resp_205.body.is_empty());
    assert_eq!(resp_205.headers_all("content-length"), vec!["0"]);

    let resp_600 = send_http(addr, "GET", "/wasm/600", &[], b"").await;
    assert_eq!(resp_600.status, 502);
    assert_eq!(resp_600.json()["error"]["code"], "wasm_plugin_failed");

    // 5. 超 Body 上限（定长与分块）返 `413` + 未声明头 chunked trailers 返 `501`，绝不触达 WASM。
    let before = runtime.stats().total_invocations;
    let oversized = send_http(
        addr,
        "POST",
        "/wasm/inspect",
        &[("X-Custom-Corp-Key", "corp-key-super-secret")],
        &vec![b'a'; 256],
    )
    .await;
    assert_eq!(oversized.status, 413);

    let chunk_payload = "x".repeat(200);
    let oversized_chunked = format!(
        "POST /wasm/inspect HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nX-Custom-Corp-Key: corp-key-super-secret\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
        chunk_payload.len(),
        chunk_payload
    );
    assert_eq!(
        send_raw_http_bytes(addr, oversized_chunked.as_bytes())
            .await
            .status,
        413
    );

    let undeclared_trailer = concat!(
        "POST /wasm/inspect HTTP/1.1\r\n",
        "Host: 127.0.0.1\r\n",
        "Connection: close\r\n",
        "X-Custom-Corp-Key: corp-key-super-secret\r\n",
        "Transfer-Encoding: chunked\r\n",
        "\r\n",
        "5\r\n",
        "hello\r\n",
        "0\r\n",
        "X-Undeclared-Trailer: deadbeef\r\n",
        "\r\n",
    );
    assert_eq!(
        send_raw_http_bytes(addr, undeclared_trailer.as_bytes())
            .await
            .status,
        501
    );
    assert_eq!(runtime.stats().total_invocations, before);

    server.shutdown().await;
    runtime.shutdown();
}

/// W3-TCP：真实 TCP 下死循环 Epoch 中断返脱敏 `504`、线性内存超限返脱敏 `502` 且健康路由持续可用。
#[tokio::test]
async fn w3_tcp_epoch_timeout_504_and_memory_bomb_502_sanitized() {
    let limits = WasmResourceLimits {
        max_memory_bytes: 256 * 1024,
        epoch_tick_interval: Duration::from_millis(5),
        default_invocation_timeout: Duration::from_millis(80),
        ..WasmResourceLimits::default()
    };
    let runtime = Arc::new(
        WasmRuntime::new(WasmRuntimeConfig {
            allocation_strategy: AllocationStrategy::OnDemand,
            limits,
            allow_response_set_cookie: false,
        })
        .expect("runtime"),
    );
    let noop: Arc<dyn HostIoProvider> = Arc::new(NoopHostIoProvider);
    for (id, bytes) in [
        ("spin", infinite_loop_component()),
        ("bomb", memory_bomb_component()),
        ("ok", static_status_component(200, "healthy")),
    ] {
        runtime
            .compile_and_register(
                id,
                bytes,
                TenantTrustLevel::TrustedInProcess,
                PluginCapabilities::deny_all(),
                Arc::clone(&noop),
            )
            .await
            .expect("register");
    }

    let app = KastronApp::builder()
        .route(
            RouteSpec::get("wasm.spin", "/wasm/spin", AccessPolicy::public()),
            wasm_proxy_handler(Arc::clone(&runtime), WasmRouteConfig::new("spin")),
        )
        .route(
            RouteSpec::get("wasm.bomb", "/wasm/bomb", AccessPolicy::public()),
            wasm_proxy_handler(Arc::clone(&runtime), WasmRouteConfig::new("bomb")),
        )
        .route(
            RouteSpec::get("wasm.ok", "/wasm/ok", AccessPolicy::public()),
            wasm_proxy_handler(Arc::clone(&runtime), WasmRouteConfig::new("ok")),
        )
        .build()
        .expect("build app");

    let server = RunningTcpServer::spawn(app).await;
    let addr = server.addr;

    let timeout_resp = send_http(addr, "GET", "/wasm/spin", &[], b"").await;
    assert_eq!(timeout_resp.status, 504);
    assert!(timeout_resp.header("x-request-id").is_some());
    assert_eq!(
        timeout_resp.json()["error"]["code"],
        "wasm_execution_timeout"
    );

    let bomb_resp = send_http(addr, "GET", "/wasm/bomb", &[], b"").await;
    assert_eq!(bomb_resp.status, 502);
    assert!(bomb_resp.header("x-request-id").is_some());
    assert_eq!(bomb_resp.json()["error"]["code"], "wasm_plugin_failed");

    let healthy = send_http(addr, "GET", "/wasm/ok", &[], b"").await;
    assert_eq!(healthy.status, 200);
    assert_eq!(healthy.body.as_slice(), b"healthy");
    assert_eq!(runtime.stats().active_invocations, 0);

    server.shutdown().await;
    runtime.shutdown();
}

/// W4：分别验证活跃请求断连、独立排队请求断连、断连后立即复用许可，以及单次 `host_io_call_timeout` 独立超时。
#[tokio::test]
async fn w4_active_and_queued_disconnect_permit_reuse_and_per_call_io_timeout() {
    let limits = WasmResourceLimits {
        max_concurrent_invocations: 1,
        max_wait_queue: 2,
        default_invocation_timeout: Duration::from_secs(10),
        host_io_call_timeout: Duration::from_secs(10),
        ..WasmResourceLimits::default()
    };
    let runtime = Arc::new(
        WasmRuntime::with_dns_resolver(
            WasmRuntimeConfig {
                allocation_strategy: AllocationStrategy::OnDemand,
                limits,
                allow_response_set_cookie: false,
            },
            test_public_dns(&["slow.example"]),
        )
        .expect("runtime"),
    );

    let blocking_provider = Arc::new(BlockingCancellableHostProvider::new());
    runtime
        .compile_and_register(
            "slow-http",
            host_http_call_component("https://slow.example/block", 1),
            TenantTrustLevel::TrustedInProcess,
            PluginCapabilities {
                allow_host_http: true,
                allowed_http_hosts: vec!["slow.example".to_string()],
                ..PluginCapabilities::deny_all()
            },
            Arc::clone(&blocking_provider) as Arc<dyn HostIoProvider>,
        )
        .await
        .expect("register slow-http");
    runtime
        .compile_and_register(
            "slow-kv",
            host_kv_get_component("cfg:block", 1),
            TenantTrustLevel::TrustedInProcess,
            PluginCapabilities {
                allowed_kv_prefixes: vec!["cfg:".to_string()],
                ..PluginCapabilities::deny_all()
            },
            Arc::clone(&blocking_provider) as Arc<dyn HostIoProvider>,
        )
        .await
        .expect("register slow-kv");
    runtime
        .compile_and_register(
            "fast",
            static_status_component(200, "reclaimed-ok"),
            TenantTrustLevel::TrustedInProcess,
            PluginCapabilities::deny_all(),
            Arc::new(NoopHostIoProvider),
        )
        .await
        .expect("register fast");

    let app = KastronApp::builder()
        .route(
            RouteSpec::get("wasm.slow_http", "/wasm/slow-http", AccessPolicy::public()),
            wasm_proxy_handler(Arc::clone(&runtime), WasmRouteConfig::new("slow-http")),
        )
        .route(
            RouteSpec::get("wasm.slow_kv", "/wasm/slow-kv", AccessPolicy::public()),
            wasm_proxy_handler(Arc::clone(&runtime), WasmRouteConfig::new("slow-kv")),
        )
        .route(
            RouteSpec::get("wasm.fast", "/wasm/fast", AccessPolicy::public()),
            wasm_proxy_handler(Arc::clone(&runtime), WasmRouteConfig::new("fast")),
        )
        .build()
        .expect("build app");

    let server = RunningTcpServer::spawn(app).await;
    let addr = server.addr;

    // 1. 活跃 `host-http-call` 客户端提前断连 -> 立即取消并归还许可，随后新请求立即可拿到许可返回 200。
    let tcp_http = TcpStream::connect(addr).await.expect("connect slow-http");
    write_all_tcp(
        &tcp_http,
        b"GET /wasm/slow-http HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .await
    .expect("write slow-http");
    assert!(
        wait_until(Duration::from_secs(2), || {
            blocking_provider.http_entered.load(Ordering::Acquire) == 1
                && runtime.stats().active_invocations == 1
        })
        .await
    );
    drop(tcp_http);
    assert!(
        wait_until(Duration::from_secs(2), || {
            blocking_provider.http_dropped.load(Ordering::Acquire)
                && runtime.stats().active_invocations == 0
        })
        .await
    );
    let reuse_after_http = send_http(addr, "GET", "/wasm/fast", &[], b"").await;
    assert_eq!(reuse_after_http.status, 200);
    assert_eq!(reuse_after_http.body.as_slice(), b"reclaimed-ok");

    // 2. 活跃 `host-kv-get` 保持连接，先单独断开排队连接 -> 仅 `queued_invocations` 归零而活跃保持 1；
    //    随后再断开活跃连接 -> `kv_dropped` 置位且活跃归零，新请求立即可取得许可。
    let tcp_kv_active = TcpStream::connect(addr).await.expect("connect slow-kv 1");
    write_all_tcp(
        &tcp_kv_active,
        b"GET /wasm/slow-kv HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .await
    .expect("write slow-kv 1");
    assert!(
        wait_until(Duration::from_secs(2), || {
            blocking_provider.kv_entered.load(Ordering::Acquire) == 1
                && runtime.stats().active_invocations == 1
        })
        .await
    );

    let tcp_kv_queued = TcpStream::connect(addr).await.expect("connect slow-kv 2");
    write_all_tcp(
        &tcp_kv_queued,
        b"GET /wasm/slow-kv HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .await
    .expect("write slow-kv 2");
    assert!(
        wait_until(Duration::from_secs(2), || {
            runtime.stats().queued_invocations == 1
        })
        .await
    );

    drop(tcp_kv_queued);
    assert!(
        wait_until(Duration::from_secs(2), || {
            runtime.stats().queued_invocations == 0 && runtime.stats().active_invocations == 1
        })
        .await,
        "dropping queued client must reclaim queue slot without disturbing active call"
    );
    assert!(!blocking_provider.kv_dropped.load(Ordering::Acquire));

    drop(tcp_kv_active);
    assert!(
        wait_until(Duration::from_secs(2), || {
            blocking_provider.kv_dropped.load(Ordering::Acquire)
                && runtime.stats().active_invocations == 0
        })
        .await
    );
    let reuse_after_kv = send_http(addr, "GET", "/wasm/fast", &[], b"").await;
    assert_eq!(reuse_after_kv.status, 200);
    assert_eq!(reuse_after_kv.body.as_slice(), b"reclaimed-ok");

    server.shutdown().await;
    runtime.shutdown();

    // 3. 单次 `host_io_call_timeout`（80ms）独立于整次 `default_invocation_timeout`（3s）生效。
    let short_io_rt = Arc::new(
        WasmRuntime::new(WasmRuntimeConfig {
            allocation_strategy: AllocationStrategy::OnDemand,
            limits: WasmResourceLimits {
                default_invocation_timeout: Duration::from_secs(3),
                host_io_call_timeout: Duration::from_millis(80),
                ..WasmResourceLimits::default()
            },
            allow_response_set_cookie: false,
        })
        .expect("short io runtime"),
    );
    let slow_provider = Arc::new(BlockingCancellableHostProvider::new());
    short_io_rt
        .compile_and_register(
            "io-timeout-kv",
            host_kv_get_component("cfg:slow", 1),
            TenantTrustLevel::TrustedInProcess,
            PluginCapabilities {
                allowed_kv_prefixes: vec!["cfg:".to_string()],
                ..PluginCapabilities::deny_all()
            },
            Arc::clone(&slow_provider) as Arc<dyn HostIoProvider>,
        )
        .await
        .expect("register io-timeout-kv");

    let io_app = KastronApp::builder()
        .route(
            RouteSpec::get("wasm.io_to", "/wasm/io-timeout", AccessPolicy::public()),
            wasm_proxy_handler(
                Arc::clone(&short_io_rt),
                WasmRouteConfig::new("io-timeout-kv"),
            ),
        )
        .build()
        .expect("build io app");
    let io_server = RunningTcpServer::spawn(io_app).await;
    let t0 = Instant::now();
    let io_resp = send_http(io_server.addr, "GET", "/wasm/io-timeout", &[], b"").await;
    assert_eq!(io_resp.status, 504);
    assert_eq!(io_resp.body.as_slice(), b"timeout");
    assert!(
        t0.elapsed() < Duration::from_secs(1),
        "per-call host_io_call_timeout must fire well before 3s invocation timeout"
    );
    assert!(slow_provider.kv_dropped.load(Ordering::Acquire));

    io_server.shutdown().await;
    short_io_rt.shutdown();
}

/// W5-TCP：真实 TCP 下确定性通道放行验证并发+队列满载立返 `503 + Retry-After + x-request-id`（零竞态）。
#[tokio::test]
async fn w5_tcp_bounded_overload_returns_503_with_retry_after_and_request_id() {
    let limits = WasmResourceLimits {
        max_concurrent_invocations: 1,
        max_wait_queue: 1,
        default_invocation_timeout: Duration::from_secs(5),
        host_io_call_timeout: Duration::from_secs(5),
        ..WasmResourceLimits::default()
    };
    let runtime = Arc::new(
        WasmRuntime::new(WasmRuntimeConfig {
            allocation_strategy: AllocationStrategy::OnDemand,
            limits,
            allow_response_set_cookie: false,
        })
        .expect("runtime"),
    );

    let (provider, mut rx) = ChannelGatedKvProvider::new();
    runtime
        .compile_and_register(
            "gated",
            host_kv_get_component("cfg:gate", 1),
            TenantTrustLevel::TrustedInProcess,
            PluginCapabilities {
                allowed_kv_prefixes: vec!["cfg:".to_string()],
                ..PluginCapabilities::deny_all()
            },
            provider,
        )
        .await
        .expect("register gated");

    let app = KastronApp::builder()
        .route(
            RouteSpec::get("wasm.gated", "/wasm/gated", AccessPolicy::public()),
            wasm_proxy_handler(Arc::clone(&runtime), WasmRouteConfig::new("gated")),
        )
        .build()
        .expect("build app");
    let server = RunningTcpServer::spawn(app).await;
    let addr = server.addr;

    let req1 = tokio::spawn(async move { send_http(addr, "GET", "/wasm/gated", &[], b"").await });
    let rel1 = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("req1 enter timeout")
        .expect("req1 channel");
    assert_eq!(runtime.stats().active_invocations, 1);

    let req2 = tokio::spawn(async move { send_http(addr, "GET", "/wasm/gated", &[], b"").await });
    assert!(
        wait_until(Duration::from_secs(2), || {
            runtime.stats().queued_invocations == 1
        })
        .await
    );

    let overloaded = send_http(addr, "GET", "/wasm/gated", &[], b"").await;
    assert_eq!(overloaded.status, 503);
    assert!(overloaded.header("x-request-id").is_some());
    let retry_after: u64 = overloaded
        .header("retry-after")
        .expect("503 must include Retry-After")
        .parse()
        .expect("numeric Retry-After");
    assert!(retry_after >= 1);
    assert_eq!(overloaded.json()["error"]["code"], "wasm_overloaded");

    rel1.send(Bytes::from_static(b"ok-1")).expect("release 1");
    assert_eq!(req1.await.expect("join 1").status, 200);

    let rel2 = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("req2 enter timeout")
        .expect("req2 channel");
    rel2.send(Bytes::from_static(b"ok-2")).expect("release 2");
    assert_eq!(req2.await.expect("join 2").status, 200);

    assert_eq!(runtime.stats().active_invocations, 0);
    assert_eq!(runtime.stats().queued_invocations, 0);

    server.shutdown().await;
    runtime.shutdown();
}
