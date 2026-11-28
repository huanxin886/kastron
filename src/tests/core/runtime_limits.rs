use std::collections::BTreeMap;
use std::time::Duration;

use axum::body::Body;
use bytes::Bytes;
use http::{HeaderValue, Method, StatusCode, header};
use http_body_util::BodyExt;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tower::ServiceExt;

use crate::tests::{
    ChunkedSimBody, StalledSecondFrameBody, dummy_ok, read_json_response, req_builder,
};
use crate::{
    AccessPolicy, ApiOk, AuthError, AuthFuture, AuthVerifier, ErrorRenderContext, ErrorRenderer,
    FallbackSpec, KastronApp, KastronError, KastronErrorMeta, KastronPath, KastronQuery,
    KastronResponseBody, KastronResult, KastronServer, RawRequest, RenderedError, RouteId,
    RouteSpec, ValidJson, VerifiedCaller,
};

#[tokio::test]
async fn unified_body_limits_clamp_overrides_wrap_native_extractors_and_preflight_413() {
    #[derive(Deserialize, Serialize)]
    struct EchoPayload {
        msg: String,
    }

    async fn json_handler(ValidJson(payload): ValidJson<EchoPayload>) -> ApiOk<EchoPayload> {
        ApiOk::new(payload)
    }

    async fn raw_bytes_widen(req: RawRequest) -> KastronResult<ApiOk<Value>> {
        let bytes = req.into_limited_bytes(10_000).await?;
        Ok(ApiOk::new(json!({ "len": bytes.len() })))
    }

    async fn raw_bytes_tighten(req: RawRequest) -> KastronResult<ApiOk<Value>> {
        let bytes = req.into_limited_bytes(16).await?;
        Ok(ApiOk::new(json!({ "len": bytes.len() })))
    }

    async fn raw_stream_proxy(req: RawRequest) -> KastronResult<http::Response<Body>> {
        let stream = req.into_limited_stream(32)?;
        Ok(http::Response::new(Body::new(stream)))
    }

    // 直接提取原生 `Bytes` 与 `axum::body::Body` 的 Handler，测试 H1 无法绕过硬上限
    async fn native_bytes_handler(bytes: Bytes) -> ApiOk<Value> {
        ApiOk::new(json!({ "native_len": bytes.len() }))
    }

    async fn native_body_swallow_handler(body: Body) -> ApiOk<Value> {
        let _ = body.collect().await;
        ApiOk::new(json!({ "swallowed": true }))
    }

    let app = KastronApp::builder()
        .max_body_bytes(64)
        .max_concurrency(2)
        .route(
            // 显式配置 1024 > 全局 64，必须被收敛到 min(64, 1024) = 64
            RouteSpec::post("json", "/json", AccessPolicy::public()).max_body_bytes(1024),
            json_handler,
        )
        .route(
            RouteSpec::post("widen", "/raw-widen", AccessPolicy::public()).max_body_bytes(512),
            raw_bytes_widen,
        )
        .route(
            RouteSpec::post("tight", "/raw-tight", AccessPolicy::public()).max_body_bytes(64),
            raw_bytes_tighten,
        )
        .route(
            RouteSpec::post("stream", "/raw-stream", AccessPolicy::public()),
            raw_stream_proxy,
        )
        .route(
            RouteSpec::post("native_bytes", "/native-bytes", AccessPolicy::public())
                .max_body_bytes(512),
            native_bytes_handler,
        )
        .route(
            RouteSpec::post("native_body", "/native-body", AccessPolicy::public()),
            native_body_swallow_handler,
        )
        .fallback(
            FallbackSpec::new("fb_clamped", AccessPolicy::public()).max_body_bytes(2048),
            native_bytes_handler,
        )
        .build()
        .unwrap();

    assert_eq!(app.routes()[0].effective_max_body_bytes, 64);

    // 1. ValidJson 未知长度 chunked 超全局 64B 上限 -> 413 且并发许可立即归还
    let chunked_json = ChunkedSimBody::from_slices(&[
        br#"{"msg":"01234567890123456789"#,
        br#"0123456789012345678901234567890123456789"}"#,
    ]);
    let req = req_builder()
        .method(Method::POST)
        .uri("/json")
        .header(header::CONTENT_TYPE, "application/json")
        .body(chunked_json)
        .unwrap();
    let (status, _, body) = read_json_response(app.clone().oneshot(req).await.unwrap()).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(body["error"]["code"], "payload_too_large");
    assert_eq!(app.available_permits(), 2);

    // 2. 原生 Bytes 提取器在 chunked 超全局上限时仍返回结构化 413 JSON（含 fallback 路径）
    for uri in ["/native-bytes", "/unmatched-fallback"] {
        let over_chunked = ChunkedSimBody::from_slices(&[&[b'a'; 40], &[b'b'; 40]]);
        let req = req_builder()
            .method(Method::POST)
            .uri(uri)
            .body(over_chunked)
            .unwrap();
        let (status, _, body) = read_json_response(app.clone().oneshot(req).await.unwrap()).await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(body["error"]["code"], "payload_too_large");
    }

    // 3. Handler 在提交前读取原生 Body 触发超限并吞掉错误返回 200 时，Edge 仍在提交前替换为 413
    let over_chunked = ChunkedSimBody::from_slices(&[&[b'a'; 40], &[b'b'; 40]]);
    let req = req_builder()
        .method(Method::POST)
        .uri("/native-body")
        .body(over_chunked)
        .unwrap();
    let (status, _, body) = read_json_response(app.clone().oneshot(req).await.unwrap()).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(body["error"]["code"], "payload_too_large");

    // 4. H5：`into_limited_stream(32)` 对定长 48B 请求（虽小于全局 64B 但大于流收紧值 32B）必须在提交前直接返回 413 而非 200
    let req = req_builder()
        .method(Method::POST)
        .uri("/raw-stream")
        .header(header::CONTENT_LENGTH, "48")
        .body(Body::from(vec![b's'; 48]))
        .unwrap();
    let (status, _, body) = read_json_response(app.clone().oneshot(req).await.unwrap()).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(body["error"]["code"], "payload_too_large");

    // 5. RawRequest 传入 10_000 仍受全局 64B 上限约束 -> 413
    let req = req_builder()
        .method(Method::POST)
        .uri("/raw-widen")
        .header(header::CONTENT_LENGTH, "80")
        .body(Body::from(vec![b'x'; 80]))
        .unwrap();
    let (status, _, _) = read_json_response(app.clone().oneshot(req).await.unwrap()).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);

    // 6. RawRequest 收紧至 16B -> 发 24B 返 413
    let req = req_builder()
        .method(Method::POST)
        .uri("/raw-tight")
        .body(Body::from(vec![b'x'; 24]))
        .unwrap();
    let (status, _, _) = read_json_response(app.clone().oneshot(req).await.unwrap()).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);

    // 7. 响应头已提交（200 OK）后未知长度 chunked 超限 -> 中止流、立即归还许可并计入 limit_exceeded
    let before_limits = app.limit_exceeded_requests();
    let over_stream =
        ChunkedSimBody::from_slices(&[b"0123456789abcdef", b"0123456789abcdef_overflow"]);
    let req = req_builder()
        .method(Method::POST)
        .uri("/raw-stream")
        .body(over_stream)
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(app.available_permits(), 1);
    let stream_collect = res.into_body().collect().await;
    assert!(stream_collect.is_err());
    assert_eq!(app.available_permits(), 2);
    assert_eq!(app.limit_exceeded_requests(), before_limits + 1);
}

#[tokio::test]
async fn body_idle_timeout_408_and_handler_deadline_504_work() {
    #[derive(Deserialize)]
    struct Input {
        #[allow(dead_code)]
        partial: u32,
    }

    async fn read_body(ValidJson(_v): ValidJson<Input>) -> ApiOk<Value> {
        ApiOk::new(json!({ "ok": true }))
    }

    async fn slow_handler() -> ApiOk<Value> {
        tokio::time::sleep(Duration::from_millis(200)).await;
        ApiOk::new(json!({ "ok": true }))
    }

    let app = KastronApp::builder()
        .body_read_timeout(Duration::from_millis(50))
        .handler_header_timeout(Duration::from_millis(60))
        .max_concurrency(1)
        .route(
            RouteSpec::post("read", "/read", AccessPolicy::public()),
            read_body,
        )
        .route(
            RouteSpec::get("slow", "/slow", AccessPolicy::public()),
            slow_handler,
        )
        .build()
        .unwrap();

    let stalled_req = req_builder()
        .method(Method::POST)
        .uri("/read")
        .header(header::CONTENT_TYPE, "application/json")
        .body(StalledSecondFrameBody { sent_first: false })
        .unwrap();
    let (status, _, body) =
        read_json_response(app.clone().oneshot(stalled_req).await.unwrap()).await;
    assert_eq!(status, StatusCode::REQUEST_TIMEOUT);
    assert_eq!(body["error"]["code"], "request_timeout");
    assert_eq!(app.available_permits(), 1);

    let slow_req = req_builder().uri("/slow").body(Body::empty()).unwrap();
    let (status, _, body) = read_json_response(app.clone().oneshot(slow_req).await.unwrap()).await;
    assert_eq!(status, StatusCode::GATEWAY_TIMEOUT);
    assert_eq!(body["error"]["code"], "gateway_timeout");
    assert_eq!(app.available_permits(), 1);
}

#[tokio::test]
async fn error_protocol_invariants_401_challenge_header_stripping_json_fail_500_and_valid_json_mime()
 {
    // 零成本租约 ZST 验证：`L = ()` 与零字节自定义租约完全同尺寸
    struct ZeroSizedLease;
    impl crate::ResponseLease for ZeroSizedLease {
        fn release(&mut self) {}
    }
    assert_eq!(
        std::mem::size_of::<KastronResponseBody<Body, ()>>(),
        std::mem::size_of::<KastronResponseBody<Body, ZeroSizedLease>>()
    );
    let _empty_leased = KastronResponseBody::with_lease(Body::empty(), ZeroSizedLease, None);

    // AuthError::unauthenticated 强制携带合法 WWW-Authenticate
    struct PlainUnauthVerifier;
    impl AuthVerifier for PlainUnauthVerifier {
        fn verify<'a>(
            &'a self,
            _parts: &'a http::request::Parts,
            _route_id: &'a RouteId,
        ) -> AuthFuture<'a> {
            Box::pin(async { Err(AuthError::unauthenticated("token missing")) })
        }
    }

    // 序列化会失败的自定义 ErrorRenderer（非字符串 key Map），验证状态码同步覆写为 500
    struct FailingSerializeRenderer;
    impl ErrorRenderer for FailingSerializeRenderer {
        fn render(&self, ctx: &ErrorRenderContext<'_>) -> RenderedError {
            if ctx.code() == "trigger_serde_fail" {
                let mut non_string_key_map = BTreeMap::new();
                non_string_key_map.insert((1, 2), "unserializable_in_json");
                return RenderedError::json(&non_string_key_map);
            }
            crate::ErrorRenderer::render(&crate::DefaultJsonErrorRenderer, ctx)
        }
    }

    async fn polluted_error_headers() -> axum::response::Response {
        let mut res = axum::response::Response::new(Body::from("stale"));
        *res.status_mut() = StatusCode::BAD_REQUEST;
        res.headers_mut().insert(
            header::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );
        res.headers_mut()
            .insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        res.headers_mut().insert(
            header::CONTENT_RANGE,
            HeaderValue::from_static("bytes 0-1/2"),
        );
        res.headers_mut()
            .insert(header::ETAG, HeaderValue::from_static("\"old\""));
        res.extensions_mut().insert(KastronErrorMeta {
            status: StatusCode::BAD_REQUEST,
            code: "polluted".into(),
            message: "bad".into(),
            details: None,
        });
        res
    }

    async fn trigger_serde_fail() -> KastronResult<ApiOk<Value>> {
        Err(KastronError::bad_request("client fault").with_code("trigger_serde_fail"))
    }

    #[derive(Deserialize)]
    struct SimpleJson {
        v: i32,
    }
    async fn echo_json(ValidJson(j): ValidJson<SimpleJson>) -> ApiOk<Value> {
        ApiOk::new(json!({ "v": j.v }))
    }

    let app = KastronApp::builder()
        .auth_verifier("plain", PlainUnauthVerifier)
        .with_error_renderer(FailingSerializeRenderer)
        .route(
            RouteSpec::get("prot", "/prot", AccessPolicy::protected("plain")),
            dummy_ok,
        )
        .route(
            RouteSpec::get("polluted", "/polluted", AccessPolicy::public()),
            polluted_error_headers,
        )
        .route(
            RouteSpec::get("sfail", "/serde-fail", AccessPolicy::public()),
            trigger_serde_fail,
        )
        .route(
            RouteSpec::post("mime", "/mime", AccessPolicy::public()),
            echo_json,
        )
        .build()
        .unwrap();

    let _ = VerifiedCaller::new("unused", "plain");

    // 1. AuthError::unauthenticated 返回 401 时必带 WWW-Authenticate: Bearer
    let req = req_builder().uri("/prot").body(Body::empty()).unwrap();
    let (status, headers, _) = read_json_response(app.clone().oneshot(req).await.unwrap()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(headers.get(header::WWW_AUTHENTICATE).unwrap(), "Bearer");

    // 2. 错误体替换时剥离旧 Transfer-Encoding / Content-Encoding / Content-Range / ETag
    let req = req_builder().uri("/polluted").body(Body::empty()).unwrap();
    let (status, headers, _) = read_json_response(app.clone().oneshot(req).await.unwrap()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(!headers.contains_key(header::TRANSFER_ENCODING));
    assert!(!headers.contains_key(header::CONTENT_ENCODING));
    assert!(!headers.contains_key(header::CONTENT_RANGE));
    assert!(!headers.contains_key(header::ETAG));
    assert!(headers.contains_key(header::CONTENT_LENGTH));

    // 3. RenderedError::json 序列化失败必须同步将原 400 状态码覆写为 500
    let req = req_builder()
        .uri("/serde-fail")
        .body(Body::empty())
        .unwrap();
    let (status, _, body) = read_json_response(app.clone().oneshot(req).await.unwrap()).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(body["error"]["code"], "internal_error");

    // 4. ValidJson 严格拒绝畸形媒体类型与重复 Content-Type
    for bad_ct in [
        "application/+json",
        "application/bad sub+json",
        "application/json;",
        "application/json; badparam",
        "application/json; charset = utf-8",
        "application/json; charset=\"unclosed",
        "application/json; charset=utf-16",
    ] {
        let req = req_builder()
            .method(Method::POST)
            .uri("/mime")
            .header(header::CONTENT_TYPE, bad_ct)
            .body(Body::from(r#"{"v":1}"#))
            .unwrap();
        let (status, _, _) = read_json_response(app.clone().oneshot(req).await.unwrap()).await;
        assert_eq!(
            status,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "expected 415 for Content-Type {bad_ct:?}"
        );
    }

    let dup_ct = req_builder()
        .method(Method::POST)
        .uri("/mime")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"v":1}"#))
        .unwrap();
    let (status, _, _) = read_json_response(app.clone().oneshot(dup_ct).await.unwrap()).await;
    assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);

    let ok_ct = req_builder()
        .method(Method::POST)
        .uri("/mime")
        .header(
            header::CONTENT_TYPE,
            "application/problem+json; charset=\"UTF-8\"",
        )
        .body(Body::from(r#"{"v":7}"#))
        .unwrap();
    let (status, _, body) = read_json_response(app.oneshot(ok_ct).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["v"], 7);
}

#[tokio::test]
async fn custom_error_renderer_intercepts_errors_and_sanitizes_panics() {
    struct CustomProblemRenderer;

    impl ErrorRenderer for CustomProblemRenderer {
        fn render(&self, ctx: &ErrorRenderContext<'_>) -> RenderedError {
            RenderedError::json(&json!({
                "custom_renderer": true,
                "status": ctx.status().as_u16(),
                "code": ctx.code(),
                "msg": ctx.message(),
                "trace": ctx.request_id().map(|r| r.as_str()),
            }))
        }
    }

    #[derive(Deserialize)]
    struct QueryParams {
        #[allow(dead_code)]
        page: u32,
    }

    async fn boom_handler() -> ApiOk<Value> {
        panic!("SUPER_SENSITIVE_DB_PASSWORD_999");
    }

    async fn rate_limited_handler() -> KastronResult<ApiOk<Value>> {
        Err(KastronError::too_many_requests("slow down")
            .with_retry_after(HeaderValue::from_static("30")))
    }

    async fn typed_extractors(
        KastronPath(_id): KastronPath<u64>,
        KastronQuery(_q): KastronQuery<QueryParams>,
    ) -> ApiOk<Value> {
        ApiOk::new(json!({ "ok": true }))
    }

    let app = KastronApp::builder()
        .with_error_renderer(CustomProblemRenderer)
        .route(
            RouteSpec::get("boom", "/boom", AccessPolicy::public()),
            boom_handler,
        )
        .route(
            RouteSpec::get("rl", "/limited", AccessPolicy::public()),
            rate_limited_handler,
        )
        .route(
            RouteSpec::get("ext", "/items/{id}", AccessPolicy::public()),
            typed_extractors,
        )
        .build()
        .unwrap();

    let req = req_builder().uri("/boom").body(Body::empty()).unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let raw_bytes = res.into_body().collect().await.unwrap().to_bytes();
    let raw_text = String::from_utf8(raw_bytes.to_vec()).unwrap();
    assert!(!raw_text.contains("SUPER_SENSITIVE_DB_PASSWORD_999"));
    let parsed: Value = serde_json::from_slice(&raw_bytes).unwrap();
    assert_eq!(parsed["custom_renderer"], true);
    assert_eq!(parsed["code"], "internal_error");

    let req = req_builder().uri("/limited").body(Body::empty()).unwrap();
    let (status, headers, body) = read_json_response(app.clone().oneshot(req).await.unwrap()).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(headers.get(header::RETRY_AFTER).unwrap(), "30");
    assert_eq!(body["custom_renderer"], true);

    let req = req_builder()
        .uri("/items/not-a-number?page=1")
        .body(Body::empty())
        .unwrap();
    let (status, _, body) = read_json_response(app.oneshot(req).await.unwrap()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["custom_renderer"], true);
}

#[tokio::test]
async fn panicking_error_renderer_falls_back_to_500_without_leaking_payload() {
    struct PanickingRenderer;

    impl ErrorRenderer for PanickingRenderer {
        fn render(&self, _ctx: &ErrorRenderContext<'_>) -> RenderedError {
            panic!("RENDERER_SECRET_CREDENTIAL_777");
        }
    }

    async fn bad_request_handler() -> KastronResult<ApiOk<Value>> {
        Err(KastronError::bad_request("invalid input"))
    }

    let app = KastronApp::builder()
        .with_error_renderer(PanickingRenderer)
        .route(
            RouteSpec::get("bad", "/bad", AccessPolicy::public()),
            bad_request_handler,
        )
        .build()
        .unwrap();

    for uri in ["/bad", "/does-not-exist"] {
        let req = req_builder().uri(uri).body(Body::empty()).unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let raw_bytes = res.into_body().collect().await.unwrap().to_bytes();
        let raw_text = String::from_utf8(raw_bytes.to_vec()).unwrap();
        assert!(!raw_text.contains("RENDERER_SECRET_CREDENTIAL_777"));
        let parsed: Value = serde_json::from_slice(&raw_bytes).unwrap();
        assert_eq!(parsed["error"]["code"], "internal_error");
        assert_eq!(parsed["error"]["message"], "internal server error");
    }
}

#[tokio::test]
async fn tcp_server_enforces_header_read_timeout_and_graceful_shutdown() {
    let app = KastronApp::builder()
        .header_read_timeout(Duration::from_millis(80))
        .route(
            RouteSpec::get("ping", "/ping", AccessPolicy::public()),
            dummy_ok,
        )
        .build()
        .unwrap();

    let app_probe = app.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

    let server_handle = tokio::spawn(async move {
        KastronServer::new(listener, app)
            .drain_timeout(Duration::from_secs(2))
            .run_with_graceful_shutdown(async move {
                let _ = shutdown_rx.await;
            })
            .await
    });

    let mut normal_conn = TcpStream::connect(addr).await.unwrap();
    normal_conn
        .write_all(b"GET /ping HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    normal_conn.read_to_end(&mut buf).await.unwrap();
    let resp_str = String::from_utf8_lossy(&buf);
    assert!(resp_str.starts_with("HTTP/1.1 200 OK"));
    assert!(resp_str.contains("x-request-id:"));

    let mut slow_conn = TcpStream::connect(addr).await.unwrap();
    slow_conn
        .write_all(b"GET /ping HTTP/1.1\r\nHost: slow")
        .await
        .unwrap();
    let mut probe = [0u8; 64];
    let read_res = tokio::time::timeout(Duration::from_millis(500), slow_conn.read(&mut probe))
        .await
        .expect("server must close slow-header socket within header_read_timeout");
    match read_res {
        Ok(0) => {}
        Ok(n) => {
            let text = String::from_utf8_lossy(&probe[..n]);
            assert!(text.contains("408") || text.contains("400"));
        }
        Err(_) => {}
    }

    let _ = shutdown_tx.send(());
    let join_res = tokio::time::timeout(Duration::from_secs(2), server_handle)
        .await
        .expect("server should shut down cleanly")
        .unwrap();
    assert!(join_res.is_ok());
    assert!(app_probe.completed_requests() >= 1);
    assert!(app_probe.connection_errors() >= 1);
}
