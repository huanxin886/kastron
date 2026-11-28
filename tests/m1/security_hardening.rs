//! Kastron M1 安全加固与端到端集成实测（覆盖 H1/H4/H5/H6 审计项）：
//! 1. H5：`ApiKeyVerifier` 完整生命周期与 `InMemoryApiKeyStore` 撤销墓碑阻止 `insert` 重新激活；
//! 2. H4：受保护 `/openapi.json` 与 `/docs`（含隐式 `HEAD`）强制 `Cache-Control: private, no-store`；
//! 3. H6：真实 TCP JSON 三阶段白名单日志 + Compact 模式下敏感父 span 零泄露实测；
//! 4. H1：真实 TCP `ValidatedJson` 校验预算超限短路返回 422 `truncated: true`。

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use axum::body::Body;
use axum::response::Response;
use http::{Request, StatusCode, header};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tower::ServiceExt;

use crate::common::{RunningServer, TickStreamBody, send_raw, wait_active_zero};
use crate::m1::hx_api_parity::{InvocationCounters, macro_slice};
use crate::m1::{CapturedLogBuffer, post_json_request, raw_request_with_headers};
use kastron::{
    ACCESS_LOG_TARGET, AccessPolicy, ApiKeyRecord, ApiKeyVerifier, ApiOk, AuthFuture, AuthVerifier,
    DEFAULT_MAX_VALIDATION_VIOLATIONS, DocsUiMode, InMemoryApiKeyStore, KastronApp, KastronServer,
    KastronValidate, LoggingConfig, OpenApiConfig, OpenApiInfo, RouteId, RouteSpec, ValidatedJson,
    ValidationErrors, VerifiedCaller, WHITELISTED_LOG_FIELDS, build_subscriber_with_writer,
    mount_openapi_routes, validate_char_len,
};

#[tokio::test]
async fn api_key_verifier_lifecycle_tombstone_expiry_disabled_and_dual_header_conflict() {
    let clock_secs = Arc::new(AtomicU64::new(1_700_000_000));
    let clock_reader = Arc::clone(&clock_secs);

    let store = Arc::new(InMemoryApiKeyStore::new());
    store
        .insert(
            ApiKeyRecord::from_secret("kid_revoke", "sec_revoke_111").with_subject("client-revoke"),
        )
        .expect("insert kid_revoke");
    store
        .insert(
            ApiKeyRecord::from_secret("kid_expiring", "sec_expire_222")
                .with_subject("client-expiring")
                .with_expires_at(Some(1_700_000_050)),
        )
        .expect("insert kid_expiring");
    store
        .insert(
            ApiKeyRecord::from_secret("kid_disabled", "sec_disabled_333")
                .with_subject("client-disabled")
                .with_disabled(true),
        )
        .expect("insert kid_disabled");
    store
        .insert(ApiKeyRecord::from_secret("kid_dual", "sec_dual_444").with_subject("client-dual"))
        .expect("insert kid_dual");

    let verifier = ApiKeyVerifier::from_shared_store("api_key", Arc::clone(&store))
        .with_clock(move || clock_reader.load(Ordering::SeqCst));
    let srv = RunningServer::spawn(macro_slice::build_app(
        verifier,
        InvocationCounters::default(),
    ))
    .await;

    // 1. H5：活跃 Key -> revoke -> 墓碑阻止 insert 重新激活 -> 仍返回 401；显式 rotate 到新 key_id 成功。
    let active_req = post_json_request(
        "/api/v1/echo",
        &[("X-API-Key", "kid_revoke.sec_revoke_111")],
        r#"{"message":"alive","repeat":1}"#,
    );
    assert_eq!(
        send_raw(srv.addr, &active_req, false).await.status,
        StatusCode::OK
    );
    assert!(store.revoke("kid_revoke"));
    assert!(store.is_revoked_tombstone("kid_revoke"));

    let reinsert_err = store
        .insert(
            ApiKeyRecord::from_secret("kid_revoke", "sec_revived_999")
                .with_subject("client-revived"),
        )
        .expect_err("revoked tombstone must block insert reactivation");
    assert!(
        reinsert_err.to_string().contains("revoked"),
        "unexpected error: {reinsert_err}"
    );

    for cred in ["kid_revoke.sec_revoke_111", "kid_revoke.sec_revived_999"] {
        let req = post_json_request(
            "/api/v1/echo",
            &[("X-API-Key", cred)],
            r#"{"message":"a","repeat":1}"#,
        );
        let resp = send_raw(srv.addr, &req, false).await;
        assert_eq!(resp.status, StatusCode::UNAUTHORIZED);
        assert!(resp.headers.contains_key(header::WWW_AUTHENTICATE));
    }

    store
        .rotate(
            "kid_revoke",
            ApiKeyRecord::from_secret("kid_revoke_v2", "sec_rotated_222")
                .with_subject("client-rotated"),
        )
        .expect("rotate to fresh key_id must succeed");
    let rotated_req = post_json_request(
        "/api/v1/echo",
        &[("X-API-Key", "kid_revoke_v2.sec_rotated_222")],
        r#"{"message":"fresh","repeat":1}"#,
    );
    let rotated_resp = send_raw(srv.addr, &rotated_req, false).await;
    assert_eq!(rotated_resp.status, StatusCode::OK);
    assert_eq!(rotated_resp.json()["caller"], "client-rotated");

    // 2. 过期 Key：到期前 200 -> 到期后立即 401 -> 时钟回拨也不得复活
    let exp_req = post_json_request(
        "/api/v1/echo",
        &[("X-API-Key", "kid_expiring.sec_expire_222")],
        r#"{"message":"ttl","repeat":1}"#,
    );
    assert_eq!(
        send_raw(srv.addr, &exp_req, false).await.status,
        StatusCode::OK
    );
    clock_secs.store(1_700_000_050, Ordering::SeqCst);
    assert_eq!(
        send_raw(srv.addr, &exp_req, false).await.status,
        StatusCode::UNAUTHORIZED
    );
    clock_secs.store(1_700_000_010, Ordering::SeqCst);
    assert_eq!(
        send_raw(srv.addr, &exp_req, false).await.status,
        StatusCode::UNAUTHORIZED,
        "monotonic high-water clock must prevent expired key resurrection on rollback"
    );

    // 3. 禁用 Key：正确密钥 -> 403；错误密钥 -> 401（防止状态枚举）
    let dis_ok = post_json_request(
        "/api/v1/echo",
        &[("X-API-Key", "kid_disabled.sec_disabled_333")],
        r#"{"message":"blocked","repeat":1}"#,
    );
    assert_eq!(
        send_raw(srv.addr, &dis_ok, false).await.status,
        StatusCode::FORBIDDEN
    );
    let dis_bad = post_json_request(
        "/api/v1/echo",
        &[("X-API-Key", "kid_disabled.not_the_secret")],
        r#"{"message":"probe","repeat":1}"#,
    );
    let probe = send_raw(srv.addr, &dis_bad, false).await;
    assert_eq!(probe.status, StatusCode::UNAUTHORIZED);
    assert!(probe.headers.contains_key(header::WWW_AUTHENTICATE));

    // 4. 双凭据头冲突 -> 401
    let dual_req = post_json_request(
        "/api/v1/echo",
        &[
            ("X-API-Key", "kid_dual.sec_dual_444"),
            ("Authorization", "Bearer kid_dual.sec_dual_444"),
        ],
        r#"{"message":"dual","repeat":1}"#,
    );
    let dual_resp = send_raw(srv.addr, &dual_req, false).await;
    assert_eq!(dual_resp.status, StatusCode::UNAUTHORIZED);
    assert!(dual_resp.headers.contains_key(header::WWW_AUTHENTICATE));

    srv.shutdown().await;
}

#[tokio::test]
async fn protected_openapi_and_docs_return_no_store_cache_headers_for_get_and_head() {
    let store = Arc::new(InMemoryApiKeyStore::new());
    store
        .insert(ApiKeyRecord::from_secret("kid_docs", "sec_docs_909").with_subject("docs-reader"))
        .expect("insert docs reader key");

    let builder = KastronApp::builder()
        .auth_verifier(
            "api_key",
            ApiKeyVerifier::from_shared_store("api_key", store),
        )
        .route(
            RouteSpec::get("ping", "/ping", AccessPolicy::public()),
            || async { ApiOk::new(json!({ "ok": true })) },
        );
    let config = OpenApiConfig::new(
        OpenApiInfo::new("Protected Docs API", "1.0.0"),
        AccessPolicy::protected("api_key"),
    )
    .docs_ui(DocsUiMode::InlineMinimal);
    let app = mount_openapi_routes(builder, config)
        .build()
        .expect("build protected docs app");

    let srv = RunningServer::spawn(app).await;
    let auth_hdr = [("X-API-Key", "kid_docs.sec_docs_909")];

    for (method, path) in [
        ("GET", "/openapi.json"),
        ("HEAD", "/openapi.json"),
        ("GET", "/docs"),
        ("HEAD", "/docs"),
    ] {
        let unauth_req = raw_request_with_headers(method, path, &[]);
        let unauth = send_raw(srv.addr, &unauth_req, method == "HEAD").await;
        assert_eq!(
            unauth.status,
            StatusCode::UNAUTHORIZED,
            "{method} {path} must require auth"
        );
        assert!(unauth.headers.contains_key(header::WWW_AUTHENTICATE));

        let authed_req = raw_request_with_headers(method, path, &auth_hdr);
        let resp = send_raw(srv.addr, &authed_req, method == "HEAD").await;
        assert_eq!(
            resp.status,
            StatusCode::OK,
            "{method} {path} authenticated must succeed"
        );
        assert_eq!(
            resp.headers
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("private, no-store"),
            "H4: {method} {path} must enforce Cache-Control: private, no-store"
        );
        let vary = resp
            .headers
            .get(header::VARY)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(
            vary.contains("Authorization") && vary.contains("X-API-Key"),
            "H4: {method} {path} must set Vary for Authorization and X-API-Key, got {vary:?}"
        );
        assert_eq!(
            resp.headers
                .get(header::X_CONTENT_TYPE_OPTIONS)
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        if method == "HEAD" {
            assert!(resp.body.is_empty(), "HEAD {path} must return empty body");
        } else {
            assert!(!resp.body.is_empty(), "GET {path} must return payload");
        }
    }

    srv.shutdown().await;
}

#[test]
fn structured_whitelist_tracing_logs_three_phases_without_leaking_secrets_over_real_tcp() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build current_thread runtime");
    let log_buf = CapturedLogBuffer::default();
    let (subscriber, _level_handle) =
        build_subscriber_with_writer(&LoggingConfig::json(), log_buf.clone());

    const RAW_API_KEY_SECRET: &str = "SUPER_SECRET_KEY_VALUE_88421";
    const RAW_BEARER_KEY_SECRET: &str = "BEARER_SECRET_KEY_VALUE_77319";
    const BODY_SENSITIVE_SENTINEL: &str = "BODY_SECRET_SENTINEL_XYZ_987";
    const QUERY_SENSITIVE_SENTINEL: &str = "QUERY_SECRET_SENTINEL_456";

    tracing::subscriber::with_default(subscriber, || {
        runtime.block_on(async {
            let store = Arc::new(InMemoryApiKeyStore::new());
            store
                .insert(ApiKeyRecord::from_secret("kid_x", RAW_API_KEY_SECRET).with_subject("audit-x-client"))
                .expect("insert kid_x");
            store
                .insert(
                    ApiKeyRecord::from_secret("kid_b", RAW_BEARER_KEY_SECRET)
                        .with_subject("audit-bearer-client"),
                )
                .expect("insert kid_b");

            let app = KastronApp::builder()
                .auth_verifier("api_key", ApiKeyVerifier::from_shared_store("api_key", store))
                .route(
                    RouteSpec::post("api.v1.echo", "/api/v1/echo", AccessPolicy::protected("api_key"))
                        .request_schema_validated::<macro_slice::MacroEchoIn>(),
                    |caller: VerifiedCaller, ValidatedJson(req): ValidatedJson<macro_slice::MacroEchoIn>| async move {
                        Ok::<_, kastron::KastronError>(ApiOk::new(json!({
                            "echoed": req.message,
                            "count": req.repeat,
                            "caller": caller.subject(),
                        })))
                    },
                )
                .route(
                    RouteSpec::get("api.v1.stream", "/api/v1/stream", AccessPolicy::public()),
                    || async {
                        Response::new(Body::new(TickStreamBody {
                            first_sent: false,
                            interval: tokio::time::interval(Duration::from_millis(40)),
                        }))
                    },
                )
                .build()
                .expect("build logging test app");

            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind loopback");
            let addr = listener.local_addr().expect("local addr");
            let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
            let server_app = app.clone();
            let server_handle = tokio::spawn(async move {
                KastronServer::new(listener, server_app)
                    .drain_timeout(Duration::from_secs(2))
                    .run_with_graceful_shutdown(async move {
                        let _ = shutdown_rx.await;
                    })
                    .await
            });

            let x_cred = format!("kid_x.{RAW_API_KEY_SECRET}");
            let b_cred = format!("Bearer kid_b.{RAW_BEARER_KEY_SECRET}");
            let body_payload = format!(r#"{{"message":"{BODY_SENSITIVE_SENTINEL}","repeat":1}}"#);

            let req_x = post_json_request(
                &format!("/api/v1/echo?secret={QUERY_SENSITIVE_SENTINEL}"),
                &[("X-API-Key", &x_cred)],
                &body_payload,
            );
            assert_eq!(send_raw(addr, &req_x, false).await.status, StatusCode::OK);

            let req_b = post_json_request(
                &format!("/api/v1/echo?token={QUERY_SENSITIVE_SENTINEL}"),
                &[("Authorization", &b_cred)],
                &body_payload,
            );
            assert_eq!(send_raw(addr, &req_b, false).await.status, StatusCode::OK);

            // 流式响应收到首帧后主动断连 -> 触发 stream_aborted
            {
                let mut stream = TcpStream::connect(addr).await.expect("connect stream");
                let raw_req = format!(
                    "GET /api/v1/stream?token={QUERY_SENSITIVE_SENTINEL} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
                );
                stream.write_all(raw_req.as_bytes()).await.expect("write stream req");
                stream.flush().await.expect("flush stream req");

                let mut seen = Vec::new();
                let mut chunk = [0u8; 512];
                while !seen.windows(b"first-chunk".len()).any(|w| w == b"first-chunk") {
                    let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut chunk))
                        .await
                        .expect("read first chunk timeout")
                        .expect("read chunk");
                    assert!(n > 0, "unexpected EOF before first-chunk");
                    seen.extend_from_slice(&chunk[..n]);
                }
                drop(stream);
            }

            wait_active_zero(&app).await;
            let _ = shutdown_tx.send(());
            assert!(
                tokio::time::timeout(Duration::from_secs(3), server_handle)
                    .await
                    .expect("shutdown timeout")
                    .expect("server join")
                    .is_ok()
            );

            let lines = log_buf.take_lines();
            assert!(lines.len() >= 6, "expected >= 6 log entries, got {}: {lines:?}", lines.len());

            let (mut saw_headers, mut saw_completed, mut saw_aborted) = (false, false, false);
            let forbidden = [
                RAW_API_KEY_SECRET,
                RAW_BEARER_KEY_SECRET,
                &x_cred,
                &b_cred,
                BODY_SENSITIVE_SENTINEL,
                QUERY_SENSITIVE_SENTINEL,
            ];

            for raw_line in &lines {
                for secret in forbidden {
                    assert!(
                        !raw_line.contains(secret),
                        "forbidden secret '{secret}' leaked into structured log: {raw_line}"
                    );
                }
                let parsed: Value = serde_json::from_str(raw_line).expect("JSON log line");
                let fields = parsed["fields"].as_object().expect("fields object");
                for key in fields.keys() {
                    if key != "message" {
                        assert!(
                            WHITELISTED_LOG_FIELDS.contains(&key.as_str()),
                            "non-whitelisted field '{key}' appeared in log: {raw_line}"
                        );
                    }
                }
                match fields.get("phase").and_then(Value::as_str) {
                    Some("headers_committed") => saw_headers = true,
                    Some("body_completed") => saw_completed = true,
                    Some("stream_aborted") => saw_aborted = true,
                    other => panic!("unexpected log phase {other:?} in line: {raw_line}"),
                }
            }

            assert!(saw_headers, "missing headers_committed event");
            assert!(saw_completed, "missing body_completed event");
            assert!(saw_aborted, "missing stream_aborted event");
        });
    });
}

#[test]
fn compact_access_logs_isolate_sensitive_host_parent_span() {
    struct CustomSubjectVerifier;
    impl AuthVerifier for CustomSubjectVerifier {
        fn verify<'a>(
            &'a self,
            _parts: &'a http::request::Parts,
            _route_id: &'a RouteId,
        ) -> AuthFuture<'a> {
            Box::pin(async move {
                // 仅显式 with_log_subject 的非敏感 ID 允许入日志，原始 subject 中的凭据绝不外泄。
                Ok(
                    VerifiedCaller::new("RAW_SUBJECT_SECRET_TOKEN_551", "custom")
                        .with_log_subject("safe-principal-42"),
                )
            })
        }
    }

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build current_thread runtime");
    let log_buf = CapturedLogBuffer::default();
    let (subscriber, _handle) =
        build_subscriber_with_writer(&LoggingConfig::compact().with_ansi(false), log_buf.clone());

    const HOST_COOKIE_SECRET: &str = "HOST_PARENT_SPAN_COOKIE_SECRET_991";
    const HOST_AUTH_SECRET: &str = "Bearer HOST_PARENT_SPAN_TOKEN_882";

    tracing::subscriber::with_default(subscriber, || {
        let host_span = tracing::info_span!(
            "host_outer_request",
            cookie = HOST_COOKIE_SECRET,
            authorization = HOST_AUTH_SECRET
        );
        let _entered = host_span.enter();

        // 非空对照：确认 Compact 模式下普通日志事件确实会打印父 span 的敏感字段。
        tracing::info!("host_probe_marker");
        let probe = log_buf.take_lines();
        assert_eq!(probe.len(), 1);
        assert!(probe[0].contains(HOST_COOKIE_SECRET));
        assert!(probe[0].contains(HOST_AUTH_SECRET));

        runtime.block_on(async {
            let app = KastronApp::builder()
                .auth_verifier("custom", CustomSubjectVerifier)
                .route(
                    RouteSpec::get("secret.op", "/secret", AccessPolicy::protected("custom")),
                    || async { ApiOk::new(json!({ "ok": true })) },
                )
                .build()
                .expect("build compact span isolation app");

            let req = Request::builder()
                .method("GET")
                .uri("/secret")
                .header(header::HOST, "localhost")
                .body(Body::empty())
                .expect("build request");
            let resp = app.oneshot(req).await.expect("oneshot request");
            assert_eq!(resp.status(), StatusCode::OK);
            drop(resp);
        });
    });

    let access_lines = log_buf.take_lines();
    assert_eq!(
        access_lines.len(),
        2,
        "expected headers_committed + body_completed"
    );
    for line in &access_lines {
        assert!(
            line.contains(ACCESS_LOG_TARGET),
            "expected dedicated target {ACCESS_LOG_TARGET}: {line}"
        );
        assert!(
            !line.contains(HOST_COOKIE_SECRET),
            "H6: host span cookie leaked: {line}"
        );
        assert!(
            !line.contains(HOST_AUTH_SECRET),
            "H6: host span auth leaked: {line}"
        );
        assert!(
            !line.contains("RAW_SUBJECT_SECRET_TOKEN_551"),
            "H6: raw subject leaked: {line}"
        );
        assert!(
            line.contains("safe-principal-42"),
            "expected explicit log_subject: {line}"
        );
    }
}

#[tokio::test]
async fn validation_budget_exhaustion_short_circuits_with_truncated_422_over_real_tcp() {
    #[derive(Deserialize)]
    struct BatchItem {
        code: String,
    }

    impl KastronValidate for BatchItem {
        fn validate(&self) -> Result<(), ValidationErrors> {
            let mut errs = ValidationErrors::new();
            self.validate_with("", &mut errs);
            errs.into_result()
        }

        fn validate_with(&self, prefix: &str, errors: &mut ValidationErrors) {
            let field = if prefix.is_empty() {
                "code".to_owned()
            } else {
                format!("{prefix}.code")
            };
            validate_char_len(&field, &self.code, Some(4), Some(16), errors);
        }
    }

    #[derive(Deserialize)]
    struct BatchPayload {
        items: Vec<BatchItem>,
    }

    impl KastronValidate for BatchPayload {
        fn validate(&self) -> Result<(), ValidationErrors> {
            let mut errs = ValidationErrors::new();
            self.validate_with("", &mut errs);
            errs.into_result()
        }

        fn validate_with(&self, _prefix: &str, errors: &mut ValidationErrors) {
            self.items.validate_with("items", errors);
        }
    }

    let app = KastronApp::builder()
        .route(
            RouteSpec::post("api.v1.batch", "/api/v1/batch", AccessPolicy::public())
                .max_body_bytes(256 * 1024),
            |ValidatedJson(_payload): ValidatedJson<BatchPayload>| async {
                ApiOk::new(json!({ "accepted": true }))
            },
        )
        .build()
        .expect("build batch validation app");

    let srv = RunningServer::spawn(app).await;
    let invalid_items: Vec<Value> = (0..200).map(|_| json!({ "code": "x" })).collect();
    let payload_str = serde_json::to_string(&json!({ "items": invalid_items })).expect("serialize");
    let raw_req = post_json_request("/api/v1/batch", &[], &payload_str);

    let resp = send_raw(srv.addr, &raw_req, false).await;
    assert_eq!(resp.status, StatusCode::UNPROCESSABLE_ENTITY);
    let body = resp.json();
    assert_eq!(body["error"]["code"], "validation_failed");
    assert_eq!(
        body["error"]["details"]["truncated"],
        json!(true),
        "H1: budget exhaustion must return truncated: true"
    );
    let violations = body["error"]["details"]["violations"]
        .as_array()
        .expect("violations array");
    assert_eq!(
        violations.len(),
        DEFAULT_MAX_VALIDATION_VIOLATIONS,
        "H1: violations must be capped at DEFAULT_MAX_VALIDATION_VIOLATIONS"
    );

    srv.shutdown().await;
}
