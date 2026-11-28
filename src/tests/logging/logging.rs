use std::convert::Infallible;
use std::io::{self, Write};
use std::pin::Pin;
use std::sync::{Arc, Condvar, Mutex};
use std::task::{Context, Poll};

use axum::body::Body;
use axum::response::Response;
use bytes::Bytes;
use http::{StatusCode, header};
use http_body::{Body as HttpBody, Frame};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

use crate::logging::{
    LevelFilter, LoggingConfig, WHITELISTED_LOG_FIELDS, build_non_blocking_subscriber_with_writer,
    build_subscriber_with_writer,
};
use crate::tests::{read_json_response, req_builder};
use crate::{
    AccessPolicy, ApiOk, AuthFuture, AuthVerifier, KastronApp, KastronPath, RouteId, RouteSpec,
    StaticTokenVerifier, ValidJson, VerifiedCaller,
};

#[derive(Clone, Default)]
struct SharedLogBuffer {
    buf: Arc<Mutex<Vec<u8>>>,
}

impl SharedLogBuffer {
    fn take_lines(&self) -> Vec<String> {
        let mut guard = self.buf.lock().unwrap();
        let text = String::from_utf8(std::mem::take(&mut *guard)).unwrap();
        text.lines()
            .filter(|l| !l.trim().is_empty())
            .map(str::to_owned)
            .collect()
    }
}

struct BufferGuardWriter {
    buf: Arc<Mutex<Vec<u8>>>,
}

impl Write for BufferGuardWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.buf.lock().unwrap().extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for SharedLogBuffer {
    type Writer = BufferGuardWriter;

    fn make_writer(&'a self) -> Self::Writer {
        BufferGuardWriter {
            buf: Arc::clone(&self.buf),
        }
    }
}

struct TwoChunkThenHangBody {
    emitted_first: bool,
}

impl HttpBody for TwoChunkThenHangBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if !self.emitted_first {
            self.emitted_first = true;
            return Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"chunk-1\n")))));
        }
        Poll::Pending
    }
}

struct PanicOnSecondFrameBody {
    emitted_first: bool,
}

impl HttpBody for PanicOnSecondFrameBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if !self.emitted_first {
            self.emitted_first = true;
            return Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"first-ok")))));
        }
        panic!("SENSITIVE_STREAM_PANIC_TOKEN_7788");
    }
}

#[test]
fn structured_logging_enforces_strict_field_whitelist_three_phases_and_dynamic_reload() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    let log_buf = SharedLogBuffer::default();
    let (subscriber, level_handle) =
        build_subscriber_with_writer(&LoggingConfig::json(), log_buf.clone());

    tracing::subscriber::with_default(subscriber, || {
        runtime.block_on(async {
            let app =
                KastronApp::builder()
                    .max_body_bytes(64)
                    .auth_verifier(
                        "bearer",
                        StaticTokenVerifier::bearer("bearer")
                            .with_token("TOP_SECRET_BEARER_CREDENTIAL_999", "acct_42"),
                    )
                    .route(
                        RouteSpec::post(
                            "users.secret_update",
                            "/users/{user_id}",
                            AccessPolicy::protected("bearer"),
                        ),
                        |KastronPath(_uid): KastronPath<String>,
                         ValidJson(_body): ValidJson<Value>| async {
                            ApiOk::new(json!({ "ok": true }))
                        },
                    )
                    .route(
                        RouteSpec::get("stream.events", "/events", AccessPolicy::public()),
                        || async {
                            Response::new(Body::new(TwoChunkThenHangBody {
                                emitted_first: false,
                            }))
                        },
                    )
                    .route(
                        RouteSpec::get("stream.panic", "/panic-stream", AccessPolicy::public()),
                        || async {
                            Response::new(Body::new(PanicOnSecondFrameBody {
                                emitted_first: false,
                            }))
                        },
                    )
                    .build()
                    .unwrap();

            // 1. 携带高敏凭据头、原始 query 参数、路径实参及密码 Body 的正常请求
            let sensitive_req = req_builder()
                .method("POST")
                .uri("/users/PII_REAL_USER_ID_555?api_secret=RAW_QUERY_SECRET_111&token=LEAK_ME")
                .header(
                    header::AUTHORIZATION,
                    "Bearer TOP_SECRET_BEARER_CREDENTIAL_999",
                )
                .header(header::COOKIE, "session=COOKIE_SECRET_222")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"password":"BODY_PASSWORD_SECRET_333"}"#))
                .unwrap();

            let (status, _, _) =
                read_json_response(app.clone().oneshot(sensitive_req).await.unwrap()).await;
            assert_eq!(status, StatusCode::OK);

            let lines = log_buf.take_lines();
            assert_eq!(
                lines.len(),
                2,
                "expected headers_committed + body_completed"
            );

            for raw_line in &lines {
                for forbidden in [
                    "TOP_SECRET_BEARER_CREDENTIAL_999",
                    "COOKIE_SECRET_222",
                    "RAW_QUERY_SECRET_111",
                    "LEAK_ME",
                    "PII_REAL_USER_ID_555",
                    "BODY_PASSWORD_SECRET_333",
                ] {
                    assert!(
                        !raw_line.contains(forbidden),
                        "sensitive value '{forbidden}' leaked into log line: {raw_line}"
                    );
                }

                let parsed: Value = serde_json::from_str(raw_line).unwrap();
                let fields = parsed["fields"].as_object().unwrap();
                for key in fields.keys() {
                    if key != "message" {
                        assert!(
                            WHITELISTED_LOG_FIELDS.contains(&key.as_str()),
                            "unexpected non-whitelisted log field '{key}'"
                        );
                    }
                }
                assert_eq!(fields["route_id"], "users.secret_update");
                assert_eq!(fields["path_template"], "/users/{user_id}");
                assert_eq!(fields["caller_subject"], "acct_42");
                assert_eq!(fields["status"], 200);
            }

            let first: Value = serde_json::from_str(&lines[0]).unwrap();
            let second: Value = serde_json::from_str(&lines[1]).unwrap();
            assert_eq!(first["fields"]["phase"], "headers_committed");
            assert_eq!(second["fields"]["phase"], "body_completed");

            // 2. 长流响应读取首帧后客户端中途断连 -> 必须记为 stream_aborted
            let stream_req = req_builder()
                .method("GET")
                .uri("/events?secret_q=NEVER_LOG")
                .body(Body::empty())
                .unwrap();
            let stream_res = app.clone().oneshot(stream_req).await.unwrap();
            let mut stream_body = Box::pin(stream_res.into_body());
            let first_frame = stream_body.frame().await.unwrap().unwrap();
            assert_eq!(
                first_frame.into_data().unwrap(),
                Bytes::from_static(b"chunk-1\n")
            );
            drop(stream_body);

            let abort_lines = log_buf.take_lines();
            assert_eq!(abort_lines.len(), 2);
            let abort_p2: Value = serde_json::from_str(&abort_lines[1]).unwrap();
            assert_eq!(abort_p2["fields"]["phase"], "stream_aborted");

            // 3. 流式响应体中途 panic -> 记为 stream_aborted 且不泄露 panic 字符串
            let panic_req = req_builder()
                .method("GET")
                .uri("/panic-stream")
                .body(Body::empty())
                .unwrap();
            let panic_res = app.clone().oneshot(panic_req).await.unwrap();
            let mut panic_body = Box::pin(panic_res.into_body());
            let _ = panic_body.frame().await;
            let second_poll = panic_body.frame().await;
            assert!(second_poll.is_some_and(|r| r.is_err()));
            drop(panic_body);

            let panic_lines = log_buf.take_lines();
            assert_eq!(panic_lines.len(), 2);
            assert!(
                !panic_lines
                    .iter()
                    .any(|l| l.contains("SENSITIVE_STREAM_PANIC_TOKEN_7788"))
            );

            // 4. 请求体超硬上限 -> 终态记为 limit_exceeded
            let big_req = req_builder()
                .method("POST")
                .uri("/users/u1")
                .header(
                    header::AUTHORIZATION,
                    "Bearer TOP_SECRET_BEARER_CREDENTIAL_999",
                )
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(format!(r#"{{"pad":"{}"}}"#, "x".repeat(128))))
                .unwrap();
            let (status, _, _) =
                read_json_response(app.clone().oneshot(big_req).await.unwrap()).await;
            assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
            let limit_lines = log_buf.take_lines();
            assert_eq!(limit_lines.len(), 2);
            let limit_p2: Value = serde_json::from_str(&limit_lines[1]).unwrap();
            assert_eq!(limit_p2["fields"]["phase"], "limit_exceeded");

            // 5. 动态调级至 WARN 短路关闭 INFO 访问日志，调回 INFO 立即恢复
            level_handle.set_level(LevelFilter::WARN).unwrap();
            assert_eq!(level_handle.current_level().unwrap(), LevelFilter::WARN);
            let quiet_req = req_builder()
                .method("GET")
                .uri("/events")
                .body(Body::empty())
                .unwrap();
            drop(app.clone().oneshot(quiet_req).await.unwrap());
            assert!(log_buf.take_lines().is_empty());

            level_handle.set_level(LevelFilter::INFO).unwrap();
            let loud_req = req_builder()
                .method("GET")
                .uri("/events")
                .body(Body::empty())
                .unwrap();
            drop(app.oneshot(loud_req).await.unwrap());
            assert_eq!(log_buf.take_lines().len(), 2);
        });
    });
}

#[test]
fn h6_compact_mode_isolates_host_parent_span_and_unmarked_caller_subject() {
    struct UnmarkedSubjectVerifier;
    impl AuthVerifier for UnmarkedSubjectVerifier {
        fn verify<'a>(
            &'a self,
            _parts: &'a http::request::Parts,
            _route_id: &'a RouteId,
        ) -> AuthFuture<'a> {
            Box::pin(async move {
                // 未调用 with_log_subject：即使 subject 含凭据明文也绝不写入访问日志
                Ok(VerifiedCaller::new(
                    "RAW_UNSAFE_CREDENTIAL_SUBJECT_777",
                    "custom",
                ))
            })
        }
    }

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    let log_buf = SharedLogBuffer::default();
    let (subscriber, _handle) =
        build_subscriber_with_writer(&LoggingConfig::compact().with_ansi(false), log_buf.clone());

    tracing::subscriber::with_default(subscriber, || {
        let host_span = tracing::info_span!(
            "host_inbound_request",
            secret = "HOST_SPAN_SECRET_999",
            authorization = "Bearer HOST_BEARER_888"
        );
        let _entered = host_span.enter();

        // 非空对照探针：证明当前 Compact 订阅器对普通事件确实会附加宿主父 span 的敏感字段。
        tracing::info!("host_probe_event");
        let probe_lines = log_buf.take_lines();
        assert_eq!(probe_lines.len(), 1);
        assert!(probe_lines[0].contains("HOST_SPAN_SECRET_999"));
        assert!(probe_lines[0].contains("HOST_BEARER_888"));

        runtime.block_on(async {
            let app = KastronApp::builder()
                .auth_verifier("custom", UnmarkedSubjectVerifier)
                .route(
                    RouteSpec::get("secret.op", "/secret", AccessPolicy::protected("custom")),
                    || async { ApiOk::new(json!({ "ok": true })) },
                )
                .build()
                .unwrap();

            let req = req_builder()
                .method("GET")
                .uri("/secret")
                .body(Body::empty())
                .unwrap();
            let (status, _, _) = read_json_response(app.oneshot(req).await.unwrap()).await;
            assert_eq!(status, StatusCode::OK);
        });
    });

    let lines = log_buf.take_lines();
    assert_eq!(lines.len(), 2);
    for line in &lines {
        assert!(
            !line.contains("HOST_SPAN_SECRET_999"),
            "parent span secret leaked: {line}"
        );
        assert!(
            !line.contains("HOST_BEARER_888"),
            "parent span auth leaked: {line}"
        );
        assert!(
            !line.contains("RAW_UNSAFE_CREDENTIAL_SUBJECT_777"),
            "unmarked caller subject leaked: {line}"
        );
        assert!(
            line.contains("kastron::access"),
            "expected dedicated access target: {line}"
        );
    }
}

#[test]
fn h6_non_blocking_writer_counts_dropped_events_and_isolates_panicking_subscriber() {
    // 1. 阻塞式慢 writer 绝不卡死请求，满队时递增 dropped_events()
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    struct BlockingSink {
        gate: Arc<(Mutex<bool>, Condvar)>,
    }
    impl Write for BlockingSink {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            let (lock, cvar) = &*self.gate;
            let mut open = lock.lock().unwrap();
            while !*open {
                open = cvar.wait(open).unwrap();
            }
            Ok(data.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let (subscriber, _handle, guard) = build_non_blocking_subscriber_with_writer(
        &LoggingConfig::json().with_queue_capacity(2),
        BlockingSink {
            gate: Arc::clone(&gate),
        },
    );

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    tracing::subscriber::with_default(subscriber, || {
        runtime.block_on(async {
            let app = KastronApp::builder()
                .route(
                    RouteSpec::get("nb.ping", "/ping", AccessPolicy::public()),
                    || async { ApiOk::new(json!({ "ok": true })) },
                )
                .build()
                .unwrap();

            for _ in 0..10 {
                let req = req_builder()
                    .method("GET")
                    .uri("/ping")
                    .body(Body::empty())
                    .unwrap();
                let (status, _, _) =
                    read_json_response(app.clone().oneshot(req).await.unwrap()).await;
                assert_eq!(status, StatusCode::OK);
            }
        });
    });

    assert!(
        guard.dropped_events() > 0,
        "bounded non-blocking writer must drop overflow records instead of blocking worker"
    );
    {
        let (lock, cvar) = &*gate;
        *lock.lock().unwrap() = true;
        cvar.notify_all();
    }
    guard.flush_blocking();
    drop(guard);

    // 回归 #6：当 Subscriber 仍持有 NonBlockingWriter 克隆时，先 drop(guard) 再 drop(sub) 绝不死锁
    let (live_sub, _live_handle, live_guard) = build_non_blocking_subscriber_with_writer(
        &LoggingConfig::json().with_queue_capacity(4),
        Vec::<u8>::new(),
    );
    drop(live_guard);
    drop(live_sub);

    // 2. 自定义 Subscriber 在 event() 内部 panic，必须与请求生命周期 100% 隔离且不泄漏并发许可
    struct PanickingSubscriber;
    impl tracing::Subscriber for PanickingSubscriber {
        fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}
        fn event(&self, _event: &tracing::Event<'_>) {
            panic!("custom subscriber fault");
        }
        fn enter(&self, _span: &tracing::span::Id) {}
        fn exit(&self, _span: &tracing::span::Id) {}
    }

    tracing::subscriber::with_default(PanickingSubscriber, || {
        runtime.block_on(async {
            let app = KastronApp::builder()
                .max_concurrency(4)
                .route(
                    RouteSpec::get("panic.log", "/ok", AccessPolicy::public()),
                    || async { ApiOk::new(json!({ "ok": true })) },
                )
                .build()
                .unwrap();

            let req = req_builder()
                .method("GET")
                .uri("/ok")
                .body(Body::empty())
                .unwrap();
            let (status, _, body) =
                read_json_response(app.clone().oneshot(req).await.unwrap()).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(body["ok"], json!(true));
            assert_eq!(app.available_permits(), 4);
        });
    });
}

#[test]
fn structured_logging_sanitizes_control_chars_and_ansi_injection_in_compact_and_json() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    let malicious_subject = "alice\r\n2026-01-01 INFO forged=true\x1b[31mRED\x1b[0m\x7f";
    let malicious_route_id = "users.view\nforged_route\x1b[2J";

    for (mode_name, config) in [
        ("compact", LoggingConfig::compact().with_ansi(false)),
        ("json", LoggingConfig::json()),
    ] {
        let log_buf = SharedLogBuffer::default();
        let (subscriber, _handle) = build_subscriber_with_writer(&config, log_buf.clone());

        tracing::subscriber::with_default(subscriber, || {
            runtime.block_on(async {
                let app = KastronApp::builder()
                    .auth_verifier(
                        "bearer",
                        StaticTokenVerifier::bearer("bearer")
                            .with_token("ctrl-test-token", malicious_subject),
                    )
                    .route(
                        RouteSpec::get(
                            malicious_route_id,
                            "/profile",
                            AccessPolicy::protected("bearer"),
                        ),
                        || async { ApiOk::new(json!({ "ok": true })) },
                    )
                    .build()
                    .unwrap();

                let req = req_builder()
                    .method("GET")
                    .uri("/profile")
                    .header(header::AUTHORIZATION, "Bearer ctrl-test-token")
                    .body(Body::empty())
                    .unwrap();
                let (status, _, _) = read_json_response(app.oneshot(req).await.unwrap()).await;
                assert_eq!(status, StatusCode::OK);

                let lines = log_buf.take_lines();
                assert_eq!(
                    lines.len(),
                    2,
                    "{mode_name}: CR/LF in caller_subject/route_id must never forge extra log lines"
                );
                for line in &lines {
                    assert!(
                        !line.bytes().any(|b| b < 0x20 || b == 0x7F),
                        "{mode_name}: raw control byte or ESC leaked into log line: {line:?}"
                    );
                    assert!(
                        !line.contains('\x1b'),
                        "{mode_name}: ANSI ESC sequence leaked into log line"
                    );
                }
            });
        });
    }
}
