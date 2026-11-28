use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;

use super::*;

struct TestHandler {
    cancelled_observed: Arc<AtomicBool>,
}

impl SidecarHandler for TestHandler {
    fn handle(
        &self,
        mut ctx: RequestContext,
        req: InvokeRequest,
    ) -> Pin<Box<dyn Future<Output = InvokeResponse> + Send + '_>> {
        Box::pin(async move {
            match req.path.as_str() {
                "/echo" => InvokeResponse::plain(req.request_id, 200, req.body),
                "/panic" => panic!("intentional test handler panic"),
                "/slow" => {
                    tokio::select! {
                        reason = ctx.cancelled() => {
                            if reason == CancelReason::ClientDisconnected {
                                self.cancelled_observed.store(true, Ordering::SeqCst);
                            }
                            // 模拟协作清理短暂耗时，验证后续排队请求不会因此误返 503。
                            tokio::time::sleep(Duration::from_millis(25)).await;
                            InvokeResponse::plain(req.request_id, 499, "cancelled")
                        }
                        _ = tokio::time::sleep(Duration::from_secs(5)) => {
                            InvokeResponse::plain(req.request_id, 200, "done")
                        }
                    }
                }
                _ => InvokeResponse::plain(req.request_id, 404, "not found"),
            }
        })
    }
}

#[tokio::test]
async fn handles_handshake_ping_invoke_cancel_panic_cleanup_and_shutdown() {
    let (host_io, sidecar_io) = tokio::io::duplex(64 * 1024);
    let cancelled_flag = Arc::new(AtomicBool::new(false));
    let handler = Arc::new(TestHandler {
        cancelled_observed: Arc::clone(&cancelled_flag),
    });
    let bootstrap = SidecarBootstrap {
        pipe_name: r"\\.\pipe\kastron-ipc-unit-test".to_string(),
        plugin_id: "echo".to_string(),
        session_token: "b".repeat(64),
        max_frame_bytes: 65536,
        max_inflight: 2,
        expected_host_pid: None,
    };

    let sidecar_task = tokio::spawn(SidecarRuntime::run_on_io(sidecar_io, bootstrap, handler));

    let (mut host_r, mut host_w) = tokio::io::split(host_io);
    let limits = CodecLimits::default();

    let hello = read_frame(&mut host_r, &limits).await.unwrap();
    assert!(matches!(hello, Frame::Hello(ref h) if h.plugin_id == "echo"));
    write_frame(
        &mut host_w,
        &Frame::HelloAck(HelloAck {
            protocol_version: PROTOCOL_VERSION,
            max_frame_bytes: 65536,
            max_inflight: 2,
            heartbeat_interval_ms: 5000,
        }),
        &limits,
    )
    .await
    .unwrap();

    // Ping -> Pong
    write_frame(&mut host_w, &Frame::Ping(Ping { nonce: 88 }), &limits)
        .await
        .unwrap();
    assert_eq!(
        read_frame(&mut host_r, &limits).await.unwrap(),
        Frame::Pong(Pong { nonce: 88 })
    );

    // 触发 handler panic，验证 RAII 守卫释放槽位不阻塞后续调用与优雅停机
    write_frame(
        &mut host_w,
        &Frame::InvokeRequest(InvokeRequest {
            request_id: 99,
            method: "GET".into(),
            path: "/panic".into(),
            query: None,
            headers: vec![],
            body: Bytes::new(),
            caller: None,
            deadline_ms: 5000,
            idempotent: true,
        }),
        &limits,
    )
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    // 正常调用 /echo
    write_frame(
        &mut host_w,
        &Frame::InvokeRequest(InvokeRequest {
            request_id: 1,
            method: "POST".into(),
            path: "/echo".into(),
            query: None,
            headers: vec![],
            body: Bytes::from_static(b"hello-sidecar"),
            caller: None,
            deadline_ms: 5000,
            idempotent: true,
        }),
        &limits,
    )
    .await
    .unwrap();
    match read_frame(&mut host_r, &limits).await.unwrap() {
        Frame::InvokeResponse(resp) => {
            assert_eq!(resp.request_id, 1);
            assert_eq!(resp.status, 200);
            assert_eq!(resp.body, Bytes::from_static(b"hello-sidecar"));
        }
        other => panic!("unexpected frame: {other:?}"),
    }

    // 慢请求 /slow 被宿主下发 Cancel 取消
    write_frame(
        &mut host_w,
        &Frame::InvokeRequest(InvokeRequest {
            request_id: 2,
            method: "GET".into(),
            path: "/slow".into(),
            query: None,
            headers: vec![],
            body: Bytes::new(),
            caller: None,
            deadline_ms: 5000,
            idempotent: true,
        }),
        &limits,
    )
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    write_frame(
        &mut host_w,
        &Frame::Cancel(Cancel {
            request_id: 2,
            reason: CancelReason::ClientDisconnected,
        }),
        &limits,
    )
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(cancelled_flag.load(Ordering::SeqCst));

    // 优雅停机 Shutdown
    write_frame(
        &mut host_w,
        &Frame::Shutdown(Shutdown { grace_ms: 500 }),
        &limits,
    )
    .await
    .unwrap();
    sidecar_task.await.unwrap().expect("clean shutdown");
}

#[tokio::test]
async fn queued_request_succeeds_after_prior_slow_request_cancelled_with_max_inflight_one() {
    let (host_io, sidecar_io) = tokio::io::duplex(64 * 1024);
    let cancelled_flag = Arc::new(AtomicBool::new(false));
    let handler = Arc::new(TestHandler {
        cancelled_observed: Arc::clone(&cancelled_flag),
    });
    let bootstrap = SidecarBootstrap {
        pipe_name: r"\\.\pipe\kastron-ipc-inflight-one".to_string(),
        plugin_id: "serial".to_string(),
        session_token: "d".repeat(64),
        max_frame_bytes: 65536,
        max_inflight: 1,
        expected_host_pid: None,
    };

    let sidecar_task = tokio::spawn(SidecarRuntime::run_on_io(sidecar_io, bootstrap, handler));
    let (mut host_r, mut host_w) = tokio::io::split(host_io);
    let limits = CodecLimits::default();

    let _ = read_frame(&mut host_r, &limits).await.unwrap();
    write_frame(
        &mut host_w,
        &Frame::HelloAck(HelloAck {
            protocol_version: PROTOCOL_VERSION,
            max_frame_bytes: 65536,
            max_inflight: 1,
            heartbeat_interval_ms: 5000,
        }),
        &limits,
    )
    .await
    .unwrap();

    // 1) 发送慢请求 10 占满唯一的并发许可
    write_frame(
        &mut host_w,
        &Frame::InvokeRequest(InvokeRequest {
            request_id: 10,
            method: "GET".into(),
            path: "/slow".into(),
            query: None,
            headers: vec![],
            body: Bytes::new(),
            caller: None,
            deadline_ms: 5000,
            idempotent: true,
        }),
        &limits,
    )
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;

    // 2) 立刻连续发送 Cancel(10) 与新请求 11（不等待慢请求清理完毕），验证请求 11 异步等待许可后稳定返回 200 OK
    write_frame(
        &mut host_w,
        &Frame::Cancel(Cancel {
            request_id: 10,
            reason: CancelReason::ClientDisconnected,
        }),
        &limits,
    )
    .await
    .unwrap();
    write_frame(
        &mut host_w,
        &Frame::InvokeRequest(InvokeRequest {
            request_id: 11,
            method: "POST".into(),
            path: "/echo".into(),
            query: None,
            headers: vec![],
            body: Bytes::from_static(b"after-cancel-ok"),
            caller: None,
            deadline_ms: 5000,
            idempotent: true,
        }),
        &limits,
    )
    .await
    .unwrap();

    match read_frame(&mut host_r, &limits).await.unwrap() {
        Frame::InvokeResponse(resp) => {
            assert_eq!(resp.request_id, 11);
            assert_eq!(resp.status, 200);
            assert_eq!(resp.body, Bytes::from_static(b"after-cancel-ok"));
        }
        other => panic!("expected 200 OK for queued request 11, got {other:?}"),
    }

    write_frame(
        &mut host_w,
        &Frame::Shutdown(Shutdown { grace_ms: 500 }),
        &limits,
    )
    .await
    .unwrap();
    sidecar_task.await.unwrap().expect("clean shutdown");
}

#[tokio::test]
async fn rejects_duplicate_inflight_request_id() {
    let (host_io, sidecar_io) = tokio::io::duplex(64 * 1024);
    let handler = Arc::new(TestHandler {
        cancelled_observed: Arc::new(AtomicBool::new(false)),
    });
    let bootstrap = SidecarBootstrap {
        pipe_name: r"\\.\pipe\kastron-ipc-dup-test".to_string(),
        plugin_id: "dup".to_string(),
        session_token: "c".repeat(64),
        max_frame_bytes: 65536,
        max_inflight: 4,
        expected_host_pid: None,
    };
    let sidecar_task = tokio::spawn(SidecarRuntime::run_on_io(sidecar_io, bootstrap, handler));
    let (mut host_r, mut host_w) = tokio::io::split(host_io);
    let limits = CodecLimits::default();

    let _ = read_frame(&mut host_r, &limits).await.unwrap();
    write_frame(
        &mut host_w,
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

    let slow_req = Frame::InvokeRequest(InvokeRequest {
        request_id: 42,
        method: "GET".into(),
        path: "/slow".into(),
        query: None,
        headers: vec![],
        body: Bytes::new(),
        caller: None,
        deadline_ms: 5000,
        idempotent: true,
    });
    write_frame(&mut host_w, &slow_req, &limits).await.unwrap();
    write_frame(&mut host_w, &slow_req, &limits).await.unwrap();

    let err = sidecar_task.await.unwrap().unwrap_err();
    assert!(matches!(err, IpcError::ProtocolViolation(_)));
}

#[tokio::test]
async fn end_to_end_over_real_windows_named_pipe_with_host_pid_and_token_consume() {
    use crate::config::PrivilegeMode;
    use crate::platform::{PeerAuthPolicy, SecurePipeServer};
    use crate::protocol::ScopedSessionToken;

    let mut pipe_server =
        SecurePipeServer::bind("e2e-pipe", &PrivilegeMode::RestrictedCurrentUser).unwrap();
    let token =
        ScopedSessionToken::issue_for_handshake("e2e-pipe", Duration::from_secs(30)).unwrap();
    let my_pid = std::process::id();
    let bootstrap = SidecarBootstrap {
        pipe_name: pipe_server.pipe_name().to_string(),
        plugin_id: "e2e-pipe".to_string(),
        session_token: token.to_wire_token(),
        max_frame_bytes: 65536,
        max_inflight: 4,
        expected_host_pid: Some(my_pid),
    };

    let handler = Arc::new(TestHandler {
        cancelled_observed: Arc::new(AtomicBool::new(false)),
    });

    let host_task = tokio::spawn(async move {
        let mut peer = pipe_server
            .accept_verified(&PeerAuthPolicy::ExactPid(my_pid))
            .await
            .unwrap();
        let limits = CodecLimits::default();
        match read_frame(&mut peer.stream, &limits).await.unwrap() {
            Frame::Hello(hello) => {
                peer.verify_impersonated_sid(&peer.client_sid.clone())
                    .unwrap();
                token
                    .consume_for_handshake(&hello.session_token, &hello.plugin_id)
                    .unwrap();
            }
            other => panic!("expected Hello, got {other:?}"),
        }
        let (mut r, mut w) = peer.split();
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
        write_frame(
            &mut w,
            &Frame::InvokeRequest(InvokeRequest {
                request_id: 7,
                method: "POST".into(),
                path: "/echo".into(),
                query: None,
                headers: vec![],
                body: Bytes::from_static(b"named-pipe-ok"),
                caller: None,
                deadline_ms: 5000,
                idempotent: true,
            }),
            &limits,
        )
        .await
        .unwrap();
        match read_frame(&mut r, &limits).await.unwrap() {
            Frame::InvokeResponse(resp) => {
                assert_eq!(resp.request_id, 7);
                assert_eq!(resp.status, 200);
                assert_eq!(resp.body, Bytes::from_static(b"named-pipe-ok"));
            }
            other => panic!("expected InvokeResponse, got {other:?}"),
        }
        write_frame(
            &mut w,
            &Frame::Shutdown(Shutdown { grace_ms: 500 }),
            &limits,
        )
        .await
        .unwrap();
    });

    let sidecar_task = tokio::spawn(SidecarRuntime::run(bootstrap, handler));
    host_task.await.unwrap();
    sidecar_task
        .await
        .unwrap()
        .expect("named pipe sidecar shutdown");
}
