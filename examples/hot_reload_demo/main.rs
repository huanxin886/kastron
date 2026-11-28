//! Kastron M2 本地零停机热发布完整演示示例。
//!
//! 演示流程（默认运行本地回环自检并干净退出）：
//! 1. 绑定真实 TCP `KastronServer::new_reloadable` 并以 JSONL 持久化审计引导 `v1`（含模块依赖、真实
//!    `demo.config` / `demo.greeter` 服务交付与确定性慢流端点）；
//! 2. 客户端连上 `v1` 慢流端点，期间原子发布 `v2`：验证新 TCP 请求立即命中 `v2` 并消费 `v2` 服务，
//!    旧慢流在切换后才产出带版本分块并继续在 `v1` 存活；
//! 3. 排空超时触发强制取消：严格校验读任务干净退出且未收到正常 `0\r\n\r\n` 终帧，受管后台任务与
//!    `v1` 租约全部归零；
//! 4. 回切 `v1` 规格作为版本号递增的 `v3` 新提交（记录 `AuditOperation::Rollback`）；
//! 5. 优雅停机（按逆拓扑序清理活跃模块）并执行 `JsonlFileAuditSink` 有界离线恢复与流式事件核对。

#[cfg(not(feature = "reload"))]
fn main() -> std::process::ExitCode {
    eprintln!("hot_reload_demo requires `--features reload` (or `--features full`).");
    std::process::ExitCode::FAILURE
}

#[cfg(feature = "reload")]
#[tokio::main]
async fn main() -> std::process::ExitCode {
    match demo::run().await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("hot_reload_demo failed: {err}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(feature = "reload")]
mod demo {
    use std::convert::Infallible;
    use std::path::PathBuf;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, OnceLock};
    use std::task::{Context, Poll};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use axum::body::Body;
    use bytes::Bytes;
    use http::{Response, StatusCode};
    use http_body::{Body as HttpBody, Frame};
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::{mpsc, oneshot};

    use kastron::{
        AccessPolicy, ApiOk, AuditOperation, DrainOutcome, JsonlFileAuditSink, KastronApp,
        KastronAppBuilder, KastronError, KastronModule, KastronServer, ModuleContext, ModuleFuture,
        ReloadConfig, RouteSpec, ServiceKey, SnapshotCandidate, SnapshotPublisher, SnapshotVersion,
    };

    const SVC_CONFIG: &[ServiceKey] = &[ServiceKey::named("demo.config")];
    const SVC_GREETER: &[ServiceKey] = &[ServiceKey::named("demo.greeter")];

    /// 由 `GreeterModule::on_init` 构造并注册为 `demo.greeter` 的真实业务服务，供路由直接消费。
    #[derive(Debug)]
    struct GreeterService {
        release: &'static str,
        greeting: String,
    }

    struct ChannelBody {
        rx: mpsc::Receiver<Bytes>,
    }

    impl HttpBody for ChannelBody {
        type Data = Bytes;
        type Error = Infallible;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            match self.rx.poll_recv(cx) {
                Poll::Ready(Some(chunk)) => Poll::Ready(Some(Ok(Frame::data(chunk)))),
                Poll::Ready(None) => Poll::Ready(None),
                Poll::Pending => Poll::Pending,
            }
        }
    }

    struct TempAuditFile {
        dir: PathBuf,
        file: PathBuf,
    }

    impl TempAuditFile {
        fn new() -> Result<Self, String> {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let dir = std::env::temp_dir().join(format!(
                "kastron_hot_reload_demo_{}_{nanos}",
                std::process::id()
            ));
            std::fs::create_dir_all(&dir).map_err(|e| format!("create temp dir: {e}"))?;
            let file = dir.join("audit.jsonl");
            Ok(Self { dir, file })
        }
    }

    impl Drop for TempAuditFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    struct ConfigModule {
        banner: &'static str,
        trace: Arc<Mutex<Vec<String>>>,
        bg_stopped: Option<Arc<AtomicBool>>,
    }

    impl KastronModule for ConfigModule {
        fn name(&self) -> &'static str {
            "config"
        }

        fn provides(&self) -> &'static [ServiceKey] {
            SVC_CONFIG
        }

        fn on_init<'a>(&'a self, ctx: &'a ModuleContext) -> ModuleFuture<'a> {
            let banner = self.banner;
            let trace = Arc::clone(&self.trace);
            let bg_stopped = self.bg_stopped.clone();
            Box::pin(async move {
                trace
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .push(format!("init:config:{banner}"));
                ctx.services()
                    .register(SVC_CONFIG[0], Arc::new(banner.to_owned()))
                    .map_err(|e| KastronError::internal(e.to_string()))?;
                if let Some(flag) = bg_stopped {
                    ctx.spawn_cancellable_task("config-refresher", move |mut sig| async move {
                        sig.cancelled().await;
                        flag.store(true, Ordering::Release);
                    })
                    .map_err(|e| KastronError::internal(e.to_string()))?;
                }
                Ok(())
            })
        }

        fn on_shutdown<'a>(&'a self, _ctx: &'a ModuleContext) -> ModuleFuture<'a> {
            let banner = self.banner;
            let trace = Arc::clone(&self.trace);
            Box::pin(async move {
                trace
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .push(format!("shutdown:config:{banner}"));
                Ok(())
            })
        }
    }

    struct GreeterModule {
        release: &'static str,
        stream_rx: Arc<Mutex<Option<mpsc::Receiver<Bytes>>>>,
        greeter_slot: Arc<OnceLock<Arc<GreeterService>>>,
        trace: Arc<Mutex<Vec<String>>>,
    }

    impl KastronModule for GreeterModule {
        fn name(&self) -> &'static str {
            "greeter"
        }

        fn provides(&self) -> &'static [ServiceKey] {
            SVC_GREETER
        }

        fn requires(&self) -> &'static [ServiceKey] {
            SVC_CONFIG
        }

        fn register_routes(&self, builder: KastronAppBuilder<()>) -> KastronAppBuilder<()> {
            let greeter_slot = Arc::clone(&self.greeter_slot);
            let mut b = builder.route(
                RouteSpec::get("demo.version", "/version", AccessPolicy::public()),
                move || {
                    let slot = Arc::clone(&greeter_slot);
                    async move {
                        let svc = slot.get().ok_or_else(|| {
                            KastronError::internal("demo.greeter service not initialized")
                        })?;
                        Ok::<_, KastronError>(ApiOk::new(json!({
                            "release": svc.release,
                            "greeting": svc.greeting,
                        })))
                    }
                },
            );

            if self
                .stream_rx
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .is_some()
            {
                let rx_slot = Arc::clone(&self.stream_rx);
                b = b.route(
                    RouteSpec::get("demo.stream", "/stream", AccessPolicy::public()),
                    move || {
                        let rx_slot = Arc::clone(&rx_slot);
                        async move {
                            let rx = rx_slot
                                .lock()
                                .unwrap_or_else(|p| p.into_inner())
                                .take()
                                .expect("demo /stream handles single slow stream");
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "text/plain; charset=utf-8")
                                .body(Body::new(ChannelBody { rx }))
                                .expect("build stream response")
                        }
                    },
                );
            }
            b
        }

        fn on_init<'a>(&'a self, ctx: &'a ModuleContext) -> ModuleFuture<'a> {
            let release = self.release;
            let greeter_slot = Arc::clone(&self.greeter_slot);
            let trace = Arc::clone(&self.trace);
            Box::pin(async move {
                let cfg: Arc<String> = ctx
                    .services()
                    .require(SVC_CONFIG[0])
                    .map_err(|e| KastronError::internal(e.to_string()))?;
                let svc = Arc::new(GreeterService {
                    release,
                    greeting: format!("hello from {release} (config={cfg})"),
                });
                ctx.services()
                    .register(SVC_GREETER[0], svc)
                    .map_err(|e| KastronError::internal(e.to_string()))?;
                let delivered: Arc<GreeterService> = ctx
                    .services()
                    .require(SVC_GREETER[0])
                    .map_err(|e| KastronError::internal(e.to_string()))?;
                let _ = greeter_slot.set(delivered);
                trace
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .push(format!("init:greeter:{release}"));
                Ok(())
            })
        }

        fn on_shutdown<'a>(&'a self, _ctx: &'a ModuleContext) -> ModuleFuture<'a> {
            let release = self.release;
            let trace = Arc::clone(&self.trace);
            Box::pin(async move {
                trace
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .push(format!("shutdown:greeter:{release}"));
                Ok(())
            })
        }
    }

    fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
        haystack.windows(needle.len()).position(|w| w == needle)
    }

    async fn http_get_body(addr: std::net::SocketAddr, path: &str) -> Result<String, String> {
        let mut stream = TcpStream::connect(addr)
            .await
            .map_err(|e| format!("connect {addr}: {e}"))?;
        let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| format!("write request: {e}"))?;
        stream.flush().await.map_err(|e| format!("flush: {e}"))?;
        let mut raw = Vec::new();
        stream
            .read_to_end(&mut raw)
            .await
            .map_err(|e| format!("read response: {e}"))?;
        let text = String::from_utf8_lossy(&raw).into_owned();
        if !text.starts_with("HTTP/1.1 200 OK") {
            return Err(format!("unexpected HTTP status on {path}: {text}"));
        }
        let Some((_, body)) = text.split_once("\r\n\r\n") else {
            return Err(format!("malformed HTTP response on {path}"));
        };
        Ok(body.to_owned())
    }

    fn build_candidate(
        release: &'static str,
        stream_rx: Option<mpsc::Receiver<Bytes>>,
        trace: Arc<Mutex<Vec<String>>>,
        bg_stopped: Option<Arc<AtomicBool>>,
        reason: &'static str,
    ) -> SnapshotCandidate {
        SnapshotCandidate::new(KastronApp::builder())
            .with_module(GreeterModule {
                release,
                stream_rx: Arc::new(Mutex::new(stream_rx)),
                greeter_slot: Arc::new(OnceLock::new()),
                trace: Arc::clone(&trace),
            })
            .with_module(ConfigModule {
                banner: release,
                trace,
                bg_stopped,
            })
            .with_reason(reason)
    }

    pub async fn run() -> Result<(), String> {
        let temp = TempAuditFile::new()?;
        let (sink, init_report) = JsonlFileAuditSink::open_and_recover(&temp.file)
            .await
            .map_err(|e| format!("open audit sink: {e}"))?;
        if !init_report.is_clean() || init_report.valid_event_count != 0 {
            return Err(format!("fresh audit file must be clean: {init_report:?}"));
        }

        let trace = Arc::new(Mutex::new(Vec::new()));
        let v1_bg_stopped = Arc::new(AtomicBool::new(false));
        let (v1_stream_tx, v1_stream_rx) = mpsc::channel::<Bytes>(8);
        let config = ReloadConfig::new()
            .with_drain_timeout(Duration::from_millis(160))
            .with_force_cancel_grace(Duration::from_millis(400))
            .with_module_shutdown_timeout(Duration::from_millis(400));

        let publisher = Arc::new(
            SnapshotPublisher::bootstrap(
                build_candidate(
                    "v1",
                    Some(v1_stream_rx),
                    Arc::clone(&trace),
                    Some(Arc::clone(&v1_bg_stopped)),
                    "initial v1 release",
                ),
                Arc::new(sink.clone()),
                config,
            )
            .await
            .map_err(|e| format!("bootstrap v1: {e}"))?,
        );
        let v1_snap = publisher.current_snapshot();
        if !v1_snap.services().is_frozen() {
            return Err("published snapshot service container must be frozen".to_owned());
        }
        let v1_greeter = v1_snap
            .services()
            .require::<GreeterService>(SVC_GREETER[0])
            .map_err(|e| format!("v1 demo.greeter missing: {e}"))?;
        if v1_greeter.release != "v1" {
            return Err(format!("unexpected v1 greeter service: {v1_greeter:?}"));
        }

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("bind loopback: {e}"))?;
        let addr = listener
            .local_addr()
            .map_err(|e| format!("local_addr: {e}"))?;
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let server_task = tokio::spawn(
            KastronServer::new_reloadable(listener, publisher.service())
                .drain_timeout(Duration::from_secs(2))
                .run_with_graceful_shutdown(async move {
                    let _ = shutdown_rx.await;
                }),
        );

        // Step 1: 验证 v1 正常响应且路由真实消费了 `demo.greeter` 服务。
        let v1_body = http_get_body(addr, "/version").await?;
        if !v1_body.contains("hello from v1 (config=v1)") {
            return Err(format!("expected v1 greeter body, got {v1_body}"));
        }

        // Step 2: 打开 v1 真实 TCP 慢流并在流存活期间热发布 v2。
        let mut slow_stream = TcpStream::connect(addr)
            .await
            .map_err(|e| format!("connect slow stream: {e}"))?;
        slow_stream
            .write_all(b"GET /stream HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .map_err(|e| format!("write slow stream req: {e}"))?;
        slow_stream
            .flush()
            .await
            .map_err(|e| format!("flush slow stream req: {e}"))?;

        v1_stream_tx
            .send(Bytes::from_static(b"v1-open\n"))
            .await
            .map_err(|_| "send v1-open failed".to_owned())?;
        let mut wire_bytes = Vec::new();
        let mut chunk = [0u8; 512];
        tokio::time::timeout(Duration::from_secs(2), async {
            while find_subslice(&wire_bytes, b"v1-open\n").is_none() {
                let n = slow_stream
                    .read(&mut chunk)
                    .await
                    .map_err(|e| format!("read v1-open: {e}"))?;
                if n == 0 {
                    return Err("v1 slow stream closed before v1-open".to_owned());
                }
                wire_bytes.extend_from_slice(&chunk[..n]);
            }
            Ok::<(), String>(())
        })
        .await
        .map_err(|_| "timeout reading v1-open".to_owned())??;

        if v1_snap.active_leases() != 1 {
            return Err(format!(
                "expected 1 active v1 lease, got {}",
                v1_snap.active_leases()
            ));
        }

        let h2 = publisher
            .publish(build_candidate(
                "v2",
                None,
                Arc::clone(&trace),
                None,
                "upgrade to v2",
            ))
            .await
            .map_err(|e| format!("publish v2: {e}"))?;
        if h2.version != SnapshotVersion::new(2) {
            return Err(format!("expected v2, got {}", h2.version));
        }

        // 新请求立即命中 v2，此后才向旧流发送切换后分块并读取确认。
        let v2_body = http_get_body(addr, "/version").await?;
        if !v2_body.contains("hello from v2 (config=v2)") {
            return Err(format!("expected v2 greeter body, got {v2_body}"));
        }
        v1_stream_tx
            .send(Bytes::from_static(b"v1-after-switch\n"))
            .await
            .map_err(|_| "send v1-after-switch failed".to_owned())?;
        tokio::time::timeout(Duration::from_secs(2), async {
            while find_subslice(&wire_bytes, b"v1-after-switch\n").is_none() {
                let n = slow_stream
                    .read(&mut chunk)
                    .await
                    .map_err(|e| format!("read v1-after-switch: {e}"))?;
                if n == 0 {
                    return Err("v1 slow stream closed before v1-after-switch".to_owned());
                }
                wire_bytes.extend_from_slice(&chunk[..n]);
            }
            Ok::<(), String>(())
        })
        .await
        .map_err(|_| "timeout reading v1-after-switch".to_owned())??;

        // 排空超时触发强制取消：严格校验读任务在限时内结束且未收到正常 `0\r\n\r\n` 终帧。
        let consumer = tokio::spawn(async move {
            let mut trailing = Vec::new();
            let mut sink_buf = [0u8; 512];
            loop {
                match slow_stream.read(&mut sink_buf).await {
                    Ok(0) => break,
                    Ok(n) => trailing.extend_from_slice(&sink_buf[..n]),
                    Err(_) => break,
                }
            }
            trailing
        });

        let drain_v1 = tokio::time::timeout(Duration::from_secs(3), h2.wait_drain())
            .await
            .map_err(|_| "timeout waiting for v1 forced drain".to_owned())?;
        let trailing = tokio::time::timeout(Duration::from_secs(2), consumer)
            .await
            .map_err(|_| "slow stream reader task timed out after forced cancel".to_owned())?
            .map_err(|e| format!("slow stream reader task join failed: {e}"))?;
        wire_bytes.extend_from_slice(&trailing);
        if find_subslice(&wire_bytes, b"\r\n0\r\n\r\n").is_some() {
            return Err(
                "forced-cancelled slow stream unexpectedly emitted clean 0\\r\\n\\r\\n chunk terminator"
                    .to_owned(),
            );
        }
        drop(v1_stream_tx);

        match drain_v1.outcome {
            DrainOutcome::TimedOutForced {
                active_at_timeout: 1,
                remaining_after_grace: 0,
            } => {}
            other => return Err(format!("unexpected v1 drain outcome: {other:?}")),
        }
        if drain_v1.module_shutdown_deferred
            || !drain_v1.audit_persisted
            || drain_v1.pending_audit_events != 0
            || !v1_bg_stopped.load(Ordering::Acquire)
            || v1_snap.active_leases() != 0
            || v1_snap.active_task_count() != 0
        {
            return Err(format!(
                "v1 supervised background task, audit, or lease not cleanly reclaimed: {drain_v1:?}"
            ));
        }

        // Step 3: 回切 v1 规格作为单调递增的新版本 v3。
        let h3 = publisher
            .rollback_to_spec(build_candidate(
                "v1-restored",
                None,
                Arc::clone(&trace),
                None,
                "rollback to v1 spec as v3",
            ))
            .await
            .map_err(|e| format!("rollback v3: {e}"))?;
        if h3.version != SnapshotVersion::new(3) {
            return Err(format!("expected rollback v3, got {}", h3.version));
        }
        let drain_v2 = h3.wait_drain().await;
        if drain_v2.outcome != DrainOutcome::Clean {
            return Err(format!(
                "expected clean v2 drain, got {:?}",
                drain_v2.outcome
            ));
        }
        let v3_body = http_get_body(addr, "/version").await?;
        if !v3_body.contains("hello from v1-restored (config=v1-restored)") {
            return Err(format!("expected v1-restored greeter body, got {v3_body}"));
        }

        // Step 4: 优雅停机 + JSONL 有界离线恢复与流式审计事件核对。
        let _ = shutdown_tx.send(());
        server_task
            .await
            .map_err(|e| format!("server join: {e}"))?
            .map_err(|e| format!("server error: {e}"))?;
        let final_drain = publisher.shutdown().await;
        if final_drain.outcome != DrainOutcome::Clean
            || final_drain.module_shutdown.shutdown_order != vec!["greeter", "config"]
            || !final_drain.audit_persisted
            || final_drain.pending_audit_events != 0
        {
            return Err(format!("unexpected final shutdown: {final_drain:?}"));
        }
        drop(publisher);
        drop(sink);

        let recovery = JsonlFileAuditSink::recover_and_verify_path(&temp.file)
            .await
            .map_err(|e| format!("audit recover: {e}"))?;
        let events = JsonlFileAuditSink::read_events_from_path(&temp.file, 256)
            .await
            .map_err(|e| format!("audit read events: {e}"))?;
        if !recovery.is_clean()
            || events.len() as u64 != recovery.valid_event_count
            || !events
                .iter()
                .any(|e| e.operation == AuditOperation::Rollback && e.target_version == Some(3))
        {
            return Err(format!(
                "unexpected audit recovery: report={recovery:?}, read_count={}",
                events.len()
            ));
        }
        for pair in events.windows(2) {
            if pair[0].seq >= pair[1].seq {
                return Err(format!(
                    "non-monotonic audit sequence in recovery: {} -> {}",
                    pair[0].seq, pair[1].seq
                ));
            }
        }

        println!(
            "hot_reload_demo ok: v1 -> v2 (forced slow-stream drain) -> v3 (rollback), audit_events={}, last_seq={:?}, shutdown_order={:?}",
            recovery.valid_event_count,
            recovery.last_valid_seq,
            final_drain.module_shutdown.shutdown_order
        );
        Ok(())
    }
}
