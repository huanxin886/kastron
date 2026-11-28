//! Kastron M0 vs 等价原生 Axum 同机性能对比基线（`--release` + 协议等价预检 + 交替多轮 Keep-Alive 压测）。
//!
//! 两端均在完成路由与策略构建并监听就绪后才输出 `READY`，压测前以同一组协议用例校验等价行为，
//! 并在 3 轮交替运行（32 Keep-Alive 连接，静默 stdout）后统计各轮与中位/均值吞吐、分位延迟与 RSS。

mod axum_equiv;

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write as _};
use std::net::SocketAddr;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Request, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1 as client_http1;
use hyper_util::rt::TokioIo;
#[cfg(target_os = "windows")]
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

use axum_equiv::{
    BENCH_TOKEN, EchoReq, MAX_BODY_BYTES, MAX_CONCURRENCY, serve_axum, validate_echo_payload,
};
use kastron::{
    AccessPolicy, ApiOk, KastronApp, KastronError, KastronResult, KastronServer, RouteGroup,
    RouteSpec, StaticTokenVerifier, ValidJson, VerifiedCaller,
};

const WORKER_CONNECTIONS: usize = 32;
const WARMUP_PER_WORKER: usize = 150;
const MEASURED_PER_WORKER: usize = 1_500;
const DEFAULT_ROUNDS: usize = 3;

async fn kastron_echo(
    caller: VerifiedCaller,
    ValidJson(req): ValidJson<EchoReq>,
) -> KastronResult<ApiOk<axum_equiv::EchoResp>> {
    let resp = validate_echo_payload(caller.subject(), &req)
        .map_err(KastronError::unprocessable_entity)?;
    Ok(ApiOk::new(resp))
}

async fn kastron_inspect_headers(headers: HeaderMap) -> ApiOk<Value> {
    let mut map = BTreeMap::new();
    for (k, v) in &headers {
        map.insert(
            k.as_str().to_owned(),
            v.to_str().unwrap_or("<non-utf8>").to_owned(),
        );
    }
    ApiOk::new(json!({ "headers": map }))
}

fn build_kastron_app() -> KastronApp {
    let verifier = StaticTokenVerifier::bearer("bearer").with_token(BENCH_TOKEN, "bench-client");
    let group = RouteGroup::new("/api/v1")
        .route(
            RouteSpec::post("api.v1.echo", "/echo", AccessPolicy::protected("bearer")),
            kastron_echo,
        )
        .route(
            RouteSpec::get(
                "api.v1.inspect",
                "/inspect-headers",
                AccessPolicy::protected("bearer"),
            ),
            kastron_inspect_headers,
        );
    KastronApp::builder()
        .max_body_bytes(MAX_BODY_BYTES)
        .max_concurrency(MAX_CONCURRENCY)
        .auth_verifier("bearer", verifier)
        .group(group)
        .build()
        .expect("kastron bench app build")
}

async fn serve_kastron() {
    let app = build_kastron_app();
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind kastron");
    let addr = listener.local_addr().expect("local addr");
    let (tx, rx) = oneshot::channel::<()>();
    spawn_stdin_shutdown(tx);

    // 与原生 Axum 对照端完全对称：先构建应用并绑定监听，就绪瞬间再输出 READY。
    println!("READY {addr}");
    let _ = std::io::stdout().flush();

    KastronServer::new(listener, app)
        .drain_timeout(Duration::from_secs(2))
        .run_with_graceful_shutdown(async move {
            let _ = rx.await;
        })
        .await
        .expect("kastron server run");
}

fn spawn_stdin_shutdown(tx: oneshot::Sender<()>) {
    tokio::spawn(async move {
        let mut stdin = tokio::io::stdin();
        let mut buf = [0u8; 16];
        while let Ok(n) = stdin.read(&mut buf).await {
            if n == 0 {
                break;
            }
        }
        let _ = tx.send(());
    });
}

#[derive(Clone)]
struct RoundResult {
    round: usize,
    name: &'static str,
    elapsed_secs: f64,
    rps: f64,
    p50_us: f64,
    p95_us: f64,
    p99_us: f64,
    rss_idle_mib: Option<f64>,
    rss_post_mib: Option<f64>,
    rss_peak_mib: Option<f64>,
}

struct ServerProcess {
    child: Child,
    addr: SocketAddr,
}

impl ServerProcess {
    fn shutdown(mut self) {
        drop(self.child.stdin.take());
        let _ = self.child.wait();
    }
}

fn spawn_server_child(role_flag: &str) -> ServerProcess {
    let exe = std::env::current_exe().expect("current exe path");
    let mut child = Command::new(exe)
        .arg(role_flag)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn server subprocess");

    let stdout = child.stdout.take().expect("child stdout");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader.read_line(&mut line).expect("read READY line");
    let addr_str = line
        .trim()
        .strip_prefix("READY ")
        .expect("expected READY <addr> line from server");
    let addr: SocketAddr = addr_str.parse().expect("valid server SocketAddr");

    ServerProcess { child, addr }
}

#[cfg(target_os = "windows")]
#[derive(Deserialize)]
struct WinMemSample {
    #[serde(rename = "WorkingSet64")]
    working_set_bytes: u64,
    #[serde(rename = "PeakWorkingSet64")]
    peak_working_set_bytes: u64,
}

fn sample_process_rss_mib(pid: u32) -> Option<(f64, f64)> {
    #[cfg(target_os = "windows")]
    {
        let cmd = format!(
            "Get-Process -Id {pid} | Select-Object WorkingSet64, PeakWorkingSet64 | ConvertTo-Json -Compress"
        );
        let output = Command::new("pwsh")
            .args(["-NoProfile", "-Command", &cmd])
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let sample: WinMemSample = serde_json::from_slice(&output.stdout).ok()?;
        let mib = 1024.0 * 1024.0;
        Some((
            sample.working_set_bytes as f64 / mib,
            sample.peak_working_set_bytes as f64 / mib,
        ))
    }

    #[cfg(target_os = "linux")]
    {
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
        let mut rss_kib = None;
        let mut peak_kib = None;
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                rss_kib = rest.split_whitespace().next()?.parse::<f64>().ok();
            } else if let Some(rest) = line.strip_prefix("VmHWM:") {
                peak_kib = rest.split_whitespace().next()?.parse::<f64>().ok();
            }
        }
        rss_kib.map(|r| (r / 1024.0, peak_kib.unwrap_or(r) / 1024.0))
    }

    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        let _ = pid;
        None
    }
}

async fn send_raw_http_once(
    tag: &str,
    addr: SocketAddr,
    raw_req: &[u8],
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let stream = TcpStream::connect(addr)
        .await
        .unwrap_or_else(|e| panic!("[{tag}] connect parity: {e}"));
    let (mut rd, mut wr) = stream.into_split();
    let payload = raw_req.to_vec();
    // 并发写请求与读响应，避免服务端在读到超限 Content-Length 立即回 413 并关连接时因客户端尚未进入 read 而触发 Windows RST (10053)。
    let writer = tokio::spawn(async move {
        let _ = wr.write_all(&payload).await;
        let _ = wr.flush().await;
        wr
    });

    let mut raw = Vec::new();
    let mut tmp = [0u8; 2048];
    let head_end = loop {
        if let Some(p) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break p;
        }
        let n = rd.read(&mut tmp).await.unwrap_or_else(|e| {
            panic!("[{tag}] read parity head (already got {}B): {e}", raw.len())
        });
        assert!(n > 0, "[{tag}] EOF before response head");
        raw.extend_from_slice(&tmp[..n]);
    };

    let head_str = std::str::from_utf8(&raw[..head_end]).expect("utf8 head");
    let mut lines = head_str.split("\r\n");
    let code: u16 = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .expect("status code");
    let status = StatusCode::from_u16(code).expect("valid status");

    let mut headers = HeaderMap::new();
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            let hn = http::HeaderName::from_bytes(k.trim().as_bytes())
                .unwrap_or_else(|e| panic!("[{tag}] invalid response header name {k:?}: {e}"));
            let hv = HeaderValue::from_bytes(v.trim().as_bytes())
                .unwrap_or_else(|e| panic!("[{tag}] invalid response header value {v:?}: {e}"));
            headers.append(hn, hv);
        }
    }

    let mut body = raw[head_end + 4..].to_vec();
    let mut cl_values = headers.get_all(header::CONTENT_LENGTH).iter();
    if let Some(first_cl) = cl_values.next() {
        let cl = first_cl
            .to_str()
            .ok()
            .and_then(|s| s.trim().parse::<usize>().ok())
            .unwrap_or_else(|| {
                panic!("[{tag}] malformed Content-Length header value: {first_cl:?}")
            });
        for extra_cl in cl_values {
            let extra = extra_cl
                .to_str()
                .ok()
                .and_then(|s| s.trim().parse::<usize>().ok())
                .unwrap_or_else(|| {
                    panic!("[{tag}] malformed duplicate Content-Length header value: {extra_cl:?}")
                });
            assert_eq!(
                extra, cl,
                "[{tag}] conflicting Content-Length headers: {cl} vs {extra}"
            );
        }
        while body.len() < cl {
            let n = rd.read(&mut tmp).await.expect("read parity body");
            assert!(n > 0, "[{tag}] premature EOF before Content-Length={cl}");
            body.extend_from_slice(&tmp[..n]);
        }
        // 不得截断多余字节：若有额外尾部字节必须立即暴露协议分帧不一致错误。
        assert_eq!(
            body.len(),
            cl,
            "[{tag}] response contained {} unexpected trailing bytes beyond Content-Length={cl}",
            body.len().saturating_sub(cl)
        );
        let mut eof_buf = [0u8; 64];
        match rd.read(&mut eof_buf).await {
            Ok(0) | Err(_) => {}
            Ok(n) => panic!("[{tag}] unexpected {n} trailing bytes after response body"),
        }
    } else {
        while let Ok(n) = rd.read(&mut tmp).await {
            if n == 0 {
                break;
            }
            body.extend_from_slice(&tmp[..n]);
        }
    }

    writer.abort();
    (status, headers, body)
}

async fn verify_server_parity(label: &str, addr: SocketAddr) {
    // 1. 200 OK
    let ok_body = br#"{"message":"parity","repeat":2}"#;
    let ok_req = format!(
        "POST /api/v1/echo HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {BENCH_TOKEN}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        ok_body.len()
    );
    let mut req1 = ok_req.into_bytes();
    req1.extend_from_slice(ok_body);
    let (s200, h200, b200) = send_raw_http_once(&format!("{label}/200"), addr, &req1).await;
    assert_eq!(s200, StatusCode::OK, "{label} 200");
    assert!(h200.contains_key("x-request-id"), "{label} 200 req_id");
    let j200: Value = serde_json::from_slice(&b200).unwrap();
    assert_eq!(j200["echoed"], "parity parity");
    assert_eq!(j200["caller"], "bench-client");

    // 2. 401 Unauthorized
    let (s401, h401, b401) = send_raw_http_once(
        &format!("{label}/401"),
        addr,
        b"POST /api/v1/echo HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
    )
    .await;
    assert_eq!(s401, StatusCode::UNAUTHORIZED, "{label} 401");
    assert!(
        h401.contains_key(header::WWW_AUTHENTICATE),
        "{label} 401 WWW-Authenticate"
    );
    assert!(h401.contains_key("x-request-id"), "{label} 401 req_id");
    let j401: Value = serde_json::from_slice(&b401).unwrap();
    assert_eq!(j401["error"]["code"], "unauthorized");

    // 3. 422 Unprocessable Entity
    let bad_repeat = br#"{"message":"parity","repeat":9}"#;
    let mut req422 = format!(
        "POST /api/v1/echo HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {BENCH_TOKEN}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        bad_repeat.len()
    )
    .into_bytes();
    req422.extend_from_slice(bad_repeat);
    let (s422, h422, b422) = send_raw_http_once(&format!("{label}/422"), addr, &req422).await;
    assert_eq!(s422, StatusCode::UNPROCESSABLE_ENTITY, "{label} 422");
    assert!(h422.contains_key("x-request-id"));
    let j422: Value = serde_json::from_slice(&b422).unwrap();
    assert_eq!(j422["error"]["code"], "unprocessable_entity");

    // 4. 400 歧义 URI、#fragment、缺失 Host 与 TE+CL 冲突
    for (tag, raw) in [
        ("dotdot", b"POST /api/v1/../v1/echo HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".as_slice()),
        ("fragment", b"POST /api/v1/echo#frag HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".as_slice()),
        ("no_host", b"POST /api/v1/echo HTTP/1.1\r\nConnection: close\r\n\r\n".as_slice()),
        ("te_cl_num", b"POST /api/v1/echo HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\nConnection: close\r\n\r\n0\r\n\r\n".as_slice()),
        ("te_cl_abc", b"POST /api/v1/echo HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nContent-Length: abc\r\nConnection: close\r\n\r\n0\r\n\r\n".as_slice()),
    ] {
        let (s400, h400, b400) = send_raw_http_once(&format!("{label}/400/{tag}"), addr, raw).await;
        assert_eq!(s400, StatusCode::BAD_REQUEST, "{label} 400 ({tag})");
        assert!(h400.contains_key("x-request-id"));
        let j400: Value = serde_json::from_slice(&b400).unwrap();
        assert_eq!(j400["error"]["code"], "bad_request");
    }

    // 4b. 415 RFC 6838 严格 MIME 拒绝通配子类型 application/*+json
    let wild_mime_req = format!(
        "POST /api/v1/echo HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {BENCH_TOKEN}\r\nContent-Type: application/*+json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
    );
    let (s415, h415, b415) = send_raw_http_once(
        &format!("{label}/415_wildcard"),
        addr,
        wild_mime_req.as_bytes(),
    )
    .await;
    assert_eq!(s415, StatusCode::UNSUPPORTED_MEDIA_TYPE, "{label} 415");
    assert!(h415.contains_key("x-request-id"));
    let j415: Value = serde_json::from_slice(&b415).unwrap();
    assert_eq!(j415["error"]["code"], "unsupported_media_type");

    // 5. 413 超限（定长与分块均拒绝）
    let over_len = MAX_BODY_BYTES + 128;
    let mut req413 = format!(
        "POST /api/v1/echo HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {BENCH_TOKEN}\r\nContent-Type: application/json\r\nContent-Length: {over_len}\r\nConnection: close\r\n\r\n"
    )
    .into_bytes();
    req413.resize(req413.len() + over_len, b'a');
    let (s413, h413, b413) = send_raw_http_once(&format!("{label}/413_fixed"), addr, &req413).await;
    assert_eq!(s413, StatusCode::PAYLOAD_TOO_LARGE, "{label} 413 fixed");
    assert!(h413.contains_key("x-request-id"));
    let j413: Value = serde_json::from_slice(&b413).unwrap();
    assert_eq!(j413["error"]["code"], "payload_too_large");

    let chunk_data = "b".repeat(over_len);
    let req413_chunk = format!(
        "POST /api/v1/echo HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {BENCH_TOKEN}\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{chunk_data}\r\n0\r\n\r\n",
        over_len
    );
    let (s413c, _, b413c) = send_raw_http_once(
        &format!("{label}/413_chunked"),
        addr,
        req413_chunk.as_bytes(),
    )
    .await;
    assert_eq!(s413c, StatusCode::PAYLOAD_TOO_LARGE, "{label} 413 chunked");
    let j413c: Value = serde_json::from_slice(&b413c).unwrap();
    assert_eq!(j413c["error"]["code"], "payload_too_large");

    // 6. 伪造身份、来源 IP 转发头与逐跳头剥离
    let spoof_req = format!(
        "GET /api/v1/inspect-headers HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {BENCH_TOKEN}\r\nX-Forwarded-For: 203.0.113.5\r\nX-Real-IP: 203.0.113.5\r\nX-Client-IP: 203.0.113.5\r\nTrue-Client-IP: 203.0.113.5\r\nCF-Connecting-IP: 203.0.113.5\r\nx-kastron-user: admin\r\nx-forwarded-user: evil\r\nx-forwarded-client-cert: cert\r\nx-amzn-oidc-id: oidc\r\ncf-access-jwt: cf\r\nConnection: close, x-hop-secret\r\nx-hop-secret: drop\r\nx-safe-header: keep\r\n\r\n"
    );
    let (s_hdr, _, b_hdr) =
        send_raw_http_once(&format!("{label}/headers"), addr, spoof_req.as_bytes()).await;
    assert_eq!(s_hdr, StatusCode::OK, "{label} header inspect");
    let hdrs = serde_json::from_slice::<Value>(&b_hdr).unwrap()["headers"]
        .as_object()
        .cloned()
        .unwrap();
    for forbidden in [
        "x-forwarded-for",
        "x-real-ip",
        "x-client-ip",
        "true-client-ip",
        "cf-connecting-ip",
        "x-kastron-user",
        "x-forwarded-user",
        "x-forwarded-client-cert",
        "x-amzn-oidc-id",
        "cf-access-jwt",
        "x-hop-secret",
    ] {
        assert!(
            !hdrs.contains_key(forbidden),
            "{label} failed to strip {forbidden}"
        );
    }
    assert_eq!(hdrs.get("x-safe-header").unwrap(), "keep");
}

async fn run_protocol_parity_preflight() {
    let k_srv = spawn_server_child("--serve-kastron");
    verify_server_parity("Kastron M0", k_srv.addr).await;
    k_srv.shutdown();

    let a_srv = spawn_server_child("--serve-axum");
    verify_server_parity("Native Axum (equiv policy)", a_srv.addr).await;
    a_srv.shutdown();
}

async fn run_keepalive_worker(addr: SocketAddr, iters: usize, record: bool) -> Vec<u64> {
    let stream = TcpStream::connect(addr).await.expect("connect worker");
    let _ = stream.set_nodelay(true);
    let (mut sender, conn) = client_http1::handshake(TokioIo::new(stream))
        .await
        .expect("HTTP/1.1 keep-alive handshake");
    let driver = tokio::spawn(async move {
        let _ = conn.await;
    });

    let auth_val = HeaderValue::from_str(&format!("Bearer {BENCH_TOKEN}")).unwrap();
    let ctype_val = HeaderValue::from_static("application/json");
    let host_val = HeaderValue::from_static("127.0.0.1");
    let payload = Bytes::from_static(br#"{"message":"kastron-bench-msg","repeat":3}"#);
    let mut latencies_ns = if record {
        Vec::with_capacity(iters)
    } else {
        Vec::new()
    };

    for _ in 0..iters {
        sender.ready().await.expect("sender ready");
        let mut req = Request::new(Full::new(payload.clone()));
        *req.method_mut() = http::Method::POST;
        *req.uri_mut() = http::Uri::from_static("/api/v1/echo");
        let hdrs = req.headers_mut();
        hdrs.insert(header::HOST, host_val.clone());
        hdrs.insert(header::AUTHORIZATION, auth_val.clone());
        hdrs.insert(header::CONTENT_TYPE, ctype_val.clone());

        let t0 = Instant::now();
        let res = sender.send_request(req).await.expect("send request");
        assert_eq!(res.status(), StatusCode::OK);
        assert!(res.headers().contains_key("x-request-id"));
        let body = res
            .into_body()
            .collect()
            .await
            .expect("collect response")
            .to_bytes();
        let dt = t0.elapsed().as_nanos() as u64;
        assert!(!body.is_empty());
        if record {
            latencies_ns.push(dt);
        }
    }

    drop(sender);
    let _ = driver.await;
    latencies_ns
}

fn percentile(sorted_ns: &[u64], pct: f64) -> f64 {
    if sorted_ns.is_empty() {
        return 0.0;
    }
    let idx = ((sorted_ns.len() - 1) as f64 * pct).round() as usize;
    sorted_ns[idx] as f64 / 1_000.0
}

async fn bench_target(round: usize, name: &'static str, role_flag: &str) -> RoundResult {
    let srv = spawn_server_child(role_flag);
    let pid = srv.child.id();
    let rss_idle_mib = sample_process_rss_mib(pid).map(|(ws, _)| ws);

    let mut warmup_tasks = Vec::with_capacity(WORKER_CONNECTIONS);
    for _ in 0..WORKER_CONNECTIONS {
        warmup_tasks.push(tokio::spawn(run_keepalive_worker(
            srv.addr,
            WARMUP_PER_WORKER,
            false,
        )));
    }
    for t in warmup_tasks {
        let _ = t.await.expect("warmup join");
    }

    let start = Instant::now();
    let mut tasks = Vec::with_capacity(WORKER_CONNECTIONS);
    for _ in 0..WORKER_CONNECTIONS {
        tasks.push(tokio::spawn(run_keepalive_worker(
            srv.addr,
            MEASURED_PER_WORKER,
            true,
        )));
    }
    let total_requests = WORKER_CONNECTIONS * MEASURED_PER_WORKER;
    let mut all_lat = Vec::with_capacity(total_requests);
    for t in tasks {
        all_lat.extend(t.await.expect("bench join"));
    }
    let elapsed_secs = start.elapsed().as_secs_f64();
    let post_rss = sample_process_rss_mib(pid);
    srv.shutdown();

    all_lat.sort_unstable();
    RoundResult {
        round,
        name,
        elapsed_secs,
        rps: total_requests as f64 / elapsed_secs,
        p50_us: percentile(&all_lat, 0.50),
        p95_us: percentile(&all_lat, 0.95),
        p99_us: percentile(&all_lat, 0.99),
        rss_idle_mib,
        rss_post_mib: post_rss.map(|(ws, _)| ws),
        rss_peak_mib: post_rss.map(|(_, pk)| pk),
    }
}

fn median_f64(vals: &[f64]) -> f64 {
    let mut sorted = vals.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let mid = sorted.len() / 2;
    if sorted.len() % 2 == 1 {
        sorted[mid]
    } else {
        (sorted[mid - 1] + sorted[mid]) / 2.0
    }
}

fn mean_f64(vals: &[f64]) -> f64 {
    vals.iter().sum::<f64>() / vals.len() as f64
}

fn format_mib(val: Option<f64>) -> String {
    match val {
        Some(v) => format!("{v:.2} MiB"),
        None => "N/A".to_owned(),
    }
}

fn summarize_series(label: &str, items: &[&RoundResult]) -> (f64, f64, f64, f64, f64, f64, f64) {
    let rps: Vec<f64> = items.iter().map(|r| r.rps).collect();
    let p50: Vec<f64> = items.iter().map(|r| r.p50_us).collect();
    let p95: Vec<f64> = items.iter().map(|r| r.p95_us).collect();
    let p99: Vec<f64> = items.iter().map(|r| r.p99_us).collect();
    let idle: Vec<f64> = items.iter().filter_map(|r| r.rss_idle_mib).collect();
    let peak: Vec<f64> = items.iter().filter_map(|r| r.rss_peak_mib).collect();

    let med_rps = median_f64(&rps);
    let avg_rps = mean_f64(&rps);
    let med_p50 = median_f64(&p50);
    let med_p95 = median_f64(&p95);
    let med_p99 = median_f64(&p99);
    let med_idle = if idle.is_empty() {
        0.0
    } else {
        median_f64(&idle)
    };
    let med_peak = if peak.is_empty() {
        0.0
    } else {
        median_f64(&peak)
    };

    println!(
        "{:<28} med_RPS={:>10.1} avg_RPS={:>10.1} p50={:>7.1}us p95={:>7.1}us p99={:>7.1}us idle={:.2}MiB peak={:.2}MiB",
        label, med_rps, avg_rps, med_p50, med_p95, med_p99, med_idle, med_peak
    );
    (
        med_rps, avg_rps, med_p50, med_p95, med_p99, med_idle, med_peak,
    )
}

#[tokio::main]
async fn main() {
    match std::env::args().nth(1).as_deref() {
        Some("--serve-kastron") => {
            serve_kastron().await;
            return;
        }
        Some("--serve-axum") => {
            let (tx, rx) = oneshot::channel::<()>();
            spawn_stdin_shutdown(tx);
            serve_axum(rx).await;
            return;
        }
        _ => {}
    }

    run_protocol_parity_preflight().await;
    println!(
        "Protocol parity preflight PASSED (200 / 401 / 422 / 400 URI+Fragment+Host / 413 Fixed+Chunked / Forged Header Strip)"
    );

    let mut kastron_rounds = Vec::with_capacity(DEFAULT_ROUNDS);
    let mut axum_rounds = Vec::with_capacity(DEFAULT_ROUNDS);
    let mut timeline = Vec::with_capacity(DEFAULT_ROUNDS * 2);

    for round in 1..=DEFAULT_ROUNDS {
        if round % 2 == 1 {
            let k = bench_target(round, "Kastron M0", "--serve-kastron").await;
            let a = bench_target(round, "Native Axum (equiv policy)", "--serve-axum").await;
            timeline.push(k.clone());
            timeline.push(a.clone());
            kastron_rounds.push(k);
            axum_rounds.push(a);
        } else {
            let a = bench_target(round, "Native Axum (equiv policy)", "--serve-axum").await;
            let k = bench_target(round, "Kastron M0", "--serve-kastron").await;
            timeline.push(a.clone());
            timeline.push(k.clone());
            axum_rounds.push(a);
            kastron_rounds.push(k);
        }
    }

    println!(
        "\n=== Kastron M0 vs Native Axum (True Equivalent Policy, {DEFAULT_ROUNDS} Alternating Rounds) ==="
    );
    println!(
        "Config: {WORKER_CONNECTIONS} Keep-Alive conns | Warmup={}/round | Measured={}/round | MaxBody={} KiB",
        WORKER_CONNECTIONS * WARMUP_PER_WORKER,
        WORKER_CONNECTIONS * MEASURED_PER_WORKER,
        MAX_BODY_BYTES / 1024
    );
    println!(
        "{:<6} {:<28} {:>9} {:>11} {:>9} {:>9} {:>9} {:>11} {:>11} {:>11}",
        "Round",
        "Framework",
        "Elapsed",
        "RPS",
        "p50(us)",
        "p95(us)",
        "p99(us)",
        "RSS Idle",
        "RSS Post",
        "RSS Peak"
    );
    for r in &timeline {
        println!(
            "R{:<5} {:<28} {:>8.3}s {:>11.1} {:>9.1} {:>9.1} {:>9.1} {:>11} {:>11} {:>11}",
            r.round,
            r.name,
            r.elapsed_secs,
            r.rps,
            r.p50_us,
            r.p95_us,
            r.p99_us,
            format_mib(r.rss_idle_mib),
            format_mib(r.rss_post_mib),
            format_mib(r.rss_peak_mib)
        );
    }

    println!("\n--- Summary (Median / Mean across {DEFAULT_ROUNDS} rounds) ---");
    let k_refs: Vec<&RoundResult> = kastron_rounds.iter().collect();
    let a_refs: Vec<&RoundResult> = axum_rounds.iter().collect();
    let k_sum = summarize_series("Kastron M0", &k_refs);
    let a_sum = summarize_series("Native Axum (equiv policy)", &a_refs);
    println!(
        "Relative median RPS (Kastron / Axum): {:.1}% | Relative mean RPS: {:.1}% | Median p50 delta: {:+.1} us | Median p99 delta: {:+.1} us",
        (k_sum.0 / a_sum.0) * 100.0,
        (k_sum.1 / a_sum.1) * 100.0,
        k_sum.2 - a_sum.2,
        k_sum.4 - a_sum.4,
    );
}
