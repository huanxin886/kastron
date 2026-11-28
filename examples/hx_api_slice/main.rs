//! Kastron M1 真实 `Hx-Api` 切片对照示例（手写 Builder vs `#[kastron::get/post]` + `#[kastron::schema]` 宏）。
//!
//! 展示两套对等实现：公开 `GET /robots.txt`（原生 `text/plain`，宏侧通过 `RouteEntry::map_spec` 补充非 JSON 元数据）、
//! 公开 `GET /api/v1/health`、受保护 `POST /api/v1/echo`（`ValidatedJson` + `ApiKeyVerifier`）、显式授权挂载的
//! OpenAPI 3.1 `GET /openapi.json` & `GET /docs`，以及结构化白名单 `tracing` 日志。
//! 默认运行本地回环自检对照并干净退出；`--serve [addr] [--mode macro|builder]` 仅允许绑定回环地址
//! （`127.0.0.1` / `[::1]` / `localhost`），生产/非回环请经 TLS 终止反向代理转发至回环。

#[cfg(feature = "full")]
mod apps;

#[cfg(not(feature = "full"))]
fn main() -> std::process::ExitCode {
    eprintln!("hx_api_slice requires `--features full` (macros + openapi + auth + logging).");
    std::process::ExitCode::FAILURE
}

#[cfg(feature = "full")]
#[tokio::main]
async fn main() -> std::process::ExitCode {
    slice_demo::run().await
}

#[cfg(feature = "full")]
mod slice_demo {
    use std::collections::BTreeMap;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::process::ExitCode;
    use std::time::Duration;

    use http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
    use serde_json::{Value, json};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::oneshot;

    use crate::apps::{
        DEMO_KEY_ID, DEMO_KEY_SECRET, DEMO_SUBJECT, ROBOTS_TXT_BODY, SERVICE_NAME, SERVICE_VERSION,
        build_store, macro_based, manual, openapi_info,
    };
    use kastron::{
        KastronApp, KastronServer, LoggingConfig, REQUEST_ID_HEADER, generate_openapi,
        try_init_logging, validate_schema_examples,
    };

    const ENV_KEY_ID: &str = "KASTRON_HX_API_KEY_ID";
    const ENV_KEY_SECRET: &str = "KASTRON_HX_API_KEY_SECRET";

    struct WireReply {
        status: StatusCode,
        headers: HeaderMap,
        body: String,
    }

    #[derive(Debug, PartialEq, Eq)]
    struct NormalizedReply {
        case: &'static str,
        status: StatusCode,
        headers: BTreeMap<String, Vec<String>>,
        body: String,
    }

    fn normalize_reply(case: &'static str, reply: &WireReply) -> NormalizedReply {
        let req_id = reply
            .headers
            .get(REQUEST_ID_HEADER)
            .and_then(|v| v.to_str().ok())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| panic!("case '{case}' missing non-empty {REQUEST_ID_HEADER}"));

        let mut headers: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for name in reply.headers.keys() {
            let lower = name.as_str().to_ascii_lowercase();
            // 仅排除每次请求动态生成的 x-request-id 与按秒跳变的 HTTP date 头。
            if lower == REQUEST_ID_HEADER.as_str() || lower == "date" {
                continue;
            }
            let values = reply
                .headers
                .get_all(name)
                .iter()
                .map(|v| v.to_str().expect("ASCII header value").to_owned())
                .collect();
            headers.insert(lower, values);
        }

        let body = if let Ok(mut parsed) = serde_json::from_str::<Value>(&reply.body) {
            if let Some(err_obj) = parsed.get_mut("error").and_then(Value::as_object_mut) {
                if let Some(body_req_id) = err_obj.get("request_id").and_then(Value::as_str) {
                    assert_eq!(
                        body_req_id, req_id,
                        "case '{case}' error.request_id mismatch"
                    );
                    err_obj.insert(
                        "request_id".to_owned(),
                        Value::String("<dynamic>".to_owned()),
                    );
                }
            }
            serde_json::to_string(&parsed).expect("canonical JSON")
        } else {
            reply.body.clone()
        };

        NormalizedReply {
            case,
            status: reply.status,
            headers,
            body,
        }
    }

    async fn send_http(
        addr: SocketAddr,
        method: &str,
        target: &str,
        extra_headers: &[(&str, &str)],
        body: &[u8],
    ) -> WireReply {
        let mut stream = TcpStream::connect(addr)
            .await
            .expect("connect to local hx_api_slice");
        let mut req =
            format!("{method} {target} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n");
        if !body.is_empty() || method == "POST" {
            req.push_str(&format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                body.len()
            ));
        }
        for (k, v) in extra_headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        stream.write_all(req.as_bytes()).await.expect("write head");
        if !body.is_empty() {
            stream.write_all(body).await.expect("write body");
        }
        stream.flush().await.expect("flush request");

        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.expect("read response");
        let text = String::from_utf8(raw).expect("UTF-8 HTTP response");
        let (head, resp_body) = text.split_once("\r\n\r\n").expect("HTTP delimiter");

        let mut lines = head.split("\r\n");
        let code: u16 = lines
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse().ok())
            .expect("HTTP status code");
        let mut headers = HeaderMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.append(
                    HeaderName::from_bytes(k.trim().as_bytes()).expect("header name"),
                    HeaderValue::from_str(v.trim()).expect("header value"),
                );
            }
        }
        WireReply {
            status: StatusCode::from_u16(code).expect("status code"),
            headers,
            body: resp_body.to_owned(),
        }
    }

    async fn exercise_app(
        app: KastronApp,
        api_key: &str,
        expected_openapi: &Value,
    ) -> Vec<NormalizedReply> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        assert!(addr.ip().is_loopback(), "self-check must stay on loopback");

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let server_task = tokio::spawn(async move {
            KastronServer::new(listener, app)
                .drain_timeout(Duration::from_secs(2))
                .run_with_graceful_shutdown(async move {
                    let _ = shutdown_rx.await;
                })
                .await
        });

        let mut results = Vec::new();

        let robots = send_http(addr, "GET", "/robots.txt", &[], b"").await;
        assert_eq!(robots.status, StatusCode::OK);
        assert_eq!(
            robots.headers.get(header::CONTENT_TYPE).unwrap(),
            "text/plain; charset=utf-8"
        );
        assert_eq!(robots.body, ROBOTS_TXT_BODY);
        results.push(normalize_reply("robots", &robots));

        let health = send_http(addr, "GET", "/api/v1/health", &[], b"").await;
        assert_eq!(health.status, StatusCode::OK);
        assert_eq!(
            health.headers.get(header::CONTENT_TYPE).unwrap(),
            "application/json"
        );
        assert_eq!(
            serde_json::from_str::<Value>(&health.body).expect("health JSON"),
            json!({ "status": "ok", "service": SERVICE_NAME, "version": SERVICE_VERSION })
        );
        results.push(normalize_reply("health", &health));

        let unauth = send_http(
            addr,
            "POST",
            "/api/v1/echo",
            &[],
            br#"{"message":"hi","repeat":2}"#,
        )
        .await;
        assert_eq!(unauth.status, StatusCode::UNAUTHORIZED);
        assert!(unauth.headers.contains_key(header::WWW_AUTHENTICATE));
        results.push(normalize_reply("echo_unauth", &unauth));

        let invalid = send_http(
            addr,
            "POST",
            "/api/v1/echo",
            &[("X-API-Key", api_key)],
            br#"{"message":"hi","repeat":9}"#,
        )
        .await;
        assert_eq!(invalid.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(
            serde_json::from_str::<Value>(&invalid.body).expect("422")["error"]["code"],
            "validation_failed"
        );
        results.push(normalize_reply("echo_invalid", &invalid));

        let ok = send_http(
            addr,
            "POST",
            "/api/v1/echo",
            &[("X-API-Key", api_key)],
            br#"{"message":"kastron","repeat":2}"#,
        )
        .await;
        assert_eq!(ok.status, StatusCode::OK);
        assert_eq!(
            serde_json::from_str::<Value>(&ok.body).expect("echo ok JSON"),
            json!({ "echoed": "kastron kastron", "count": 2, "caller": DEMO_SUBJECT })
        );
        results.push(normalize_reply("echo_ok", &ok));

        let openapi = send_http(addr, "GET", "/openapi.json", &[], b"").await;
        assert_eq!(openapi.status, StatusCode::OK);
        assert_eq!(
            &serde_json::from_str::<Value>(&openapi.body).expect("openapi JSON"),
            expected_openapi,
            "mounted /openapi.json must match offline doc"
        );
        results.push(normalize_reply("openapi", &openapi));

        let docs = send_http(addr, "GET", "/docs", &[], b"").await;
        assert_eq!(docs.status, StatusCode::OK);
        assert_eq!(
            docs.headers.get(header::CONTENT_TYPE).unwrap(),
            "text/html; charset=utf-8"
        );
        assert!(
            docs.body.contains("Hx-Api Kastron M1 Slice") && docs.body.contains("/openapi.json")
        );
        results.push(normalize_reply("docs", &docs));

        let _ = shutdown_tx.send(());
        let res = server_task.await.expect("server task join");
        assert!(res.is_ok(), "server exited with error: {res:?}");
        results
    }

    async fn run_self_check() -> ExitCode {
        let _ = try_init_logging(LoggingConfig::compact().with_ansi(false));
        let (Ok(manual_store), Ok(macro_store)) = (
            build_store(DEMO_KEY_ID, DEMO_KEY_SECRET),
            build_store(DEMO_KEY_ID, DEMO_KEY_SECRET),
        ) else {
            eprintln!("hx_api_slice error: failed to initialize demo api key store");
            return ExitCode::FAILURE;
        };
        let manual_app = manual::build_app(manual_store);
        let macro_app = macro_based::build_app(macro_store);

        let info = openapi_info();
        let manual_doc = generate_openapi(&manual_app, &info);
        let macro_doc = generate_openapi(&macro_app, &info);
        assert_eq!(manual_doc["openapi"], "3.1.0");
        assert_eq!(
            manual_doc, macro_doc,
            "manual builder and proc-macro OpenAPI 3.1.0 specs must match"
        );

        let manual_summary = validate_schema_examples(&manual_app, Duration::from_secs(2))
            .expect("manual schema examples must validate");
        let macro_summary = validate_schema_examples(&macro_app, Duration::from_secs(2))
            .expect("macro schema examples must validate");
        assert_eq!(manual_summary, macro_summary);
        assert_eq!(manual_summary.checked_schemas, 4);
        assert_eq!(manual_summary.checked_examples, 4);

        let mut expected_mounted = manual_doc.clone();
        if let Some(paths) = expected_mounted["paths"].as_object_mut() {
            paths.remove("/openapi.json");
            paths.remove("/docs");
        }

        let demo_api_key = format!("{DEMO_KEY_ID}.{DEMO_KEY_SECRET}");
        let manual_out = exercise_app(manual_app, &demo_api_key, &expected_mounted).await;
        let macro_out = exercise_app(macro_app, &demo_api_key, &expected_mounted).await;
        assert_eq!(
            manual_out, macro_out,
            "manual builder and proc-macro TCP responses must match"
        );

        println!(
            "hx_api_slice self-check passed: OpenAPI 3.1.0 & {} TCP cases identical (checked_schemas={}, checked_examples={})",
            manual_out.len(),
            manual_summary.checked_schemas,
            manual_summary.checked_examples
        );
        ExitCode::SUCCESS
    }

    /// 严格仅允许绑定本地回环地址（`127.0.0.1` / `[::1]` / `localhost`），拒绝任何非回环明文 HTTP 监听。
    async fn resolve_loopback_serve_addr(raw: &str) -> Result<SocketAddr, String> {
        if let Ok(addr) = raw.parse::<SocketAddr>() {
            if !addr.ip().is_loopback() {
                return Err(format!(
                    "refusing to serve plaintext HTTP on non-loopback address {addr}: \
                     hx_api_slice --serve only permits loopback addresses (127.0.0.1, [::1], localhost). \
                     For production or non-loopback access, bind Kastron to loopback behind a TLS-terminating reverse proxy."
                ));
            }
            return Ok(addr);
        }
        if let Some((host, port_str)) = raw.rsplit_once(':') {
            if host.eq_ignore_ascii_case("localhost") {
                let port: u16 = port_str
                    .parse()
                    .map_err(|_| format!("invalid port in listen address '{raw}'"))?;
                if let Ok(mut addrs) = tokio::net::lookup_host(("localhost", port)).await {
                    if let Some(loopback) = addrs.find(|a| a.ip().is_loopback()) {
                        return Ok(loopback);
                    }
                }
                return Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
            }
        }
        Err(format!(
            "refusing listen address '{raw}': expected loopback <ip>:<port> (127.0.0.1:<port> / [::1]:<port>) or localhost:<port>. \
             For non-loopback production deployment, terminate TLS in a reverse proxy in front of loopback."
        ))
    }

    fn read_non_empty_env(name: &str) -> Option<String> {
        std::env::var(name).ok().filter(|v| !v.trim().is_empty())
    }

    pub async fn run() -> ExitCode {
        let args: Vec<String> = std::env::args().skip(1).collect();
        let (mut serve_addr, mut use_builder, mut idx) = (None, false, 0);
        while idx < args.len() {
            match args[idx].as_str() {
                "--serve" => {
                    if args
                        .get(idx + 1)
                        .is_some_and(|next| !next.starts_with("--"))
                    {
                        serve_addr = Some(args[idx + 1].clone());
                        idx += 2;
                    } else {
                        serve_addr = Some("127.0.0.1:3000".to_owned());
                        idx += 1;
                    }
                }
                "--mode" => match args.get(idx + 1).map(String::as_str) {
                    Some("macro") => {
                        use_builder = false;
                        idx += 2;
                    }
                    Some("builder") => {
                        use_builder = true;
                        idx += 2;
                    }
                    other => {
                        eprintln!(
                            "hx_api_slice error: invalid --mode {other:?} (expected 'macro' or 'builder')"
                        );
                        return ExitCode::FAILURE;
                    }
                },
                other => {
                    eprintln!("hx_api_slice error: unknown argument '{other}'");
                    return ExitCode::FAILURE;
                }
            }
        }

        let Some(raw_addr) = serve_addr else {
            return run_self_check().await;
        };

        let _ = try_init_logging(LoggingConfig::compact());
        let addr = match resolve_loopback_serve_addr(&raw_addr).await {
            Ok(a) => a,
            Err(err) => {
                eprintln!("hx_api_slice error: {err}");
                return ExitCode::FAILURE;
            }
        };

        let key_id = read_non_empty_env(ENV_KEY_ID).unwrap_or_else(|| DEMO_KEY_ID.to_owned());
        let key_secret =
            read_non_empty_env(ENV_KEY_SECRET).unwrap_or_else(|| DEMO_KEY_SECRET.to_owned());
        let store = match build_store(&key_id, &key_secret) {
            Ok(s) => s,
            Err(err) => {
                eprintln!("hx_api_slice error: {err}");
                return ExitCode::FAILURE;
            }
        };

        let app = if use_builder {
            manual::build_app(store)
        } else {
            macro_based::build_app(store)
        };
        let server = match KastronServer::bind(addr, app).await {
            Ok(srv) => srv,
            Err(err) => {
                eprintln!("hx_api_slice bind error on {addr}: {err}");
                return ExitCode::FAILURE;
            }
        };
        let bound = server.local_addr().expect("read bound addr");
        if !bound.ip().is_loopback() {
            eprintln!(
                "hx_api_slice error: refused bound non-loopback address {bound}; \
                 production deployments must place a TLS-terminating reverse proxy in front of loopback"
            );
            return ExitCode::FAILURE;
        }

        let mode_label = if use_builder { "builder" } else { "macro" };
        println!("Kastron hx_api_slice ({mode_label}) listening on http://{bound} (loopback-only)");
        if let Err(err) = server
            .run_with_graceful_shutdown(async {
                let _ = tokio::signal::ctrl_c().await;
            })
            .await
        {
            eprintln!("hx_api_slice server error: {err}");
            return ExitCode::FAILURE;
        }
        ExitCode::SUCCESS
    }
}
