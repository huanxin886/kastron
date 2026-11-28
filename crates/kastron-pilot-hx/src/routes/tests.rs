use std::io::{Read as _, Write as _};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use kastron::{
    DrainOutcome, InMemoryAuditSink, KastronServer, ReloadConfig, SnapshotPublisher,
    validate_openapi_document, validate_schema_examples,
};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

use crate::auth::{
    HxApiKeyTotpVerifier, HxAuthPolicy, TOTP_PERIOD_SECS, UnixClockFn, compute_totp_for_step,
};
use crate::config::{Profile2C2G, WalStorageConfig};
use crate::routes::{
    DEFAULT_SESSION_COOKIE_NAME, OPENAPI_SCHEME_API_KEY, OPENAPI_SCHEME_BEARER_API_KEY,
    OPENAPI_SCHEME_TOTP_TOKEN, PATH_ECHO, PATH_HEALTH_WAL, PATH_INFO_LIST, PATH_SESSION_CREATE,
    PATH_SESSION_REVOKE, PATH_SESSION_VALIDATE, PATH_YIYAN, PilotRouteConfig, PilotState,
    build_pilot_app, build_pilot_builder, build_pilot_candidate, default_pilot_catalog_items,
};
use crate::storage::{ApiKeySeed, EndpointCatalogStore, MetricsStore, SqliteWalStorage};

static ROUTE_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

struct TestTempDir {
    dir: PathBuf,
    db_path: PathBuf,
}

impl TestTempDir {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = ROUTE_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "kastron_pilot_routes_{label}_{}_{}_{}",
            std::process::id(),
            nanos,
            seq
        ));
        std::fs::create_dir_all(&dir).expect("create test temp dir");
        let db_path = dir.join("pilot_routes.db");
        Self { dir, db_path }
    }
}

impl Drop for TestTempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

struct ParsedHttp {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl ParsedHttp {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn json(&self) -> Value {
        serde_json::from_str(&self.body).expect("response body must be valid JSON")
    }
}

async fn send_http(addr: SocketAddr, raw: String) -> ParsedHttp {
    tokio::task::spawn_blocking(move || {
        let mut stream = std::net::TcpStream::connect(addr).expect("tcp connect");
        stream.write_all(raw.as_bytes()).expect("write request");
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).expect("read response");
        let text = String::from_utf8(buf).expect("utf8 http response");
        let (head, body) = text.split_once("\r\n\r\n").expect("valid http delimiter");
        let mut lines = head.split("\r\n");
        let status_line = lines.next().expect("status line");
        let status = status_line
            .split_whitespace()
            .nth(1)
            .expect("status code")
            .parse::<u16>()
            .expect("u16 status");
        let headers = lines
            .filter_map(|line| {
                line.split_once(':')
                    .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
            })
            .collect();
        ParsedHttp {
            status,
            headers,
            body: body.to_owned(),
        }
    })
    .await
    .expect("join blocking http")
}

fn fixed_clock(step: u64) -> UnixClockFn {
    let ts = step * TOTP_PERIOD_SECS;
    Arc::new(move || ts)
}

#[test]
fn build_pilot_builder_rejects_disabled_endpoint_whitelist() {
    let tmp = TestTempDir::new("whitelist_guard");
    let storage =
        Arc::new(SqliteWalStorage::open(WalStorageConfig::new(&tmp.db_path)).expect("open db"));
    let state = PilotState::from_sqlite(Arc::clone(&storage), PilotRouteConfig::default());
    let policy = HxAuthPolicy::default().with_enforce_endpoint_whitelist(false);
    let verifier = HxApiKeyTotpVerifier::new(Arc::clone(state.auth_store()), policy);
    let err = build_pilot_builder(state, verifier, &Profile2C2G::frozen())
        .err()
        .expect("disabled whitelist policy must be rejected");
    assert!(err.to_string().contains("whitelist"));
}

#[tokio::test]
async fn pilot_routes_cover_all_six_groups_security_hardening_and_openapi() {
    let tmp = TestTempDir::new("all_routes");
    let storage =
        Arc::new(SqliteWalStorage::open(WalStorageConfig::new(&tmp.db_path)).expect("open db"));
    storage
        .sync_endpoints(&default_pilot_catalog_items())
        .await
        .expect("sync catalog");

    let totp_secret = b"synthetic_route_test_totp_secret".to_vec();
    let api_secret = "synthetic_route_test_api_secret";
    let seed = ApiKeySeed::from_secret("hx_test_key", api_secret)
        .with_subject("pilot-tester")
        .with_scopes(["echo:write", "ops:health"])
        .with_totp_secret(totp_secret.clone())
        .with_require_totp(true)
        .with_allowed_endpoints([PATH_ECHO.to_owned(), PATH_HEALTH_WAL.to_owned()]);
    storage.upsert_api_key(&seed).await.expect("upsert key");

    let fixed_step = 59_000_000u64;
    let route_cfg = PilotRouteConfig::default()
        .with_yiyan_rate_limit(3, 60)
        .with_session_create_rate_limit(2, 60);
    assert!(
        route_cfg.secure_cookie,
        "secure_cookie must default to true"
    );

    let state = PilotState::from_sqlite(Arc::clone(&storage), route_cfg);
    let verifier = HxApiKeyTotpVerifier::new(
        Arc::clone(state.auth_store()),
        HxAuthPolicy::from_storage_config(storage.config()),
    )
    .with_clock(fixed_clock(fixed_step));

    let app = build_pilot_app(state, verifier, &Profile2C2G::frozen()).expect("build pilot app");
    validate_schema_examples(&app, Duration::from_secs(5))
        .expect("validate_schema_examples must pass");

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let server_task = tokio::spawn(async move {
        KastronServer::new(listener, app)
            .run_with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            })
            .await
    });

    // 1. OpenAPI 3.1 文档校验 + 双因子组合 security 断言
    let oas_resp = send_http(
        addr,
        format!("GET /openapi.json HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert_eq!(oas_resp.status, 200);
    let oas_doc = oas_resp.json();
    validate_openapi_document(&oas_doc).expect("OpenAPI 3.1 document must be valid");
    assert_eq!(
        oas_doc["paths"]["/api/v1/example/echo"]["post"]["security"],
        json!([
            { OPENAPI_SCHEME_API_KEY: [], OPENAPI_SCHEME_TOTP_TOKEN: [] },
            { OPENAPI_SCHEME_BEARER_API_KEY: [], OPENAPI_SCHEME_TOTP_TOKEN: [] }
        ])
    );
    assert!(oas_doc["components"]["securitySchemes"][OPENAPI_SCHEME_TOTP_TOKEN].is_object());
    assert!(oas_doc["paths"]["/api/v1/session/validate"]["get"]["security"].is_array());

    // 2. Yiyan: 伪造不同 x-client-id 无法绕过基于真实对端 IP 的 3 次配额限流
    let r1 = send_http(
        addr,
        format!(
            "GET {PATH_YIYAN}?c=a&encode=json HTTP/1.1\r\nHost: {addr}\r\nx-client-id: spoof-1\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(r1.status, 200);

    let r2 = send_http(
        addr,
        format!(
            "GET {PATH_YIYAN}?c=b&encode=text HTTP/1.1\r\nHost: {addr}\r\nx-client-id: spoof-2\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(r2.status, 200);
    assert!(
        r2.header("content-type")
            .unwrap_or_default()
            .starts_with("text/plain")
    );

    let r_miss = send_http(
        addr,
        format!(
            "GET {PATH_YIYAN}?c=missing_cat HTTP/1.1\r\nHost: {addr}\r\nx-client-id: spoof-3\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(r_miss.status, 404);

    // 第 4 次即使继续更换伪造 x-client-id，依然因同一真实对端 IP 127.0.0.1 被精准限流返回 429！
    let r4 = send_http(
        addr,
        format!(
            "GET {PATH_YIYAN} HTTP/1.1\r\nHost: {addr}\r\nx-client-id: spoof-4\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(r4.status, 429);
    assert!(r4.header("retry-after").is_some());

    // 3. Echo: 双因子成功 + 原子防重放 401 + Schema 422
    let totp_echo = compute_totp_for_step(&totp_secret, fixed_step);
    let echo_body = r#"{"message":"hello pilot","repeat":2,"tags":["m5","sqlite"]}"#;
    let echo_req = format!(
        "POST {PATH_ECHO} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nX-API-Key: hx_test_key.{api_secret}\r\nX-TOTP-Token: {totp_echo}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{echo_body}",
        echo_body.len()
    );
    let echo_ok = send_http(addr, echo_req.clone()).await;
    assert_eq!(echo_ok.status, 200);
    assert_eq!(echo_ok.json()["data"]["echoed"], "hello pilot hello pilot");

    let echo_replay = send_http(addr, echo_req).await;
    assert_eq!(echo_replay.status, 401);

    let totp_422 = compute_totp_for_step(&totp_secret, fixed_step + 1);
    let bad_body = r#"{"message":"bad","repeat":99}"#;
    let echo_422 = send_http(
        addr,
        format!(
            "POST {PATH_ECHO} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nX-API-Key: hx_test_key.{api_secret}\r\nX-TOTP-Token: {totp_422}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bad_body}",
            bad_body.len()
        ),
    )
    .await;
    assert_eq!(echo_422.status, 422);

    // 4. Info list & detail（彻底零写放大：不记入 MetricsStore）
    let pending_before_info = storage.wal_health().pending_metric_hits;
    let list_resp = send_http(
        addr,
        format!("GET {PATH_INFO_LIST} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert_eq!(list_resp.status, 200);
    let detail_resp = send_http(
        addr,
        format!(
            "GET /api/v1/info/detail/api/v1/example/yiyan HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(detail_resp.status, 200);
    assert_eq!(
        storage.wal_health().pending_metric_hits,
        pending_before_info,
        "/info/list and /info/detail must add zero metric hits"
    );

    // 5. Session: 拒绝自报 user_id (422 + no-store)、签发 anon:<hex> + Secure Cookie、限流、校验、吊销
    let forged_body = r#"{"user_id":"admin","payload":"spoof"}"#;
    let sess_forged = send_http(
        addr,
        format!(
            "POST {PATH_SESSION_CREATE} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{forged_body}",
            forged_body.len()
        ),
    )
    .await;
    assert_eq!(sess_forged.status, 422);
    assert_eq!(
        sess_forged.header("cache-control"),
        Some("private, no-store")
    );

    let sess_body = r#"{"payload":"scope=read","ttl_secs":600}"#;
    let sess_create = send_http(
        addr,
        format!(
            "POST {PATH_SESSION_CREATE} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sess_body}",
            sess_body.len()
        ),
    )
    .await;
    assert_eq!(sess_create.status, 201);
    assert_eq!(
        sess_create.header("cache-control"),
        Some("private, no-store")
    );
    let subject = sess_create.json()["data"]["subject"]
        .as_str()
        .expect("subject string")
        .to_owned();
    assert!(subject.starts_with("anon:") && subject.len() == 37);
    let set_cookie = sess_create
        .header("set-cookie")
        .expect("Set-Cookie must be present");
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("Secure"));
    assert!(set_cookie.contains("SameSite=Lax"));
    let raw_token = set_cookie
        .split(';')
        .next()
        .and_then(|pair| pair.strip_prefix(&format!("{DEFAULT_SESSION_COOKIE_NAME}=")))
        .expect("extract session token")
        .to_owned();

    // 第 3 次 session/create（含前面第 1 次被 422 拒绝消耗 1 次配额 + 第 2 次 201）必须被 IP 限流 429 + no-store
    let sess_429 = send_http(
        addr,
        format!(
            "POST {PATH_SESSION_CREATE} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sess_body}",
            sess_body.len()
        ),
    )
    .await;
    assert_eq!(sess_429.status, 429);
    assert_eq!(sess_429.header("cache-control"), Some("private, no-store"));

    let val_ok = send_http(
        addr,
        format!(
            "GET {PATH_SESSION_VALIDATE} HTTP/1.1\r\nHost: {addr}\r\nCookie: {DEFAULT_SESSION_COOKIE_NAME}={raw_token}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(val_ok.status, 200);
    assert_eq!(val_ok.json()["data"]["subject"], subject);

    let revoke_ok = send_http(
        addr,
        format!(
            "POST {PATH_SESSION_REVOKE} HTTP/1.1\r\nHost: {addr}\r\nx-hx-session: {raw_token}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(revoke_ok.status, 200);
    assert!(
        revoke_ok
            .header("set-cookie")
            .unwrap_or_default()
            .contains("Secure")
    );

    let val_401 = send_http(
        addr,
        format!(
            "GET {PATH_SESSION_VALIDATE} HTTP/1.1\r\nHost: {addr}\r\nx-hx-session: {raw_token}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(val_401.status, 401);
    assert_eq!(val_401.header("cache-control"), Some("private, no-store"));

    // 6. Health WAL（包含全部 WAL 扩展指标且严禁暴露 DB 路径）
    let totp_health = compute_totp_for_step(&totp_secret, fixed_step - 1);
    let health_200 = send_http(
        addr,
        format!(
            "GET {PATH_HEALTH_WAL} HTTP/1.1\r\nHost: {addr}\r\nX-API-Key: hx_test_key.{api_secret}\r\nX-TOTP-Token: {totp_health}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(health_200.status, 200);
    assert!(!health_200.body.contains("pilot_routes.db"));
    let health_data = &health_200.json()["data"];
    assert!(health_data["peak_wal_bytes"].is_u64());
    assert!(health_data["checkpoint_failures"].is_u64());
    assert!(health_data["uncheckpointed_frames"].is_i64());
    assert!(health_data["last_checkpoint_busy"].is_i64());

    let _ = shutdown_tx.send(());
    let _ = server_task.await;
    let _ = storage.shutdown().await.expect("shutdown storage");
}

#[tokio::test]
async fn hot_reload_candidate_retires_v1_without_closing_shared_storage() {
    let tmp = TestTempDir::new("hot_reload");
    let storage =
        Arc::new(SqliteWalStorage::open(WalStorageConfig::new(&tmp.db_path)).expect("open db"));
    storage
        .sync_endpoints(&default_pilot_catalog_items())
        .await
        .expect("sync catalog");

    let shared_counter = Arc::new(AtomicU64::new(0));
    let build_cand = |tag: &str| {
        let state = PilotState::from_sqlite(
            Arc::clone(&storage),
            PilotRouteConfig::default().with_release_tag(tag),
        )
        .with_shared_metric_counter(Arc::clone(&shared_counter));
        let verifier = HxApiKeyTotpVerifier::with_default_policy(Arc::clone(state.auth_store()));
        build_pilot_candidate(
            state,
            verifier,
            &Profile2C2G::frozen(),
            Some(format!("release-{tag}")),
        )
        .expect("build candidate")
    };

    let publisher = SnapshotPublisher::bootstrap(
        build_cand("v1"),
        Arc::new(InMemoryAuditSink::new()),
        ReloadConfig::default(),
    )
    .await
    .expect("bootstrap v1");

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let service = publisher.service();
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let server_task = tokio::spawn(async move {
        KastronServer::new_reloadable(listener, service)
            .run_with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            })
            .await
    });

    let r_v1 = send_http(
        addr,
        format!("GET {PATH_YIYAN} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert_eq!(r_v1.status, 200);
    assert_eq!(r_v1.json()["data"]["release"], "v1");

    let handle = publisher
        .publish(build_cand("v2"))
        .await
        .expect("publish v2");
    let drain = handle.wait_drain().await;
    assert_eq!(drain.outcome, DrainOutcome::Clean);
    assert!(!storage.wal_health().is_shutdown);

    let r_v2 = send_http(
        addr,
        format!("GET {PATH_YIYAN} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert_eq!(r_v2.status, 200);
    assert_eq!(r_v2.json()["data"]["release"], "v2");

    let _ = shutdown_tx.send(());
    let _ = server_task.await;
    let _ = publisher.shutdown().await;
    assert!(!storage.wal_health().is_shutdown);

    let _ = storage.flush_now().await.expect("flush metrics");
    let persisted = storage
        .get_metrics(PATH_YIYAN)
        .await
        .expect("read metrics")
        .expect("yiyan metrics");
    assert_eq!(persisted.total_hits, shared_counter.load(Ordering::Acquire));
    assert_eq!(persisted.total_hits, 2);

    let _ = storage.shutdown().await.expect("explicit storage shutdown");
    assert!(storage.wal_health().is_shutdown);
}
