#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use common::{TempDbGuard, assert_hx_error_envelope, extract_cookie_token, send_http};
use kastron::{
    DrainOutcome, InMemoryAuditSink, KastronServer, ReloadConfig, SnapshotPublisher,
    validate_openapi_document,
};
use kastron_pilot_hx::{
    ApiKeySeed, CheckpointMode, EndpointCatalogStore, HxApiKeyTotpVerifier, MetricsStore,
    OPENAPI_SCHEME_API_KEY, OPENAPI_SCHEME_BEARER_API_KEY, OPENAPI_SCHEME_SESSION_COOKIE,
    OPENAPI_SCHEME_SESSION_HEADER, OPENAPI_SCHEME_TOTP_TOKEN, PATH_ECHO, PATH_HEALTH_WAL,
    PATH_INFO_LIST, PATH_SESSION_CREATE, PATH_SESSION_REVOKE, PATH_SESSION_VALIDATE, PATH_YIYAN,
    PILOT_SESSION_HEADER, PilotRouteConfig, PilotState, Profile2C2G, SqliteWalStorage,
    WalStorageConfig, X_API_KEY_HEADER, X_TOTP_TOKEN_HEADER, build_pilot_app,
    build_pilot_candidate, compute_totp_token, default_pilot_catalog_items,
};
use rusqlite::{Connection, OpenFlags};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pilot_e2e_covers_all_six_route_groups_security_zero_write_and_openapi() {
    let temp = TempDbGuard::new("full_routes");
    let wal_cfg = WalStorageConfig::new(&temp.db_path)
        .with_read_pool_size(4)
        // 使用 60ms 后台刷盘周期，便于后续真实跨越多个刷盘周期验证 /info/list 零写放大。
        .with_metrics_flush_interval(Duration::from_millis(60))
        // 调高本用例 IP 封禁阈值（专项封禁测试在 pilot_security_e2e.rs），避免常规错码断言误封。
        .with_login_failure_policy(Duration::from_secs(60), 50, Duration::from_secs(60));
    let storage = Arc::new(SqliteWalStorage::open(wal_cfg).expect("open wal storage"));

    storage
        .sync_endpoints(&default_pilot_catalog_items())
        .await
        .expect("sync default catalog");

    let clock_secs = Arc::new(AtomicU64::new(1_760_000_010));
    let clock_ref = Arc::clone(&clock_secs);
    let clock_fn = Arc::new(move || clock_ref.load(Ordering::Acquire));

    let admin_totp_secret = b"hx-e2e-admin-totp-secret-32bytes";
    let admin_seed = ApiKeySeed::from_secret("ak_e2e_admin", "sec_admin_987654")
        .with_subject("e2e-operator")
        .with_scopes(["echo:write", "ops:health"])
        .with_totp_secret(admin_totp_secret.to_vec())
        .with_allowed_endpoints([PATH_ECHO.to_owned(), PATH_HEALTH_WAL.to_owned()]);
    storage.upsert_api_key(&admin_seed).await.expect("seed key");

    let restricted_totp_secret = b"hx-e2e-restricted-totp-secret!!";
    let restricted_seed = ApiKeySeed::from_secret("ak_e2e_echo_only", "sec_echo_only_123")
        .with_subject("e2e-echo-client")
        .with_scopes(["echo:write"])
        .with_totp_secret(restricted_totp_secret.to_vec())
        .with_allowed_endpoints([PATH_ECHO.to_owned()]);
    storage
        .upsert_api_key(&restricted_seed)
        .await
        .expect("seed restricted key");

    // yiyan 限流配额 3/60s，验证真实 IP 限流第 4 次返 429 + Retry-After；secure_cookie 默认 true。
    let route_cfg = PilotRouteConfig::default()
        .with_yiyan_rate_limit(3, 60)
        .with_default_session_ttl_secs(600)
        .with_release_tag("v1-e2e");
    assert!(route_cfg.secure_cookie);
    let state = PilotState::from_sqlite(Arc::clone(&storage), route_cfg);
    let verifier =
        HxApiKeyTotpVerifier::from_storage_config(Arc::clone(state.auth_store()), storage.config())
            .with_clock(clock_fn);

    let profile = Profile2C2G::frozen();
    let app = build_pilot_app(state, verifier, &profile).expect("build pilot app");

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server_task = tokio::spawn(async move {
        let _ = KastronServer::new(listener, app)
            .run_with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    // === 1. POST /api/v1/example/echo ===
    let echo_body = r#"{"message":"hello kastron","repeat":2,"tags":["m5","pilot"]}"#;

    let no_key = send_http(
        addr,
        "POST",
        PATH_ECHO,
        &[("content-type", "application/json")],
        Some(echo_body),
    )
    .await;
    assert_hx_error_envelope(&no_key, 401);
    assert!(no_key.header("www-authenticate").is_some());

    let bad_totp = send_http(
        addr,
        "POST",
        PATH_ECHO,
        &[
            ("content-type", "application/json"),
            (X_API_KEY_HEADER.as_str(), "ak_e2e_admin.sec_admin_987654"),
            (X_TOTP_TOKEN_HEADER.as_str(), "00000000"),
        ],
        Some(echo_body),
    )
    .await;
    assert_hx_error_envelope(&bad_totp, 401);

    let valid_totp = compute_totp_token(admin_totp_secret, clock_secs.load(Ordering::Acquire));
    let echo_ok = send_http(
        addr,
        "POST",
        PATH_ECHO,
        &[
            ("content-type", "application/json"),
            (X_API_KEY_HEADER.as_str(), "ak_e2e_admin.sec_admin_987654"),
            (X_TOTP_TOKEN_HEADER.as_str(), &valid_totp),
        ],
        Some(echo_body),
    )
    .await;
    assert_eq!(echo_ok.status, 200, "body={}", echo_ok.body);
    let echo_json = echo_ok.json();
    assert_eq!(echo_json["success"], true);
    assert_eq!(echo_json["message"], "ok");
    assert_eq!(echo_json["data"]["echoed"], "hello kastron hello kastron");
    assert_eq!(echo_json["data"]["caller"]["subject"], "e2e-operator");
    assert_eq!(echo_json["data"]["caller"]["scheme"], "hx_api_key_totp");

    // 立即重放同一合法 TOTP -> 严格 401。
    let replay_resp = send_http(
        addr,
        "POST",
        PATH_ECHO,
        &[
            ("content-type", "application/json"),
            (X_API_KEY_HEADER.as_str(), "ak_e2e_admin.sec_admin_987654"),
            (X_TOTP_TOKEN_HEADER.as_str(), &valid_totp),
        ],
        Some(echo_body),
    )
    .await;
    assert_hx_error_envelope(&replay_resp, 401);

    // JSON 语法错返 400、超 Schema 校验返 422。
    clock_secs.fetch_add(60, Ordering::AcqRel);
    let totp_malformed = compute_totp_token(admin_totp_secret, clock_secs.load(Ordering::Acquire));
    let bad_json_resp = send_http(
        addr,
        "POST",
        PATH_ECHO,
        &[
            ("content-type", "application/json"),
            (X_API_KEY_HEADER.as_str(), "ak_e2e_admin.sec_admin_987654"),
            (X_TOTP_TOKEN_HEADER.as_str(), &totp_malformed),
        ],
        Some("{not-valid-json"),
    )
    .await;
    assert_hx_error_envelope(&bad_json_resp, 400);

    clock_secs.fetch_add(60, Ordering::AcqRel);
    let totp_schema = compute_totp_token(admin_totp_secret, clock_secs.load(Ordering::Acquire));
    let over_schema_resp = send_http(
        addr,
        "POST",
        PATH_ECHO,
        &[
            ("content-type", "application/json"),
            (X_API_KEY_HEADER.as_str(), "ak_e2e_admin.sec_admin_987654"),
            (X_TOTP_TOKEN_HEADER.as_str(), &totp_schema),
        ],
        Some(r#"{"message":"too many","repeat":99,"tags":[]}"#),
    )
    .await;
    assert_hx_error_envelope(&over_schema_resp, 422);

    // === 2. GET /api/v1/example/yiyan (JSON / text / 404 / 429 + Retry-After) ===
    let yiyan_json_resp = send_http(
        addr,
        "GET",
        &format!("{PATH_YIYAN}?encode=json&c=a"),
        &[],
        None,
    )
    .await;
    assert_eq!(yiyan_json_resp.status, 200);
    assert!(
        yiyan_json_resp
            .header("content-type")
            .is_some_and(|ct| ct.contains("application/json"))
    );
    let yiyan_json = yiyan_json_resp.json();
    assert_eq!(yiyan_json["success"], true);
    assert_eq!(yiyan_json["data"]["category"], "a");
    assert_eq!(yiyan_json["data"]["release"], "v1-e2e");

    let yiyan_text_resp =
        send_http(addr, "GET", &format!("{PATH_YIYAN}?encode=text"), &[], None).await;
    assert_eq!(yiyan_text_resp.status, 200);
    assert!(
        yiyan_text_resp
            .header("content-type")
            .is_some_and(|ct| ct.contains("text/plain"))
    );
    assert!(!yiyan_text_resp.body.trim().is_empty());

    let yiyan_404 = send_http(
        addr,
        "GET",
        &format!("{PATH_YIYAN}?c=nonexistent_category"),
        &[],
        None,
    )
    .await;
    assert_hx_error_envelope(&yiyan_404, 404);

    let yiyan_429 = send_http(addr, "GET", PATH_YIYAN, &[], None).await;
    let err_429 = assert_hx_error_envelope(&yiyan_429, 429);
    assert_eq!(err_429["error"]["code"], "rate_limited");
    let retry_secs: u64 = yiyan_429
        .header("retry-after")
        .expect("429 must include Retry-After header")
        .parse()
        .expect("numeric Retry-After");
    assert!(retry_secs >= 1);

    // === 3. GET /api/v1/info/list & /info/detail/* (跨越后台批刷周期，用同一观察连接实证 100% 零写) ===
    let _ = storage.flush_now().await.expect("flush prior metrics");
    let _ = storage
        .run_checkpoint(CheckpointMode::Truncate)
        .await
        .expect("truncate before readonly check");

    // 同一只读连接在请求前后持续保持打开，SQLite PRAGMA data_version 才能可靠检测其他连接写入。
    let observer_conn = Connection::open_with_flags(
        &temp.db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .expect("open persistent observer connection");
    let dv_before: i64 = observer_conn
        .query_row("PRAGMA data_version", [], |r| r.get(0))
        .expect("data_version before");
    let wal_before_info = storage.wal_health().wal_bytes;

    for _ in 0..8 {
        let list_resp = send_http(addr, "GET", PATH_INFO_LIST, &[], None).await;
        assert_eq!(list_resp.status, 200);
        let list_json = list_resp.json();
        assert_eq!(list_json["success"], true);
        assert!(list_json["data"]["total"].as_u64().unwrap_or(0) >= 2);

        let detail_resp = send_http(
            addr,
            "GET",
            "/api/v1/info/detail/api/v1/example/yiyan",
            &[],
            None,
        )
        .await;
        assert_eq!(detail_resp.status, 200);
        assert_eq!(detail_resp.json()["data"]["path"], PATH_YIYAN);
    }

    // 跨越 3 个后台 Metrics 刷盘周期（3 * 60ms），验证 /info/* 未向 MetricsBuffer 写入任何待刷增量。
    tokio::time::sleep(Duration::from_millis(200)).await;

    let dv_after: i64 = observer_conn
        .query_row("PRAGMA data_version", [], |r| r.get(0))
        .expect("data_version after");
    let wal_after_info = storage.wal_health().wal_bytes;
    assert_eq!(
        dv_before, dv_after,
        "PRAGMA data_version on same observer connection must not change after /info/* & flush cycles"
    );
    assert_eq!(
        wal_before_info, wal_after_info,
        "info/list and info/detail must produce zero WAL bytes"
    );
    assert_eq!(storage.wal_health().pending_metric_hits, 0);
    drop(observer_conn);

    // 不存在的端点与非公开端点（/api/v1/health/wal）统一返 404。
    let missing_detail = send_http(
        addr,
        "GET",
        "/api/v1/info/detail/api/v1/does/not/exist",
        &[],
        None,
    )
    .await;
    assert_hx_error_envelope(&missing_detail, 404);

    let private_detail = send_http(
        addr,
        "GET",
        "/api/v1/info/detail/api/v1/health/wal",
        &[],
        None,
    )
    .await;
    assert_hx_error_envelope(&private_detail, 404);

    // === 4. Session 完整生命周期（服务端签发不可伪造匿名主体 + Secure Cookie + 全响应 no-store） ===
    // 尝试自报 user_id 必须被 #[serde(deny_unknown_fields)] 拒收（422 或 400）。
    let spoof_user_resp = send_http(
        addr,
        "POST",
        PATH_SESSION_CREATE,
        &[("content-type", "application/json")],
        Some(r#"{"user_id":"spoofed-admin","payload":"{}"}"#),
    )
    .await;
    assert!(
        matches!(spoof_user_resp.status, 400 | 422),
        "spoofed user_id field must be rejected, got status={}, body={}",
        spoof_user_resp.status,
        spoof_user_resp.body
    );

    let create_resp = send_http(
        addr,
        "POST",
        PATH_SESSION_CREATE,
        &[("content-type", "application/json")],
        Some(r#"{"payload":"{\"role\":\"member\"}","ttl_secs":300}"#),
    )
    .await;
    assert_eq!(create_resp.status, 201, "body={}", create_resp.body);
    let create_json = create_resp.json();
    let issued_subject = create_json["data"]["subject"]
        .as_str()
        .expect("server-issued subject")
        .to_owned();
    assert!(
        issued_subject.starts_with("anon:") && issued_subject.len() >= 37,
        "expected server-issued anon:<32-hex> subject, got {issued_subject}"
    );
    let set_cookie = create_resp
        .header("set-cookie")
        .expect("session create must emit Set-Cookie");
    assert!(set_cookie.contains("HttpOnly"), "cookie={set_cookie}");
    assert!(set_cookie.contains("SameSite=Lax"), "cookie={set_cookie}");
    assert!(set_cookie.contains("Secure"), "cookie={set_cookie}");
    assert!(set_cookie.contains("Path=/"), "cookie={set_cookie}");
    assert!(set_cookie.contains("Max-Age=300"), "cookie={set_cookie}");
    assert_eq!(
        create_resp.header("cache-control"),
        Some("private, no-store")
    );
    let raw_session_token = extract_cookie_token(set_cookie, "hx_session");
    assert_eq!(raw_session_token.len(), 64);

    let cookie_hdr = format!("hx_session={raw_session_token}");
    let val_cookie = send_http(
        addr,
        "GET",
        PATH_SESSION_VALIDATE,
        &[("cookie", &cookie_hdr)],
        None,
    )
    .await;
    assert_eq!(val_cookie.status, 200);
    assert_eq!(
        val_cookie.header("cache-control"),
        Some("private, no-store")
    );
    assert_eq!(val_cookie.json()["data"]["subject"], issued_subject);

    let val_hdr = send_http(
        addr,
        "GET",
        PATH_SESSION_VALIDATE,
        &[(PILOT_SESSION_HEADER.as_str(), &raw_session_token)],
        None,
    )
    .await;
    assert_eq!(val_hdr.status, 200);
    assert_eq!(val_hdr.header("cache-control"), Some("private, no-store"));

    let revoke_resp = send_http(
        addr,
        "POST",
        PATH_SESSION_REVOKE,
        &[("cookie", &cookie_hdr)],
        None,
    )
    .await;
    assert_eq!(revoke_resp.status, 200);
    assert_eq!(revoke_resp.json()["data"]["revoked"], true);
    assert_eq!(
        revoke_resp.header("cache-control"),
        Some("private, no-store")
    );
    let clear_cookie = revoke_resp
        .header("set-cookie")
        .expect("revoke must clear cookie");
    assert!(clear_cookie.contains("Max-Age=0"), "cookie={clear_cookie}");
    assert!(clear_cookie.contains("HttpOnly"));
    assert!(clear_cookie.contains("Secure"));

    // 吊销后再次 validate -> 401 且错误响应也带 Cache-Control: private, no-store。
    let val_after_revoke = send_http(
        addr,
        "GET",
        PATH_SESSION_VALIDATE,
        &[("cookie", &cookie_hdr)],
        None,
    )
    .await;
    assert_hx_error_envelope(&val_after_revoke, 401);
    assert_eq!(
        val_after_revoke.header("cache-control"),
        Some("private, no-store")
    );

    // === 5. GET /api/v1/health/wal (未鉴权 401、越权 403、鉴权后全指标脱敏无路径) ===
    let health_unauth = send_http(addr, "GET", PATH_HEALTH_WAL, &[], None).await;
    assert_hx_error_envelope(&health_unauth, 401);

    clock_secs.fetch_add(60, Ordering::AcqRel);
    let restricted_totp =
        compute_totp_token(restricted_totp_secret, clock_secs.load(Ordering::Acquire));
    let health_403 = send_http(
        addr,
        "GET",
        PATH_HEALTH_WAL,
        &[
            (
                X_API_KEY_HEADER.as_str(),
                "ak_e2e_echo_only.sec_echo_only_123",
            ),
            (X_TOTP_TOKEN_HEADER.as_str(), &restricted_totp),
        ],
        None,
    )
    .await;
    assert_hx_error_envelope(&health_403, 403);

    let health_totp = compute_totp_token(admin_totp_secret, clock_secs.load(Ordering::Acquire));
    let health_ok = send_http(
        addr,
        "GET",
        PATH_HEALTH_WAL,
        &[
            (X_API_KEY_HEADER.as_str(), "ak_e2e_admin.sec_admin_987654"),
            (X_TOTP_TOKEN_HEADER.as_str(), &health_totp),
        ],
        None,
    )
    .await;
    assert_eq!(health_ok.status, 200, "body={}", health_ok.body);
    assert_eq!(health_ok.header("cache-control"), Some("private, no-store"));
    assert!(
        !health_ok
            .body
            .contains(temp.db_path.to_string_lossy().as_ref())
    );
    assert!(!health_ok.body.contains(temp.dir.to_string_lossy().as_ref()));
    assert!(!health_ok.body.contains(".sqlite"));
    let health_json = health_ok.json();
    assert_eq!(health_json["success"], true);
    assert!(health_json["data"]["wal_bytes"].as_u64().is_some());
    assert!(health_json["data"]["peak_wal_bytes"].as_u64().is_some());
    assert!(health_json["data"]["checkpoint_runs"].as_u64().is_some());
    assert!(
        health_json["data"]["checkpoint_failures"]
            .as_u64()
            .is_some()
    );
    assert!(
        health_json["data"]["last_checkpoint_busy"]
            .as_i64()
            .is_some()
    );
    assert!(
        health_json["data"]["last_checkpoint_log_frames"]
            .as_i64()
            .is_some()
    );
    assert!(
        health_json["data"]["last_checkpoint_checkpointed_frames"]
            .as_i64()
            .is_some()
    );
    assert!(
        health_json["data"]["uncheckpointed_frames"]
            .as_i64()
            .is_some()
    );

    // === 6. GET /openapi.json (严格通过 validate_openapi_document + 双因子与会话 security 声明) ===
    let openapi_resp = send_http(addr, "GET", "/openapi.json", &[], None).await;
    assert_eq!(openapi_resp.status, 200);
    let openapi_doc = openapi_resp.json();
    validate_openapi_document(&openapi_doc).expect("OpenAPI document must pass strict validation");

    let schemes = openapi_doc["components"]["securitySchemes"]
        .as_object()
        .expect("components.securitySchemes");
    for scheme in [
        OPENAPI_SCHEME_API_KEY,
        OPENAPI_SCHEME_BEARER_API_KEY,
        OPENAPI_SCHEME_TOTP_TOKEN,
        OPENAPI_SCHEME_SESSION_COOKIE,
        OPENAPI_SCHEME_SESSION_HEADER,
    ] {
        assert!(
            schemes.contains_key(scheme),
            "OpenAPI missing securityScheme {scheme}"
        );
    }

    let echo_security = openapi_doc["paths"][PATH_ECHO]["post"]["security"]
        .as_array()
        .expect("echo security array");
    assert!(
        echo_security.iter().any(|entry| {
            entry.get(OPENAPI_SCHEME_API_KEY).is_some()
                && entry.get(OPENAPI_SCHEME_TOTP_TOKEN).is_some()
        }),
        "echo must declare combined api_key + totp_token security: {echo_security:?}"
    );
    let health_security = openapi_doc["paths"][PATH_HEALTH_WAL]["get"]["security"]
        .as_array()
        .expect("health/wal security array");
    assert!(
        health_security.iter().any(|entry| {
            entry.get(OPENAPI_SCHEME_BEARER_API_KEY).is_some()
                && entry.get(OPENAPI_SCHEME_TOTP_TOKEN).is_some()
        }),
        "health/wal must declare bearer_api_key + totp_token security: {health_security:?}"
    );
    let val_security = openapi_doc["paths"][PATH_SESSION_VALIDATE]["get"]["security"]
        .as_array()
        .expect("session validate security array");
    assert!(
        val_security
            .iter()
            .any(|entry| entry.get(OPENAPI_SCHEME_SESSION_COOKIE).is_some())
            && val_security
                .iter()
                .any(|entry| entry.get(OPENAPI_SCHEME_SESSION_HEADER).is_some()),
        "session/validate must declare session_cookie and session_header: {val_security:?}"
    );

    let _ = shutdown_tx.send(());
    let _ = server_task.await;
    let _ = storage.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hot_reload_v1_to_v2_under_concurrent_tcp_load_zero_failures_zero_metric_loss() {
    let temp = TempDbGuard::new("hot_reload_tcp");
    let wal_cfg = WalStorageConfig::new(&temp.db_path)
        .with_read_pool_size(4)
        .with_metrics_flush_interval(Duration::from_millis(120));
    let storage = Arc::new(SqliteWalStorage::open(wal_cfg).expect("open wal storage"));
    storage
        .sync_endpoints(&default_pilot_catalog_items())
        .await
        .expect("sync catalog");

    let shared_counter = Arc::new(AtomicU64::new(0));
    let profile = Profile2C2G::frozen();

    let build_gen = |tag: &str, reason: &str| {
        let route_cfg = PilotRouteConfig::default()
            .with_yiyan_rate_limit(100_000, 60)
            .with_release_tag(tag);
        let state = PilotState::from_sqlite(Arc::clone(&storage), route_cfg)
            .with_shared_metric_counter(Arc::clone(&shared_counter));
        let verifier = HxApiKeyTotpVerifier::from_storage_config(
            Arc::clone(state.auth_store()),
            storage.config(),
        );
        build_pilot_candidate(state, verifier, &profile, Some(reason.to_owned()))
            .expect("build candidate")
    };

    let audit_sink = Arc::new(InMemoryAuditSink::new());
    let reload_cfg = ReloadConfig::default().with_drain_timeout(profile.drain_grace_period);
    let publisher = SnapshotPublisher::bootstrap(
        build_gen("v1-live", "e2e-bootstrap-v1"),
        audit_sink,
        reload_cfg,
    )
    .await
    .expect("bootstrap publisher");

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = KastronServer::new_reloadable(listener, publisher.service())
        .drain_timeout(profile.drain_grace_period);
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server_task = tokio::spawn(async move {
        let _ = server
            .run_with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    let stop_flag = Arc::new(AtomicBool::new(false));
    let completed = Arc::new(AtomicU64::new(0));
    let mut workers = Vec::with_capacity(8);

    for _ in 0..8usize {
        let stop = Arc::clone(&stop_flag);
        let done = Arc::clone(&completed);
        workers.push(tokio::spawn(async move {
            let mut releases: BTreeMap<String, u64> = BTreeMap::new();
            let mut failures = 0u64;
            let mut seq = 0u64;

            while !stop.load(Ordering::Acquire) {
                let path = if seq % 2 == 0 {
                    PATH_INFO_LIST
                } else {
                    PATH_YIYAN
                };
                let resp = send_http(addr, "GET", path, &[], None).await;
                if resp.status == 200 {
                    let body = resp.json();
                    if let Some(rel) = body["data"]["release"].as_str() {
                        *releases.entry(rel.to_owned()).or_insert(0) += 1;
                    } else {
                        failures += 1;
                    }
                } else {
                    failures += 1;
                }
                seq += 1;
                done.fetch_add(1, Ordering::Relaxed);
            }
            (releases, failures)
        }));
    }

    let wait_v1_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while completed.load(Ordering::Acquire) < 80 && tokio::time::Instant::now() < wait_v1_deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let handle = publisher
        .publish(build_gen("v2-live", "e2e-hot-reload-v2"))
        .await
        .expect("publish v2");
    let drain_report = handle.wait_drain().await;
    assert!(matches!(drain_report.outcome, DrainOutcome::Clean));
    assert!(drain_report.module_shutdown.is_clean());

    let post_reload_start = completed.load(Ordering::Acquire);
    let wait_v2_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while completed.load(Ordering::Acquire) < post_reload_start + 80
        && tokio::time::Instant::now() < wait_v2_deadline
    {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    stop_flag.store(true, Ordering::Release);

    let mut total_releases: BTreeMap<String, u64> = BTreeMap::new();
    let mut total_failures = 0u64;
    for w in workers {
        let (rel_map, fail) = w.await.expect("join reload worker");
        total_failures += fail;
        for (k, v) in rel_map {
            *total_releases.entry(k).or_insert(0) += v;
        }
    }

    assert_eq!(total_failures, 0);
    assert!(total_releases.get("v1-live").copied().unwrap_or(0) > 0);
    assert!(total_releases.get("v2-live").copied().unwrap_or(0) > 0);

    // 优雅停机后用独立只读连接核对磁盘落盘 Metrics 零丢数（且 /info/list 零入库）。
    let _ = shutdown_tx.send(());
    let _ = server_task.await;
    let _ = publisher.shutdown().await;
    let shutdown_report = storage.shutdown().await.expect("shutdown storage");
    assert!(!shutdown_report.already_shutdown);
    assert!(shutdown_report.reader_drained);

    let recorded = shared_counter.load(Ordering::Acquire);
    let ro_conn = Connection::open_with_flags(
        &temp.db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .expect("open readonly disk verifier");
    let persisted_total: i64 = ro_conn
        .query_row(
            "SELECT COALESCE(SUM(total_hits), 0) FROM endpoint_metrics",
            [],
            |r| r.get(0),
        )
        .expect("sum persisted hits");
    let info_list_rows: i64 = ro_conn
        .query_row(
            "SELECT COUNT(*) FROM endpoint_metrics WHERE path = ?1",
            rusqlite::params![PATH_INFO_LIST],
            |r| r.get(0),
        )
        .expect("check info list zero write");
    assert_eq!(
        info_list_rows, 0,
        "/info/list must never write to endpoint_metrics"
    );
    assert!(
        recorded >= 80,
        "expected >= 80 recorded yiyan hits, got {recorded}"
    );
    assert_eq!(
        persisted_total as u64, recorded,
        "persisted disk metrics after hot reload & shutdown must equal recorded hits"
    );
}
