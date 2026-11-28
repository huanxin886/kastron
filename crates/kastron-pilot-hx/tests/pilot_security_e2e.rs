#![forbid(unsafe_code)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc as std_mpsc;
use std::time::Duration;

use common::{TempDbGuard, assert_hx_error_envelope, send_http};
use kastron::{AccessPolicy, KastronAppBuilder, KastronError, KastronServer, RouteSpec};
use kastron_pilot_hx::{
    ApiKeySeed, EndpointCatalogStore, HxApiKeyTotpVerifier, HxErrorRenderer, PATH_ECHO,
    PATH_HEALTH_WAL, PATH_SESSION_CREATE, PATH_YIYAN, PilotRouteConfig, PilotState, Profile2C2G,
    SqliteWalStorage, WalStorageConfig, X_API_KEY_HEADER, X_TOTP_TOKEN_HEADER, build_pilot_app,
    compute_totp_token, default_pilot_catalog_items,
};
use rusqlite::Connection;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn protected_route_returns_503_with_retry_after_on_storage_contention() {
    let temp = TempDbGuard::new("auth_503_overload");
    let wal_cfg = WalStorageConfig::new(&temp.db_path)
        .with_read_pool_size(2)
        .with_busy_timeout(Duration::from_millis(450))
        .with_write_wait_budget(Duration::from_millis(60))
        .with_max_write_queue(2)
        .with_metrics_flush_interval(Duration::from_secs(60));
    let storage = Arc::new(SqliteWalStorage::open(wal_cfg).expect("open wal storage"));

    let fixed_now = 1_770_000_010u64;
    let totp_secret = b"hx-overload-503-totp-secret-32b!";
    let seed = ApiKeySeed::from_secret("ak_overload", "sec_overload_503")
        .with_subject("overload-caller")
        .with_totp_secret(totp_secret.to_vec())
        .with_allowed_endpoints([PATH_ECHO.to_owned()]);
    storage.upsert_api_key(&seed).await.expect("seed key");

    let state = PilotState::from_sqlite(Arc::clone(&storage), PilotRouteConfig::default());
    let verifier =
        HxApiKeyTotpVerifier::from_storage_config(Arc::clone(state.auth_store()), storage.config())
            .with_clock(Arc::new(move || fixed_now));
    let app = build_pilot_app(state, verifier, &Profile2C2G::frozen()).expect("build app");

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

    // 外部连接持有 BEGIN IMMEDIATE 写锁，迫使受保护路由的原子鉴权写事务超过 60ms 预算。
    let (locked_tx, locked_rx) = std_mpsc::sync_channel::<()>(1);
    let (release_tx, release_rx) = std_mpsc::sync_channel::<()>(1);
    let db_path = temp.db_path.clone();
    let locker = std::thread::spawn(move || {
        let conn = Connection::open(&db_path).expect("open external locker");
        conn.execute_batch("BEGIN IMMEDIATE;")
            .expect("acquire write lock");
        let _ = locked_tx.send(());
        let _ = release_rx.recv();
        let _ = conn.execute_batch("ROLLBACK;");
    });
    locked_rx.recv().expect("external lock ready");

    let valid_totp = compute_totp_token(totp_secret, fixed_now);
    let resp = send_http(
        addr,
        "POST",
        PATH_ECHO,
        &[
            ("content-type", "application/json"),
            (X_API_KEY_HEADER.as_str(), "ak_overload.sec_overload_503"),
            (X_TOTP_TOKEN_HEADER.as_str(), &valid_totp),
        ],
        Some(r#"{"message":"hi","repeat":1,"tags":[]}"#),
    )
    .await;

    let _ = release_tx.send(());
    locker.join().expect("join locker");

    // 后端存储过载/写预算超时必须精确返回 503 + Retry-After，绝不可降格为 401 或 500。
    let body = assert_hx_error_envelope(&resp, 503);
    assert_eq!(body["error"]["code"], "auth_service_unavailable");
    let retry_after: u64 = resp
        .header("retry-after")
        .expect("503 auth overload must include Retry-After")
        .parse()
        .expect("numeric Retry-After");
    assert!(retry_after >= 1);

    // 锁释放后，同一合法 TOTP 未被超时事务提交消耗，立刻重试必须返回 200！
    tokio::time::sleep(Duration::from_millis(50)).await;
    let recovered = send_http(
        addr,
        "POST",
        PATH_ECHO,
        &[
            ("content-type", "application/json"),
            (X_API_KEY_HEADER.as_str(), "ak_overload.sec_overload_503"),
            (X_TOTP_TOKEN_HEADER.as_str(), &valid_totp),
        ],
        Some(r#"{"message":"hi","repeat":1,"tags":[]}"#),
    )
    .await;
    assert_eq!(
        recovered.status, 200,
        "timed-out auth transaction must not consume TOTP, got body={}",
        recovered.body
    );

    let _ = shutdown_tx.send(());
    let _ = server_task.await;
    let _ = storage.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peer_ip_rate_limit_cannot_be_spoofed_403_preserves_totp_and_auth_failures_ban_ip() {
    let temp = TempDbGuard::new("ip_rl_403_ban");
    let wal_cfg = WalStorageConfig::new(&temp.db_path)
        .with_read_pool_size(2)
        // 连续 3 次鉴权失败即封禁来源真实 IP 60 秒。
        .with_login_failure_policy(Duration::from_secs(60), 3, Duration::from_secs(60))
        .with_metrics_flush_interval(Duration::from_secs(60));
    let storage = Arc::new(SqliteWalStorage::open(wal_cfg).expect("open wal storage"));
    storage
        .sync_endpoints(&default_pilot_catalog_items())
        .await
        .expect("seed catalog");

    let clock_secs = Arc::new(AtomicU64::new(1_771_000_010));
    let clock_ref = Arc::clone(&clock_secs);
    let clock_fn = Arc::new(move || clock_ref.load(Ordering::Acquire));

    let totp_secret = b"hx-403-preserve-totp-secret-32b!";
    let restricted_seed = ApiKeySeed::from_secret("ak_echo_only", "sec_echo_only_888")
        .with_subject("restricted-client")
        .with_totp_secret(totp_secret.to_vec())
        .with_allowed_endpoints([PATH_ECHO.to_owned()]);
    storage
        .upsert_api_key(&restricted_seed)
        .await
        .expect("seed restricted key");

    let route_cfg = PilotRouteConfig::default()
        .with_yiyan_rate_limit(2, 60)
        .with_session_create_rate_limit(2, 60);
    let state = PilotState::from_sqlite(Arc::clone(&storage), route_cfg);
    let verifier =
        HxApiKeyTotpVerifier::from_storage_config(Arc::clone(state.auth_store()), storage.config())
            .with_clock(clock_fn);
    let app = build_pilot_app(state, verifier, &Profile2C2G::frozen()).expect("build app");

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

    // 1. 伪造不同的 x-client-id 与 x-forwarded-for 无法绕过基于真实 TCP ClientPeerAddr 的限流。
    for (fake_cid, fake_xff) in [
        ("spoof-client-a", "203.0.113.1"),
        ("spoof-client-b", "203.0.113.2"),
    ] {
        let ok = send_http(
            addr,
            "GET",
            PATH_YIYAN,
            &[("x-client-id", fake_cid), ("x-forwarded-for", fake_xff)],
            None,
        )
        .await;
        assert_eq!(ok.status, 200, "body={}", ok.body);
    }
    let blocked_rl = send_http(
        addr,
        "GET",
        PATH_YIYAN,
        &[
            ("x-client-id", "spoof-client-c"),
            ("x-forwarded-for", "203.0.113.3"),
        ],
        None,
    )
    .await;
    let err_429 = assert_hx_error_envelope(&blocked_rl, 429);
    assert_eq!(err_429["error"]["code"], "rate_limited");
    assert!(blocked_rl.header("retry-after").is_some());

    // 2. 越权访问 /api/v1/health/wal 返回 403，且绝不消耗该合法 TOTP。
    let valid_totp = compute_totp_token(totp_secret, clock_secs.load(Ordering::Acquire));
    let forbidden_resp = send_http(
        addr,
        "GET",
        PATH_HEALTH_WAL,
        &[
            (X_API_KEY_HEADER.as_str(), "ak_echo_only.sec_echo_only_888"),
            (X_TOTP_TOKEN_HEADER.as_str(), &valid_totp),
        ],
        None,
    )
    .await;
    assert_hx_error_envelope(&forbidden_resp, 403);

    // 立即拿同一个合法 TOTP 访问白名单内的 /api/v1/example/echo -> 必须 200！
    let echo_after_403 = send_http(
        addr,
        "POST",
        PATH_ECHO,
        &[
            ("content-type", "application/json"),
            (X_API_KEY_HEADER.as_str(), "ak_echo_only.sec_echo_only_888"),
            (X_TOTP_TOKEN_HEADER.as_str(), &valid_totp),
        ],
        Some(r#"{"message":"totp preserved","repeat":1,"tags":[]}"#),
    )
    .await;
    assert_eq!(
        echo_after_403.status, 200,
        "403 whitelist rejection must not consume valid TOTP: {}",
        echo_after_403.body
    );

    // 3. 连续 3 次错误 TOTP 触发真实对端 IP (127.0.0.1) 封禁。
    for _ in 0..3 {
        let bad = send_http(
            addr,
            "POST",
            PATH_ECHO,
            &[
                ("content-type", "application/json"),
                (X_API_KEY_HEADER.as_str(), "ak_echo_only.sec_echo_only_888"),
                (X_TOTP_TOKEN_HEADER.as_str(), "00000000"),
            ],
            Some(r#"{"message":"bad","repeat":1,"tags":[]}"#),
        )
        .await;
        assert_hx_error_envelope(&bad, 401);
    }

    // 封禁生效后：即使换全新合法 TOTP 调用受保护路由也必须被 403 拦截。
    clock_secs.fetch_add(60, Ordering::AcqRel);
    let fresh_totp = compute_totp_token(totp_secret, clock_secs.load(Ordering::Acquire));
    let banned_echo = send_http(
        addr,
        "POST",
        PATH_ECHO,
        &[
            ("content-type", "application/json"),
            (X_API_KEY_HEADER.as_str(), "ak_echo_only.sec_echo_only_888"),
            (X_TOTP_TOKEN_HEADER.as_str(), &fresh_totp),
        ],
        Some(r#"{"message":"should ban","repeat":1,"tags":[]}"#),
    )
    .await;
    assert_hx_error_envelope(&banned_echo, 403);

    // 封禁同时阻断公开 /api/v1/session/create，并返回 403 + Cache-Control: private, no-store。
    let banned_session = send_http(
        addr,
        "POST",
        PATH_SESSION_CREATE,
        &[("content-type", "application/json")],
        Some(r#"{"payload":"{}"}"#),
    )
    .await;
    assert_hx_error_envelope(&banned_session, 403);
    assert_eq!(
        banned_session.header("cache-control"),
        Some("private, no-store")
    );

    let _ = shutdown_tx.send(());
    let _ = server_task.await;
    let _ = storage.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hx_error_renderer_whitelists_both_5xx_code_and_message() {
    let app = KastronAppBuilder::new()
        .with_error_renderer(HxErrorRenderer)
        .route(
            RouteSpec::get("leaky_500", "/leaky-500", AccessPolicy::public()),
            || async {
                Err::<kastron::ApiOk<&'static str>, KastronError>(
                    KastronError::internal(
                        "SELECT secret_sha256 FROM api_keys WHERE db='C:\\prod\\hx.sqlite'",
                    )
                    .with_code("sqlite_err_secret_table_C_prod_hx"),
                )
            },
        )
        .build()
        .expect("build app");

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

    let resp = send_http(addr, "GET", "/leaky-500", &[], None).await;
    let body = assert_hx_error_envelope(&resp, 500);
    assert_eq!(body["error"]["code"], "internal_error");
    assert_eq!(body["error"]["message"], "internal server error");
    assert!(!resp.body.contains("sqlite_err"));
    assert!(!resp.body.contains("secret_sha256"));
    assert!(!resp.body.contains("hx.sqlite"));

    let _ = shutdown_tx.send(());
    let _ = server_task.await;
}
