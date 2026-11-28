use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use http::{HeaderValue, Request, header};
use kastron::{AuthError, AuthVerifier, ClientPeerAddr, RouteId};

use crate::auth::{
    HxApiKeyTotpVerifier, HxAuthPolicy, X_API_KEY_HEADER, X_TOTP_TOKEN_HEADER, compute_totp_token,
    verify_totp_window,
};
use crate::config::WalStorageConfig;
use crate::storage::{ApiKeySeed, AuthCredentialStore, SqliteWalStorage};

struct TempAuthDb {
    dir: PathBuf,
    db_path: PathBuf,
}

impl TempAuthDb {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("kastron_pilot_auth_{label}_{pid}_{id}"));
        let _ = std::fs::create_dir_all(&dir);
        let db_path = dir.join("auth.sqlite");
        Self { dir, db_path }
    }
}

impl Drop for TempAuthDb {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn build_parts(
    path: &str,
    api_key_header: Option<&str>,
    bearer: Option<&str>,
    totp: Option<&str>,
    peer_addr: Option<SocketAddr>,
) -> http::request::Parts {
    let mut builder = Request::builder().method("GET").uri(path);
    if let Some(val) = api_key_header {
        builder = builder.header(X_API_KEY_HEADER, HeaderValue::from_str(val).expect("hdr"));
    }
    if let Some(val) = bearer {
        builder = builder.header(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {val}")).expect("hdr"),
        );
    }
    if let Some(val) = totp {
        builder = builder.header(
            X_TOTP_TOKEN_HEADER,
            HeaderValue::from_str(val).expect("hdr"),
        );
    }
    let (mut parts, _) = builder.body(()).expect("req").into_parts();
    if let Some(addr) = peer_addr {
        parts.extensions.insert(ClientPeerAddr(addr));
    }
    parts
}

#[test]
fn totp_matches_rfc6238_appendix_b_sha256_vectors_and_window_bounds() {
    // RFC 6238 Appendix B 官方 SHA-256 测试密钥（32 字节 ASCII "12345678901234567890123456789012"）。
    let rfc_secret = b"12345678901234567890123456789012";
    let vectors = [
        (59u64, "46119246"),
        (1_111_111_109u64, "68084774"),
        (1_111_111_111u64, "67062674"),
        (1_234_567_890u64, "91819424"),
        (2_000_000_000u64, "90698825"),
        (20_000_000_000u64, "77737706"),
        // 含前导零独立交叉验证向量（保留 8 位零填充）。
        (90u64, "02975832"),
        (450u64, "02935384"),
    ];
    for (unix_secs, expected) in vectors {
        assert_eq!(
            compute_totp_token(rfc_secret, unix_secs),
            expected,
            "RFC 6238 SHA-256 mismatch at t={unix_secs}"
        );
    }

    // 30s 精确步长边界：t=29 与 t=30 跨越步长 0 -> 1，t=59 与 t=60 跨越步长 1 -> 2。
    assert_eq!(
        compute_totp_token(rfc_secret, 30),
        compute_totp_token(rfc_secret, 59)
    );
    assert_ne!(
        compute_totp_token(rfc_secret, 29),
        compute_totp_token(rfc_secret, 30)
    );
    assert_ne!(
        compute_totp_token(rfc_secret, 59),
        compute_totp_token(rfc_secret, 60)
    );

    // 30s 精确步长边界：29 与 30 属于相邻步长；±1 步长放行，-2 / +2 步长双向严格拒绝。
    let boundary_t = 1_700_000_010u64; // step = 56_666_667
    let code_minus_2 = compute_totp_token(rfc_secret, boundary_t - 60);
    let code_minus_1 = compute_totp_token(rfc_secret, boundary_t - 30);
    let code_now = compute_totp_token(rfc_secret, boundary_t);
    let code_plus_1 = compute_totp_token(rfc_secret, boundary_t + 30);
    let code_plus_2 = compute_totp_token(rfc_secret, boundary_t + 60);

    assert_eq!(
        verify_totp_window(rfc_secret, &code_minus_2, boundary_t, 1),
        None
    );
    assert_eq!(
        verify_totp_window(rfc_secret, &code_minus_1, boundary_t, 1),
        Some((boundary_t - 30) / 30)
    );
    assert_eq!(
        verify_totp_window(rfc_secret, &code_now, boundary_t, 1),
        Some(boundary_t / 30)
    );
    assert_eq!(
        verify_totp_window(rfc_secret, &code_plus_1, boundary_t, 1),
        Some((boundary_t + 30) / 30)
    );
    assert_eq!(
        verify_totp_window(rfc_secret, &code_plus_2, boundary_t, 1),
        None
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verifier_enforces_atomic_replay_whitelist_before_totp_ip_ban_and_503_overload() {
    let temp = TempAuthDb::new("verifier_e2e");
    let cfg = WalStorageConfig::new(&temp.db_path)
        .with_read_pool_size(4)
        .with_totp_window_steps(1)
        .with_write_wait_budget(Duration::from_millis(60))
        .with_login_failure_policy(Duration::from_secs(600), 3, Duration::from_secs(600))
        .with_metrics_flush_interval(Duration::from_secs(60));
    let storage = Arc::new(SqliteWalStorage::open(cfg.clone()).expect("open storage"));

    let totp_secret = b"hx-pilot-totp-secret-for-test-only";
    let seed = ApiKeySeed::from_secret("hx_key_01", "very-high-entropy-secret-value")
        .with_subject("tenant_alpha")
        .with_scopes(["read:info", "query:api"])
        .with_totp_secret(totp_secret.to_vec())
        .with_require_totp(true)
        .with_allowed_endpoints(["/api/v1/info", "/api/v1/tools/*"]);
    storage.upsert_api_key(&seed).await.expect("upsert key");

    let fixed_now = 1_750_000_005u64;
    let verifier = Arc::new(
        HxApiKeyTotpVerifier::from_storage_config(storage.clone(), &cfg)
            .with_clock(Arc::new(move || fixed_now)),
    );
    let route_id = RouteId::from("api.v1.info");
    let valid_totp = compute_totp_token(totp_secret, fixed_now);

    // 1. 先请求未授权端点 -> 403 Forbidden，且绝不消耗有效 TOTP！
    let forbidden_parts = build_parts(
        "/api/v1/admin/delete",
        Some("hx_key_01.very-high-entropy-secret-value"),
        None,
        Some(&valid_totp),
        None,
    );
    let forbidden_err = verifier
        .verify(&forbidden_parts, &RouteId::from("api.v1.admin.delete"))
        .await
        .expect_err("must forbid unauthorized path");
    assert!(matches!(forbidden_err, AuthError::Forbidden { .. }));

    // 2. 用刚才未被消耗的同一 valid_totp 发起 16 并发冲击已授权端点：严格 1 成功 15 拒绝！
    let barrier = Arc::new(tokio::sync::Barrier::new(16));
    let mut handles = Vec::with_capacity(16);
    for _ in 0..16 {
        let v = Arc::clone(&verifier);
        let b = Arc::clone(&barrier);
        let r = route_id.clone();
        let code = valid_totp.clone();
        handles.push(tokio::spawn(async move {
            let parts = build_parts(
                "/api/v1/info",
                Some("hx_key_01.very-high-entropy-secret-value"),
                None,
                Some(&code),
                None,
            );
            b.wait().await;
            v.verify(&parts, &r).await
        }));
    }

    let mut ok_count = 0usize;
    let mut unauth_count = 0usize;
    for h in handles {
        match h.await.expect("join") {
            Ok(caller) => {
                ok_count += 1;
                assert_eq!(caller.subject(), "tenant_alpha");
                assert_eq!(caller.log_subject(), Some("hx_key_01"));
                assert_eq!(caller.attribute("key_id"), Some("hx_key_01"));
                assert_eq!(caller.attribute("key_version"), Some("1"));
                assert_eq!(caller.attribute("totp_verified"), Some("true"));
                let dbg = format!("{caller:?}");
                assert!(!dbg.contains("very-high-entropy-secret-value"));
                assert!(!dbg.contains(&valid_totp));
            }
            Err(AuthError::Unauthenticated { .. }) => {
                unauth_count += 1;
            }
            Err(other) => panic!("unexpected error variant: {other:?}"),
        }
    }
    assert_eq!(ok_count, 1);
    assert_eq!(unauth_count, 15);

    // 3. Bearer 形式 + 前缀通配路径 + 下一有效步长（+30s 在 ±1 窗口内）应放行。
    let next_step_totp = compute_totp_token(totp_secret, fixed_now + 30);
    let bearer_parts = build_parts(
        "/api/v1/tools/ping",
        None,
        Some("hx_key_01.very-high-entropy-secret-value"),
        Some(&next_step_totp),
        None,
    );
    let caller = verifier
        .verify(&bearer_parts, &RouteId::from("api.v1.tools.ping"))
        .await
        .expect("bearer + wildcard allowed");
    assert_eq!(caller.subject(), "tenant_alpha");

    // 4. 来源 IP 连续 3 次鉴权失败后自动封禁，第 4 次即便使用合法凭据也返回 403 Forbidden。
    let attacker_peer: SocketAddr = "198.51.100.77:54321".parse().expect("addr");
    for _ in 0..3 {
        let bad_parts = build_parts(
            "/api/v1/info",
            Some("hx_key_01.wrong-secret"),
            None,
            Some(&next_step_totp),
            Some(attacker_peer),
        );
        let err = verifier
            .verify(&bad_parts, &route_id)
            .await
            .expect_err("bad secret must fail");
        assert!(matches!(err, AuthError::Unauthenticated { .. }));
    }
    let prev_step_totp = compute_totp_token(totp_secret, fixed_now - 30);
    let banned_parts = build_parts(
        "/api/v1/info",
        Some("hx_key_01.very-high-entropy-secret-value"),
        None,
        Some(&prev_step_totp),
        Some(attacker_peer),
    );
    let banned_err = verifier
        .verify(&banned_parts, &route_id)
        .await
        .expect_err("banned ip must be rejected");
    assert!(matches!(banned_err, AuthError::Forbidden { .. }));

    // 5. 写线程繁忙超过 write_wait_budget 时，鉴权器必须返回 503 ServiceUnavailable + Retry-After 而非 401！
    let stall_task = {
        let s = Arc::clone(&storage);
        tokio::spawn(async move {
            let _ = s
                .inject_writer_stall_for_test(Duration::from_millis(160))
                .await;
        })
    };
    tokio::time::sleep(Duration::from_millis(15)).await;
    let overloaded_parts = build_parts(
        "/api/v1/info",
        Some("hx_key_01.very-high-entropy-secret-value"),
        None,
        Some(&prev_step_totp),
        None,
    );
    let overload_err = verifier
        .verify(&overloaded_parts, &route_id)
        .await
        .expect_err("stalled writer must yield 503");
    assert!(
        matches!(overload_err, AuthError::ServiceUnavailable { retry_after_secs, .. } if retry_after_secs >= 1),
        "expected AuthError::ServiceUnavailable, got {overload_err:?}"
    );
    let _ = stall_task.await;

    // 6. 吊销 API Key 后版本号递增且立即返回 401。
    assert!(storage.revoke_api_key("hx_key_01").await.expect("revoke"));
    let verifier_later = HxApiKeyTotpVerifier::new(
        storage.clone(),
        HxAuthPolicy::default().with_totp_window_steps(1),
    )
    .with_clock(Arc::new(move || fixed_now + 60));
    let fresh_totp = compute_totp_token(totp_secret, fixed_now + 60);
    let revoked_parts = build_parts(
        "/api/v1/info",
        Some("hx_key_01.very-high-entropy-secret-value"),
        None,
        Some(&fresh_totp),
        None,
    );
    let revoked_err = verifier_later
        .verify(&revoked_parts, &route_id)
        .await
        .expect_err("revoked key must fail");
    assert!(matches!(revoked_err, AuthError::Unauthenticated { .. }));

    let _ = storage.shutdown().await;
}
