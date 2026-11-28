use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use bytes::Bytes;
use http::{StatusCode, header};
use serde_json::json;
use sha2::{Digest, Sha256};
use tower::ServiceExt;

use crate::api_key::{
    ApiKeyHeaderSource, ApiKeyLookupFuture, ApiKeyRecord, ApiKeyStore, ApiKeyVerifier,
    InMemoryApiKeyStore, X_API_KEY_HEADER,
};
use crate::tests::{SpyBody, read_json_response, req_builder};
use crate::{AccessPolicy, ApiOk, KastronApp, RouteSpec, VerifiedCaller};

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[tokio::test]
async fn h5_api_key_tombstones_rotate_unrevoke_monotonic_clock_and_real_digest_redaction() {
    let now_clock = Arc::new(AtomicU64::new(1_700_000_000));
    let clock_reader = Arc::clone(&now_clock);

    let store = InMemoryApiKeyStore::new();
    let raw_secret_active = "s3cr3t_live_high_entropy_998877665544332211";
    let raw_secret_disabled = "s3cr3t_disabled_high_entropy_11223344556677";

    // 计算真实 SHA-256 摘要十六进制表示，严格断言 record / store / verifier 的 Debug 绝不泄露真实摘要。
    let actual_digest = Sha256::digest(raw_secret_active.as_bytes());
    let actual_hex_lower = hex_lower(&actual_digest);
    let actual_hex_upper = actual_hex_lower.to_ascii_uppercase();
    let actual_hex_prefix = &actual_hex_lower[..16];

    let active_record = ApiKeyRecord::from_secret("kid_active", raw_secret_active)
        .with_subject("svc_billing")
        .with_scopes(["orders:read", "orders:write"])
        // 尝试通过自定义属性覆盖保留字段 key_id，必须被忽略/禁止
        .with_attribute("key_id", "FORGED_KEY_ID")
        .with_attribute("tenant", "t_42")
        .with_expires_at(Some(1_700_000_060));

    // 回归 #5：with_subject 绝不隐式覆盖默认非敏感 log_subject（仍为 key_id），仅显式 with_log_subject 可变更
    assert_eq!(active_record.subject(), "svc_billing");
    assert_eq!(active_record.log_subject(), Some("kid_active"));
    let explicit_log_rec = active_record
        .clone()
        .with_log_subject(Some(Arc::from("safe_log_id")));
    assert_eq!(explicit_log_rec.log_subject(), Some("safe_log_id"));

    store.insert(active_record.clone()).unwrap();
    store
        .insert(
            ApiKeyRecord::from_secret("kid_disabled", raw_secret_disabled)
                .with_disabled(true)
                .with_scopes(["orders:read"]),
        )
        .unwrap();

    let verifier = ApiKeyVerifier::from_shared_store("api_key", Arc::new(store.clone()))
        .with_key_prefix("ak_")
        .with_clock(move || clock_reader.load(Ordering::SeqCst));

    for dump in [
        format!("{active_record:?}"),
        format!("{store:?}"),
        format!("{verifier:?}"),
    ] {
        assert!(
            !dump.contains(raw_secret_active),
            "plaintext leaked: {dump}"
        );
        assert!(
            !dump.contains(&actual_hex_lower),
            "sha256 hex leaked: {dump}"
        );
        assert!(
            !dump.contains(&actual_hex_upper),
            "sha256 HEX leaked: {dump}"
        );
        assert!(
            !dump.contains(actual_hex_prefix),
            "sha256 prefix leaked: {dump}"
        );
        assert!(dump.contains("<redacted>"));
    }

    let app = KastronApp::builder()
        .auth_verifier("api_key", verifier)
        .route(
            RouteSpec::post(
                "orders.inspect",
                "/orders",
                AccessPolicy::protected("api_key"),
            ),
            |caller: VerifiedCaller| async move {
                ApiOk::new(json!({
                    "subject": caller.subject(),
                    "key_id": caller.attribute("key_id"),
                    "tenant": caller.attribute("tenant"),
                    "can_write": caller.has_scope("orders:write"),
                }))
            },
        )
        .build()
        .unwrap();

    let active_token = format!("ak_kid_active.{raw_secret_active}");

    // 1. 正常通过 X-API-Key 鉴权，且保留字段 key_id 未被自定义属性覆盖
    let req_x = req_builder()
        .method("POST")
        .uri("/orders")
        .header(X_API_KEY_HEADER, &active_token)
        .body(axum::body::Body::empty())
        .unwrap();
    let (status, _, body) = read_json_response(app.clone().oneshot(req_x).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["subject"], "svc_billing");
    assert_eq!(body["key_id"], "kid_active");
    assert_eq!(body["tenant"], "t_42");
    assert_eq!(body["can_write"], true);

    // 2. 通过 Authorization: Bearer（大小写不敏感）鉴权成功
    let req_bearer = req_builder()
        .method("POST")
        .uri("/orders")
        .header(header::AUTHORIZATION, format!("bearer {active_token}"))
        .body(axum::body::Body::empty())
        .unwrap();
    let (status, _, body) =
        read_json_response(app.clone().oneshot(req_bearer).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["key_id"], "kid_active");

    // 3. 同时携带双凭据头 -> 401 且零触碰请求体
    let spy_polled = Arc::new(AtomicBool::new(false));
    let req_ambig = req_builder()
        .method("POST")
        .uri("/orders")
        .header(X_API_KEY_HEADER, &active_token)
        .header(header::AUTHORIZATION, format!("Bearer {active_token}"))
        .body(SpyBody {
            polled: Arc::clone(&spy_polled),
            payload: Some(Bytes::from_static(b"{\"ignored\":1}")),
        })
        .unwrap();
    let (status, headers, _) =
        read_json_response(app.clone().oneshot(req_ambig).await.unwrap()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(headers.contains_key(header::WWW_AUTHENTICATE));
    assert!(!spy_polled.load(Ordering::SeqCst));

    // 4. 错误密钥访问被 disabled 的 key_id -> 401（不泄露 403）
    let req_wrong = req_builder()
        .method("POST")
        .uri("/orders")
        .header(X_API_KEY_HEADER, "ak_kid_disabled.wrong_secret")
        .body(axum::body::Body::empty())
        .unwrap();
    let (status, _, _) = read_json_response(app.clone().oneshot(req_wrong).await.unwrap()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 5. 正确密钥访问 disabled key_id -> 403
    let req_disabled = req_builder()
        .method("POST")
        .uri("/orders")
        .header(
            X_API_KEY_HEADER,
            format!("ak_kid_disabled.{raw_secret_disabled}"),
        )
        .body(axum::body::Body::empty())
        .unwrap();
    let (status, _, _) = read_json_response(app.clone().oneshot(req_disabled).await.unwrap()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // 6. 单调高水位时钟保护：到达 expires_at 返回 401，即便时钟回拨也绝不复活！
    now_clock.store(1_700_000_060, Ordering::SeqCst);
    let req_expired = req_builder()
        .method("POST")
        .uri("/orders")
        .header(X_API_KEY_HEADER, &active_token)
        .body(axum::body::Body::empty())
        .unwrap();
    let (status, _, _) = read_json_response(app.clone().oneshot(req_expired).await.unwrap()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    now_clock.store(1_700_000_010, Ordering::SeqCst);
    let req_after_rollback = req_builder()
        .method("POST")
        .uri("/orders")
        .header(X_API_KEY_HEADER, &active_token)
        .body(axum::body::Body::empty())
        .unwrap();
    let (status, _, _) =
        read_json_response(app.clone().oneshot(req_after_rollback).await.unwrap()).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "expired key must never resurrect when wall clock rolls back"
    );

    // 7. 撤销墓碑保护：revoke 后 insert 同 key_id 必须报错；rotate 换新 ID 成功；unrevoke 显式恢复
    let secret_v1 = "high_entropy_secret_v1_abcdef0123456789";
    let secret_v2 = "high_entropy_secret_v2_fedcba9876543210";
    store.insert_secret("kid_rot", secret_v1).unwrap();
    assert!(store.revoke("kid_rot"));
    assert!(store.is_revoked_tombstone("kid_rot"));
    assert!(
        store
            .insert(ApiKeyRecord::from_secret("kid_rot", secret_v1))
            .is_err(),
        "re-inserting a revoked key_id must fail explicitly"
    );

    // rotate 同名拒绝，换新名成功并激活新 key
    assert!(
        store
            .rotate("kid_rot", ApiKeyRecord::from_secret("kid_rot", secret_v2))
            .is_err()
    );
    store
        .rotate(
            "kid_rot",
            ApiKeyRecord::from_secret("kid_rot_v2", secret_v2),
        )
        .unwrap();

    let req_v2 = req_builder()
        .method("POST")
        .uri("/orders")
        .header(X_API_KEY_HEADER, format!("ak_kid_rot_v2.{secret_v2}"))
        .body(axum::body::Body::empty())
        .unwrap();
    let (status, _, _) = read_json_response(app.clone().oneshot(req_v2).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);

    // 显式 unrevoke 允许管理员恢复并再次通过
    assert!(store.unrevoke("kid_rot"));
    assert!(!store.is_revoked_tombstone("kid_rot"));
    let req_v1_restored = req_builder()
        .method("POST")
        .uri("/orders")
        .header(X_API_KEY_HEADER, format!("ak_kid_rot.{secret_v1}"))
        .body(axum::body::Body::empty())
        .unwrap();
    let (status, _, _) = read_json_response(app.oneshot(req_v1_restored).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn h5_header_only_challenge_rfc6750_bearer_syntax_comma_rejection_and_store_id_check() {
    let store = InMemoryApiKeyStore::new();
    store
        .insert_secret("k1", "valid_secret_token_001122334455")
        .unwrap();

    // 1. HeaderOnly 默认 challenge 必须为 ApiKey realm="kastron"（绝不误返 Bearer）
    let header_only_app = KastronApp::builder()
        .auth_verifier(
            "api_key",
            ApiKeyVerifier::new("api_key", store.clone()).with_source(
                ApiKeyHeaderSource::HeaderOnly {
                    header_name: X_API_KEY_HEADER,
                },
            ),
        )
        .route(
            RouteSpec::get("h.only", "/h", AccessPolicy::protected("api_key")),
            || async { ApiOk::new(json!({ "ok": true })) },
        )
        .build()
        .unwrap();

    let missing_req = req_builder()
        .method("GET")
        .uri("/h")
        .body(axum::body::Body::empty())
        .unwrap();
    let (status, headers, _) =
        read_json_response(header_only_app.clone().oneshot(missing_req).await.unwrap()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        headers
            .get(header::WWW_AUTHENTICATE)
            .and_then(|v| v.to_str().ok()),
        Some("ApiKey realm=\"kastron\"")
    );

    // 2. X-API-Key 含逗号合并多值必须拒绝
    let comma_x_req = req_builder()
        .method("GET")
        .uri("/h")
        .header(
            X_API_KEY_HEADER,
            "k1.valid_secret_token_001122334455, k2.other",
        )
        .body(axum::body::Body::empty())
        .unwrap();
    let (status, _, _) =
        read_json_response(header_only_app.oneshot(comma_x_req).await.unwrap()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 3. BearerOnly 按 RFC 6750 拒绝非法字符、尾随空格 token 与逗号合并多值
    let bearer_app = KastronApp::builder()
        .auth_verifier(
            "bearer",
            ApiKeyVerifier::new("bearer", store).with_source(ApiKeyHeaderSource::BearerOnly),
        )
        .route(
            RouteSpec::get("b.only", "/b", AccessPolicy::protected("bearer")),
            || async { ApiOk::new(json!({ "ok": true })) },
        )
        .build()
        .unwrap();

    for bad_auth in [
        "Bearer k1.valid_secret_token_001122334455, Bearer k2.other",
        "Bearer k1.valid_secret_token_001122334455 extra_segment",
        "Bearer k1.bad$char@token",
        "Bearer ===",
    ] {
        let req = req_builder()
            .method("GET")
            .uri("/b")
            .header(header::AUTHORIZATION, bad_auth)
            .body(axum::body::Body::empty())
            .unwrap();
        let (status, _, _) =
            read_json_response(bearer_app.clone().oneshot(req).await.unwrap()).await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "malformed Bearer '{bad_auth}' must be rejected"
        );
    }

    // 4. 缺陷自定义 ApiKeyStore 返回与请求不匹配的 key_id 记录 -> 必须拒绝 401
    struct MismatchedKeyIdStore;
    impl ApiKeyStore for MismatchedKeyIdStore {
        fn lookup<'a>(&'a self, _key_id: &'a str) -> ApiKeyLookupFuture<'a> {
            let rec = ApiKeyRecord::from_secret("different_key_id", "secret123");
            Box::pin(async move { Ok(Some(rec)) })
        }
    }
    let mismatch_app = KastronApp::builder()
        .auth_verifier(
            "api_key",
            ApiKeyVerifier::new("api_key", MismatchedKeyIdStore),
        )
        .route(
            RouteSpec::get("m.check", "/m", AccessPolicy::protected("api_key")),
            || async { ApiOk::new(json!({ "ok": true })) },
        )
        .build()
        .unwrap();
    let mismatch_req = req_builder()
        .method("GET")
        .uri("/m")
        .header(X_API_KEY_HEADER, "requested_key_id.secret123")
        .body(axum::body::Body::empty())
        .unwrap();
    let (status, _, _) =
        read_json_response(mismatch_app.oneshot(mismatch_req).await.unwrap()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}
