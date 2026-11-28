use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::body::Body;
use bytes::Bytes;
use http::{Method, StatusCode, header};
use http_body_util::BodyExt;
use serde::Deserialize;
use serde_json::{Value, json};
use tower::ServiceExt;

use crate::tests::{SpyBody, read_json_response, req_builder};
use crate::{
    AccessPolicy, ApiOk, FallbackSpec, KastronApp, OriginalUri, RawRequest, RequestId, RouteId,
    RouteSpec, StaticTokenVerifier, ValidJson, VerifiedCaller,
};

#[tokio::test]
async fn edge_strips_spoofed_identity_headers_and_tower_extensions() {
    async fn inspect_context(
        opt_caller: Option<VerifiedCaller>,
        OriginalUri(orig): OriginalUri,
        route_id: RouteId,
        req_id: RequestId,
        req: RawRequest,
    ) -> ApiOk<Value> {
        let names: Vec<String> = req
            .headers()
            .keys()
            .map(|k| k.as_str().to_owned())
            .collect();
        ApiOk::new(json!({
            "headers": names,
            "has_caller": opt_caller.is_some() || req.caller().is_some(),
            "orig": orig.to_string(),
            "route_id": route_id.as_str(),
            "req_id": req_id.as_str(),
        }))
    }

    let verifier =
        StaticTokenVerifier::bearer("bearer").with_token("SUPER_SECRET_TOKEN_XYZ", "alice");
    let dbg_str = format!("{verifier:?}");
    assert!(!dbg_str.contains("SUPER_SECRET_TOKEN_XYZ"));
    assert!(dbg_str.contains("<redacted>"));

    let app = KastronApp::builder()
        .auth_verifier("bearer", verifier)
        .route(
            RouteSpec::get("inspect", "/inspect", AccessPolicy::public()),
            inspect_context,
        )
        .fallback(
            FallbackSpec::new("custom_fb", AccessPolicy::public()),
            || async { ApiOk::new(json!({ "fallback": "payload" })) },
        )
        .build()
        .unwrap();

    let mut req = req_builder()
        .uri("/inspect")
        .header("X-Kastron-Subject", "spoofed-root")
        .header("x-kastron-internal-trace", "1")
        .header("X-Forwarded-User", "admin")
        .header("X-Forwarded-Client-Cert", "By=spiffe://evil")
        .header("X-Client-Cert", "MIIC...")
        .header("X-SSL-Client-Cert", "MIIC...")
        .header("X-SSL-Client-Verify", "SUCCESS")
        .header("X-Amzn-Oidc-Identity", "spoofed-aws")
        .header("CF-Access-Authenticated-User-Email", "root@corp.io")
        .header("Forwarded", "for=1.2.3.4;by=proxy")
        .header("X-Auth-User", "admin")
        .header("X-Auth-Request-Email", "admin@corp.io")
        .header("X-Remote-User", "admin")
        .header("Connection", "x-hop-secret, keep-alive, host")
        .header("X-Hop-Secret", "must-be-dropped")
        .header("X-Webhook-Signature", "sha256=abcdef")
        .body(Body::empty())
        .unwrap();

    // 模拟外层嵌入 Tower 中间件预注入伪造上下文扩展
    req.extensions_mut()
        .insert(VerifiedCaller::new("forged-root", "forged"));
    req.extensions_mut()
        .insert(OriginalUri("/forged-original".parse().unwrap()));
    req.extensions_mut().insert(RouteId::new("forged.route"));
    req.extensions_mut()
        .insert(RequestId::from_custom("req_forged_id"));

    let (status, _, body) = read_json_response(app.clone().oneshot(req).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["has_caller"], false);
    assert_eq!(body["orig"], "/inspect");
    assert_eq!(body["route_id"], "inspect");
    assert_ne!(body["req_id"], "req_forged_id");

    let headers = body["headers"].as_array().unwrap();
    let has = |name: &str| headers.iter().any(|v| v.as_str() == Some(name));
    for stripped in [
        "x-kastron-subject",
        "x-kastron-internal-trace",
        "x-forwarded-user",
        "x-forwarded-client-cert",
        "x-client-cert",
        "x-ssl-client-cert",
        "x-ssl-client-verify",
        "x-amzn-oidc-identity",
        "cf-access-authenticated-user-email",
        "forwarded",
        "x-auth-user",
        "x-auth-request-email",
        "x-remote-user",
        "x-hop-secret",
        "connection",
    ] {
        assert!(!has(stripped), "header {stripped} must be stripped");
    }
    assert!(has("host"));
    assert!(has("x-webhook-signature"));

    // 自定义 fallback 在 Tower 接口处理 HEAD 请求时必须裁剪实际 Body 并保留 Content-Length
    let head_fb = req_builder()
        .method(Method::HEAD)
        .uri("/unmatched-path")
        .body(Body::empty())
        .unwrap();
    let fb_res = app.oneshot(head_fb).await.unwrap();
    assert_eq!(fb_res.status(), StatusCode::OK);
    let cl: usize = fb_res
        .headers()
        .get(header::CONTENT_LENGTH)
        .unwrap()
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(cl > 0);
    let fb_bytes = fb_res.into_body().collect().await.unwrap().to_bytes();
    assert!(fb_bytes.is_empty());
}

#[tokio::test]
async fn edge_strips_hop_by_hop_header_even_when_connection_contains_obs_text() {
    async fn inspect_headers(req: RawRequest) -> ApiOk<Value> {
        let names: Vec<String> = req
            .headers()
            .keys()
            .map(|k| k.as_str().to_owned())
            .collect();
        ApiOk::new(json!({ "headers": names }))
    }

    let app = KastronApp::builder()
        .route(
            RouteSpec::get("inspect", "/inspect", AccessPolicy::public()),
            inspect_headers,
        )
        .build()
        .unwrap();

    let conn_with_obs_text =
        header::HeaderValue::from_bytes(b"obs-\xff-token, x-hop-secret, host").unwrap();
    let req = req_builder()
        .uri("/inspect")
        .header(header::CONNECTION, conn_with_obs_text)
        .header("X-Hop-Secret", "must-be-dropped")
        .header("X-Keep-Me", "preserved")
        .body(Body::empty())
        .unwrap();

    let (status, _, body) = read_json_response(app.oneshot(req).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    let headers = body["headers"].as_array().unwrap();
    let has = |name: &str| headers.iter().any(|v| v.as_str() == Some(name));

    assert!(!has("x-hop-secret"));
    assert!(!has("connection"));
    assert!(has("host"));
    assert!(has("x-keep-me"));
}

#[tokio::test]
async fn method_inner_auth_gate_preserves_405_inherits_head_and_short_circuits_before_body() {
    #[derive(Deserialize)]
    struct CreateOrder {
        item: String,
    }

    async fn list_orders(
        caller: VerifiedCaller,
        opt_caller: Option<VerifiedCaller>,
    ) -> ApiOk<Value> {
        assert_eq!(Some(&caller), opt_caller.as_ref());
        ApiOk::new(json!({ "caller": caller.subject(), "scheme": caller.scheme() }))
    }

    async fn create_order(
        caller: VerifiedCaller,
        ValidJson(payload): ValidJson<CreateOrder>,
    ) -> ApiOk<Value> {
        ApiOk::created(json!({ "caller": caller.subject(), "item": payload.item }))
    }

    let verifier = StaticTokenVerifier::bearer("api_token")
        .with_token("good-secret", "user_42")
        .with_forbidden_token("suspended-secret", "account suspended");

    let app = KastronApp::builder()
        .auth_verifier("api_token", verifier)
        .route(
            RouteSpec::get(
                "orders.list",
                "/orders",
                AccessPolicy::protected("api_token"),
            ),
            list_orders,
        )
        .route(
            RouteSpec::post(
                "orders.create",
                "/orders",
                AccessPolicy::protected("api_token"),
            ),
            create_order,
        )
        .build()
        .unwrap();

    let bad_method_req = req_builder()
        .method(Method::DELETE)
        .uri("/orders")
        .body(Body::empty())
        .unwrap();
    let (status, headers, body) =
        read_json_response(app.clone().oneshot(bad_method_req).await.unwrap()).await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
    let allow = headers.get(header::ALLOW).unwrap().to_str().unwrap();
    assert!(allow.contains("GET"));
    assert!(allow.contains("HEAD"));
    assert!(allow.contains("POST"));
    assert_eq!(body["error"]["code"], "method_not_allowed");

    let polled_401 = Arc::new(AtomicBool::new(false));
    let spy_401 = SpyBody {
        polled: Arc::clone(&polled_401),
        payload: Some(Bytes::from_static(br#"{"item":"laptop"}"#)),
    };
    let unauth_post = req_builder()
        .method(Method::POST)
        .uri("/orders")
        .header(header::CONTENT_TYPE, "application/json")
        .body(spy_401)
        .unwrap();
    let (status, headers, body) =
        read_json_response(app.clone().oneshot(unauth_post).await.unwrap()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(headers.get(header::WWW_AUTHENTICATE).unwrap(), "Bearer");
    assert_eq!(body["error"]["code"], "unauthorized");
    assert!(!polled_401.load(Ordering::SeqCst));

    let polled_403 = Arc::new(AtomicBool::new(false));
    let spy_403 = SpyBody {
        polled: Arc::clone(&polled_403),
        payload: Some(Bytes::from_static(br#"{"item":"laptop"}"#)),
    };
    let forbidden_post = req_builder()
        .method(Method::POST)
        .uri("/orders")
        .header(header::AUTHORIZATION, "Bearer suspended-secret")
        .header(header::CONTENT_TYPE, "application/json")
        .body(spy_403)
        .unwrap();
    let (status, _, body) =
        read_json_response(app.clone().oneshot(forbidden_post).await.unwrap()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"]["code"], "forbidden");
    assert!(!polled_403.load(Ordering::SeqCst));

    let head_unauth = req_builder()
        .method(Method::HEAD)
        .uri("/orders")
        .body(Body::empty())
        .unwrap();
    let res = app.clone().oneshot(head_unauth).await.unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        res.headers().get(header::WWW_AUTHENTICATE).unwrap(),
        "Bearer"
    );
    assert!(
        res.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty()
    );

    let head_ok = req_builder()
        .method(Method::HEAD)
        .uri("/orders")
        .header(header::AUTHORIZATION, "bearer good-secret")
        .body(Body::empty())
        .unwrap();
    let res = app.clone().oneshot(head_ok).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert!(
        res.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty()
    );

    let ok_post = req_builder()
        .method(Method::POST)
        .uri("/orders")
        .header(header::AUTHORIZATION, "Bearer good-secret")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"item":"keyboard"}"#))
        .unwrap();
    let (status, _, body) = read_json_response(app.oneshot(ok_post).await.unwrap()).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(body["caller"], "user_42");
    assert_eq!(body["item"], "keyboard");
}
