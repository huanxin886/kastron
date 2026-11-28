//! Kastron M0 路由、鉴权、头清理与 Webhook 验签真实 TCP 集成测试。

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use axum::body::Body;
use hmac::Mac;
use http::{HeaderMap, HeaderValue, StatusCode, header};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

use crate::common::{
    HmacSha256, RunningServer, WEBHOOK_SECRET, decode_hex_32, read_http_response,
    read_keepalive_http_response, send_raw, send_simple, sign_webhook, wait_active_zero,
};
use kastron::{
    AccessPolicy, ApiOk, BuildError, FallbackSpec, KastronApp, KastronError, KastronResult,
    RawRequest, RouteId, RouteSpec, StaticTokenVerifier, ValidJson, VerifiedCaller,
};

#[tokio::test]
async fn tcp_ambiguous_uri_matrix_and_strict_trailing_slash() {
    async fn items_no_slash() -> ApiOk<Value> {
        ApiOk::new(json!({ "route": "items_no_slash" }))
    }

    async fn trailing_only() -> ApiOk<Value> {
        ApiOk::new(json!({ "route": "trailing_only" }))
    }

    let app = KastronApp::builder()
        .route(
            RouteSpec::get("items", "/items", AccessPolicy::public()),
            items_no_slash,
        )
        .route(
            RouteSpec::get("trailing", "/trailing/", AccessPolicy::public()),
            trailing_only,
        )
        .build()
        .expect("build URI matrix app");
    let srv = RunningServer::spawn(app).await;

    let rejected_targets: &[&[u8]] = &[
        b"//items",
        b"/items//sub",
        b"/./items",
        b"/items/./sub",
        b"/items/.",
        b"/../items",
        b"/items/../sub",
        b"/items/..",
        b"/items/%2e/sub",
        b"/items/%2e%2e/sub",
        b"/items\\sub",
        b"/items%2fsub",
        b"/items%2Fsub",
        b"/items%5csub",
        b"/items%5Csub",
        b"/items%00",
        b"/items?x=%00",
        b"/items%01",
        b"/items%1f",
        b"/items%7f",
        b"/items\x01",
        b"/items\x7f",
        b"/items#frag",
        b"/items?a=1#frag",
    ];

    for target in rejected_targets {
        let mut raw_req = Vec::from(&b"GET "[..]);
        raw_req.extend_from_slice(target);
        raw_req.extend_from_slice(b" HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");

        let resp = send_raw(srv.addr, &raw_req, false).await;
        assert_eq!(
            resp.status,
            StatusCode::BAD_REQUEST,
            "target {:?} must return 400 Bad Request",
            String::from_utf8_lossy(target)
        );
    }

    // 严格区分尾斜杠：`/items` 与 `/items/` 不互相折叠或重定向
    let r1 = send_simple(srv.addr, "GET", "/items").await;
    assert_eq!(r1.status, StatusCode::OK);
    assert_eq!(r1.json()["route"], "items_no_slash");

    let r2 = send_simple(srv.addr, "GET", "/items/").await;
    assert_eq!(r2.status, StatusCode::NOT_FOUND);

    let r3 = send_simple(srv.addr, "GET", "/trailing/").await;
    assert_eq!(r3.status, StatusCode::OK);
    assert_eq!(r3.json()["route"], "trailing_only");

    let r4 = send_simple(srv.addr, "GET", "/trailing").await;
    assert_eq!(r4.status, StatusCode::NOT_FOUND);

    srv.shutdown().await;
}

#[tokio::test]
async fn tcp_allow_explicit_head_options_and_protected_fallback_in_same_app() {
    use axum::response::IntoResponse as _;

    async fn secret_resource(caller: VerifiedCaller) -> ApiOk<Value> {
        ApiOk::new(json!({ "secret": true, "subject": caller.subject() }))
    }

    async fn create_item() -> ApiOk<Value> {
        ApiOk::created(json!({ "created": true }))
    }

    async fn public_read() -> ApiOk<Value> {
        ApiOk::new(json!({ "kind": "public_get" }))
    }

    async fn explicit_head_handler() -> http::Response<Body> {
        let payload = br#"{"head_probe":true}"#;
        let mut res = http::Response::new(Body::from(&payload[..]));
        res.headers_mut()
            .insert("x-head-handler", HeaderValue::from_static("explicit"));
        res
    }

    async fn explicit_options_handler() -> http::Response<Body> {
        let mut res = ApiOk::new(json!({ "options": true })).into_response();
        res.headers_mut()
            .insert("x-options-handler", HeaderValue::from_static("explicit"));
        res
    }

    async fn protected_fb(caller: VerifiedCaller, route_id: RouteId) -> ApiOk<Value> {
        ApiOk::new(json!({
            "fallback": true,
            "subject": caller.subject(),
            "route_id": route_id.as_str(),
        }))
    }

    let verifier = StaticTokenVerifier::bearer("bearer").with_token("valid-tok", "alice");

    // 同一应用同时注册隐式 HEAD、显式受保护 HEAD、显式 OPTIONS 与受保护 fallback，验证路由匹配与 Allow 不串扰。
    let app = KastronApp::builder()
        .auth_verifier("bearer", verifier)
        .route(
            RouteSpec::get(
                "res.get",
                "/protected/resource",
                AccessPolicy::protected("bearer"),
            ),
            secret_resource,
        )
        .route(
            RouteSpec::post("res.post", "/protected/resource", AccessPolicy::public()),
            create_item,
        )
        .route(
            RouteSpec::get("eh.get", "/explicit-head", AccessPolicy::public()),
            public_read,
        )
        .route(
            RouteSpec::head(
                "eh.head",
                "/explicit-head",
                AccessPolicy::protected("bearer"),
            ),
            explicit_head_handler,
        )
        .route(
            RouteSpec::get("opt.get", "/with-options", AccessPolicy::public()),
            public_read,
        )
        .route(
            RouteSpec::post("opt.post", "/with-options", AccessPolicy::public()),
            create_item,
        )
        .route(
            RouteSpec::options("opt.options", "/with-options", AccessPolicy::public()),
            explicit_options_handler,
        )
        .fallback(
            FallbackSpec::new("custom.fb", AccessPolicy::protected("bearer")),
            protected_fb,
        )
        .build()
        .expect("build combined routing policy app");
    let srv = RunningServer::spawn(app).await;

    // 1. 精确 Allow 校验（未带凭据访问未注册 Method 仍须先返 405，且不受 fallback 影响）
    let r_405_res = send_simple(srv.addr, "DELETE", "/protected/resource").await;
    assert_eq!(r_405_res.status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(
        r_405_res.allow_methods(),
        BTreeSet::from(["GET".to_owned(), "HEAD".to_owned(), "POST".to_owned()])
    );

    let r_405_opt = send_simple(srv.addr, "DELETE", "/with-options").await;
    assert_eq!(r_405_opt.status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(
        r_405_opt.allow_methods(),
        BTreeSet::from([
            "GET".to_owned(),
            "HEAD".to_owned(),
            "OPTIONS".to_owned(),
            "POST".to_owned()
        ])
    );

    let r_405_eh = send_simple(srv.addr, "POST", "/explicit-head").await;
    assert_eq!(r_405_eh.status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(
        r_405_eh.allow_methods(),
        BTreeSet::from(["GET".to_owned(), "HEAD".to_owned()])
    );

    // 2. 显式 OPTIONS 正常命中业务处理
    let r_opt = send_simple(srv.addr, "OPTIONS", "/with-options").await;
    assert_eq!(r_opt.status, StatusCode::OK);
    assert_eq!(r_opt.headers.get("x-options-handler").unwrap(), "explicit");
    assert_eq!(r_opt.json()["options"], true);

    // 3. 显式 HEAD 拥有独立保护策略：公开 GET 放行，未鉴权 HEAD 返回 401；鉴权后走显式 HEAD 且响应体严格为空
    let eh_get = send_simple(srv.addr, "GET", "/explicit-head").await;
    assert_eq!(eh_get.status, StatusCode::OK);
    assert_eq!(eh_get.json()["kind"], "public_get");

    let eh_head_unauth = send_simple(srv.addr, "HEAD", "/explicit-head").await;
    assert_eq!(eh_head_unauth.status, StatusCode::UNAUTHORIZED);
    assert!(eh_head_unauth.body.is_empty());

    let eh_head_auth = send_raw(
        srv.addr,
        b"HEAD /explicit-head HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer valid-tok\r\nConnection: close\r\n\r\n",
        true,
    )
    .await;
    assert_eq!(eh_head_auth.status, StatusCode::OK);
    assert_eq!(
        eh_head_auth.headers.get("x-head-handler").unwrap(),
        "explicit"
    );
    assert_eq!(
        eh_head_auth.headers.get(header::CONTENT_LENGTH).unwrap(),
        "19"
    );
    assert!(eh_head_auth.body.is_empty());

    // 4. 隐式 HEAD 与受保护 fallback（含 EOF 检查与 Keep-Alive 管线校验零字节残留）
    let h_unauth = send_simple(srv.addr, "HEAD", "/protected/resource").await;
    assert_eq!(h_unauth.status, StatusCode::UNAUTHORIZED);
    assert!(h_unauth.headers.contains_key(header::WWW_AUTHENTICATE));
    assert!(h_unauth.body.is_empty());

    let fb_unauth = send_simple(srv.addr, "GET", "/anything").await;
    assert_eq!(fb_unauth.status, StatusCode::UNAUTHORIZED);
    assert!(fb_unauth.headers.contains_key(header::WWW_AUTHENTICATE));

    let fb_head_auth = send_raw(
        srv.addr,
        b"HEAD /anything HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer valid-tok\r\nConnection: close\r\n\r\n",
        true,
    )
    .await;
    assert_eq!(fb_head_auth.status, StatusCode::OK);
    let fb_cl: usize = fb_head_auth
        .headers
        .get(header::CONTENT_LENGTH)
        .unwrap()
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(fb_cl > 0);
    assert!(fb_head_auth.body.is_empty());

    // Keep-Alive 连续发送 HEAD + GET：若 HEAD 泄露任意响应体字节，后续 GET 响应头解析立即失败。
    let mut ka = TcpStream::connect(srv.addr).await.unwrap();
    let mut carry = Vec::new();
    ka.write_all(
        b"HEAD /protected/resource HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer valid-tok\r\n\r\n",
    )
    .await
    .unwrap();
    let ka_head = read_keepalive_http_response(&mut ka, &mut carry, true)
        .await
        .expect("keep-alive implicit HEAD");
    assert_eq!(ka_head.status, StatusCode::OK);
    assert!(ka_head.headers.contains_key(header::CONTENT_LENGTH));
    assert!(ka_head.body.is_empty());

    ka.write_all(
        b"GET /anything HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer valid-tok\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    let ka_fb = read_keepalive_http_response(&mut ka, &mut carry, false)
        .await
        .expect("keep-alive GET after HEAD");
    assert_eq!(ka_fb.status, StatusCode::OK);
    assert_eq!(ka_fb.body.len(), fb_cl);
    assert_eq!(ka_fb.json()["fallback"], true);
    assert_eq!(ka_fb.json()["subject"], "alice");
    assert_eq!(ka_fb.json()["route_id"], "custom.fb");
    drop(ka);

    wait_active_zero(&srv.app).await;
    srv.shutdown().await;
}

#[tokio::test]
async fn tcp_strips_forged_identity_and_connection_hop_by_hop_headers() {
    async fn inspect_headers(headers: HeaderMap) -> ApiOk<Value> {
        let mut seen = BTreeMap::new();
        for (k, v) in &headers {
            seen.insert(
                k.as_str().to_owned(),
                v.to_str().unwrap_or("<non-utf8>").to_owned(),
            );
        }
        ApiOk::new(json!({ "headers": seen }))
    }

    let app = KastronApp::builder()
        .route(
            RouteSpec::get("inspect", "/inspect", AccessPolicy::public()),
            inspect_headers,
        )
        .build()
        .expect("build header inspection app");
    let srv = RunningServer::spawn(app).await;

    let raw_req = concat!(
        "GET /inspect HTTP/1.1\r\n",
        "Host: localhost\r\n",
        "Forwarded: for=10.0.0.1\r\n",
        "X-Forwarded-For: 203.0.113.9\r\n",
        "X-Real-IP: 203.0.113.9\r\n",
        "X-Client-IP: 203.0.113.9\r\n",
        "True-Client-IP: 203.0.113.9\r\n",
        "CF-Connecting-IP: 203.0.113.9\r\n",
        "X-Cluster-Client-IP: 203.0.113.9\r\n",
        "Fastly-Client-IP: 203.0.113.9\r\n",
        "X-Envoy-External-Address: 203.0.113.9\r\n",
        "x-kastron-user: admin\r\n",
        "x-kastron-role: root\r\n",
        "x-forwarded-user: spoofed-fw\r\n",
        "x-forwarded-client-cert: spoofed-cert\r\n",
        "x-client-cert: spoofed-pem\r\n",
        "x-ssl-client-verify: SUCCESS\r\n",
        "x-amzn-oidc-identity: spoofed-oidc\r\n",
        "cf-access-jwt-assertion: spoofed-cf\r\n",
        "x-auth-request-user: spoofed-oauth2-proxy\r\n",
        "x-auth-user: spoofed-auth\r\n",
        "x-remote-user: spoofed-remote\r\n",
        "Connection: close, host, content-length, x-hop-secret, x-hop-trace\r\n",
        "x-hop-secret: drop-me\r\n",
        "x-hop-trace: drop-me-too\r\n",
        "x-safe-header: preserve-me\r\n",
        "\r\n"
    );

    let resp = send_raw(srv.addr, raw_req.as_bytes(), false).await;
    assert_eq!(resp.status, StatusCode::OK);
    let headers_obj = resp.json()["headers"].as_object().cloned().unwrap();

    for forbidden in [
        "forwarded",
        "x-forwarded-for",
        "x-real-ip",
        "x-client-ip",
        "true-client-ip",
        "cf-connecting-ip",
        "x-cluster-client-ip",
        "fastly-client-ip",
        "x-envoy-external-address",
        "x-kastron-user",
        "x-kastron-role",
        "x-forwarded-user",
        "x-forwarded-client-cert",
        "x-client-cert",
        "x-ssl-client-verify",
        "x-amzn-oidc-identity",
        "cf-access-jwt-assertion",
        "x-auth-request-user",
        "x-auth-user",
        "x-remote-user",
        "x-hop-secret",
        "x-hop-trace",
    ] {
        assert!(
            !headers_obj.contains_key(forbidden),
            "forged/hop header '{forbidden}' must be stripped"
        );
    }
    assert_eq!(headers_obj.get("host").unwrap(), "localhost");
    assert_eq!(headers_obj.get("x-safe-header").unwrap(), "preserve-me");

    srv.shutdown().await;
}

#[tokio::test]
async fn tcp_auth_closure_missing_verifier_short_circuit_no_body_403_and_caller() {
    async fn guarded_echo(
        caller: VerifiedCaller,
        ValidJson(val): ValidJson<Value>,
    ) -> ApiOk<Value> {
        ApiOk::new(json!({
            "subject": caller.subject(),
            "scheme": caller.scheme(),
            "scopes": caller.scopes(),
            "tenant": caller.attribute("tenant"),
            "payload": val,
        }))
    }

    let missing = KastronApp::builder()
        .route(
            RouteSpec::post("echo", "/echo", AccessPolicy::protected("bearer")),
            guarded_echo,
        )
        .build();
    assert!(matches!(
        missing,
        Err(BuildError::MissingAuthVerifier { .. })
    ));

    let caller = VerifiedCaller::new("svc-worker", "bearer")
        .with_scopes(["read", "write"])
        .with_attribute("tenant", "acme");
    let verifier = StaticTokenVerifier::bearer("bearer")
        .with_caller("good-token", caller)
        .with_forbidden_token("banned-token", "account suspended");

    let app = KastronApp::builder()
        .auth_verifier("bearer", verifier)
        .route(
            RouteSpec::post("echo", "/echo", AccessPolicy::protected("bearer")),
            guarded_echo,
        )
        .build()
        .expect("build auth app");
    let srv = RunningServer::spawn(app).await;

    // 无效凭据短路 401 且绝不等待/读取请求体
    let mut no_body_conn = TcpStream::connect(srv.addr).await.unwrap();
    no_body_conn
        .write_all(
            b"POST /echo HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer invalid\r\nContent-Type: application/json\r\nContent-Length: 65536\r\n\r\n",
        )
        .await
        .unwrap();
    no_body_conn.flush().await.unwrap();
    let r_401 = tokio::time::timeout(
        Duration::from_millis(500),
        read_http_response(&mut no_body_conn, false),
    )
    .await
    .expect("auth rejection must short-circuit without reading body")
    .expect("read 401 response");
    assert_eq!(r_401.status, StatusCode::UNAUTHORIZED);
    assert!(r_401.headers.contains_key(header::WWW_AUTHENTICATE));
    drop(no_body_conn);

    // 封禁凭据 -> 403 Forbidden
    let r_403 = send_raw(
        srv.addr,
        b"POST /echo HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer banned-token\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
        false,
    )
    .await;
    assert_eq!(r_403.status, StatusCode::FORBIDDEN);
    assert_eq!(r_403.json()["error"]["code"], "forbidden");

    // 有效凭据注入只读 VerifiedCaller
    let r_200 = send_raw(
        srv.addr,
        b"POST /echo HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer good-token\r\nContent-Type: application/json\r\nContent-Length: 10\r\nConnection: close\r\n\r\n{\"ok\":123}",
        false,
    )
    .await;
    assert_eq!(r_200.status, StatusCode::OK);
    let body = r_200.json();
    assert_eq!(body["subject"], "svc-worker");
    assert_eq!(body["scheme"], "bearer");
    assert_eq!(body["scopes"], json!(["read", "write"]));
    assert_eq!(body["tenant"], "acme");
    assert_eq!(body["payload"]["ok"], 123);

    wait_active_zero(&srv.app).await;
    srv.shutdown().await;
}

#[tokio::test]
async fn tcp_webhook_hmac_sha256_verifies_raw_target_and_bytes_before_json_parse() {
    #[derive(Deserialize, Serialize)]
    struct HookPayload {
        event: String,
    }

    async fn webhook(raw: RawRequest) -> KastronResult<ApiOk<Value>> {
        let target = raw
            .raw_target()
            .cloned()
            .ok_or_else(|| KastronError::bad_request("missing target"))?;
        let sig_hex = raw
            .headers()
            .get("x-signature")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
            .ok_or_else(|| KastronError::unauthorized("missing signature"))?;
        let sig = decode_hex_32(&sig_hex)
            .ok_or_else(|| KastronError::unauthorized("malformed signature"))?;
        let body = raw.into_limited_bytes(16 * 1024).await?;

        let mut mac = HmacSha256::new_from_slice(WEBHOOK_SECRET).unwrap();
        mac.update(target.as_bytes());
        mac.update(b"\n");
        mac.update(&body);
        mac.verify_slice(&sig)
            .map_err(|_| KastronError::unauthorized("bad signature"))?;

        let parsed: HookPayload =
            serde_json::from_slice(&body).map_err(|_| KastronError::bad_request("bad json"))?;
        Ok(ApiOk::new(json!({
            "event": parsed.event,
            "target": target.as_str(),
        })))
    }

    let app = KastronApp::builder()
        .route(
            RouteSpec::post("webhook", "/webhooks/events", AccessPolicy::public()),
            webhook,
        )
        .build()
        .expect("build webhook app");
    let srv = RunningServer::spawn(app).await;

    let target = "/webhooks/events?topic=orders&v=1";
    let body = br#"{"event":"order.paid"}"#;
    let sig = sign_webhook(target, body);

    let make_req = |t: &str, sig_hdr: Option<&str>, payload: &[u8]| -> Vec<u8> {
        let mut s = format!(
            "POST {t} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
            payload.len()
        );
        if let Some(sh) = sig_hdr {
            s.push_str(&format!("x-signature: {sh}\r\n"));
        }
        s.push_str("\r\n");
        let mut out = s.into_bytes();
        out.extend_from_slice(payload);
        out
    };

    let ok = send_raw(srv.addr, &make_req(target, Some(&sig), body), false).await;
    assert_eq!(ok.status, StatusCode::OK);
    assert_eq!(ok.json()["event"], "order.paid");

    let missing = send_raw(srv.addr, &make_req(target, None, b"{broken"), false).await;
    assert_eq!(missing.status, StatusCode::UNAUTHORIZED);

    let bad = send_raw(
        srv.addr,
        &make_req(target, Some(&"0".repeat(64)), b"{broken"),
        false,
    )
    .await;
    assert_eq!(bad.status, StatusCode::UNAUTHORIZED);

    let spaced = br#"{"event": "order.paid"}"#;
    assert_eq!(
        send_raw(srv.addr, &make_req(target, Some(&sig), spaced), false)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send_raw(
            srv.addr,
            &make_req("/webhooks/events?v=1&topic=orders", Some(&sig), body),
            false,
        )
        .await
        .status,
        StatusCode::UNAUTHORIZED
    );

    let broken = b"{broken";
    let bad_json_sig = sign_webhook(target, broken);
    let parsed_err = send_raw(
        srv.addr,
        &make_req(target, Some(&bad_json_sig), broken),
        false,
    )
    .await;
    assert_eq!(parsed_err.status, StatusCode::BAD_REQUEST);

    srv.shutdown().await;
}
