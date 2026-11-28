//! `Hx-Api` 手写 Builder 与过程宏 OpenAPI / 真实 TCP 逐字节等价性断言用例。

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use http::{StatusCode, header};
use serde_json::{Value, json};

use super::{
    InvocationCounters, ROBOTS_TXT_BODY, SERVICE_NAME, SERVICE_VERSION, macro_slice, manual_slice,
    slice_openapi_info,
};
use crate::common::{RawHttpResponse, RunningServer, send_raw, send_simple};
use crate::m1::post_json_request;
use kastron::{
    ApiKeyRecord, ApiKeyVerifier, InMemoryApiKeyStore, REQUEST_ID_HEADER, generate_openapi,
    try_generate_openapi, validate_schema_examples,
};

fn make_default_store() -> Arc<InMemoryApiKeyStore> {
    let store = Arc::new(InMemoryApiKeyStore::new());
    store
        .insert(
            ApiKeyRecord::from_secret("kid_main", "sec_valid_9981")
                .with_subject("svc-client")
                .with_scopes(["echo:write"]),
        )
        .expect("insert default api key");
    store
}

fn extract_non_dynamic_headers(
    case: &str,
    resp: &RawHttpResponse,
) -> (String, BTreeMap<String, Vec<String>>) {
    let req_id = resp
        .headers
        .get(REQUEST_ID_HEADER)
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| panic!("case '{case}': missing non-empty {REQUEST_ID_HEADER}"))
        .to_owned();

    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for name in resp.headers.keys() {
        let lower = name.as_str().to_ascii_lowercase();
        // 仅排除每次请求动态生成的 x-request-id 及按秒变化的 date，其余所有响应头全量对比。
        if lower == REQUEST_ID_HEADER.as_str() || lower == "date" {
            continue;
        }
        let values = resp
            .headers
            .get_all(name)
            .iter()
            .map(|v| v.to_str().expect("ASCII header value").to_owned())
            .collect();
        map.insert(lower, values);
    }
    (req_id, map)
}

fn assert_responses_equivalent(case: &str, manual: &RawHttpResponse, macro_resp: &RawHttpResponse) {
    assert_eq!(
        manual.status, macro_resp.status,
        "case '{case}': status mismatch"
    );
    assert_eq!(
        manual.headers.contains_key(header::DATE),
        macro_resp.headers.contains_key(header::DATE),
        "case '{case}': date header presence mismatch"
    );

    let (man_req_id, man_headers) = extract_non_dynamic_headers(case, manual);
    let (mac_req_id, mac_headers) = extract_non_dynamic_headers(case, macro_resp);
    assert_eq!(
        man_headers, mac_headers,
        "case '{case}': non-dynamic response headers must match completely"
    );

    let is_json = manual
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.starts_with("application/json"));

    if is_json {
        let mut man_json = manual.json();
        let mut mac_json = macro_resp.json();
        if let Some(err) = man_json.get_mut("error").and_then(Value::as_object_mut) {
            if let Some(id) = err.get("request_id").and_then(Value::as_str) {
                assert_eq!(
                    id, man_req_id,
                    "case '{case}': manual error.request_id mismatch"
                );
                err.insert(
                    "request_id".to_owned(),
                    Value::String("<dynamic>".to_owned()),
                );
            }
        }
        if let Some(err) = mac_json.get_mut("error").and_then(Value::as_object_mut) {
            if let Some(id) = err.get("request_id").and_then(Value::as_str) {
                assert_eq!(
                    id, mac_req_id,
                    "case '{case}': macro error.request_id mismatch"
                );
                err.insert(
                    "request_id".to_owned(),
                    Value::String("<dynamic>".to_owned()),
                );
            }
        }
        assert_eq!(
            man_json, mac_json,
            "case '{case}': full JSON response body mismatch"
        );
    } else {
        assert_eq!(
            manual.body, macro_resp.body,
            "case '{case}': full raw response body mismatch"
        );
    }
}

#[tokio::test]
async fn manual_and_macro_openapi_match_100_percent_with_zero_business_handler_calls() {
    let manual_counters = InvocationCounters::default();
    let macro_counters = InvocationCounters::default();

    let manual_app = manual_slice::build_app(
        ApiKeyVerifier::from_shared_store("api_key", make_default_store()),
        manual_counters.clone(),
    );
    let macro_app = macro_slice::build_app(
        ApiKeyVerifier::from_shared_store("api_key", make_default_store()),
        macro_counters.clone(),
    );

    let info = slice_openapi_info();
    let manual_doc = try_generate_openapi(&manual_app, &info).expect("manual OpenAPI valid");
    let macro_doc = try_generate_openapi(&macro_app, &info).expect("macro OpenAPI valid");
    assert_eq!(manual_doc, generate_openapi(&manual_app, &info));
    assert_eq!(macro_doc, generate_openapi(&macro_app, &info));
    assert_eq!(manual_doc, macro_doc, "OpenAPI 3.1.0 JSON must match 100%");

    // 独立断言预期 OpenAPI 结构，防止两端同时漏注册导致假等价通过。
    // 注意：对已挂载文档路由的 app 调用离线 generate_openapi 会包含自身路由 `/openapi.json` 与 `/docs`，
    // 而 `mount_openapi_routes` 默认 `include_self_routes = false`，会在挂载的 `GET /openapi.json` 中排除这两条路由。
    assert_eq!(manual_doc["openapi"], "3.1.0");
    assert_eq!(manual_doc["info"]["title"], "Hx-Api M1 Equivalence Spec");
    assert_eq!(manual_doc["info"]["version"], SERVICE_VERSION);
    let offline_paths: BTreeSet<&str> = manual_doc["paths"]
        .as_object()
        .expect("paths object")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        offline_paths,
        BTreeSet::from([
            "/api/v1/echo",
            "/api/v1/health",
            "/docs",
            "/openapi.json",
            "/robots.txt"
        ])
    );
    let schema_names: BTreeSet<&str> = manual_doc["components"]["schemas"]
        .as_object()
        .expect("components.schemas")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        schema_names,
        BTreeSet::from([
            "FieldViolation",
            "HxEchoRequest",
            "HxEchoResponse",
            "HxHealthResponse",
            "KastronErrorEnvelope",
            "KastronValidationErrorEnvelope",
        ])
    );
    assert_eq!(
        manual_doc["paths"]["/robots.txt"]["get"]["operationId"],
        "getRobotsTxt"
    );
    assert!(
        manual_doc["paths"]["/robots.txt"]["get"]["responses"]["200"]["content"]
            ["text/plain; charset=utf-8"]["schema"]
            .is_object()
    );
    assert_eq!(
        manual_doc["paths"]["/api/v1/health"]["get"]["operationId"],
        "getHealth"
    );
    assert_eq!(
        manual_doc["paths"]["/api/v1/echo"]["post"]["operationId"],
        "postEcho"
    );
    assert!(manual_doc["paths"]["/api/v1/echo"]["post"]["responses"]["422"].is_object());
    assert!(manual_doc["components"]["securitySchemes"]["api_key"].is_object());

    // 独立断言固定 Schema 与示例数量，防止两端同步漏检。
    let manual_val = validate_schema_examples(&manual_app, Duration::from_secs(2))
        .expect("manual schema examples must pass");
    let macro_val = validate_schema_examples(&macro_app, Duration::from_secs(2))
        .expect("macro schema examples must pass");
    assert_eq!(manual_val, macro_val);
    assert_eq!(manual_val.checked_schemas, 4, "expected 4 route schemas");
    assert_eq!(manual_val.checked_examples, 4, "expected 4 route examples");

    // 构造离线文档排除自挂载路由后的预期值，与挂载 GET /openapi.json 交叉比对（其余字段须 100% 字节等价）。
    let mut expected_mounted_doc = manual_doc.clone();
    let mounted_paths = expected_mounted_doc["paths"]
        .as_object_mut()
        .expect("mutable paths object");
    assert!(mounted_paths.remove("/openapi.json").is_some());
    assert!(mounted_paths.remove("/docs").is_some());
    assert_eq!(
        mounted_paths
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>(),
        BTreeSet::from(["/api/v1/echo", "/api/v1/health", "/robots.txt"])
    );

    // 交叉验证挂载 GET /openapi.json 与离线文档一致，同时验证 /docs 独立预期值。
    let manual_srv = RunningServer::spawn(manual_app).await;
    let macro_srv = RunningServer::spawn(macro_app).await;

    let manual_spec = send_simple(manual_srv.addr, "GET", "/openapi.json").await;
    let macro_spec = send_simple(macro_srv.addr, "GET", "/openapi.json").await;
    assert_eq!(manual_spec.status, StatusCode::OK);
    assert_responses_equivalent("GET /openapi.json", &manual_spec, &macro_spec);
    assert_eq!(
        manual_spec.json(),
        expected_mounted_doc,
        "mounted /openapi.json must match offline generate_openapi (excluding self-mounted routes)"
    );
    assert_eq!(
        macro_spec.json(),
        expected_mounted_doc,
        "macro mounted /openapi.json must match offline generate_openapi (excluding self-mounted routes)"
    );

    let manual_docs = send_simple(manual_srv.addr, "GET", "/docs").await;
    let macro_docs = send_simple(macro_srv.addr, "GET", "/docs").await;
    assert_eq!(manual_docs.status, StatusCode::OK);
    assert_responses_equivalent("GET /docs", &manual_docs, &macro_docs);
    assert_eq!(
        manual_docs.headers.get(header::CONTENT_TYPE).unwrap(),
        "text/html; charset=utf-8"
    );
    assert_eq!(
        manual_docs
            .headers
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .unwrap(),
        "nosniff"
    );
    assert!(manual_docs.headers.contains_key("content-security-policy"));
    let docs_html = manual_docs.text();
    assert!(docs_html.contains("Hx-Api M1 Equivalence Spec"));
    assert!(docs_html.contains("/openapi.json"));

    assert_eq!(
        manual_counters.total(),
        0,
        "manual business handlers must stay 0"
    );
    assert_eq!(
        macro_counters.total(),
        0,
        "macro business handlers must stay 0"
    );

    manual_srv.shutdown().await;
    macro_srv.shutdown().await;
}

#[tokio::test]
async fn manual_and_macro_tcp_responses_match_across_all_hx_api_cases() {
    let manual_counters = InvocationCounters::default();
    let macro_counters = InvocationCounters::default();
    let manual_srv = RunningServer::spawn(manual_slice::build_app(
        ApiKeyVerifier::from_shared_store("api_key", make_default_store()),
        manual_counters.clone(),
    ))
    .await;
    let macro_srv = RunningServer::spawn(macro_slice::build_app(
        ApiKeyVerifier::from_shared_store("api_key", make_default_store()),
        macro_counters.clone(),
    ))
    .await;

    // 1. 公开原生 text/plain GET /robots.txt
    let r_man = send_simple(manual_srv.addr, "GET", "/robots.txt").await;
    let r_mac = send_simple(macro_srv.addr, "GET", "/robots.txt").await;
    assert_eq!(r_man.status, StatusCode::OK);
    assert_eq!(r_man.body.as_slice(), ROBOTS_TXT_BODY.as_bytes());
    assert_eq!(
        r_man.headers.get(header::CONTENT_TYPE).unwrap(),
        "text/plain; charset=utf-8"
    );
    assert_responses_equivalent("GET /robots.txt", &r_man, &r_mac);

    // 2. 公开 JSON GET /api/v1/health
    let h_man = send_simple(manual_srv.addr, "GET", "/api/v1/health").await;
    let h_mac = send_simple(macro_srv.addr, "GET", "/api/v1/health").await;
    assert_eq!(h_man.status, StatusCode::OK);
    assert_eq!(
        h_man.json(),
        json!({ "status": "ok", "service": SERVICE_NAME, "version": SERVICE_VERSION })
    );
    assert_responses_equivalent("GET /api/v1/health", &h_man, &h_mac);

    // 3. 缺 Key & 错误 Key -> 401 + WWW-Authenticate（完整响应头与正文一致）
    for (label, hdrs) in [
        ("POST /api/v1/echo missing key", &[][..]),
        (
            "POST /api/v1/echo wrong key",
            &[("X-API-Key", "kid_main.wrong_secret_000")][..],
        ),
    ] {
        let raw = post_json_request("/api/v1/echo", hdrs, r#"{"message":"hi","repeat":2}"#);
        let man = send_raw(manual_srv.addr, &raw, false).await;
        let mac = send_raw(macro_srv.addr, &raw, false).await;
        assert_eq!(man.status, StatusCode::UNAUTHORIZED);
        assert!(man.headers.contains_key(header::WWW_AUTHENTICATE));
        assert_responses_equivalent(label, &man, &mac);
    }

    // 4. 非法 repeat -> 422 字段级 FieldViolation（完整响应头与正文一致）
    let bad_req = post_json_request(
        "/api/v1/echo",
        &[("X-API-Key", "kid_main.sec_valid_9981")],
        r#"{"message":"hi","repeat":9}"#,
    );
    let v_man = send_raw(manual_srv.addr, &bad_req, false).await;
    let v_mac = send_raw(macro_srv.addr, &bad_req, false).await;
    assert_eq!(v_man.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_responses_equivalent("POST /api/v1/echo invalid repeat", &v_man, &v_mac);
    let v_man_j = v_man.json();
    assert_eq!(v_man_j["error"]["code"], "validation_failed");
    let violations = v_man_j["error"]["details"]["violations"]
        .as_array()
        .expect("violations array");
    assert_eq!(violations.len(), 1);
    assert_eq!(
        (&violations[0]["field"], &violations[0]["code"]),
        (&json!("repeat"), &json!("max_value"))
    );

    // 5. 合法 Key（X-API-Key & Authorization: Bearer）-> 200（完整响应头与正文一致）
    for (label, hdr) in [
        (
            "POST /api/v1/echo X-API-Key",
            ("X-API-Key", "kid_main.sec_valid_9981"),
        ),
        (
            "POST /api/v1/echo Bearer",
            ("Authorization", "Bearer kid_main.sec_valid_9981"),
        ),
    ] {
        let ok_req = post_json_request(
            "/api/v1/echo",
            &[hdr],
            r#"{"message":"kastron","repeat":3}"#,
        );
        let o_man = send_raw(manual_srv.addr, &ok_req, false).await;
        let o_mac = send_raw(macro_srv.addr, &ok_req, false).await;
        assert_eq!(o_man.status, StatusCode::OK);
        assert_eq!(
            o_man.json(),
            json!({ "echoed": "kastron kastron kastron", "count": 3, "caller": "svc-client" })
        );
        assert_responses_equivalent(label, &o_man, &o_mac);
    }

    assert_eq!(
        (
            manual_counters.echo.load(Ordering::SeqCst),
            macro_counters.echo.load(Ordering::SeqCst)
        ),
        (2, 2)
    );
    manual_srv.shutdown().await;
    macro_srv.shutdown().await;
}
