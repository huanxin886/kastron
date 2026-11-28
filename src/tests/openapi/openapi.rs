use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use http::{Method, StatusCode, header};
use http_body_util::BodyExt;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tower::ServiceExt;

use crate::openapi::{
    DocsUiMode, OpenApiConfig, OpenApiInfo, SchemaExampleError, generate_openapi,
    mount_openapi_routes, try_generate_openapi, validate_schema_examples,
};
use crate::tests::req_builder;
use crate::{
    AccessPolicy, ApiOk, KastronApp, KastronPath, KastronSchema, KastronValidate, RouteSpec,
    SchemaContext, StaticTokenVerifier, ValidatedJson, ValidationErrors, validate_char_len,
};

#[derive(Clone, Debug, Deserialize, Serialize)]
struct UpdateItemReq {
    title: String,
}

impl KastronValidate for UpdateItemReq {
    fn validate(&self) -> Result<(), ValidationErrors> {
        let mut errs = ValidationErrors::new();
        validate_char_len("title", &self.title, Some(3), Some(40), &mut errs);
        errs.into_result()
    }
}

impl KastronSchema for UpdateItemReq {
    fn schema_name() -> &'static str {
        "UpdateItemReq"
    }

    fn json_schema() -> Value {
        json!({
            "type": "object",
            "required": ["title"],
            "properties": {
                "title": { "type": "string", "minLength": 3, "maxLength": 40 }
            }
        })
    }

    fn example() -> Option<Value> {
        Some(json!({ "title": "Valid Title" }))
    }
}

#[test]
fn generate_openapi_and_fixture_validator_never_invoke_business_handlers() {
    let invoked = Arc::new(AtomicBool::new(false));
    let invoked_probe = Arc::clone(&invoked);

    let app = KastronApp::builder()
        .auth_verifier(
            "api_key",
            StaticTokenVerifier::header("api_key", header::HeaderName::from_static("x-api-key"))
                .with_token("k1", "svc"),
        )
        .route(
            RouteSpec::put(
                "items.update",
                "/orgs/{org_id}/items/{*item_path}",
                AccessPolicy::protected("api_key"),
            )
            .summary("Update nested item")
            .tag("items")
            .request_schema_validated::<UpdateItemReq>()
            .response_schema_raw(
                StatusCode::OK,
                "application/json",
                json!({
                    "type": "object",
                    "required": ["updated"],
                    "properties": { "updated": { "type": "boolean" } }
                }),
                Some(json!({ "updated": true })),
            ),
            move |KastronPath((_org, _rest)): KastronPath<(String, String)>,
                  ValidatedJson(_req): ValidatedJson<UpdateItemReq>| {
                let probe = Arc::clone(&invoked_probe);
                async move {
                    probe.store(true, Ordering::SeqCst);
                    panic!("business handler must never run during metadata extraction");
                    #[allow(unreachable_code)]
                    ApiOk::new(json!({ "updated": true }))
                }
            },
        )
        .build()
        .unwrap();

    let info = OpenApiInfo::new("Kastron Inventory API", "1.2.0")
        .summary("Inventory service")
        .description("Pure metadata OpenAPI 3.1 spec");
    let doc = generate_openapi(&app, &info);

    assert!(!invoked.load(Ordering::SeqCst));
    assert_eq!(doc["openapi"], "3.1.0");
    assert_eq!(doc["info"]["title"], "Kastron Inventory API");
    assert_eq!(doc["info"]["version"], "1.2.0");

    let op = &doc["paths"]["/orgs/{org_id}/items/{item_path}"]["put"];
    assert!(
        doc["paths"]
            .get("/orgs/{org_id}/items/{*item_path}")
            .is_none()
    );
    assert_eq!(op["operationId"], "items.update");
    assert_eq!(op["x-kastron-catch-all"], json!(true));
    assert_eq!(op["parameters"].as_array().unwrap().len(), 2);
    assert_eq!(op["parameters"][0]["name"], "org_id");
    assert_eq!(op["parameters"][1]["name"], "item_path");
    assert_eq!(op["parameters"][1]["x-kastron-catch-all"], json!(true));
    assert_eq!(op["security"], json!([{ "api_key": [] }]));
    assert_eq!(
        doc["components"]["securitySchemes"]["api_key"]["type"],
        "apiKey"
    );
    assert!(op["responses"]["200"].is_object());
    assert!(op["responses"]["401"]["headers"]["WWW-Authenticate"].is_object());
    assert!(op["responses"]["403"].is_object());
    assert!(op["responses"]["422"].is_object());
    assert!(doc["components"]["schemas"]["UpdateItemReq"].is_object());

    let summary = validate_schema_examples(&app, Duration::from_secs(2)).unwrap();
    assert_eq!(summary.checked_schemas, 2);
    assert_eq!(summary.checked_examples, 2);
    assert!(!invoked.load(Ordering::SeqCst));
}

#[tokio::test]
async fn h4_protected_docs_and_implicit_head_enforce_no_store_vary_nosniff_and_sri() {
    // 1. CDN 构造器拒绝非 HTTPS、浮动 @latest、无版本号、无效 SRI 及 CSP 注入字符（; / @）
    assert!(
        DocsUiMode::scalar_cdn_pinned(
            "http://cdn.example/scalar@1.2.3/bundle.js",
            "sha384-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        )
        .is_err()
    );
    assert!(
        DocsUiMode::scalar_cdn_pinned(
            "https://cdn.example/@scalar/api-reference@latest",
            "sha384-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        )
        .is_err()
    );
    assert!(
        DocsUiMode::scalar_cdn_pinned(
            "https://cdn.example/@scalar/api-reference@1.25.0/dist/browser/standalone.js",
            "bad-sri"
        )
        .is_err()
    );
    assert!(
        DocsUiMode::scalar_cdn_pinned(
            "https://cdn.example.com;script-src/1.2.3/a.js",
            "sha384-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        )
        .is_err()
    );
    assert!(
        DocsUiMode::scalar_cdn_pinned(
            "https://user@cdn.example.com/1.2.3/a.js",
            "sha384-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        )
        .is_err()
    );

    let pinned_cdn = DocsUiMode::scalar_cdn_pinned(
        "https://cdn.jsdelivr.net/npm/@scalar/api-reference@1.25.0/dist/browser/standalone.js",
        "sha384-0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ==",
    )
    .unwrap();

    let info = OpenApiInfo::new("Admin <script>alert(1)</script> API", "0.1.0");
    let config =
        OpenApiConfig::new(info, AccessPolicy::protected("docs_guard")).docs_ui(pinned_cdn);

    let builder = KastronApp::builder().auth_verifier(
        "docs_guard",
        StaticTokenVerifier::bearer("docs_guard").with_token("doc-secret", "ops-reader"),
    );
    let app = mount_openapi_routes(builder, config)
        .route(
            RouteSpec::get("health.ping", "/ping", AccessPolicy::public()).summary("Ping"),
            || async { ApiOk::new(json!({ "pong": true })) },
        )
        .build()
        .unwrap();

    // 未携带凭据访问 /openapi.json 与 /docs（GET 与 HEAD）均返回 401
    for (method, uri) in [
        ("GET", "/openapi.json"),
        ("HEAD", "/openapi.json"),
        ("GET", "/docs"),
        ("HEAD", "/docs"),
    ] {
        let req = req_builder()
            .method(method)
            .uri(uri)
            .body(axum::body::Body::empty())
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        assert!(res.headers().contains_key(header::WWW_AUTHENTICATE));
    }

    // 携带凭据请求 GET / HEAD /openapi.json 与 /docs 均必须携带防缓存与安全响应头
    for (method, uri) in [
        ("GET", "/openapi.json"),
        ("HEAD", "/openapi.json"),
        ("GET", "/docs"),
        ("HEAD", "/docs"),
    ] {
        let req = req_builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, "Bearer doc-secret")
            .body(axum::body::Body::empty())
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK, "{method} {uri}");
        assert_eq!(
            res.headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("private, no-store"),
            "{method} {uri} must forbid shared caching"
        );
        assert_eq!(
            res.headers()
                .get(header::VARY)
                .and_then(|v| v.to_str().ok()),
            Some("Authorization, X-API-Key"),
            "{method} {uri} must vary on auth headers"
        );
        assert_eq!(
            res.headers()
                .get(header::X_CONTENT_TYPE_OPTIONS)
                .and_then(|v| v.to_str().ok()),
            Some("nosniff"),
            "{method} {uri} must set nosniff"
        );
        let body_bytes = res.into_body().collect().await.unwrap().to_bytes();
        if method == "HEAD" {
            assert!(
                body_bytes.is_empty(),
                "HEAD {uri} must not return body bytes"
            );
        } else if uri == "/docs" {
            let html = String::from_utf8(body_bytes.to_vec()).unwrap();
            assert!(!html.contains("<script>alert(1)</script>"));
            assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
            assert!(html.contains("integrity=\"sha384-0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ==\""));
            assert!(html.contains("crossorigin=\"anonymous\""));
        }
    }
}

#[test]
fn h7_strict_openapi_checks_reject_connect_duplicate_op_id_schema_conflict_and_keep_3xx_101() {
    // 1. 仅声明 302 与 101 的路由不得误补 200
    let redirect_app = KastronApp::builder()
        .route(
            RouteSpec::get("redir.go", "/go", AccessPolicy::public()).response_schema_raw(
                StatusCode::FOUND,
                "text/plain",
                json!({ "type": "string" }),
                None,
            ),
            || async { ApiOk::new(json!({})) },
        )
        .route(
            RouteSpec::get("ws.upgrade", "/ws", AccessPolicy::public()).response_schema_raw(
                StatusCode::SWITCHING_PROTOCOLS,
                "text/plain",
                json!({ "type": "string" }),
                None,
            ),
            || async { ApiOk::new(json!({})) },
        )
        .build()
        .unwrap();
    let doc = try_generate_openapi(&redirect_app, &OpenApiInfo::new("Redir", "1.0.0")).unwrap();
    assert!(doc["paths"]["/go"]["get"]["responses"].get("302").is_some());
    assert!(doc["paths"]["/go"]["get"]["responses"].get("200").is_none());
    assert!(doc["paths"]["/ws"]["get"]["responses"].get("101").is_some());
    assert!(doc["paths"]["/ws"]["get"]["responses"].get("200").is_none());

    // 2. 拒绝不支持的 CONNECT 操作
    let connect_app = KastronApp::builder()
        .route(
            RouteSpec::new(
                "tunnel.connect",
                Method::CONNECT,
                "/tunnel",
                AccessPolicy::public(),
            ),
            || async { ApiOk::new(json!({})) },
        )
        .build()
        .unwrap();
    let err = validate_schema_examples(&connect_app, Duration::from_secs(1)).unwrap_err();
    assert!(
        matches!(err, SchemaExampleError::InvalidOpenApi { ref reason } if reason.contains("CONNECT"))
    );

    // 3. 拒绝重复 operationId
    let dup_op_app = KastronApp::builder()
        .route(
            RouteSpec::get("r1", "/a", AccessPolicy::public()).operation_id("sharedOp"),
            || async { ApiOk::new(json!({})) },
        )
        .route(
            RouteSpec::get("r2", "/b", AccessPolicy::public()).operation_id("sharedOp"),
            || async { ApiOk::new(json!({})) },
        )
        .build()
        .unwrap();
    let dup_err = validate_schema_examples(&dup_op_app, Duration::from_secs(1)).unwrap_err();
    assert!(
        matches!(dup_err, SchemaExampleError::InvalidOpenApi { ref reason } if reason.contains("duplicate"))
    );

    // 4. 检测同名不同 Schema 冲突
    struct ConflictA;
    impl KastronSchema for ConflictA {
        fn schema_name() -> &'static str {
            "SameName"
        }
        fn json_schema() -> Value {
            json!({ "type": "object", "properties": { "a": { "type": "string" } } })
        }
    }
    struct ConflictB;
    impl KastronSchema for ConflictB {
        fn schema_name() -> &'static str {
            "SameName"
        }
        fn json_schema() -> Value {
            json!({ "type": "object", "properties": { "b": { "type": "integer" } } })
        }
    }
    let conflict_app = KastronApp::builder()
        .route(
            RouteSpec::post("c1", "/c1", AccessPolicy::public()).request_schema::<ConflictA>(),
            || async { ApiOk::new(json!({})) },
        )
        .route(
            RouteSpec::post("c2", "/c2", AccessPolicy::public()).request_schema::<ConflictB>(),
            || async { ApiOk::new(json!({})) },
        )
        .build()
        .unwrap();
    let conflict_err = validate_schema_examples(&conflict_app, Duration::from_secs(1)).unwrap_err();
    assert!(
        matches!(conflict_err, SchemaExampleError::InvalidOpenApi { ref reason } if reason.contains("SameName"))
    );
}

#[test]
fn h7_fixture_resolves_local_refs_rejects_remote_refs_and_unsupported_keywords_and_keeps_int_precision()
 {
    // 1. 本地 #/$defs 递归自引用校验通过
    #[allow(dead_code)]
    struct RecNode {
        name: String,
        next: Option<Box<RecNode>>,
    }
    impl KastronSchema for RecNode {
        fn schema_name() -> &'static str {
            "RecNode"
        }
        fn json_schema() -> Value {
            Self::root_json_schema()
        }
        fn json_schema_with(ctx: &mut SchemaContext) -> Value {
            ctx.build_named("RecNode", |ctx| {
                json!({
                    "type": "object",
                    "required": ["name"],
                    "properties": {
                        "name": { "type": "string", "minLength": 1 },
                        "next": <Option<Box<RecNode>> as KastronSchema>::json_schema_with(ctx)
                    }
                })
            })
        }
        fn example() -> Option<Value> {
            Some(json!({ "name": "root", "next": { "name": "leaf", "next": null } }))
        }
    }
    let rec_app = KastronApp::builder()
        .route(
            RouteSpec::post("rec", "/rec", AccessPolicy::public()).request_schema::<RecNode>(),
            || async { ApiOk::new(json!({})) },
        )
        .build()
        .unwrap();
    assert_eq!(
        validate_schema_examples(&rec_app, Duration::from_secs(2))
            .unwrap()
            .checked_examples,
        1
    );

    // 回归 #3：OpenAPI 3.1 文档中 `$defs` 必须提升至 `components.schemas` 且重写 `#/$defs/` -> `#/components/schemas/`
    let rec_doc = try_generate_openapi(&rec_app, &OpenApiInfo::new("Rec", "1.0.0")).unwrap();
    assert_eq!(
        rec_doc["paths"]["/rec"]["post"]["requestBody"]["content"]["application/json"]["schema"],
        json!({ "$ref": "#/components/schemas/RecNode" })
    );
    assert!(
        rec_doc["components"]["schemas"]["RecNode"]
            .get("$defs")
            .is_none()
    );
    assert_eq!(
        rec_doc["components"]["schemas"]["RecNode"]["properties"]["next"],
        json!({ "anyOf": [{ "$ref": "#/components/schemas/RecNode" }, { "type": "null" }] })
    );
    // 悬空未提升的 `#/$defs/Ghost` 必须被 validate_openapi_document 拒绝（绝不靠局部兜底放过）
    let dangling_doc = json!({
        "openapi": "3.1.0",
        "info": { "title": "Bad", "version": "1.0.0" },
        "paths": {
            "/x": {
                "get": {
                    "operationId": "x",
                    "responses": {
                        "200": {
                            "description": "ok",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "$ref": "#/$defs/Ghost",
                                        "$defs": { "Ghost": { "type": "string" } }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    });
    assert!(crate::openapi::validate_openapi_document(&dangling_doc).is_err());

    // 回归 #7：非 bool/object Schema、跨对边界矛盾、缺 description 的 Response 与非 object media 均显式拒绝
    let bad_schema_err = crate::openapi::fixture::validate_value_for_test(
        &json!(1),
        &json!("not_a_schema"),
        None,
        Duration::from_secs(1),
    )
    .unwrap_err();
    assert!(matches!(
        bad_schema_err,
        SchemaExampleError::InvalidSchema { .. }
    ));

    for cross_bound in [
        json!({ "type": "number", "minimum": 5, "exclusiveMaximum": 5 }),
        json!({ "type": "number", "exclusiveMinimum": 5, "maximum": 5 }),
    ] {
        let bad_bound_app = KastronApp::builder()
            .route(
                RouteSpec::post("cb", "/cb", AccessPolicy::public())
                    .request_schema_raw(cross_bound, None),
                || async { ApiOk::new(json!({})) },
            )
            .build()
            .unwrap();
        assert!(matches!(
            validate_schema_examples(&bad_bound_app, Duration::from_secs(1)).unwrap_err(),
            SchemaExampleError::InvalidSchema { .. }
        ));
    }

    let bad_resp_doc = json!({
        "openapi": "3.1.0",
        "info": { "title": "Bad", "version": "1.0.0" },
        "paths": { "/x": { "get": { "operationId": "x", "responses": { "200": {} } } } }
    });
    assert!(matches!(
        crate::openapi::validate_openapi_document(&bad_resp_doc).unwrap_err(),
        SchemaExampleError::InvalidOpenApi { .. }
    ));

    let bad_media_doc = json!({
        "openapi": "3.1.0",
        "info": { "title": "Bad", "version": "1.0.0" },
        "paths": {
            "/x": {
                "get": {
                    "operationId": "x",
                    "responses": {
                        "200": { "description": "ok", "content": { "application/json": "bad" } }
                    }
                }
            }
        }
    });
    assert!(matches!(
        crate::openapi::validate_openapi_document(&bad_media_doc).unwrap_err(),
        SchemaExampleError::InvalidOpenApi { .. }
    ));

    // 2. 禁止远程 $ref
    let remote_ref_app = KastronApp::builder()
        .route(
            RouteSpec::post("remote.ref", "/r", AccessPolicy::public()).request_schema_raw(
                json!({ "$ref": "https://evil.example/schema.json" }),
                Some(json!({})),
            ),
            || async { ApiOk::new(json!({})) },
        )
        .build()
        .unwrap();
    let remote_err = validate_schema_examples(&remote_ref_app, Duration::from_secs(1)).unwrap_err();
    assert!(
        matches!(remote_err, SchemaExampleError::InvalidSchema { ref reason, .. } if reason.contains("remote"))
    );

    // 3. 遇到暂未实现的校验关键词（pattern / not / prefixItems / if）显式报错绝不静默放行
    for (kw, schema) in [
        (
            "pattern",
            json!({ "type": "string", "pattern": "^[a-z]+$" }),
        ),
        ("not", json!({ "not": { "type": "null" } })),
        (
            "prefixItems",
            json!({ "type": "array", "prefixItems": [{ "type": "string" }] }),
        ),
        (
            "if",
            json!({ "if": { "type": "string" }, "then": { "minLength": 1 } }),
        ),
    ] {
        let unsupported_app = KastronApp::builder()
            .route(
                RouteSpec::post("unsup", "/u", AccessPolicy::public())
                    .request_schema_raw(schema, None),
                || async { ApiOk::new(json!({})) },
            )
            .build()
            .unwrap();
        let err = validate_schema_examples(&unsupported_app, Duration::from_secs(1)).unwrap_err();
        assert!(
            matches!(err, SchemaExampleError::InvalidSchema { ref reason, .. } if reason.contains(kw)),
            "keyword '{kw}' must fail explicitly, got {err:?}"
        );
    }

    // 4. 超过 2^53 的相邻整数精确比较（转 f64 会被折叠相等导致漏检，精确 i128 比较必须检出）
    let big_int_app = KastronApp::builder()
        .route(
            RouteSpec::post("big.int", "/bi", AccessPolicy::public()).request_schema_raw(
                json!({ "type": "integer", "minimum": 9_007_199_254_740_994_u64 }),
                Some(json!(9_007_199_254_740_993_u64)),
            ),
            || async { ApiOk::new(json!({})) },
        )
        .build()
        .unwrap();
    let big_err = validate_schema_examples(&big_int_app, Duration::from_secs(1)).unwrap_err();
    assert!(matches!(
        big_err,
        SchemaExampleError::ExampleMismatch { .. }
    ));

    // 5. Draft 2020-12 零小数部分整数（1.0）满足 integer 类型
    let zero_frac_app = KastronApp::builder()
        .route(
            RouteSpec::post("zero.frac", "/zf", AccessPolicy::public()).request_schema_raw(
                json!({ "type": "integer", "minimum": 1, "maximum": 1 }),
                Some(json!(1.0)),
            ),
            || async { ApiOk::new(json!({})) },
        )
        .build()
        .unwrap();
    assert!(validate_schema_examples(&zero_frac_app, Duration::from_secs(1)).is_ok());

    // 6. 零超时直接返回 Timeout，且 anyOf / oneOf 绝不吞掉已到期 Timeout
    let timeout_err = validate_schema_examples(&zero_frac_app, Duration::ZERO).unwrap_err();
    assert!(matches!(timeout_err, SchemaExampleError::Timeout { .. }));

    let expired_deadline = std::time::Instant::now().checked_sub(Duration::from_secs(1));
    let sample = json!("abc");
    for combinator in ["anyOf", "oneOf"] {
        let schema = json!({ combinator: [{ "type": "string" }, { "type": "integer" }] });
        let err = crate::openapi::fixture::validate_value_for_test(
            &sample,
            &schema,
            expired_deadline,
            Duration::from_millis(1),
        )
        .unwrap_err();
        assert!(
            matches!(err, SchemaExampleError::Timeout { .. }),
            "{combinator} must propagate Timeout instead of swallowing it, got {err:?}"
        );
    }
}
