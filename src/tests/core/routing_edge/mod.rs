mod headers_auth;

use std::time::Duration;

use axum::body::Body;
use http::{Request, StatusCode, header};
use serde_json::{Value, json};
use tokio::sync::Semaphore;
use tower::ServiceExt;

use crate::tests::{dummy_ok, read_json_response, req_builder};
use crate::{
    AccessPolicy, ApiOk, BuildError, FallbackSpec, FromRef, KastronApp, OriginalUri,
    REQUEST_ID_HEADER, RawRequest, RawRequestTarget, RouteGroup, RouteId, RouteSpec, State,
    StaticTokenVerifier,
};

#[test]
fn build_preflight_rejects_invalid_and_conflicting_routes_without_panic() {
    let err = KastronApp::builder()
        .route(
            RouteSpec::get("   ", "/health", AccessPolicy::public()),
            dummy_ok,
        )
        .build()
        .unwrap_err();
    assert_eq!(err, BuildError::EmptyRouteId);

    let err = KastronApp::builder()
        .route(RouteSpec::get("r1", "/a", AccessPolicy::public()), dummy_ok)
        .route(
            RouteSpec::post("r1", "/b", AccessPolicy::public()),
            dummy_ok,
        )
        .build()
        .unwrap_err();
    assert!(matches!(err, BuildError::DuplicateRouteId { ref route_id } if route_id == "r1"));

    // 同名 AuthVerifier 注册必须返回 DuplicateAuthVerifier 而非静默覆盖
    let err = KastronApp::builder()
        .auth_verifier(
            "jwt",
            StaticTokenVerifier::bearer("jwt").with_token("a", "u1"),
        )
        .auth_verifier(
            "jwt",
            StaticTokenVerifier::bearer("jwt").with_token("b", "u2"),
        )
        .build()
        .unwrap_err();
    assert_eq!(
        err,
        BuildError::DuplicateAuthVerifier {
            scheme: "jwt".to_owned()
        }
    );

    // 旧版 Axum 0.7 `:id` 与 `*wildcard` 语法必须返回 BuildError
    let err = KastronApp::builder()
        .route(
            RouteSpec::get("legacy_colon", "/users/:id", AccessPolicy::public()),
            dummy_ok,
        )
        .build()
        .unwrap_err();
    assert!(matches!(err, BuildError::InvalidRoutePath { .. }));

    let err = KastronApp::builder()
        .route(
            RouteSpec::get("legacy_star", "/files/*rest", AccessPolicy::public()),
            dummy_ok,
        )
        .build()
        .unwrap_err();
    assert!(matches!(err, BuildError::InvalidRoutePath { .. }));

    // matchit 第 26 个普通路径参数在第一阶段预检返回 BuildError（绝不触发 matchit panic）
    let mut path_25 = String::new();
    for i in 1..=25 {
        use std::fmt::Write as _;
        let _ = write!(path_25, "/{{p{i}}}");
    }
    assert!(
        KastronApp::builder()
            .route(
                RouteSpec::get("ok25", path_25, AccessPolicy::public()),
                dummy_ok
            )
            .build()
            .is_ok()
    );

    let mut path_26 = String::new();
    for i in 1..=26 {
        use std::fmt::Write as _;
        let _ = write!(path_26, "/{{p{i}}}");
    }
    let err = KastronApp::builder()
        .route(
            RouteSpec::get("bad26", path_26, AccessPolicy::public()),
            dummy_ok,
        )
        .build()
        .unwrap_err();
    assert!(matches!(err, BuildError::InvalidRoutePath { .. }));

    // 字面段包含 Edge 必拒的编码分隔符或 Axum 内部保留参数名必须拒绝构建
    for bad_tpl in [
        "/files/a%2fb",
        "/files/a%5cb",
        "/files/a%00b",
        "/files/%2e%2e/x",
        "/items/{__private__axum_nest_tail_param}",
        "/items/{*__private__axum_fallback}",
    ] {
        let err = KastronApp::builder()
            .route(
                RouteSpec::get("bad_tpl", bad_tpl, AccessPolicy::public()),
                dummy_ok,
            )
            .build()
            .unwrap_err();
        assert!(
            matches!(err, BuildError::InvalidRoutePath { .. }),
            "expected BuildError for template {bad_tpl}"
        );
    }

    // Semaphore 与超时可表示上界预检（防止构建期与 Hyper 截止时间溢出 panic）
    for bad_app in [
        KastronApp::builder().max_concurrency(Semaphore::MAX_PERMITS + 1),
        KastronApp::builder().max_connections(Semaphore::MAX_PERMITS + 1),
        KastronApp::builder().max_wait_queue(Semaphore::MAX_PERMITS + 1),
        KastronApp::builder().header_read_timeout(Duration::MAX),
        KastronApp::builder().body_read_timeout(Duration::MAX),
        KastronApp::builder().handler_header_timeout(Duration::MAX),
        KastronApp::builder().stream_idle_timeout(Duration::MAX),
    ] {
        let err = bad_app.build().unwrap_err();
        assert!(matches!(err, BuildError::InvalidConfig { .. }));
    }

    // matchit 动态路由冲突静态预检
    let err = KastronApp::builder()
        .route(
            RouteSpec::get("u1", "/users/{id}", AccessPolicy::public()),
            dummy_ok,
        )
        .route(
            RouteSpec::get("u2", "/users/{user_id}", AccessPolicy::public()),
            dummy_ok,
        )
        .build()
        .unwrap_err();
    assert!(matches!(err, BuildError::ConflictingRoutePath { .. }));

    let err = KastronApp::builder()
        .route(
            RouteSpec::post("p1", "/orders", AccessPolicy::public()),
            dummy_ok,
        )
        .route(
            RouteSpec::post("p2", "/orders", AccessPolicy::public()),
            dummy_ok,
        )
        .build()
        .unwrap_err();
    assert!(matches!(err, BuildError::DuplicateMethodRoute { .. }));

    let err = KastronApp::builder()
        .route(
            RouteSpec::get("sec", "/secret", AccessPolicy::protected("jwt")),
            dummy_ok,
        )
        .build()
        .unwrap_err();
    assert_eq!(
        err,
        BuildError::MissingAuthVerifier {
            route_id: "sec".to_owned(),
            scheme: "jwt".to_owned(),
        }
    );

    let err = KastronApp::builder()
        .fallback(
            FallbackSpec::new("fb_sec", AccessPolicy::protected("missing_scheme")),
            dummy_ok,
        )
        .build()
        .unwrap_err();
    assert_eq!(
        err,
        BuildError::MissingAuthVerifier {
            route_id: "fb_sec".to_owned(),
            scheme: "missing_scheme".to_owned(),
        }
    );

    let bad_group = RouteGroup::new("/v1/").route(
        RouteSpec::get("g1", "/items", AccessPolicy::public()),
        dummy_ok,
    );
    let err = KastronApp::builder().group(bad_group).build().unwrap_err();
    assert!(matches!(err, BuildError::InvalidGroupPrefix { .. }));
}

#[test]
fn nested_empty_child_group_with_invalid_prefix_fails_build() {
    let empty_parent_with_bad_child = RouteGroup::new("/v1").group(RouteGroup::new("/bad/"));
    let err = KastronApp::builder()
        .group(empty_parent_with_bad_child)
        .build()
        .unwrap_err();
    assert!(matches!(err, BuildError::InvalidGroupPrefix { ref prefix, .. } if prefix == "/bad/"));

    let populated_parent_with_bad_empty_child = RouteGroup::new("/v1")
        .route(
            RouteSpec::get("ok", "/items", AccessPolicy::public()),
            dummy_ok,
        )
        .group(RouteGroup::new("missing-leading-slash"));
    let err = KastronApp::builder()
        .group(populated_parent_with_bad_empty_child)
        .build()
        .unwrap_err();
    assert!(
        matches!(err, BuildError::InvalidGroupPrefix { ref prefix, .. } if prefix == "missing-leading-slash")
    );

    let deep_empty_nested =
        RouteGroup::new("/api").group(RouteGroup::new("/v1").group(RouteGroup::new("/v2/")));
    let err = KastronApp::builder()
        .group(deep_empty_nested)
        .build()
        .unwrap_err();
    assert!(matches!(err, BuildError::InvalidGroupPrefix { ref prefix, .. } if prefix == "/v2/"));
}

#[derive(Clone)]
struct AppState {
    app_name: String,
    sub: SubConfig,
}

#[derive(Clone)]
struct SubConfig {
    region: String,
}

impl FromRef<AppState> for SubConfig {
    fn from_ref(input: &AppState) -> Self {
        input.sub.clone()
    }
}

#[tokio::test]
async fn state_from_ref_and_route_groups_work_with_strict_trailing_slash() {
    async fn info(
        State(app): State<AppState>,
        State(sub): State<SubConfig>,
        route_id: RouteId,
    ) -> ApiOk<Value> {
        ApiOk::new(json!({
            "app": app.app_name,
            "region": sub.region,
            "route_id": route_id,
        }))
    }

    let api = RouteGroup::new("/api").group(
        RouteGroup::new("/v1")
            .route(
                RouteSpec::get("v1.root", "/", AccessPolicy::public()),
                dummy_ok,
            )
            .route(
                RouteSpec::get("v1.info", "/info", AccessPolicy::public()),
                info,
            ),
    );

    let app = KastronApp::builder_with_state::<AppState>()
        .group(api)
        .build_with_state(AppState {
            app_name: "kastron".to_owned(),
            sub: SubConfig {
                region: "ap-east".to_owned(),
            },
        })
        .unwrap();

    assert_eq!(app.routes().len(), 2);
    // 组内 `"/"` 根子路由保留显式尾斜杠，绝不静默吃掉变成 `"/api/v1"`
    assert_eq!(app.routes()[0].path, "/api/v1/");
    assert_eq!(app.routes()[1].path, "/api/v1/info");
    assert!(app.routes()[1].implicit_head);

    let req = req_builder()
        .uri("/api/v1/info")
        .body(Body::empty())
        .unwrap();
    let (status, headers, body) = read_json_response(app.clone().oneshot(req).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    assert!(headers.contains_key(REQUEST_ID_HEADER));
    assert_eq!(body["app"], "kastron");
    assert_eq!(body["region"], "ap-east");
    assert_eq!(body["route_id"], "v1.info");

    // 尾斜杠严格区分：`/api/v1/info/` 不匹配 `/api/v1/info`，`/api/v1` 不匹配 `/api/v1/`
    for unmatching in ["/api/v1/info/", "/api/v1"] {
        let trailing_req = req_builder().uri(unmatching).body(Body::empty()).unwrap();
        let (status, _, err_body) =
            read_json_response(app.clone().oneshot(trailing_req).await.unwrap()).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(err_body["error"]["code"], "not_found");
    }

    let group_root_req = req_builder().uri("/api/v1/").body(Body::empty()).unwrap();
    let (status, _, _) = read_json_response(app.oneshot(group_root_req).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn edge_uri_rejection_matrix_host_validation_and_raw_target_preservation() {
    async fn echo_target(
        target: RawRequestTarget,
        OriginalUri(orig): OriginalUri,
        req: RawRequest,
    ) -> ApiOk<Value> {
        ApiOk::new(json!({
            "raw": target.as_str(),
            "path": target.raw_path(),
            "query": target.raw_query(),
            "orig": orig.to_string(),
            "host": req.headers().get(header::HOST).and_then(|v| v.to_str().ok()),
        }))
    }

    let app = KastronApp::builder()
        .route(
            RouteSpec::get("hook", "/webhooks/{provider}", AccessPolicy::public()),
            echo_target,
        )
        .build()
        .unwrap();

    let rejected_targets = [
        "//webhooks/stripe",
        "/webhooks//stripe",
        "/webhooks/stripe//",
        "/.",
        "/./webhooks/stripe",
        "/webhooks/./stripe",
        "/..",
        "/../webhooks/stripe",
        "/webhooks/../stripe",
        "/webhooks/%2e%2e/stripe",
        "/webhooks/str%2fipe",
        "/webhooks/str%2Fipe",
        "/webhooks/str%5cipe",
        "/webhooks/str%5Cipe",
        "/webhooks/str%00ipe",
        "/webhooks/stripe?token=abc%00def",
        "/webhooks/stripe?token=bad%2",
        "/webhooks/stripe?token=bad%zz",
        "/webhooks/stripe?filter=[raw_bracket]",
        "/webhooks/stripe#frag",
        "/webhooks/str%0d%0aipe",
        "/webhooks/str%ipe",
    ];

    for bad in rejected_targets {
        let raw_target = RawRequestTarget::from_raw_str(bad);
        assert!(
            crate::validate_request_target(&raw_target).is_err(),
            "expected validate_request_target to reject {bad:?}"
        );

        if !bad.contains('#') {
            if let Ok(uri) = bad.parse::<http::Uri>() {
                let req = req_builder().uri(uri).body(Body::empty()).unwrap();
                let (status, headers, body) =
                    read_json_response(app.clone().oneshot(req).await.unwrap()).await;
                assert_eq!(
                    status,
                    StatusCode::BAD_REQUEST,
                    "expected 400 for URI {bad:?}"
                );
                assert!(headers.contains_key(REQUEST_ID_HEADER));
                assert_eq!(body["error"]["code"], "bad_request");
            }
        }
    }

    for raw_bad in ["/webhooks\\stripe", "/webhooks/stripe\x07", "relative/path"] {
        let rt = RawRequestTarget::from_raw_str(raw_bad);
        assert!(crate::validate_request_target(&rt).is_err());
    }

    // HTTP/1.1 Host 缺失、重复、含 userinfo `@`、非法端口、与 absolute-form authority 冲突均必须 400
    let missing_host = Request::builder()
        .uri("/webhooks/github")
        .body(Body::empty())
        .unwrap();
    let (status, _, _) = read_json_response(app.clone().oneshot(missing_host).await.unwrap()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let dup_host = Request::builder()
        .uri("/webhooks/github")
        .header(header::HOST, "a.example.com")
        .header(header::HOST, "b.example.com")
        .body(Body::empty())
        .unwrap();
    let (status, _, _) = read_json_response(app.clone().oneshot(dup_host).await.unwrap()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    for bad_host in [
        "user@example.com",
        "example.com:99999",
        "example.com:",
        "bad host",
    ] {
        let req = Request::builder()
            .uri("/webhooks/github")
            .header(header::HOST, bad_host)
            .body(Body::empty())
            .unwrap();
        let (status, _, _) = read_json_response(app.clone().oneshot(req).await.unwrap()).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "expected 400 for Host {bad_host:?}"
        );
    }

    let conflicting_abs = Request::builder()
        .uri("http://evil.example.com/webhooks/github?a=1")
        .header(header::HOST, "good.example.com")
        .body(Body::empty())
        .unwrap();
    let (status, _, _) =
        read_json_response(app.clone().oneshot(conflicting_abs).await.unwrap()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // 合法一致的 absolute-form 请求归一化为唯一有效 authority 与 origin-form URI
    let matching_abs = Request::builder()
        .uri("http://API.Example.com:8080/webhooks/github?z=9&cb=https%3A%2F%2Fexample.com%2Fhook&a=1")
        .header(header::HOST, "api.example.com:8080")
        .body(Body::empty())
        .unwrap();
    let (status, _, body) = read_json_response(app.oneshot(matching_abs).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body["raw"],
        "/webhooks/github?z=9&cb=https%3A%2F%2Fexample.com%2Fhook&a=1"
    );
    assert_eq!(body["path"], "/webhooks/github");
    assert_eq!(body["query"], "z=9&cb=https%3A%2F%2Fexample.com%2Fhook&a=1");
    assert_eq!(
        body["orig"],
        "/webhooks/github?z=9&cb=https%3A%2F%2Fexample.com%2Fhook&a=1"
    );
    assert_eq!(body["host"], "api.example.com:8080");
}
