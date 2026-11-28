#![cfg(feature = "macros")]

mod module_and_trybuild;

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::body::Body;
use http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

use kastron::{
    ApiOk, KastronApp, KastronPath, KastronResult, KastronSchema, KastronValidate, RouteGroup,
    State, StaticTokenVerifier, ValidatedJson, ValidationBudget, ValidationErrors,
};

#[kastron::schema]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LabelItem {
    #[validate(length(min = 2, max = 12))]
    #[schema(example = "prod", description = "Environment label")]
    pub key: String,
}

#[kastron::schema(name = "CreateDeploymentPayload")]
#[derive(Clone, Debug, serde::Serialize)]
pub struct CreateDeploymentInput {
    #[validate(length(min = 3, max = 24))]
    #[schema(example = "edge-gateway", description = "Service name")]
    pub service: String,
    #[validate(range(min = 1, max = 32))]
    #[schema(example = 3, description = "Replica count")]
    pub replicas: u16,
    #[validate(non_empty)]
    #[schema(example = "platform")]
    pub namespace: String,
    #[validate(length(min = 2, max = 40))]
    #[schema(description = "Optional release note")]
    pub release_note: Option<String>,
    #[validate(length(min = 1, max = 4), nested)]
    pub labels: Vec<LabelItem>,
}

#[kastron::schema]
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct DeploymentView {
    #[schema(example = "dep_edge-gateway")]
    pub id: String,
    #[schema(example = "edge-gateway")]
    pub service: String,
    #[schema(example = 3)]
    pub replicas: u16,
}

#[derive(Clone)]
pub struct DeployState {
    id_prefix: Arc<str>,
}

#[kastron::get(
    "/status",
    access = "public",
    summary = "Readiness check",
    tags = ["system"],
    response_schema = String,
)]
async fn status_probe() -> &'static str {
    "ready"
}

#[kastron::post(
    "/deployments",
    access = "api_key",
    id = "create_deployment",
    summary = "Create deployment",
    description = "Validates and registers a deployment",
    tags = ["deployments", "v1"],
    operation_id = "createDeployment",
    deprecated = false,
    max_body_bytes = 4096,
    request_schema_validated = CreateDeploymentInput,
    response_schema = (201, DeploymentView),
    state = DeployState,
)]
pub async fn create_deployment(
    State(st): State<DeployState>,
    ValidatedJson(input): ValidatedJson<CreateDeploymentInput>,
) -> KastronResult<ApiOk<DeploymentView>> {
    Ok(ApiOk::created(DeploymentView {
        id: format!("{}_{}", st.id_prefix, input.service),
        service: input.service,
        replicas: input.replicas,
    }))
}

#[kastron::put("/deployments/{id}", access = "api_key", state = DeployState)]
async fn replace_deployment(
    State(_st): State<DeployState>,
    KastronPath(id): KastronPath<String>,
) -> String {
    format!("put:{id}")
}

#[kastron::patch("/deployments/{id}", access = "api_key", state = DeployState)]
async fn patch_deployment(
    State(_st): State<DeployState>,
    KastronPath(id): KastronPath<String>,
) -> String {
    format!("patch:{id}")
}

#[kastron::delete("/deployments/{id}", access = "api_key", state = DeployState)]
async fn delete_deployment(
    State(_st): State<DeployState>,
    KastronPath(id): KastronPath<String>,
) -> StatusCode {
    let _ = id;
    StatusCode::NO_CONTENT
}

#[kastron::head("/status-head", access = "public")]
async fn explicit_head() -> StatusCode {
    StatusCode::OK
}

#[kastron::options("/deployments", access = "public")]
async fn deployments_options() -> &'static str {
    "POST"
}

mod renamed_dependency_check {
    use kastron as renamed_kastron;

    #[renamed_kastron::schema(crate = "renamed_kastron", name = "RenamedPing")]
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct PingPayload {
        #[validate(non_empty, length(max = 16))]
        #[schema(example = "hello")]
        pub text: String,
    }

    #[renamed_kastron::post(
        "/ping",
        access = "public",
        crate = "renamed_kastron",
        request_schema_validated = PingPayload,
        response_schema = PingPayload,
    )]
    pub async fn ping_handler(
        renamed_kastron::ValidatedJson(body): renamed_kastron::ValidatedJson<PingPayload>,
    ) -> renamed_kastron::ApiOk<PingPayload> {
        renamed_kastron::ApiOk::new(body)
    }
}

pub(crate) async fn send_request(app: &KastronApp, req: Request<Body>) -> (StatusCode, Value) {
    let resp = app
        .clone()
        .into_service()
        .oneshot(req)
        .await
        .expect("infallible service");
    let status = resp.status();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("collect response body")
        .to_bytes();
    if bytes.is_empty() {
        return (status, Value::Null);
    }
    let val = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
    (status, val)
}

fn post_json_request(uri: &str, bearer: Option<&str>, body: impl Into<Body>) -> Request<Body> {
    let mut builder = Request::builder()
        .method("POST")
        .uri(uri)
        .header(header::HOST, "localhost")
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(token) = bearer {
        builder = builder.header(header::AUTHORIZATION, token);
    }
    builder.body(body.into()).unwrap()
}

#[test]
fn schema_macro_generates_openapi_3_1_schema_example_and_validation() {
    assert_eq!(
        <CreateDeploymentInput as KastronSchema>::schema_name(),
        "CreateDeploymentPayload"
    );

    let schema = <CreateDeploymentInput as KastronSchema>::json_schema();
    assert_eq!(schema["type"], "object");
    assert_eq!(
        schema["required"],
        json!(["service", "replicas", "namespace", "labels"])
    );
    assert_eq!(schema["properties"]["service"]["minLength"], 3);
    assert_eq!(schema["properties"]["service"]["maxLength"], 24);
    assert_eq!(schema["properties"]["service"]["example"], "edge-gateway");
    assert_eq!(schema["properties"]["replicas"]["minimum"], 1);
    assert_eq!(schema["properties"]["replicas"]["maximum"], 32);
    assert_eq!(schema["properties"]["namespace"]["minLength"], 1);
    assert_eq!(
        schema["properties"]["release_note"]["type"],
        json!(["string", "null"])
    );
    assert!(
        schema["properties"]["release_note"]
            .get("nullable")
            .is_none()
    );
    assert_eq!(schema["properties"]["release_note"]["minLength"], 2);
    assert_eq!(schema["properties"]["labels"]["minItems"], 1);
    assert_eq!(schema["properties"]["labels"]["maxItems"], 4);

    let example = <CreateDeploymentInput as KastronSchema>::example()
        .expect("composite struct example must be synthesized");
    assert_eq!(
        example,
        json!({
            "service": "edge-gateway",
            "replicas": 3,
            "namespace": "platform",
            "release_note": null,
            "labels": [{ "key": "prod" }]
        })
    );

    let valid_utf8 = CreateDeploymentInput {
        service: "网关服务".into(),
        replicas: 2,
        namespace: "核心".into(),
        release_note: Some("上线".into()),
        labels: vec![LabelItem {
            key: "生产".into()
        }],
    };
    assert!(valid_utf8.validate().is_ok());

    let invalid = CreateDeploymentInput {
        service: "ab".into(),
        replicas: 99,
        namespace: String::new(),
        release_note: Some("x".into()),
        labels: vec![LabelItem { key: "z".into() }],
    };
    let errs = invalid.validate().expect_err("invalid input must fail");
    let codes: Vec<(&str, &str)> = errs
        .violations()
        .iter()
        .map(|v| (v.field.as_str(), v.code.as_str()))
        .collect();
    assert_eq!(
        codes,
        vec![
            ("service", "min_length"),
            ("replicas", "max_value"),
            ("namespace", "min_length"),
            ("release_note", "min_length"),
            ("labels[0].key", "min_length"),
        ]
    );
}

#[tokio::test]
async fn route_macros_preserve_direct_fn_and_wire_into_kastron_app() {
    let direct = create_deployment(
        State(DeployState {
            id_prefix: Arc::from("unit"),
        }),
        ValidatedJson(CreateDeploymentInput {
            service: "auth-svc".into(),
            replicas: 2,
            namespace: "sec".into(),
            release_note: None,
            labels: vec![LabelItem { key: "m1".into() }],
        }),
    )
    .await
    .expect("direct handler call succeeds");
    assert_eq!(direct.into_inner().id, "unit_auth-svc");

    let v1_group = RouteGroup::new("/v1")
        .route_entry(create_deployment_route())
        .route_entry(replace_deployment_route())
        .route_entry(patch_deployment_route())
        .route_entry(delete_deployment_route());

    let app = KastronApp::builder_with_state::<DeployState>()
        .auth_verifier(
            "api_key",
            StaticTokenVerifier::bearer("api_key").with_token("secret-token", "ops"),
        )
        .route_entry(status_probe_route().with_state(()))
        .route_entry(explicit_head_route().with_state(()))
        .route_entry(deployments_options_route().with_state(()))
        .group(v1_group)
        .group(
            RouteGroup::new("/ext")
                .route_entry(renamed_dependency_check::ping_handler_route().with_state(())),
        )
        .build_with_state(DeployState {
            id_prefix: Arc::from("dep"),
        })
        .expect("app with all 7 HTTP macro methods builds");

    assert_eq!(app.routes().len(), 8);

    #[cfg(feature = "openapi")]
    {
        let summary = kastron::validate_schema_examples(&app, std::time::Duration::from_secs(2))
            .expect("macro-generated schemas and examples pass offline contract check");
        assert!(summary.checked_schemas >= 4);
        assert!(summary.checked_examples >= 3);

        let doc = kastron::generate_openapi(&app, &kastron::OpenApiInfo::new("Macro API", "0.1.0"));
        assert_eq!(doc["openapi"], "3.1.0");
        assert_eq!(
            doc["paths"]["/v1/deployments"]["post"]["operationId"],
            "createDeployment"
        );
    }

    let (status, _) = send_request(&app, post_json_request("/v1/deployments", None, "{}")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let bad_body = serde_json::to_vec(&json!({
        "service": "a", "replicas": 0, "namespace": "", "labels": []
    }))
    .unwrap();
    let invalid_req = post_json_request("/v1/deployments", Some("Bearer secret-token"), bad_body);
    let (status, err_json) = send_request(&app, invalid_req).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(err_json["error"]["code"], "validation_failed");
    assert_eq!(
        err_json["error"]["details"]["violations"]
            .as_array()
            .unwrap()
            .len(),
        4
    );

    let good_body = serde_json::to_vec(&json!({
        "service": "core-gw",
        "replicas": 4,
        "namespace": "prod",
        "labels": [{ "key": "tier1" }]
    }))
    .unwrap();
    let valid_req = post_json_request("/v1/deployments", Some("Bearer secret-token"), good_body);
    let (status, ok_json) = send_request(&app, valid_req).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(
        ok_json,
        json!({ "id": "dep_core-gw", "service": "core-gw", "replicas": 4 })
    );

    let ping_req = post_json_request("/ext/ping", None, r#"{"text":"renamed-ok"}"#);
    let (status, ping_json) = send_request(&app, ping_req).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ping_json, json!({ "text": "renamed-ok" }));
}

#[kastron::schema]
#[cfg(any())]
pub struct DisabledValidatedSchema {
    #[validate(length(min = 1))]
    pub hidden: NonExistentTypeWhenCfgFalse,
}

#[kastron::schema]
#[cfg(any())]
pub struct DisabledPlainSchema {
    pub hidden: NonExistentTypeWhenCfgFalse,
}

#[kastron::get("/disabled", access = "public")]
#[cfg(any())]
async fn disabled_route_handler() -> NonExistentTypeWhenCfgFalse {
    unreachable!()
}

#[kastron::schema]
#[derive(Clone, Debug)]
pub struct NumericAndCollectionBoundaries {
    #[validate(range(min = -100, max = -1))]
    #[schema(example = -42)]
    pub offset: i32,
    #[validate(range(min = -12.5, max = 99.5))]
    #[schema(example = -0.5)]
    pub delta: f64,
    #[validate(range(min = 1, max = 5_000_000_000))]
    #[schema(example = 4_000_000_000u64)]
    pub byte_quota: u64,
    #[validate(range(min = 3_000_000_000, max = 9_000_000_000))]
    pub optional_big: Option<u64>,
    #[validate(length(min = 2, max = 2))]
    #[schema(example = "🦀🚀")]
    pub emoji_pair: String,
    #[validate(non_empty)]
    #[schema(example = ["item"])]
    pub items: Vec<String>,
    #[validate(non_empty)]
    pub metadata: BTreeMap<String, String>,
}

#[test]
fn schema_macro_handles_cfg_pruning_negative_and_u64_ranges_unicode_and_empty_collections() {
    let schema = <NumericAndCollectionBoundaries as KastronSchema>::json_schema();
    assert_eq!(schema["properties"]["offset"]["minimum"], -100);
    assert_eq!(schema["properties"]["offset"]["maximum"], -1);
    assert_eq!(schema["properties"]["delta"]["minimum"], -12.5);
    assert_eq!(schema["properties"]["delta"]["maximum"], 99.5);
    assert_eq!(schema["properties"]["byte_quota"]["minimum"], 1);
    assert_eq!(
        schema["properties"]["byte_quota"]["maximum"],
        5_000_000_000u64
    );
    assert_eq!(
        schema["properties"]["optional_big"]["minimum"],
        3_000_000_000u64
    );
    assert_eq!(
        schema["properties"]["optional_big"]["maximum"],
        9_000_000_000u64
    );
    assert_eq!(
        schema["properties"]["optional_big"]["type"],
        json!(["integer", "null"])
    );
    assert_eq!(schema["properties"]["items"]["minItems"], 1);
    assert_eq!(schema["properties"]["metadata"]["minProperties"], 1);

    let mut meta = BTreeMap::new();
    meta.insert("env".into(), "prod".into());
    let ok_val = NumericAndCollectionBoundaries {
        offset: -1,
        delta: -12.5,
        byte_quota: 5_000_000_000,
        optional_big: Some(3_000_000_000),
        emoji_pair: "🦀🚀".into(),
        items: vec!["ok".into()],
        metadata: meta,
    };
    assert!(ok_val.validate().is_ok());

    let bad_val = NumericAndCollectionBoundaries {
        offset: 0,
        delta: -12.6,
        byte_quota: 5_000_000_001,
        optional_big: Some(2_999_999_999),
        emoji_pair: "🦀".into(),
        items: Vec::new(),
        metadata: BTreeMap::new(),
    };
    let errs = bad_val
        .validate()
        .expect_err("all boundary violations must be reported");
    let codes: Vec<(&str, &str)> = errs
        .violations()
        .iter()
        .map(|v| (v.field.as_str(), v.code.as_str()))
        .collect();
    assert_eq!(
        codes,
        vec![
            ("offset", "max_value"),
            ("delta", "min_value"),
            ("byte_quota", "max_value"),
            ("optional_big", "min_value"),
            ("emoji_pair", "min_length"),
            ("items", "min_items"),
            ("metadata", "min_items"),
        ]
    );
}

#[kastron::schema]
#[derive(Clone, Debug)]
pub struct AuditHardeningPayload {
    // H2：不写 `#[validate(nested)]` 也默认递归校验子类型。
    pub primary_label: LabelItem,
    // H2：显式跳过校验，Schema 同步剥离内部约束并标记 `x-kastron-validation-skipped`。
    #[validate(skip)]
    pub skipped_label: LabelItem,
    // H1：长度超限时短路跳过子元素遍历。
    #[validate(length(min = 1, max = 2))]
    pub bounded_labels: Vec<LabelItem>,
    // H1：无长度限制时依赖共享 `ValidationBudget` 截断保护。
    pub unbounded_labels: Vec<LabelItem>,
    // H3：`i128`/`u128` 极端边界在 Schema 构建中绝不触发 `json!` panic。
    #[validate(range(min = -170_141_183_460_469_231_731_687_303_715_884_105_728, max = 100))]
    pub signed_128: i128,
    #[validate(range(min = 1, max = 340_282_366_920_938_463_463_374_607_431_768_211_455))]
    pub unsigned_128: u128,
    // Medium：字段级 `#[cfg(...)]` 与 `#[cfg_attr(..., validate/schema)]`。
    #[cfg(any())]
    #[validate(length(min = 1))]
    #[schema(example = "dead")]
    pub pruned_field: NonExistentPrunedFieldType,
    #[cfg_attr(all(), validate(length(min = 3, max = 10)))]
    #[cfg_attr(any(), validate(length(min = 99, max = 100)))]
    #[cfg_attr(
        all(),
        schema(example = "hello", description = "Conditional active field")
    )]
    pub cond_title: String,
}

#[kastron::schema]
#[derive(Clone, Debug)]
pub struct RecursiveTreeDto {
    #[validate(non_empty)]
    #[schema(example = "root")]
    pub name: String,
    #[schema(example = [])]
    pub children: Vec<RecursiveTreeDto>,
    pub next: Option<Box<RecursiveTreeDto>>,
}

#[kastron::get("/hygiene-check", access = "public", response_schema = RecursiveTreeDto)]
async fn __kastron_spec() -> ApiOk<RecursiveTreeDto> {
    ApiOk::new(RecursiveTreeDto {
        name: "hygiene-ok".into(),
        children: Vec::new(),
        next: None,
    })
}

#[tokio::test]
async fn macro_audit_hardening_covers_h1_h2_h3_cfg_and_hygiene() {
    // 1. H1 短路 + 共享预算截断 + H2 默认递归与 skip 同步 Schema。
    let payload_schema = <AuditHardeningPayload as KastronSchema>::json_schema();
    assert!(payload_schema["properties"].get("pruned_field").is_none());
    assert_eq!(payload_schema["properties"]["cond_title"]["minLength"], 3);
    assert_eq!(payload_schema["properties"]["cond_title"]["maxLength"], 10);
    assert_eq!(
        payload_schema["properties"]["cond_title"]["example"],
        "hello"
    );
    assert_eq!(
        payload_schema["properties"]["skipped_label"]["x-kastron-validation-skipped"],
        true
    );
    assert!(
        payload_schema["properties"]["skipped_label"]["properties"]["key"]
            .get("minLength")
            .is_none()
    );
    assert_eq!(payload_schema["properties"]["signed_128"]["maximum"], 100);
    assert_eq!(
        payload_schema["properties"]["signed_128"]["x-kastron-minimum-exact"],
        "-170141183460469231731687303715884105728"
    );
    assert_eq!(payload_schema["properties"]["unsigned_128"]["minimum"], 1);
    assert_eq!(
        payload_schema["properties"]["unsigned_128"]["x-kastron-maximum-exact"],
        "340282366920938463463374607431768211455"
    );

    // 长度超限（50 个非法元素）时仅报 `bounded_labels: max_items`，绝不遍历 50 个子元素。
    let short_circuit_case = AuditHardeningPayload {
        primary_label: LabelItem { key: "x".into() },
        skipped_label: LabelItem { key: "x".into() },
        bounded_labels: vec![LabelItem { key: "x".into() }; 50],
        unbounded_labels: Vec::new(),
        signed_128: 0,
        unsigned_128: 1,
        cond_title: "ab".into(),
    };
    let mut shared_errs = ValidationErrors::with_budget(ValidationBudget::new(64, 1024, 16 * 1024));
    short_circuit_case.validate_with("", &mut shared_errs);
    assert_eq!(shared_errs.budget().visited_items(), 0);
    let codes: Vec<(&str, &str)> = shared_errs
        .violations()
        .iter()
        .map(|v| (v.field.as_str(), v.code.as_str()))
        .collect();
    assert_eq!(
        codes,
        vec![
            ("primary_label.key", "min_length"),
            ("bounded_labels", "max_items"),
            ("cond_title", "min_length"),
        ]
    );

    // 大量非法元素在共享预算下立即截断。
    let budget_case = AuditHardeningPayload {
        primary_label: LabelItem { key: "ok".into() },
        skipped_label: LabelItem { key: "x".into() },
        bounded_labels: vec![LabelItem { key: "ok".into() }],
        unbounded_labels: vec![LabelItem { key: "x".into() }; 200],
        signed_128: 0,
        unsigned_128: 1,
        cond_title: "hello".into(),
    };
    let mut tight_errs = ValidationErrors::with_budget(ValidationBudget::new(4, 16, 16 * 1024));
    budget_case.validate_with("", &mut tight_errs);
    assert!(tight_errs.is_truncated());
    assert_eq!(tight_errs.len(), 4);
    // bounded_labels(1) + unbounded_labels(4 条达上限 + 第 5 条触发截断) = 6，远小于 200。
    assert_eq!(tight_errs.budget().visited_items(), 6);

    // 2. H3 递归 DTO 安全输出 `$ref` + `$defs`，`example()` 无栈溢出，且嵌套校验正常生效。
    let tree_schema = <RecursiveTreeDto as KastronSchema>::json_schema();
    assert_eq!(tree_schema["$ref"], "#/$defs/RecursiveTreeDto");
    assert_eq!(
        tree_schema["$defs"]["RecursiveTreeDto"]["properties"]["children"]["items"]["$ref"],
        "#/$defs/RecursiveTreeDto"
    );
    let tree_ex = <RecursiveTreeDto as KastronSchema>::example()
        .expect("recursive DTO with explicit leaf defaults produces bounded example");
    assert_eq!(
        tree_ex,
        json!({ "name": "root", "children": [], "next": null })
    );
    let bad_tree = RecursiveTreeDto {
        name: "root".into(),
        children: vec![RecursiveTreeDto {
            name: String::new(),
            children: Vec::new(),
            next: None,
        }],
        next: Some(Box::new(RecursiveTreeDto {
            name: String::new(),
            children: Vec::new(),
            next: None,
        })),
    };
    let tree_errs = bad_tree
        .validate()
        .expect_err("recursive validation catches deep errors");
    let tree_fields: Vec<&str> = tree_errs
        .violations()
        .iter()
        .map(|v| v.field.as_str())
        .collect();
    assert_eq!(tree_fields, vec!["children[0].name", "next.name"]);

    // 3. 路由宏卫生：`__kastron_spec` 同名 handler 不被遮蔽，且递归 DTO 通过 OpenAPI 3.1 离线校验。
    let hygiene_app = KastronApp::builder()
        .route_entry(__kastron_spec_route())
        .build()
        .expect("hygiene app builds");
    #[cfg(feature = "openapi")]
    {
        kastron::validate_schema_examples(&hygiene_app, std::time::Duration::from_secs(2))
            .expect("recursive DTO OpenAPI schema and example must pass offline validation");
    }
    let req = Request::builder()
        .method("GET")
        .uri("/hygiene-check")
        .header(header::HOST, "localhost")
        .body(Body::empty())
        .unwrap();
    let (status, body) = send_request(&hygiene_app, req).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["name"], "hygiene-ok");
}
