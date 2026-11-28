use std::collections::BTreeMap;
use std::sync::Arc;

use http::{StatusCode, header};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tower::ServiceExt;

use crate::tests::{read_json_response, req_builder};
use crate::{
    AccessPolicy, ApiOk, FieldViolation, KastronApp, KastronResult, KastronSchema, KastronValidate,
    RouteEntry, RouteGroup, RouteSpec, SchemaContext, State, ValidJson, ValidatedJson,
    ValidationBudget, ValidationErrors, i128_to_json_number, make_nullable_schema,
    try_insert_i128_bound, try_insert_u128_bound, u128_to_json_number, validate_char_len,
    validate_collection_len, validate_range,
};

#[derive(Clone, Debug, Deserialize, Serialize)]
struct TagItem {
    code: String,
}

impl KastronValidate for TagItem {
    fn validate(&self) -> Result<(), ValidationErrors> {
        let mut errs = ValidationErrors::new();
        self.validate_with("", &mut errs);
        errs.into_result()
    }

    fn validate_with(&self, prefix: &str, errors: &mut ValidationErrors) {
        let field = if prefix.is_empty() {
            "code".to_owned()
        } else {
            format!("{prefix}.code")
        };
        validate_char_len(&field, &self.code, Some(2), Some(16), errors);
    }
}

impl KastronSchema for TagItem {
    fn schema_name() -> &'static str {
        "TagItem"
    }

    fn json_schema() -> Value {
        json!({
            "type": "object",
            "required": ["code"],
            "properties": {
                "code": { "type": "string", "minLength": 2, "maxLength": 16 }
            }
        })
    }

    fn example() -> Option<Value> {
        Some(json!({ "code": "core" }))
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct CreateProjectInput {
    name: String,
    quota: u32,
    description: Option<String>,
    tags: Vec<TagItem>,
}

impl KastronValidate for CreateProjectInput {
    fn validate(&self) -> Result<(), ValidationErrors> {
        let mut errs = ValidationErrors::new();
        self.validate_with("", &mut errs);
        errs.into_result()
    }

    fn validate_with(&self, _prefix: &str, errs: &mut ValidationErrors) {
        validate_char_len("name", &self.name, Some(3), Some(32), errs);
        validate_range("quota", &self.quota, Some(&1), Some(&100), errs);
        validate_collection_len("tags", self.tags.len(), Some(1), Some(5), errs);
        self.tags.validate_with("tags", errs);
    }
}

impl KastronSchema for CreateProjectInput {
    fn schema_name() -> &'static str {
        "CreateProjectInput"
    }

    fn json_schema() -> Value {
        json!({
            "type": "object",
            "required": ["name", "quota", "tags"],
            "properties": {
                "name": { "type": "string", "minLength": 3, "maxLength": 32 },
                "quota": { "type": "integer", "minimum": 1, "maximum": 100 },
                "description": <Option<String> as KastronSchema>::json_schema(),
                "tags": <Vec<TagItem> as KastronSchema>::json_schema()
            }
        })
    }

    fn example() -> Option<Value> {
        Some(json!({
            "name": "kastron-api",
            "quota": 10,
            "description": null,
            "tags": [{ "code": "rust" }]
        }))
    }
}

#[derive(Clone, Debug, Serialize)]
struct ProjectOutput {
    id: String,
    name: String,
    prefix: String,
}

impl KastronSchema for ProjectOutput {
    fn schema_name() -> &'static str {
        "ProjectOutput"
    }

    fn json_schema() -> Value {
        json!({
            "type": "object",
            "required": ["id", "name", "prefix"],
            "properties": {
                "id": { "type": "string" },
                "name": { "type": "string" },
                "prefix": { "type": "string" }
            }
        })
    }

    fn example() -> Option<Value> {
        Some(json!({
            "id": "prj_1",
            "name": "kastron-api",
            "prefix": "mod"
        }))
    }
}

async fn create_project_handler(
    State(prefix): State<Arc<str>>,
    ValidatedJson(input): ValidatedJson<CreateProjectInput>,
) -> KastronResult<ApiOk<ProjectOutput>> {
    Ok(ApiOk::created(ProjectOutput {
        id: format!("{prefix}_01"),
        name: input.name,
        prefix: prefix.to_string(),
    }))
}

async fn legacy_valid_json_handler(ValidJson(payload): ValidJson<Value>) -> ApiOk<Value> {
    ApiOk::new(payload)
}

#[test]
fn builtin_kastron_schema_follows_openapi_3_1_draft_2020_12() {
    let opt_str = <Option<String> as KastronSchema>::json_schema();
    assert_eq!(opt_str["type"], json!(["string", "null"]));
    assert!(opt_str.get("nullable").is_none());

    let vec_tags = <Vec<TagItem> as KastronSchema>::json_schema();
    assert_eq!(vec_tags["type"], "array");
    assert_eq!(vec_tags["items"]["required"], json!(["code"]));

    assert_eq!(
        <ValidatedJson<CreateProjectInput> as KastronSchema>::schema_name(),
        "CreateProjectInput"
    );
    assert_eq!(
        <ApiOk<ProjectOutput> as KastronSchema>::schema_name(),
        "ProjectOutput"
    );
}

#[tokio::test]
async fn validated_json_enforces_media_type_body_limit_and_structured_422_violations() {
    let entry: RouteEntry<Arc<str>> = RouteEntry::new(
        RouteSpec::post("/projects", "/projects", AccessPolicy::public())
            .max_body_bytes(256)
            .summary("Create project")
            .description("Creates a validated project")
            .tag("projects")
            .tags(["v1", "projects"])
            .operation_id("createProject")
            .deprecated(false)
            .request_schema_validated::<CreateProjectInput>()
            .response_schema::<ApiOk<ProjectOutput>>(StatusCode::CREATED),
        create_project_handler,
    );

    let group = RouteGroup::<()>::new("/api")
        .route_entry(entry.with_state(Arc::from("tenant")))
        .route(
            RouteSpec::post("legacy.echo", "/echo", AccessPolicy::public()),
            legacy_valid_json_handler,
        );

    let app = KastronApp::builder().group(group).build().unwrap();
    let meta = &app.routes()[0];
    assert_eq!(meta.path, "/api/projects");
    assert_eq!(meta.summary.as_deref(), Some("Create project"));
    assert_eq!(
        meta.description.as_deref(),
        Some("Creates a validated project")
    );
    assert_eq!(meta.tags, vec!["projects".to_owned(), "v1".to_owned()]);
    assert_eq!(meta.operation_id.as_deref(), Some("createProject"));
    assert!(meta.request_schema.is_some());
    assert_eq!(meta.response_schemas.len(), 1);
    assert_eq!(meta.response_schemas[0].status, StatusCode::CREATED);

    // 1. 合法负载 -> 201 Created
    let ok_req = req_builder()
        .method("POST")
        .uri("/api/projects")
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .body(axum::body::Body::from(
            r#"{"name":"alpha","quota":10,"description":null,"tags":[{"code":"ab"}]}"#,
        ))
        .unwrap();
    let (status, _, body) = read_json_response(app.clone().oneshot(ok_req).await.unwrap()).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(body["id"], "tenant_01");

    // 2. 字段校验违规（嵌套数组元素 + 顶层多字段） -> 422 + FieldViolation 数组
    let bad_req = req_builder()
        .method("POST")
        .uri("/api/projects")
        .header(header::CONTENT_TYPE, "application/json")
        .body(axum::body::Body::from(
            r#"{"name":"x","quota":0,"tags":[{"code":"ok"},{"code":"z"}]}"#,
        ))
        .unwrap();
    let (status, _, err_json) =
        read_json_response(app.clone().oneshot(bad_req).await.unwrap()).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(err_json["error"]["code"], "validation_failed");
    assert!(err_json["error"]["details"].get("truncated").is_none());
    let violations: Vec<FieldViolation> =
        serde_json::from_value(err_json["error"]["details"]["violations"].clone()).unwrap();
    assert_eq!(violations.len(), 3);
    assert_eq!(violations[0].field, "name");
    assert_eq!(violations[0].code, "min_length");
    assert_eq!(violations[1].field, "quota");
    assert_eq!(violations[1].code, "min_value");
    assert_eq!(violations[2].field, "tags[1].code");
    assert_eq!(violations[2].code, "min_length");

    // 3. 错误 Content-Type -> 415
    let wrong_ct = req_builder()
        .method("POST")
        .uri("/api/projects")
        .header(header::CONTENT_TYPE, "text/plain")
        .body(axum::body::Body::from("{}"))
        .unwrap();
    let (status, _, _) = read_json_response(app.clone().oneshot(wrong_ct).await.unwrap()).await;
    assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);

    // 4. 超过路由级 256B 硬上限 -> 413
    let huge = format!(
        r#"{{"name":"alpha","quota":5,"description":"{}","tags":[{{"code":"ab"}}]}}"#,
        "a".repeat(300)
    );
    let too_large = req_builder()
        .method("POST")
        .uri("/api/projects")
        .header(header::CONTENT_TYPE, "application/json")
        .body(axum::body::Body::from(huge))
        .unwrap();
    let (status, _, _) = read_json_response(app.clone().oneshot(too_large).await.unwrap()).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);

    // 5. M0 ValidJson 向后兼容
    let echo_req = req_builder()
        .method("POST")
        .uri("/api/echo")
        .header(header::CONTENT_TYPE, "application/json")
        .body(axum::body::Body::from(r#"{"still":"works"}"#))
        .unwrap();
    let (status, _, echo_body) = read_json_response(app.oneshot(echo_req).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(echo_body["still"], "works");
}

#[tokio::test]
async fn h1_validation_budget_short_circuits_large_collections_and_marks_truncated() {
    #[derive(Deserialize)]
    struct BulkTags {
        tags: Vec<TagItem>,
    }

    impl KastronValidate for BulkTags {
        fn validate(&self) -> Result<(), ValidationErrors> {
            let mut errs = ValidationErrors::new();
            self.validate_with("", &mut errs);
            errs.into_result()
        }

        fn validate_with(&self, _prefix: &str, errors: &mut ValidationErrors) {
            self.tags.validate_with("tags", errors);
        }
    }

    let app = KastronApp::builder()
        .route(
            RouteSpec::post("bulk.tags", "/bulk", AccessPolicy::public()),
            |ValidatedJson(_in): ValidatedJson<BulkTags>| async {
                ApiOk::new(json!({ "ok": true }))
            },
        )
        .build()
        .unwrap();

    // 构造 2000 个非法元素，超过默认 64 条违规上限与 1024 遍历上限，必须立即短路并返回 truncated: true。
    let items: Vec<Value> = (0..2000).map(|_| json!({ "code": "x" })).collect();
    let body = serde_json::to_vec(&json!({ "tags": items })).unwrap();
    let req = req_builder()
        .method("POST")
        .uri("/bulk")
        .header(header::CONTENT_TYPE, "application/json")
        .body(axum::body::Body::from(body))
        .unwrap();
    let (status, _, err_json) = read_json_response(app.oneshot(req).await.unwrap()).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(err_json["error"]["details"]["truncated"], json!(true));
    let violations = err_json["error"]["details"]["violations"]
        .as_array()
        .unwrap();
    assert_eq!(violations.len(), crate::DEFAULT_MAX_VALIDATION_VIOLATIONS);

    // 自定义低字节预算与低元素遍历预算也立即短路
    let mut byte_errs = ValidationErrors::with_budget(ValidationBudget::new(100, 100, 160));
    for i in 0..20 {
        byte_errs.add(format!("f{i}"), "err", "01234567890123456789");
    }
    assert!(byte_errs.is_truncated());
    assert!(byte_errs.len() < 10);

    // 回归 #1：merge / merge_nested 合并已截断子错误时必须先保留子违规再传播 truncated，绝不静默丢弃
    let mut truncated_child = ValidationErrors::with_budget(ValidationBudget::new(2, 100, 4096));
    truncated_child.add("a", "err", "bad a");
    truncated_child.add("b", "err", "bad b");
    truncated_child.add("c", "err", "bad c"); // 触发截断
    assert!(truncated_child.is_truncated());
    assert_eq!(truncated_child.len(), 2);

    let mut parent_merge = ValidationErrors::new();
    parent_merge.merge(truncated_child.clone());
    assert_eq!(parent_merge.len(), 2);
    assert!(parent_merge.is_truncated());

    let mut parent_nested = ValidationErrors::new();
    parent_nested.merge_nested("child", Err(truncated_child));
    assert_eq!(parent_nested.len(), 2);
    assert_eq!(parent_nested.violations()[0].field, "child.a");
    assert_eq!(parent_nested.violations()[1].field, "child.b");
    assert!(parent_nested.is_truncated());

    // 回归 #2：超长含引号/反斜杠 Map Key 绝不绕过 16 KiB 输出预算放大 422 响应体
    let huge_key = "\"\\".repeat(200_000); // 400 KiB 原始键（未截断转义后可达 800 KiB）
    let mut huge_map: BTreeMap<String, TagItem> = BTreeMap::new();
    huge_map.insert(
        huge_key,
        TagItem {
            code: "x".to_owned(),
        },
    );
    let mut map_errs = ValidationErrors::new();
    huge_map.validate_with("meta", &mut map_errs);
    assert_eq!(map_errs.len(), 1);
    assert!(map_errs.violations()[0].field.len() <= 256);
    assert!(map_errs.violations()[0].field.contains("...(truncated)"));
    let serialized = serde_json::to_vec(map_errs.violations()).unwrap();
    assert!(
        serialized.len() < 1024,
        "serialized violation too large: {}",
        serialized.len()
    );

    // 首条违规超出极小字节预算时亦严格拦截并标记 truncated
    let mut tiny_budget = ValidationErrors::with_budget(ValidationBudget::new(10, 10, 16));
    tiny_budget.add("field", "code", "message");
    assert!(tiny_budget.is_truncated());
    assert_eq!(tiny_budget.len(), 0);
    let fallback_err = tiny_budget.into_result().unwrap_err();
    assert_eq!(
        fallback_err.violations()[0].code,
        "validation_budget_exceeded"
    );
}

#[test]
fn h1_merge_nested_never_swallows_empty_err_and_escapes_map_keys_and_json_pointer() {
    // 1. 子校验返回 Err 但违规列表为空 -> 绝不吞拒绝，自动补默认错误
    let mut parent = ValidationErrors::new();
    parent.merge_nested("child", Err(ValidationErrors::new()));
    assert!(!parent.is_empty());
    assert_eq!(parent.len(), 1);
    assert_eq!(parent.violations()[0].field, "child");
    assert_eq!(parent.violations()[0].code, "invalid_value");

    // 2. Map 空键、含点号键、含斜杠/波浪号键无歧义转义 + RFC 6901 JSON Pointer 转换
    let mut map: BTreeMap<String, TagItem> = BTreeMap::new();
    map.insert(
        String::new(),
        TagItem {
            code: "a".to_owned(),
        },
    );
    map.insert(
        "a.b".to_owned(),
        TagItem {
            code: "b".to_owned(),
        },
    );
    map.insert(
        "x/y~z".to_owned(),
        TagItem {
            code: "c".to_owned(),
        },
    );

    let mut errs = ValidationErrors::new();
    map.validate_with("meta", &mut errs);
    assert_eq!(errs.len(), 3);
    assert_eq!(errs.violations()[0].field, "meta[\"\"].code");
    assert_eq!(errs.violations()[0].to_json_pointer(), "/meta//code");
    assert_eq!(errs.violations()[1].field, "meta[\"a.b\"].code");
    assert_eq!(errs.violations()[1].to_json_pointer(), "/meta/a.b/code");
    assert_eq!(errs.violations()[2].field, "meta[\"x/y~z\"].code");
    assert_eq!(errs.violations()[2].to_json_pointer(), "/meta/x~1y~0z/code");
}

#[test]
fn h3_recursive_dto_schema_never_overflows_stack_and_handles_u128_and_non_finite_ranges() {
    #[allow(dead_code)]
    struct TreeNode {
        label: String,
        parent: Option<Box<TreeNode>>,
        children: Vec<TreeNode>,
    }

    impl KastronSchema for TreeNode {
        fn schema_name() -> &'static str {
            "TreeNode"
        }

        fn json_schema() -> Value {
            Self::root_json_schema()
        }

        fn json_schema_with(ctx: &mut SchemaContext) -> Value {
            ctx.build_named(Self::schema_name(), |ctx| {
                json!({
                    "type": "object",
                    "required": ["label", "children"],
                    "properties": {
                        "label": <String as KastronSchema>::json_schema_with(ctx),
                        "parent": <Option<Box<TreeNode>> as KastronSchema>::json_schema_with(ctx),
                        "children": <Vec<TreeNode> as KastronSchema>::json_schema_with(ctx),
                    }
                })
            })
        }
    }

    let schema = TreeNode::root_json_schema();
    assert_eq!(schema["$ref"], "#/$defs/TreeNode");
    assert_eq!(
        schema["$defs"]["TreeNode"]["properties"]["children"]["items"]["$ref"],
        "#/$defs/TreeNode"
    );
    assert_eq!(
        schema["$defs"]["TreeNode"]["properties"]["parent"],
        json!({ "anyOf": [{ "$ref": "#/$defs/TreeNode" }, { "type": "null" }] })
    );

    // 包装在 Vec 中也绝不栈溢出
    let vec_schema = <Vec<TreeNode> as KastronSchema>::json_schema();
    assert_eq!(vec_schema["items"]["$ref"], "#/$defs/TreeNode");
    assert!(vec_schema["$defs"]["TreeNode"].is_object());

    // i128 / u128 边界安全转换绝不触发 json! panic
    assert_eq!(<i128 as KastronSchema>::json_schema()["type"], "integer");
    assert_eq!(<u128 as KastronSchema>::json_schema()["minimum"], 0);
    assert!(i128_to_json_number(i128::MAX).is_none());
    assert!(i128_to_json_number(i128::MIN).is_none());
    assert!(u128_to_json_number(u128::MAX).is_none());
    assert!(u128_to_json_number(u64::MAX as u128).is_some());

    let mut bound_map = Map::new();
    assert!(try_insert_u128_bound(&mut bound_map, "maximum", u128::MAX).is_err());
    assert!(try_insert_i128_bound(&mut bound_map, "minimum", i128::MIN).is_err());
    assert!(try_insert_u128_bound(&mut bound_map, "maximum", 42).is_ok());

    // validate_range 拒绝 NaN 与 ±Infinity
    let mut errs = ValidationErrors::new();
    validate_range("nan_val", &f64::NAN, Some(&0.0), Some(&10.0), &mut errs);
    validate_range("pos_inf", &f64::INFINITY, Some(&0.0), None, &mut errs);
    validate_range("neg_inf", &f64::NEG_INFINITY, None, Some(&10.0), &mut errs);
    validate_range("nan_bound", &5.0_f64, Some(&f64::NAN), None, &mut errs);
    assert_eq!(errs.len(), 4);
    assert_eq!(errs.violations()[0].code, "non_finite");
    assert_eq!(errs.violations()[1].code, "non_finite");
    assert_eq!(errs.violations()[2].code, "non_finite");
    assert_eq!(errs.violations()[3].code, "invalid_range");

    // make_nullable_schema 遇 enum / const / not 必须改用 anyOf
    let enum_nullable = make_nullable_schema(json!({ "type": "string", "enum": ["a", "b"] }));
    assert!(enum_nullable.get("anyOf").is_some());
    let const_nullable = make_nullable_schema(json!({ "type": "string", "const": "fixed" }));
    assert!(const_nullable.get("anyOf").is_some());
    let not_nullable = make_nullable_schema(json!({ "type": "string", "not": { "const": "" } }));
    assert!(not_nullable.get("anyOf").is_some());
}
