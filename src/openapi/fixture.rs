use std::collections::BTreeSet;
use std::fmt;
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::core::router::KastronApp;
use crate::core::spec::PayloadSchemaMetadata;
use crate::openapi::{OpenApiInfo, generate_openapi_from_routes, is_valid_oas_component_key};

pub(super) const MAX_SCHEMA_RECURSION_DEPTH: usize = 64;

use super::fixture_eval::validate_value_against_schema;
use super::fixture_schema::validate_schema_structure;

const ALLOWED_OAS_PATH_ITEM_OPS: &[&str] = &[
    "get", "put", "post", "delete", "options", "head", "patch", "trace",
];

/// 已完整实现校验语义的 JSON Schema Draft 2020-12 关键词。
pub(super) const SUPPORTED_VALIDATION_KEYWORDS: &[&str] = &[
    "type",
    "const",
    "enum",
    "minLength",
    "maxLength",
    "minimum",
    "maximum",
    "exclusiveMinimum",
    "exclusiveMaximum",
    "minItems",
    "maxItems",
    "uniqueItems",
    "items",
    "minProperties",
    "maxProperties",
    "required",
    "properties",
    "additionalProperties",
    "anyOf",
    "oneOf",
    "allOf",
    "$ref",
];

/// 不施加验证约束的纯元数据/注解关键词（任何未列入这两个白名单的校验关键词将显式失败，绝不静默放行）。
pub(super) const ANNOTATION_ONLY_KEYWORDS: &[&str] = &[
    "title",
    "description",
    "default",
    "example",
    "examples",
    "deprecated",
    "readOnly",
    "writeOnly",
    "format",
    "contentMediaType",
    "contentEncoding",
    "$comment",
    "$schema",
    "$id",
    "$defs",
];

/// 离线 Schema 与显式示例校验汇总。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExampleValidationSummary {
    pub checked_schemas: usize,
    pub checked_examples: usize,
}

/// 隔离离线 fixture 校验错误（绝不触发真实业务 handler）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SchemaExampleError {
    Timeout {
        timeout: Duration,
    },
    InvalidOpenApi {
        reason: String,
    },
    InvalidSchema {
        route_id: String,
        target: String,
        reason: String,
    },
    ExampleMismatch {
        route_id: String,
        target: String,
        path: String,
        reason: String,
    },
}

impl fmt::Display for SchemaExampleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Timeout { timeout } => {
                write!(
                    f,
                    "offline schema example validation timed out after {timeout:?}"
                )
            }
            Self::InvalidOpenApi { reason } => write!(f, "invalid OpenAPI 3.1 document: {reason}"),
            Self::InvalidSchema {
                route_id,
                target,
                reason,
            } => write!(
                f,
                "invalid schema on route '{route_id}' ({target}): {reason}"
            ),
            Self::ExampleMismatch {
                route_id,
                target,
                path,
                reason,
            } => write!(
                f,
                "example mismatch on route '{route_id}' ({target} at '{path}'): {reason}"
            ),
        }
    }
}

impl std::error::Error for SchemaExampleError {}

pub(super) struct ValidationRoots<'a> {
    pub(super) local_schema_root: Option<&'a Value>,
    pub(super) openapi_doc_root: Option<&'a Value>,
}

/// 独立校验任意生成的完整 OpenAPI 3.1.0 文档结构及其全部内嵌 Schema/示例。
pub fn validate_openapi_document(doc: &Value) -> Result<(), SchemaExampleError> {
    let timeout = Duration::from_secs(10);
    let deadline = Instant::now().checked_add(timeout);
    validate_generated_openapi_doc(doc, deadline, timeout)
}

#[cfg(test)]
pub(crate) fn validate_value_for_test(
    value: &Value,
    schema: &Value,
    deadline: Option<Instant>,
    timeout: Duration,
) -> Result<(), SchemaExampleError> {
    let roots = ValidationRoots {
        local_schema_root: Some(schema),
        openapi_doc_root: None,
    };
    let mut ref_stack = Vec::new();
    validate_value_against_schema(
        "test.route",
        "test",
        "$",
        value,
        schema,
        &roots,
        &mut ref_stack,
        0,
        deadline,
        timeout,
    )
}

/// 纯内存离线校验最终生成的完整 OpenAPI 3.1 文档以及全部路由的 JSON Schema 与显式示例契约。
pub fn validate_schema_examples(
    app: &KastronApp,
    timeout: Duration,
) -> Result<ExampleValidationSummary, SchemaExampleError> {
    if timeout.is_zero() {
        return Err(SchemaExampleError::Timeout { timeout });
    }
    let deadline = Instant::now().checked_add(timeout);

    // 1. 严格模式生成完整 OpenAPI 3.1 文档（拦截 CONNECT、重复 operationId、同名不同 Schema 冲突与非法组件键）。
    let fixture_info = OpenApiInfo::new("Kastron Validation Fixture", "0.0.0");
    let full_doc =
        generate_openapi_from_routes(app.routes(), &fixture_info, &BTreeSet::new(), true)?;
    validate_generated_openapi_doc(&full_doc, deadline, timeout)?;

    // 2. 逐路由校验显式注册的请求体/响应体 Schema、本地 $ref、示例与 contract_check。
    let mut summary = ExampleValidationSummary::default();
    for route in app.routes() {
        check_deadline(deadline, timeout)?;
        let route_id = route.id.as_str();

        if let Some(req_meta) = &route.request_schema {
            validate_single_payload(
                route_id,
                "requestBody",
                req_meta,
                Some(&full_doc),
                deadline,
                timeout,
                &mut summary,
            )?;
        }

        for resp in &route.response_schemas {
            let target = format!(
                "response[{} {}]",
                resp.status.as_u16(),
                resp.payload.content_type
            );
            validate_single_payload(
                route_id,
                &target,
                &resp.payload,
                Some(&full_doc),
                deadline,
                timeout,
                &mut summary,
            )?;
        }
    }

    Ok(summary)
}

fn validate_generated_openapi_doc(
    doc: &Value,
    deadline: Option<Instant>,
    timeout: Duration,
) -> Result<(), SchemaExampleError> {
    check_deadline(deadline, timeout)?;
    let Some(root) = doc.as_object() else {
        return Err(SchemaExampleError::InvalidOpenApi {
            reason: "OpenAPI document root must be a JSON object".to_owned(),
        });
    };
    if root.get("openapi").and_then(Value::as_str) != Some("3.1.0") {
        return Err(SchemaExampleError::InvalidOpenApi {
            reason: "OpenAPI document must declare openapi: \"3.1.0\"".to_owned(),
        });
    }
    let Some(info) = root.get("info").and_then(Value::as_object) else {
        return Err(SchemaExampleError::InvalidOpenApi {
            reason: "missing required top-level 'info' object".to_owned(),
        });
    };
    if info
        .get("title")
        .and_then(Value::as_str)
        .is_none_or(str::is_empty)
        || info
            .get("version")
            .and_then(Value::as_str)
            .is_none_or(str::is_empty)
    {
        return Err(SchemaExampleError::InvalidOpenApi {
            reason: "OpenAPI 'info' must contain non-empty 'title' and 'version'".to_owned(),
        });
    }

    if let Some(components) = root.get("components").and_then(Value::as_object) {
        if let Some(schemas) = components.get("schemas").and_then(Value::as_object) {
            for (name, schema) in schemas {
                check_deadline(deadline, timeout)?;
                if !is_valid_oas_component_key(name) {
                    return Err(SchemaExampleError::InvalidOpenApi {
                        reason: format!("invalid components.schemas key '{name}'"),
                    });
                }
                // 整份 OpenAPI 文档校验时仅以 OpenAPI 文档根解析 $ref，杜绝悬空 #/$defs/... 被局部兜底掩盖。
                let roots = ValidationRoots {
                    local_schema_root: None,
                    openapi_doc_root: Some(doc),
                };
                let mut seen_refs = BTreeSet::new();
                validate_schema_structure(
                    "openapi.components",
                    name,
                    schema,
                    &roots,
                    &mut seen_refs,
                    0,
                    deadline,
                    timeout,
                )?;
            }
        }
    }

    let Some(paths) = root.get("paths").and_then(Value::as_object) else {
        return Err(SchemaExampleError::InvalidOpenApi {
            reason: "missing required top-level 'paths' object".to_owned(),
        });
    };

    let mut seen_op_ids = BTreeSet::new();
    for (path_key, item_val) in paths {
        check_deadline(deadline, timeout)?;
        if !path_key.starts_with('/') {
            return Err(SchemaExampleError::InvalidOpenApi {
                reason: format!("OpenAPI path '{path_key}' must start with '/'"),
            });
        }
        let Some(item_obj) = item_val.as_object() else {
            return Err(SchemaExampleError::InvalidOpenApi {
                reason: format!("OpenAPI path item '{path_key}' must be an object"),
            });
        };
        for (method_key, op_val) in item_obj {
            if method_key.starts_with("x-")
                || matches!(
                    method_key.as_str(),
                    "summary" | "description" | "servers" | "parameters"
                )
            {
                continue;
            }
            if !ALLOWED_OAS_PATH_ITEM_OPS.contains(&method_key.as_str()) {
                return Err(SchemaExampleError::InvalidOpenApi {
                    reason: format!(
                        "unsupported OpenAPI 3.1 operation key '{method_key}' on '{path_key}'"
                    ),
                });
            }
            let Some(op_obj) = op_val.as_object() else {
                return Err(SchemaExampleError::InvalidOpenApi {
                    reason: format!("operation '{method_key} {path_key}' must be an object"),
                });
            };
            let op_id = op_obj
                .get("operationId")
                .and_then(Value::as_str)
                .unwrap_or(path_key);
            if let Some(explicit_id) = op_obj.get("operationId").and_then(Value::as_str) {
                if !seen_op_ids.insert(explicit_id.to_owned()) {
                    return Err(SchemaExampleError::InvalidOpenApi {
                        reason: format!(
                            "duplicate operationId '{explicit_id}' in OpenAPI document"
                        ),
                    });
                }
            }
            let Some(responses) = op_obj.get("responses").and_then(Value::as_object) else {
                return Err(SchemaExampleError::InvalidOpenApi {
                    reason: format!("operation '{op_id}' is missing required 'responses' object"),
                });
            };
            if responses.is_empty() {
                return Err(SchemaExampleError::InvalidOpenApi {
                    reason: format!("operation '{op_id}' must declare at least one response"),
                });
            }
            for (status_key, resp_val) in responses {
                let Some(resp_obj) = resp_val.as_object() else {
                    return Err(SchemaExampleError::InvalidOpenApi {
                        reason: format!(
                            "response '{status_key}' on operation '{op_id}' must be a JSON object"
                        ),
                    });
                };
                if !resp_obj.get("description").is_some_and(Value::is_string) {
                    return Err(SchemaExampleError::InvalidOpenApi {
                        reason: format!(
                            "response '{status_key}' on operation '{op_id}' is missing required string 'description'"
                        ),
                    });
                }
                validate_openapi_media_map(
                    op_id,
                    &format!("openapi.response[{status_key}]"),
                    resp_obj.get("content"),
                    doc,
                    deadline,
                    timeout,
                )?;
            }
            if let Some(req_body) = op_obj.get("requestBody") {
                let Some(req_obj) = req_body.as_object() else {
                    return Err(SchemaExampleError::InvalidOpenApi {
                        reason: format!("requestBody on operation '{op_id}' must be a JSON object"),
                    });
                };
                validate_openapi_media_map(
                    op_id,
                    "openapi.requestBody",
                    req_obj.get("content"),
                    doc,
                    deadline,
                    timeout,
                )?;
            }
        }
    }

    Ok(())
}

fn validate_openapi_media_map(
    op_id: &str,
    target_prefix: &str,
    content_opt: Option<&Value>,
    doc: &Value,
    deadline: Option<Instant>,
    timeout: Duration,
) -> Result<(), SchemaExampleError> {
    let Some(content_val) = content_opt else {
        return Ok(());
    };
    let Some(content_obj) = content_val.as_object() else {
        return Err(SchemaExampleError::InvalidOpenApi {
            reason: format!(
                "'content' in {target_prefix} on operation '{op_id}' must be an object"
            ),
        });
    };
    for (ct, media_val) in content_obj {
        check_deadline(deadline, timeout)?;
        let Some(media_obj) = media_val.as_object() else {
            return Err(SchemaExampleError::InvalidOpenApi {
                reason: format!(
                    "media type entry '{ct}' in {target_prefix} on operation '{op_id}' must be an object"
                ),
            });
        };
        if let Some(schema) = media_obj.get("schema") {
            let target = format!("{target_prefix}({ct})");
            let roots = ValidationRoots {
                local_schema_root: None,
                openapi_doc_root: Some(doc),
            };
            let mut seen_refs = BTreeSet::new();
            validate_schema_structure(
                op_id,
                &target,
                schema,
                &roots,
                &mut seen_refs,
                0,
                deadline,
                timeout,
            )?;
            if let Some(example) = media_obj.get("example") {
                let mut ref_stack = Vec::new();
                validate_value_against_schema(
                    op_id,
                    &target,
                    "$",
                    example,
                    schema,
                    &roots,
                    &mut ref_stack,
                    0,
                    deadline,
                    timeout,
                )?;
            }
        }
    }
    Ok(())
}

pub(super) fn check_deadline(
    deadline: Option<Instant>,
    timeout: Duration,
) -> Result<(), SchemaExampleError> {
    if let Some(dl) = deadline {
        if Instant::now() >= dl {
            return Err(SchemaExampleError::Timeout { timeout });
        }
    }
    Ok(())
}

fn validate_single_payload(
    route_id: &str,
    target: &str,
    meta: &PayloadSchemaMetadata,
    openapi_doc_root: Option<&Value>,
    deadline: Option<Instant>,
    timeout: Duration,
    summary: &mut ExampleValidationSummary,
) -> Result<(), SchemaExampleError> {
    let roots = ValidationRoots {
        local_schema_root: Some(&meta.schema),
        openapi_doc_root,
    };
    let mut seen_refs = BTreeSet::new();
    validate_schema_structure(
        route_id,
        target,
        &meta.schema,
        &roots,
        &mut seen_refs,
        0,
        deadline,
        timeout,
    )?;
    summary.checked_schemas += 1;

    if let Some(example) = &meta.example {
        check_deadline(deadline, timeout)?;
        let encoded =
            serde_json::to_vec(example).map_err(|err| SchemaExampleError::ExampleMismatch {
                route_id: route_id.to_owned(),
                target: target.to_owned(),
                path: "$".to_owned(),
                reason: format!("example failed JSON serialization: {err}"),
            })?;
        let roundtrip: Value = serde_json::from_slice(&encoded).map_err(|err| {
            SchemaExampleError::ExampleMismatch {
                route_id: route_id.to_owned(),
                target: target.to_owned(),
                path: "$".to_owned(),
                reason: format!("example failed JSON roundtrip deserialization: {err}"),
            }
        })?;

        let mut ref_stack = Vec::new();
        validate_value_against_schema(
            route_id,
            target,
            "$",
            &roundtrip,
            &meta.schema,
            &roots,
            &mut ref_stack,
            0,
            deadline,
            timeout,
        )?;

        if let Some(check) = &meta.contract_check {
            check_deadline(deadline, timeout)?;
            check(&roundtrip).map_err(|reason| SchemaExampleError::ExampleMismatch {
                route_id: route_id.to_owned(),
                target: target.to_owned(),
                path: "$".to_owned(),
                reason,
            })?;
        }

        summary.checked_examples += 1;
    }

    Ok(())
}
