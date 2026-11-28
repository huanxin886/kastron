use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use serde_json::{Map, Number, Value};

use super::fixture::{
    ANNOTATION_ONLY_KEYWORDS, MAX_SCHEMA_RECURSION_DEPTH, SUPPORTED_VALIDATION_KEYWORDS,
    SchemaExampleError, ValidationRoots, check_deadline,
};
use super::fixture_eval::compare_json_numbers;
use super::is_valid_oas_component_key;

/// 将 JSON Schema 中的本地 `$defs` 提升并校验后注册至 OpenAPI `components.schemas`，
/// 同时递归将内部 `#/$defs/<Name>` 引用重写为标准 `#/components/schemas/<Name>`，
/// 确保导出的 OpenAPI 3.1 文档零悬空 `$ref` 且 `components.schemas` 保存真实对象体。
pub(super) fn lift_defs_into_components(
    schema: &Value,
    named_schemas: &mut BTreeMap<String, Value>,
    strict: bool,
) -> Result<Value, SchemaExampleError> {
    match schema {
        Value::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                out.push(lift_defs_into_components(item, named_schemas, strict)?);
            }
            Ok(Value::Array(out))
        }
        Value::Object(map) => {
            if let Some(Value::Object(defs)) = map.get("$defs") {
                for (def_name, def_schema) in defs {
                    if strict && !is_valid_oas_component_key(def_name) {
                        return Err(SchemaExampleError::InvalidOpenApi {
                            reason: format!(
                                "component schema key '{def_name}' violates OpenAPI 3.1 key regex ^[a-zA-Z0-9._-]+$"
                            ),
                        });
                    }
                    let lifted_def = lift_defs_into_components(def_schema, named_schemas, strict)?;
                    if let Some(existing) = named_schemas.get(def_name) {
                        if strict && existing != &lifted_def {
                            return Err(SchemaExampleError::InvalidOpenApi {
                                reason: format!(
                                    "conflicting OpenAPI component schema definitions registered under identical name '{def_name}'"
                                ),
                            });
                        }
                    } else {
                        named_schemas.insert(def_name.clone(), lifted_def);
                    }
                }
            }

            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                if k == "$defs" {
                    continue;
                }
                if k == "$ref" {
                    if let Some(ref_str) = v.as_str() {
                        if let Some(def_suffix) = ref_str.strip_prefix("#/$defs/") {
                            out.insert(
                                k.clone(),
                                Value::String(format!("#/components/schemas/{def_suffix}")),
                            );
                            continue;
                        }
                    }
                }
                out.insert(
                    k.clone(),
                    lift_defs_into_components(v, named_schemas, strict)?,
                );
            }
            Ok(Value::Object(out))
        }
        other => Ok(other.clone()),
    }
}

pub(super) fn resolve_local_ref<'a>(
    route_id: &str,
    target: &str,
    ref_str: &str,
    roots: &ValidationRoots<'a>,
) -> Result<&'a Value, SchemaExampleError> {
    let Some(pointer) = ref_str.strip_prefix('#') else {
        return Err(SchemaExampleError::InvalidSchema {
            route_id: route_id.to_owned(),
            target: target.to_owned(),
            reason: format!(
                "remote or external $ref '{ref_str}' is forbidden in offline validation"
            ),
        });
    };
    if pointer.is_empty() {
        return roots
            .local_schema_root
            .or(roots.openapi_doc_root)
            .ok_or_else(|| SchemaExampleError::InvalidSchema {
                route_id: route_id.to_owned(),
                target: target.to_owned(),
                reason: "unresolved empty root $ref '#'".to_owned(),
            });
    }
    if !pointer.starts_with('/') {
        return Err(SchemaExampleError::InvalidSchema {
            route_id: route_id.to_owned(),
            target: target.to_owned(),
            reason: format!("malformed local JSON Pointer $ref '{ref_str}'"),
        });
    }
    let allowed_prefix =
        pointer.starts_with("/$defs/") || pointer.starts_with("/components/schemas/");
    if !allowed_prefix {
        return Err(SchemaExampleError::InvalidSchema {
            route_id: route_id.to_owned(),
            target: target.to_owned(),
            reason: format!(
                "local $ref '{ref_str}' must target #/$defs/... or #/components/schemas/..."
            ),
        });
    }

    if let Some(local_root) = roots.local_schema_root {
        if let Some(found) = lookup_json_pointer(local_root, pointer) {
            return Ok(found);
        }
    }
    if let Some(doc_root) = roots.openapi_doc_root {
        if let Some(found) = lookup_json_pointer(doc_root, pointer) {
            return Ok(found);
        }
    }
    Err(SchemaExampleError::InvalidSchema {
        route_id: route_id.to_owned(),
        target: target.to_owned(),
        reason: format!("unresolved local $ref '{ref_str}'"),
    })
}

fn lookup_json_pointer<'a>(root: &'a Value, pointer: &str) -> Option<&'a Value> {
    let mut current = root;
    for raw_token in pointer[1..].split('/') {
        let token = unescape_json_pointer_token(raw_token)?;
        current = match current {
            Value::Object(map) => map.get(&token)?,
            Value::Array(arr) => arr.get(token.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    Some(current)
}

fn unescape_json_pointer_token(raw: &str) -> Option<String> {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '~' {
            match chars.next() {
                Some('0') => out.push('~'),
                Some('1') => out.push('/'),
                _ => return None,
            }
        } else {
            out.push(ch);
        }
    }
    Some(out)
}

fn is_valid_json_schema_type(t: &str) -> bool {
    matches!(
        t,
        "null" | "boolean" | "object" | "array" | "number" | "string" | "integer"
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn validate_schema_structure(
    route_id: &str,
    target: &str,
    schema: &Value,
    roots: &ValidationRoots<'_>,
    seen_refs: &mut BTreeSet<String>,
    depth: usize,
    deadline: Option<Instant>,
    timeout: Duration,
) -> Result<(), SchemaExampleError> {
    check_deadline(deadline, timeout)?;
    if depth > MAX_SCHEMA_RECURSION_DEPTH {
        return Err(SchemaExampleError::InvalidSchema {
            route_id: route_id.to_owned(),
            target: target.to_owned(),
            reason: "schema exceeds maximum nesting depth".to_owned(),
        });
    }

    let invalid = |reason: String| SchemaExampleError::InvalidSchema {
        route_id: route_id.to_owned(),
        target: target.to_owned(),
        reason,
    };

    let obj = match schema {
        Value::Bool(_) => return Ok(()),
        Value::Object(map) => map,
        _ => {
            return Err(invalid(
                "JSON Schema must be an object or boolean".to_owned(),
            ));
        }
    };

    // 显式拒绝任何尚未实现校验语义的关键词，绝不静默忽略。
    for key in obj.keys() {
        if key.starts_with("x-")
            || SUPPORTED_VALIDATION_KEYWORDS.contains(&key.as_str())
            || ANNOTATION_ONLY_KEYWORDS.contains(&key.as_str())
        {
            continue;
        }
        return Err(invalid(format!(
            "unsupported JSON Schema validation keyword '{key}'"
        )));
    }

    if let Some(defs_val) = obj.get("$defs") {
        let Some(defs_map) = defs_val.as_object() else {
            return Err(invalid("'$defs' must be an object".to_owned()));
        };
        for def_schema in defs_map.values() {
            validate_schema_structure(
                route_id,
                target,
                def_schema,
                roots,
                seen_refs,
                depth + 1,
                deadline,
                timeout,
            )?;
        }
    }

    if let Some(ref_val) = obj.get("$ref") {
        let Some(ref_str) = ref_val.as_str() else {
            return Err(invalid("'$ref' must be a string".to_owned()));
        };
        let resolved = resolve_local_ref(route_id, target, ref_str, roots)?;
        if seen_refs.insert(ref_str.to_owned()) {
            validate_schema_structure(
                route_id,
                target,
                resolved,
                roots,
                seen_refs,
                depth + 1,
                deadline,
                timeout,
            )?;
        }
    }

    if let Some(ty_val) = obj.get("type") {
        match ty_val {
            Value::String(s) if is_valid_json_schema_type(s) => {}
            Value::Array(arr)
                if !arr.is_empty()
                    && arr
                        .iter()
                        .all(|v| v.as_str().is_some_and(is_valid_json_schema_type)) => {}
            _ => return Err(invalid(format!("invalid JSON Schema 'type': {ty_val}"))),
        }
    }

    if let Some(enum_val) = obj.get("enum") {
        if enum_val.as_array().is_none_or(Vec::is_empty) {
            return Err(invalid("'enum' must be a non-empty array".to_owned()));
        }
    }

    if let Some(req_val) = obj.get("required") {
        let Some(arr) = req_val.as_array() else {
            return Err(invalid(
                "'required' must be an array of unique strings".to_owned(),
            ));
        };
        let mut seen = BTreeSet::new();
        for item in arr {
            let Some(s) = item.as_str() else {
                return Err(invalid("'required' entries must all be strings".to_owned()));
            };
            if !seen.insert(s) {
                return Err(invalid(format!("duplicate entry '{s}' in 'required'")));
            }
        }
    }

    if let Some(u) = obj.get("uniqueItems") {
        if !u.is_boolean() {
            return Err(invalid("'uniqueItems' must be a boolean".to_owned()));
        }
    }

    validate_u64_bound_pair(obj, "minLength", "maxLength", &invalid)?;
    validate_u64_bound_pair(obj, "minItems", "maxItems", &invalid)?;
    validate_u64_bound_pair(obj, "minProperties", "maxProperties", &invalid)?;
    validate_numeric_bounds_structure(obj, &invalid)?;

    if let Some(props_val) = obj.get("properties") {
        let Some(props) = props_val.as_object() else {
            return Err(invalid("'properties' must be an object".to_owned()));
        };
        for sub in props.values() {
            validate_schema_structure(
                route_id,
                target,
                sub,
                roots,
                seen_refs,
                depth + 1,
                deadline,
                timeout,
            )?;
        }
    }
    if let Some(add) = obj.get("additionalProperties") {
        validate_schema_structure(
            route_id,
            target,
            add,
            roots,
            seen_refs,
            depth + 1,
            deadline,
            timeout,
        )?;
    }
    if let Some(items) = obj.get("items") {
        validate_schema_structure(
            route_id,
            target,
            items,
            roots,
            seen_refs,
            depth + 1,
            deadline,
            timeout,
        )?;
    }
    for kw in ["anyOf", "oneOf", "allOf"] {
        if let Some(branches_val) = obj.get(kw) {
            let Some(branches) = branches_val.as_array() else {
                return Err(invalid(format!("'{kw}' must be a non-empty array")));
            };
            if branches.is_empty() {
                return Err(invalid(format!("'{kw}' must be a non-empty array")));
            }
            for b in branches {
                validate_schema_structure(
                    route_id,
                    target,
                    b,
                    roots,
                    seen_refs,
                    depth + 1,
                    deadline,
                    timeout,
                )?;
            }
        }
    }

    Ok(())
}

fn validate_u64_bound_pair(
    obj: &Map<String, Value>,
    min_kw: &str,
    max_kw: &str,
    invalid: &impl Fn(String) -> SchemaExampleError,
) -> Result<(), SchemaExampleError> {
    let min = match obj.get(min_kw) {
        None => None,
        Some(v) => Some(
            v.as_u64()
                .ok_or_else(|| invalid(format!("'{min_kw}' must be a non-negative integer")))?,
        ),
    };
    let max = match obj.get(max_kw) {
        None => None,
        Some(v) => Some(
            v.as_u64()
                .ok_or_else(|| invalid(format!("'{max_kw}' must be a non-negative integer")))?,
        ),
    };
    if let (Some(lo), Some(hi)) = (min, max) {
        if lo > hi {
            return Err(invalid(format!("{min_kw} ({lo}) exceeds {max_kw} ({hi})")));
        }
    }
    Ok(())
}

fn validate_numeric_bounds_structure(
    obj: &Map<String, Value>,
    invalid: &impl Fn(String) -> SchemaExampleError,
) -> Result<(), SchemaExampleError> {
    let get_num = |kw: &str| -> Result<Option<&Number>, SchemaExampleError> {
        match obj.get(kw) {
            None => Ok(None),
            Some(Value::Number(n)) => Ok(Some(n)),
            Some(_) => Err(invalid(format!("'{kw}' must be a JSON number"))),
        }
    };
    let min = get_num("minimum")?;
    let max = get_num("maximum")?;
    let ex_min = get_num("exclusiveMinimum")?;
    let ex_max = get_num("exclusiveMaximum")?;

    if let (Some(lo), Some(hi)) = (min, max) {
        if compare_json_numbers(lo, hi) == Some(Ordering::Greater) {
            return Err(invalid(format!("minimum ({lo}) exceeds maximum ({hi})")));
        }
    }
    if let (Some(lo), Some(hi)) = (ex_min, ex_max) {
        if matches!(
            compare_json_numbers(lo, hi),
            Some(Ordering::Greater | Ordering::Equal)
        ) {
            return Err(invalid(format!(
                "exclusiveMinimum ({lo}) must be strictly less than exclusiveMaximum ({hi})"
            )));
        }
    }
    if let (Some(lo), Some(hi)) = (min, ex_max) {
        if matches!(
            compare_json_numbers(lo, hi),
            Some(Ordering::Greater | Ordering::Equal)
        ) {
            return Err(invalid(format!(
                "minimum ({lo}) must be strictly less than exclusiveMaximum ({hi})"
            )));
        }
    }
    if let (Some(lo), Some(hi)) = (ex_min, max) {
        if matches!(
            compare_json_numbers(lo, hi),
            Some(Ordering::Greater | Ordering::Equal)
        ) {
            return Err(invalid(format!(
                "exclusiveMinimum ({lo}) must be strictly less than maximum ({hi})"
            )));
        }
    }
    Ok(())
}
