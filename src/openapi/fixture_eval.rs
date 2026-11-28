use std::cmp::Ordering;
use std::time::{Duration, Instant};

use serde_json::{Map, Number, Value};

use super::fixture::{
    MAX_SCHEMA_RECURSION_DEPTH, SchemaExampleError, ValidationRoots, check_deadline,
};
use super::fixture_schema::resolve_local_ref;
#[allow(clippy::too_many_arguments)]
pub(super) fn validate_value_against_schema(
    route_id: &str,
    target: &str,
    path: &str,
    value: &Value,
    schema: &Value,
    roots: &ValidationRoots<'_>,
    active_refs: &mut Vec<String>,
    depth: usize,
    deadline: Option<Instant>,
    timeout: Duration,
) -> Result<(), SchemaExampleError> {
    check_deadline(deadline, timeout)?;
    if depth > MAX_SCHEMA_RECURSION_DEPTH {
        return Err(SchemaExampleError::ExampleMismatch {
            route_id: route_id.to_owned(),
            target: target.to_owned(),
            path: path.to_owned(),
            reason: "example nesting exceeds maximum recursion depth".to_owned(),
        });
    }

    if let Value::Bool(allowed) = schema {
        if *allowed {
            return Ok(());
        }
        return Err(SchemaExampleError::ExampleMismatch {
            route_id: route_id.to_owned(),
            target: target.to_owned(),
            path: path.to_owned(),
            reason: "value disallowed by boolean `false` schema".to_owned(),
        });
    }

    let Some(obj) = schema.as_object() else {
        return Err(SchemaExampleError::InvalidSchema {
            route_id: route_id.to_owned(),
            target: target.to_owned(),
            reason: "JSON Schema must be an object or boolean".to_owned(),
        });
    };

    if let Some(ref_str) = obj.get("$ref").and_then(Value::as_str) {
        let cycle_key = format!("{path}::{ref_str}");
        if active_refs.iter().any(|k| k == &cycle_key) {
            return Err(SchemaExampleError::InvalidSchema {
                route_id: route_id.to_owned(),
                target: target.to_owned(),
                reason: format!("unproductive cyclic $ref '{ref_str}' at '{path}'"),
            });
        }
        let target_schema = resolve_local_ref(route_id, target, ref_str, roots)?;
        active_refs.push(cycle_key);
        let res = validate_value_against_schema(
            route_id,
            target,
            path,
            value,
            target_schema,
            roots,
            active_refs,
            depth + 1,
            deadline,
            timeout,
        );
        active_refs.pop();
        res?;
    }

    if let Some(const_val) = obj.get("const") {
        if !json_values_schema_equal(value, const_val) {
            return Err(SchemaExampleError::ExampleMismatch {
                route_id: route_id.to_owned(),
                target: target.to_owned(),
                path: path.to_owned(),
                reason: format!("expected const {const_val}, got {value}"),
            });
        }
    }

    if let Some(Value::Array(variants)) = obj.get("enum") {
        if !variants.iter().any(|v| json_values_schema_equal(v, value)) {
            return Err(SchemaExampleError::ExampleMismatch {
                route_id: route_id.to_owned(),
                target: target.to_owned(),
                path: path.to_owned(),
                reason: "value is not one of allowed enum variants".to_owned(),
            });
        }
    }

    if let Some(Value::Array(branches)) = obj.get("anyOf") {
        let mut matched = false;
        for b in branches {
            match validate_value_against_schema(
                route_id,
                target,
                path,
                value,
                b,
                roots,
                active_refs,
                depth + 1,
                deadline,
                timeout,
            ) {
                Ok(()) => {
                    matched = true;
                    break;
                }
                Err(err @ SchemaExampleError::Timeout { .. })
                | Err(err @ SchemaExampleError::InvalidSchema { .. })
                | Err(err @ SchemaExampleError::InvalidOpenApi { .. }) => return Err(err),
                Err(SchemaExampleError::ExampleMismatch { .. }) => {}
            }
        }
        if !matched {
            return Err(SchemaExampleError::ExampleMismatch {
                route_id: route_id.to_owned(),
                target: target.to_owned(),
                path: path.to_owned(),
                reason: "value did not match any branch in anyOf".to_owned(),
            });
        }
    }

    if let Some(Value::Array(branches)) = obj.get("oneOf") {
        let mut matches = 0usize;
        for b in branches {
            match validate_value_against_schema(
                route_id,
                target,
                path,
                value,
                b,
                roots,
                active_refs,
                depth + 1,
                deadline,
                timeout,
            ) {
                Ok(()) => matches += 1,
                Err(err @ SchemaExampleError::Timeout { .. })
                | Err(err @ SchemaExampleError::InvalidSchema { .. })
                | Err(err @ SchemaExampleError::InvalidOpenApi { .. }) => return Err(err),
                Err(SchemaExampleError::ExampleMismatch { .. }) => {}
            }
        }
        if matches != 1 {
            return Err(SchemaExampleError::ExampleMismatch {
                route_id: route_id.to_owned(),
                target: target.to_owned(),
                path: path.to_owned(),
                reason: format!(
                    "expected value to match exactly 1 branch in oneOf, matched {matches}"
                ),
            });
        }
    }

    if let Some(Value::Array(branches)) = obj.get("allOf") {
        for b in branches {
            validate_value_against_schema(
                route_id,
                target,
                path,
                value,
                b,
                roots,
                active_refs,
                depth + 1,
                deadline,
                timeout,
            )?;
        }
    }

    if let Some(ty_spec) = obj.get("type") {
        let ok = match ty_spec {
            Value::String(t) => matches_json_type(value, t),
            Value::Array(arr) => arr
                .iter()
                .filter_map(Value::as_str)
                .any(|t| matches_json_type(value, t)),
            _ => false,
        };
        if !ok {
            return Err(SchemaExampleError::ExampleMismatch {
                route_id: route_id.to_owned(),
                target: target.to_owned(),
                path: path.to_owned(),
                reason: format!("value {value} does not match expected type {ty_spec}"),
            });
        }
    }

    match value {
        Value::String(s) => validate_string_constraints(route_id, target, path, s, obj)?,
        Value::Number(n) => validate_number_constraints(route_id, target, path, n, obj)?,
        Value::Array(items) => validate_array_constraints(
            route_id,
            target,
            path,
            items,
            obj,
            roots,
            active_refs,
            depth,
            deadline,
            timeout,
        )?,
        Value::Object(fields) => validate_object_constraints(
            route_id,
            target,
            path,
            fields,
            obj,
            roots,
            active_refs,
            depth,
            deadline,
            timeout,
        )?,
        Value::Null | Value::Bool(_) => {}
    }

    Ok(())
}

/// JSON Schema Draft 2020-12 §6.1.1：零小数部分数值（如 `1.0`）在数学上满足 `integer`。
fn matches_json_type(value: &Value, expected: &str) -> bool {
    match expected {
        "null" => value.is_null(),
        "boolean" => value.is_boolean(),
        "string" => value.is_string(),
        "array" => value.is_array(),
        "object" => value.is_object(),
        "number" => value.is_number(),
        "integer" => value.as_number().is_some_and(|n| {
            n.is_i64()
                || n.is_u64()
                || n.as_f64()
                    .is_some_and(|f| f.is_finite() && f.fract() == 0.0)
        }),
        _ => false,
    }
}

fn number_as_exact_i128(n: &Number) -> Option<i128> {
    if let Some(i) = n.as_i64() {
        Some(i128::from(i))
    } else {
        n.as_u64().map(i128::from)
    }
}

fn compare_i128_and_f64(int_val: i128, float_val: f64) -> Option<Ordering> {
    if !float_val.is_finite() {
        return None;
    }
    const MIN_I128_F64: f64 = -170141183460469231731687303715884105728.0; // -2^127
    const MAX_I128_PLUS_1_F64: f64 = 170141183460469231731687303715884105728.0; // 2^127
    if float_val < MIN_I128_F64 {
        return Some(Ordering::Greater);
    }
    if float_val >= MAX_I128_PLUS_1_F64 {
        return Some(Ordering::Less);
    }
    let truncated = float_val.trunc() as i128;
    match int_val.cmp(&truncated) {
        Ordering::Less => Some(Ordering::Less),
        Ordering::Greater => Some(Ordering::Greater),
        Ordering::Equal => {
            let frac = float_val.fract();
            if frac > 0.0 {
                Some(Ordering::Less)
            } else if frac < 0.0 {
                Some(Ordering::Greater)
            } else {
                Some(Ordering::Equal)
            }
        }
    }
}

/// 对 `i64`/`u64`/`f64` JSON 数值执行精确数学比较，避免 `> 2^53` 的相邻整数转 `f64` 折叠丢精度。
pub(super) fn compare_json_numbers(a: &Number, b: &Number) -> Option<Ordering> {
    match (number_as_exact_i128(a), number_as_exact_i128(b)) {
        (Some(ai), Some(bi)) => Some(ai.cmp(&bi)),
        (Some(ai), None) => compare_i128_and_f64(ai, b.as_f64()?),
        (None, Some(bi)) => compare_i128_and_f64(bi, a.as_f64()?).map(Ordering::reverse),
        (None, None) => a.as_f64()?.partial_cmp(&b.as_f64()?),
    }
}

fn json_values_schema_equal(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(na), Value::Number(nb)) => {
            compare_json_numbers(na, nb) == Some(Ordering::Equal)
        }
        (Value::Array(aa), Value::Array(ba)) => {
            aa.len() == ba.len()
                && aa
                    .iter()
                    .zip(ba.iter())
                    .all(|(x, y)| json_values_schema_equal(x, y))
        }
        (Value::Object(oa), Value::Object(ob)) => {
            oa.len() == ob.len()
                && oa
                    .iter()
                    .all(|(k, va)| ob.get(k).is_some_and(|vb| json_values_schema_equal(va, vb)))
        }
        _ => a == b,
    }
}

fn validate_string_constraints(
    route_id: &str,
    target: &str,
    path: &str,
    s: &str,
    obj: &Map<String, Value>,
) -> Result<(), SchemaExampleError> {
    let char_len = s.chars().count() as u64;
    if let Some(min_len) = obj.get("minLength").and_then(Value::as_u64) {
        if char_len < min_len {
            return Err(SchemaExampleError::ExampleMismatch {
                route_id: route_id.to_owned(),
                target: target.to_owned(),
                path: path.to_owned(),
                reason: format!("string length {char_len} is less than minLength {min_len}"),
            });
        }
    }
    if let Some(max_len) = obj.get("maxLength").and_then(Value::as_u64) {
        if char_len > max_len {
            return Err(SchemaExampleError::ExampleMismatch {
                route_id: route_id.to_owned(),
                target: target.to_owned(),
                path: path.to_owned(),
                reason: format!("string length {char_len} exceeds maxLength {max_len}"),
            });
        }
    }
    Ok(())
}

fn validate_number_constraints(
    route_id: &str,
    target: &str,
    path: &str,
    n: &Number,
    obj: &Map<String, Value>,
) -> Result<(), SchemaExampleError> {
    if let Some(Value::Number(min)) = obj.get("minimum") {
        if compare_json_numbers(n, min) != Some(Ordering::Greater)
            && compare_json_numbers(n, min) != Some(Ordering::Equal)
        {
            return Err(SchemaExampleError::ExampleMismatch {
                route_id: route_id.to_owned(),
                target: target.to_owned(),
                path: path.to_owned(),
                reason: format!("number {n} is less than minimum {min}"),
            });
        }
    }
    if let Some(Value::Number(max)) = obj.get("maximum") {
        if compare_json_numbers(n, max) != Some(Ordering::Less)
            && compare_json_numbers(n, max) != Some(Ordering::Equal)
        {
            return Err(SchemaExampleError::ExampleMismatch {
                route_id: route_id.to_owned(),
                target: target.to_owned(),
                path: path.to_owned(),
                reason: format!("number {n} exceeds maximum {max}"),
            });
        }
    }
    if let Some(Value::Number(ex_min)) = obj.get("exclusiveMinimum") {
        if compare_json_numbers(n, ex_min) != Some(Ordering::Greater) {
            return Err(SchemaExampleError::ExampleMismatch {
                route_id: route_id.to_owned(),
                target: target.to_owned(),
                path: path.to_owned(),
                reason: format!(
                    "number {n} is not strictly greater than exclusiveMinimum {ex_min}"
                ),
            });
        }
    }
    if let Some(Value::Number(ex_max)) = obj.get("exclusiveMaximum") {
        if compare_json_numbers(n, ex_max) != Some(Ordering::Less) {
            return Err(SchemaExampleError::ExampleMismatch {
                route_id: route_id.to_owned(),
                target: target.to_owned(),
                path: path.to_owned(),
                reason: format!("number {n} is not strictly less than exclusiveMaximum {ex_max}"),
            });
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn validate_array_constraints(
    route_id: &str,
    target: &str,
    path: &str,
    items: &[Value],
    obj: &Map<String, Value>,
    roots: &ValidationRoots<'_>,
    active_refs: &mut Vec<String>,
    depth: usize,
    deadline: Option<Instant>,
    timeout: Duration,
) -> Result<(), SchemaExampleError> {
    let len = items.len() as u64;
    if let Some(min_items) = obj.get("minItems").and_then(Value::as_u64) {
        if len < min_items {
            return Err(SchemaExampleError::ExampleMismatch {
                route_id: route_id.to_owned(),
                target: target.to_owned(),
                path: path.to_owned(),
                reason: format!("array length {len} is less than minItems {min_items}"),
            });
        }
    }
    if let Some(max_items) = obj.get("maxItems").and_then(Value::as_u64) {
        if len > max_items {
            return Err(SchemaExampleError::ExampleMismatch {
                route_id: route_id.to_owned(),
                target: target.to_owned(),
                path: path.to_owned(),
                reason: format!("array length {len} exceeds maxItems {max_items}"),
            });
        }
    }
    if obj.get("uniqueItems") == Some(&Value::Bool(true)) {
        for (i, a) in items.iter().enumerate() {
            check_deadline(deadline, timeout)?;
            for b in &items[i + 1..] {
                if json_values_schema_equal(a, b) {
                    return Err(SchemaExampleError::ExampleMismatch {
                        route_id: route_id.to_owned(),
                        target: target.to_owned(),
                        path: path.to_owned(),
                        reason: "duplicate item violates uniqueItems".to_owned(),
                    });
                }
            }
        }
    }
    if let Some(item_schema) = obj.get("items") {
        for (idx, item) in items.iter().enumerate() {
            check_deadline(deadline, timeout)?;
            let child_path = format!("{path}[{idx}]");
            validate_value_against_schema(
                route_id,
                target,
                &child_path,
                item,
                item_schema,
                roots,
                active_refs,
                depth + 1,
                deadline,
                timeout,
            )?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn validate_object_constraints(
    route_id: &str,
    target: &str,
    path: &str,
    fields: &Map<String, Value>,
    obj: &Map<String, Value>,
    roots: &ValidationRoots<'_>,
    active_refs: &mut Vec<String>,
    depth: usize,
    deadline: Option<Instant>,
    timeout: Duration,
) -> Result<(), SchemaExampleError> {
    let prop_count = fields.len() as u64;
    if let Some(min_props) = obj.get("minProperties").and_then(Value::as_u64) {
        if prop_count < min_props {
            return Err(SchemaExampleError::ExampleMismatch {
                route_id: route_id.to_owned(),
                target: target.to_owned(),
                path: path.to_owned(),
                reason: format!(
                    "object property count {prop_count} is less than minProperties {min_props}"
                ),
            });
        }
    }
    if let Some(max_props) = obj.get("maxProperties").and_then(Value::as_u64) {
        if prop_count > max_props {
            return Err(SchemaExampleError::ExampleMismatch {
                route_id: route_id.to_owned(),
                target: target.to_owned(),
                path: path.to_owned(),
                reason: format!(
                    "object property count {prop_count} exceeds maxProperties {max_props}"
                ),
            });
        }
    }

    if let Some(Value::Array(req_list)) = obj.get("required") {
        for req_name in req_list.iter().filter_map(Value::as_str) {
            if !fields.contains_key(req_name) {
                return Err(SchemaExampleError::ExampleMismatch {
                    route_id: route_id.to_owned(),
                    target: target.to_owned(),
                    path: path.to_owned(),
                    reason: format!("missing required property '{req_name}'"),
                });
            }
        }
    }

    let props = obj.get("properties").and_then(Value::as_object);
    let additional = obj.get("additionalProperties");
    for (k, v) in fields {
        check_deadline(deadline, timeout)?;
        let child_path = format!("{path}.{k}");
        if let Some(prop_schema) = props.and_then(|p| p.get(k)) {
            validate_value_against_schema(
                route_id,
                target,
                &child_path,
                v,
                prop_schema,
                roots,
                active_refs,
                depth + 1,
                deadline,
                timeout,
            )?;
        } else if let Some(add_schema) = additional {
            validate_value_against_schema(
                route_id,
                target,
                &child_path,
                v,
                add_schema,
                roots,
                active_refs,
                depth + 1,
                deadline,
                timeout,
            )?;
        }
    }

    Ok(())
}
