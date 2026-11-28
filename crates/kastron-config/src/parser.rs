use std::fmt;

use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};

use crate::error::{ConfigError, ConfigResult, is_sensitive_key};

const DUP_JSON_KEY_PREFIX: &str = "__KASTRON_DUP_JSON_KEY__:";

pub(crate) fn parse_toml_to_json(input: &str) -> ConfigResult<Map<String, Value>> {
    let toml_val: toml::Value = toml::from_str(input).map_err(|err| {
        let (line, column) = err
            .span()
            .map(|span| offset_to_line_col(input, span.start))
            .unwrap_or((None, None));
        let raw_msg = err.message();
        if raw_msg.contains("duplicate key") {
            return ConfigError::ParseToml {
                line,
                column,
                reason: "duplicate TOML key".to_string(),
            };
        }
        ConfigError::ParseToml {
            line,
            column,
            reason: redact_quoted_literals(raw_msg),
        }
    })?;
    let json_val = toml_value_to_json(toml_val)?;
    match json_val {
        Value::Object(map) => Ok(map),
        _ => Err(ConfigError::ParseToml {
            line: Some(1),
            column: Some(1),
            reason: "root TOML document must be a table".to_string(),
        }),
    }
}

fn offset_to_line_col(input: &str, byte_offset: usize) -> (Option<usize>, Option<usize>) {
    let clamped = byte_offset.min(input.len());
    let mut line = 1usize;
    let mut col = 1usize;
    for (idx, ch) in input.char_indices() {
        if idx >= clamped {
            break;
        }
        if ch == '\n' {
            line += 1;
            col = 1;
        } else {
            col += 1;
        }
    }
    (Some(line), Some(col))
}

fn toml_value_to_json(value: toml::Value) -> ConfigResult<Value> {
    match value {
        toml::Value::String(s) => Ok(Value::String(s)),
        toml::Value::Integer(i) => {
            if i >= 0 {
                Ok(Value::Number(Number::from(i as u64)))
            } else {
                Ok(Value::Number(Number::from(i)))
            }
        }
        toml::Value::Float(f) => {
            Number::from_f64(f)
                .map(Value::Number)
                .ok_or_else(|| ConfigError::ParseToml {
                    line: None,
                    column: None,
                    reason: "non-finite floating point value is not allowed".to_string(),
                })
        }
        toml::Value::Boolean(b) => Ok(Value::Bool(b)),
        toml::Value::Datetime(dt) => Ok(Value::String(dt.to_string())),
        toml::Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(toml_value_to_json(item)?);
            }
            Ok(Value::Array(out))
        }
        toml::Value::Table(table) => {
            let mut map = Map::with_capacity(table.len());
            for (k, v) in table {
                map.insert(k, toml_value_to_json(v)?);
            }
            Ok(Value::Object(map))
        }
    }
}

/// 严禁重复对象键的 JSON 解析包装器，防止后出现的同名对象静默掩盖前对象中的未知字段。
struct StrictJsonValue(Value);

impl<'de> Deserialize<'de> for StrictJsonValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct StrictVisitor;

        impl<'de> Visitor<'de> for StrictVisitor {
            type Value = StrictJsonValue;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("any valid JSON value without duplicate object keys")
            }

            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(Value::Bool(v)))
            }

            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(Value::Number(Number::from(v))))
            }

            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(Value::Number(Number::from(v))))
            }

            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
                let n = Number::from_f64(v)
                    .ok_or_else(|| E::custom("non-finite floating point number"))?;
                Ok(StrictJsonValue(Value::Number(n)))
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(Value::String(v.to_string())))
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(Value::String(v)))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(Value::Null))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(Value::Null))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut vec = Vec::new();
                while let Some(elem) = seq.next_element::<StrictJsonValue>()? {
                    vec.push(elem.0);
                }
                Ok(StrictJsonValue(Value::Array(vec)))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Self::Value, A::Error> {
                let mut map = Map::new();
                while let Some(key) = access.next_key::<String>()? {
                    if map.contains_key(&key) {
                        let safe_key = if is_sensitive_key(&key) {
                            "<redacted>".to_string()
                        } else {
                            key
                        };
                        return Err(de::Error::custom(format!(
                            "{DUP_JSON_KEY_PREFIX}{safe_key}"
                        )));
                    }
                    let val = access.next_value::<StrictJsonValue>()?;
                    map.insert(key, val.0);
                }
                Ok(StrictJsonValue(Value::Object(map)))
            }
        }

        deserializer.deserialize_any(StrictVisitor)
    }
}

pub(crate) fn parse_json_value_strict(input: &str) -> ConfigResult<Value> {
    let parsed: StrictJsonValue = serde_json::from_str(input).map_err(|err| {
        let msg = err.to_string();
        if let Some(rest) = msg.strip_prefix(DUP_JSON_KEY_PREFIX) {
            let key = rest.split(" at line ").next().unwrap_or(rest).to_string();
            return ConfigError::duplicate_key("json", key);
        }
        let reason = match err.classify() {
            serde_json::error::Category::Io => "I/O error while reading JSON",
            serde_json::error::Category::Syntax => "JSON syntax error",
            serde_json::error::Category::Data => "invalid JSON data",
            serde_json::error::Category::Eof => "unexpected end of JSON input",
        };
        ConfigError::ParseJson {
            line: Some(err.line()),
            column: Some(err.column()),
            reason: reason.to_string(),
        }
    })?;
    Ok(parsed.0)
}

pub(crate) fn parse_json_object_strict(input: &str) -> ConfigResult<Map<String, Value>> {
    match parse_json_value_strict(input)? {
        Value::Object(map) => Ok(map),
        _ => Err(ConfigError::ParseJson {
            line: Some(1),
            column: Some(1),
            reason: "root JSON document must be an object".to_string(),
        }),
    }
}

/// 脱敏最终 Serde 反序列化错误：保留合法字段名，剥离任意用户原始值字面量。
pub(crate) fn sanitize_serde_error(raw: &str) -> String {
    if let Some(rest) = raw.strip_prefix("unknown field `") {
        if let Some((field, _)) = rest.split_once('`') {
            let safe = if is_sensitive_key(field) {
                "<redacted>"
            } else {
                field
            };
            return format!("unknown configuration field `{safe}`");
        }
    }
    if let Some(rest) = raw.strip_prefix("missing field `") {
        if let Some((field, _)) = rest.split_once('`') {
            return format!("missing required configuration field `{field}`");
        }
    }
    if raw.starts_with("unknown variant `") {
        if let Some((_, expected)) = raw.split_once(", expected ") {
            return format!("invalid enum variant (expected {expected})");
        }
        return "invalid enum variant".to_string();
    }
    if raw.starts_with("invalid type:") {
        return "configuration field has invalid type".to_string();
    }
    if raw.starts_with("invalid value:") {
        if let Some((_, expected)) = raw.split_once(", expected ") {
            return format!("invalid configuration value (expected {expected})");
        }
        return "invalid configuration value".to_string();
    }
    redact_quoted_literals(raw)
}

/// 将字符串中任意双引号或反引号包裹的片段统一替换为 `<redacted>`，避免诊断文案回显原始值。
pub(crate) fn redact_quoted_literals(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '"' || ch == '`' {
            let delim = ch;
            let mut closed = false;
            while let Some(inner) = chars.next() {
                if inner == '\\' && delim == '"' {
                    let _ = chars.next();
                    continue;
                }
                if inner == delim {
                    closed = true;
                    break;
                }
            }
            out.push_str("<redacted>");
            if !closed {
                break;
            }
        } else {
            out.push(ch);
        }
    }
    out
}
