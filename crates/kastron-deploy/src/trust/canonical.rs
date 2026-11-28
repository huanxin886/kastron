//! 确定性规范 JSON 序列化、领域分离与密码学摘要辅助工具。
//!
//! 之所以手写递归键排序、重复键拒绝与非有限浮点拦截，而不直接调用 `serde_json::to_vec` / `to_value`：
//! 1. 同一 Cargo workspace 中任意其他 crate 一旦开启 `serde_json/preserve_order`，
//!    `serde_json::Map` 会切换为 `IndexMap` 导致键顺序失去字典序；
//! 2. `serde_json` 默认把 `NaN`/`Infinity` 静默序列化成 `null` 而非报错；
//! 3. `Map::insert` 默认静默覆盖自定义 `Serialize` 产生的重复键，必须显式 fail-closed 拒绝。

use std::fmt;

use serde::Serialize;
use serde::ser::{
    self, SerializeMap, SerializeSeq, SerializeStruct, SerializeStructVariant, SerializeTuple,
    SerializeTupleStruct, SerializeTupleVariant,
};
use serde_json::{Map, Number, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::error::{DeployError, DeployResult};

/// 制品清单签名领域分离前缀（末尾 NUL 字节阻断前缀拼接碰撞）。
pub const DOMAIN_ARTIFACT_MANIFEST_V1: &[u8] = b"KASTRON-DEPLOY-ARTIFACT-MANIFEST-V1\0";

/// 部署授权签名领域分离前缀。
pub const DOMAIN_DEPLOYMENT_AUTHORIZATION_V1: &[u8] = b"KASTRON-DEPLOY-AUTHORIZATION-V1\0";

/// 部署授权摘要领域分离前缀，用于幂等重试与同序号异授权（equivocation）判定。
pub const DOMAIN_AUTHORIZATION_DIGEST_V1: &[u8] = b"KASTRON-DEPLOY-AUTH-DIGEST-V1\0";

/// 将任意可序列化对象编码为确定性规范 JSON 字节流。
///
/// 规则：
/// - 所有 JSON 对象键递归按 UTF-8 字典序升序排列；
/// - 零多余空白字符；
/// - 递归拒绝任何重复对象键以及 `NaN` / `Infinity` / `-Infinity` 浮点数值。
pub fn canonical_json_bytes<T: Serialize>(value: &T) -> DeployResult<Vec<u8>> {
    let json_value = value
        .serialize(StrictValueSerializer)
        .map_err(|err| DeployError::CanonicalSerialization(err.0))?;
    let mut out = Vec::with_capacity(256);
    write_canonical_value(&json_value, &mut out)?;
    Ok(out)
}

/// 拼接领域分离前缀与确定性规范 JSON 字节流，作为签名/验签或摘要输入。
pub fn domain_separated_payload<T: Serialize>(domain: &[u8], value: &T) -> DeployResult<Vec<u8>> {
    let canonical = canonical_json_bytes(value)?;
    let mut payload = Vec::with_capacity(domain.len() + canonical.len());
    payload.extend_from_slice(domain);
    payload.extend_from_slice(&canonical);
    Ok(payload)
}

fn write_canonical_value(value: &Value, out: &mut Vec<u8>) -> DeployResult<()> {
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(num) => {
            serde_json::to_writer(&mut *out, num)
                .map_err(|err| DeployError::CanonicalSerialization(err.to_string()))?;
        }
        Value::String(s) => {
            serde_json::to_writer(&mut *out, s)
                .map_err(|err| DeployError::CanonicalSerialization(err.to_string()))?;
        }
        Value::Array(items) => {
            out.push(b'[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_canonical_value(item, out)?;
            }
            out.push(b']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&str, &Value)> =
                map.iter().map(|(k, v)| (k.as_str(), v)).collect();
            entries.sort_unstable_by_key(|(a, _)| *a);
            out.push(b'{');
            for (idx, (k, v)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                serde_json::to_writer(&mut *out, k)
                    .map_err(|err| DeployError::CanonicalSerialization(err.to_string()))?;
                out.push(b':');
                write_canonical_value(v, out)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

#[derive(Debug)]
struct StrictSerError(String);

impl fmt::Display for StrictSerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for StrictSerError {}

impl ser::Error for StrictSerError {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        Self(msg.to_string())
    }
}

fn insert_unique_key(
    map: &mut Map<String, Value>,
    key: String,
    value: Value,
) -> Result<(), StrictSerError> {
    if map.contains_key(&key) {
        return Err(StrictSerError(format!(
            "duplicate json object key `{key}` is forbidden"
        )));
    }
    map.insert(key, value);
    Ok(())
}

/// 将任意 `Serialize` 转为 `serde_json::Value`，显式拒绝重复键与非有限浮点数。
struct StrictValueSerializer;

impl ser::Serializer for StrictValueSerializer {
    type Ok = Value;
    type Error = StrictSerError;
    type SerializeSeq = StrictSeq;
    type SerializeTuple = StrictSeq;
    type SerializeTupleStruct = StrictSeq;
    type SerializeTupleVariant = StrictTupleVariant;
    type SerializeMap = StrictMap;
    type SerializeStruct = StrictStruct;
    type SerializeStructVariant = StrictStructVariant;

    fn serialize_bool(self, v: bool) -> Result<Value, Self::Error> {
        Ok(Value::Bool(v))
    }
    fn serialize_i8(self, v: i8) -> Result<Value, Self::Error> {
        Ok(Value::Number(v.into()))
    }
    fn serialize_i16(self, v: i16) -> Result<Value, Self::Error> {
        Ok(Value::Number(v.into()))
    }
    fn serialize_i32(self, v: i32) -> Result<Value, Self::Error> {
        Ok(Value::Number(v.into()))
    }
    fn serialize_i64(self, v: i64) -> Result<Value, Self::Error> {
        Ok(Value::Number(v.into()))
    }
    fn serialize_u8(self, v: u8) -> Result<Value, Self::Error> {
        Ok(Value::Number(v.into()))
    }
    fn serialize_u16(self, v: u16) -> Result<Value, Self::Error> {
        Ok(Value::Number(v.into()))
    }
    fn serialize_u32(self, v: u32) -> Result<Value, Self::Error> {
        Ok(Value::Number(v.into()))
    }
    fn serialize_u64(self, v: u64) -> Result<Value, Self::Error> {
        Ok(Value::Number(v.into()))
    }
    fn serialize_f32(self, v: f32) -> Result<Value, Self::Error> {
        self.serialize_f64(f64::from(v))
    }
    fn serialize_f64(self, v: f64) -> Result<Value, Self::Error> {
        if !v.is_finite() {
            return Err(StrictSerError(
                "non-finite floating-point number (NaN/Inf) is forbidden".to_string(),
            ));
        }
        Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| StrictSerError("non-finite floating-point number".to_string()))
    }
    fn serialize_char(self, v: char) -> Result<Value, Self::Error> {
        Ok(Value::String(v.to_string()))
    }
    fn serialize_str(self, v: &str) -> Result<Value, Self::Error> {
        Ok(Value::String(v.to_string()))
    }
    fn serialize_bytes(self, v: &[u8]) -> Result<Value, Self::Error> {
        Ok(Value::Array(
            v.iter().map(|&b| Value::Number(b.into())).collect(),
        ))
    }
    fn serialize_none(self) -> Result<Value, Self::Error> {
        Ok(Value::Null)
    }
    fn serialize_some<T: ?Sized + Serialize>(self, v: &T) -> Result<Value, Self::Error> {
        v.serialize(self)
    }
    fn serialize_unit(self) -> Result<Value, Self::Error> {
        Ok(Value::Null)
    }
    fn serialize_unit_struct(self, _: &'static str) -> Result<Value, Self::Error> {
        Ok(Value::Null)
    }
    fn serialize_unit_variant(
        self,
        _: &'static str,
        _: u32,
        variant: &'static str,
    ) -> Result<Value, Self::Error> {
        Ok(Value::String(variant.to_string()))
    }
    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _: &'static str,
        v: &T,
    ) -> Result<Value, Self::Error> {
        v.serialize(self)
    }
    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _: &'static str,
        _: u32,
        variant: &'static str,
        v: &T,
    ) -> Result<Value, Self::Error> {
        let mut map = Map::new();
        map.insert(variant.to_string(), v.serialize(self)?);
        Ok(Value::Object(map))
    }
    fn serialize_seq(self, len: Option<usize>) -> Result<StrictSeq, Self::Error> {
        Ok(StrictSeq(Vec::with_capacity(len.unwrap_or(0))))
    }
    fn serialize_tuple(self, len: usize) -> Result<StrictSeq, Self::Error> {
        Ok(StrictSeq(Vec::with_capacity(len)))
    }
    fn serialize_tuple_struct(self, _: &'static str, len: usize) -> Result<StrictSeq, Self::Error> {
        Ok(StrictSeq(Vec::with_capacity(len)))
    }
    fn serialize_tuple_variant(
        self,
        _: &'static str,
        _: u32,
        variant: &'static str,
        len: usize,
    ) -> Result<StrictTupleVariant, Self::Error> {
        Ok(StrictTupleVariant {
            name: variant.to_string(),
            vec: Vec::with_capacity(len),
        })
    }
    fn serialize_map(self, _: Option<usize>) -> Result<StrictMap, Self::Error> {
        Ok(StrictMap {
            map: Map::new(),
            next_key: None,
        })
    }
    fn serialize_struct(self, _: &'static str, _: usize) -> Result<StrictStruct, Self::Error> {
        Ok(StrictStruct(Map::new()))
    }
    fn serialize_struct_variant(
        self,
        _: &'static str,
        _: u32,
        variant: &'static str,
        _: usize,
    ) -> Result<StrictStructVariant, Self::Error> {
        Ok(StrictStructVariant {
            name: variant.to_string(),
            map: Map::new(),
        })
    }
}

struct StrictSeq(Vec<Value>);
impl SerializeSeq for StrictSeq {
    type Ok = Value;
    type Error = StrictSerError;
    fn serialize_element<T: ?Sized + Serialize>(&mut self, v: &T) -> Result<(), Self::Error> {
        self.0.push(v.serialize(StrictValueSerializer)?);
        Ok(())
    }
    fn end(self) -> Result<Value, Self::Error> {
        Ok(Value::Array(self.0))
    }
}
impl SerializeTuple for StrictSeq {
    type Ok = Value;
    type Error = StrictSerError;
    fn serialize_element<T: ?Sized + Serialize>(&mut self, v: &T) -> Result<(), Self::Error> {
        SerializeSeq::serialize_element(self, v)
    }
    fn end(self) -> Result<Value, Self::Error> {
        Ok(Value::Array(self.0))
    }
}
impl SerializeTupleStruct for StrictSeq {
    type Ok = Value;
    type Error = StrictSerError;
    fn serialize_field<T: ?Sized + Serialize>(&mut self, v: &T) -> Result<(), Self::Error> {
        SerializeSeq::serialize_element(self, v)
    }
    fn end(self) -> Result<Value, Self::Error> {
        Ok(Value::Array(self.0))
    }
}

struct StrictTupleVariant {
    name: String,
    vec: Vec<Value>,
}
impl SerializeTupleVariant for StrictTupleVariant {
    type Ok = Value;
    type Error = StrictSerError;
    fn serialize_field<T: ?Sized + Serialize>(&mut self, v: &T) -> Result<(), Self::Error> {
        self.vec.push(v.serialize(StrictValueSerializer)?);
        Ok(())
    }
    fn end(self) -> Result<Value, Self::Error> {
        let mut map = Map::new();
        map.insert(self.name, Value::Array(self.vec));
        Ok(Value::Object(map))
    }
}

struct StrictMap {
    map: Map<String, Value>,
    next_key: Option<String>,
}
impl SerializeMap for StrictMap {
    type Ok = Value;
    type Error = StrictSerError;
    fn serialize_key<T: ?Sized + Serialize>(&mut self, key: &T) -> Result<(), Self::Error> {
        match key.serialize(StrictValueSerializer)? {
            Value::String(s) => {
                self.next_key = Some(s);
                Ok(())
            }
            _ => Err(StrictSerError(
                "json object key must be a string".to_string(),
            )),
        }
    }
    fn serialize_value<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
        let key = self.next_key.take().ok_or_else(|| {
            StrictSerError("serialize_value called before serialize_key".to_string())
        })?;
        let serialized = value.serialize(StrictValueSerializer)?;
        insert_unique_key(&mut self.map, key, serialized)
    }
    fn end(self) -> Result<Value, Self::Error> {
        Ok(Value::Object(self.map))
    }
}

struct StrictStruct(Map<String, Value>);
impl SerializeStruct for StrictStruct {
    type Ok = Value;
    type Error = StrictSerError;
    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), Self::Error> {
        let serialized = value.serialize(StrictValueSerializer)?;
        insert_unique_key(&mut self.0, key.to_string(), serialized)
    }
    fn end(self) -> Result<Value, Self::Error> {
        Ok(Value::Object(self.0))
    }
}

struct StrictStructVariant {
    name: String,
    map: Map<String, Value>,
}
impl SerializeStructVariant for StrictStructVariant {
    type Ok = Value;
    type Error = StrictSerError;
    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), Self::Error> {
        let serialized = value.serialize(StrictValueSerializer)?;
        insert_unique_key(&mut self.map, key.to_string(), serialized)
    }
    fn end(self) -> Result<Value, Self::Error> {
        let mut outer = Map::new();
        outer.insert(self.name, Value::Object(self.map));
        Ok(Value::Object(outer))
    }
}

/// 计算字节切片的 SHA-256 摘要。
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// 将字节编码为小写十六进制字符串。
pub fn hex_encode_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// 严格解码定长小写十六进制字符串（拒绝大写、空白与长度不符）。
pub fn hex_decode_lower_fixed<const N: usize>(hex: &str) -> Result<[u8; N], String> {
    if hex.len() != N * 2 {
        return Err(format!(
            "expected {} lowercase hex chars, got {}",
            N * 2,
            hex.len()
        ));
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; N];
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = decode_lower_nibble(bytes[idx * 2])
            .ok_or_else(|| format!("invalid lowercase hex char at offset {}", idx * 2))?;
        let lo = decode_lower_nibble(bytes[idx * 2 + 1])
            .ok_or_else(|| format!("invalid lowercase hex char at offset {}", idx * 2 + 1))?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn decode_lower_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

/// 恒定时间比对两个 32 字节摘要。
pub fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    bool::from(a.ct_eq(b))
}

/// 解析 64 字符小写十六进制摘要并与目标 32 字节摘要执行恒定时间比对。
pub fn constant_time_eq_hex32(expected_hex: &str, actual: &[u8; 32]) -> Result<bool, String> {
    let expected = hex_decode_lower_fixed::<32>(expected_hex)?;
    Ok(constant_time_eq_32(&expected, actual))
}

/// 恒定时间比对两个 64 字符小写十六进制摘要。
pub fn constant_time_eq_hex32_pair(lhs_hex: &str, rhs_hex: &str) -> Result<bool, String> {
    let lhs = hex_decode_lower_fixed::<32>(lhs_hex)?;
    let rhs = hex_decode_lower_fixed::<32>(rhs_hex)?;
    Ok(constant_time_eq_32(&lhs, &rhs))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn canonical_json_sorts_nested_keys_and_handles_integer_boundaries() {
        let a = json!({
            "z": u64::MAX,
            "a": { "d": true, "b": [i64::MIN, 0, i64::MAX], "c": null },
            "m": "hello"
        });
        let b = json!({
            "m": "hello",
            "a": { "c": null, "d": true, "b": [i64::MIN, 0, i64::MAX] },
            "z": u64::MAX
        });
        let bytes_a = canonical_json_bytes(&a).expect("canonical a");
        let bytes_b = canonical_json_bytes(&b).expect("canonical b");
        assert_eq!(bytes_a, bytes_b);
        assert_eq!(
            String::from_utf8(bytes_a).expect("utf8"),
            format!(
                r#"{{"a":{{"b":[{},0,{}],"c":null,"d":true}},"m":"hello","z":{}}}"#,
                i64::MIN,
                i64::MAX,
                u64::MAX
            )
        );
    }

    #[test]
    fn canonical_json_rejects_duplicate_keys_and_non_finite_floats() {
        struct DupMap;
        impl Serialize for DupMap {
            fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                let mut m = s.serialize_map(Some(2))?;
                m.serialize_entry("k", &1u64)?;
                m.serialize_entry("k", &2u64)?;
                m.end()
            }
        }
        assert!(matches!(
            canonical_json_bytes(&DupMap),
            Err(DeployError::CanonicalSerialization(_))
        ));

        #[derive(Serialize)]
        struct Nested {
            score: f64,
        }
        assert!(matches!(
            canonical_json_bytes(&f64::NAN),
            Err(DeployError::CanonicalSerialization(_))
        ));
        assert!(matches!(
            canonical_json_bytes(&f64::INFINITY),
            Err(DeployError::CanonicalSerialization(_))
        ));
        assert!(matches!(
            canonical_json_bytes(&Nested {
                score: f64::NEG_INFINITY
            }),
            Err(DeployError::CanonicalSerialization(_))
        ));
    }

    #[test]
    fn hex_decode_rejects_uppercase_and_wrong_length() {
        let digest = sha256_bytes(b"kastron");
        let lower = hex_encode_lower(&digest);
        assert_eq!(hex_decode_lower_fixed::<32>(&lower).unwrap(), digest);
        assert!(hex_decode_lower_fixed::<32>(&lower.to_ascii_uppercase()).is_err());
        assert!(hex_decode_lower_fixed::<32>("abcd").is_err());
    }

    #[test]
    fn domain_separation_produces_distinct_payloads() {
        let v = json!({"k": "v"});
        let p1 = domain_separated_payload(DOMAIN_ARTIFACT_MANIFEST_V1, &v).unwrap();
        let p2 = domain_separated_payload(DOMAIN_DEPLOYMENT_AUTHORIZATION_V1, &v).unwrap();
        assert_ne!(p1, p2);
        assert!(p1.starts_with(DOMAIN_ARTIFACT_MANIFEST_V1));
        assert!(p2.starts_with(DOMAIN_DEPLOYMENT_AUTHORIZATION_V1));
    }
}
