use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::rc::Rc;
use std::sync::Arc;

use serde_json::{Map, Number, Value, json};

use crate::http::extract::{ApiOk, ValidJson, ValidatedJson};
use crate::schema::validation::{FieldViolation, escape_json_pointer_token};

/// Schema 递归展开默认最大嵌套深度，防止极端深层泛型组合导致栈溢出。
pub const DEFAULT_MAX_SCHEMA_DEPTH: usize = 32;

/// 支持循环引用检测与本地 `$defs` 注册的 JSON Schema Draft 2020-12 构建上下文。
///
/// 供无宏手写实现与 `#[kastron::schema]` 派生宏共享：
/// - 检测到同类型名递归自引用时，立即输出 `{"$ref": "#/$defs/<name>"}` 绝不栈溢出；
/// - 非递归普通类型保持直接内联，确保既有 OpenAPI 输出结构向后兼容；
/// - 超过 `max_depth` 时安全截断并标注 `x-kastron-truncated: true`。
#[derive(Clone, Debug)]
pub struct SchemaContext {
    in_progress: Vec<String>,
    referenced_in_cycle: BTreeSet<String>,
    defs: BTreeMap<String, Value>,
    max_depth: usize,
    depth: usize,
}

/// [`SchemaContext`] 的类型别名，便于以注册表语义对外暴露。
pub type SchemaRegistry = SchemaContext;

impl Default for SchemaContext {
    fn default() -> Self {
        Self::new()
    }
}

impl SchemaContext {
    pub fn new() -> Self {
        Self::with_max_depth(DEFAULT_MAX_SCHEMA_DEPTH)
    }

    pub fn with_max_depth(max_depth: usize) -> Self {
        Self {
            in_progress: Vec::new(),
            referenced_in_cycle: BTreeSet::new(),
            defs: BTreeMap::new(),
            max_depth: max_depth.max(1),
            depth: 0,
        }
    }

    pub fn max_depth(&self) -> usize {
        self.max_depth
    }

    pub fn depth(&self) -> usize {
        self.depth
    }

    pub fn defs(&self) -> &BTreeMap<String, Value> {
        &self.defs
    }

    pub fn into_defs(self) -> BTreeMap<String, Value> {
        self.defs
    }

    /// 生成指向本地 `$defs` 的标准 RFC 6901 `$ref` 对象。
    pub fn ref_to(name: &str) -> Value {
        json!({ "$ref": format!("#/$defs/{}", escape_json_pointer_token(name)) })
    }

    pub fn register_def(&mut self, name: impl Into<String>, schema: Value) {
        self.defs.insert(name.into(), schema);
    }

    /// 进入一层嵌套容器；超过最大深度时返回 `false`。
    pub fn enter_depth(&mut self) -> bool {
        if self.depth >= self.max_depth {
            return false;
        }
        self.depth += 1;
        true
    }

    pub fn leave_depth(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    /// 构建具名复合类型 Schema，并在发生直接或间接循环引用时自动转为本地 `$ref` + `$defs`。
    pub fn build_named<F>(&mut self, name: &str, build: F) -> Value
    where
        F: FnOnce(&mut Self) -> Value,
    {
        if self.in_progress.iter().any(|active| active == name) {
            self.referenced_in_cycle.insert(name.to_owned());
            return Self::ref_to(name);
        }
        if self.defs.contains_key(name) {
            return Self::ref_to(name);
        }
        if !self.enter_depth() {
            return json!({ "x-kastron-truncated": true });
        }

        self.in_progress.push(name.to_owned());
        let built = build(self);
        self.in_progress.pop();
        self.leave_depth();

        if self.referenced_in_cycle.remove(name) {
            self.defs.insert(name.to_owned(), built);
            Self::ref_to(name)
        } else {
            built
        }
    }

    /// 将构建期间收集到的递归 `$defs` 合并注入根 Schema 对象，生成自包含的 Draft 2020-12 文档。
    pub fn finalize(self, mut root: Value) -> Value {
        if self.defs.is_empty() {
            return root;
        }
        if let Value::Object(ref mut obj) = root {
            let defs_entry = obj
                .entry("$defs".to_owned())
                .or_insert_with(|| Value::Object(Map::new()));
            if let Value::Object(defs_map) = defs_entry {
                for (name, schema) in self.defs {
                    defs_map.entry(name).or_insert(schema);
                }
            }
        }
        root
    }
}

/// 将 `i128` 安全转换为精确 JSON `Number`；超出 `i64`/`u64` 表示范围时返回 `None`，绝不触发 `json!` panic。
pub fn i128_to_json_number(value: i128) -> Option<Number> {
    if let Ok(v) = i64::try_from(value) {
        Some(Number::from(v))
    } else if let Ok(v) = u64::try_from(value) {
        Some(Number::from(v))
    } else {
        None
    }
}

/// 将 `u128` 安全转换为精确 JSON `Number`；超出 `u64::MAX` 时返回 `None`，绝不触发 `json!` panic。
pub fn u128_to_json_number(value: u128) -> Option<Number> {
    u64::try_from(value).ok().map(Number::from)
}

/// 安全地将 `i128` 数值边界写入 JSON Schema 关键词；超范围时返回明确错误而非 panic 或丢精度。
pub fn try_insert_i128_bound(
    schema: &mut Map<String, Value>,
    keyword: &str,
    value: i128,
) -> Result<(), String> {
    match i128_to_json_number(value) {
        Some(num) => {
            schema.insert(keyword.to_owned(), Value::Number(num));
            Ok(())
        }
        None => Err(format!(
            "integer bound {keyword}={value} exceeds exact JSON i64/u64 number range"
        )),
    }
}

/// 安全地将 `u128` 数值边界写入 JSON Schema 关键词；超范围时返回明确错误而非 panic 或丢精度。
pub fn try_insert_u128_bound(
    schema: &mut Map<String, Value>,
    keyword: &str,
    value: u128,
) -> Result<(), String> {
    match u128_to_json_number(value) {
        Some(num) => {
            schema.insert(keyword.to_owned(), Value::Number(num));
            Ok(())
        }
        None => Err(format!(
            "unsigned integer bound {keyword}={value} exceeds exact JSON u64 number range"
        )),
    }
}

/// OpenAPI 3.1（JSON Schema Draft 2020-12）纯静态类型描述与显式示例契约。
pub trait KastronSchema {
    fn schema_name() -> &'static str;
    fn json_schema() -> Value;

    /// 带循环引用检测与深度保护的 Schema 生成入口。
    ///
    /// 默认回退至 [`Self::json_schema`] 以保持既有实现 100% 兼容；
    /// 递归 DTO 与容器类型应覆写本方法并透过 [`SchemaContext`] 构建子 Schema。
    fn json_schema_with(ctx: &mut SchemaContext) -> Value {
        let _ = ctx;
        Self::json_schema()
    }

    /// 生成附带本地 `$defs` 闭包的完整根级 JSON Schema（自动收敛递归自引用）。
    fn root_json_schema() -> Value {
        let mut ctx = SchemaContext::new();
        let root = Self::json_schema_with(&mut ctx);
        ctx.finalize(root)
    }

    fn example() -> Option<Value> {
        None
    }
}

macro_rules! impl_simple_schema {
    ($($ty:ty => $name:literal : $body:tt),* $(,)?) => {
        $(
            impl KastronSchema for $ty {
                fn schema_name() -> &'static str {
                    $name
                }

                fn json_schema() -> Value {
                    json!($body)
                }
            }
        )*
    };
}

impl_simple_schema!(
    () => "null" : { "type": "null" },
    bool => "boolean" : { "type": "boolean" },
    char => "char" : { "type": "string", "minLength": 1, "maxLength": 1 },
    str => "string" : { "type": "string" },
    String => "string" : { "type": "string" },
    Value => "AnyJsonValue" : {},
    // i128/u128 超出 serde_json::Number 精确范围，绝不将 MIN/MAX 传入 json! 避免运行期 panic。
    i128 => "int128" : { "type": "integer", "format": "int128" },
    isize => "isize" : { "type": "integer" },
    u64 => "uint64" : { "type": "integer", "format": "uint64", "minimum": 0 },
    u128 => "uint128" : { "type": "integer", "format": "uint128", "minimum": 0 },
    usize => "usize" : { "type": "integer", "minimum": 0 },
    f32 => "float" : { "type": "number", "format": "float" },
    f64 => "double" : { "type": "number", "format": "double" },
);

impl KastronSchema for Cow<'_, str> {
    fn schema_name() -> &'static str {
        "string"
    }

    fn json_schema() -> Value {
        json!({ "type": "string" })
    }
}

macro_rules! impl_bounded_int_schema {
    ($($ty:ty => ($name:literal, $fmt:literal)),* $(,)?) => {
        $(
            impl KastronSchema for $ty {
                fn schema_name() -> &'static str {
                    $name
                }

                fn json_schema() -> Value {
                    json!({
                        "type": "integer",
                        "format": $fmt,
                        "minimum": <$ty>::MIN,
                        "maximum": <$ty>::MAX,
                    })
                }
            }
        )*
    };
}

impl_bounded_int_schema!(
    i8 => ("int8", "int32"),
    i16 => ("int16", "int32"),
    i32 => ("int32", "int32"),
    i64 => ("int64", "int64"),
    u8 => ("uint8", "int32"),
    u16 => ("uint16", "int32"),
    u32 => ("uint32", "int64"),
);

macro_rules! impl_transparent_wrapper_schema {
    ($($wrapper:ident),* $(,)?) => {
        $(
            impl<T: KastronSchema> KastronSchema for $wrapper<T> {
                fn schema_name() -> &'static str {
                    T::schema_name()
                }

                fn json_schema() -> Value {
                    T::root_json_schema()
                }

                fn json_schema_with(ctx: &mut SchemaContext) -> Value {
                    T::json_schema_with(ctx)
                }

                fn example() -> Option<Value> {
                    T::example()
                }
            }
        )*
    };
}

macro_rules! impl_pointer_schema {
    ($($ty:ty),* $(,)?) => {
        $(
            impl<T: KastronSchema + ?Sized> KastronSchema for $ty {
                fn schema_name() -> &'static str {
                    T::schema_name()
                }

                fn json_schema() -> Value {
                    T::root_json_schema()
                }

                fn json_schema_with(ctx: &mut SchemaContext) -> Value {
                    T::json_schema_with(ctx)
                }

                fn example() -> Option<Value> {
                    T::example()
                }
            }
        )*
    };
}

impl_pointer_schema!(&T, Box<T>, Arc<T>, Rc<T>);
impl_transparent_wrapper_schema!(ValidJson, ValidatedJson, ApiOk);

/// 将任意 JSON Schema 转为符合 OpenAPI 3.1（Draft 2020-12）的可空 Schema（不使用已废弃的 3.0 `nullable`）。
///
/// 当内层 Schema 包含 `enum`、`const`、`not`、`anyOf`、`oneOf`、`allOf`、`$ref` 或条件关键词时，
/// 仅扩展 `type` 仍会被同级断言拒绝 `null`，因此必须统一改用 `anyOf: [inner, {"type": "null"}]`。
pub fn make_nullable_schema(inner: Value) -> Value {
    if let Value::Object(mut map) = inner {
        let must_wrap_any_of = map.contains_key("anyOf")
            || map.contains_key("oneOf")
            || map.contains_key("allOf")
            || map.contains_key("not")
            || map.contains_key("enum")
            || map.contains_key("const")
            || map.contains_key("$ref")
            || map.contains_key("if")
            || map.contains_key("then")
            || map.contains_key("else");
        if !must_wrap_any_of {
            if let Some(Value::String(prim)) = map.get("type").cloned() {
                if prim != "null" {
                    map.insert("type".to_owned(), json!([prim, "null"]));
                }
                return Value::Object(map);
            }
        }
        return json!({ "anyOf": [Value::Object(map), { "type": "null" }] });
    }
    json!({ "anyOf": [inner, { "type": "null" }] })
}

impl<T: KastronSchema> KastronSchema for Option<T> {
    fn schema_name() -> &'static str {
        T::schema_name()
    }

    fn json_schema() -> Value {
        Self::root_json_schema()
    }

    fn json_schema_with(ctx: &mut SchemaContext) -> Value {
        make_nullable_schema(T::json_schema_with(ctx))
    }

    fn example() -> Option<Value> {
        T::example()
    }
}

impl<T: KastronSchema> KastronSchema for [T] {
    fn schema_name() -> &'static str {
        "Array"
    }

    fn json_schema() -> Value {
        Self::root_json_schema()
    }

    fn json_schema_with(ctx: &mut SchemaContext) -> Value {
        if !ctx.enter_depth() {
            return json!({ "type": "array", "x-kastron-truncated": true });
        }
        let items = T::json_schema_with(ctx);
        ctx.leave_depth();
        json!({ "type": "array", "items": items })
    }

    fn example() -> Option<Value> {
        T::example().map(|ex| json!([ex]))
    }
}

impl<T: KastronSchema> KastronSchema for Vec<T> {
    fn schema_name() -> &'static str {
        "Array"
    }

    fn json_schema() -> Value {
        <[T] as KastronSchema>::root_json_schema()
    }

    fn json_schema_with(ctx: &mut SchemaContext) -> Value {
        <[T] as KastronSchema>::json_schema_with(ctx)
    }

    fn example() -> Option<Value> {
        <[T] as KastronSchema>::example()
    }
}

impl<T: KastronSchema, const N: usize> KastronSchema for [T; N] {
    fn schema_name() -> &'static str {
        "FixedArray"
    }

    fn json_schema() -> Value {
        Self::root_json_schema()
    }

    fn json_schema_with(ctx: &mut SchemaContext) -> Value {
        if !ctx.enter_depth() {
            return json!({ "type": "array", "minItems": N, "maxItems": N, "x-kastron-truncated": true });
        }
        let items = T::json_schema_with(ctx);
        ctx.leave_depth();
        json!({ "type": "array", "items": items, "minItems": N, "maxItems": N })
    }
}

impl<T: KastronSchema> KastronSchema for BTreeSet<T> {
    fn schema_name() -> &'static str {
        "Set"
    }

    fn json_schema() -> Value {
        Self::root_json_schema()
    }

    fn json_schema_with(ctx: &mut SchemaContext) -> Value {
        if !ctx.enter_depth() {
            return json!({ "type": "array", "uniqueItems": true, "x-kastron-truncated": true });
        }
        let items = T::json_schema_with(ctx);
        ctx.leave_depth();
        json!({ "type": "array", "items": items, "uniqueItems": true })
    }
}

impl<T: KastronSchema, S> KastronSchema for HashSet<T, S> {
    fn schema_name() -> &'static str {
        "Set"
    }

    fn json_schema() -> Value {
        Self::root_json_schema()
    }

    fn json_schema_with(ctx: &mut SchemaContext) -> Value {
        if !ctx.enter_depth() {
            return json!({ "type": "array", "uniqueItems": true, "x-kastron-truncated": true });
        }
        let items = T::json_schema_with(ctx);
        ctx.leave_depth();
        json!({ "type": "array", "items": items, "uniqueItems": true })
    }
}

impl<K: AsRef<str>, V: KastronSchema> KastronSchema for BTreeMap<K, V> {
    fn schema_name() -> &'static str {
        "Map"
    }

    fn json_schema() -> Value {
        Self::root_json_schema()
    }

    fn json_schema_with(ctx: &mut SchemaContext) -> Value {
        if !ctx.enter_depth() {
            return json!({ "type": "object", "x-kastron-truncated": true });
        }
        let additional = V::json_schema_with(ctx);
        ctx.leave_depth();
        json!({ "type": "object", "additionalProperties": additional })
    }
}

impl<K: AsRef<str>, V: KastronSchema, S> KastronSchema for HashMap<K, V, S> {
    fn schema_name() -> &'static str {
        "Map"
    }

    fn json_schema() -> Value {
        Self::root_json_schema()
    }

    fn json_schema_with(ctx: &mut SchemaContext) -> Value {
        if !ctx.enter_depth() {
            return json!({ "type": "object", "x-kastron-truncated": true });
        }
        let additional = V::json_schema_with(ctx);
        ctx.leave_depth();
        json!({ "type": "object", "additionalProperties": additional })
    }
}

impl KastronSchema for FieldViolation {
    fn schema_name() -> &'static str {
        "FieldViolation"
    }

    fn json_schema() -> Value {
        json!({
            "type": "object",
            "required": ["field", "code", "message"],
            "properties": {
                "field": { "type": "string" },
                "code": { "type": "string" },
                "message": { "type": "string" }
            }
        })
    }
}
