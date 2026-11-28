use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs::File;
use std::io::Read;
use std::path::Path;

use serde_json::{Map, Number, Value};

use crate::env_schema::{EnvFieldKind, lookup_static_env_field_kind};
use crate::error::{ConfigError, ConfigResult, sanitize_file_name};
use crate::parser::{
    parse_json_object_strict, parse_json_value_strict, parse_toml_to_json, sanitize_serde_error,
};
use crate::schema::{KastronFileConfig, ServerPreset};

/// 单个配置文件默认读取上限（2 MiB，可通过 [`ConfigLoader::with_max_file_bytes`] 调整），防止误传超大文件触发启动期 OOM。
pub const MAX_CONFIG_FILE_BYTES: usize = 2 * 1024 * 1024;

/// 默认环境变量前缀（双下划线 `__` 分隔嵌套表层级，例如 `KASTRON__SERVER__MAX_BODY_BYTES`）。
pub const DEFAULT_ENV_PREFIX: &str = "KASTRON";

/// 支持的声明式配置文件格式。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigFormat {
    Toml,
    Json,
}

/// 分层配置加载器。
///
/// 合并优先级严格固定：
/// 1. 内置安全默认值；
/// 2. `[server].preset` 快捷规格预设（若在文件或环境变量中指定）；
/// 3. TOML / JSON 配置文件显式字段；
/// 4. `KASTRON__*` 环境变量覆盖；
/// 5. 全量跨段 `validate()` 强校验。
#[derive(Clone, Debug)]
pub struct ConfigLoader {
    env_prefix: String,
    allow_unknown_env: bool,
    max_file_bytes: usize,
}

impl Default for ConfigLoader {
    fn default() -> Self {
        Self::new()
    }
}

impl ConfigLoader {
    pub fn new() -> Self {
        Self {
            env_prefix: DEFAULT_ENV_PREFIX.to_string(),
            allow_unknown_env: false,
            max_file_bytes: MAX_CONFIG_FILE_BYTES,
        }
    }

    pub fn with_env_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.env_prefix = prefix.into();
        self
    }

    /// 是否允许忽略无法映射到已知配置路径的 `KASTRON__*` 环境变量（默认 `false`，fail-closed 拒绝拼写错误）。
    pub fn allow_unknown_env(mut self, allow: bool) -> Self {
        self.allow_unknown_env = allow;
        self
    }

    pub fn with_max_file_bytes(mut self, max_bytes: usize) -> Self {
        self.max_file_bytes = max_bytes;
        self
    }

    /// 从 TOML 字符串加载并校验配置（不读取进程环境变量）。
    pub fn load_toml_str(&self, input: &str) -> ConfigResult<KastronFileConfig> {
        self.load_toml_str_with_env(input, std::iter::empty::<(&str, &str)>())
    }

    /// 从 JSON 字符串加载并校验配置（不读取进程环境变量）。
    pub fn load_json_str(&self, input: &str) -> ConfigResult<KastronFileConfig> {
        self.load_json_str_with_env(input, std::iter::empty::<(&str, &str)>())
    }

    /// 从 TOML 字符串加载，叠加确定性环境变量迭代器后执行全量校验。
    pub fn load_toml_str_with_env<I, K, V>(
        &self,
        input: &str,
        env_vars: I,
    ) -> ConfigResult<KastronFileConfig>
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<str>,
        V: AsRef<str>,
    {
        let file_val = parse_toml_to_json(input)?;
        self.merge_and_validate(Some(file_val), env_vars)
    }

    /// 从 JSON 字符串加载，叠加确定性环境变量迭代器后执行全量校验。
    pub fn load_json_str_with_env<I, K, V>(
        &self,
        input: &str,
        env_vars: I,
    ) -> ConfigResult<KastronFileConfig>
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<str>,
        V: AsRef<str>,
    {
        let file_val = parse_json_object_strict(input)?;
        self.merge_and_validate(Some(file_val), env_vars)
    }

    /// 仅从默认值与确定性环境变量迭代器加载配置（适合无全局环境污染的并发单元测试）。
    pub fn load_from_env_iter<I, K, V>(&self, env_vars: I) -> ConfigResult<KastronFileConfig>
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<str>,
        V: AsRef<str>,
    {
        self.merge_and_validate(None, env_vars)
    }

    /// 仅从默认值与 `OsStr` 环境变量迭代器加载配置：先在原始键上过滤前缀，绝不因无关非 UTF-8 系统变量 panic。
    pub fn load_from_os_env_iter<I, K, V>(&self, env_vars: I) -> ConfigResult<KastronFileConfig>
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<OsStr>,
        V: AsRef<OsStr>,
    {
        let filtered = filter_os_env(&self.env_prefix, env_vars)?;
        self.merge_and_validate(None, filtered)
    }

    /// 仅从默认值与当前进程环境变量加载配置（使用 `vars_os()` 免疫无关非 UTF-8 变量）。
    pub fn load_from_process_env(&self) -> ConfigResult<KastronFileConfig> {
        self.load_from_os_env_iter(std::env::vars_os())
    }

    /// 按文件后缀（`.toml` / `.json`）读取并校验配置文件（不叠加进程环境变量）。
    pub fn load_file(&self, path: impl AsRef<Path>) -> ConfigResult<KastronFileConfig> {
        self.load_file_with_env(path, std::iter::empty::<(&str, &str)>())
    }

    /// 读取配置文件并叠加确定性环境变量迭代器后校验。
    pub fn load_file_with_env<I, K, V>(
        &self,
        path: impl AsRef<Path>,
        env_vars: I,
    ) -> ConfigResult<KastronFileConfig>
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<str>,
        V: AsRef<str>,
    {
        let path_ref = path.as_ref();
        let format = detect_format(path_ref)?;
        let content = read_bounded_utf8_file(path_ref, self.max_file_bytes)?;
        match format {
            ConfigFormat::Toml => self.load_toml_str_with_env(&content, env_vars),
            ConfigFormat::Json => self.load_json_str_with_env(&content, env_vars),
        }
    }

    /// 读取配置文件并叠加 `OsStr` 环境变量迭代器后校验。
    pub fn load_file_with_os_env<I, K, V>(
        &self,
        path: impl AsRef<Path>,
        env_vars: I,
    ) -> ConfigResult<KastronFileConfig>
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<OsStr>,
        V: AsRef<OsStr>,
    {
        let filtered = filter_os_env(&self.env_prefix, env_vars)?;
        self.load_file_with_env(path, filtered)
    }

    /// 读取配置文件并叠加当前进程环境变量后校验（使用 `vars_os()` 免疫无关非 UTF-8 变量）。
    pub fn load_file_with_process_env(
        &self,
        path: impl AsRef<Path>,
    ) -> ConfigResult<KastronFileConfig> {
        self.load_file_with_os_env(path, std::env::vars_os())
    }

    fn merge_and_validate<I, K, V>(
        &self,
        file_obj: Option<Map<String, Value>>,
        env_vars: I,
    ) -> ConfigResult<KastronFileConfig>
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<str>,
        V: AsRef<str>,
    {
        let prefix_marker = format!("{}__", self.env_prefix);
        let mut matched_env: Vec<(String, Vec<String>, String)> = Vec::new();
        let mut seen_env_paths: BTreeSet<Vec<String>> = BTreeSet::new();

        for (k, v) in env_vars {
            let key = k.as_ref();
            if !key.starts_with(&prefix_marker) {
                continue;
            }
            let suffix = &key[prefix_marker.len()..];
            let segments = parse_env_segments(key, suffix)?;
            // 拒绝大小写折叠或重复传入产生的同名规范化环境变量，避免依赖迭代顺序静默覆盖。
            if !seen_env_paths.insert(segments.clone()) {
                return Err(ConfigError::duplicate_key("env", key));
            }
            matched_env.push((key.to_string(), segments, v.as_ref().to_string()));
        }

        // 先确定生效的 [server].preset（环境变量 > 文件显式值 > custom），以便用预设填充未显式覆盖的字段。
        let preset = resolve_effective_preset(file_obj.as_ref(), &matched_env)?;

        let mut merged =
            serde_json::to_value(KastronFileConfig::with_preset(preset)).map_err(|_| {
                ConfigError::ParseJson {
                    line: None,
                    column: None,
                    reason: "failed to materialize default configuration schema".to_string(),
                }
            })?;

        if let Some(file_map) = file_obj {
            deep_merge_object(&mut merged, Value::Object(file_map));
        }

        for (key, segments, raw_value) in &matched_env {
            self.apply_env_override(&mut merged, key, segments, raw_value)?;
        }

        // 将规范化后的 preset（如 " 8C16G " -> "8c16g"）写回合并结果，确保文件与环境变量大小写/空白形式均正常反序列化。
        if let Some(server_obj) = merged.get_mut("server").and_then(Value::as_object_mut) {
            server_obj.insert(
                "preset".to_string(),
                Value::String(preset.as_str().to_string()),
            );
        }

        let config: KastronFileConfig =
            serde_json::from_value(merged).map_err(|err| ConfigError::ParseJson {
                line: None,
                column: None,
                reason: sanitize_serde_error(&err.to_string()),
            })?;

        config.validate()?;
        Ok(config)
    }

    fn apply_env_override(
        &self,
        root: &mut Value,
        full_key: &str,
        segments: &[String],
        raw_value: &str,
    ) -> ConfigResult<()> {
        let seg_refs: Vec<&str> = segments.iter().map(String::as_str).collect();
        let Some(field_kind) = lookup_static_env_field_kind(&seg_refs) else {
            if self.allow_unknown_env {
                return Ok(());
            }
            return Err(ConfigError::UnknownEnvKey {
                key: full_key.to_string(),
            });
        };

        let parsed = parse_env_value(full_key, field_kind, raw_value)?;
        set_json_path(root, segments, parsed).ok_or_else(|| {
            ConfigError::env_override(
                full_key,
                "target configuration section is not a valid table",
            )
        })
    }
}

fn filter_os_env<I, K, V>(prefix: &str, env_vars: I) -> ConfigResult<Vec<(String, String)>>
where
    I: IntoIterator<Item = (K, V)>,
    K: AsRef<OsStr>,
    V: AsRef<OsStr>,
{
    let prefix_marker = format!("{prefix}__");
    let mut out = Vec::new();
    for (k_os, v_os) in env_vars {
        let key_ref = k_os.as_ref();
        let starts_with_prefix = match key_ref.to_str() {
            Some(s) => s.starts_with(&prefix_marker),
            None => key_ref.to_string_lossy().starts_with(&prefix_marker),
        };
        if !starts_with_prefix {
            continue;
        }
        let Some(key_str) = key_ref.to_str() else {
            return Err(ConfigError::env_override(
                format!("{prefix}__<non-utf8-key>"),
                "environment variable key is not valid UTF-8",
            ));
        };
        let Some(val_str) = v_os.as_ref().to_str() else {
            return Err(ConfigError::env_override(
                key_str,
                "environment variable value is not valid UTF-8",
            ));
        };
        out.push((key_str.to_string(), val_str.to_string()));
    }
    Ok(out)
}

fn parse_env_value(key: &str, kind: EnvFieldKind, raw: &str) -> ConfigResult<Value> {
    let trimmed = raw.trim();
    match kind {
        EnvFieldKind::Bool => parse_bool_env(key, trimmed).map(Value::Bool),
        EnvFieldKind::NullableBool => {
            if trimmed.is_empty()
                || trimmed.eq_ignore_ascii_case("null")
                || trimmed.eq_ignore_ascii_case("none")
            {
                Ok(Value::Null)
            } else {
                parse_bool_env(key, trimmed).map(Value::Bool)
            }
        }
        EnvFieldKind::Integer => trimmed
            .parse::<u64>()
            .map(|n| Value::Number(Number::from(n)))
            .map_err(|_| ConfigError::env_override(key, "expected non-negative integer")),
        EnvFieldKind::PlainString => Ok(Value::String(raw.to_string())),
        EnvFieldKind::NullableString => {
            if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("null") {
                Ok(Value::Null)
            } else {
                Ok(Value::String(raw.to_string()))
            }
        }
        EnvFieldKind::Preset => {
            let preset = ServerPreset::parse_str(trimmed).map_err(|_| {
                ConfigError::env_override(key, "expected preset: custom, 2c2g, 4c8g, or 8c16g")
            })?;
            Ok(Value::String(preset.as_str().to_string()))
        }
        EnvFieldKind::Duration | EnvFieldKind::Bytes => {
            if !trimmed.is_empty() && trimmed.bytes().all(|b| b.is_ascii_digit()) {
                let n = trimmed
                    .parse::<u64>()
                    .map_err(|_| ConfigError::env_override(key, "numeric value overflow"))?;
                Ok(Value::Number(Number::from(n)))
            } else {
                Ok(Value::String(trimmed.to_string()))
            }
        }
        EnvFieldKind::StringList => parse_string_list_env(key, trimmed),
        EnvFieldKind::JsonArray => {
            let val = parse_json_value_strict(trimmed).map_err(|err| match err {
                ConfigError::DuplicateKey { key: dup, .. } => {
                    ConfigError::duplicate_key("json", dup)
                }
                _ => ConfigError::env_override(key, "expected valid JSON array"),
            })?;
            if !val.is_array() {
                return Err(ConfigError::env_override(key, "expected JSON array"));
            }
            Ok(val)
        }
    }
}

fn parse_bool_env(key: &str, trimmed: &str) -> ConfigResult<bool> {
    match trimmed.to_ascii_lowercase().as_str() {
        "true" | "1" => Ok(true),
        "false" | "0" => Ok(false),
        _ => Err(ConfigError::env_override(
            key,
            "expected boolean (true/false/1/0)",
        )),
    }
}

fn parse_string_list_env(key: &str, trimmed: &str) -> ConfigResult<Value> {
    if trimmed.is_empty() {
        return Ok(Value::Array(Vec::new()));
    }
    if trimmed.starts_with('[') {
        let items: Vec<String> = serde_json::from_str(trimmed).map_err(|_| {
            ConfigError::env_override(
                key,
                "expected JSON array of strings or comma-separated list",
            )
        })?;
        return Ok(Value::Array(items.into_iter().map(Value::String).collect()));
    }
    let mut items = Vec::new();
    for part in trimmed.split(',') {
        let item = part.trim();
        if item.is_empty() {
            return Err(ConfigError::env_override(
                key,
                "comma-separated list must not contain empty entries",
            ));
        }
        items.push(Value::String(item.to_string()));
    }
    Ok(Value::Array(items))
}

fn parse_env_segments(full_key: &str, suffix: &str) -> ConfigResult<Vec<String>> {
    if suffix.is_empty() {
        return Err(ConfigError::UnknownEnvKey {
            key: full_key.to_string(),
        });
    }
    let mut segments = Vec::new();
    for part in suffix.split("__") {
        if part.is_empty() {
            return Err(ConfigError::UnknownEnvKey {
                key: full_key.to_string(),
            });
        }
        segments.push(part.to_ascii_lowercase());
    }
    Ok(segments)
}

fn resolve_effective_preset(
    file_obj: Option<&Map<String, Value>>,
    matched_env: &[(String, Vec<String>, String)],
) -> ConfigResult<ServerPreset> {
    for (_, segments, val) in matched_env {
        if segments.len() == 2 && segments[0] == "server" && segments[1] == "preset" {
            return ServerPreset::parse_str(val);
        }
    }
    if let Some(obj) = file_obj {
        if let Some(server_val) = obj.get("server") {
            if let Some(preset_val) = server_val.as_object().and_then(|s| s.get("preset")) {
                let raw = preset_val.as_str().ok_or_else(|| {
                    ConfigError::validation(
                        "server",
                        "preset",
                        "must be a string: custom, 2c2g, 4c8g, or 8c16g",
                    )
                })?;
                return ServerPreset::parse_str(raw);
            }
        }
    }
    Ok(ServerPreset::Custom)
}

fn set_json_path(root: &mut Value, segments: &[String], value: Value) -> Option<()> {
    let (last, parents) = segments.split_last()?;
    let mut cursor = root;
    for seg in parents {
        cursor = cursor.as_object_mut()?.get_mut(seg)?;
    }
    cursor.as_object_mut()?.insert(last.clone(), value);
    Some(())
}

fn deep_merge_object(base: &mut Value, overlay: Value) {
    match (base, overlay) {
        (Value::Object(base_map), Value::Object(overlay_map)) => {
            for (k, v) in overlay_map {
                match base_map.get_mut(&k) {
                    Some(existing) if existing.is_object() && v.is_object() => {
                        deep_merge_object(existing, v);
                    }
                    _ => {
                        base_map.insert(k, v);
                    }
                }
            }
        }
        (base_slot, overlay_val) => {
            *base_slot = overlay_val;
        }
    }
}

fn detect_format(path: &Path) -> ConfigResult<ConfigFormat> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase());
    match ext.as_deref() {
        Some("toml") => Ok(ConfigFormat::Toml),
        Some("json") => Ok(ConfigFormat::Json),
        _ => Err(ConfigError::UnsupportedFormat {
            file_name: sanitize_file_name(path),
        }),
    }
}

fn read_bounded_utf8_file(path: &Path, max_bytes: usize) -> ConfigResult<String> {
    let file_name = sanitize_file_name(path);
    let file = File::open(path).map_err(|err| ConfigError::Io {
        file_name: file_name.clone(),
        io_kind: err.kind(),
    })?;
    let mut buf = Vec::new();
    let limit = (max_bytes as u64).saturating_add(1);
    file.take(limit)
        .read_to_end(&mut buf)
        .map_err(|err| ConfigError::Io {
            file_name: file_name.clone(),
            io_kind: err.kind(),
        })?;
    if buf.len() > max_bytes {
        return Err(ConfigError::FileTooLarge {
            file_name,
            size_bytes: buf.len(),
            max_bytes,
        });
    }
    String::from_utf8(buf).map_err(|_| ConfigError::InvalidUtf8 { file_name })
}
