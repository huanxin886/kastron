use std::fmt;
use std::io;
use std::path::Path;

use thiserror::Error;

/// 配置加载、解析、环境变量覆盖与跨段强校验统一错误类型。
///
/// 安全不变量：
/// - `Display` 与手写 `Debug` 均只输出脱敏文件名（不含父目录路径）、行列号、配置键路径与稳定原因；
/// - 绝不转发 TOML 源码片段、原始 JSON 值、敏感环境变量明文或含凭据的下游文本。
#[derive(Error)]
pub enum ConfigError {
    #[error("failed to read config file `{file_name}` ({io_kind:?})")]
    Io {
        file_name: String,
        io_kind: io::ErrorKind,
    },

    #[error(
        "config file `{file_name}` size ({size_bytes} bytes) exceeds maximum allowed ({max_bytes} bytes)"
    )]
    FileTooLarge {
        file_name: String,
        size_bytes: usize,
        max_bytes: usize,
    },

    #[error("config file `{file_name}` is not valid UTF-8")]
    InvalidUtf8 { file_name: String },

    #[error("unsupported config file format for `{file_name}` (expected .toml or .json)")]
    UnsupportedFormat { file_name: String },

    #[error("{}", format_parse_error("TOML", *.line, *.column, reason))]
    ParseToml {
        line: Option<usize>,
        column: Option<usize>,
        reason: String,
    },

    #[error("{}", format_parse_error("JSON", *.line, *.column, reason))]
    ParseJson {
        line: Option<usize>,
        column: Option<usize>,
        reason: String,
    },

    #[error("duplicate {source_kind} configuration key `{key}`")]
    DuplicateKey {
        source_kind: &'static str,
        key: String,
    },

    #[error("invalid environment variable override `{key}`: {reason}")]
    EnvOverride { key: String, reason: String },

    #[error("unknown environment variable configuration key `{key}`")]
    UnknownEnvKey { key: String },

    #[error("invalid configuration in [{section}] field `{field}`: {reason}")]
    Validation {
        section: &'static str,
        field: String,
        reason: String,
    },

    #[error("failed to build runtime config for [{section}]: {reason}")]
    Conversion {
        section: &'static str,
        reason: String,
    },
}

fn format_parse_error(
    format_name: &str,
    line: Option<usize>,
    column: Option<usize>,
    reason: &str,
) -> String {
    match (line, column) {
        (Some(l), Some(c)) => {
            format!("failed to parse {format_name} configuration at line {l}, column {c}: {reason}")
        }
        (Some(l), None) => {
            format!("failed to parse {format_name} configuration at line {l}: {reason}")
        }
        _ => format!("failed to parse {format_name} configuration: {reason}"),
    }
}

impl fmt::Debug for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { file_name, io_kind } => f
                .debug_struct("Io")
                .field("file_name", file_name)
                .field("io_kind", io_kind)
                .finish(),
            Self::FileTooLarge {
                file_name,
                size_bytes,
                max_bytes,
            } => f
                .debug_struct("FileTooLarge")
                .field("file_name", file_name)
                .field("size_bytes", size_bytes)
                .field("max_bytes", max_bytes)
                .finish(),
            Self::InvalidUtf8 { file_name } => f
                .debug_struct("InvalidUtf8")
                .field("file_name", file_name)
                .finish(),
            Self::UnsupportedFormat { file_name } => f
                .debug_struct("UnsupportedFormat")
                .field("file_name", file_name)
                .finish(),
            Self::ParseToml {
                line,
                column,
                reason,
            } => f
                .debug_struct("ParseToml")
                .field("line", line)
                .field("column", column)
                .field("reason", reason)
                .finish(),
            Self::ParseJson {
                line,
                column,
                reason,
            } => f
                .debug_struct("ParseJson")
                .field("line", line)
                .field("column", column)
                .field("reason", reason)
                .finish(),
            Self::DuplicateKey { source_kind, key } => f
                .debug_struct("DuplicateKey")
                .field("source_kind", source_kind)
                .field("key", key)
                .finish(),
            Self::EnvOverride { key, reason } => f
                .debug_struct("EnvOverride")
                .field("key", key)
                .field("reason", reason)
                .finish(),
            Self::UnknownEnvKey { key } => {
                f.debug_struct("UnknownEnvKey").field("key", key).finish()
            }
            Self::Validation {
                section,
                field,
                reason,
            } => f
                .debug_struct("Validation")
                .field("section", section)
                .field("field", field)
                .field("reason", reason)
                .finish(),
            Self::Conversion { section, reason } => f
                .debug_struct("Conversion")
                .field("section", section)
                .field("reason", reason)
                .finish(),
        }
    }
}

pub type ConfigResult<T> = Result<T, ConfigError>;

impl ConfigError {
    pub fn validation(
        section: &'static str,
        field: impl Into<String>,
        reason: impl Into<String>,
    ) -> Self {
        Self::Validation {
            section,
            field: field.into(),
            reason: reason.into(),
        }
    }

    pub fn conversion(section: &'static str, reason: impl Into<String>) -> Self {
        Self::Conversion {
            section,
            reason: reason.into(),
        }
    }

    pub fn env_override(key: impl Into<String>, reason: impl Into<String>) -> Self {
        Self::EnvOverride {
            key: key.into(),
            reason: reason.into(),
        }
    }

    pub fn duplicate_key(source_kind: &'static str, key: impl Into<String>) -> Self {
        Self::DuplicateKey {
            source_kind,
            key: key.into(),
        }
    }
}

/// 提取脱敏文件名（仅保留 basename 且若命中敏感词则替换为 `<redacted>`），绝不暴露完整目录路径。
pub fn sanitize_file_name(path: &Path) -> String {
    match path.file_name().and_then(|n| n.to_str()) {
        Some(name) if !name.is_empty() && !is_sensitive_key(name) => name.to_string(),
        Some(_) => "<redacted-file>".to_string(),
        None => "<config-file>".to_string(),
    }
}

/// 判断配置键名是否可能携带凭据或密钥材料，防止在任何诊断上下文中意外回显明文。
pub fn is_sensitive_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    const SENSITIVE_MARKERS: &[&str] = &[
        "KEY",
        "SECRET",
        "TOKEN",
        "PASS",
        "CREDENTIAL",
        "PRIVATE",
        "AUTH",
        "CERT",
        "PEM",
    ];
    SENSITIVE_MARKERS
        .iter()
        .any(|marker| upper.contains(marker))
}

/// 若配置键名命中敏感词则返回 `<redacted>`，用于安全诊断输出。
pub fn redact_for_key<'a>(key: &str, value: &'a str) -> &'a str {
    if is_sensitive_key(key) {
        "<redacted>"
    } else {
        value
    }
}
