use std::net::SocketAddr;
use std::str::FromStr;
use std::time::{Duration, Instant};

use http::HeaderName;
use kastron::{
    ApiKeyHeaderSource, DEFAULT_FORCE_CANCEL_GRACE, DEFAULT_LOG_QUEUE_CAPACITY,
    DEFAULT_MODULE_SHUTDOWN_TIMEOUT, DEFAULT_SNAPSHOT_DRAIN_TIMEOUT, KastronConfig, LevelFilter,
    LogFormat, LoggingConfig, MAX_TIMEOUT_DURATION, ReloadConfig,
};
use kastron_pilot_hx::{HxAuthPolicy, MAX_TOTP_WINDOW_STEPS, RuntimeProfile};
use serde::{Deserialize, Serialize};

use crate::duration::{HumanBytes, HumanDuration};
use crate::error::{ConfigError, ConfigResult};

pub const DEFAULT_BIND_ADDR: &str = "127.0.0.1:8080";
pub const DEFAULT_API_KEY_HEADER: &str = "x-api-key";
pub const DEFAULT_TOTP_HEADER: &str = "x-totp-token";
pub const MAX_LOG_QUEUE_CAPACITY: usize = 1_048_576;

/// `[server].preset` 快捷容量预设。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ServerPreset {
    #[default]
    #[serde(rename = "custom")]
    Custom,
    #[serde(rename = "2c2g")]
    C2G2,
    #[serde(rename = "4c8g")]
    C4G8,
    #[serde(rename = "8c16g")]
    C8G16,
}

impl ServerPreset {
    pub fn parse_str(value: &str) -> ConfigResult<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "custom" => Ok(Self::Custom),
            "2c2g" => Ok(Self::C2G2),
            "4c8g" => Ok(Self::C4G8),
            "8c16g" => Ok(Self::C8G16),
            _ => Err(ConfigError::validation(
                "server",
                "preset",
                "must be one of: custom, 2c2g, 4c8g, 8c16g",
            )),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Custom => "custom",
            Self::C2G2 => "2c2g",
            Self::C4G8 => "4c8g",
            Self::C8G16 => "8c16g",
        }
    }

    pub fn to_runtime_profile(self) -> RuntimeProfile {
        match self {
            Self::Custom => RuntimeProfile::custom(),
            Self::C2G2 => RuntimeProfile::preset_2c2g(),
            Self::C4G8 => RuntimeProfile::preset_4c8g(),
            Self::C8G16 => RuntimeProfile::preset_8c16g(),
        }
    }
}

/// `[server]` 服务端监听地址与通用容量预算配置。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServerConfig {
    pub bind_addr: String,
    pub preset: ServerPreset,
    pub worker_threads: usize,
    pub max_connections: usize,
    pub max_concurrency: usize,
    pub max_wait_queue: usize,
    pub max_body_bytes: HumanBytes,
    pub drain_grace_period: HumanDuration,
    pub peak_rss_target_bytes: HumanBytes,
}

impl ServerConfig {
    pub fn from_preset(preset: ServerPreset) -> Self {
        let p = preset.to_runtime_profile();
        Self {
            bind_addr: DEFAULT_BIND_ADDR.to_string(),
            preset,
            worker_threads: p.worker_threads,
            max_connections: p.max_connections,
            max_concurrency: p.max_concurrency,
            max_wait_queue: p.max_wait_queue,
            max_body_bytes: HumanBytes::from_bytes(p.max_body_bytes as u64),
            drain_grace_period: HumanDuration::from_duration(p.drain_grace_period),
            peak_rss_target_bytes: HumanBytes::from_bytes(p.peak_rss_target_bytes as u64),
        }
    }

    pub fn parsed_bind_addr(&self) -> ConfigResult<SocketAddr> {
        self.bind_addr.parse::<SocketAddr>().map_err(|_| {
            ConfigError::validation(
                "server",
                "bind_addr",
                "must be a valid IP:port socket address",
            )
        })
    }

    pub fn to_runtime_profile(&self, timeouts: &TimeoutsConfig) -> ConfigResult<RuntimeProfile> {
        let max_body_bytes = self
            .max_body_bytes
            .as_usize("server.max_body_bytes")
            .map_err(|reason| ConfigError::validation("server", "max_body_bytes", reason))?;
        let peak_rss_target_bytes = self
            .peak_rss_target_bytes
            .as_usize("server.peak_rss_target_bytes")
            .map_err(|reason| ConfigError::validation("server", "peak_rss_target_bytes", reason))?;

        let profile = RuntimeProfile {
            worker_threads: self.worker_threads,
            max_connections: self.max_connections,
            max_concurrency: self.max_concurrency,
            max_wait_queue: self.max_wait_queue,
            max_body_bytes,
            drain_grace_period: self.drain_grace_period.as_duration(),
            peak_rss_target_bytes,
            header_read_timeout: timeouts.header_read.as_duration(),
            body_read_timeout: timeouts.body_read.as_duration(),
            handler_header_timeout: timeouts.handler_header.as_duration(),
            stream_idle_timeout: timeouts.stream_idle.as_duration(),
        };
        profile
            .validate()
            .map_err(|err| ConfigError::conversion("server", err.to_string()))?;
        Ok(profile)
    }

    pub fn to_kastron_config(&self, timeouts: &TimeoutsConfig) -> ConfigResult<KastronConfig> {
        Ok(self.to_runtime_profile(timeouts)?.to_kastron_config())
    }

    pub fn validate(&self, timeouts: &TimeoutsConfig) -> ConfigResult<()> {
        let _ = self.parsed_bind_addr()?;
        timeouts.validate()?;
        let _ = self.to_runtime_profile(timeouts)?;
        Ok(())
    }
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self::from_preset(ServerPreset::Custom)
    }
}

/// `[timeouts]` HTTP 边界与流式超时配置。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TimeoutsConfig {
    pub header_read: HumanDuration,
    pub body_read: HumanDuration,
    pub handler_header: HumanDuration,
    pub stream_idle: HumanDuration,
}

impl TimeoutsConfig {
    pub fn from_preset(preset: ServerPreset) -> Self {
        let p = preset.to_runtime_profile();
        Self {
            header_read: HumanDuration::from_duration(p.header_read_timeout),
            body_read: HumanDuration::from_duration(p.body_read_timeout),
            handler_header: HumanDuration::from_duration(p.handler_header_timeout),
            stream_idle: HumanDuration::from_duration(p.stream_idle_timeout),
        }
    }

    pub fn validate(&self) -> ConfigResult<()> {
        validate_kastron_timeout("timeouts", "header_read", self.header_read)?;
        validate_kastron_timeout("timeouts", "body_read", self.body_read)?;
        validate_kastron_timeout("timeouts", "handler_header", self.handler_header)?;
        validate_kastron_timeout("timeouts", "stream_idle", self.stream_idle)?;
        Ok(())
    }
}

impl Default for TimeoutsConfig {
    fn default() -> Self {
        Self::from_preset(ServerPreset::Custom)
    }
}

/// `[auth]` API Key 与可选双因子 TOTP 鉴权入口配置。
///
/// 注意：通用框架默认 `require_totp = false`，而 `kastron_pilot_hx::HxAuthPolicy::default()`
/// 默认 `require_totp = true`；调用 [`Self::to_hx_auth_policy`] 会如实透传本段全部 5 个策略字段。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AuthConfig {
    pub enabled: bool,
    pub api_key_header: String,
    pub allow_bearer_fallback: bool,
    pub totp_header: String,
    pub require_totp: bool,
    pub totp_window_steps: u64,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            api_key_header: DEFAULT_API_KEY_HEADER.to_string(),
            allow_bearer_fallback: true,
            totp_header: DEFAULT_TOTP_HEADER.to_string(),
            require_totp: false,
            totp_window_steps: 1,
        }
    }
}

impl AuthConfig {
    pub fn validate(&self) -> ConfigResult<()> {
        if !self.enabled {
            return Ok(());
        }
        let api_key_hdr = parse_custom_header_name("auth", "api_key_header", &self.api_key_header)?;
        let totp_hdr = parse_custom_header_name("auth", "totp_header", &self.totp_header)?;
        if api_key_hdr == totp_hdr {
            return Err(ConfigError::validation(
                "auth",
                "totp_header",
                "totp_header must differ from api_key_header",
            ));
        }
        if self.totp_window_steps > MAX_TOTP_WINDOW_STEPS {
            return Err(ConfigError::validation(
                "auth",
                "totp_window_steps",
                format!("must be <= {MAX_TOTP_WINDOW_STEPS}"),
            ));
        }
        Ok(())
    }

    pub fn to_api_key_header_source(&self) -> ConfigResult<ApiKeyHeaderSource> {
        let header_name = parse_custom_header_name("auth", "api_key_header", &self.api_key_header)?;
        if self.allow_bearer_fallback {
            Ok(ApiKeyHeaderSource::HeaderOrBearer { header_name })
        } else {
            Ok(ApiKeyHeaderSource::HeaderOnly { header_name })
        }
    }

    pub fn to_hx_auth_policy(&self) -> ConfigResult<HxAuthPolicy> {
        self.validate()?;
        let api_key_hdr = parse_custom_header_name("auth", "api_key_header", &self.api_key_header)?;
        let totp_hdr = parse_custom_header_name("auth", "totp_header", &self.totp_header)?;
        Ok(HxAuthPolicy::default()
            .with_api_key_header(api_key_hdr.as_str())
            .with_allow_bearer_fallback(self.allow_bearer_fallback)
            .with_totp_header(totp_hdr.as_str())
            .with_require_totp(self.require_totp)
            .with_totp_window_steps(self.totp_window_steps))
    }
}

fn parse_custom_header_name(
    section: &'static str,
    field: &str,
    raw: &str,
) -> ConfigResult<HeaderName> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ConfigError::validation(section, field, "must not be empty"));
    }
    if trimmed.eq_ignore_ascii_case("authorization") {
        return Err(ConfigError::validation(
            section,
            field,
            "must not be `authorization` (use allow_bearer_fallback for Bearer credentials)",
        ));
    }
    HeaderName::from_str(&trimmed.to_ascii_lowercase())
        .map_err(|_| ConfigError::validation(section, field, "must be a valid HTTP header name"))
}

/// `[logging].format` 输出格式。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogFormatChoice {
    Json,
    #[default]
    Pretty,
    Compact,
}

/// `[logging].level` 初始过滤级别。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogLevelChoice {
    Off,
    Error,
    Warn,
    #[default]
    Info,
    Debug,
    Trace,
}

impl LogLevelChoice {
    pub const fn to_level_filter(self) -> LevelFilter {
        match self {
            Self::Off => LevelFilter::OFF,
            Self::Error => LevelFilter::ERROR,
            Self::Warn => LevelFilter::WARN,
            Self::Info => LevelFilter::INFO,
            Self::Debug => LevelFilter::DEBUG,
            Self::Trace => LevelFilter::TRACE,
        }
    }
}

/// `[logging]` 结构化非阻塞日志配置。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LoggingSectionConfig {
    pub enabled: bool,
    pub format: LogFormatChoice,
    pub ansi: Option<bool>,
    pub level: LogLevelChoice,
    pub queue_capacity: usize,
}

impl Default for LoggingSectionConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            format: LogFormatChoice::Pretty,
            ansi: None,
            level: LogLevelChoice::Info,
            queue_capacity: DEFAULT_LOG_QUEUE_CAPACITY,
        }
    }
}

impl LoggingSectionConfig {
    pub fn validate(&self) -> ConfigResult<()> {
        if !self.enabled {
            return Ok(());
        }
        if self.queue_capacity == 0 || self.queue_capacity > MAX_LOG_QUEUE_CAPACITY {
            return Err(ConfigError::validation(
                "logging",
                "queue_capacity",
                format!("must be within 1..={MAX_LOG_QUEUE_CAPACITY}"),
            ));
        }
        Ok(())
    }

    pub fn to_logging_config(&self) -> ConfigResult<LoggingConfig> {
        self.validate()?;
        let (format, default_ansi) = match self.format {
            LogFormatChoice::Json => (LogFormat::Json, false),
            LogFormatChoice::Pretty | LogFormatChoice::Compact => (LogFormat::Compact, true),
        };
        Ok(LoggingConfig {
            format,
            ansi: self.ansi.unwrap_or(default_ansi),
            initial_level: self.level.to_level_filter(),
            queue_capacity: self.queue_capacity,
        })
    }
}

/// `[reload]` 原子热发布排空与模块停机超时配置。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ReloadSectionConfig {
    pub enabled: bool,
    pub snapshot_drain_timeout: HumanDuration,
    pub module_shutdown_timeout: HumanDuration,
    pub force_cancel_grace: HumanDuration,
}

impl Default for ReloadSectionConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            snapshot_drain_timeout: HumanDuration::from_duration(DEFAULT_SNAPSHOT_DRAIN_TIMEOUT),
            module_shutdown_timeout: HumanDuration::from_duration(DEFAULT_MODULE_SHUTDOWN_TIMEOUT),
            force_cancel_grace: HumanDuration::from_duration(DEFAULT_FORCE_CANCEL_GRACE),
        }
    }
}

impl ReloadSectionConfig {
    pub fn validate(&self) -> ConfigResult<()> {
        if !self.enabled {
            return Ok(());
        }
        validate_kastron_timeout(
            "reload",
            "snapshot_drain_timeout",
            self.snapshot_drain_timeout,
        )?;
        validate_kastron_timeout(
            "reload",
            "module_shutdown_timeout",
            self.module_shutdown_timeout,
        )?;
        validate_kastron_timeout("reload", "force_cancel_grace", self.force_cancel_grace)?;
        Ok(())
    }

    pub fn to_reload_config(&self) -> ConfigResult<ReloadConfig> {
        self.validate()?;
        Ok(ReloadConfig {
            drain_timeout: self.snapshot_drain_timeout.as_duration(),
            force_cancel_grace: self.force_cancel_grace.as_duration(),
            module_shutdown_timeout: self.module_shutdown_timeout.as_duration(),
        })
    }
}

pub(crate) fn validate_kastron_timeout(
    section: &'static str,
    field: &str,
    value: HumanDuration,
) -> ConfigResult<()> {
    let d = value.as_duration();
    if d.is_zero() {
        return Err(ConfigError::validation(
            section,
            field,
            "must be greater than 0",
        ));
    }
    if d > MAX_TIMEOUT_DURATION || Instant::now().checked_add(d).is_none() {
        return Err(ConfigError::validation(
            section,
            field,
            format!(
                "exceeds maximum representable timeout ({}s)",
                MAX_TIMEOUT_DURATION.as_secs()
            ),
        ));
    }
    Ok(())
}

/// 校验需按毫秒进入线协议或单调时钟截止时间的超时配置（`>= 1ms` 且 `<= MAX_TIMEOUT_DURATION`）。
pub(crate) fn validate_bounded_ms_timeout(
    section: &'static str,
    field: &str,
    value: HumanDuration,
) -> ConfigResult<u64> {
    let d = value.as_duration();
    if d < Duration::from_millis(1) {
        return Err(ConfigError::validation(
            section,
            field,
            "must be at least 1ms (sub-millisecond durations would truncate to 0ms on the wire)",
        ));
    }
    if d > MAX_TIMEOUT_DURATION || Instant::now().checked_add(d).is_none() {
        return Err(ConfigError::validation(
            section,
            field,
            format!(
                "exceeds maximum representable timeout ({}s)",
                MAX_TIMEOUT_DURATION.as_secs()
            ),
        ));
    }
    u64::try_from(d.as_millis()).map_err(|_| {
        ConfigError::validation(section, field, "duration milliseconds exceed u64::MAX")
    })
}
