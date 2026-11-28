use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use crate::error::{IpcError, IpcResult};

pub const DEFAULT_MEMORY_LIMIT_BYTES: usize = 256 * 1024 * 1024;
pub const DEFAULT_ACTIVE_PROCESS_LIMIT: u32 = 4;

/// 默认最大帧字节数（1 MiB + 64 KiB），保证满 1 MiB Body 与头/元数据编码后仍能单帧通过。
pub const DEFAULT_MAX_FRAME_BYTES: usize = 1024 * 1024 + 64 * 1024;
pub const DEFAULT_MAX_HEADERS: usize = 64;
pub const DEFAULT_MAX_HEADER_BYTES: usize = 16 * 1024;
pub const DEFAULT_MAX_BODY_BYTES: usize = 1024 * 1024;
pub const DEFAULT_MAX_INFLIGHT: usize = 32;
pub const DEFAULT_MAX_QUEUE: usize = 64;
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// 不可通过配置突破的协议与并发全局硬上限，防止恶意配置引发 OOM 或信号量溢出 panic。
pub const HARD_MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;
pub const HARD_MAX_HEADERS: usize = 256;
pub const HARD_MAX_HEADER_BYTES: usize = 128 * 1024;
pub const HARD_MAX_BODY_BYTES: usize = 16 * 1024 * 1024;
pub const HARD_MAX_INFLIGHT: usize = 1024;
pub const HARD_MAX_QUEUE: usize = 4096;

pub const DEFAULT_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(5);
pub const DEFAULT_HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(15);
pub const DEFAULT_RESTART_BACKOFF_INITIAL: Duration = Duration::from_millis(200);
pub const DEFAULT_RESTART_BACKOFF_MAX: Duration = Duration::from_secs(10);
pub const DEFAULT_RESTART_BACKOFF_MULTIPLIER: u32 = 2;
pub const DEFAULT_CIRCUIT_WINDOW: Duration = Duration::from_secs(30);
pub const DEFAULT_CIRCUIT_FAILURE_THRESHOLD: u32 = 5;
pub const DEFAULT_CIRCUIT_COOLDOWN: Duration = Duration::from_secs(15);
pub const DEFAULT_SHUTDOWN_GRACE: Duration = Duration::from_secs(5);
pub const DEFAULT_SESSION_TOKEN_TTL: Duration = Duration::from_secs(30);

/// 严禁透传给插件侧车的敏感请求头（小写匹配）。
///
/// 防止宿主的原始认证凭据、会话 Cookie 与内部框架头泄露给不受信任的低权限插件进程。
pub const FORBIDDEN_REQUEST_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "cookie",
    "set-cookie",
    "host",
    "connection",
    "transfer-encoding",
    "upgrade",
    "te",
    "keep-alive",
    "proxy-connection",
    "trailer",
];

/// 严禁透传给插件侧车的内部框架请求头前缀（小写匹配）。
pub const FORBIDDEN_REQUEST_HEADER_PREFIX: &str = "x-kastron-";

/// 严禁在 `ExternalLowPrivilegeSid` 与管道 DACL 中放行的宽泛主体 SID。
const FORBIDDEN_BROAD_SIDS: &[&str] = &[
    "S-1-1-0",  // Everyone (World)
    "S-1-5-1",  // Dialup
    "S-1-5-2",  // Network
    "S-1-5-3",  // Batch
    "S-1-5-4",  // Interactive
    "S-1-5-6",  // Service
    "S-1-5-7",  // Anonymous Logon
    "S-1-5-11", // Authenticated Users
    "S-1-5-15", // This Organization
];

/// 判断请求头名是否属于绝对禁止透传给插件的敏感头或逐跳头。
pub fn is_forbidden_request_header(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    lower.starts_with(FORBIDDEN_REQUEST_HEADER_PREFIX)
        || FORBIDDEN_REQUEST_HEADERS.contains(&lower.as_str())
}

/// 校验插件 ID 合法性（1..=64 字节，仅允许 ASCII 字母、数字、`.`、`_`、`-`）。
pub fn validate_plugin_id(plugin_id: &str) -> IpcResult<()> {
    if plugin_id.is_empty() || plugin_id.len() > 64 {
        return Err(IpcError::InvalidConfig(
            "plugin_id length must be between 1 and 64".to_string(),
        ));
    }
    if !plugin_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(IpcError::InvalidConfig(
            "plugin_id contains forbidden characters".to_string(),
        ));
    }
    if plugin_id == "." || plugin_id == ".." {
        return Err(IpcError::InvalidConfig(
            "plugin_id cannot be relative path segment".to_string(),
        ));
    }
    Ok(())
}

/// 校验规范绝对路径：必须为绝对路径、非空且绝不含 `..` 父目录穿越段。
pub(crate) fn validate_strict_absolute_path(path: &Path, field: &str) -> IpcResult<()> {
    if path.as_os_str().is_empty() {
        return Err(IpcError::InvalidConfig(format!("{field} cannot be empty")));
    }
    if !path.is_absolute() {
        return Err(IpcError::InvalidConfig(format!(
            "{field} must be an absolute path"
        )));
    }
    for component in path.components() {
        if matches!(component, Component::ParentDir) {
            return Err(IpcError::InvalidConfig(format!(
                "{field} must not contain parent directory (`..`) segments"
            )));
        }
    }
    Ok(())
}

/// 校验插件可执行文件不位于可写 `working_dir` 内部，防止 Low Integrity 侧车通过向工作目录写入恶意 DLL 实现侧载。
pub(crate) fn validate_executable_outside_working_dir(
    executable: &Path,
    working_dir: &Path,
) -> IpcResult<()> {
    let exe_norm = normalize_windows_path_for_prefix(executable);
    let dir_norm = normalize_windows_path_for_prefix(working_dir);
    if !dir_norm.is_empty()
        && exe_norm.len() >= dir_norm.len()
        && exe_norm[..dir_norm.len()] == dir_norm[..]
    {
        return Err(IpcError::InvalidConfig(
            "binary.executable must not reside inside writable resources.working_dir".to_string(),
        ));
    }
    Ok(())
}

fn normalize_windows_path_for_prefix(path: &Path) -> Vec<String> {
    let resolved = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    resolved
        .components()
        .filter_map(|c| {
            let s = c.as_os_str().to_string_lossy();
            let stripped = s.strip_prefix(r"\\?\").unwrap_or(&s);
            if stripped.is_empty() || stripped == r"\" {
                None
            } else {
                Some(stripped.to_ascii_lowercase())
            }
        })
        .collect()
}

/// 校验 Windows SID 基础语法格式（`S-1-...`，仅允许数字和 `-`），防止 SDDL 注入。
pub(crate) fn validate_sid_format(sid: &str) -> IpcResult<()> {
    if !sid.starts_with("S-1-") || sid.len() > 184 {
        return Err(IpcError::InvalidConfig(
            "sid must be a valid Windows SID starting with `S-1-`".to_string(),
        ));
    }
    let rest = &sid[4..];
    if rest.is_empty() || rest.starts_with('-') || rest.ends_with('-') || rest.contains("--") {
        return Err(IpcError::InvalidConfig(
            "sid has malformed sub-authority segments".to_string(),
        ));
    }
    if !rest.bytes().all(|b| b.is_ascii_digit() || b == b'-') {
        return Err(IpcError::InvalidConfig(
            "sid contains non-numeric characters".to_string(),
        ));
    }
    Ok(())
}

/// 严格校验允许接入命名管道的对端 SID，拒绝 Everyone/Anonymous/Network/Authenticated Users 与全部内置组 SID。
pub fn validate_allowed_peer_sid(sid: &str) -> IpcResult<()> {
    validate_sid_format(sid)?;
    if FORBIDDEN_BROAD_SIDS.contains(&sid) {
        return Err(IpcError::InvalidConfig(format!(
            "allowed_sid must not use broad well-known SID `{sid}`"
        )));
    }
    if sid.starts_with("S-1-5-32-")
        || sid.starts_with("S-1-0-")
        || sid.starts_with("S-1-2-")
        || sid.starts_with("S-1-3-")
        || sid.starts_with("S-1-16-")
    {
        return Err(IpcError::InvalidConfig(format!(
            "allowed_sid must not use built-in group or special authority SID `{sid}`"
        )));
    }
    Ok(())
}

/// 插件可执行文件白名单规格。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PluginBinarySpec {
    pub executable: PathBuf,
    pub args: Vec<String>,
    pub expected_sha256: Option<[u8; 32]>,
}

impl PluginBinarySpec {
    pub fn new(executable: impl Into<PathBuf>) -> Self {
        Self {
            executable: executable.into(),
            args: Vec::new(),
            expected_sha256: None,
        }
    }

    pub fn with_args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.args = args.into_iter().map(Into::into).collect();
        self
    }

    pub fn with_expected_sha256(mut self, sha256: [u8; 32]) -> Self {
        self.expected_sha256 = Some(sha256);
        self
    }

    pub fn validate(&self) -> IpcResult<()> {
        validate_strict_absolute_path(&self.executable, "binary.executable")?;
        for arg in &self.args {
            if arg.contains('\0') {
                return Err(IpcError::InvalidConfig(
                    "binary.args must not contain NUL bytes".to_string(),
                ));
            }
        }
        Ok(())
    }
}

/// 插件侧车权限隔离模式。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum PrivilegeMode {
    /// 默认模式：构造 `CreateRestrictedToken(DISABLE_MAX_PRIVILEGE)` + Low Integrity (`S-1-16-4096`) 降权启动受管子进程。
    #[default]
    RestrictedCurrentUser,
    /// 运维预部署的外部低权限侧车模式：在管道 DACL 与接入模拟上下文中严格限定单一对端账号 SID。
    ExternalLowPrivilegeSid { allowed_sid: String },
}

impl PrivilegeMode {
    pub fn validate(&self) -> IpcResult<()> {
        match self {
            Self::RestrictedCurrentUser => Ok(()),
            Self::ExternalLowPrivilegeSid { allowed_sid } => validate_allowed_peer_sid(allowed_sid),
        }
    }
}

/// 插件进程资源与环境隔离策略。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResourcePolicy {
    pub working_dir: PathBuf,
    pub allowed_env: BTreeMap<String, String>,
    pub memory_limit_bytes: Option<usize>,
    pub active_process_limit: u32,
    pub inherit_stdio: bool,
}

impl ResourcePolicy {
    pub fn new(working_dir: impl Into<PathBuf>) -> Self {
        Self {
            working_dir: working_dir.into(),
            allowed_env: BTreeMap::new(),
            memory_limit_bytes: Some(DEFAULT_MEMORY_LIMIT_BYTES),
            active_process_limit: DEFAULT_ACTIVE_PROCESS_LIMIT,
            inherit_stdio: false,
        }
    }

    pub fn with_env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.allowed_env.insert(key.into(), value.into());
        self
    }

    pub fn with_memory_limit_bytes(mut self, limit: Option<usize>) -> Self {
        self.memory_limit_bytes = limit;
        self
    }

    pub fn with_active_process_limit(mut self, limit: u32) -> Self {
        self.active_process_limit = limit;
        self
    }

    pub fn validate(&self) -> IpcResult<()> {
        validate_strict_absolute_path(&self.working_dir, "resources.working_dir")?;
        if self.active_process_limit == 0 {
            return Err(IpcError::InvalidConfig(
                "resources.active_process_limit must be at least 1".to_string(),
            ));
        }
        if let Some(mem) = self.memory_limit_bytes {
            // Job 内存上限过小（< 1 MiB）连基础进程初始化都无法完成。
            if mem < 1024 * 1024 {
                return Err(IpcError::InvalidConfig(
                    "resources.memory_limit_bytes must be at least 1 MiB".to_string(),
                ));
            }
        }
        for (k, v) in &self.allowed_env {
            if k.is_empty() || k.contains('=') || k.contains('\0') || v.contains('\0') {
                return Err(IpcError::InvalidConfig(
                    "resources.allowed_env contains invalid key or value".to_string(),
                ));
            }
        }
        Ok(())
    }
}

/// 协议帧、请求头、请求体、并发与超时预算配置。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtocolBudgets {
    pub max_frame_bytes: usize,
    pub max_headers: usize,
    pub max_header_bytes: usize,
    pub max_body_bytes: usize,
    pub max_inflight: usize,
    pub max_queue: usize,
    pub handshake_timeout: Duration,
    pub default_request_timeout: Duration,
    pub allowed_request_headers: Vec<String>,
}

impl Default for ProtocolBudgets {
    fn default() -> Self {
        Self {
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            max_headers: DEFAULT_MAX_HEADERS,
            max_header_bytes: DEFAULT_MAX_HEADER_BYTES,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            max_inflight: DEFAULT_MAX_INFLIGHT,
            max_queue: DEFAULT_MAX_QUEUE,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            default_request_timeout: DEFAULT_REQUEST_TIMEOUT,
            allowed_request_headers: vec![
                "accept".to_string(),
                "content-type".to_string(),
                "x-request-id".to_string(),
            ],
        }
    }
}

impl ProtocolBudgets {
    pub fn validate(&self) -> IpcResult<()> {
        if self.max_frame_bytes < 1024 || self.max_frame_bytes > HARD_MAX_FRAME_BYTES {
            return Err(IpcError::InvalidConfig(format!(
                "budgets.max_frame_bytes must be within 1024..={HARD_MAX_FRAME_BYTES}"
            )));
        }
        if self.max_headers == 0 || self.max_headers > HARD_MAX_HEADERS {
            return Err(IpcError::InvalidConfig(format!(
                "budgets.max_headers must be within 1..={HARD_MAX_HEADERS}"
            )));
        }
        if self.max_header_bytes < 256
            || self.max_header_bytes > HARD_MAX_HEADER_BYTES
            || self.max_header_bytes > self.max_frame_bytes
        {
            return Err(IpcError::InvalidConfig(
                "budgets.max_header_bytes exceeds allowed bounds".to_string(),
            ));
        }
        if self.max_body_bytes > HARD_MAX_BODY_BYTES || self.max_body_bytes > self.max_frame_bytes {
            return Err(IpcError::InvalidConfig(
                "budgets.max_body_bytes must not exceed max_frame_bytes or hard limit".to_string(),
            ));
        }
        if self.max_inflight == 0 || self.max_inflight > HARD_MAX_INFLIGHT {
            return Err(IpcError::InvalidConfig(format!(
                "budgets.max_inflight must be within 1..={HARD_MAX_INFLIGHT}"
            )));
        }
        if self.max_queue > HARD_MAX_QUEUE {
            return Err(IpcError::InvalidConfig(format!(
                "budgets.max_queue must not exceed {HARD_MAX_QUEUE}"
            )));
        }
        if self.handshake_timeout.is_zero() {
            return Err(IpcError::InvalidConfig(
                "budgets.handshake_timeout must be non-zero".to_string(),
            ));
        }
        if self.default_request_timeout.is_zero() {
            return Err(IpcError::InvalidConfig(
                "budgets.default_request_timeout must be non-zero".to_string(),
            ));
        }
        for header in &self.allowed_request_headers {
            let trimmed = header.trim();
            if trimmed.is_empty()
                || !trimmed
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            {
                return Err(IpcError::InvalidConfig(format!(
                    "budgets.allowed_request_headers contains invalid header name `{header}`"
                )));
            }
            if is_forbidden_request_header(trimmed) {
                return Err(IpcError::InvalidConfig(format!(
                    "budgets.allowed_request_headers must not allow sensitive header `{header}`"
                )));
            }
        }
        Ok(())
    }

    /// 按白名单与硬禁规则过滤请求头，同时解析 `Connection` 动态逐跳头，确保敏感凭据与逐跳头绝不流入侧车。
    pub fn filter_request_headers<'a, I>(&self, headers: I) -> Vec<(String, String)>
    where
        I: IntoIterator<Item = (&'a str, &'a str)>,
    {
        let raw: Vec<(&'a str, &'a str)> = headers.into_iter().collect();
        let mut dynamic_hop_by_hop: Vec<String> = Vec::new();
        for &(k, v) in &raw {
            if k.eq_ignore_ascii_case("connection") {
                for token in v.split(',') {
                    let trimmed = token.trim().to_ascii_lowercase();
                    if !trimmed.is_empty() {
                        dynamic_hop_by_hop.push(trimmed);
                    }
                }
            }
        }

        raw.into_iter()
            .filter_map(|(k, v)| {
                let lower = k.to_ascii_lowercase();
                if is_forbidden_request_header(&lower)
                    || dynamic_hop_by_hop.iter().any(|h| h == &lower)
                {
                    return None;
                }
                let allowed = self
                    .allowed_request_headers
                    .iter()
                    .any(|item| item.eq_ignore_ascii_case(&lower));
                if allowed {
                    Some((lower, v.to_string()))
                } else {
                    None
                }
            })
            .collect()
    }
}

/// 监督器心跳、退避重启、熔断与优雅停机配置。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SupervisorConfig {
    pub heartbeat_interval: Duration,
    pub heartbeat_timeout: Duration,
    pub restart_backoff_initial: Duration,
    pub restart_backoff_max: Duration,
    pub restart_backoff_multiplier: u32,
    pub circuit_window: Duration,
    pub circuit_failure_threshold: u32,
    pub circuit_cooldown: Duration,
    pub shutdown_grace: Duration,
    pub session_token_ttl: Duration,
}

impl Default for SupervisorConfig {
    fn default() -> Self {
        Self {
            heartbeat_interval: DEFAULT_HEARTBEAT_INTERVAL,
            heartbeat_timeout: DEFAULT_HEARTBEAT_TIMEOUT,
            restart_backoff_initial: DEFAULT_RESTART_BACKOFF_INITIAL,
            restart_backoff_max: DEFAULT_RESTART_BACKOFF_MAX,
            restart_backoff_multiplier: DEFAULT_RESTART_BACKOFF_MULTIPLIER,
            circuit_window: DEFAULT_CIRCUIT_WINDOW,
            circuit_failure_threshold: DEFAULT_CIRCUIT_FAILURE_THRESHOLD,
            circuit_cooldown: DEFAULT_CIRCUIT_COOLDOWN,
            shutdown_grace: DEFAULT_SHUTDOWN_GRACE,
            session_token_ttl: DEFAULT_SESSION_TOKEN_TTL,
        }
    }
}

impl SupervisorConfig {
    pub fn validate(&self) -> IpcResult<()> {
        if self.heartbeat_interval.is_zero() {
            return Err(IpcError::InvalidConfig(
                "supervisor.heartbeat_interval must be non-zero".to_string(),
            ));
        }
        if self.heartbeat_timeout <= self.heartbeat_interval {
            return Err(IpcError::InvalidConfig(
                "supervisor.heartbeat_timeout must exceed heartbeat_interval".to_string(),
            ));
        }
        if self.restart_backoff_initial.is_zero()
            || self.restart_backoff_max < self.restart_backoff_initial
        {
            return Err(IpcError::InvalidConfig(
                "supervisor restart backoff bounds are invalid".to_string(),
            ));
        }
        if self.restart_backoff_multiplier == 0 {
            return Err(IpcError::InvalidConfig(
                "supervisor.restart_backoff_multiplier must be at least 1".to_string(),
            ));
        }
        if self.circuit_window.is_zero()
            || self.circuit_failure_threshold == 0
            || self.circuit_cooldown.is_zero()
        {
            return Err(IpcError::InvalidConfig(
                "supervisor circuit breaker parameters must be non-zero".to_string(),
            ));
        }
        if self.shutdown_grace.is_zero() || self.session_token_ttl.is_zero() {
            return Err(IpcError::InvalidConfig(
                "supervisor shutdown_grace and session_token_ttl must be non-zero".to_string(),
            ));
        }
        Ok(())
    }
}

/// 单个受管插件的完整配置聚合。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PluginConfig {
    pub plugin_id: String,
    pub binary: PluginBinarySpec,
    pub privilege: PrivilegeMode,
    pub resources: ResourcePolicy,
    pub budgets: ProtocolBudgets,
    pub supervisor: SupervisorConfig,
}

impl PluginConfig {
    pub fn validate(&self) -> IpcResult<()> {
        validate_plugin_id(&self.plugin_id)?;
        self.binary.validate()?;
        self.privilege.validate()?;
        self.resources.validate()?;
        if matches!(self.privilege, PrivilegeMode::RestrictedCurrentUser) {
            validate_executable_outside_working_dir(
                &self.binary.executable,
                &self.resources.working_dir,
            )?;
        }
        self.budgets.validate()?;
        self.supervisor.validate()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_relative_and_parent_traversal_paths() {
        let rel = PluginBinarySpec::new("relative\\plugin.exe");
        assert!(rel.validate().is_err());

        let parent = PluginBinarySpec::new(r"C:\plugins\..\evil.exe");
        assert!(parent.validate().is_err());

        let abs = PluginBinarySpec::new(r"C:\plugins\echo.exe");
        assert!(abs.validate().is_ok());

        // 防 Low Integrity DLL 侧载：拒绝可执行文件位于可写 working_dir 内
        assert!(
            validate_executable_outside_working_dir(
                Path::new(r"C:\plugin-work\bin\echo.exe"),
                Path::new(r"C:\plugin-work")
            )
            .is_err()
        );
        assert!(
            validate_executable_outside_working_dir(
                Path::new(r"C:\plugins\echo.exe"),
                Path::new(r"C:\plugin-work")
            )
            .is_ok()
        );
    }

    #[test]
    fn rejects_forbidden_headers_and_strips_dynamic_connection_hop_by_hop() {
        let mut budgets = ProtocolBudgets::default();
        assert!(budgets.validate().is_ok());
        assert!(budgets.max_frame_bytes > budgets.max_body_bytes + budgets.max_header_bytes);

        for bad in [
            "Authorization",
            "x-api-key",
            "Cookie",
            "X-Kastron-Caller",
            "Trailer",
        ] {
            budgets.allowed_request_headers = vec![bad.to_string()];
            assert!(budgets.validate().is_err(), "{bad} must be rejected");
        }

        budgets.allowed_request_headers = vec!["content-type".into(), "x-trace-id".into()];
        assert!(budgets.validate().is_ok());

        let filtered = budgets.filter_request_headers([
            ("Authorization", "Bearer secret"),
            ("X-Api-Key", "k_123"),
            ("Cookie", "sid=abc"),
            ("X-Kastron-Internal", "1"),
            ("Connection", "x-trace-id, keep-alive"),
            ("Content-Type", "application/json"),
            ("X-Trace-Id", "tr-42"),
            ("User-Agent", "curl/8.0"),
        ]);
        // `x-trace-id` 被 `Connection` 动态声明为逐跳头，必须被剥离。
        assert_eq!(
            filtered,
            vec![("content-type".to_string(), "application/json".to_string())]
        );
    }

    #[test]
    fn validates_sid_rejects_broad_sids_and_enforces_hard_limits() {
        assert!(
            PrivilegeMode::ExternalLowPrivilegeSid {
                allowed_sid: "S-1-5-21-3623811015-3361044348-30300820-1013".into(),
            }
            .validate()
            .is_ok()
        );
        for broad in [
            "S-1-1-0",
            "S-1-5-7",
            "S-1-5-2",
            "S-1-5-11",
            "S-1-5-32-545",
            "S-1-5-32-544",
            "S-1-16-4096",
            "S-1-5-21-1)(A;;GA;;;WD",
        ] {
            assert!(
                PrivilegeMode::ExternalLowPrivilegeSid {
                    allowed_sid: broad.into(),
                }
                .validate()
                .is_err(),
                "{broad} must be rejected"
            );
        }

        let too_big = ProtocolBudgets {
            max_frame_bytes: HARD_MAX_FRAME_BYTES + 1,
            ..ProtocolBudgets::default()
        };
        assert!(too_big.validate().is_err());

        let too_many_inflight = ProtocolBudgets {
            max_inflight: HARD_MAX_INFLIGHT + 1,
            ..ProtocolBudgets::default()
        };
        assert!(too_many_inflight.validate().is_err());

        assert!(SupervisorConfig::default().validate().is_ok());
    }
}
