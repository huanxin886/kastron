use std::time::Duration;

use crate::error::{WasmError, WasmResult};

/// 默认单个 WASM Component 字节大小上限（4 MiB）。
pub const DEFAULT_MAX_COMPONENT_BYTES: usize = 4 * 1024 * 1024;
/// 不可突破的单个 WASM Component 字节硬上限（16 MiB），防止编译器内存放大攻击。
pub const HARD_MAX_COMPONENT_BYTES: usize = 16 * 1024 * 1024;
pub const DEFAULT_MAX_CONCURRENT_COMPILES: usize = 2;
pub const HARD_MAX_CONCURRENT_COMPILES: usize = 16;
pub const DEFAULT_MAX_COMPILE_WAIT_QUEUE: usize = 16;
pub const HARD_MAX_COMPILE_WAIT_QUEUE: usize = 256;
pub const DEFAULT_MAX_COMPILE_QUEUED_BYTES: usize = 32 * 1024 * 1024;
pub const HARD_MAX_COMPILE_QUEUED_BYTES: usize = 512 * 1024 * 1024;
pub const DEFAULT_COMPILE_TIMEOUT: Duration = Duration::from_secs(10);
pub const HARD_MAX_COMPILE_TIMEOUT: Duration = Duration::from_secs(60);
pub const DEFAULT_MAX_CACHED_COMPONENTS: usize = 64;
pub const HARD_MAX_CACHED_COMPONENTS: usize = 1024;
pub const DEFAULT_MAX_CACHED_COMPONENT_BYTES: usize = 64 * 1024 * 1024;
pub const HARD_MAX_CACHED_COMPONENT_BYTES: usize = 1024 * 1024 * 1024;

pub const DEFAULT_MAX_CONCURRENT_INVOCATIONS: usize = 32;
pub const HARD_MAX_CONCURRENT_INVOCATIONS: usize = 1024;
pub const DEFAULT_MAX_WAIT_QUEUE: usize = 64;
pub const HARD_MAX_WAIT_QUEUE: usize = 4096;

pub const DEFAULT_MAX_MEMORY_BYTES: usize = 16 * 1024 * 1024;
pub const HARD_MAX_MEMORY_BYTES: usize = 256 * 1024 * 1024;
pub const DEFAULT_MAX_TABLE_ELEMENTS: usize = 1024;
pub const HARD_MAX_TABLE_ELEMENTS: usize = 65_536;
pub const DEFAULT_MAX_INSTANCES: usize = 8;
pub const HARD_MAX_INSTANCES: usize = 64;
pub const DEFAULT_MAX_TABLES: usize = 8;
pub const HARD_MAX_TABLES: usize = 64;
pub const DEFAULT_MAX_MEMORIES: usize = 4;
pub const HARD_MAX_MEMORIES: usize = 16;

pub const DEFAULT_MAX_HOST_ALLOC_BYTES: usize = 4 * 1024 * 1024;
pub const HARD_MAX_HOST_ALLOC_BYTES: usize = 64 * 1024 * 1024;
pub const DEFAULT_MAX_HOST_HANDLES: usize = 16;
pub const HARD_MAX_HOST_HANDLES: usize = 256;
pub const DEFAULT_MAX_HOST_IO_CALLS: usize = 8;
pub const HARD_MAX_HOST_IO_CALLS: usize = 128;
pub const DEFAULT_MAX_LOG_ENTRIES: usize = 32;
pub const HARD_MAX_LOG_ENTRIES: usize = 512;
pub const DEFAULT_MAX_LOG_BYTES: usize = 8 * 1024;
pub const HARD_MAX_LOG_BYTES: usize = 256 * 1024;
pub const DEFAULT_MAX_REQUEST_BODY_BYTES: usize = 1024 * 1024;
pub const HARD_MAX_REQUEST_BODY_BYTES: usize = 16 * 1024 * 1024;
pub const DEFAULT_MAX_RESPONSE_BODY_BYTES: usize = 1024 * 1024;
pub const HARD_MAX_RESPONSE_BODY_BYTES: usize = 16 * 1024 * 1024;
pub const DEFAULT_MAX_HEADERS: usize = 64;
pub const HARD_MAX_HEADERS: usize = 256;
pub const DEFAULT_MAX_HEADER_BYTES: usize = 16 * 1024;
pub const HARD_MAX_HEADER_BYTES: usize = 128 * 1024;

pub const DEFAULT_EPOCH_TICK_INTERVAL: Duration = Duration::from_millis(10);
pub const MIN_EPOCH_TICK_INTERVAL: Duration = Duration::from_millis(1);
pub const MAX_EPOCH_TICK_INTERVAL: Duration = Duration::from_secs(1);
pub const DEFAULT_INVOCATION_TIMEOUT: Duration = Duration::from_secs(5);
pub const HARD_MAX_INVOCATION_TIMEOUT: Duration = Duration::from_secs(60);
pub const DEFAULT_HOST_IO_CALL_TIMEOUT: Duration = Duration::from_secs(1);
pub const HARD_MAX_HOST_IO_CALL_TIMEOUT: Duration = Duration::from_secs(30);

/// 多租户隔离信任等级。
///
/// 进程内 WASM 仅用于可信组织内代码的安全沙箱隔离；
/// 不受信任的多租户代码面临推测执行侧信道与同进程编译器资源竞争风险，
/// 必须路由至受 OS 进程限额保护的隔离进程，严禁直接在宿主进程内编译或运行。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TenantTrustLevel {
    /// 经宿主审核的可信插件，允许在进程内无状态 WASM 沙箱中执行。
    TrustedInProcess,
    /// 不受信任的多租户插件，进程内 `WasmRuntime` 强制拒绝编译与执行。
    UntrustedMultiTenant,
}

/// Wasmtime 实例与线性内存分配策略。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum AllocationStrategy {
    /// 按需为每次调用动态分配内存与实例（低闲置内存占用）。
    #[default]
    OnDemand,
    /// 使用 Wasmtime `PoolingAllocationConfig` 预分配固定槽位池（低实例化延迟、强上界）。
    Pooling(PoolingConfig),
}

/// Wasmtime 池化分配器参数配置。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolingConfig {
    /// 并发 Component 实例池容量。
    pub total_component_instances: u32,
    /// 并发 Core 实例池容量。
    pub total_core_instances: u32,
    /// 并发线性内存槽位总数。
    pub total_memories: u32,
    /// 并发函数表槽位总数。
    pub total_tables: u32,
    /// 并发异步执行栈槽位总数。
    pub total_stacks: u32,
    /// 每个线性内存槽位允许的最大字节数。
    pub max_memory_size: usize,
    /// 每个函数表槽位允许的最大元素数。
    pub table_elements: usize,
    /// 单个 Component 允许的最大线性内存数。
    pub max_memories_per_component: u32,
    /// 单个 Component 允许的最大函数表数。
    pub max_tables_per_component: u32,
    /// 单个 Component 允许的最大 Core 实例数。
    pub max_core_instances_per_component: u32,
}

impl Default for PoolingConfig {
    fn default() -> Self {
        Self {
            total_component_instances: DEFAULT_MAX_CONCURRENT_INVOCATIONS as u32,
            total_core_instances: (DEFAULT_MAX_CONCURRENT_INVOCATIONS * 2) as u32,
            total_memories: (DEFAULT_MAX_CONCURRENT_INVOCATIONS * 2) as u32,
            total_tables: (DEFAULT_MAX_CONCURRENT_INVOCATIONS * 2) as u32,
            total_stacks: DEFAULT_MAX_CONCURRENT_INVOCATIONS as u32,
            max_memory_size: DEFAULT_MAX_MEMORY_BYTES,
            table_elements: DEFAULT_MAX_TABLE_ELEMENTS,
            max_memories_per_component: DEFAULT_MAX_MEMORIES as u32,
            max_tables_per_component: DEFAULT_MAX_TABLES as u32,
            max_core_instances_per_component: DEFAULT_MAX_INSTANCES as u32,
        }
    }
}

impl PoolingConfig {
    pub fn validate(&self) -> WasmResult<()> {
        check_nonzero_u32(
            "pooling.total_component_instances",
            self.total_component_instances,
            HARD_MAX_CONCURRENT_INVOCATIONS as u32,
        )?;
        check_nonzero_u32(
            "pooling.total_core_instances",
            self.total_core_instances,
            (HARD_MAX_CONCURRENT_INVOCATIONS * 4) as u32,
        )?;
        check_nonzero_u32(
            "pooling.total_memories",
            self.total_memories,
            (HARD_MAX_CONCURRENT_INVOCATIONS * 4) as u32,
        )?;
        check_nonzero_u32(
            "pooling.total_tables",
            self.total_tables,
            (HARD_MAX_CONCURRENT_INVOCATIONS * 4) as u32,
        )?;
        check_nonzero_u32(
            "pooling.total_stacks",
            self.total_stacks,
            HARD_MAX_CONCURRENT_INVOCATIONS as u32,
        )?;
        check_range_usize(
            "pooling.max_memory_size",
            self.max_memory_size,
            64 * 1024,
            HARD_MAX_MEMORY_BYTES,
        )?;
        check_range_usize(
            "pooling.table_elements",
            self.table_elements,
            1,
            HARD_MAX_TABLE_ELEMENTS,
        )?;
        check_nonzero_u32(
            "pooling.max_memories_per_component",
            self.max_memories_per_component,
            HARD_MAX_MEMORIES as u32,
        )?;
        check_nonzero_u32(
            "pooling.max_tables_per_component",
            self.max_tables_per_component,
            HARD_MAX_TABLES as u32,
        )?;
        check_nonzero_u32(
            "pooling.max_core_instances_per_component",
            self.max_core_instances_per_component,
            HARD_MAX_INSTANCES as u32,
        )?;
        Ok(())
    }
}

/// 六维资源与时间预算配置。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WasmResourceLimits {
    // 1. 编译与缓存预算
    pub max_component_bytes: usize,
    pub max_concurrent_compiles: usize,
    pub max_compile_wait_queue: usize,
    pub max_compile_queued_bytes: usize,
    pub compile_timeout: Duration,
    pub max_cached_components: usize,
    pub max_cached_component_bytes: usize,

    // 2. 执行并发预算
    pub max_concurrent_invocations: usize,
    pub max_wait_queue: usize,

    // 3. Guest 内存与表资源预算
    pub max_memory_bytes: usize,
    pub max_table_elements: usize,
    pub max_instances: usize,
    pub max_tables: usize,
    pub max_memories: usize,

    // 4 & 5. 宿主侧分配、句柄与 WIT I/O 边界预算
    pub max_host_alloc_bytes: usize,
    pub max_host_handles: usize,
    pub max_host_io_calls: usize,
    pub max_log_entries: usize,
    pub max_log_bytes: usize,
    pub max_request_body_bytes: usize,
    pub max_response_body_bytes: usize,
    pub max_headers: usize,
    pub max_header_bytes: usize,

    // 6. 时间与 Epoch 中断预算
    pub epoch_tick_interval: Duration,
    pub default_invocation_timeout: Duration,
    pub host_io_call_timeout: Duration,
}

impl Default for WasmResourceLimits {
    fn default() -> Self {
        Self {
            max_component_bytes: DEFAULT_MAX_COMPONENT_BYTES,
            max_concurrent_compiles: DEFAULT_MAX_CONCURRENT_COMPILES,
            max_compile_wait_queue: DEFAULT_MAX_COMPILE_WAIT_QUEUE,
            max_compile_queued_bytes: DEFAULT_MAX_COMPILE_QUEUED_BYTES,
            compile_timeout: DEFAULT_COMPILE_TIMEOUT,
            max_cached_components: DEFAULT_MAX_CACHED_COMPONENTS,
            max_cached_component_bytes: DEFAULT_MAX_CACHED_COMPONENT_BYTES,
            max_concurrent_invocations: DEFAULT_MAX_CONCURRENT_INVOCATIONS,
            max_wait_queue: DEFAULT_MAX_WAIT_QUEUE,
            max_memory_bytes: DEFAULT_MAX_MEMORY_BYTES,
            max_table_elements: DEFAULT_MAX_TABLE_ELEMENTS,
            max_instances: DEFAULT_MAX_INSTANCES,
            max_tables: DEFAULT_MAX_TABLES,
            max_memories: DEFAULT_MAX_MEMORIES,
            max_host_alloc_bytes: DEFAULT_MAX_HOST_ALLOC_BYTES,
            max_host_handles: DEFAULT_MAX_HOST_HANDLES,
            max_host_io_calls: DEFAULT_MAX_HOST_IO_CALLS,
            max_log_entries: DEFAULT_MAX_LOG_ENTRIES,
            max_log_bytes: DEFAULT_MAX_LOG_BYTES,
            max_request_body_bytes: DEFAULT_MAX_REQUEST_BODY_BYTES,
            max_response_body_bytes: DEFAULT_MAX_RESPONSE_BODY_BYTES,
            max_headers: DEFAULT_MAX_HEADERS,
            max_header_bytes: DEFAULT_MAX_HEADER_BYTES,
            epoch_tick_interval: DEFAULT_EPOCH_TICK_INTERVAL,
            default_invocation_timeout: DEFAULT_INVOCATION_TIMEOUT,
            host_io_call_timeout: DEFAULT_HOST_IO_CALL_TIMEOUT,
        }
    }
}

impl WasmResourceLimits {
    pub fn validate(&self) -> WasmResult<()> {
        check_range_usize(
            "max_component_bytes",
            self.max_component_bytes,
            1024,
            HARD_MAX_COMPONENT_BYTES,
        )?;
        check_range_usize(
            "max_concurrent_compiles",
            self.max_concurrent_compiles,
            1,
            HARD_MAX_CONCURRENT_COMPILES,
        )?;
        check_range_usize(
            "max_compile_wait_queue",
            self.max_compile_wait_queue,
            0,
            HARD_MAX_COMPILE_WAIT_QUEUE,
        )?;
        check_range_usize(
            "max_compile_queued_bytes",
            self.max_compile_queued_bytes,
            0,
            HARD_MAX_COMPILE_QUEUED_BYTES,
        )?;
        check_duration_range(
            "compile_timeout",
            self.compile_timeout,
            Duration::from_millis(10),
            HARD_MAX_COMPILE_TIMEOUT,
        )?;
        check_range_usize(
            "max_cached_components",
            self.max_cached_components,
            1,
            HARD_MAX_CACHED_COMPONENTS,
        )?;
        check_range_usize(
            "max_cached_component_bytes",
            self.max_cached_component_bytes,
            1024,
            HARD_MAX_CACHED_COMPONENT_BYTES,
        )?;
        check_range_usize(
            "max_concurrent_invocations",
            self.max_concurrent_invocations,
            1,
            HARD_MAX_CONCURRENT_INVOCATIONS,
        )?;
        check_range_usize(
            "max_wait_queue",
            self.max_wait_queue,
            0,
            HARD_MAX_WAIT_QUEUE,
        )?;
        check_range_usize(
            "max_memory_bytes",
            self.max_memory_bytes,
            64 * 1024,
            HARD_MAX_MEMORY_BYTES,
        )?;
        check_range_usize(
            "max_table_elements",
            self.max_table_elements,
            1,
            HARD_MAX_TABLE_ELEMENTS,
        )?;
        check_range_usize("max_instances", self.max_instances, 1, HARD_MAX_INSTANCES)?;
        check_range_usize("max_tables", self.max_tables, 1, HARD_MAX_TABLES)?;
        check_range_usize("max_memories", self.max_memories, 1, HARD_MAX_MEMORIES)?;
        check_range_usize(
            "max_host_alloc_bytes",
            self.max_host_alloc_bytes,
            1024,
            HARD_MAX_HOST_ALLOC_BYTES,
        )?;
        check_range_usize(
            "max_host_handles",
            self.max_host_handles,
            1,
            HARD_MAX_HOST_HANDLES,
        )?;
        check_range_usize(
            "max_host_io_calls",
            self.max_host_io_calls,
            0,
            HARD_MAX_HOST_IO_CALLS,
        )?;
        check_range_usize(
            "max_log_entries",
            self.max_log_entries,
            0,
            HARD_MAX_LOG_ENTRIES,
        )?;
        check_range_usize("max_log_bytes", self.max_log_bytes, 0, HARD_MAX_LOG_BYTES)?;
        check_range_usize(
            "max_request_body_bytes",
            self.max_request_body_bytes,
            0,
            HARD_MAX_REQUEST_BODY_BYTES,
        )?;
        check_range_usize(
            "max_response_body_bytes",
            self.max_response_body_bytes,
            0,
            HARD_MAX_RESPONSE_BODY_BYTES,
        )?;
        check_range_usize("max_headers", self.max_headers, 0, HARD_MAX_HEADERS)?;
        check_range_usize(
            "max_header_bytes",
            self.max_header_bytes,
            0,
            HARD_MAX_HEADER_BYTES,
        )?;
        check_duration_range(
            "epoch_tick_interval",
            self.epoch_tick_interval,
            MIN_EPOCH_TICK_INTERVAL,
            MAX_EPOCH_TICK_INTERVAL,
        )?;
        check_duration_range(
            "default_invocation_timeout",
            self.default_invocation_timeout,
            Duration::from_millis(5),
            HARD_MAX_INVOCATION_TIMEOUT,
        )?;
        check_duration_range(
            "host_io_call_timeout",
            self.host_io_call_timeout,
            Duration::from_millis(5),
            HARD_MAX_HOST_IO_CALL_TIMEOUT,
        )?;
        Ok(())
    }
}

/// 插件运行时顶层配置。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WasmRuntimeConfig {
    pub allocation_strategy: AllocationStrategy,
    pub limits: WasmResourceLimits,
    /// 是否默认允许插件响应携带 `Set-Cookie`（默认 `false` 防止污染宿主域会话）。
    pub allow_response_set_cookie: bool,
}

impl WasmRuntimeConfig {
    pub fn validate(&self) -> WasmResult<()> {
        self.limits.validate()?;
        if let AllocationStrategy::Pooling(pooling) = &self.allocation_strategy {
            pooling.validate()?;
            let max_conc = self.limits.max_concurrent_invocations;
            if (pooling.total_component_instances as usize) < max_conc {
                return Err(WasmError::InvalidConfig(
                    "pooling.total_component_instances must be >= limits.max_concurrent_invocations"
                        .to_string(),
                ));
            }
            if (pooling.total_stacks as usize) < max_conc {
                return Err(WasmError::InvalidConfig(
                    "pooling.total_stacks must be >= limits.max_concurrent_invocations".to_string(),
                ));
            }
            if (pooling.total_memories as usize) < max_conc {
                return Err(WasmError::InvalidConfig(
                    "pooling.total_memories must be >= limits.max_concurrent_invocations"
                        .to_string(),
                ));
            }
            if (pooling.total_tables as usize) < max_conc {
                return Err(WasmError::InvalidConfig(
                    "pooling.total_tables must be >= limits.max_concurrent_invocations".to_string(),
                ));
            }
            if pooling.max_memory_size < self.limits.max_memory_bytes {
                return Err(WasmError::InvalidConfig(
                    "pooling.max_memory_size must be >= limits.max_memory_bytes".to_string(),
                ));
            }
            if pooling.table_elements < self.limits.max_table_elements {
                return Err(WasmError::InvalidConfig(
                    "pooling.table_elements must be >= limits.max_table_elements".to_string(),
                ));
            }
        }
        Ok(())
    }
}

/// 宿主出站 HTTP 网络安全策略（默认禁止私有/回环网段及自动重定向，防 SSRF 与 DNS Rebinding）。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OutboundHttpPolicy {
    /// 是否允许连接私有 RFC1918、回环、链路本地、CGNAT、ULA、未指定、多播及 IPv4-mapped IPv6 地址（默认 `false`）。
    pub allow_private_ips: bool,
    /// 是否允许自动跟随 HTTP 重定向（默认 `false`）。
    pub allow_redirects: bool,
}

/// 单个插件的最小权限宿主能力授权集合（默认全拒绝）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PluginCapabilities {
    /// 是否允许写入受配额约束的宿主日志。
    pub allow_log: bool,
    /// 允许读取的 KV 键前缀白名单（空集合表示禁止一切 KV 读取）。
    pub allowed_kv_prefixes: Vec<String>,
    /// 是否允许发起受控宿主 HTTP 出站调用。
    pub allow_host_http: bool,
    /// 允许访问的目标主机名白名单（精确小写匹配，支持 `host` 或 `host:port`）。
    pub allowed_http_hosts: Vec<String>,
    /// 宿主出站 HTTP 的 IP 策略与重定向约束。
    pub http_policy: OutboundHttpPolicy,
    /// 是否允许查询当前 Unix 毫秒时间戳（未授权时宿主固定返回 `0`）。
    pub allow_clock: bool,
}

impl PluginCapabilities {
    /// 构造默认全拒绝的零权限集合。
    pub fn deny_all() -> Self {
        Self::default()
    }

    pub fn validate(&self) -> WasmResult<()> {
        for (idx, prefix) in self.allowed_kv_prefixes.iter().enumerate() {
            validate_kv_prefix(prefix).map_err(|reason| {
                WasmError::InvalidConfig(format!(
                    "invalid allowed_kv_prefixes entry at index {idx}: {reason}"
                ))
            })?;
        }
        for (idx, host) in self.allowed_http_hosts.iter().enumerate() {
            let trimmed = host.trim();
            if trimmed.is_empty()
                || trimmed.len() > 255
                || trimmed.contains('/')
                || trimmed.contains('@')
                || trimmed.contains('*')
                || trimmed.contains('?')
                || trimmed.contains('#')
                || trimmed.bytes().any(|b| b <= 0x20 || b >= 0x7F)
                || parse_allowed_host_entry(trimmed).is_none()
            {
                return Err(WasmError::InvalidConfig(format!(
                    "invalid allowed_http_hosts entry at index {idx}"
                )));
            }
        }
        Ok(())
    }

    /// 校验给定的 KV 键是否满足规范语法且命中显式授权前缀。
    pub fn is_kv_key_allowed(&self, key: &str) -> bool {
        if validate_kv_key(key).is_err() {
            return false;
        }
        self.allowed_kv_prefixes
            .iter()
            .any(|prefix| key.starts_with(prefix.as_str()))
    }

    /// 校验出站 HTTP URL 是否为允许的 `http`/`https` 方案、无 userinfo 且命中显式主机/端口白名单。
    ///
    /// 安全语义：
    /// - 不带端口的白名单条目（如 `"api.example.com"`）**仅放行该 scheme 的默认端口**（`http`=80、`https`=443）；
    /// - 访问非默认端口必须在 `allowed_http_hosts` 中显式声明 `host:port`（IPv6 为 `[addr]:port`）。
    pub fn is_http_url_allowed(&self, url: &str) -> bool {
        if !self.allow_host_http || self.allowed_http_hosts.is_empty() {
            return false;
        }
        let Ok(uri) = url.parse::<http::Uri>() else {
            return false;
        };
        let Some(scheme) = uri.scheme_str() else {
            return false;
        };
        if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
            return false;
        }
        let Some(authority) = uri.authority() else {
            return false;
        };
        if authority.as_str().contains('@') {
            return false;
        }
        let host_lower = authority
            .host()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase();
        let default_port = if scheme.eq_ignore_ascii_case("https") {
            443u16
        } else {
            80u16
        };
        let effective_port = authority.port_u16().unwrap_or(default_port);
        self.allowed_http_hosts.iter().any(|allowed| {
            let Some((allowed_host, allowed_port)) = parse_allowed_host_entry(allowed) else {
                return false;
            };
            if allowed_host != host_lower {
                return false;
            }
            match allowed_port {
                Some(port) => effective_port == port,
                None => effective_port == default_port,
            }
        })
    }
}

fn parse_allowed_host_entry(entry: &str) -> Option<(String, Option<u16>)> {
    let trimmed = entry.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let close = rest.find(']')?;
        let host = rest[..close].to_ascii_lowercase();
        if host.is_empty()
            || !host
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
        {
            return None;
        }
        let tail = &rest[close + 1..];
        if tail.is_empty() {
            return Some((host, None));
        }
        let port_str = tail.strip_prefix(':')?;
        let port = port_str.parse::<u16>().ok()?;
        if port == 0 {
            return None;
        }
        return Some((host, Some(port)));
    }

    let first_colon = trimmed.find(':');
    let last_colon = trimmed.rfind(':');
    match (first_colon, last_colon) {
        (None, None) => Some((trimmed.to_ascii_lowercase(), None)),
        // 单个 `:` 视为 `host:port`；多个 `:` 视为不带端口的裸 IPv6 地址。
        (Some(first), Some(last)) if first == last => {
            let host = trimmed[..first].to_ascii_lowercase();
            let port = trimmed[first + 1..].parse::<u16>().ok()?;
            if host.is_empty() || port == 0 {
                return None;
            }
            Some((host, Some(port)))
        }
        _ => {
            let host = trimmed.to_ascii_lowercase();
            if host
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
            {
                Some((host, None))
            } else {
                None
            }
        }
    }
}

/// 校验规范 KV 键语法。
///
/// 规则：1..=256 字节、仅允许可见 ASCII（0x21..=0x7E，排除空白与控制字符）、
/// 禁止反斜杠 `\`、百分号 `%`、首尾 `/`、连续 `//`、`..` 以及单独 `.` 路径段，
/// 杜绝不同后端在路径或命名空间归一化后出现授权绕过。
pub fn validate_kv_key(key: &str) -> Result<(), &'static str> {
    if key.is_empty() || key.len() > 256 {
        return Err("kv key length must be within 1..=256 bytes");
    }
    validate_kv_syntax_common(key, false)
}

/// 校验规范 KV 授权前缀语法（1..=128 字节，允许以单个 `/` 结尾表示命名空间前缀）。
pub fn validate_kv_prefix(prefix: &str) -> Result<(), &'static str> {
    if prefix.is_empty() || prefix.len() > 128 {
        return Err("kv prefix length must be within 1..=128 bytes");
    }
    validate_kv_syntax_common(prefix, true)
}

fn validate_kv_syntax_common(value: &str, allow_trailing_slash: bool) -> Result<(), &'static str> {
    if !value.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
        return Err("must contain only visible ASCII characters without whitespace");
    }
    if value.contains('\\') || value.contains('%') || value.contains("//") || value.contains("..") {
        return Err("must not contain '\\', '%', '//' or '..'");
    }
    if value.starts_with('/') {
        return Err("must not start with '/'");
    }
    if !allow_trailing_slash && value.ends_with('/') {
        return Err("must not end with '/'");
    }
    let check_str = if allow_trailing_slash {
        value.strip_suffix('/').unwrap_or(value)
    } else {
        value
    };
    if check_str.is_empty() {
        return Err("must not be bare '/'");
    }
    for segment in check_str.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err("must not contain empty, '.' or '..' path segments");
        }
    }
    Ok(())
}

/// 校验插件 ID 合法性（1..=64 字节，仅允许 ASCII 字母、数字、`.`、`_`、`-`）。
pub fn validate_plugin_id(plugin_id: &str) -> WasmResult<()> {
    if plugin_id.is_empty() || plugin_id.len() > 64 {
        return Err(WasmError::InvalidConfig(
            "plugin_id length must be between 1 and 64".to_string(),
        ));
    }
    if !plugin_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(WasmError::InvalidConfig(
            "plugin_id may only contain ASCII alphanumeric characters, '.', '_' or '-'".to_string(),
        ));
    }
    Ok(())
}

fn check_range_usize(name: &str, value: usize, min: usize, max: usize) -> WasmResult<()> {
    if value < min || value > max {
        return Err(WasmError::InvalidConfig(format!(
            "{name} ({value}) must be within {min}..={max}"
        )));
    }
    Ok(())
}

fn check_nonzero_u32(name: &str, value: u32, max: u32) -> WasmResult<()> {
    if value == 0 || value > max {
        return Err(WasmError::InvalidConfig(format!(
            "{name} ({value}) must be within 1..={max}"
        )));
    }
    Ok(())
}

fn check_duration_range(
    name: &str,
    value: Duration,
    min: Duration,
    max: Duration,
) -> WasmResult<()> {
    if value < min || value > max {
        return Err(WasmError::InvalidConfig(format!(
            "{name} ({}ms) must be within {}ms..={}ms",
            value.as_millis(),
            min.as_millis(),
            max.as_millis()
        )));
    }
    Ok(())
}
