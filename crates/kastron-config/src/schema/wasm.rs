use kastron_plugin_wasm::{
    AllocationStrategy, OutboundHttpPolicy, PluginCapabilities, PoolingConfig, WasmResourceLimits,
    WasmRuntimeConfig,
};
use serde::{Deserialize, Serialize};

use crate::duration::{HumanBytes, HumanDuration};
use crate::error::{ConfigError, ConfigResult};

/// `[wasm].allocation_strategy` 分配策略选择。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WasmAllocationStrategyKind {
    #[default]
    OnDemand,
    Pooling,
}

/// `[wasm.pooling]` Wasmtime 池化分配器槽位配置。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WasmPoolingSectionConfig {
    pub total_component_instances: u32,
    pub total_core_instances: u32,
    pub total_memories: u32,
    pub total_tables: u32,
    pub total_stacks: u32,
    pub max_memory_size: HumanBytes,
    pub table_elements: usize,
    pub max_memories_per_component: u32,
    pub max_tables_per_component: u32,
    pub max_core_instances_per_component: u32,
}

impl Default for WasmPoolingSectionConfig {
    fn default() -> Self {
        let d = PoolingConfig::default();
        Self {
            total_component_instances: d.total_component_instances,
            total_core_instances: d.total_core_instances,
            total_memories: d.total_memories,
            total_tables: d.total_tables,
            total_stacks: d.total_stacks,
            max_memory_size: HumanBytes::from_bytes(d.max_memory_size as u64),
            table_elements: d.table_elements,
            max_memories_per_component: d.max_memories_per_component,
            max_tables_per_component: d.max_tables_per_component,
            max_core_instances_per_component: d.max_core_instances_per_component,
        }
    }
}

impl WasmPoolingSectionConfig {
    pub fn to_pooling_config(&self) -> ConfigResult<PoolingConfig> {
        let max_memory_size = self
            .max_memory_size
            .as_usize("wasm.pooling.max_memory_size")
            .map_err(|reason| ConfigError::validation("wasm.pooling", "max_memory_size", reason))?;
        let cfg = PoolingConfig {
            total_component_instances: self.total_component_instances,
            total_core_instances: self.total_core_instances,
            total_memories: self.total_memories,
            total_tables: self.total_tables,
            total_stacks: self.total_stacks,
            max_memory_size,
            table_elements: self.table_elements,
            max_memories_per_component: self.max_memories_per_component,
            max_tables_per_component: self.max_tables_per_component,
            max_core_instances_per_component: self.max_core_instances_per_component,
        };
        cfg.validate()
            .map_err(|err| ConfigError::conversion("wasm.pooling", err.to_string()))?;
        Ok(cfg)
    }
}

/// `[wasm.limits]` 六维资源与时间预算配置。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WasmLimitsSectionConfig {
    pub max_component_bytes: HumanBytes,
    pub max_concurrent_compiles: usize,
    pub max_compile_wait_queue: usize,
    pub max_compile_queued_bytes: HumanBytes,
    pub compile_timeout: HumanDuration,
    pub max_cached_components: usize,
    pub max_cached_component_bytes: HumanBytes,
    pub max_concurrent_invocations: usize,
    pub max_wait_queue: usize,
    pub max_memory_bytes: HumanBytes,
    pub max_table_elements: usize,
    pub max_instances: usize,
    pub max_tables: usize,
    pub max_memories: usize,
    pub max_host_alloc_bytes: HumanBytes,
    pub max_host_handles: usize,
    pub max_host_io_calls: usize,
    pub max_log_entries: usize,
    pub max_log_bytes: HumanBytes,
    pub max_request_body_bytes: HumanBytes,
    pub max_response_body_bytes: HumanBytes,
    pub max_headers: usize,
    pub max_header_bytes: HumanBytes,
    pub epoch_tick_interval: HumanDuration,
    pub default_invocation_timeout: HumanDuration,
    pub host_io_call_timeout: HumanDuration,
}

impl Default for WasmLimitsSectionConfig {
    fn default() -> Self {
        let d = WasmResourceLimits::default();
        Self {
            max_component_bytes: HumanBytes::from_bytes(d.max_component_bytes as u64),
            max_concurrent_compiles: d.max_concurrent_compiles,
            max_compile_wait_queue: d.max_compile_wait_queue,
            max_compile_queued_bytes: HumanBytes::from_bytes(d.max_compile_queued_bytes as u64),
            compile_timeout: HumanDuration::from_duration(d.compile_timeout),
            max_cached_components: d.max_cached_components,
            max_cached_component_bytes: HumanBytes::from_bytes(d.max_cached_component_bytes as u64),
            max_concurrent_invocations: d.max_concurrent_invocations,
            max_wait_queue: d.max_wait_queue,
            max_memory_bytes: HumanBytes::from_bytes(d.max_memory_bytes as u64),
            max_table_elements: d.max_table_elements,
            max_instances: d.max_instances,
            max_tables: d.max_tables,
            max_memories: d.max_memories,
            max_host_alloc_bytes: HumanBytes::from_bytes(d.max_host_alloc_bytes as u64),
            max_host_handles: d.max_host_handles,
            max_host_io_calls: d.max_host_io_calls,
            max_log_entries: d.max_log_entries,
            max_log_bytes: HumanBytes::from_bytes(d.max_log_bytes as u64),
            max_request_body_bytes: HumanBytes::from_bytes(d.max_request_body_bytes as u64),
            max_response_body_bytes: HumanBytes::from_bytes(d.max_response_body_bytes as u64),
            max_headers: d.max_headers,
            max_header_bytes: HumanBytes::from_bytes(d.max_header_bytes as u64),
            epoch_tick_interval: HumanDuration::from_duration(d.epoch_tick_interval),
            default_invocation_timeout: HumanDuration::from_duration(d.default_invocation_timeout),
            host_io_call_timeout: HumanDuration::from_duration(d.host_io_call_timeout),
        }
    }
}

impl WasmLimitsSectionConfig {
    pub fn to_resource_limits(&self) -> ConfigResult<WasmResourceLimits> {
        let to_usize = |field: &str, b: HumanBytes| -> ConfigResult<usize> {
            b.as_usize(field)
                .map_err(|reason| ConfigError::validation("wasm.limits", field, reason))
        };

        let limits = WasmResourceLimits {
            max_component_bytes: to_usize("max_component_bytes", self.max_component_bytes)?,
            max_concurrent_compiles: self.max_concurrent_compiles,
            max_compile_wait_queue: self.max_compile_wait_queue,
            max_compile_queued_bytes: to_usize(
                "max_compile_queued_bytes",
                self.max_compile_queued_bytes,
            )?,
            compile_timeout: self.compile_timeout.as_duration(),
            max_cached_components: self.max_cached_components,
            max_cached_component_bytes: to_usize(
                "max_cached_component_bytes",
                self.max_cached_component_bytes,
            )?,
            max_concurrent_invocations: self.max_concurrent_invocations,
            max_wait_queue: self.max_wait_queue,
            max_memory_bytes: to_usize("max_memory_bytes", self.max_memory_bytes)?,
            max_table_elements: self.max_table_elements,
            max_instances: self.max_instances,
            max_tables: self.max_tables,
            max_memories: self.max_memories,
            max_host_alloc_bytes: to_usize("max_host_alloc_bytes", self.max_host_alloc_bytes)?,
            max_host_handles: self.max_host_handles,
            max_host_io_calls: self.max_host_io_calls,
            max_log_entries: self.max_log_entries,
            max_log_bytes: to_usize("max_log_bytes", self.max_log_bytes)?,
            max_request_body_bytes: to_usize(
                "max_request_body_bytes",
                self.max_request_body_bytes,
            )?,
            max_response_body_bytes: to_usize(
                "max_response_body_bytes",
                self.max_response_body_bytes,
            )?,
            max_headers: self.max_headers,
            max_header_bytes: to_usize("max_header_bytes", self.max_header_bytes)?,
            epoch_tick_interval: self.epoch_tick_interval.as_duration(),
            default_invocation_timeout: self.default_invocation_timeout.as_duration(),
            host_io_call_timeout: self.host_io_call_timeout.as_duration(),
        };
        limits
            .validate()
            .map_err(|err| ConfigError::conversion("wasm.limits", err.to_string()))?;
        Ok(limits)
    }
}

/// `[wasm.default_capabilities]` 插件默认最小权限宿主能力集合（默认全拒绝）。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WasmCapabilitiesSectionConfig {
    pub allow_log: bool,
    pub allow_clock: bool,
    pub allowed_kv_prefixes: Vec<String>,
    pub allow_host_http: bool,
    pub allowed_http_hosts: Vec<String>,
    pub allow_private_ips: bool,
    pub allow_redirects: bool,
}

impl WasmCapabilitiesSectionConfig {
    pub fn to_plugin_capabilities(&self) -> ConfigResult<PluginCapabilities> {
        let caps = PluginCapabilities {
            allow_log: self.allow_log,
            allowed_kv_prefixes: self.allowed_kv_prefixes.clone(),
            allow_host_http: self.allow_host_http,
            allowed_http_hosts: self.allowed_http_hosts.clone(),
            http_policy: OutboundHttpPolicy {
                allow_private_ips: self.allow_private_ips,
                allow_redirects: self.allow_redirects,
            },
            allow_clock: self.allow_clock,
        };
        caps.validate()
            .map_err(|err| ConfigError::conversion("wasm.default_capabilities", err.to_string()))?;
        Ok(caps)
    }
}

/// `[wasm]` 无状态 WebAssembly Component 沙箱运行时配置。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WasmSectionConfig {
    pub enabled: bool,
    pub allocation_strategy: WasmAllocationStrategyKind,
    pub pooling: WasmPoolingSectionConfig,
    pub allow_response_set_cookie: bool,
    pub limits: WasmLimitsSectionConfig,
    pub default_capabilities: WasmCapabilitiesSectionConfig,
}

impl WasmSectionConfig {
    pub fn to_wasm_runtime_config(&self) -> ConfigResult<WasmRuntimeConfig> {
        let limits = self.limits.to_resource_limits()?;
        let allocation_strategy = match self.allocation_strategy {
            WasmAllocationStrategyKind::OnDemand => AllocationStrategy::OnDemand,
            WasmAllocationStrategyKind::Pooling => {
                AllocationStrategy::Pooling(self.pooling.to_pooling_config()?)
            }
        };
        let cfg = WasmRuntimeConfig {
            allocation_strategy,
            limits,
            allow_response_set_cookie: self.allow_response_set_cookie,
        };
        cfg.validate()
            .map_err(|err| ConfigError::conversion("wasm", err.to_string()))?;
        Ok(cfg)
    }

    pub fn to_default_capabilities(&self) -> ConfigResult<PluginCapabilities> {
        self.default_capabilities.to_plugin_capabilities()
    }

    pub fn validate(&self) -> ConfigResult<()> {
        if !self.enabled {
            return Ok(());
        }
        let _ = self.to_wasm_runtime_config()?;
        let _ = self.to_default_capabilities()?;
        Ok(())
    }
}
