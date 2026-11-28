use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};

use kastron_cluster::{
    ClusterProtocolLimits, ClusterRevocationHub, ClusterTransportConfig, DEFAULT_CLOSE_GRACE,
    DEFAULT_STREAM_OPEN_TIMEOUT, MasterClusterConfig, MasterTlsConfig, NodeRole, RevocationReader,
    WorkerClusterConfig, WorkerTlsConfig, YamuxChannelConfig, validate_identifier,
};
use serde::{Deserialize, Serialize};

use crate::duration::{HumanBytes, HumanDuration};
use crate::error::{ConfigError, ConfigResult};
use crate::schema::core::validate_bounded_ms_timeout;

/// `kastron-cluster` 运行时 SPIFFE 唯一支持的信任域（对齐 `SPIFFE_PREFIX = "spiffe://kastron/"`）。
pub const REQUIRED_CLUSTER_TRUST_DOMAIN: &str = "kastron";

/// `[cluster].role` 集群节点角色。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClusterRoleChoice {
    Master,
    #[default]
    Worker,
}

impl ClusterRoleChoice {
    pub const fn to_node_role(self) -> NodeRole {
        match self {
            Self::Master => NodeRole::Master,
            Self::Worker => NodeRole::Worker,
        }
    }
}

/// `[cluster.transport.control_yamux]` / `[cluster.transport.data_yamux]` 单通道流与接收窗口预算。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct YamuxSectionConfig {
    pub max_num_streams: usize,
    pub max_connection_receive_window: HumanBytes,
    pub split_send_size: HumanBytes,
    pub open_queue_capacity: usize,
    pub inbound_queue_capacity: usize,
}

impl YamuxSectionConfig {
    pub fn control_default() -> Self {
        let d = YamuxChannelConfig::control_default();
        Self {
            max_num_streams: d.max_num_streams,
            max_connection_receive_window: HumanBytes::from_bytes(
                d.max_connection_receive_window as u64,
            ),
            split_send_size: HumanBytes::from_bytes(d.split_send_size as u64),
            open_queue_capacity: d.open_queue_capacity,
            inbound_queue_capacity: d.inbound_queue_capacity,
        }
    }

    pub fn data_default() -> Self {
        let d = YamuxChannelConfig::data_default();
        Self {
            max_num_streams: d.max_num_streams,
            max_connection_receive_window: HumanBytes::from_bytes(
                d.max_connection_receive_window as u64,
            ),
            split_send_size: HumanBytes::from_bytes(d.split_send_size as u64),
            open_queue_capacity: d.open_queue_capacity,
            inbound_queue_capacity: d.inbound_queue_capacity,
        }
    }

    pub fn to_yamux_channel_config(
        &self,
        channel_name: &str,
        open_timeout: HumanDuration,
        close_grace: HumanDuration,
    ) -> ConfigResult<YamuxChannelConfig> {
        let max_connection_receive_window = self
            .max_connection_receive_window
            .as_usize(&format!(
                "cluster.transport.{channel_name}.max_connection_receive_window"
            ))
            .map_err(|r| {
                ConfigError::validation(
                    "cluster.transport",
                    format!("{channel_name}.max_connection_receive_window"),
                    r,
                )
            })?;
        let split_send_size = self
            .split_send_size
            .as_usize(&format!("cluster.transport.{channel_name}.split_send_size"))
            .map_err(|r| {
                ConfigError::validation(
                    "cluster.transport",
                    format!("{channel_name}.split_send_size"),
                    r,
                )
            })?;
        let cfg = YamuxChannelConfig {
            max_num_streams: self.max_num_streams,
            max_connection_receive_window,
            split_send_size,
            open_queue_capacity: self.open_queue_capacity,
            inbound_queue_capacity: self.inbound_queue_capacity,
            open_timeout: open_timeout.as_duration(),
            close_grace: close_grace.as_duration(),
        };
        cfg.validate()
            .map_err(|err| ConfigError::conversion("cluster.transport", err.to_string()))?;
        Ok(cfg)
    }
}

/// `[cluster.protocol_limits]` 线协议帧、头与体预算。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ClusterProtocolLimitsSectionConfig {
    pub max_frame_bytes: HumanBytes,
    pub max_headers: usize,
    pub max_header_bytes: HumanBytes,
    pub max_body_bytes: HumanBytes,
}

impl Default for ClusterProtocolLimitsSectionConfig {
    fn default() -> Self {
        let d = ClusterProtocolLimits::default();
        Self {
            max_frame_bytes: HumanBytes::from_bytes(d.max_frame_bytes as u64),
            max_headers: d.max_headers,
            max_header_bytes: HumanBytes::from_bytes(d.max_header_bytes as u64),
            max_body_bytes: HumanBytes::from_bytes(d.max_body_bytes as u64),
        }
    }
}

impl ClusterProtocolLimitsSectionConfig {
    pub fn to_protocol_limits(&self) -> ConfigResult<ClusterProtocolLimits> {
        let max_frame_bytes = self
            .max_frame_bytes
            .as_usize("cluster.protocol_limits.max_frame_bytes")
            .map_err(|r| {
                ConfigError::validation("cluster.protocol_limits", "max_frame_bytes", r)
            })?;
        let max_header_bytes = self
            .max_header_bytes
            .as_usize("cluster.protocol_limits.max_header_bytes")
            .map_err(|r| {
                ConfigError::validation("cluster.protocol_limits", "max_header_bytes", r)
            })?;
        let max_body_bytes = self
            .max_body_bytes
            .as_usize("cluster.protocol_limits.max_body_bytes")
            .map_err(|r| ConfigError::validation("cluster.protocol_limits", "max_body_bytes", r))?;
        let limits = ClusterProtocolLimits {
            max_frame_bytes,
            max_headers: self.max_headers,
            max_header_bytes,
            max_body_bytes,
        };
        limits
            .validate()
            .map_err(|err| ConfigError::conversion("cluster.protocol_limits", err.to_string()))?;
        Ok(limits)
    }
}

/// `[cluster.transport]` 集群双通道传输与活性超时配置。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ClusterTransportSectionConfig {
    pub tcp_nodelay: bool,
    pub handshake_timeout: HumanDuration,
    pub heartbeat_interval: HumanDuration,
    pub heartbeat_timeout: HumanDuration,
    pub heartbeat_miss_limit: u32,
    pub lease_ttl: HumanDuration,
    pub reconnect_initial_backoff: HumanDuration,
    pub reconnect_max_backoff: HumanDuration,
    pub request_timeout: HumanDuration,
    pub stream_open_timeout: HumanDuration,
    pub close_grace: HumanDuration,
    pub control_yamux: YamuxSectionConfig,
    pub data_yamux: YamuxSectionConfig,
}

impl Default for ClusterTransportSectionConfig {
    fn default() -> Self {
        let d = ClusterTransportConfig::default();
        Self {
            tcp_nodelay: d.tcp_nodelay,
            handshake_timeout: HumanDuration::from_duration(d.handshake_timeout),
            heartbeat_interval: HumanDuration::from_duration(d.heartbeat_interval),
            heartbeat_timeout: HumanDuration::from_duration(d.heartbeat_timeout),
            heartbeat_miss_limit: d.heartbeat_miss_limit,
            lease_ttl: HumanDuration::from_duration(d.lease_ttl),
            reconnect_initial_backoff: HumanDuration::from_duration(d.reconnect_initial_backoff),
            reconnect_max_backoff: HumanDuration::from_duration(d.reconnect_max_backoff),
            request_timeout: HumanDuration::from_duration(d.default_request_timeout),
            stream_open_timeout: HumanDuration::from_duration(DEFAULT_STREAM_OPEN_TIMEOUT),
            close_grace: HumanDuration::from_duration(DEFAULT_CLOSE_GRACE),
            control_yamux: YamuxSectionConfig::control_default(),
            data_yamux: YamuxSectionConfig::data_default(),
        }
    }
}

impl ClusterTransportSectionConfig {
    pub fn to_cluster_transport_config(
        &self,
        protocol: ClusterProtocolLimits,
    ) -> ConfigResult<ClusterTransportConfig> {
        let _ = validate_bounded_ms_timeout(
            "cluster.transport",
            "handshake_timeout",
            self.handshake_timeout,
        )?;
        let hb_interval_ms = validate_bounded_ms_timeout(
            "cluster.transport",
            "heartbeat_interval",
            self.heartbeat_interval,
        )?;
        let _ = validate_bounded_ms_timeout(
            "cluster.transport",
            "heartbeat_timeout",
            self.heartbeat_timeout,
        )?;
        let lease_ttl_ms =
            validate_bounded_ms_timeout("cluster.transport", "lease_ttl", self.lease_ttl)?;
        if lease_ttl_ms <= hb_interval_ms {
            return Err(ConfigError::validation(
                "cluster.transport",
                "lease_ttl",
                "lease_ttl must strictly exceed heartbeat_interval at millisecond precision",
            ));
        }
        let backoff_init_ms = validate_bounded_ms_timeout(
            "cluster.transport",
            "reconnect_initial_backoff",
            self.reconnect_initial_backoff,
        )?;
        let backoff_max_ms = validate_bounded_ms_timeout(
            "cluster.transport",
            "reconnect_max_backoff",
            self.reconnect_max_backoff,
        )?;
        if backoff_max_ms < backoff_init_ms {
            return Err(ConfigError::validation(
                "cluster.transport",
                "reconnect_max_backoff",
                "must be >= reconnect_initial_backoff at millisecond precision",
            ));
        }
        let _ = validate_bounded_ms_timeout(
            "cluster.transport",
            "request_timeout",
            self.request_timeout,
        )?;
        let _ = validate_bounded_ms_timeout(
            "cluster.transport",
            "stream_open_timeout",
            self.stream_open_timeout,
        )?;
        let _ = validate_bounded_ms_timeout("cluster.transport", "close_grace", self.close_grace)?;

        let control = self.control_yamux.to_yamux_channel_config(
            "control_yamux",
            self.stream_open_timeout,
            self.close_grace,
        )?;
        let data = self.data_yamux.to_yamux_channel_config(
            "data_yamux",
            self.stream_open_timeout,
            self.close_grace,
        )?;
        let cfg = ClusterTransportConfig {
            protocol,
            control,
            data,
            tcp_nodelay: self.tcp_nodelay,
            handshake_timeout: self.handshake_timeout.as_duration(),
            heartbeat_interval: self.heartbeat_interval.as_duration(),
            heartbeat_timeout: self.heartbeat_timeout.as_duration(),
            heartbeat_miss_limit: self.heartbeat_miss_limit,
            lease_ttl: self.lease_ttl.as_duration(),
            default_request_timeout: self.request_timeout.as_duration(),
            reconnect_initial_backoff: self.reconnect_initial_backoff.as_duration(),
            reconnect_max_backoff: self.reconnect_max_backoff.as_duration(),
        };
        cfg.validate()
            .map_err(|err| ConfigError::conversion("cluster.transport", err.to_string()))?;
        Ok(cfg)
    }
}

/// `[cluster]` Master / Worker 反向隧道集群配置。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ClusterSectionConfig {
    pub enabled: bool,
    pub role: ClusterRoleChoice,
    pub trust_domain: String,
    pub env: String,
    pub node_group: String,
    pub node_id: String,
    pub control_bind_addr: Option<String>,
    pub data_bind_addr: Option<String>,
    pub master_control_addr: Option<String>,
    pub master_data_addr: Option<String>,
    pub cert_pem_path: Option<PathBuf>,
    pub key_pem_path: Option<PathBuf>,
    pub ca_pem_path: Option<PathBuf>,
    pub revocation_list_path: Option<PathBuf>,
    pub transport: ClusterTransportSectionConfig,
    pub protocol_limits: ClusterProtocolLimitsSectionConfig,
}

impl Default for ClusterSectionConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            role: ClusterRoleChoice::Worker,
            trust_domain: REQUIRED_CLUSTER_TRUST_DOMAIN.to_string(),
            env: "dev".to_string(),
            node_group: "default".to_string(),
            node_id: "node-01".to_string(),
            control_bind_addr: None,
            data_bind_addr: None,
            master_control_addr: None,
            master_data_addr: None,
            cert_pem_path: None,
            key_pem_path: None,
            ca_pem_path: None,
            revocation_list_path: None,
            transport: ClusterTransportSectionConfig::default(),
            protocol_limits: ClusterProtocolLimitsSectionConfig::default(),
        }
    }
}

impl ClusterSectionConfig {
    pub fn to_protocol_limits(&self) -> ConfigResult<ClusterProtocolLimits> {
        self.protocol_limits.to_protocol_limits()
    }

    pub fn to_transport_config(&self) -> ConfigResult<ClusterTransportConfig> {
        let protocol = self.to_protocol_limits()?;
        self.transport.to_cluster_transport_config(protocol)
    }

    /// 构造并校验 Master 角色运行时 [`MasterClusterConfig`]（接收调用方已加载的 mTLS 材料与可选跨代吊销中心）。
    pub fn to_master_cluster_config(
        &self,
        tls: MasterTlsConfig,
        revocation_hub: Option<ClusterRevocationHub>,
    ) -> ConfigResult<MasterClusterConfig> {
        if self.role != ClusterRoleChoice::Master {
            return Err(ConfigError::validation(
                "cluster",
                "role",
                "to_master_cluster_config requires cluster.role = \"master\"",
            ));
        }
        self.validate()?;
        if let Ok(resolved) = tls.resolved_environment() {
            if resolved != self.env {
                return Err(ConfigError::validation(
                    "cluster",
                    "env",
                    "TLS material environment does not match cluster.env",
                ));
            }
        }
        let ctrl_addr =
            parse_required_socket_addr("control_bind_addr", self.control_bind_addr.as_deref())?;
        let data_addr =
            parse_required_socket_addr("data_bind_addr", self.data_bind_addr.as_deref())?;
        let transport = self.to_transport_config()?;
        let mut cfg = MasterClusterConfig::new(
            ctrl_addr,
            data_addr,
            tls.with_expected_environment(self.env.clone()),
        )
        .with_transport(transport);
        if let Some(hub) = revocation_hub {
            cfg = cfg.with_revocation_hub(hub);
        }
        cfg.validate()
            .map_err(|_| ConfigError::conversion("cluster", "invalid MasterClusterConfig"))?;
        Ok(cfg)
    }

    /// 构造并校验 Worker 角色运行时 [`WorkerClusterConfig`]（接收调用方已加载的 mTLS 材料与可选吊销只读视图）。
    pub fn to_worker_cluster_config(
        &self,
        tls: WorkerTlsConfig,
        revocation_reader: Option<RevocationReader>,
    ) -> ConfigResult<WorkerClusterConfig> {
        if self.role != ClusterRoleChoice::Worker {
            return Err(ConfigError::validation(
                "cluster",
                "role",
                "to_worker_cluster_config requires cluster.role = \"worker\"",
            ));
        }
        self.validate()?;
        let master_ctrl =
            parse_required_socket_addr("master_control_addr", self.master_control_addr.as_deref())?;
        let master_data =
            parse_required_socket_addr("master_data_addr", self.master_data_addr.as_deref())?;
        let transport = self.to_transport_config()?;
        let mut prepared_tls = tls.with_expected_master_environment(self.env.clone());
        if let Some(reader) = revocation_reader {
            prepared_tls = prepared_tls.with_revocation_reader(reader);
        }
        let cfg =
            WorkerClusterConfig::new(master_ctrl, master_data, prepared_tls, self.node_id.clone())
                .with_transport(transport);
        cfg.validate()
            .map_err(|_| ConfigError::conversion("cluster", "invalid WorkerClusterConfig"))?;
        Ok(cfg)
    }

    pub fn validate(&self) -> ConfigResult<()> {
        if !self.enabled {
            return Ok(());
        }
        // 锁定到 kastron-cluster 实际 SPIFFE 信任域 `spiffe://kastron/`，防止配置接受运行时必拒的自定义域。
        if self.trust_domain != REQUIRED_CLUSTER_TRUST_DOMAIN {
            return Err(ConfigError::validation(
                "cluster",
                "trust_domain",
                format!(
                    "must be `{REQUIRED_CLUSTER_TRUST_DOMAIN}` to match kastron-cluster SPIFFE trust domain"
                ),
            ));
        }
        validate_identifier(&self.env, "cluster.env")
            .map_err(|err| ConfigError::validation("cluster", "env", err.to_string()))?;
        validate_identifier(&self.node_group, "cluster.node_group")
            .map_err(|err| ConfigError::validation("cluster", "node_group", err.to_string()))?;
        validate_identifier(&self.node_id, "cluster.node_id")
            .map_err(|err| ConfigError::validation("cluster", "node_id", err.to_string()))?;

        match self.role {
            ClusterRoleChoice::Master => {
                let ctrl = parse_required_socket_addr(
                    "control_bind_addr",
                    self.control_bind_addr.as_deref(),
                )?;
                let data =
                    parse_required_socket_addr("data_bind_addr", self.data_bind_addr.as_deref())?;
                if ctrl == data && ctrl.port() != 0 {
                    return Err(ConfigError::validation(
                        "cluster",
                        "data_bind_addr",
                        "control_bind_addr and data_bind_addr must be physically distinct ports",
                    ));
                }
            }
            ClusterRoleChoice::Worker => {
                // 零入站不变量：Worker 角色严禁配置入站监听端口。
                if self.control_bind_addr.is_some() || self.data_bind_addr.is_some() {
                    return Err(ConfigError::validation(
                        "cluster",
                        "control_bind_addr",
                        "worker role is strictly zero-inbound and must not set control_bind_addr or data_bind_addr",
                    ));
                }
                let _ = parse_required_socket_addr(
                    "master_control_addr",
                    self.master_control_addr.as_deref(),
                )?;
                let _ = parse_required_socket_addr(
                    "master_data_addr",
                    self.master_data_addr.as_deref(),
                )?;
            }
        }

        validate_required_safe_path("cert_pem_path", self.cert_pem_path.as_deref())?;
        validate_required_safe_path("key_pem_path", self.key_pem_path.as_deref())?;
        validate_required_safe_path("ca_pem_path", self.ca_pem_path.as_deref())?;
        if let Some(rev) = self.revocation_list_path.as_deref() {
            validate_safe_path("cluster", "revocation_list_path", rev)?;
        }

        let _ = self.to_transport_config()?;
        Ok(())
    }
}

fn parse_required_socket_addr(field: &str, raw: Option<&str>) -> ConfigResult<SocketAddr> {
    let s =
        raw.ok_or_else(|| ConfigError::validation("cluster", field, "is required when enabled"))?;
    s.parse::<SocketAddr>().map_err(|_| {
        ConfigError::validation("cluster", field, "must be a valid IP:port socket address")
    })
}

fn validate_required_safe_path(field: &str, path: Option<&Path>) -> ConfigResult<()> {
    let p =
        path.ok_or_else(|| ConfigError::validation("cluster", field, "is required when enabled"))?;
    validate_safe_path("cluster", field, p)
}

pub(crate) fn validate_safe_path(
    section: &'static str,
    field: &str,
    path: &Path,
) -> ConfigResult<()> {
    if path.as_os_str().is_empty() || path.to_string_lossy().trim().is_empty() {
        return Err(ConfigError::validation(section, field, "must not be empty"));
    }
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(ConfigError::validation(
            section,
            field,
            "must not contain parent directory (`..`) segments",
        ));
    }
    Ok(())
}
