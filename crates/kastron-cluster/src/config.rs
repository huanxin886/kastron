use std::time::Duration;

use crate::error::{ClusterError, ClusterResult};

/// 不可通过配置突破的全局硬上限，防止恶意配置引发 OOM、信号量溢出或 RSS 失控。
pub const HARD_MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;
/// 控制帧硬上限（64 KiB），防止大控制帧抢占内存或在分配前放大攻击面。
pub const HARD_MAX_CONTROL_FRAME_BYTES: usize = 64 * 1024;
pub const HARD_MAX_STREAMS: usize = 512;
pub const HARD_MAX_HEADERS: usize = 256;
pub const HARD_MAX_HEADER_BYTES: usize = 128 * 1024;
pub const HARD_MAX_BODY_BYTES: usize = 16 * 1024 * 1024;
pub const HARD_MAX_QUEUE_CAPACITY: usize = 1024;

/// 协议各字段独立硬上限，防止合法总帧长内由畸形超长单字段触发 CPU/内存放大。
pub const MAX_REQUEST_PATH_BYTES: usize = 4 * 1024;
pub const MAX_REQUEST_QUERY_BYTES: usize = 8 * 1024;
pub const MAX_CALLER_SCOPES: usize = 32;
pub const MAX_CALLER_FIELD_BYTES: usize = 256;
pub const MAX_ROUTE_BINDINGS: usize = 128;
pub const MAX_DRAIN_REASON_BYTES: usize = 512;

/// Yamux 每条流的最小接收窗口（256 KiB，对齐 yamux 0.14 初始流窗口）。
pub const YAMUX_MIN_STREAM_WINDOW: usize = 256 * 1024;
/// 单连接最大允许接收窗口硬上限（`HARD_MAX_STREAMS * 256 KiB = 128 MiB`）。
pub const HARD_MAX_CONN_RECEIVE_WINDOW: usize = HARD_MAX_STREAMS * YAMUX_MIN_STREAM_WINDOW;

/// 默认最大体大小（1 MiB）。
pub const DEFAULT_MAX_BODY_BYTES: usize = 1024 * 1024;
/// 默认最大帧大小（1 MiB + 64 KiB），确保满 1 MiB Body 加元数据和头信息仍可单帧通过。
pub const DEFAULT_MAX_FRAME_BYTES: usize = DEFAULT_MAX_BODY_BYTES + 64 * 1024;
pub const DEFAULT_MAX_HEADERS: usize = 64;
pub const DEFAULT_MAX_HEADER_BYTES: usize = 16 * 1024;

/// 控制通道冻结默认基线（来自 M2 `yamux-probe` 实测）。
pub const DEFAULT_CONTROL_MAX_STREAMS: usize = 16;
pub const DEFAULT_CONTROL_MAX_CONN_WINDOW: usize =
    DEFAULT_CONTROL_MAX_STREAMS * YAMUX_MIN_STREAM_WINDOW;

/// 业务通道冻结默认基线（来自 M2 `yamux-probe` 实测）。
pub const DEFAULT_DATA_MAX_STREAMS: usize = 64;
pub const DEFAULT_DATA_MAX_CONN_WINDOW: usize = DEFAULT_DATA_MAX_STREAMS * YAMUX_MIN_STREAM_WINDOW;

/// 单帧写入切片粒度（16 KiB），降低同通道子流间队头阻塞。
pub const DEFAULT_SPLIT_SEND_SIZE: usize = 16 * 1024;
pub const DEFAULT_OPEN_QUEUE_CAPACITY: usize = 64;
pub const DEFAULT_INBOUND_QUEUE_CAPACITY: usize = 64;

pub const DEFAULT_STREAM_OPEN_TIMEOUT: Duration = Duration::from_secs(2);
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
pub const DEFAULT_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(5);
pub const DEFAULT_HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(3);
pub const DEFAULT_HEARTBEAT_MISS_LIMIT: u32 = 3;
pub const DEFAULT_LEASE_TTL: Duration = Duration::from_secs(15);
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_CLOSE_GRACE: Duration = Duration::from_secs(3);
pub const DEFAULT_RECONNECT_INITIAL_BACKOFF: Duration = Duration::from_millis(500);
pub const DEFAULT_RECONNECT_MAX_BACKOFF: Duration = Duration::from_secs(30);

/// 校验集群标识符（`node_id`、`environment`、`session_id`）合法性。
///
/// 仅允许 1..=64 字节 ASCII 字母、数字、`.`、`_`、`-`，严禁路径穿越、空白或控制字符。
pub fn validate_identifier(value: &str, field: &str) -> ClusterResult<()> {
    if value.is_empty() || value.len() > 64 {
        return Err(ClusterError::InvalidConfig(format!(
            "{field} length must be between 1 and 64"
        )));
    }
    if value == "." || value == ".." || value.starts_with('.') || value.ends_with('.') {
        return Err(ClusterError::InvalidConfig(format!(
            "{field} cannot start/end with `.` or be a relative path segment"
        )));
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(ClusterError::InvalidConfig(format!(
            "{field} contains forbidden characters"
        )));
    }
    Ok(())
}

/// 线协议帧、头与请求/响应体资源预算。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClusterProtocolLimits {
    pub max_frame_bytes: usize,
    pub max_headers: usize,
    pub max_header_bytes: usize,
    pub max_body_bytes: usize,
}

impl Default for ClusterProtocolLimits {
    fn default() -> Self {
        Self {
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            max_headers: DEFAULT_MAX_HEADERS,
            max_header_bytes: DEFAULT_MAX_HEADER_BYTES,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
        }
    }
}

impl ClusterProtocolLimits {
    pub fn validate(&self) -> ClusterResult<()> {
        if self.max_frame_bytes < 1024 || self.max_frame_bytes > HARD_MAX_FRAME_BYTES {
            return Err(ClusterError::InvalidConfig(format!(
                "max_frame_bytes must be within 1024..={HARD_MAX_FRAME_BYTES}"
            )));
        }
        if self.max_headers == 0 || self.max_headers > HARD_MAX_HEADERS {
            return Err(ClusterError::InvalidConfig(format!(
                "max_headers must be within 1..={HARD_MAX_HEADERS}"
            )));
        }
        if self.max_header_bytes < 256
            || self.max_header_bytes > HARD_MAX_HEADER_BYTES
            || self.max_header_bytes > self.max_frame_bytes
        {
            return Err(ClusterError::InvalidConfig(format!(
                "max_header_bytes must be within 256..={} and <= max_frame_bytes",
                HARD_MAX_HEADER_BYTES
            )));
        }
        if self.max_body_bytes > HARD_MAX_BODY_BYTES || self.max_body_bytes > self.max_frame_bytes {
            return Err(ClusterError::InvalidConfig(
                "max_body_bytes must not exceed HARD_MAX_BODY_BYTES or max_frame_bytes".to_string(),
            ));
        }
        Ok(())
    }

    /// 在编解码入口强制钳制到不可突破的硬上限，防未校验配置触发超大内存分配。
    pub fn clamped(self) -> Self {
        let max_frame_bytes = self.max_frame_bytes.clamp(1024, HARD_MAX_FRAME_BYTES);
        Self {
            max_frame_bytes,
            max_headers: self.max_headers.clamp(1, HARD_MAX_HEADERS),
            max_header_bytes: self
                .max_header_bytes
                .clamp(256, HARD_MAX_HEADER_BYTES.min(max_frame_bytes)),
            max_body_bytes: self
                .max_body_bytes
                .min(HARD_MAX_BODY_BYTES)
                .min(max_frame_bytes),
        }
    }
}

/// 单条 Yamux 通道（控制通道或业务通道）的流数、窗口与队列预算。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct YamuxChannelConfig {
    pub max_num_streams: usize,
    pub max_connection_receive_window: usize,
    pub split_send_size: usize,
    pub open_queue_capacity: usize,
    pub inbound_queue_capacity: usize,
    pub open_timeout: Duration,
    pub close_grace: Duration,
}

impl YamuxChannelConfig {
    /// 控制通道默认配置：小流数（16）、4 MiB 接收窗口，物理独立不受业务大包队头阻塞。
    pub fn control_default() -> Self {
        Self {
            max_num_streams: DEFAULT_CONTROL_MAX_STREAMS,
            max_connection_receive_window: DEFAULT_CONTROL_MAX_CONN_WINDOW,
            split_send_size: DEFAULT_SPLIT_SEND_SIZE,
            open_queue_capacity: DEFAULT_OPEN_QUEUE_CAPACITY,
            inbound_queue_capacity: DEFAULT_INBOUND_QUEUE_CAPACITY,
            open_timeout: DEFAULT_STREAM_OPEN_TIMEOUT,
            close_grace: DEFAULT_CLOSE_GRACE,
        }
    }

    /// 业务通道默认配置：有界流数（64）与 16 MiB 接收窗口，封死慢读导致的单节点 RSS 膨胀。
    pub fn data_default() -> Self {
        Self {
            max_num_streams: DEFAULT_DATA_MAX_STREAMS,
            max_connection_receive_window: DEFAULT_DATA_MAX_CONN_WINDOW,
            split_send_size: DEFAULT_SPLIT_SEND_SIZE,
            open_queue_capacity: DEFAULT_OPEN_QUEUE_CAPACITY,
            inbound_queue_capacity: DEFAULT_INBOUND_QUEUE_CAPACITY,
            open_timeout: DEFAULT_STREAM_OPEN_TIMEOUT,
            close_grace: DEFAULT_CLOSE_GRACE,
        }
    }

    pub fn validate(&self) -> ClusterResult<()> {
        if self.max_num_streams == 0 || self.max_num_streams > HARD_MAX_STREAMS {
            return Err(ClusterError::InvalidConfig(format!(
                "max_num_streams must be within 1..={HARD_MAX_STREAMS}"
            )));
        }
        // yamux 0.14 要求连接级接收窗口至少能覆盖所有并发流的初始窗口（256 KiB * max_num_streams），
        // 否则流级信用分配不足或触发内部约束错误；同时严禁无界默认 1 GiB 窗口。
        let min_window = self.max_num_streams.saturating_mul(YAMUX_MIN_STREAM_WINDOW);
        if self.max_connection_receive_window < min_window
            || self.max_connection_receive_window > HARD_MAX_CONN_RECEIVE_WINDOW
        {
            return Err(ClusterError::InvalidConfig(format!(
                "max_connection_receive_window must be within {min_window}..={HARD_MAX_CONN_RECEIVE_WINDOW}"
            )));
        }
        if self.split_send_size < 1024 || self.split_send_size > 256 * 1024 {
            return Err(ClusterError::InvalidConfig(
                "split_send_size must be within 1024..=262144".to_string(),
            ));
        }
        if self.open_queue_capacity == 0 || self.open_queue_capacity > HARD_MAX_QUEUE_CAPACITY {
            return Err(ClusterError::InvalidConfig(format!(
                "open_queue_capacity must be within 1..={HARD_MAX_QUEUE_CAPACITY}"
            )));
        }
        if self.inbound_queue_capacity == 0 || self.inbound_queue_capacity > HARD_MAX_QUEUE_CAPACITY
        {
            return Err(ClusterError::InvalidConfig(format!(
                "inbound_queue_capacity must be within 1..={HARD_MAX_QUEUE_CAPACITY}"
            )));
        }
        if self.open_timeout.is_zero() || self.close_grace.is_zero() {
            return Err(ClusterError::InvalidConfig(
                "open_timeout and close_grace must be non-zero".to_string(),
            ));
        }
        Ok(())
    }

    /// 构造受控的 `yamux::Config`，显式封顶流数与连接接收窗口并开启半关闭后可读。
    pub fn to_yamux_config(&self) -> ClusterResult<yamux::Config> {
        self.validate()?;
        let mut cfg = yamux::Config::default();
        cfg.set_max_num_streams(self.max_num_streams)
            .set_max_connection_receive_window(Some(self.max_connection_receive_window))
            .set_split_send_size(self.split_send_size)
            .set_read_after_close(true);
        Ok(cfg)
    }
}

/// 集群双通道传输与会话活性配置聚合。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClusterTransportConfig {
    pub protocol: ClusterProtocolLimits,
    pub control: YamuxChannelConfig,
    pub data: YamuxChannelConfig,
    pub tcp_nodelay: bool,
    pub handshake_timeout: Duration,
    pub heartbeat_interval: Duration,
    pub heartbeat_timeout: Duration,
    pub heartbeat_miss_limit: u32,
    pub lease_ttl: Duration,
    pub default_request_timeout: Duration,
    pub reconnect_initial_backoff: Duration,
    pub reconnect_max_backoff: Duration,
}

impl Default for ClusterTransportConfig {
    fn default() -> Self {
        Self {
            protocol: ClusterProtocolLimits::default(),
            control: YamuxChannelConfig::control_default(),
            data: YamuxChannelConfig::data_default(),
            tcp_nodelay: true,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            heartbeat_interval: DEFAULT_HEARTBEAT_INTERVAL,
            heartbeat_timeout: DEFAULT_HEARTBEAT_TIMEOUT,
            heartbeat_miss_limit: DEFAULT_HEARTBEAT_MISS_LIMIT,
            lease_ttl: DEFAULT_LEASE_TTL,
            default_request_timeout: DEFAULT_REQUEST_TIMEOUT,
            reconnect_initial_backoff: DEFAULT_RECONNECT_INITIAL_BACKOFF,
            reconnect_max_backoff: DEFAULT_RECONNECT_MAX_BACKOFF,
        }
    }
}

impl ClusterTransportConfig {
    pub fn validate(&self) -> ClusterResult<()> {
        self.protocol.validate()?;
        self.control.validate()?;
        self.data.validate()?;
        if self.handshake_timeout.is_zero() || self.default_request_timeout.is_zero() {
            return Err(ClusterError::InvalidConfig(
                "handshake_timeout and default_request_timeout must be non-zero".to_string(),
            ));
        }
        if self.heartbeat_interval.is_zero()
            || self.heartbeat_timeout.is_zero()
            || self.heartbeat_miss_limit == 0
        {
            return Err(ClusterError::InvalidConfig(
                "heartbeat parameters must be non-zero".to_string(),
            ));
        }
        if self.lease_ttl <= self.heartbeat_interval {
            return Err(ClusterError::InvalidConfig(
                "lease_ttl must exceed heartbeat_interval".to_string(),
            ));
        }
        if self.reconnect_initial_backoff.is_zero()
            || self.reconnect_max_backoff < self.reconnect_initial_backoff
        {
            return Err(ClusterError::InvalidConfig(
                "reconnect backoff bounds are invalid".to_string(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_configs_are_valid_and_enforce_hard_limits() {
        let cfg = ClusterTransportConfig::default();
        assert!(cfg.validate().is_ok());
        assert!(
            cfg.protocol.max_frame_bytes
                > cfg.protocol.max_body_bytes + cfg.protocol.max_header_bytes
        );

        let bad_frame = ClusterProtocolLimits {
            max_frame_bytes: HARD_MAX_FRAME_BYTES + 1,
            ..ClusterProtocolLimits::default()
        };
        assert!(bad_frame.validate().is_err());

        let bad_headers = ClusterProtocolLimits {
            max_headers: HARD_MAX_HEADERS + 1,
            ..ClusterProtocolLimits::default()
        };
        assert!(bad_headers.validate().is_err());

        let bad_streams = YamuxChannelConfig {
            max_num_streams: HARD_MAX_STREAMS + 1,
            ..YamuxChannelConfig::data_default()
        };
        assert!(bad_streams.validate().is_err());

        let bad_window = YamuxChannelConfig {
            max_num_streams: 8,
            max_connection_receive_window: 256 * 1024,
            ..YamuxChannelConfig::control_default()
        };
        assert!(bad_window.validate().is_err());

        assert!(validate_identifier("worker-01.prod_a", "node_id").is_ok());
        for bad in ["", ".", "..", ".leading", "trailing.", "a/b", "a b", "a\0b"] {
            assert!(
                validate_identifier(bad, "node_id").is_err(),
                "{bad} must fail"
            );
        }
    }
}
