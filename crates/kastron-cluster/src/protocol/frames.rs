use bytes::Bytes;
use kastron::VerifiedCaller;
use serde::{Deserialize, Serialize};

use crate::error::{ClusterError, ClusterResult};
use crate::identity::{ChannelKind, NodeIdentity};

/// 集群二进制帧魔数（ASCII `"KRCL"` = Kastron Cluster）。
pub const CLUSTER_MAGIC: [u8; 4] = *b"KRCL";

/// 冻结的集群 v1 线协议版本号。
pub const CLUSTER_PROTOCOL_VERSION: u16 = 1;

/// 固定 20 字节二进制帧头长度：
/// `magic(4) + version(2) + frame_type(1) + flags(1) + stream_or_req_id(8) + payload_len(4)`。
pub const FRAME_HEADER_LEN: usize = 20;

/// 帧类型字节标识（控制帧 `1..=7` 与业务帧 `16..=18` 编号严格隔离）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum FrameType {
    SessionBind = 1,
    SessionActivate = 2,
    Heartbeat = 3,
    HeartbeatAck = 4,
    DrainNode = 5,
    ResumeNode = 6,
    SessionClose = 7,
    TunnelRequest = 16,
    TunnelResponse = 17,
    TunnelCancel = 18,
}

impl FrameType {
    pub fn from_byte(byte: u8) -> ClusterResult<Self> {
        match byte {
            1 => Ok(Self::SessionBind),
            2 => Ok(Self::SessionActivate),
            3 => Ok(Self::Heartbeat),
            4 => Ok(Self::HeartbeatAck),
            5 => Ok(Self::DrainNode),
            6 => Ok(Self::ResumeNode),
            7 => Ok(Self::SessionClose),
            16 => Ok(Self::TunnelRequest),
            17 => Ok(Self::TunnelResponse),
            18 => Ok(Self::TunnelCancel),
            other => Err(ClusterError::ProtocolViolation(format!(
                "unknown cluster frame type byte: {other}"
            ))),
        }
    }

    pub fn is_control(self) -> bool {
        matches!(
            self,
            Self::SessionBind
                | Self::SessionActivate
                | Self::Heartbeat
                | Self::HeartbeatAck
                | Self::DrainNode
                | Self::ResumeNode
                | Self::SessionClose
        )
    }

    pub fn is_data(self) -> bool {
        matches!(
            self,
            Self::TunnelRequest | Self::TunnelResponse | Self::TunnelCancel
        )
    }
}

/// Worker 在 `SessionBind` 中声明的静态路由挂载项（仅路由绑定，绝不含模块部署/启停控制）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteBinding {
    pub prefix: String,
    pub methods: Vec<String>,
    pub weight: u16,
    pub max_inflight: u32,
}

/// 会话关闭原因枚举。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloseReason {
    GracefulShutdown,
    LeaseExpired,
    HeartbeatTimeout,
    CertRevoked,
    ProtocolError,
    Superseded,
    Drained,
}

/// 透传给 Worker 的最小只读已验证调用方快照。
///
/// 仅携带经 Master `AuthGate` 验证的 `subject`/`scheme`/`scopes`，绝不携带原始密钥或自定义敏感属性。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelCaller {
    pub subject: String,
    pub scheme: String,
    pub scopes: Vec<String>,
}

impl TunnelCaller {
    pub fn from_verified_caller(caller: &VerifiedCaller) -> Self {
        Self {
            subject: caller.subject().to_string(),
            scheme: caller.scheme().to_string(),
            scopes: caller.scopes().to_vec(),
        }
    }
}

/// 业务隧道在途请求取消原因。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TunnelCancelReason {
    ClientDisconnected,
    DeadlineExceeded,
    MasterShutdown,
    NodeDraining,
    Superseded,
}

/// 冻结的 v1 控制通道帧枚举。
///
/// 严格限定在会话绑定、激活、心跳、摘流/恢复与会话关闭 7 种控制语义，
/// 明确不包含任何远程模块加载、启停或部署指令（边界严禁越界至 M7）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ControlFrame {
    SessionBind {
        session_id: String,
        channel: ChannelKind,
        declared_node_id: String,
        route_version: u64,
        routes: Vec<RouteBinding>,
        max_data_streams: u32,
        max_frame_bytes: u32,
    },
    SessionActivate {
        session_id: String,
        accepted_route_version: u64,
        heartbeat_interval_ms: u64,
        lease_ttl_ms: u64,
    },
    Heartbeat {
        session_id: String,
        nonce: u64,
        observed_inflight: u32,
        /// 节点自报 CPU 仅作观测指标，严禁直接替代 Master 实测调度决策。
        cpu_milli: Option<u32>,
    },
    HeartbeatAck {
        session_id: String,
        nonce: u64,
    },
    DrainNode {
        session_id: String,
        reason: String,
    },
    ResumeNode {
        session_id: String,
    },
    SessionClose {
        session_id: String,
        reason: CloseReason,
    },
}

impl ControlFrame {
    pub fn frame_type(&self) -> FrameType {
        match self {
            Self::SessionBind { .. } => FrameType::SessionBind,
            Self::SessionActivate { .. } => FrameType::SessionActivate,
            Self::Heartbeat { .. } => FrameType::Heartbeat,
            Self::HeartbeatAck { .. } => FrameType::HeartbeatAck,
            Self::DrainNode { .. } => FrameType::DrainNode,
            Self::ResumeNode { .. } => FrameType::ResumeNode,
            Self::SessionClose { .. } => FrameType::SessionClose,
        }
    }

    pub fn stream_or_req_id(&self) -> u64 {
        match self {
            Self::Heartbeat { nonce, .. } | Self::HeartbeatAck { nonce, .. } => *nonce,
            Self::SessionBind { .. }
            | Self::SessionActivate { .. }
            | Self::DrainNode { .. }
            | Self::ResumeNode { .. }
            | Self::SessionClose { .. } => 0,
        }
    }

    pub fn session_id(&self) -> &str {
        match self {
            Self::SessionBind { session_id, .. }
            | Self::SessionActivate { session_id, .. }
            | Self::Heartbeat { session_id, .. }
            | Self::HeartbeatAck { session_id, .. }
            | Self::DrainNode { session_id, .. }
            | Self::ResumeNode { session_id }
            | Self::SessionClose { session_id, .. } => session_id,
        }
    }

    /// 强校 `SessionBind` 中自报的 `declared_node_id` 必须与 mTLS 证书提取的权威 `NodeIdentity` 完全一致。
    pub fn verify_bind_identity(&self, cert_identity: &NodeIdentity) -> ClusterResult<()> {
        match self {
            Self::SessionBind {
                declared_node_id, ..
            } => cert_identity.verify_declared_node_id(declared_node_id),
            _ => Err(ClusterError::ProtocolViolation(
                "verify_bind_identity requires SessionBind frame".to_string(),
            )),
        }
    }
}

/// 冻结的 v1 L1 有限请求/响应业务隧道帧枚举。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DataFrame {
    TunnelRequest {
        request_id: u64,
        method: String,
        path: String,
        query: Option<String>,
        headers: Vec<(String, String)>,
        body: Bytes,
        caller: Option<TunnelCaller>,
        deadline_ms: u64,
        idempotent: bool,
    },
    TunnelResponse {
        request_id: u64,
        status: u16,
        headers: Vec<(String, String)>,
        body: Bytes,
    },
    TunnelCancel {
        request_id: u64,
        reason: TunnelCancelReason,
    },
}

impl DataFrame {
    pub fn frame_type(&self) -> FrameType {
        match self {
            Self::TunnelRequest { .. } => FrameType::TunnelRequest,
            Self::TunnelResponse { .. } => FrameType::TunnelResponse,
            Self::TunnelCancel { .. } => FrameType::TunnelCancel,
        }
    }

    pub fn request_id(&self) -> u64 {
        match self {
            Self::TunnelRequest { request_id, .. }
            | Self::TunnelResponse { request_id, .. }
            | Self::TunnelCancel { request_id, .. } => *request_id,
        }
    }
}
