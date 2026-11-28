//! Kastron M4 `kastron-cluster` 受管主子机集群：身份层、冻结 v1 二进制线协议、非阻塞双通道
//! Yamux 传输层、独立节点目录与跨代唯一吊销中心、Master 隧道网关与零入站 Worker 客户端。
//!
//! 本 crate 全量强制 `#![forbid(unsafe_code)]` 且兼容 MSRV 1.85.0。

#![forbid(unsafe_code)]

pub mod config;
pub mod directory;
pub mod error;
pub mod identity;
pub mod master;
pub mod protocol;
pub mod transport;
pub mod worker;

pub use crate::config::{
    ClusterProtocolLimits, ClusterTransportConfig, DEFAULT_CLOSE_GRACE,
    DEFAULT_CONTROL_MAX_CONN_WINDOW, DEFAULT_CONTROL_MAX_STREAMS, DEFAULT_DATA_MAX_CONN_WINDOW,
    DEFAULT_DATA_MAX_STREAMS, DEFAULT_HANDSHAKE_TIMEOUT, DEFAULT_HEARTBEAT_INTERVAL,
    DEFAULT_HEARTBEAT_MISS_LIMIT, DEFAULT_HEARTBEAT_TIMEOUT, DEFAULT_INBOUND_QUEUE_CAPACITY,
    DEFAULT_LEASE_TTL, DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_FRAME_BYTES, DEFAULT_MAX_HEADER_BYTES,
    DEFAULT_MAX_HEADERS, DEFAULT_OPEN_QUEUE_CAPACITY, DEFAULT_RECONNECT_INITIAL_BACKOFF,
    DEFAULT_RECONNECT_MAX_BACKOFF, DEFAULT_REQUEST_TIMEOUT, DEFAULT_SPLIT_SEND_SIZE,
    DEFAULT_STREAM_OPEN_TIMEOUT, HARD_MAX_BODY_BYTES, HARD_MAX_CONN_RECEIVE_WINDOW,
    HARD_MAX_CONTROL_FRAME_BYTES, HARD_MAX_FRAME_BYTES, HARD_MAX_HEADER_BYTES, HARD_MAX_HEADERS,
    HARD_MAX_QUEUE_CAPACITY, HARD_MAX_STREAMS, MAX_CALLER_FIELD_BYTES, MAX_CALLER_SCOPES,
    MAX_DRAIN_REASON_BYTES, MAX_REQUEST_PATH_BYTES, MAX_REQUEST_QUERY_BYTES, MAX_ROUTE_BINDINGS,
    YAMUX_MIN_STREAM_WINDOW, YamuxChannelConfig, validate_identifier,
};
pub use crate::directory::{
    ActivatedSession, ChannelRegistration, ClusterRevocationHub, ControlDeliveryStatus,
    DirectoryConfig, DispatchLease, NodeDirectory, NodeHealthMetrics, NodeSessionSummary,
    PairOutcome, RevocationReport, RouteAuthorizationPolicy, SessionEpoch, SessionId, SessionState,
    SessionTeardown,
};
pub use crate::error::{
    ClusterError, ClusterFailureAction, ClusterResult, PostCommitAction, ResponsePhase,
};
pub use crate::identity::{
    ALPN_CONTROL, ALPN_DATA, ChannelKind, DynamicTlsMaterial, MasterTlsConfig, NodeIdentity,
    NodeRole, RevocationList, RevocationReader, RevokingClientCertVerifier,
    RevokingServerCertVerifier, SPIFFE_PREFIX, TlsCertBundle, TlsMaterialSnapshot, WorkerTlsConfig,
    extract_node_identity, extract_node_identity_for_role, parse_spiffe_uri,
    verify_accepted_server_tls, verify_accepted_worker_tls, verify_connected_client_tls,
    verify_connected_master_tls,
};
pub use crate::master::{
    ClusterProxyFuture, ClusterRouteConfig, MasterCluster, MasterClusterConfig, MasterStats,
    SharedClusterListeners, TunnelDispatchInput, TunnelResponse, cluster_proxy_handler,
    dispatch_kastron_raw_request,
};
#[cfg(feature = "reload")]
pub use crate::master::{MASTER_CLUSTER_SERVICE_KEY, MasterClusterModule};
pub use crate::protocol::{
    CLUSTER_MAGIC, CLUSTER_PROTOCOL_VERSION, CapabilityPolicy, CloseReason, ControlFrame,
    DataFrame, FORBIDDEN_HEADER_PREFIX, FORBIDDEN_RESPONSE_HEADERS, FRAME_HEADER_LEN, FrameHeader,
    FrameType, HOP_BY_HOP_HEADERS, ProtocolCapability, RequestHeaderPolicy, ResponseHeaderPolicy,
    RouteBinding, SENSITIVE_REQUEST_HEADERS, SupportMatrix, TunnelCaller, TunnelCancelReason,
    TunnelHeaderPolicies, check_raw_request_bytes_supported, check_raw_request_supported,
    check_raw_response_bytes_supported, check_request_supported, check_response_supported,
    decode_frame_header, encode_control_checked, encode_data_checked,
    encode_data_checked_with_policy, extract_connection_tokens_raw, is_forbidden_response_header,
    is_forbidden_tunnel_header, is_hop_by_hop_header, is_sensitive_request_header,
    read_control_frame, read_data_frame, read_data_frame_with_policy, sanitize_http_header_map,
    sanitize_request_header_map, sanitize_request_headers, sanitize_request_headers_from_raw,
    sanitize_response_header_map, sanitize_response_headers, sanitize_response_headers_from_raw,
    sanitize_tunnel_headers, sanitize_tunnel_headers_from_raw, validate_headers_budget,
    write_encoded_frame,
};
pub use crate::transport::{
    ClusterStream, YamuxDriver, YamuxHandle, YamuxInbound, YamuxStats, read_control_frame_timeout,
    read_data_frame_timeout, write_control_frame_timeout, write_data_frame_timeout,
};
pub use crate::worker::{
    WorkerClient, WorkerClusterConfig, WorkerHandler, WorkerHandlerFuture, WorkerRequestContext,
    WorkerState, WorkerStats, WorkerTunnelRequest, WorkerTunnelResponse,
};
