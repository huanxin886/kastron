//! Kastron 进程外沙箱插件 IPC 核心基础设施。
//!
//! 本 crate 提供版本化二进制帧协议、作用域短时效会话令牌、Windows 首发平台安全 Named Pipe 传输
//! 与低权限受限令牌 + Job Object 沙箱进程管理，以及面向插件进程的侧车运行时 SDK。
//!
//! # `unsafe` 边界
//! 仅 `platform::windows_ffi` 允许使用 `unsafe` 与 Win32 API 交互，其余模块均强制 `#[forbid(unsafe_code)]`。

#[forbid(unsafe_code)]
pub mod config;
#[forbid(unsafe_code)]
pub mod error;
#[forbid(unsafe_code)]
pub mod gateway;
pub mod platform;
#[forbid(unsafe_code)]
pub mod protocol;
#[forbid(unsafe_code)]
pub mod sidecar;
#[forbid(unsafe_code)]
pub mod supervisor;

pub use crate::config::{
    DEFAULT_ACTIVE_PROCESS_LIMIT, DEFAULT_CIRCUIT_COOLDOWN, DEFAULT_CIRCUIT_FAILURE_THRESHOLD,
    DEFAULT_CIRCUIT_WINDOW, DEFAULT_HEARTBEAT_INTERVAL, DEFAULT_HEARTBEAT_TIMEOUT,
    DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_FRAME_BYTES, DEFAULT_MAX_HEADER_BYTES, DEFAULT_MAX_HEADERS,
    DEFAULT_MAX_INFLIGHT, DEFAULT_MAX_QUEUE, DEFAULT_MEMORY_LIMIT_BYTES, DEFAULT_REQUEST_TIMEOUT,
    DEFAULT_RESTART_BACKOFF_INITIAL, DEFAULT_RESTART_BACKOFF_MAX,
    DEFAULT_RESTART_BACKOFF_MULTIPLIER, DEFAULT_SESSION_TOKEN_TTL, DEFAULT_SHUTDOWN_GRACE,
    FORBIDDEN_REQUEST_HEADER_PREFIX, FORBIDDEN_REQUEST_HEADERS, HARD_MAX_BODY_BYTES,
    HARD_MAX_FRAME_BYTES, HARD_MAX_HEADER_BYTES, HARD_MAX_HEADERS, HARD_MAX_INFLIGHT,
    HARD_MAX_QUEUE, PluginBinarySpec, PluginConfig, PrivilegeMode, ProtocolBudgets, ResourcePolicy,
    SupervisorConfig, is_forbidden_request_header, validate_allowed_peer_sid, validate_plugin_id,
};
pub use crate::error::{IpcError, IpcResult};
pub use crate::gateway::{
    FORBIDDEN_RESPONSE_HEADERS, IpcProxyFuture, IpcProxyResponse, IpcRouteConfig,
    filter_response_headers, filter_response_headers_with_policy, forward_raw_request,
    ipc_proxy_handler, is_forbidden_response_header,
};
#[cfg(feature = "reload")]
pub use crate::gateway::{IPC_PLUGIN_CLIENT_SERVICE, IpcPluginModule};
pub use crate::platform::{
    LaunchSpec, ManagedSidecar, PeerAuthPolicy, SecurePipeServer, SidecarLauncher, VerifiedPeer,
    build_restricted_pipe_sddl, close_stdin_handle, compute_file_sha256, connect_pipe,
    connect_pipe_verified, current_process_user_sid, generate_pipe_name,
    grant_low_integrity_label_to_dir, is_process_alive, named_pipe_server_pid, process_user_sid,
    verify_binary_policy,
};
pub use crate::protocol::{
    CallerSnapshot, Cancel, CancelReason, CodecLimits, FRAME_HEADER_LEN, Frame, FrameHeader,
    FrameType, Hello, HelloAck, InvokeRequest, InvokeResponse, MAGIC, PROTOCOL_VERSION, Ping, Pong,
    ScopedSessionToken, Shutdown, SidecarBootstrap, TokenOperation, constant_time_eq,
    encode_frame_checked, read_frame, write_encoded_frame, write_frame,
};
pub use crate::sidecar::{RequestContext, SidecarHandler, SidecarRuntime};
pub use crate::supervisor::{
    BreakerState, CircuitBreaker, ExternalSidecarEndpoint, InvokeInput, IpcClientStats,
    IpcPluginClient,
};
