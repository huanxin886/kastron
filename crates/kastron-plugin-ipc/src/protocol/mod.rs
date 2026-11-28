pub mod codec;
pub mod token;

use std::fmt;
use std::io::Read;

use bytes::Bytes;
use kastron::VerifiedCaller;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::config::{HARD_MAX_FRAME_BYTES, HARD_MAX_INFLIGHT, validate_plugin_id};
use crate::error::{IpcError, IpcResult};

pub use codec::{
    CodecLimits, FRAME_HEADER_LEN, FrameHeader, decode_frame_header, encode_frame_checked,
    read_frame, write_encoded_frame, write_frame,
};
pub use token::{ScopedSessionToken, TokenOperation, constant_time_eq};

/// 二进制帧魔数（ASCII `"KRIP"` = Kastron Runtime IPC Protocol）。
pub const MAGIC: [u8; 4] = *b"KRIP";

/// 当前冻结的二进制帧协议主版本号。
pub const PROTOCOL_VERSION: u16 = 1;

/// 受控 stdin 引导负载的最大允许字节数，防止恶意超大输入阻塞启动或耗尽内存。
pub const MAX_BOOTSTRAP_BYTES: usize = 4096;

/// 帧类型字节标识。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum FrameType {
    Hello = 1,
    HelloAck = 2,
    InvokeRequest = 3,
    InvokeResponse = 4,
    Cancel = 5,
    Ping = 6,
    Pong = 7,
    Shutdown = 8,
}

impl FrameType {
    pub fn from_byte(byte: u8) -> IpcResult<Self> {
        match byte {
            1 => Ok(Self::Hello),
            2 => Ok(Self::HelloAck),
            3 => Ok(Self::InvokeRequest),
            4 => Ok(Self::InvokeResponse),
            5 => Ok(Self::Cancel),
            6 => Ok(Self::Ping),
            7 => Ok(Self::Pong),
            8 => Ok(Self::Shutdown),
            other => Err(IpcError::ProtocolViolation(format!(
                "unknown frame type byte: {other}"
            ))),
        }
    }
}

/// 侧车向宿主发起的首包握手帧。
///
/// 手动实现 `Debug` 对 `session_token` 脱敏，并在析构时以 `zeroize` 清零明文令牌内存副本。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hello {
    pub protocol_version: u16,
    pub plugin_id: String,
    pub session_token: String,
    pub max_frame_bytes: u32,
    pub max_inflight: u32,
}

impl Drop for Hello {
    fn drop(&mut self) {
        self.session_token.zeroize();
    }
}

impl fmt::Debug for Hello {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Hello")
            .field("protocol_version", &self.protocol_version)
            .field("plugin_id", &self.plugin_id)
            .field("session_token", &"<redacted>")
            .field("max_frame_bytes", &self.max_frame_bytes)
            .field("max_inflight", &self.max_inflight)
            .finish()
    }
}

/// 宿主验证握手与作用域令牌后返回的协商确认帧。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelloAck {
    pub protocol_version: u16,
    pub max_frame_bytes: u32,
    pub max_inflight: u32,
    pub heartbeat_interval_ms: u64,
}

/// 透传给插件侧车的只读调用方身份快照。
///
/// 仅包含经宿主 `AuthGate` 验证后的 `subject`/`scheme`/`scopes`，
/// 绝不携带原始密钥、API Key、JWT 明文或自定义敏感属性。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallerSnapshot {
    pub subject: String,
    pub scheme: String,
    pub scopes: Vec<String>,
}

impl CallerSnapshot {
    pub fn from_verified_caller(caller: &VerifiedCaller) -> Self {
        Self {
            subject: caller.subject().to_string(),
            scheme: caller.scheme().to_string(),
            scopes: caller.scopes().to_vec(),
        }
    }
}

/// 宿主向侧车发起的单次 HTTP 语义插件调用请求。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvokeRequest {
    pub request_id: u64,
    pub method: String,
    pub path: String,
    pub query: Option<String>,
    pub headers: Vec<(String, String)>,
    pub body: Bytes,
    pub caller: Option<CallerSnapshot>,
    pub deadline_ms: u64,
    pub idempotent: bool,
}

/// 侧车返回给宿主的调用响应。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvokeResponse {
    pub request_id: u64,
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Bytes,
}

impl InvokeResponse {
    pub fn plain(request_id: u64, status: u16, body: impl Into<Bytes>) -> Self {
        Self {
            request_id,
            status,
            headers: vec![(
                "content-type".to_string(),
                "text/plain; charset=utf-8".to_string(),
            )],
            body: body.into(),
        }
    }

    pub fn json_bytes(request_id: u64, status: u16, body: impl Into<Bytes>) -> Self {
        Self {
            request_id,
            status,
            headers: vec![("content-type".to_string(), "application/json".to_string())],
            body: body.into(),
        }
    }
}

/// 在途请求取消原因。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CancelReason {
    ClientDisconnected,
    DeadlineExceeded,
    HostShutdown,
    Superseded,
}

/// 宿主通知侧车取消指定在途请求。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cancel {
    pub request_id: u64,
    pub reason: CancelReason,
}

/// 心跳探测帧。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ping {
    pub nonce: u64,
}

/// 心跳响应帧。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pong {
    pub nonce: u64,
}

/// 宿主下发给侧车的优雅停机指令。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Shutdown {
    pub grace_ms: u64,
}

/// 版本化二进制 IPC 帧总枚举。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Frame {
    Hello(Hello),
    HelloAck(HelloAck),
    InvokeRequest(InvokeRequest),
    InvokeResponse(InvokeResponse),
    Cancel(Cancel),
    Ping(Ping),
    Pong(Pong),
    Shutdown(Shutdown),
}

impl Frame {
    pub fn frame_type(&self) -> FrameType {
        match self {
            Self::Hello(_) => FrameType::Hello,
            Self::HelloAck(_) => FrameType::HelloAck,
            Self::InvokeRequest(_) => FrameType::InvokeRequest,
            Self::InvokeResponse(_) => FrameType::InvokeResponse,
            Self::Cancel(_) => FrameType::Cancel,
            Self::Ping(_) => FrameType::Ping,
            Self::Pong(_) => FrameType::Pong,
            Self::Shutdown(_) => FrameType::Shutdown,
        }
    }

    pub fn request_id(&self) -> u64 {
        match self {
            Self::InvokeRequest(req) => req.request_id,
            Self::InvokeResponse(resp) => resp.request_id,
            Self::Cancel(cancel) => cancel.request_id,
            Self::Ping(ping) => ping.nonce,
            Self::Pong(pong) => pong.nonce,
            Self::Hello(_) | Self::HelloAck(_) | Self::Shutdown(_) => 0,
        }
    }
}

/// 宿主通过受控一次性 stdin 管道喂给侧车进程的启动引导参数。
///
/// 采用 stdin 首行 JSON 并在写入后立即关闭写端，使会话令牌与管道名既不出现在命令行参数中，
/// 也不滞留于子进程 PEB 环境块中；析构时以 `zeroize` 清零内存中的 `session_token`。
/// `expected_host_pid` 允许侧车在发送 `Hello`（令牌）前核验命名管道服务端 PID，防伪造管道套取令牌。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SidecarBootstrap {
    pub pipe_name: String,
    pub plugin_id: String,
    pub session_token: String,
    pub max_frame_bytes: usize,
    pub max_inflight: usize,
    #[serde(default)]
    pub expected_host_pid: Option<u32>,
}

impl Drop for SidecarBootstrap {
    fn drop(&mut self) {
        self.session_token.zeroize();
    }
}

impl fmt::Debug for SidecarBootstrap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SidecarBootstrap")
            .field("pipe_name", &self.pipe_name)
            .field("plugin_id", &self.plugin_id)
            .field("session_token", &"<redacted>")
            .field("max_frame_bytes", &self.max_frame_bytes)
            .field("max_inflight", &self.max_inflight)
            .field("expected_host_pid", &self.expected_host_pid)
            .finish()
    }
}

impl SidecarBootstrap {
    pub fn with_expected_host_pid(mut self, pid: u32) -> Self {
        self.expected_host_pid = Some(pid);
        self
    }

    pub fn validate(&self) -> IpcResult<()> {
        validate_plugin_id(&self.plugin_id)?;
        if self.pipe_name.is_empty()
            || !self.pipe_name.starts_with(r"\\.\pipe\")
            || self.pipe_name.contains('\0')
        {
            return Err(IpcError::InvalidConfig(
                "bootstrap.pipe_name must be a valid local Windows named pipe path".to_string(),
            ));
        }
        if self.session_token.len() != 64
            || !self.session_token.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(IpcError::InvalidConfig(
                "bootstrap.session_token must be a 64-char hex string".to_string(),
            ));
        }
        if self.max_frame_bytes < 1024 || self.max_frame_bytes > HARD_MAX_FRAME_BYTES {
            return Err(IpcError::InvalidConfig(
                "bootstrap.max_frame_bytes is out of valid range".to_string(),
            ));
        }
        if self.max_inflight == 0 || self.max_inflight > HARD_MAX_INFLIGHT {
            return Err(IpcError::InvalidConfig(
                "bootstrap.max_inflight is out of valid range".to_string(),
            ));
        }
        if let Some(0) = self.expected_host_pid {
            return Err(IpcError::InvalidConfig(
                "bootstrap.expected_host_pid must be non-zero".to_string(),
            ));
        }
        Ok(())
    }

    /// 序列化为离开作用域自动清零的引导 JSON 行字节缓冲。
    pub fn to_zeroizing_json_line(&self) -> IpcResult<Zeroizing<Vec<u8>>> {
        self.validate()?;
        let mut bytes = Zeroizing::new(serde_json::to_vec(self).map_err(|e| {
            IpcError::ProtocolViolation(format!("serialize bootstrap failed: {e}"))
        })?);
        bytes.push(b'\n');
        if bytes.len() > MAX_BOOTSTRAP_BYTES {
            return Err(IpcError::FrameTooLarge {
                size: bytes.len(),
                max: MAX_BOOTSTRAP_BYTES,
            });
        }
        Ok(bytes)
    }

    pub fn to_json_line(&self) -> IpcResult<Vec<u8>> {
        let mut z = self.to_zeroizing_json_line()?;
        Ok(std::mem::take(&mut *z))
    }

    pub fn from_json_line(raw: &[u8]) -> IpcResult<Self> {
        if raw.len() > MAX_BOOTSTRAP_BYTES {
            return Err(IpcError::FrameTooLarge {
                size: raw.len(),
                max: MAX_BOOTSTRAP_BYTES,
            });
        }
        let line = std::str::from_utf8(raw)
            .map_err(|_| {
                IpcError::ProtocolViolation("bootstrap payload is not valid utf-8".into())
            })?
            .trim();
        let parsed: Self = serde_json::from_str(line)
            .map_err(|e| IpcError::ProtocolViolation(format!("invalid bootstrap json: {e}")))?;
        parsed.validate()?;
        Ok(parsed)
    }

    /// 从侧车进程的受控 stdin 有界读取一次性引导 JSON，读完立即释放并关闭 stdin 句柄，同时清零原始缓冲区。
    pub fn read_from_stdin() -> IpcResult<Self> {
        let stdin = std::io::stdin();
        let mut handle = stdin.lock();
        let mut buf = Zeroizing::new(Vec::new());
        let mut limited = (&mut handle).take((MAX_BOOTSTRAP_BYTES + 1) as u64);
        limited.read_to_end(&mut buf)?;
        drop(handle);
        // 引导载荷读毕立即关闭并清空标准输入句柄，避免令牌残留在内核管道或被后续代码误读。
        crate::platform::close_stdin_handle();
        if buf.len() > MAX_BOOTSTRAP_BYTES {
            return Err(IpcError::FrameTooLarge {
                size: buf.len(),
                max: MAX_BOOTSTRAP_BYTES,
            });
        }
        Self::from_json_line(&buf)
    }
}
