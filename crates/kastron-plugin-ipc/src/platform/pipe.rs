use tokio::io::{ReadHalf, WriteHalf};
use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient, NamedPipeServer};

use crate::config::{PrivilegeMode, validate_plugin_id};
use crate::error::{IpcError, IpcResult};
use crate::platform::windows_encoding::build_restricted_pipe_sddl;
use crate::platform::windows_ffi::{
    ERROR_ACCESS_DENIED_CODE, ERROR_CANNOT_IMPERSONATE, create_named_pipe_server_with_sddl,
    current_process_user_sid, named_pipe_client_pid, named_pipe_client_sid_impersonated,
    named_pipe_server_pid, process_user_sid, random_bytes,
};
use crate::protocol::token::encode_hex_lower;

/// Named Pipe 接入对端身份核验策略。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PeerAuthPolicy {
    /// 严格要求对端客户端 PID 等于宿主刚启动的受管侧车 PID，防同用户恶意进程抢连。
    ExactPid(u32),
    /// 严格要求对端进程所属用户 SID 等于指定低权限账号 SID（预部署外部侧车模式）。
    AllowedSid(String),
    /// 要求对端进程属于当前宿主用户 SID。
    CurrentUser,
}

/// 经内核 `GetNamedPipeClientProcessId` 与安全上下文核验通过后的对端连接。
pub struct VerifiedPeer {
    pub stream: NamedPipeServer,
    pub client_pid: u32,
    pub client_sid: String,
    pub impersonation_verified: bool,
}

impl VerifiedPeer {
    /// 在从管道读取至少首帧（如 `Hello`）后，通过 `ImpersonateNamedPipeClient` + `OpenThreadToken`
    /// 核验绑定在当前管道连接内核安全上下文上的客户端真实 SID，消除任何 PID 复用竞态。
    pub fn verify_impersonated_sid(&mut self, expected_sid: &str) -> IpcResult<()> {
        let actual_sid = named_pipe_client_sid_impersonated(&self.stream)?;
        if actual_sid != expected_sid {
            let _ = self.stream.disconnect();
            return Err(IpcError::UnauthorizedPeer {
                reason: "impersonated pipe client sid did not match expected sid".to_string(),
            });
        }
        self.client_sid = actual_sid;
        self.impersonation_verified = true;
        Ok(())
    }

    /// 拆分为独立可并发读写的 `(ReadHalf, WriteHalf)`，避免全双工通信互锁。
    pub fn split(self) -> (ReadHalf<NamedPipeServer>, WriteHalf<NamedPipeServer>) {
        tokio::io::split(self.stream)
    }
}

/// 生成不可预测的随机本地 Windows Named Pipe 名称：
/// `\\.\pipe\kastron-ipc-<sanitized_plugin>-<32_hex>`。
pub fn generate_pipe_name(plugin_id: &str) -> IpcResult<String> {
    validate_plugin_id(plugin_id)?;
    let mut entropy = [0u8; 16];
    random_bytes(&mut entropy)?;
    let sanitized: String = plugin_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    Ok(format!(
        r"\\.\pipe\kastron-ipc-{sanitized}-{}",
        encode_hex_lower(&entropy)
    ))
}

/// 带 SDDL 精确 DACL（含 Low Integrity 标签）与严格单实例（`first_pipe_instance(true)` + `max_instances(1)`）的本地 Named Pipe 服务端。
///
/// 每次绑定仅允许接受一次首实例连接；若拒连或取消，绝不以 `first_instance=false` 重建同名管道，
/// 调用方应销毁当前实例并使用新随机管道名重新 [`Self::bind`]。
pub struct SecurePipeServer {
    pipe_name: String,
    sddl: String,
    pending: Option<NamedPipeServer>,
}

impl SecurePipeServer {
    /// 按插件 ID 与权限模式创建首实例单连接受保护 Named Pipe。
    pub fn bind(plugin_id: &str, privilege: &PrivilegeMode) -> IpcResult<Self> {
        let pipe_name = generate_pipe_name(plugin_id)?;
        Self::bind_named(pipe_name, privilege)
    }

    /// 使用显式管道名创建首实例单连接受保护 Named Pipe（供测试或外部预部署模式使用）。
    pub fn bind_named(pipe_name: String, privilege: &PrivilegeMode) -> IpcResult<Self> {
        privilege.validate()?;
        if !pipe_name.starts_with(r"\\.\pipe\") || pipe_name.contains('\0') {
            return Err(IpcError::InvalidConfig(
                "pipe_name must start with `\\\\.\\pipe\\`".to_string(),
            ));
        }
        let host_sid = current_process_user_sid()?;
        let extra_sid = match privilege {
            PrivilegeMode::RestrictedCurrentUser => None,
            PrivilegeMode::ExternalLowPrivilegeSid { allowed_sid } => Some(allowed_sid.as_str()),
        };
        let sddl = build_restricted_pipe_sddl(&host_sid, extra_sid)?;
        let server = create_named_pipe_server_with_sddl(&pipe_name, &sddl)?;
        Ok(Self {
            pipe_name,
            sddl,
            pending: Some(server),
        })
    }

    pub fn pipe_name(&self) -> &str {
        &self.pipe_name
    }

    pub fn sddl(&self) -> &str {
        &self.sddl
    }

    /// 等待首实例客户端接入，并通过 `GetNamedPipeClientProcessId` 与内核模拟上下文核验对端身份。
    ///
    /// 本方法消费唯一首实例：拒连或异常后不会复用同名管道创建次实例，防止同名抢注。
    /// 当 Windows 在读首字节前返回 `ERROR_CANNOT_IMPERSONATE (1368)` 且跨账号 `OpenProcess` 返回
    /// `ERROR_ACCESS_DENIED (5)` 时，对 `AllowedSid`/`CurrentUser` 会放行至首帧读取并置
    /// `impersonation_verified = false`、`client_sid = ""`；调用方**必须**在读出首帧后调用
    /// [`VerifiedPeer::verify_impersonated_sid`] 完成内核模拟上下文核验。
    pub async fn accept_verified(&mut self, policy: &PeerAuthPolicy) -> IpcResult<VerifiedPeer> {
        let server = self.pending.take().ok_or_else(|| {
            IpcError::ProtocolViolation(
                "single-instance SecurePipeServer already consumed; rebind a fresh random pipe"
                    .to_string(),
            )
        })?;
        server.connect().await?;

        let client_pid = match named_pipe_client_pid(&server) {
            Ok(pid) => pid,
            Err(err) => {
                let _ = server.disconnect();
                return Err(err);
            }
        };

        // 优先通过管道内核模拟上下文读取真实客户端 SID；
        // 若 Windows 要求先读首字节（1368）则回退 `process_user_sid`，跨低权限账号遇 5（ACCESS_DENIED）
        // 时对 SID 策略延迟至首帧读取后由调用方通过 `verify_impersonated_sid` 锁定内核模拟上下文。
        let (client_sid, impersonation_verified, deferred_sid_check) =
            match named_pipe_client_sid_impersonated(&server) {
                Ok(sid) => (sid, true, false),
                Err(IpcError::PlatformError {
                    code: ERROR_CANNOT_IMPERSONATE,
                    ..
                }) => match process_user_sid(client_pid) {
                    Ok(sid) => (sid, false, false),
                    Err(IpcError::PlatformError {
                        code: ERROR_ACCESS_DENIED_CODE,
                        ..
                    }) if matches!(
                        policy,
                        PeerAuthPolicy::AllowedSid(_) | PeerAuthPolicy::CurrentUser
                    ) =>
                    {
                        (String::new(), false, true)
                    }
                    Err(err) => {
                        let _ = server.disconnect();
                        return Err(err);
                    }
                },
                Err(err) => {
                    let _ = server.disconnect();
                    return Err(err);
                }
            };

        let authorized = match policy {
            PeerAuthPolicy::ExactPid(expected_pid) => client_pid == *expected_pid,
            PeerAuthPolicy::AllowedSid(expected_sid) => {
                deferred_sid_check || client_sid == *expected_sid
            }
            PeerAuthPolicy::CurrentUser => {
                if deferred_sid_check {
                    true
                } else {
                    let host_sid = current_process_user_sid()?;
                    client_sid == host_sid
                }
            }
        };
        if !authorized {
            let _ = server.disconnect();
            return Err(IpcError::UnauthorizedPeer {
                reason: format!("peer pid {client_pid} did not satisfy peer auth policy"),
            });
        }

        Ok(VerifiedPeer {
            stream: server,
            client_pid,
            client_sid,
            impersonation_verified,
        })
    }
}

/// 侧车客户端连接到指定本地 Named Pipe。
pub fn connect_pipe(pipe_name: &str) -> IpcResult<NamedPipeClient> {
    connect_pipe_verified(pipe_name, None)
}

/// 侧车客户端连接到本地 Named Pipe，并在发送任何令牌帧前通过 `GetNamedPipeServerProcessId` 核验宿主 PID。
pub fn connect_pipe_verified(
    pipe_name: &str,
    expected_server_pid: Option<u32>,
) -> IpcResult<NamedPipeClient> {
    if !pipe_name.starts_with(r"\\.\pipe\") || pipe_name.contains('\0') {
        return Err(IpcError::InvalidConfig(
            "pipe_name must start with `\\\\.\\pipe\\`".to_string(),
        ));
    }
    let client = ClientOptions::new().open(pipe_name)?;
    if let Some(expected_pid) = expected_server_pid {
        let actual_pid = named_pipe_server_pid(&client)?;
        if actual_pid != expected_pid {
            drop(client);
            return Err(IpcError::UnauthorizedPeer {
                reason: format!(
                    "named pipe server pid {actual_pid} did not match expected host pid {expected_pid}"
                ),
            });
        }
    }
    Ok(client)
}

/// 拆分服务端管道为并发读/写半部。
pub fn split_pipe_server(
    stream: NamedPipeServer,
) -> (ReadHalf<NamedPipeServer>, WriteHalf<NamedPipeServer>) {
    tokio::io::split(stream)
}

/// 拆分客户端管道为并发读/写半部。
pub fn split_pipe_client(
    stream: NamedPipeClient,
) -> (ReadHalf<NamedPipeClient>, WriteHalf<NamedPipeClient>) {
    tokio::io::split(stream)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{CodecLimits, Frame, Ping, Pong, read_frame, write_frame};

    #[tokio::test]
    async fn accepts_matching_pid_verifies_impersonated_sid_and_enforces_single_instance() {
        let mut server =
            SecurePipeServer::bind("pipe-test", &PrivilegeMode::RestrictedCurrentUser).unwrap();
        let pipe_name = server.pipe_name().to_string();
        assert!(pipe_name.starts_with(r"\\.\pipe\kastron-ipc-pipe-test-"));
        assert!(server.sddl().ends_with("S:(ML;;NW;;;LW)"));

        // 同名管道二次绑定首实例必须被系统拒绝（max_instances(1) + first_pipe_instance(true)）
        assert!(
            SecurePipeServer::bind_named(pipe_name.clone(), &PrivilegeMode::RestrictedCurrentUser)
                .is_err()
        );

        let my_pid = std::process::id();
        let my_sid = current_process_user_sid().unwrap();
        let expected_sid = my_sid.clone();
        let accept_task = tokio::spawn(async move {
            let peer = server
                .accept_verified(&PeerAuthPolicy::ExactPid(my_pid))
                .await
                .unwrap();
            assert_eq!(peer.client_pid, my_pid);
            assert_eq!(peer.client_sid, expected_sid);
            (server, peer)
        });

        // 客户端带 expected_server_pid 核验宿主身份
        let client = connect_pipe_verified(&pipe_name, Some(my_pid)).unwrap();
        let (mut server, mut peer) = accept_task.await.unwrap();

        // 已消费的单实例服务器拒绝再次 accept，强制换新随机名重建
        assert!(matches!(
            server
                .accept_verified(&PeerAuthPolicy::ExactPid(my_pid))
                .await,
            Err(IpcError::ProtocolViolation(_))
        ));

        let (mut cr, mut cw) = split_pipe_client(client);
        let limits = CodecLimits::default();
        write_frame(&mut cw, &Frame::Ping(Ping { nonce: 123 }), &limits)
            .await
            .unwrap();
        let got_ping = read_frame(&mut peer.stream, &limits).await.unwrap();
        assert_eq!(got_ping, Frame::Ping(Ping { nonce: 123 }));

        // 读出首帧后调用 `ImpersonateNamedPipeClient` 必须成功并绑定真实内核 SID
        peer.verify_impersonated_sid(&my_sid).unwrap();
        assert!(peer.impersonation_verified);

        let (_sr, mut sw) = peer.split();
        write_frame(&mut sw, &Frame::Pong(Pong { nonce: 123 }), &limits)
            .await
            .unwrap();
        let got_pong = read_frame(&mut cr, &limits).await.unwrap();
        assert_eq!(got_pong, Frame::Pong(Pong { nonce: 123 }));
    }

    #[tokio::test]
    async fn rejects_mismatched_client_and_server_pid() {
        let mut server =
            SecurePipeServer::bind("pipe-mismatch", &PrivilegeMode::RestrictedCurrentUser).unwrap();
        let pipe_name = server.pipe_name().to_string();
        let wrong_pid = std::process::id().wrapping_add(1).max(1);

        // 客户端校验错误服务端 PID 时在发送任何帧前即拒绝连接
        let accept_task = tokio::spawn(async move {
            server
                .accept_verified(&PeerAuthPolicy::ExactPid(wrong_pid))
                .await
        });
        let client_err = connect_pipe_verified(&pipe_name, Some(wrong_pid)).unwrap_err();
        assert!(matches!(client_err, IpcError::UnauthorizedPeer { .. }));

        let server_res = accept_task.await.unwrap();
        assert!(matches!(server_res, Err(IpcError::UnauthorizedPeer { .. })));
    }
}
