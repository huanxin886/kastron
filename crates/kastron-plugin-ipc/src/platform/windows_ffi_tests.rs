use std::collections::BTreeMap;
use std::io::{ErrorKind, Read};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;
use windows_sys::Win32::Security::{
    GetSidSubAuthority, GetSidSubAuthorityCount, LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED,
    TOKEN_MANDATORY_LABEL, TOKEN_PRIVILEGES, TokenIntegrityLevel, TokenPrivileges,
};
use windows_sys::Win32::System::Threading::{
    PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, TerminateProcess, WaitForSingleObject,
};

use super::*;
use crate::config::PrivilegeMode;
use crate::platform::pipe::{PeerAuthPolicy, SecurePipeServer, connect_pipe_verified};
use crate::platform::windows_encoding::build_restricted_pipe_sddl;

const SECURITY_MANDATORY_LOW_RID: u32 = 0x1000;

#[derive(Serialize, Deserialize)]
struct ProbeBootstrap {
    pipe_name: String,
    host_pid: u32,
    host_private_file: String,
    plugin_marker_file: String,
    self_exe: String,
}

/// 统计指定进程令牌中处于启用状态的特权数量（带严格变长缓冲区边界校验）。
fn count_enabled_privileges_for_pid(pid: u32) -> IpcResult<usize> {
    // SAFETY: 仅查询目标进程令牌特权状态。
    let raw_proc = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid) };
    let proc_handle = OwnedHandle::from_raw(raw_proc, "OpenProcess(priv_check)")?;
    let mut raw_token: HANDLE = null_mut();
    // SAFETY: `proc_handle` 为有效进程句柄。
    let ok = unsafe { OpenProcessToken(proc_handle.raw(), TOKEN_QUERY, &mut raw_token) };
    if ok == 0 {
        return Err(last_os_error("OpenProcessToken(priv_check)"));
    }
    let token = OwnedHandle::from_raw(raw_token, "OpenProcessToken(priv_check)")?;

    let mut needed: u32 = 0;
    // SAFETY: 探测 `TokenPrivileges` 所需字节数。
    unsafe {
        let _ = GetTokenInformation(token.raw(), TokenPrivileges, null_mut(), 0, &mut needed);
    }
    if needed == 0 {
        return Err(last_os_error("GetTokenInformation(TokenPrivileges size)"));
    }
    let words = (needed as usize).div_ceil(std::mem::size_of::<usize>());
    let mut buf = vec![0usize; words];
    let mut returned: u32 = 0;
    // SAFETY: `buf` 对齐且字节数不小于 `needed`。
    let ok = unsafe {
        GetTokenInformation(
            token.raw(),
            TokenPrivileges,
            buf.as_mut_ptr().cast::<c_void>(),
            needed,
            &mut returned,
        )
    };
    if ok == 0 {
        return Err(last_os_error("GetTokenInformation(TokenPrivileges)"));
    }
    let returned_bytes = returned as usize;
    let header_offset = std::mem::offset_of!(TOKEN_PRIVILEGES, Privileges);
    if returned_bytes < header_offset {
        return Err(IpcError::PlatformError {
            operation: "TokenPrivileges(truncated_header)",
            code: 122,
        });
    }
    // SAFETY: 已确认 `returned_bytes >= offset_of!(TOKEN_PRIVILEGES, Privileges)`，读取 `PrivilegeCount` 合法。
    let count = unsafe { (*(buf.as_ptr().cast::<TOKEN_PRIVILEGES>())).PrivilegeCount as usize };
    let required_bytes = count
        .checked_mul(std::mem::size_of::<LUID_AND_ATTRIBUTES>())
        .and_then(|n| n.checked_add(header_offset))
        .ok_or(IpcError::PlatformError {
            operation: "TokenPrivileges(overflow)",
            code: 534,
        })?;
    if required_bytes > returned_bytes {
        return Err(IpcError::PlatformError {
            operation: "TokenPrivileges(truncated_array)",
            code: 122,
        });
    }
    // SAFETY: 已严格证明 `header_offset + count * size_of::<LUID_AND_ATTRIBUTES>() <= returned_bytes`。
    let enabled = unsafe {
        let first = buf
            .as_ptr()
            .cast::<u8>()
            .add(header_offset)
            .cast::<LUID_AND_ATTRIBUTES>();
        let slice = std::slice::from_raw_parts(first, count);
        slice
            .iter()
            .filter(|entry| (entry.Attributes & SE_PRIVILEGE_ENABLED) != 0)
            .count()
    };
    Ok(enabled)
}

/// 读取指定进程的 Mandatory Integrity Level RID（Low = `0x1000`，Medium = `0x2000`）。
fn process_integrity_rid(pid: u32) -> IpcResult<u32> {
    // SAFETY: 仅查询目标进程令牌完整性级别。
    let raw_proc = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid) };
    let proc_handle = OwnedHandle::from_raw(raw_proc, "OpenProcess(integrity_check)")?;
    let mut raw_token: HANDLE = null_mut();
    // SAFETY: `proc_handle` 为有效进程句柄。
    let ok = unsafe { OpenProcessToken(proc_handle.raw(), TOKEN_QUERY, &mut raw_token) };
    if ok == 0 {
        return Err(last_os_error("OpenProcessToken(integrity_check)"));
    }
    let token = OwnedHandle::from_raw(raw_token, "OpenProcessToken(integrity_check)")?;

    let mut needed: u32 = 0;
    // SAFETY: 探测 `TokenIntegrityLevel` 所需字节数。
    unsafe {
        let _ = GetTokenInformation(token.raw(), TokenIntegrityLevel, null_mut(), 0, &mut needed);
    }
    if needed == 0 {
        return Err(last_os_error(
            "GetTokenInformation(TokenIntegrityLevel size)",
        ));
    }
    let words = (needed as usize).div_ceil(std::mem::size_of::<usize>());
    let mut buf = vec![0usize; words];
    let mut returned: u32 = 0;
    // SAFETY: `buf` 对齐且字节数不小于 `needed`。
    let ok = unsafe {
        GetTokenInformation(
            token.raw(),
            TokenIntegrityLevel,
            buf.as_mut_ptr().cast::<c_void>(),
            needed,
            &mut returned,
        )
    };
    if ok == 0 || (returned as usize) < std::mem::size_of::<TOKEN_MANDATORY_LABEL>() {
        return Err(last_os_error("GetTokenInformation(TokenIntegrityLevel)"));
    }
    // SAFETY: `TokenIntegrityLevel` 返回 `TOKEN_MANDATORY_LABEL`，其 `Label.Sid` 指向同一缓冲区内的有效 SID。
    let rid = unsafe {
        let label = &*(buf.as_ptr().cast::<TOKEN_MANDATORY_LABEL>());
        let sid = label.Label.Sid;
        let sub_count = *GetSidSubAuthorityCount(sid) as u32;
        if sub_count == 0 {
            return Err(IpcError::PlatformError {
                operation: "GetSidSubAuthorityCount(zero)",
                code: 87,
            });
        }
        *GetSidSubAuthority(sid, sub_count - 1)
    };
    Ok(rid)
}

fn terminate_pid_for_test(pid: u32) {
    // SAFETY: 测试清理辅助，强制终止可能残留的测试进程。
    unsafe {
        let raw = OpenProcess(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, FALSE, pid);
        if !raw.is_null() && raw != INVALID_HANDLE_VALUE {
            let _ = TerminateProcess(raw, 1);
            let _ = WaitForSingleObject(raw, 2_000);
            let _ = CloseHandle(raw);
        }
    }
}

#[test]
fn random_bytes_sid_and_restricted_sddl_with_low_integrity_label_work() {
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    random_bytes(&mut a).expect("BCryptGenRandom a");
    random_bytes(&mut b).expect("BCryptGenRandom b");
    assert_ne!(a, b);

    let sid = current_process_user_sid().expect("current user sid");
    assert!(sid.starts_with("S-1-"), "unexpected sid: {sid}");

    let sddl_only_host = build_restricted_pipe_sddl(&sid, None).unwrap();
    assert!(sddl_only_host.starts_with("D:P(A;;GA;;;S-1-"));
    assert!(sddl_only_host.ends_with("S:(ML;;NW;;;LW)"));
    assert!(!sddl_only_host.contains("WD"));
    assert!(!sddl_only_host.contains("AN"));
    assert!(!sddl_only_host.contains("NU"));
    SecurityDescriptor::from_sddl(&sddl_only_host).expect("valid host-only sddl");

    let custom_user_sid = "S-1-5-21-3623811015-3361044348-30300820-1013";
    let sddl_extra = build_restricted_pipe_sddl(&sid, Some(custom_user_sid)).unwrap();
    assert!(sddl_extra.contains(&format!("(A;;0x0012019b;;;{custom_user_sid})")));
    assert!(sddl_extra.ends_with("S:(ML;;NW;;;LW)"));
    SecurityDescriptor::from_sddl(&sddl_extra).expect("valid extra-sid sddl");

    // 拒绝宽泛 SID、内置组 SID 与 SDDL 注入
    for bad in [
        "S-1-1-0",
        "S-1-5-7",
        "S-1-5-2",
        "S-1-5-11",
        "S-1-5-32-545",
        "S-1-5-21-1)(A;;GA;;;WD",
    ] {
        assert!(build_restricted_pipe_sddl(&sid, Some(bad)).is_err());
    }
}

#[test]
fn rejects_directory_junction_reparse_point() {
    let base = std::env::temp_dir().join(format!("kastron-ipc-junc-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let real_dir = base.join("real");
    let junction_dir = base.join("junc");
    std::fs::create_dir_all(&real_dir).unwrap();
    let target_file = real_dir.join("plugin.bin");
    std::fs::write(&target_file, b"payload").unwrap();

    let status = std::process::Command::new("cmd.exe")
        .args([
            "/C",
            "mklink",
            "/J",
            &junction_dir.to_string_lossy(),
            &real_dir.to_string_lossy(),
        ])
        .status()
        .expect("run cmd mklink /J");
    assert!(status.success(), "mklink /J failed");

    let via_junction = junction_dir.join("plugin.bin");
    let err = open_locked_executable(&via_junction)
        .err()
        .expect("junction must be rejected");
    assert!(matches!(err, IpcError::BinaryPolicyViolation(_)));

    let _ = std::fs::remove_dir(&junction_dir);
    let _ = std::fs::remove_dir_all(&base);
}

/// 供 Low Integrity 子进程测试自身拉起的原生 Rust 孙子进程休眠器（标记 `#[ignore]` 避免直接运行）。
#[test]
#[ignore]
fn low_integrity_grandchild_sleeper_helper() {
    std::thread::sleep(Duration::from_secs(60));
}

/// 供 `low_integrity_sandbox_enforces_mic_isolation_named_pipe_and_job_tree_cleanup` 拉起的原生 Rust Low Integrity 子进程探针。
#[tokio::test]
#[ignore]
async fn low_integrity_child_probe_helper() {
    let mut raw = String::new();
    std::io::stdin()
        .read_to_string(&mut raw)
        .expect("read probe bootstrap from stdin");
    close_stdin_handle();
    let cfg: ProbeBootstrap = serde_json::from_str(raw.trim()).expect("parse probe bootstrap");

    // 1) 攻击测试：尝试写入宿主 Medium Integrity 私有目录 -> 必须被 Windows MIC 拒绝。
    let priv_write_result = match std::fs::write(&cfg.host_private_file, b"evil") {
        Err(err) if err.kind() == ErrorKind::PermissionDenied => "DENIED".to_string(),
        Err(err) => format!("ERR:{:?}", err.kind()),
        Ok(()) => "ALLOWED".to_string(),
    };

    // 2) 攻击测试：尝试打开宿主 Medium Integrity 进程的读/写/注入/全权句柄 -> 必须全部报 `ERROR_ACCESS_DENIED`。
    // 注：Windows MIC `NO_WRITE_UP`/`NO_READ_UP` 强拦截跨完整性内存读写、线程注入与全权打开；
    // 阻断同用户 `PROCESS_TERMINATE` 需独立低权限 OS 账号（`PrivilegeMode::ExternalLowPrivilegeSid`）。
    // SAFETY: 测试 Low Integrity 进程对宿主进程敏感句柄的越权打开必被内核拒绝；若意外成功则立即关闭句柄。
    let proc_open_result = unsafe {
        const PROCESS_CREATE_THREAD: u32 = 0x0002;
        const PROCESS_VM_READ: u32 = 0x0010;
        const PROCESS_VM_WRITE: u32 = 0x0020;
        const PROCESS_ALL_ACCESS: u32 = 0x001F_0FFF;
        let denied = [
            PROCESS_CREATE_THREAD,
            PROCESS_VM_READ,
            PROCESS_VM_WRITE,
            PROCESS_ALL_ACCESS,
        ]
        .into_iter()
        .all(|access| {
            let raw_h = OpenProcess(access, FALSE, cfg.host_pid);
            if raw_h.is_null() {
                GetLastError() == ERROR_ACCESS_DENIED
            } else {
                let _ = CloseHandle(raw_h);
                false
            }
        });
        if denied { "DENIED" } else { "ALLOWED" }.to_string()
    };

    // 3) 授权测试：以 `expected_server_pid` 连入宿主带 `S:(ML;;NW;;;LW)` 的 Named Pipe 并通信。
    let mut client = connect_pipe_verified(&cfg.pipe_name, Some(cfg.host_pid))
        .expect("low-integrity child must connect to S:(ML;;NW;;;LW) pipe");
    client.write_all(b"MIC-OK").await.expect("write MIC-OK");
    client.flush().await.expect("flush MIC-OK");

    // 4) 派生一个原生 Rust 孙子进程（验证其随 Job Object 被连坐终结）。
    let mut grandchild = std::process::Command::new(&cfg.self_exe)
        .args([
            "--exact",
            "platform::windows_ffi::tests::low_integrity_grandchild_sleeper_helper",
            "--ignored",
        ])
        .spawn()
        .expect("spawn grandchild sleeper");
    let grandchild_pid = grandchild.id();

    let allowed_env = std::env::var("KASTRON_ALLOWED_VAR").unwrap_or_default();
    let leaked_host_env = std::env::var("USERNAME").unwrap_or_default();
    let report = format!(
        "{priv_write_result}|{proc_open_result}|OK|{grandchild_pid}|{allowed_env}|{leaked_host_env}"
    );
    std::fs::write(&cfg.plugin_marker_file, report).expect("write marker in authorized work dir");

    // 保持存活等待宿主通过 `TerminateJobObject` 连同孙子进程一并回收；若超时退出则主动清理并回收孙子句柄。
    tokio::time::sleep(Duration::from_secs(60)).await;
    let _ = grandchild.kill();
    let _ = grandchild.wait();
}

#[tokio::test]
async fn low_integrity_sandbox_enforces_mic_isolation_named_pipe_and_job_tree_cleanup() {
    let self_exe = std::env::current_exe().expect("current test exe");
    let host_pid = std::process::id();
    let base_dir = std::env::temp_dir().join(format!("kastron-ipc-mic-test-{host_pid}"));
    let _ = std::fs::remove_dir_all(&base_dir);

    // `host_private_dir` 保持默认 Medium Integrity，`plugin_work_dir` 显式授予 Low Integrity 可写标签。
    let host_private_dir = base_dir.join("host-private");
    let plugin_work_dir = base_dir.join("plugin-work");
    std::fs::create_dir_all(&host_private_dir).unwrap();
    std::fs::create_dir_all(&plugin_work_dir).unwrap();
    grant_low_integrity_label_to_dir(&plugin_work_dir).expect("grant low integrity to work dir");

    let host_secret_file = host_private_dir.join("pwned.txt");
    let marker_file = plugin_work_dir.join("probe_result.txt");

    let mut pipe_server =
        SecurePipeServer::bind("mic-test", &PrivilegeMode::RestrictedCurrentUser).unwrap();

    let bootstrap = ProbeBootstrap {
        pipe_name: pipe_server.pipe_name().to_string(),
        host_pid,
        host_private_file: host_secret_file.to_string_lossy().to_string(),
        plugin_marker_file: marker_file.to_string_lossy().to_string(),
        self_exe: self_exe.to_string_lossy().to_string(),
    };
    let mut bootstrap_bytes = serde_json::to_vec(&bootstrap).unwrap();
    bootstrap_bytes.push(b'\n');

    let mut env = BTreeMap::new();
    if let Ok(sys_root) = std::env::var("SystemRoot") {
        env.insert("SystemRoot".to_string(), sys_root);
    }
    env.insert(
        "KASTRON_ALLOWED_VAR".to_string(),
        "clean-sandbox".to_string(),
    );

    let params = SpawnProcessParams {
        executable: &self_exe,
        args: &[
            "--exact".to_string(),
            "platform::windows_ffi::tests::low_integrity_child_probe_helper".to_string(),
            "--ignored".to_string(),
            "--nocapture".to_string(),
        ],
        working_dir: &plugin_work_dir,
        env: &env,
        memory_limit_bytes: Some(256 * 1024 * 1024),
        active_process_limit: 8,
        inherit_stdio: false,
        stdin_bootstrap: &bootstrap_bytes,
    };

    let managed = spawn_restricted_process(&params).expect("spawn low-integrity child");
    let child_pid = managed.pid();

    // 1) 内核断言：在 Job Object 内 + 真实 Low Integrity (0x1000) + 特权剥离
    assert!(managed.is_in_job().expect("IsProcessInJob"));
    let child_rid = process_integrity_rid(child_pid).expect("process_integrity_rid");
    assert_eq!(
        child_rid, SECURITY_MANDATORY_LOW_RID,
        "child must run at Low Integrity (0x1000), got {child_rid:#x}"
    );
    let enabled_privs = count_enabled_privileges_for_pid(child_pid).expect("inspect privileges");
    assert!(
        enabled_privs <= 1,
        "expected restricted token to disable privileges, found {enabled_privs} enabled"
    );

    // 2) 宿主接收 Low Integrity 子进程通过带 `S:(ML;;NW;;;LW)` 的 Named Pipe 发来的消息，并验证 Impersonate SID
    let host_sid = current_process_user_sid().unwrap();
    let mut peer = tokio::time::timeout(
        Duration::from_secs(10),
        pipe_server.accept_verified(&PeerAuthPolicy::ExactPid(child_pid)),
    )
    .await
    .unwrap_or_else(|_| {
        let exit = managed.try_wait();
        let marker = std::fs::read_to_string(&marker_file).ok();
        panic!("pipe accept timeout; child try_wait={exit:?}, marker={marker:?}");
    })
    .expect("pipe accept verified");

    let mut msg = [0u8; 6];
    peer.stream
        .read_exact(&mut msg)
        .await
        .expect("read from low-integrity child");
    assert_eq!(&msg, b"MIC-OK");
    peer.verify_impersonated_sid(&host_sid)
        .expect("impersonate low-integrity pipe client");

    // 3) 读取子进程写入授权 Low Integrity 工作目录的 MIC 隔离探测报告
    let deadline = Instant::now() + Duration::from_secs(10);
    let content = loop {
        if let Ok(text) = std::fs::read_to_string(&marker_file) {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                break trimmed.to_string();
            }
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for low-integrity child marker file"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };

    let parts: Vec<&str> = content.split('|').collect();
    assert_eq!(parts.len(), 6, "unexpected marker payload: {content}");
    assert_eq!(
        parts[0], "DENIED",
        "write to host medium-integrity private dir MUST fail"
    );
    assert!(
        !host_secret_file.exists(),
        "host private dir must remain untouched"
    );
    assert_eq!(
        parts[1], "DENIED",
        "opening host medium-integrity process handle MUST fail"
    );
    assert_eq!(parts[2], "OK");
    let grandchild_pid: u32 = parts[3].parse().expect("grandchild pid");
    assert_eq!(parts[4], "clean-sandbox");
    assert_eq!(parts[5], "");

    assert!(is_process_alive(child_pid));
    assert!(is_process_alive(grandchild_pid));
    assert!(managed.active_processes().expect("active_processes") >= 2);

    // 4) `terminate_tree` 必须终结整棵进程树并经 `JobObjectBasicAccountingInformation` 确认 `ActiveProcesses == 0`
    managed
        .terminate_tree(99, Duration::from_secs(5))
        .expect("terminate_tree with ActiveProcesses == 0 confirmation");
    assert_eq!(
        managed
            .active_processes()
            .expect("active_processes after kill"),
        0
    );

    let child_alive = is_process_alive(child_pid);
    let grand_alive = is_process_alive(grandchild_pid);
    if child_alive {
        terminate_pid_for_test(child_pid);
    }
    if grand_alive {
        terminate_pid_for_test(grandchild_pid);
    }
    let _ = std::fs::remove_dir_all(&base_dir);

    assert!(!child_alive, "child process survived TerminateJobObject");
    assert!(!grand_alive, "grandchild process escaped Job Object");
}
