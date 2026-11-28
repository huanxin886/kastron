//! Windows 平台安全原语 FFI 薄封装（核心句柄、CSPRNG、SID/模拟、管道与 Low Integrity 标签）。
//!
//! 仅本模块及其进程子模块 `windows_ffi_process` 允许包含 `unsafe` 代码，
//! 所有 Win32 句柄、本地堆内存、属性列表与线程模拟态均由 RAII 守卫独占托管。

#[path = "windows_ffi_process.rs"]
mod process;

use std::ffi::c_void;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::ptr::null_mut;

use tokio::net::windows::named_pipe::{NamedPipeClient, NamedPipeServer, ServerOptions};
use windows_sys::Win32::Foundation::{
    BOOL, CloseHandle, ERROR_ACCESS_DENIED, FALSE, GetLastError, HANDLE, HANDLE_FLAG_INHERIT,
    HLOCAL, INVALID_HANDLE_VALUE, LocalFree, STILL_ACTIVE, SetHandleInformation, TRUE,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    SE_FILE_OBJECT, SetNamedSecurityInfoW,
};
use windows_sys::Win32::Security::Cryptography::{
    BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
};
use windows_sys::Win32::Security::{
    ACL, GetSecurityDescriptorSacl, GetTokenInformation, LABEL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID, RevertToSelf, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
    TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{FILE_TYPE_PIPE, GetFileType};
use windows_sys::Win32::System::Console::{GetStdHandle, STD_INPUT_HANDLE};
use windows_sys::Win32::System::Pipes::{
    GetNamedPipeClientProcessId, GetNamedPipeServerProcessId, ImpersonateNamedPipeClient,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThread, GetExitCodeProcess, OpenProcess, OpenProcessToken,
    OpenThreadToken, PROCESS_QUERY_LIMITED_INFORMATION,
};

use crate::error::{IpcError, IpcResult};
use crate::platform::windows_encoding::{encode_wide_nul, encode_wide_os};

pub(crate) use process::{
    ManagedProcess, SpawnProcessParams, ensure_no_reparse_points, open_locked_executable,
    spawn_restricted_process,
};

/// `ERROR_CANNOT_IMPERSONATE`：服务端在从管道读取任意字节前尝试模拟时 Windows 返回该错误码。
pub(crate) const ERROR_CANNOT_IMPERSONATE: u32 = 1368;
/// `ERROR_ACCESS_DENIED`：跨低权限账号调用 `OpenProcess` 查询对端 SID 时返回该错误码。
pub(crate) const ERROR_ACCESS_DENIED_CODE: u32 = ERROR_ACCESS_DENIED;

/// RAII 独占 Win32 内核句柄，析构时自动调用 `CloseHandle`。
pub(crate) struct OwnedHandle(HANDLE);

// SAFETY: Win32 内核对象句柄（进程、线程、Job、令牌、文件、管道）均可在线程间安全转移与查询。
unsafe impl Send for OwnedHandle {}
// SAFETY: 对句柄的只读查询与终止操作均通过线程安全的内核系统调用完成。
unsafe impl Sync for OwnedHandle {}

impl OwnedHandle {
    pub(crate) fn from_raw(handle: HANDLE, operation: &'static str) -> IpcResult<Self> {
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return Err(last_os_error(operation));
        }
        Ok(Self(handle))
    }

    pub(crate) fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: `OwnedHandle` 独占该有效 Win32 句柄，且 `drop` 仅执行一次。
            unsafe {
                let _ = CloseHandle(self.0);
            }
            self.0 = null_mut();
        }
    }
}

/// RAII 托管由 Win32 API 通过 `LocalAlloc` 分配的缓冲区（如 SDDL 安全描述符与 SID 字符串）。
pub(crate) struct LocalMemGuard(pub(crate) *mut c_void);

impl LocalMemGuard {
    pub(crate) fn as_ptr(&self) -> *mut c_void {
        self.0
    }
}

impl Drop for LocalMemGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: 指针来自 Win32 契约要求使用 `LocalFree` 释放的 API 输出，且由本守卫独占。
            unsafe {
                let _ = LocalFree(self.0 as HLOCAL);
            }
            self.0 = null_mut();
        }
    }
}

/// RAII 托管由 SDDL 解析生成的 `SECURITY_DESCRIPTOR`。
pub(crate) struct SecurityDescriptor {
    guard: LocalMemGuard,
}

impl SecurityDescriptor {
    pub(crate) fn from_sddl(sddl: &str) -> IpcResult<Self> {
        let wide = encode_wide_nul(sddl);
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: `wide` 以 NUL 结尾，输出指针 `sd` 在成功时由系统以 `LocalAlloc` 分配并转交 `LocalMemGuard`。
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                null_mut(),
            )
        };
        if ok == 0 || sd.is_null() {
            return Err(last_os_error(
                "ConvertStringSecurityDescriptorToSecurityDescriptorW",
            ));
        }
        Ok(Self {
            guard: LocalMemGuard(sd),
        })
    }

    pub(crate) fn as_raw(&self) -> PSECURITY_DESCRIPTOR {
        self.guard.as_ptr()
    }
}

/// RAII 线程模拟守卫：离开作用域时强制调用 `RevertToSelf`，防止线程残留客户端身份上下文。
struct ImpersonationGuard;

impl ImpersonationGuard {
    fn enter(pipe_handle: HANDLE) -> IpcResult<Self> {
        // SAFETY: `pipe_handle` 为已连接 Named Pipe 服务端句柄；成功后当前线程进入模拟态并立即受守卫约束。
        let ok = unsafe { ImpersonateNamedPipeClient(pipe_handle) };
        if ok == 0 {
            return Err(last_os_error("ImpersonateNamedPipeClient"));
        }
        Ok(Self)
    }
}

impl Drop for ImpersonationGuard {
    fn drop(&mut self) {
        // SAFETY: 恢复当前线程的原始安全上下文；若恢复失败则线程已污染，立即中止进程防越权扩散。
        let ok = unsafe { RevertToSelf() };
        if ok == 0 {
            std::process::abort();
        }
    }
}

/// 使用 Windows CSPRNG（`BCryptGenRandom`）填充密码学安全随机字节。
pub fn random_bytes(buf: &mut [u8]) -> IpcResult<()> {
    if buf.is_empty() {
        return Ok(());
    }
    let len = u32::try_from(buf.len()).map_err(|_| {
        IpcError::InvalidConfig("random_bytes buffer length exceeds u32::MAX".to_string())
    })?;
    // SAFETY: `buf` 指向有效可写切片，长度为 `len`；传入 `BCRYPT_USE_SYSTEM_PREFERRED_RNG` 时算法句柄必须为 null。
    let status = unsafe {
        BCryptGenRandom(
            null_mut(),
            buf.as_mut_ptr(),
            len,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status != 0 {
        return Err(IpcError::PlatformError {
            operation: "BCryptGenRandom",
            code: status as u32,
        });
    }
    Ok(())
}

/// 获取当前进程所属用户的 Windows SID 字符串（形如 `S-1-5-21-...`）。
pub fn current_process_user_sid() -> IpcResult<String> {
    // SAFETY: `GetCurrentProcess` 返回伪句柄，无需释放。
    let proc_handle = unsafe { GetCurrentProcess() };
    token_user_sid_for_process(proc_handle)
}

/// 查询指定 PID 进程所属用户的 Windows SID 字符串。
pub fn process_user_sid(pid: u32) -> IpcResult<String> {
    // SAFETY: 仅申请最小只读查询权限 `PROCESS_QUERY_LIMITED_INFORMATION`。
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid) };
    let proc_handle = OwnedHandle::from_raw(raw, "OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)")?;
    token_user_sid_for_process(proc_handle.raw())
}

fn token_user_sid_for_process(proc_handle: HANDLE) -> IpcResult<String> {
    let mut raw_token: HANDLE = null_mut();
    // SAFETY: `proc_handle` 为有效进程句柄或当前进程伪句柄，输出令牌交由 `OwnedHandle` 释放。
    let ok = unsafe { OpenProcessToken(proc_handle, TOKEN_QUERY, &mut raw_token) };
    if ok == 0 {
        return Err(last_os_error("OpenProcessToken(TOKEN_QUERY)"));
    }
    let token = OwnedHandle::from_raw(raw_token, "OpenProcessToken(TOKEN_QUERY)")?;
    token_user_sid_from_token(token.raw())
}

pub(crate) fn token_user_sid_from_token(token_handle: HANDLE) -> IpcResult<String> {
    let mut needed: u32 = 0;
    // SAFETY: 首次调用探测 `TokenUser` 所需缓冲区字节数。
    unsafe {
        let _ = GetTokenInformation(token_handle, TokenUser, null_mut(), 0, &mut needed);
    }
    if needed == 0 {
        return Err(last_os_error("GetTokenInformation(TokenUser size)"));
    }

    let words = (needed as usize).div_ceil(std::mem::size_of::<usize>());
    let mut buf = vec![0usize; words];
    // SAFETY: `buf` 按 `usize` 对齐且字节数不小于 `needed`，足以容纳 `TOKEN_USER`。
    let ok = unsafe {
        GetTokenInformation(
            token_handle,
            TokenUser,
            buf.as_mut_ptr().cast::<c_void>(),
            needed,
            &mut needed,
        )
    };
    if ok == 0 {
        return Err(last_os_error("GetTokenInformation(TokenUser)"));
    }
    if (needed as usize) < std::mem::size_of::<TOKEN_USER>() {
        return Err(IpcError::PlatformError {
            operation: "GetTokenInformation(TokenUser short)",
            code: 122,
        });
    }

    // SAFETY: `GetTokenInformation(TokenUser)` 成功且长度不小于 `size_of::<TOKEN_USER>()`。
    let token_user = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
    sid_to_string(token_user.User.Sid)
}

fn sid_to_string(sid: PSID) -> IpcResult<String> {
    if sid.is_null() {
        return Err(IpcError::PlatformError {
            operation: "ConvertSidToStringSidW(null)",
            code: 87,
        });
    }
    let mut wide_ptr: *mut u16 = null_mut();
    // SAFETY: `sid` 来自当前仍存活的令牌缓冲区；返回字符串由 `LocalMemGuard` 释放。
    let ok = unsafe { ConvertSidToStringSidW(sid, &mut wide_ptr) };
    if ok == 0 || wide_ptr.is_null() {
        return Err(last_os_error("ConvertSidToStringSidW"));
    }
    let _guard = LocalMemGuard(wide_ptr.cast::<c_void>());
    // SAFETY: `ConvertSidToStringSidW` 返回以 NUL 结尾的 UTF-16 字符串。
    let mut len = 0usize;
    unsafe {
        while *wide_ptr.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(wide_ptr, len);
        Ok(String::from_utf16_lossy(slice))
    }
}

/// 以精确 SDDL 安全描述符创建本地严格单实例（`first_pipe_instance(true)` + `max_instances(1)`）Named Pipe 服务端。
pub(crate) fn create_named_pipe_server_with_sddl(
    pipe_name: &str,
    sddl: &str,
) -> IpcResult<NamedPipeServer> {
    let sd = SecurityDescriptor::from_sddl(sddl)?;
    let mut sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.as_raw(),
        bInheritHandle: FALSE,
    };
    let mut opts = ServerOptions::new();
    opts.first_pipe_instance(true)
        .max_instances(1)
        .reject_remote_clients(true)
        .access_inbound(true)
        .access_outbound(true);

    // SAFETY: `sa` 及其指向的 `sd` 在 `create_with_security_attributes_raw` 同步调用期间全程有效。
    let server = unsafe {
        opts.create_with_security_attributes_raw(
            pipe_name,
            (&mut sa as *mut SECURITY_ATTRIBUTES).cast::<c_void>(),
        )
    }?;
    Ok(server)
}

/// 读取当前已连接 Named Pipe 客户端的真实操作系统进程 ID。
pub(crate) fn named_pipe_client_pid(server: &NamedPipeServer) -> IpcResult<u32> {
    let raw_handle = server.as_raw_handle() as HANDLE;
    let mut pid: u32 = 0;
    // SAFETY: `server` 持有有效已连接管道句柄，`pid` 为合法输出指针。
    let ok = unsafe { GetNamedPipeClientProcessId(raw_handle, &mut pid) };
    if ok == 0 {
        return Err(last_os_error("GetNamedPipeClientProcessId"));
    }
    Ok(pid)
}

/// 通过 `ImpersonateNamedPipeClient` + `OpenThreadToken` + `RevertToSelf` 从当前已连接管道的内核安全上下文提取客户端真实 SID。
///
/// 消除通过 PID 反查进程的复用竞态与跨账号 `OpenProcess` 权限问题；
/// 若客户端尚未写入任何字节，Windows 可能返回 `ERROR_CANNOT_IMPERSONATE` (1368)。
pub(crate) fn named_pipe_client_sid_impersonated(server: &NamedPipeServer) -> IpcResult<String> {
    let raw_handle = server.as_raw_handle() as HANDLE;
    let _impersonation = ImpersonationGuard::enter(raw_handle)?;
    let mut raw_token: HANDLE = null_mut();
    // SAFETY: 线程处于有效模拟态，使用 `OpenAsSelf = TRUE` 以进程自身安全上下文打开线程模拟令牌。
    let ok = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &mut raw_token) };
    if ok == 0 {
        return Err(last_os_error("OpenThreadToken(TOKEN_QUERY)"));
    }
    let token = OwnedHandle::from_raw(raw_token, "OpenThreadToken(TOKEN_QUERY)")?;
    token_user_sid_from_token(token.raw())
}

/// 读取客户端已连接 Named Pipe 对端服务端的真实操作系统进程 ID（供侧车发送令牌前校验宿主身份）。
pub fn named_pipe_server_pid(client: &NamedPipeClient) -> IpcResult<u32> {
    let raw_handle = client.as_raw_handle() as HANDLE;
    let mut pid: u32 = 0;
    // SAFETY: `client` 持有有效已连接管道句柄，`pid` 为合法输出指针。
    let ok = unsafe { GetNamedPipeServerProcessId(raw_handle, &mut pid) };
    if ok == 0 {
        return Err(last_os_error("GetNamedPipeServerProcessId"));
    }
    Ok(pid)
}

/// 为宿主显式授权的插件 `working_dir` 赋予 Low Integrity (`S:(ML;OICI;NW;;;LW)`) 强制标签，
/// 使 Low Integrity 受限侧车仅能写入自身授权工作目录，而无法写入宿主其他 Medium Integrity 私有目录。
pub fn grant_low_integrity_label_to_dir(dir: &Path) -> IpcResult<()> {
    ensure_no_reparse_points(dir)?;
    let sd = SecurityDescriptor::from_sddl("S:(ML;OICI;NW;;;LW)")?;
    let mut sacl_present: BOOL = FALSE;
    let mut sacl: *mut ACL = null_mut();
    let mut sacl_defaulted: BOOL = FALSE;
    // SAFETY: `sd` 为有效安全描述符，输出指针均为栈上合法变量。
    let ok = unsafe {
        GetSecurityDescriptorSacl(
            sd.as_raw(),
            &mut sacl_present,
            &mut sacl,
            &mut sacl_defaulted,
        )
    };
    if ok == 0 || sacl_present == 0 || sacl.is_null() {
        return Err(last_os_error("GetSecurityDescriptorSacl"));
    }
    let mut dir_wide = encode_wide_os(dir.as_os_str());
    // SAFETY: `dir_wide` 以 NUL 结尾，`sacl` 在 `sd` 存活期间有效，仅更新 `LABEL_SECURITY_INFORMATION`。
    let status = unsafe {
        SetNamedSecurityInfoW(
            dir_wide.as_mut_ptr(),
            SE_FILE_OBJECT,
            LABEL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            null_mut(),
            sacl,
        )
    };
    if status != 0 {
        return Err(IpcError::PlatformError {
            operation: "SetNamedSecurityInfoW(LowIntegrity)",
            code: status,
        });
    }
    Ok(())
}

/// 侧车读完一次性引导载荷后清除管道类型标准输入句柄的继承位，避免 I/O Safety 隐患同时阻断子进程继承。
pub fn close_stdin_handle() {
    // SAFETY: 仅清除有效管道型 `STD_INPUT_HANDLE` 的 `HANDLE_FLAG_INHERIT`，不裸调 `CloseHandle` 破坏标准库所有权。
    unsafe {
        let h = GetStdHandle(STD_INPUT_HANDLE);
        if !h.is_null() && h != INVALID_HANDLE_VALUE && GetFileType(h) == FILE_TYPE_PIPE {
            let _ = SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0);
        }
    }
}

/// 检查指定 PID 对应的进程是否仍在运行。
pub fn is_process_alive(pid: u32) -> bool {
    // SAFETY: 仅请求最小查询权限判断进程存活状态。
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid) };
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return false;
    }
    let handle = OwnedHandle(raw);
    let mut code: u32 = 0;
    // SAFETY: `handle` 为有效进程句柄，`code` 为合法输出变量。
    let ok = unsafe { GetExitCodeProcess(handle.raw(), &mut code) };
    ok != 0 && code == STILL_ACTIVE as u32
}

pub(crate) fn last_os_error(operation: &'static str) -> IpcError {
    // SAFETY: 读取当前线程最近一次 Win32 系统调用错误码。
    let code = unsafe { GetLastError() };
    IpcError::PlatformError { operation, code }
}

#[cfg(test)]
#[path = "windows_ffi_tests.rs"]
mod tests;
