//! Windows 进程沙箱、防 TOCTOU 可执行文件锁定与 Job Object 管理子模块。

use std::collections::BTreeMap;
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use windows_sys::Win32::Foundation::{
    DUPLICATE_SAME_ACCESS, DuplicateHandle, FALSE, GENERIC_READ, HANDLE, INVALID_HANDLE_VALUE,
    TRUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
use windows_sys::Win32::Security::{
    CreateRestrictedToken, DISABLE_MAX_PRIVILEGE, GetLengthSid, PSID, SECURITY_ATTRIBUTES,
    SID_AND_ATTRIBUTES, SetTokenInformation, TOKEN_ADJUST_DEFAULT, TOKEN_ADJUST_SESSIONID,
    TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TokenIntegrityLevel,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_BEGIN, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_WRITE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileAttributesW, GetFileInformationByHandle,
    INVALID_FILE_ATTRIBUTES, OPEN_EXISTING, ReadFile, SetFilePointerEx, WriteFile,
};
use windows_sys::Win32::System::Console::{GetStdHandle, STD_ERROR_HANDLE, STD_OUTPUT_HANDLE};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, IsProcessInJob, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
    JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JobObjectBasicAccountingInformation, JobObjectExtendedLimitInformation,
    QueryInformationJobObject, SetInformationJobObject, TerminateJobObject,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW,
    DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcess,
    GetExitCodeProcess, INFINITE, InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
    OpenProcessToken, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROCESS_INFORMATION, ResumeThread,
    STARTF_USESTDHANDLES, STARTUPINFOEXW, STARTUPINFOW, TerminateProcess,
    UpdateProcThreadAttribute, WaitForSingleObject,
};

use super::{LocalMemGuard, OwnedHandle, last_os_error};
use crate::error::{IpcError, IpcResult};
use crate::platform::windows_encoding::{
    build_unicode_env_block, build_windows_command_line, encode_wide_nul, encode_wide_os,
};

/// 进程创建临界区互斥锁：仅在锁内短暂存在可继承副本句柄并配合 `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` 传入子进程，
/// 彻底杜绝并发启动多个侧车时的句柄继承泄漏竞态。
static SPAWN_INHERIT_LOCK: Mutex<()> = Mutex::new(());

/// Low Integrity 强制标签 SID（`SECURITY_MANDATORY_LOW_RID = 0x1000`）。
const LOW_INTEGRITY_SID: &str = "S-1-16-4096";

/// Win32 `winnt.h` 常量 `SE_GROUP_INTEGRITY (0x00000020)`。
const SE_GROUP_INTEGRITY: u32 = 0x0000_0020;

/// 沿路径链逐级拒绝 `FILE_ATTRIBUTE_REPARSE_POINT`（符号链接、目录联结 Junction 与挂载点），防路径劫持。
pub(crate) fn ensure_no_reparse_points(path: &Path) -> IpcResult<()> {
    let mut current = PathBuf::new();
    for component in path.components() {
        current.push(component.as_os_str());
        // 根目录（如 `C:\`）无需或无法作为子重解析点拒绝，但所有子目录与文件段必须检查。
        if matches!(
            component,
            std::path::Component::Prefix(_) | std::path::Component::RootDir
        ) {
            continue;
        }
        let wide = encode_wide_os(current.as_os_str());
        // SAFETY: `wide` 为以 NUL 结尾的 UTF-16 路径。
        let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
        if attrs == INVALID_FILE_ATTRIBUTES {
            return Err(IpcError::BinaryPolicyViolation(format!(
                "failed to inspect path attributes for `{}`",
                current.display()
            )));
        }
        if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(IpcError::BinaryPolicyViolation(format!(
                "reparse point / symlink is forbidden along path `{}`",
                current.display()
            )));
        }
    }
    Ok(())
}

/// 持只读共享锁（`FILE_SHARE_READ`，禁止写入与删除）的可执行文件句柄。
///
/// 在完成 SHA-256 校验后继续持有至 `CreateProcessAsUserW` 返回，消除校验与执行间的 TOCTOU 替换窗口。
pub(crate) struct LockedExecutable {
    handle: OwnedHandle,
}

impl LockedExecutable {
    /// 流式从已锁定的文件句柄计算 SHA-256 摘要，绝不按路径二次打开。
    pub(crate) fn compute_sha256(&self) -> IpcResult<[u8; 32]> {
        // SAFETY: 将已锁定文件句柄指针重置至偏移 0。
        let ok = unsafe { SetFilePointerEx(self.handle.raw(), 0, null_mut(), FILE_BEGIN) };
        if ok == 0 {
            return Err(last_os_error("SetFilePointerEx"));
        }
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        loop {
            let mut read: u32 = 0;
            // SAFETY: `self.handle` 为有效只读文件句柄，`buf` 为栈上有效可写缓冲区。
            let ok = unsafe {
                ReadFile(
                    self.handle.raw(),
                    buf.as_mut_ptr(),
                    buf.len() as u32,
                    &mut read,
                    null_mut(),
                )
            };
            if ok == 0 {
                return Err(last_os_error("ReadFile(executable)"));
            }
            if read == 0 {
                break;
            }
            hasher.update(&buf[..read as usize]);
        }
        let digest = hasher.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        Ok(out)
    }
}

/// 禁止重解析点并以仅 `FILE_SHARE_READ` 锁定可执行文件，防 TOCTOU 映像替换。
pub(crate) fn open_locked_executable(path: &Path) -> IpcResult<LockedExecutable> {
    ensure_no_reparse_points(path)?;
    let wide = encode_wide_os(path.as_os_str());
    // SAFETY: 以 `FILE_SHARE_READ`（禁写禁删）+ `FILE_FLAG_OPEN_REPARSE_POINT` 原子打开，防检查后被替换为符号链接或被篡改。
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ,
            null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    let handle = OwnedHandle::from_raw(raw, "CreateFileW(lock_executable)").map_err(|err| {
        IpcError::BinaryPolicyViolation(format!("failed to lock plugin binary: {err}"))
    })?;

    // SAFETY: `BY_HANDLE_FILE_INFORMATION` 为纯 POD 结构体，零初始化合法。
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `handle` 为有效文件句柄，`info` 为合法输出结构体。
    let ok = unsafe { GetFileInformationByHandle(handle.raw(), &mut info) };
    if ok == 0 {
        return Err(last_os_error("GetFileInformationByHandle"));
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(IpcError::BinaryPolicyViolation(
            "plugin binary must not be a reparse point or symlink".to_string(),
        ));
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
        return Err(IpcError::BinaryPolicyViolation(
            "plugin binary path must point to a regular file".to_string(),
        ));
    }
    // 持锁后再次复查整条路径链无重解析点，封堵首次检查与 `CreateFileW` 之间的父目录替换 TOCTOU 窗口。
    ensure_no_reparse_points(path)?;
    Ok(LockedExecutable { handle })
}

/// RAII 托管 `PROC_THREAD_ATTRIBUTE_LIST` 及其引用的句柄数组，确保存活期完全绑定于本类型。
struct ProcThreadAttrList {
    _backing: Vec<u64>,
    _handles: Box<[HANDLE]>,
    ptr: LPPROC_THREAD_ATTRIBUTE_LIST,
}

impl ProcThreadAttrList {
    fn with_handle_list(handles: Vec<HANDLE>) -> IpcResult<Self> {
        let mut boxed_handles = handles.into_boxed_slice();
        let mut size: usize = 0;
        // SAFETY: 按 MSDN 约定首调用传 null 探测所需字节数。
        unsafe {
            let _ = InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut size);
        }
        if size == 0 {
            return Err(last_os_error("InitializeProcThreadAttributeList(size)"));
        }
        let words = size.div_ceil(std::mem::size_of::<u64>());
        let mut backing = vec![0u64; words];
        let ptr = backing.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST;
        // SAFETY: `backing` 容量不小于 `size` 且生命周期覆盖 `DeleteProcThreadAttributeList`。
        let ok = unsafe { InitializeProcThreadAttributeList(ptr, 1, 0, &mut size) };
        if ok == 0 {
            return Err(last_os_error("InitializeProcThreadAttributeList(init)"));
        }
        // SAFETY: `boxed_handles` 位于堆上且移动 `Box<[HANDLE]>` 进 `Self` 时堆地址恒定不变，
        // 生命周期严格长于属性列表直到 `CreateProcessAsUserW` 返回后随 `Self` 析构。
        let updated = unsafe {
            UpdateProcThreadAttribute(
                ptr,
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                boxed_handles.as_mut_ptr().cast::<c_void>(),
                std::mem::size_of_val(&*boxed_handles),
                null_mut(),
                null_mut(),
            )
        };
        if updated == 0 {
            let err = last_os_error("UpdateProcThreadAttribute(HANDLE_LIST)");
            // SAFETY: 已成功初始化的属性列表在失败返回前必须释放。
            unsafe {
                DeleteProcThreadAttributeList(ptr);
            }
            return Err(err);
        }
        Ok(Self {
            _backing: backing,
            _handles: boxed_handles,
            ptr,
        })
    }

    fn as_raw(&self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.ptr
    }
}

impl Drop for ProcThreadAttrList {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            // SAFETY: `self.ptr` 经 `InitializeProcThreadAttributeList` 成功初始化且 `_backing` 仍存活。
            unsafe {
                DeleteProcThreadAttributeList(self.ptr);
            }
            self.ptr = null_mut();
        }
    }
}

/// Windows Job Object RAII 封装，强约束内存上限、进程数上限并保证销毁时连坐终结整棵进程树。
pub(crate) struct JobObject {
    handle: OwnedHandle,
}

impl JobObject {
    pub(crate) fn create(
        memory_limit_bytes: Option<usize>,
        active_process_limit: u32,
    ) -> IpcResult<Self> {
        // SAFETY: 创建匿名 Job Object，无外部共享指针依赖。
        let raw = unsafe { CreateJobObjectW(null(), null()) };
        let handle = OwnedHandle::from_raw(raw, "CreateJobObjectW")?;

        // SAFETY: `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` 为纯 POD C 结构体，全零初始化合法。
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        let mut flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        info.BasicLimitInformation.ActiveProcessLimit = active_process_limit;
        if let Some(mem) = memory_limit_bytes {
            flags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
            info.JobMemoryLimit = mem;
        }
        info.BasicLimitInformation.LimitFlags = flags;

        // SAFETY: `handle` 为有效 Job 句柄，`info` 大小与 `JobObjectExtendedLimitInformation` 精确匹配。
        let ok = unsafe {
            SetInformationJobObject(
                handle.raw(),
                JobObjectExtendedLimitInformation,
                (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast::<c_void>(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if ok == 0 {
            return Err(last_os_error("SetInformationJobObject"));
        }
        Ok(Self { handle })
    }

    pub(crate) fn assign_process(&self, process_handle: HANDLE) -> IpcResult<()> {
        // SAFETY: `self.handle` 为有效 Job 句柄，`process_handle` 为有效挂起态进程句柄。
        let ok = unsafe { AssignProcessToJobObject(self.handle.raw(), process_handle) };
        if ok == 0 {
            return Err(last_os_error("AssignProcessToJobObject"));
        }
        Ok(())
    }

    pub(crate) fn contains_process(&self, process_handle: HANDLE) -> IpcResult<bool> {
        let mut result: i32 = 0;
        // SAFETY: 两个句柄均有效且 `result` 为栈上合法输出变量。
        let ok = unsafe { IsProcessInJob(process_handle, self.handle.raw(), &mut result) };
        if ok == 0 {
            return Err(last_os_error("IsProcessInJob"));
        }
        Ok(result != 0)
    }

    /// 查询当前 Job Object 内仍存活的进程总数（包含子进程与全部后代进程）。
    pub(crate) fn active_processes(&self) -> IpcResult<u32> {
        // SAFETY: `JOBOBJECT_BASIC_ACCOUNTING_INFORMATION` 为纯 POD 结构体，零初始化合法。
        let mut accounting: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: `self.handle` 为有效 Job 句柄，`accounting` 大小与类型精确匹配。
        let ok = unsafe {
            QueryInformationJobObject(
                self.handle.raw(),
                JobObjectBasicAccountingInformation,
                (&mut accounting as *mut JOBOBJECT_BASIC_ACCOUNTING_INFORMATION).cast::<c_void>(),
                std::mem::size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                null_mut(),
            )
        };
        if ok == 0 {
            return Err(last_os_error("QueryInformationJobObject(BasicAccounting)"));
        }
        Ok(accounting.ActiveProcesses)
    }

    pub(crate) fn terminate(&self, exit_code: u32) -> IpcResult<()> {
        // SAFETY: 终结绑定在该 Job Object 内的所有子进程与孙子进程。
        let ok = unsafe { TerminateJobObject(self.handle.raw(), exit_code) };
        if ok == 0 {
            return Err(last_os_error("TerminateJobObject"));
        }
        Ok(())
    }
}

/// 受限子进程启动参数（内部传输给 `spawn_restricted_process`）。
pub(crate) struct SpawnProcessParams<'a> {
    pub executable: &'a Path,
    pub args: &'a [String],
    pub working_dir: &'a Path,
    pub env: &'a BTreeMap<String, String>,
    pub memory_limit_bytes: Option<usize>,
    pub active_process_limit: u32,
    pub inherit_stdio: bool,
    pub stdin_bootstrap: &'a [u8],
}

/// 受 Job Object 托管的降权侧车进程句柄。
pub(crate) struct ManagedProcess {
    pid: u32,
    process: OwnedHandle,
    job: JobObject,
}

impl ManagedProcess {
    pub(crate) fn pid(&self) -> u32 {
        self.pid
    }

    pub(crate) fn is_in_job(&self) -> IpcResult<bool> {
        self.job.contains_process(self.process.raw())
    }

    pub(crate) fn active_processes(&self) -> IpcResult<u32> {
        self.job.active_processes()
    }

    pub(crate) fn try_wait(&self) -> IpcResult<Option<u32>> {
        // SAFETY: 非阻塞轮询有效进程句柄退出状态。
        let wait = unsafe { WaitForSingleObject(self.process.raw(), 0) };
        if wait == WAIT_TIMEOUT {
            return Ok(None);
        }
        if wait != WAIT_OBJECT_0 {
            return Err(last_os_error("WaitForSingleObject(try_wait)"));
        }
        self.exit_code().map(Some)
    }

    pub(crate) fn wait_blocking(&self) -> IpcResult<u32> {
        // SAFETY: 等待有效进程句柄直至退出。
        let wait = unsafe { WaitForSingleObject(self.process.raw(), INFINITE) };
        if wait != WAIT_OBJECT_0 {
            return Err(last_os_error("WaitForSingleObject(INFINITE)"));
        }
        self.exit_code()
    }

    pub(crate) fn terminate_job_only(&self, exit_code: u32) -> IpcResult<()> {
        self.job.terminate(exit_code)
    }

    /// 终结整棵 Job 进程树并轮询 `JobObjectBasicAccountingInformation` 确认 `ActiveProcesses == 0`。
    pub(crate) fn terminate_tree(
        &self,
        exit_code: u32,
        confirm_timeout: Duration,
    ) -> IpcResult<()> {
        self.job.terminate(exit_code)?;
        let deadline = Instant::now() + confirm_timeout;
        loop {
            if self.job.active_processes()? == 0 {
                // 主进程同步等待一次（极短）以确保退出码状态稳定。
                // SAFETY: `self.process` 为有效进程句柄。
                let _ = unsafe { WaitForSingleObject(self.process.raw(), 50) };
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(IpcError::Timeout {
                    operation: "terminate_job_tree",
                    timeout: confirm_timeout,
                });
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn exit_code(&self) -> IpcResult<u32> {
        let mut code: u32 = 0;
        // SAFETY: `self.process` 为有效进程句柄，`code` 为合法输出指针。
        let ok = unsafe { GetExitCodeProcess(self.process.raw(), &mut code) };
        if ok == 0 {
            return Err(last_os_error("GetExitCodeProcess"));
        }
        Ok(code)
    }
}

/// 以受限令牌（`DISABLE_MAX_PRIVILEGE` + Low Integrity `S-1-16-4096`）、挂起态、Job Object 绑定与
/// 精确句柄白名单（`PROC_THREAD_ATTRIBUTE_HANDLE_LIST`）启动受管侧车进程，
/// 并通过一次性不可继承写端匿名 stdin 管道喂入引导 JSON 后立即关闭写端。
pub(crate) fn spawn_restricted_process(
    params: &SpawnProcessParams<'_>,
) -> IpcResult<ManagedProcess> {
    let job = JobObject::create(params.memory_limit_bytes, params.active_process_limit)?;
    let restricted_token = create_restricted_low_integrity_token()?;

    // 创建默认均不可继承的 stdin 匿名管道（8 KiB 缓冲远大于 4 KiB 引导上限，防写阻塞）。
    let (stdin_read_private, stdin_write) = create_non_inheritable_stdin_pipe()?;

    let app_wide = encode_wide_os(params.executable.as_os_str());
    let mut cmd_wide = encode_wide_nul(&build_windows_command_line(params.executable, params.args));
    let cwd_wide = encode_wide_os(params.working_dir.as_os_str());
    let env_block = build_unicode_env_block(params.env);

    // SAFETY: `PROCESS_INFORMATION` 与 `STARTUPINFOEXW` 均为纯 POD 结构体，零初始化合法。
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };

    {
        // 在临界区内短暂创建仅供本次 `CreateProcessAsUserW` 继承的独占句柄副本，并一律经 `HANDLE_LIST` 过滤。
        let _spawn_guard = SPAWN_INHERIT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let stdio = prepare_inheritable_stdio(stdin_read_private.raw(), params.inherit_stdio)?;
        let attr_list = ProcThreadAttrList::with_handle_list(stdio.handle_list)?;

        let mut si_ex: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
        si_ex.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
        si_ex.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        si_ex.StartupInfo.hStdInput = stdio.stdin;
        si_ex.StartupInfo.hStdOutput = stdio.stdout;
        si_ex.StartupInfo.hStdError = stdio.stderr;
        si_ex.lpAttributeList = attr_list.as_raw();

        let creation_flags = CREATE_SUSPENDED
            | CREATE_UNICODE_ENVIRONMENT
            | CREATE_NO_WINDOW
            | EXTENDED_STARTUPINFO_PRESENT;

        // SAFETY: 指针派生自完整 `STARTUPINFOEXW` 结构体而非其 `StartupInfo` 子字段，满足 Stacked/Tree Borrows；
        // 所有宽字符、环境块与 `attr_list`（含其内部 `Box<[HANDLE]>`）在调用期间全程有效；`cmd_wide` 可写。
        let ok = unsafe {
            CreateProcessAsUserW(
                restricted_token.raw(),
                app_wide.as_ptr(),
                cmd_wide.as_mut_ptr(),
                null(),
                null(),
                TRUE,
                creation_flags,
                env_block.as_ptr().cast::<c_void>(),
                cwd_wide.as_ptr(),
                (&si_ex as *const STARTUPINFOEXW).cast::<STARTUPINFOW>(),
                &mut pi,
            )
        };
        if ok == 0 {
            return Err(last_os_error("CreateProcessAsUserW"));
        }
        // 临界区结束即自动释放所有可继承副本 `_guards` 与 `attr_list`。
    }

    // 立即关闭宿主侧的私有 stdin 读端，确保子进程读完数据后必然收到 EOF。
    drop(stdin_read_private);

    let process = OwnedHandle::from_raw(pi.hProcess, "CreateProcessAsUserW(hProcess)")?;
    let thread = OwnedHandle::from_raw(pi.hThread, "CreateProcessAsUserW(hThread)")?;

    // 在挂起态完成 Job Object 绑定，彻底消除子进程在加入 Job 前先 fork 逃逸孙子进程的竞态窗口。
    if let Err(err) = job.assign_process(process.raw()) {
        // SAFETY: Job 绑定失败时立刻终止尚未恢复的挂起子进程，防止孤儿进程残留。
        unsafe {
            let _ = TerminateProcess(process.raw(), 1);
        }
        return Err(err);
    }

    // 恢复主线程；若失败先保存 `GetLastError` 再终止 Job，防止错误码被覆盖。
    // SAFETY: `thread` 为刚创建的挂起主线程有效句柄。
    let prev_suspend = unsafe { ResumeThread(thread.raw()) };
    if prev_suspend == u32::MAX {
        let err = last_os_error("ResumeThread");
        let _ = job.terminate(1);
        return Err(err);
    }
    drop(thread);

    if let Err(err) = write_all_handle(stdin_write.raw(), params.stdin_bootstrap) {
        let _ = job.terminate(1);
        return Err(err);
    }
    drop(stdin_write);

    Ok(ManagedProcess {
        pid: pi.dwProcessId,
        process,
        job,
    })
}

fn create_restricted_low_integrity_token() -> IpcResult<OwnedHandle> {
    let mut current_token: HANDLE = null_mut();
    let desired = TOKEN_DUPLICATE
        | TOKEN_ASSIGN_PRIMARY
        | TOKEN_QUERY
        | TOKEN_ADJUST_DEFAULT
        | TOKEN_ADJUST_SESSIONID;
    // SAFETY: `GetCurrentProcess` 返回当前进程伪句柄，输出令牌交给 `OwnedHandle` 托管。
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), desired, &mut current_token) };
    if ok == 0 {
        return Err(last_os_error("OpenProcessToken(current)"));
    }
    let current = OwnedHandle::from_raw(current_token, "OpenProcessToken(current)")?;

    let mut restricted_raw: HANDLE = null_mut();
    // SAFETY: 以 `DISABLE_MAX_PRIVILEGE` 从当前主令牌派生受限主令牌，剥离全部可提权特权。
    let ok = unsafe {
        CreateRestrictedToken(
            current.raw(),
            DISABLE_MAX_PRIVILEGE,
            0,
            null(),
            0,
            null(),
            0,
            null(),
            &mut restricted_raw,
        )
    };
    if ok == 0 {
        return Err(last_os_error("CreateRestrictedToken"));
    }
    let restricted = OwnedHandle::from_raw(restricted_raw, "CreateRestrictedToken")?;

    // 将受限主令牌强制降至 Low Integrity (`S-1-16-4096`)，构建内核级 Mandatory Integrity Control 隔离边界。
    let sid_wide = encode_wide_nul(LOW_INTEGRITY_SID);
    let mut low_sid: PSID = null_mut();
    // SAFETY: `sid_wide` 以 NUL 结尾，成功时 `low_sid` 由系统以 `LocalAlloc` 分配并转交 `LocalMemGuard`。
    let ok = unsafe { ConvertStringSidToSidW(sid_wide.as_ptr(), &mut low_sid) };
    if ok == 0 || low_sid.is_null() {
        return Err(last_os_error("ConvertStringSidToSidW(LowIntegrity)"));
    }
    let _sid_guard = LocalMemGuard(low_sid);

    // SAFETY: `low_sid` 为有效 SID 指针，`GetLengthSid` 返回其精确字节数。
    let sid_len = unsafe { GetLengthSid(low_sid) } as usize;
    let label_size = std::mem::size_of::<TOKEN_MANDATORY_LABEL>();
    let total_bytes = label_size.saturating_add(sid_len);
    // 分配单一连续 8 字节对齐缓冲区：头部存 `TOKEN_MANDATORY_LABEL`，尾部拷贝 `low_sid` 副本，
    // 彻底消除按 `size_of::<TOKEN_MANDATORY_LABEL>() + sid_len` 传栈指针时的越界读取风险。
    let mut buf = vec![0u64; total_bytes.div_ceil(std::mem::size_of::<u64>())];
    // SAFETY: `buf` 字节数不小于 `label_size + sid_len` 且按 8 字节对齐；
    // 先将 `low_sid` 拷贝至 `buf` 尾部，再令头部 `Label.Sid` 指向该连续副本。
    let ok = unsafe {
        let base_ptr = buf.as_mut_ptr().cast::<u8>();
        let sid_dst = base_ptr.add(label_size);
        std::ptr::copy_nonoverlapping(low_sid.cast::<u8>(), sid_dst, sid_len);
        let tml = TOKEN_MANDATORY_LABEL {
            Label: SID_AND_ATTRIBUTES {
                Sid: sid_dst.cast::<c_void>(),
                Attributes: SE_GROUP_INTEGRITY,
            },
        };
        std::ptr::write(base_ptr.cast::<TOKEN_MANDATORY_LABEL>(), tml);
        SetTokenInformation(
            restricted.raw(),
            TokenIntegrityLevel,
            base_ptr.cast::<c_void>(),
            total_bytes as u32,
        )
    };
    if ok == 0 {
        return Err(last_os_error("SetTokenInformation(TokenIntegrityLevel)"));
    }

    Ok(restricted)
}

fn create_non_inheritable_stdin_pipe() -> IpcResult<(OwnedHandle, OwnedHandle)> {
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: FALSE,
    };
    let mut read_raw: HANDLE = null_mut();
    let mut write_raw: HANDLE = null_mut();
    // SAFETY: 读写两端默认均不可继承，彻底消除创建与清除继承位之间的并发泄漏窗口。
    let ok = unsafe { CreatePipe(&mut read_raw, &mut write_raw, &sa, 8192) };
    if ok == 0 {
        return Err(last_os_error("CreatePipe(stdin)"));
    }
    let read_handle = OwnedHandle::from_raw(read_raw, "CreatePipe(read)")?;
    let write_handle = OwnedHandle::from_raw(write_raw, "CreatePipe(write)")?;
    Ok((read_handle, write_handle))
}

fn duplicate_inheritable(src: HANDLE) -> IpcResult<OwnedHandle> {
    let mut dup: HANDLE = null_mut();
    // SAFETY: 在 `SPAWN_INHERIT_LOCK` 临界区内为当前进程有效句柄复制独立可继承副本。
    let ok = unsafe {
        let cur = GetCurrentProcess();
        DuplicateHandle(cur, src, cur, &mut dup, 0, TRUE, DUPLICATE_SAME_ACCESS)
    };
    if ok == 0 {
        return Err(last_os_error("DuplicateHandle(inheritable)"));
    }
    OwnedHandle::from_raw(dup, "DuplicateHandle(inheritable)")
}

fn open_nul_inheritable() -> IpcResult<OwnedHandle> {
    let nul_wide = encode_wide_nul("NUL");
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: TRUE,
    };
    // SAFETY: 在 `SPAWN_INHERIT_LOCK` 临界区内打开 `NUL` 设备供子进程 stdout/stderr 丢弃输出。
    let nul_raw = unsafe {
        CreateFileW(
            nul_wide.as_ptr(),
            FILE_GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            &sa,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        )
    };
    OwnedHandle::from_raw(nul_raw, "CreateFileW(NUL)")
}

struct PreparedStdio {
    stdin: HANDLE,
    stdout: HANDLE,
    stderr: HANDLE,
    _guards: Vec<OwnedHandle>,
    handle_list: Vec<HANDLE>,
}

fn prepare_inheritable_stdio(
    stdin_read_private: HANDLE,
    inherit_stdio: bool,
) -> IpcResult<PreparedStdio> {
    let mut guards = Vec::with_capacity(3);
    let mut handle_list = Vec::with_capacity(3);

    let stdin_dup = duplicate_inheritable(stdin_read_private)?;
    let stdin_raw = stdin_dup.raw();
    handle_list.push(stdin_raw);
    guards.push(stdin_dup);

    if inherit_stdio {
        // SAFETY: 查询当前进程标准输出/错误句柄；若可复制为可继承内核句柄则列入白名单，否则回退至 `NUL`。
        let cur_out = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
        let cur_err = unsafe { GetStdHandle(STD_ERROR_HANDLE) };

        let out_dup = if !cur_out.is_null() && cur_out != INVALID_HANDLE_VALUE {
            duplicate_inheritable(cur_out).or_else(|_| open_nul_inheritable())?
        } else {
            open_nul_inheritable()?
        };
        let out_raw = out_dup.raw();
        handle_list.push(out_raw);
        guards.push(out_dup);

        let err_raw = if !cur_err.is_null() && cur_err != INVALID_HANDLE_VALUE && cur_err != cur_out
        {
            if let Ok(err_dup) = duplicate_inheritable(cur_err) {
                let raw = err_dup.raw();
                handle_list.push(raw);
                guards.push(err_dup);
                raw
            } else {
                out_raw
            }
        } else {
            out_raw
        };
        return Ok(PreparedStdio {
            stdin: stdin_raw,
            stdout: out_raw,
            stderr: err_raw,
            _guards: guards,
            handle_list,
        });
    }

    let nul_dup = open_nul_inheritable()?;
    let nul_raw = nul_dup.raw();
    // `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` 严禁重复句柄，因此 stdout/stderr 共用 `nul_raw` 时只入表一次。
    handle_list.push(nul_raw);
    guards.push(nul_dup);
    Ok(PreparedStdio {
        stdin: stdin_raw,
        stdout: nul_raw,
        stderr: nul_raw,
        _guards: guards,
        handle_list,
    })
}

fn write_all_handle(handle: HANDLE, mut data: &[u8]) -> IpcResult<()> {
    while !data.is_empty() {
        let chunk_len = u32::try_from(data.len()).unwrap_or(u32::MAX);
        let mut written: u32 = 0;
        // SAFETY: `handle` 为有效匿名管道写端，`data` 指向有效只读切片。
        let ok = unsafe { WriteFile(handle, data.as_ptr(), chunk_len, &mut written, null_mut()) };
        if ok == 0 {
            return Err(last_os_error("WriteFile(stdin_bootstrap)"));
        }
        if written == 0 {
            return Err(IpcError::SpawnFailed {
                reason: "wrote 0 bytes to sidecar stdin bootstrap pipe".to_string(),
            });
        }
        data = &data[written as usize..];
    }
    Ok(())
}
