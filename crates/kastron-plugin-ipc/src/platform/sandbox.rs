use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::config::{
    PluginBinarySpec, PrivilegeMode, ResourcePolicy, validate_executable_outside_working_dir,
};
use crate::error::{IpcError, IpcResult};
use crate::platform::windows_ffi::{
    ManagedProcess, SpawnProcessParams, ensure_no_reparse_points, grant_low_integrity_label_to_dir,
    is_process_alive, open_locked_executable, spawn_restricted_process,
};
use crate::protocol::SidecarBootstrap;

const DEFAULT_TERMINATE_CONFIRM_TIMEOUT: Duration = Duration::from_secs(5);

/// 以禁止重解析点且持只读共享锁（`FILE_SHARE_READ`）的方式流式计算文件 SHA-256 摘要。
pub fn compute_file_sha256(path: &Path) -> IpcResult<[u8; 32]> {
    let locked = open_locked_executable(path)?;
    locked.compute_sha256()
}

/// 校验插件二进制策略：严格绝对路径、沿路径链禁止重解析点/符号链接、持锁验证常规文件与可选 SHA-256。
pub fn verify_binary_policy(spec: &PluginBinarySpec) -> IpcResult<()> {
    spec.validate()?;
    let locked = open_locked_executable(&spec.executable)?;
    if let Some(expected) = spec.expected_sha256 {
        let actual = locked.compute_sha256()?;
        if actual != expected {
            return Err(IpcError::BinaryPolicyViolation(
                "plugin binary sha256 digest mismatch".to_string(),
            ));
        }
    }
    Ok(())
}

/// 侧车进程启动规格（由监督器在每次启动/重启侧车前组装）。
#[derive(Clone, Debug)]
pub struct LaunchSpec {
    pub binary: PluginBinarySpec,
    pub privilege: PrivilegeMode,
    pub resources: ResourcePolicy,
    pub bootstrap: SidecarBootstrap,
}

impl LaunchSpec {
    pub fn validate(&self) -> IpcResult<()> {
        self.binary.validate()?;
        self.privilege.validate()?;
        self.resources.validate()?;
        if matches!(self.privilege, PrivilegeMode::RestrictedCurrentUser) {
            validate_executable_outside_working_dir(
                &self.binary.executable,
                &self.resources.working_dir,
            )?;
        }
        self.bootstrap.validate()?;
        Ok(())
    }
}

/// 受限沙箱侧车启动器。
///
/// 在启动子进程前依次完成：
/// 1. 禁止重解析点并以仅 `FILE_SHARE_READ` 锁定可执行文件，在持锁期间完成 SHA-256 校验；
/// 2. 拒绝 `working_dir` 含重解析点并为其授予 Low Integrity 可写标签；
/// 3. 将引导负载序列化为 `Zeroizing<Vec<u8>>`（离开作用域自动清零）；
/// 4. 在继续持有可执行文件只读锁期间，以 `CreateRestrictedToken(DISABLE_MAX_PRIVILEGE)` + Low Integrity
///    + `CREATE_SUSPENDED` + `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` + `JobObject` 拉起进程树，彻底防 TOCTOU。
pub struct SidecarLauncher;

impl SidecarLauncher {
    pub fn launch(spec: &LaunchSpec) -> IpcResult<ManagedSidecar> {
        spec.validate()?;
        if !matches!(spec.privilege, PrivilegeMode::RestrictedCurrentUser) {
            return Err(IpcError::InvalidConfig(
                "SidecarLauncher::launch only supports PrivilegeMode::RestrictedCurrentUser; external low-privilege sidecars are managed externally".to_string(),
            ));
        }
        if !spec.resources.working_dir.is_dir() {
            return Err(IpcError::InvalidConfig(
                "resources.working_dir does not exist or is not a directory".to_string(),
            ));
        }
        ensure_no_reparse_points(&spec.resources.working_dir)?;

        // 持锁校验可执行映像并一直保持锁定直至 `CreateProcessAsUserW` 返回，防 TOCTOU 替换。
        let locked_exe = open_locked_executable(&spec.binary.executable)?;
        if let Some(expected) = spec.binary.expected_sha256 {
            let actual = locked_exe.compute_sha256()?;
            if actual != expected {
                return Err(IpcError::BinaryPolicyViolation(
                    "plugin binary sha256 digest mismatch".to_string(),
                ));
            }
        }

        // 为授权工作目录附加 Low Integrity 可写标签，确保 Low Integrity 侧车仅能写入自身工作目录。
        grant_low_integrity_label_to_dir(&spec.resources.working_dir)?;

        let bootstrap_bytes = spec.bootstrap.to_zeroizing_json_line()?;
        let params = SpawnProcessParams {
            executable: &spec.binary.executable,
            args: &spec.binary.args,
            working_dir: &spec.resources.working_dir,
            env: &spec.resources.allowed_env,
            memory_limit_bytes: spec.resources.memory_limit_bytes,
            active_process_limit: spec.resources.active_process_limit,
            inherit_stdio: spec.resources.inherit_stdio,
            stdin_bootstrap: &bootstrap_bytes,
        };
        let process = spawn_restricted_process(&params)?;
        drop(locked_exe);
        Ok(ManagedSidecar { process })
    }

    /// 在统一异步硬截止时间内于 `spawn_blocking` 中启动侧车并投递 stdin 引导载荷。
    ///
    /// 若超时或上层任务被取消，后台创建出的任何进程都会被原子 `terminate_tree` 清理，绝不泄漏孤儿进程。
    pub async fn launch_with_timeout(
        spec: LaunchSpec,
        timeout: Duration,
    ) -> IpcResult<ManagedSidecar> {
        let cancelled = Arc::new(AtomicBool::new(false));
        let cancel_flag = Arc::clone(&cancelled);

        struct CancelOnDrop(Arc<AtomicBool>);
        impl Drop for CancelOnDrop {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }
        let guard = CancelOnDrop(Arc::clone(&cancelled));

        let join = tokio::task::spawn_blocking(move || {
            if cancel_flag.load(Ordering::Acquire) {
                return Err(IpcError::Timeout {
                    operation: "launch_sidecar",
                    timeout,
                });
            }
            let sidecar = Self::launch(&spec)?;
            if cancel_flag.load(Ordering::Acquire) {
                let _ = sidecar.terminate_tree();
                return Err(IpcError::Timeout {
                    operation: "launch_sidecar",
                    timeout,
                });
            }
            Ok(sidecar)
        });

        match tokio::time::timeout(timeout, join).await {
            Ok(Ok(Ok(sidecar))) => {
                // 正常交付侧车，显式解除 drop-cancel（已成功返回，后续无需取消）。
                std::mem::forget(guard);
                Ok(sidecar)
            }
            Ok(Ok(Err(err))) => Err(err),
            Ok(Err(_)) => Err(IpcError::SpawnFailed {
                reason: "sidecar launch blocking task panicked".to_string(),
            }),
            Err(_) => {
                // `guard` drop 将置 `cancelled = true`，若阻塞任务随后完成会立刻自毁进程树。
                Err(IpcError::Timeout {
                    operation: "launch_sidecar",
                    timeout,
                })
            }
        }
    }
}

/// 宿主侧持有的受管侧车进程句柄（绑定专属 Windows Job Object）。
///
/// 析构时由于 Job Object 设置了 `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`，
/// 即便宿主异常退出或丢弃句柄，内核也会自动连坐终止整个子进程树。
pub struct ManagedSidecar {
    process: ManagedProcess,
}

impl ManagedSidecar {
    pub fn pid(&self) -> u32 {
        self.process.pid()
    }

    pub fn is_alive(&self) -> bool {
        is_process_alive(self.process.pid())
    }

    pub fn is_in_job(&self) -> IpcResult<bool> {
        self.process.is_in_job()
    }

    /// 返回当前 Job Object 内仍活跃的进程数（含主进程与所有后代进程）。
    pub fn active_processes(&self) -> IpcResult<u32> {
        self.process.active_processes()
    }

    /// 非阻塞轮询侧车退出码；若仍在运行返回 `Ok(None)`。
    pub fn try_wait(&self) -> IpcResult<Option<u32>> {
        self.process.try_wait()
    }

    /// 异步等待侧车进程退出并返回退出码。
    pub async fn wait(&self) -> IpcResult<u32> {
        loop {
            if let Some(code) = self.process.try_wait()? {
                return Ok(code);
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    /// 阻塞等待侧车进程退出（供同步场景或测试使用）。
    pub fn wait_blocking(&self) -> IpcResult<u32> {
        self.process.wait_blocking()
    }

    /// 同步通过 `TerminateJobObject` 强杀整棵进程树并确认 `ActiveProcesses == 0`。
    pub fn terminate_tree(&self) -> IpcResult<()> {
        self.process
            .terminate_tree(1, DEFAULT_TERMINATE_CONFIRM_TIMEOUT)
    }

    /// 异步通过 `TerminateJobObject` 强杀整棵进程树并异步轮询确认 `ActiveProcesses == 0`，不阻塞 Tokio worker。
    pub async fn terminate_tree_async(&self, confirm_timeout: Duration) -> IpcResult<()> {
        self.process.terminate_job_only(1)?;
        let deadline = Instant::now() + confirm_timeout;
        loop {
            if self.process.active_processes()? == 0 {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(IpcError::Timeout {
                    operation: "terminate_job_tree",
                    timeout: confirm_timeout,
                });
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_binary_sha256_policy_and_locks_file() {
        let dir = std::env::temp_dir().join(format!("kastron-ipc-sha-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let bin = dir.join("fake_plugin.bin");
        std::fs::write(&bin, b"kastron-plugin-binary-payload").unwrap();

        let digest = compute_file_sha256(&bin).unwrap();
        let good = PluginBinarySpec::new(&bin).with_expected_sha256(digest);
        assert!(verify_binary_policy(&good).is_ok());

        // 验证持锁期间拒绝写入（防 TOCTOU 映像替换）
        let locked = open_locked_executable(&bin).unwrap();
        assert!(
            std::fs::OpenOptions::new().write(true).open(&bin).is_err(),
            "locked executable must reject concurrent writers"
        );
        assert_eq!(locked.compute_sha256().unwrap(), digest);
        drop(locked);

        let mut wrong_digest = digest;
        wrong_digest[0] ^= 0xff;
        let bad = PluginBinarySpec::new(&bin).with_expected_sha256(wrong_digest);
        assert!(matches!(
            verify_binary_policy(&bad),
            Err(IpcError::BinaryPolicyViolation(_))
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
