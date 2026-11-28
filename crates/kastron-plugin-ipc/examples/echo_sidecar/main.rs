#![forbid(unsafe_code)]

//! Kastron M3 真实独立低权限插件侧车示例。
//!
//! 本二进制用于在真实 Windows 沙箱（`CreateRestrictedToken` + Low Integrity + Job Object +
//! SDDL Named Pipe）下演示并验证以下端到端能力与故障模式：
//! - `GET/POST /echo`：回显请求方法、路径、查询、过滤后的请求头、请求体与只读 `CallerSnapshot`；
//!   携带 `?inject_bad_headers=1` 时注入非法/逐跳响应头供网关清洗断言；
//! - `GET /slow?ms=2000&cancel_file=...`：监听 `ctx.cancelled()`，验证宿主取消帧实时传播；
//! - `GET /hang`：阻塞当前单线程运行时模拟侧车彻底卡死（停止响应心跳）；
//! - `POST /spawn-grandchild-and-hang?pid_file=...`：派生自身 `--sleep-grandchild <secs>` 作为
//!   孙子进程、写入 PID 标记文件后卡死，验证 `TerminateJobObject` 连坐清零整棵进程树；
//! - `POST /crash-now?side_effect_file=...`：先记录一次性副作用计数后立即以非零码退出，
//!   用于验证非幂等请求绝不自动重试以及握手成功后崩溃仍受退避与熔断器约束；
//! - `POST /probe-write`：尝试向请求体指定的路径写入探针文件并返回 OS 错误类型，
//!   用于实证 Low Integrity 侧车无法写入宿主 Medium Integrity 私有目录；
//! - `GET /env-probe`：返回侧车进程可见的全部环境变量键名，验证宿主敏感环境变量零泄露；
//! - `GET /stats`：返回当前侧车 PID、总请求数与已取消请求数；
//! - 环境变量 `KASTRON_SIDECAR_FAIL_FAST=1`：读完引导负载后立即以非零码退出，验证退避与熔断。

use std::fs::{self, OpenOptions};
use std::future::Future;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use kastron_plugin_ipc::sidecar::read_bootstrap_from_stdin;
use kastron_plugin_ipc::{
    CallerSnapshot, InvokeRequest, InvokeResponse, RequestContext, SidecarHandler, SidecarRuntime,
};
use serde::Serialize;

const DEFAULT_SLOW_MS: u64 = 2_000;
const DEFAULT_GRANDCHILD_SLEEP_SECS: u64 = 60;
const DEFAULT_HANG_SECS: u64 = 60;

#[derive(Serialize)]
struct EchoPayload {
    method: String,
    path: String,
    query: Option<String>,
    headers: Vec<(String, String)>,
    body: String,
    body_len: usize,
    caller: Option<CallerSnapshot>,
    pid: u32,
}

#[derive(Serialize)]
struct EnvProbePayload {
    pid: u32,
    env_keys: Vec<String>,
}

#[derive(Serialize)]
struct StatsPayload {
    pid: u32,
    total_requests: u64,
    cancelled_requests: u64,
}

#[derive(Serialize)]
struct ProbeWritePayload {
    ok: bool,
    error_kind: Option<String>,
}

struct EchoSidecarHandler {
    total_requests: AtomicU64,
    cancelled_requests: AtomicU64,
}

impl EchoSidecarHandler {
    fn new() -> Self {
        Self {
            total_requests: AtomicU64::new(0),
            cancelled_requests: AtomicU64::new(0),
        }
    }

    fn handle_echo(&self, req: InvokeRequest) -> InvokeResponse {
        let inject_bad_headers = query_param(req.query.as_deref(), "inject_bad_headers")
            .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
        let raw_echo = query_param(req.query.as_deref(), "raw")
            .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));

        if raw_echo {
            // 原样回传大字节负载，避免 JSON 展开导致满 1 MiB 负载翻倍超帧预算。
            let mut resp = InvokeResponse::plain(req.request_id, 200, req.body);
            resp.headers
                .push(("x-sidecar-echo".to_string(), "raw".to_string()));
            return resp;
        }

        let payload = EchoPayload {
            method: req.method,
            path: req.path,
            query: req.query,
            headers: req.headers,
            body_len: req.body.len(),
            body: String::from_utf8_lossy(&req.body).into_owned(),
            caller: req.caller,
            pid: std::process::id(),
        };
        let body = serde_json::to_vec(&payload).unwrap_or_else(|_| b"{}".to_vec());
        let mut resp = InvokeResponse::json_bytes(req.request_id, 200, body);
        resp.headers
            .push(("x-sidecar-echo".to_string(), "ok".to_string()));
        if inject_bad_headers {
            // 故意注入禁止响应头、动态 Connection 逐跳头与 Set-Cookie，供网关清洗测试断言。
            resp.headers.push((
                "x-kastron-forged".to_string(),
                "should-be-stripped".to_string(),
            ));
            resp.headers.push((
                "connection".to_string(),
                "keep-alive, x-hop-secret".to_string(),
            ));
            resp.headers
                .push(("x-hop-secret".to_string(), "hop-must-drop".to_string()));
            resp.headers
                .push(("set-cookie".to_string(), "sid=forged".to_string()));
            resp.headers
                .push(("trailer".to_string(), "x-checksum".to_string()));
            resp.headers
                .push(("transfer-encoding".to_string(), "chunked".to_string()));
        }
        resp
    }

    fn handle_env_probe(&self, req: InvokeRequest) -> InvokeResponse {
        let mut env_keys: Vec<String> = std::env::vars_os()
            .map(|(k, _)| k.to_string_lossy().into_owned())
            .collect();
        env_keys.sort();
        let payload = EnvProbePayload {
            pid: std::process::id(),
            env_keys,
        };
        let body = serde_json::to_vec(&payload).unwrap_or_else(|_| b"{}".to_vec());
        InvokeResponse::json_bytes(req.request_id, 200, body)
    }

    fn handle_stats(&self, req: InvokeRequest) -> InvokeResponse {
        let payload = StatsPayload {
            pid: std::process::id(),
            total_requests: self.total_requests.load(Ordering::SeqCst),
            cancelled_requests: self.cancelled_requests.load(Ordering::SeqCst),
        };
        let body = serde_json::to_vec(&payload).unwrap_or_else(|_| b"{}".to_vec());
        InvokeResponse::json_bytes(req.request_id, 200, body)
    }

    fn handle_probe_write(&self, req: InvokeRequest) -> InvokeResponse {
        let target = String::from_utf8_lossy(&req.body).trim().to_string();
        if target.is_empty() {
            return InvokeResponse::plain(req.request_id, 400, "empty target path");
        }
        let payload = match fs::write(&target, b"low-integrity-probe") {
            Ok(()) => ProbeWritePayload {
                ok: true,
                error_kind: None,
            },
            Err(err) => ProbeWritePayload {
                ok: false,
                error_kind: Some(format!("{:?}", err.kind())),
            },
        };
        let body = serde_json::to_vec(&payload).unwrap_or_else(|_| b"{}".to_vec());
        InvokeResponse::json_bytes(req.request_id, 200, body)
    }

    fn handle_crash_now(&self, req: InvokeRequest) -> ! {
        if let Some(marker) =
            query_param(req.query.as_deref(), "side_effect_file").and_then(safe_workdir_file)
        {
            if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(marker) {
                let _ = writeln!(file, "pid={}", std::process::id());
                let _ = file.sync_all();
            }
        }
        std::process::exit(43);
    }

    fn handle_spawn_grandchild_and_hang(&self, req: InvokeRequest) -> InvokeResponse {
        let sleep_secs = query_param(req.query.as_deref(), "sleep_secs")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(DEFAULT_GRANDCHILD_SLEEP_SECS)
            .clamp(1, 300);
        let pid_file_name =
            query_param(req.query.as_deref(), "pid_file").unwrap_or("grandchild.pid");

        let pid_path = match safe_workdir_file(pid_file_name) {
            Some(path) => path,
            None => {
                return InvokeResponse::plain(req.request_id, 400, "invalid pid_file name");
            }
        };

        let exe = match std::env::current_exe() {
            Ok(exe) => exe,
            Err(err) => {
                return InvokeResponse::plain(
                    req.request_id,
                    500,
                    format!("failed to locate current exe: {err}"),
                );
            }
        };

        // 派生自身进入 `--sleep-grandchild` 纯休眠模式，不依赖 cmd.exe/PATH，
        // 在清空环境变量的受限沙箱内也能 100% 稳定创建真实的同 Job Object 孙子进程。
        let child = match Command::new(exe)
            .arg("--sleep-grandchild")
            .arg(sleep_secs.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(child) => child,
            Err(err) => {
                return InvokeResponse::plain(
                    req.request_id,
                    500,
                    format!("failed to spawn grandchild: {err}"),
                );
            }
        };

        let grandchild_pid = child.id();
        if let Err(err) = atomic_write_marker(&pid_path, &grandchild_pid.to_string()) {
            return InvokeResponse::plain(
                req.request_id,
                500,
                format!("failed to record grandchild pid: {err}"),
            );
        }

        // 在当前单线程 Tokio 运行时中同步阻塞，模拟侧车彻底卡死（停止响应心跳与请求），
        // 等待宿主看门狗超时后调用 TerminateJobObject 连坐回收侧车及孙子进程。
        std::thread::sleep(Duration::from_secs(DEFAULT_HANG_SECS));
        InvokeResponse::plain(req.request_id, 200, "resumed")
    }
}

impl SidecarHandler for EchoSidecarHandler {
    fn handle(
        &self,
        mut ctx: RequestContext,
        req: InvokeRequest,
    ) -> Pin<Box<dyn Future<Output = InvokeResponse> + Send + '_>> {
        Box::pin(async move {
            self.total_requests.fetch_add(1, Ordering::SeqCst);
            match req.path.as_str() {
                "/echo" => self.handle_echo(req),
                "/env-probe" => self.handle_env_probe(req),
                "/stats" => self.handle_stats(req),
                "/probe-write" => self.handle_probe_write(req),
                "/crash-now" => self.handle_crash_now(req),
                "/slow" => {
                    let delay_ms = query_param(req.query.as_deref(), "ms")
                        .and_then(|v| v.parse::<u64>().ok())
                        .unwrap_or(DEFAULT_SLOW_MS);
                    let cancel_file = query_param(req.query.as_deref(), "cancel_file")
                        .and_then(safe_workdir_file);
                    let mut drop_guard = SlowDropMarker {
                        path: cancel_file.clone(),
                        completed: false,
                    };

                    tokio::select! {
                        reason = ctx.cancelled() => {
                            drop_guard.completed = true;
                            self.cancelled_requests.fetch_add(1, Ordering::SeqCst);
                            if let Some(path) = cancel_file {
                                let _ = atomic_write_marker(&path, &format!("{reason:?}"));
                            }
                            InvokeResponse::plain(req.request_id, 499, "cancelled")
                        }
                        _ = tokio::time::sleep(Duration::from_millis(delay_ms)) => {
                            drop_guard.completed = true;
                            InvokeResponse::plain(req.request_id, 200, "slow-done")
                        }
                    }
                }
                "/hang" => {
                    let hang_secs = query_param(req.query.as_deref(), "secs")
                        .and_then(|v| v.parse::<u64>().ok())
                        .unwrap_or(DEFAULT_HANG_SECS)
                        .clamp(1, 300);
                    // 同步阻塞当前单线程运行时以冻结心跳响应，触发看门狗超时强杀。
                    std::thread::sleep(Duration::from_secs(hang_secs));
                    InvokeResponse::plain(req.request_id, 200, "unhung")
                }
                "/spawn-grandchild-and-hang" => self.handle_spawn_grandchild_and_hang(req),
                _ => InvokeResponse::plain(req.request_id, 404, "not found"),
            }
        })
    }
}

/// 当侧车运行时因本地 `deadline_ms` 到期而直接中止在途 handler future 时，
/// 仍能向测试标记文件记录中止事实，以区分「提前终止」与「继续执行完整个 sleep」。
struct SlowDropMarker {
    path: Option<PathBuf>,
    completed: bool,
}

impl Drop for SlowDropMarker {
    fn drop(&mut self) {
        if !self.completed {
            if let Some(path) = &self.path {
                let _ = atomic_write_marker(path, "SidecarDeadlineDropped");
            }
        }
    }
}

fn query_param<'a>(query: Option<&'a str>, key: &str) -> Option<&'a str> {
    let q = query?;
    for pair in q.split('&') {
        let (k, v) = pair.split_once('=')?;
        if k == key {
            return Some(v);
        }
    }
    None
}

/// 限制标记文件只能落在当前工作目录顶层，拒绝路径分隔符或父目录穿越。
fn safe_workdir_file(name: &str) -> Option<PathBuf> {
    if name.is_empty()
        || name.len() > 128
        || name == "."
        || name == ".."
        || name.contains(['/', '\\', ':', '\0'])
    {
        return None;
    }
    Some(PathBuf::from(name))
}

fn atomic_write_marker(path: &Path, content: &str) -> std::io::Result<()> {
    let tmp_name = format!(
        ".{}.{}.tmp",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("marker"),
        std::process::id()
    );
    let tmp_path = path.with_file_name(tmp_name);
    fs::write(&tmp_path, content.as_bytes())?;
    fs::rename(&tmp_path, path)?;
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).is_some_and(|arg| arg == "--sleep-grandchild") {
        let secs = args
            .get(2)
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(DEFAULT_GRANDCHILD_SLEEP_SECS)
            .clamp(1, 300);
        std::thread::sleep(Duration::from_secs(secs));
        return;
    }

    // 在快速失败模式下先消费一次性 stdin 引导载荷，避免与宿主写入 stdin 发生 BrokenPipe 竞态，
    // 再立即以非零状态码退出，供监督器确定性触发指数退避与熔断器。
    if std::env::var("KASTRON_SIDECAR_FAIL_FAST").is_ok_and(|v| v == "1") {
        let _ = read_bootstrap_from_stdin();
        std::process::exit(42);
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build current_thread tokio runtime for echo_sidecar");

    // 可选「握手后延迟崩溃」模式，用于验证握手成功后反复崩溃同样受滑动窗口熔断器约束。
    if let Ok(ms_str) = std::env::var("KASTRON_SIDECAR_CRASH_AFTER_MS") {
        if let Ok(ms) = ms_str.parse::<u64>() {
            rt.spawn(async move {
                tokio::time::sleep(Duration::from_millis(ms.max(10))).await;
                std::process::exit(44);
            });
        }
    }

    let handler = Arc::new(EchoSidecarHandler::new());
    if let Err(err) = rt.block_on(SidecarRuntime::run_from_stdin(handler)) {
        eprintln!("echo_sidecar exited with error: {err}");
        std::process::exit(1);
    }
}
