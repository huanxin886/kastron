[English](plugins-ipc.md) | 简体中文

# 进程外 IPC 侧车插件

`kastron-plugin-ipc` 将不可信多租户代码、第三方二进制程序或含原生 C/C++ 依赖的插件放到独立的低权限 OS 子进程侧车中运行，通过版本化二进制帧协议（`KRIP` v1）通信，并内置心跳看门狗、指数退避重启与握手后稳定期熔断器。

## 当前平台支持与 `unsafe` 边界

- Windows 首发平台支持：当前 `kastron-plugin-ipc` 首发支持 Windows（`x86_64-pc-windows-msvc`），在非 Windows 目标平台编译会显式触发 `compile_error!`。后续版本将沿同一平台抽象层扩展 Linux 支持（`0600` Unix Domain Socket + `SO_PEERCRED` 对端身份核验 + 独立低权限 UID/GID + cgroup/prctl 进程树回收）。
- 受控最小 `unsafe` 边界：纵观整个 Kastron 工作区，仅 `crates/kastron-plugin-ipc/src/platform/{windows_ffi,windows_ffi_process}.rs` 允许使用 `unsafe` 调用 Win32 Named Pipe SDDL、受限令牌、句柄白名单与 Job Object 系统调用（强制 `unsafe_op_in_unsafe_fn = "deny"` 并封装为 RAII 句柄守卫）；其余全部模块（`config`、`error`、`protocol`、`sidecar`、`supervisor` 与 `gateway`）均强制标注 `#[forbid(unsafe_code)]`。

## Windows 进程沙箱与命名管道安全机制

`SidecarLauncher` 与 `SecurePipeServer` 在传输层与进程层叠加了十道内核级防护：

| 防护层次 | Win32 实现机制 | 防御目标 |
| --- | --- | --- |
| 随机不可预测管道名 | 基于 `BCryptGenRandom` 128-bit 熵生成 `\\.\pipe\kastron-ipc-<plugin>-<32_hex>` | 消除固定管道名碰撞与预测 |
| 首实例独占防蹲守 | `FILE_FLAG_FIRST_PIPE_INSTANCE` + `max_instances(1)`；握手被拒或取消后销毁旧管道并换全新随机名 | 阻断本机同名管道抢注蹲守与二次重连竞态 |
| 拒绝跨机 SMB 接入 | `PIPE_REJECT_REMOTE_CLIENTS` | 阻断经网络 SMB 访问本地命名管道 |
| 保护型最小 SDDL + MIC | `D:P(A;;GA;;;<host_sid>)S:(ML;;NW;;;LW)`；外部低权模式仅为 `allowed_sid` 授予 `0x0012019b` 数据读写掩码（不含 `FILE_CREATE_PIPE_INSTANCE`） | 拒绝 `Everyone`、`Anonymous`、`Network` 与 Untrusted 进程，放行 Low Integrity 侧车通信 |
| 双向内核对端鉴权 | 宿主侧核验 `GetNamedPipeClientProcessId`（受管 `ExactPid`）或 `ImpersonateNamedPipeClient` + `OpenThreadToken`（外部 `AllowedSid`）；侧车连入后发 `Hello` 前核验 `GetNamedPipeServerProcessId`（`expected_host_pid`） | 双向阻断未授权进程抢连以及假宿主诱导侧车泄露会话令牌 |
| 精确继承句柄白名单 | 默认 `bInheritHandle = FALSE`，在全局派生锁内经 `DuplicateHandle` + `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` 精确放行 | 消除多线程并发启动时的父进程句柄泄漏 |
| 一次性 `stdin` 引导投递 | 宿主经匿名管道单次写入 `Zeroizing` `SidecarBootstrap` JSON（`<= 4096 B`）后立即关闭写端；侧车读完即关闭 `stdin` 句柄并清零缓冲 | 确保管道名与 256-bit 会话令牌不出现在命令行参数或子进程 PEB 环境块中 |
| Low Integrity 受限令牌 | `CreateRestrictedToken(DISABLE_MAX_PRIVILEGE)` + `TokenIntegrityLevel` `S-1-16-4096`（RID `0x1000`）+ `CreateProcessAsUserW` | 阻断侧车写入宿主 Medium Integrity 私有目录（`PermissionDenied`），并阻断以 `PROCESS_VM_READ`/`WRITE`、`PROCESS_CREATE_THREAD` 打开宿主进程 |
| 防 TOCTOU 映像锁定校验 | `ensure_no_reparse_points` 沿整条路径链拒绝 NTFS 符号链接与 Directory Junction；以仅 `FILE_SHARE_READ` 锁定可执行文件完成 `expected_sha256` 校验并持锁至 `CreateProcessAsUserW` 返回 | 消除哈希校验与内核加载之间的二进制替换窗口 |
| Job Object 原子进程树回收 | `CREATE_SUSPENDED` 挂起创建 -> 绑定 `CreateJobObjectW`（`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` + 内存/活跃进程数硬上限）-> `ResumeThread`；终止时轮询 `JobObjectBasicAccountingInformation` 确认 `ActiveProcesses == 0` | 防止挂起前派生逃逸、限制内存与 fork 炸弹，并确保子/孙整棵进程树彻底清零 |

### 运行身份模式与环境隔离

`PluginConfig` 提供两种 `PrivilegeMode` 隔离模式：

- `PrivilegeMode::RestrictedCurrentUser`（默认受管模式）：由宿主直接以受限 Low Integrity 令牌派生并监管侧车。可执行文件须为无 `..` 和重解析点的绝对路径，且禁止位于可写的 `working_dir` 目录内（`working_dir` 会被授予 `S:(ML;OICI;NW;;;LW)` 标签，限制侧车只能在专属工作目录内读写临时文件）。
- `PrivilegeMode::ExternalLowPrivilegeSid { allowed_sid }`（独立低权限账号模式）：接入由独立低权限 Windows 服务账号运行的外部侧车。`validate_allowed_peer_sid` 显式拒绝 `S-1-1-0`（Everyone）、`S-1-5-2`、`S-1-5-7`、`S-1-5-11` 及 `S-1-5-32-*` 内置组等宽泛 SID，实现跨账号内核级句柄隔离（连同用户级 `PROCESS_TERMINATE` 也由内核 ACL 阻断）。

子进程环境变量默认清空（宿主 `USERPROFILE`、`APPDATA` 及任何密钥环境变量零继承），仅注入 `ResourcePolicy::allowed_env` 中显式声明的键值，且默认 `inherit_stdio = false`。

## 二进制帧协议 v1（`KRIP`）与头清洗契约

宿主与侧车在命名管道上运行全双工二进制帧协议，每帧以固定 20 字节帧头起始：

```text
 0       4       6       7       8               16              20
 +-------+-------+-------+-------+---------------+---------------+
 | MAGIC |  VER  | TYPE  | FLAGS |  REQUEST_ID   |  PAYLOAD_LEN  |
 | "KRIP"|   1   |  1B   |   0   |      8B       |      4B       |
 +-------+-------+-------+-------+---------------+---------------+
 |                   PAYLOAD (PAYLOAD_LEN bytes)                 |
 +---------------------------------------------------------------+
```

协议核心约束：

- 8 种 v1 `FrameType`：`Hello`、`HelloAck`、`Ping`、`Pong`、`InvokeRequest`、`InvokeResponse`、`Cancel` 与 `Shutdown`。控制帧 `Hello`/`HelloAck`/`Shutdown` 要求 `request_id == 0`，`Cancel` 要求 `request_id != 0`；响应状态码仅允许 `200..=599`（禁止 `1xx`）。
- 防 OOM 帧头预检与满 `1 MiB` 负载余量：解码端先校验 20 字节帧头与 `payload_len <= max_frame_bytes` 再分配内存。默认 `DEFAULT_MAX_FRAME_BYTES` 为 `1 MiB + 64 KiB`（`1088 KiB`），比默认 `DEFAULT_MAX_BODY_BYTES = 1 MiB` 多留出 `64 KiB` 头与元数据空间（全局硬上限 `HARD_MAX_FRAME_BYTES = 16 MiB`）。宿主发送请求前先经 `encode_frame_checked` 预检：单个超大请求直接返回 `IpcError::FrameTooLarge`（对外映射 `413 Payload Too Large`），不会断开当前侧车连接或影响同管道上的并发慢请求。
- 一次性作用域令牌 `ScopedSessionToken`：使用 `BCryptGenRandom` 生成 256-bit 随机密钥并存于 `Zeroizing<[u8; 32]>`，采用 `subtle::ConstantTimeEq` 恒定时间比对；握手阶段调用 `consume_for_handshake` 原子一次性消费，任何重放尝试立即返回 `IpcError::TokenReplayed`。
- 双向 HTTP 头净化：鉴权由宿主方法内侧 `AuthGate` 完成。入站方向仅转发 `ProtocolBudgets::allowed_request_headers`（默认 `["accept", "content-type", "x-request-id"]`）与只读身份快照 `CallerSnapshot { subject, scheme, scopes }`；`authorization`、`proxy-authorization`、`x-api-key`、`cookie`、`x-kastron-*`、`trailer` 及静态/动态 `Connection` 逐跳头禁止加入白名单。出站响应强制剥离逐跳头、`trailer`、`content-length`、`x-kastron-*`，且默认剥离 `set-cookie`（需通过 `IpcRouteConfig::with_allow_response_set_cookie(true)` 显式放行）。

## 看门狗、熔断器、有序取消与热发布代际隔离

`IpcPluginClient` 在进程监管与故障恢复上执行四项确定性规则：

- 全双工防饿死心跳看门狗：侧车内部拆分独立的高优先级控制写通道发送 `Pong` 与过载回执，避免慢业务阻塞心跳响应；宿主从随机 `nonce` `Ping` 帧实际写出的时刻起算 `heartbeat_timeout`（默认 `15s`，`heartbeat_interval = 5s`）。一旦看门狗判定卡死，立即失败排空全部在途请求并归还并发许可，强杀整棵 Job Object 进程树确认 `ActiveProcesses == 0`，再按指数退避（默认 `200ms` 至 `10s`）拉起新进程。
- 握手后稳定期熔断器（`CircuitBreaker`）：完成 `HelloAck` 握手（`record_handshake_ready`）不会立即清零历史故障窗口或退避步长，侧车必须持续健康运行满稳定期后才重置计数，防止 "握手成功随即崩溃" 死循环绕过熔断。当滑动窗口内故障达到阈值（默认 `30s` 内 `5` 次）时进入 `BreakerState::Open`（默认冷却 `15s`），冷却期内暂停拉起子进程并对请求快速返回 `503 Service Unavailable` + `Retry-After`（`plugin_circuit_open`）。
- 有序取消与禁止自动重试：尚在本地队列等待写出的请求被取消时直接原地摘除；已写出到管道的请求在客户端断连或超时后向侧车发送 `Cancel` 帧唤醒 `RequestContext::cancelled()`，且写出前会扣除排队耗时重算剩余 `deadline_ms`。任何已写入管道的请求在侧车崩溃后绝不自动重发，确保非幂等 `POST` 副作用至多执行一次。
- 热发布代际隔离（`IpcPluginModule`，`feature = "reload"`）：遵循 `Fresh -> Active -> Retired` 原子状态机，拒绝跨快照复用同一个 `Arc<IpcPluginModule>`；切换至新快照后，旧快照侧车会在存量请求自然排空后干净退出。

## 侧车实现与宿主挂载示例

### 编写独立侧车二进制（`SidecarRuntime`）

```rust
use std::sync::Arc;
use kastron_plugin_ipc::{
    InvokeRequest, InvokeResponse, RequestContext, SidecarHandler, SidecarHandlerFuture,
    SidecarRuntime,
};

struct EchoWorker;

impl SidecarHandler for EchoWorker {
    fn handle<'a>(
        &'a self,
        req: InvokeRequest,
        mut ctx: RequestContext,
    ) -> SidecarHandlerFuture<'a> {
        Box::pin(async move {
            tokio::select! {
                _ = ctx.cancelled() => {
                    InvokeResponse::plain(req.request_id, 504, b"cancelled".to_vec())
                }
                () = async {} => {
                    InvokeResponse::plain(req.request_id, 200, req.body)
                }
            }
        })
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 从 stdin 一次性读取引导信息、立即关闭 stdin 句柄、校验宿主 PID 并进入事件循环
    SidecarRuntime::run_from_stdin(Arc::new(EchoWorker)).await?;
    Ok(())
}
```

### 在宿主中从 `kastron.toml` 加载并挂载路由

在 `kastron.toml` 中启用 `[ipc]`（完整可替换块见 [`config/kastron.example.zh-CN.toml`](../../config/kastron.example.zh-CN.toml)），并通过 `ipc_proxy_handler` 接入路由：

```rust
use std::sync::Arc;
use std::time::Duration;
use kastron::{AccessPolicy, KastronApp, RouteSpec};
use kastron_config::ConfigLoader;
use kastron_plugin_ipc::{IpcPluginClient, IpcRouteConfig, ipc_proxy_handler};

pub async fn mount_ipc_sidecar(config_path: &str) -> Result<KastronApp, Box<dyn std::error::Error>> {
    let file_cfg = ConfigLoader::new().load_file_with_process_env(config_path)?;
    let mut plugins = file_cfg
        .to_ipc_plugin_configs()?
        .ok_or("ipc.enabled must be true")?;
    let plugin_cfg = plugins.remove(0);

    let client = Arc::new(IpcPluginClient::start(plugin_cfg)?);
    client.wait_ready(Duration::from_secs(5)).await?;

    let app = KastronApp::builder()
        .route(
            RouteSpec::post("ipc.echo", "/plugins/echo", AccessPolicy::public()),
            ipc_proxy_handler(
                Arc::clone(&client),
                IpcRouteConfig::new().with_timeout(Duration::from_secs(5)),
            ),
        )
        .build()?;

    Ok(app)
}
```

## 相关文档

- [WebAssembly Component 插件隔离](plugins-wasm.zh-CN.md)：面向第一方可信代码的低开销进程内 Component 隔离运行时。
- [热发布与模块生命周期](hot-reload.zh-CN.md)：通过 `IpcPluginModule` 在快照切换时平滑排空并回收旧代侧车进程。
- [配置参考手册](../config/configuration-reference.zh-CN.md)：`[ipc]`、`protocol_budgets`、`resource_policy` 与 `supervisor` 完整字段参考。
