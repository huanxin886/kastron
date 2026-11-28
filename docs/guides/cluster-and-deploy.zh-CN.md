[English](cluster-and-deploy.md) | 简体中文

# 反向隧道集群与签名远程部署

`kastron-cluster` 与 `kastron-deploy` 将跨节点请求转发与远程代码交付拆分为职责正交的两层：

- `kastron-cluster` 通过物理双通道 mTLS 1.3 + Yamux 反向隧道（`KRCL` v1 线协议）将零入站监听的 Worker 节点接入 Master 网关，协议层仅承载节点会话生命周期与受预算约束的有限 HTTP/1.1 请求响应，不包含任何远程代码下发指令。
- `kastron-deploy` 运行在 Worker 节点上，直接复用常规集群业务数据流，同时把包括 Master 在内的整条传输链路视为不可信搬运层：所有远程部署必须通过本地双角色 Ed25519 阈值信任根验签与本地不可扩权的能力上限裁决，且仅接受原始 WebAssembly Component 二进制在线编译。

两个 crate 全量开启 `#![forbid(unsafe_code)]`。

## 第一部分：反向隧道集群（`kastron-cluster`）

### 强制双向 mTLS 1.3、SPIFFE 节点身份与动态轮换

集群所有控制面与数据面连接均强制双向 TLS 1.3，不留降级或会话重放旁路：

- 锁定 TLS 1.3 并禁用 0-RTT 与会话恢复：`MasterTlsConfig` 与 `WorkerTlsConfig` 显式关闭早期数据（`max_early_data_size = 0`、`enable_early_data = false`）与会话票据（`NoServerSessionStorage`、`Resumption::disabled()`），每次建连与重连均执行完整握手。
- 绑定角色与环境的 SPIFFE URI SAN：节点证书必须包含格式为 `spiffe://kastron/<env>/<role>/<node_id>` 的 URI SAN（信任域固定为 `"kastron"`）。Master 侧 `RevokingClientCertVerifier` 强制要求客户端证书且锁定对端角色为 `NodeRole::Worker` 及匹配 `expected_environment`；Worker 侧 `RevokingServerCertVerifier` 同时核验 WebPKI `ServerName`、`NodeRole::Master`、环境标识，并强制要求控制通道与数据通道连向同一个 Master `NodeIdentity`。
- 原子证书热轮换与到期强断：`DynamicTlsMaterial::rotate(&TlsCertBundle)` 在替换前先核验公私钥匹配（`keys_match()`）、SPIFFE 角色一致且证书未过期，随后原子发布新的 `TlsMaterialSnapshot`。运行期双方实时监控活跃会话的叶子证书 `not_after_unix`，一旦任一方证书自然到期立即调用 `abort_immediately()` 切断通道并摘除节点。

### 物理双通道 Yamux 反向隧道与零入站 Worker

Worker 节点严格保持零入站监听端口（在 Worker 配置上设置 `control_bind_addr` 或 `data_bind_addr` 会被直接拒绝），仅主动向外拨号连接 Master 的两个物理独立监听端口：

| 通道类型 | ALPN 标识 | 默认并发流 / 连接窗口 | 承载帧类型 |
| --- | --- | --- | --- |
| 控制通道 | `kastron-ctrl/1` | `16` 流 / `4 MiB` | `SessionBind`、`SessionActivate`、`Heartbeat`、`HeartbeatAck`、`DrainNode`、`ResumeNode`、`SessionClose` |
| 数据通道 | `kastron-data/1` | `64` 流 / `16 MiB` | `TunnelRequest`、`TunnelResponse`、`TunnelCancel` |

将控制面与数据面隔离在两条独立 TCP 连接上，避免了大响应体或慢速消费占满内核套接字发送缓冲后阻塞控制面心跳（单/双 TCP 延迟对比实测见[性能基线](../benchmarks.zh-CN.md)）。

会话配对与请求转发遵循四项核心不变量：

1. 控制通道优先预占与单调 `SessionEpoch`：Worker 先建立控制通道预占配对槽位，未匹配的裸数据通道直接拒收。每次配对成功由 Master 分配全局单调不可复用的 `SessionEpoch(u64)`，所有心跳续约、断连清理与健康摘除均核对 `(node_id, session_id, session_epoch)`，防止旧会话迟到的关闭事件误删新接管会话，也禁止租约过期后的迟到心跳复活会话。
2. 独立持久控制帧读取任务：双端控制循环均由独立持久读取任务解码完整帧后经有界 `mpsc` 投递，避免 `tokio::select!` 心跳分支切换截断跨周期到达的分片 TLS 密文。
3. Master 实测健康度调度：请求选路仅依据 Master 本地实测的在途请求数、EWMA 延迟与连续传输失败计数，Worker 上报的 `observed_inflight` 与 `cpu_milli` 仅作只读观测。
4. `KRCL` v1 分帧预算与方向化头清洗：线协议采用固定 20 字节大端帧头（`MAGIC = "KRCL"`，版本 `1`），在分配载荷内存前按帧类型封顶（控制帧硬上限 `64 KiB`，数据帧硬上限 `16 MiB`）。进入隧道前，`SupportMatrix::v1_frozen()` 默认拦截 `Upgrade`、WebSocket、`SSE`（`text/event-stream`）以及预声明或实际出现的 chunked `Trailers`（返回 `501 Not Implemented`，升级类可配置返回 `426`）。`RequestHeaderPolicy::strict()` 默认剥离 `authorization`、`cookie`、`x-api-key`、`proxy-authorization`、`x-kastron-*` 与逐跳头，仅透传经 `AuthGate` 验证后的只读 `TunnelCaller`。客户端请求超限返回 `413 Payload Too Large`，上游 Worker 响应超限返回 `502 Bad Gateway`，二者均保持底层隧道存活；一旦请求开始写出，遇到断流绝不跨节点自动重试非幂等请求。

### 固定端口热重载与跨代唯一吊销中心（`ClusterRevocationHub`）

开启 `kastron-cluster` 的 `reload` 特性后，Master 可通过 `SharedClusterListeners::bind(control_addr, data_addr)` 与 `MasterClusterModule` 在快照热切换期间保持监听端口不断连，并将新旧存活代际的 `NodeDirectory` 统一登记到同一个 `ClusterRevocationHub`。

`MasterCluster::revocations()` 仅向外返回只读 `RevocationReader` 视图。运维或控制面调用 `ClusterRevocationHub::revoke_node(node_id)` 或 `revoke_cert_sha256(fingerprint)` 时，会在所有存活快照代际上同步执行三步即时热吊销：

1. 写入底层共享 `RevocationList` 并递增吊销代次广播，立即阻断被吊销节点或证书的新 mTLS 握手。
2. 同步遍历全部存活热发布代际（含正在排空的旧快照与当前活跃快照）的 `NodeDirectory`，将会话置为 `Revoked`；后续新请求直接返回 `503 Service Unavailable` + `Retry-After`，旧快照在途持有的 `DispatchLease` 在开流前后与交付响应前的 `check_usable()` 检查点立即失效。
3. 对该节点的控制与数据双通道同步调用 `YamuxHandle::abort_immediately()`，毫秒级中断在途慢请求并向对端传播取消。

## 第二部分：签名远程部署（`kastron-deploy`）

### 不可信传输假设与 `DeployWorkerHandler` 受控桥接

`kastron-deploy` 不修改 `kastron-cluster` 的任何控制帧定义，而是通过 `DeployWorkerHandler` 实现 `kastron_cluster::WorkerHandler`：在分流前拦截 `..`、`.`、`//`、`\`、控制字符及 `%2e`/`%2f`/`%5c`/`%00` 编码穿越（返回 `400`），保护管理端点命名空间（默认 `"/__kastron_deploy/apply"` 及其子路径不跌落至业务通配前缀），并将已注册业务前缀转发至对应的 `DeploymentScope`。即使攻击者完全控制了 Master 节点或重放隧道流量，也无法在没有离线多签私钥的情况下向 Worker 部署代码或放宽权限。

### TUF 风格双角色本地信任根（`LocalTrustRoot`）

每个 Worker 在本地持有独立于集群 CA 的 `LocalTrustRoot`，强制分离两类互不相交的 Ed25519 公钥角色：

- `artifact_publishers`（制品发布者）：对规范化 JSON 序列化的 `ArtifactManifest` 签名（领域分离前缀 `DOMAIN_ARTIFACT_MANIFEST_V1 = b"KASTRON-DEPLOY-ARTIFACT-MANIFEST-V1\0"`），背书 `artifact_id`、`artifact_version`、`artifact_sha256`、`artifact_size_bytes`、`wit_interface`（固定 `"kastron:plugin/host-api@1.0.0"`）、`requested_capabilities` 与 `requested_limits`。
- `deployment_authorizers`（部署授权者）：对规范化 JSON 序列化的 `DeploymentAuthorization` 签名（领域分离前缀 `DOMAIN_DEPLOYMENT_AUTHORIZATION_V1 = b"KASTRON-DEPLOY-AUTHORIZATION-V1\0"`），绑定目标 `DeploymentScope { env, node_group, module_id }`、单调序号 `sequence` 与 `DeployAction`（`Activate`、`Rollback`、`Start` 或 `Stop {}`）。

密钥强度与双签绑定规则：

- 公钥在构造、解析与轮换时均强制校验 RFC 8032 规范 Ed25519 编码（`y < 2^255 - 19`）与非弱公钥（`!verifying_key.is_weak()`），门槛满足 `1 <= threshold <= min(keys.len(), 32)`，且发布者与授权者公钥严禁重叠。
- 验签按唯一未吊销 `KeyId`（`lowercase_hex(SHA-256(verifying_key))`）执行严格验签（`verify_strict`），重复签名不重复计票；每次吊销或轮换密钥都会递增单调 `trust_epoch`。
- `Activate`、`Rollback` 与 `Start` 动作同时携带 `artifact_sha256` 与 `manifest_sha256`（清单规范 JSON 的 SHA-256 摘要）；`verify_artifact_binding` 强制核验 `manifest.artifact_id == auth.scope.module_id` 并以恒定时间比对双摘要。`DeployAction::Stop {}` 定义为空结构体变体，配合 `#[serde(deny_unknown_fields)]` 与拒绝重复键/非有限浮点的规范 JSON 编码器消除解析歧义。
- `TrustClockPolicy` 统一强制 `issued_at <= now + max_clock_skew_secs`、排他过期边界 `now < expires_at`（`now >= expires_at` 立即报过期）以及最长有效期上限（制品清单默认 `90d`，部署授权默认 `24h`）。

### 本地能力上限（`LocalCapabilityCeiling`）与仅收原始 WASM Component

所有远端部署在进入暂存与编译前，必须通过 Worker 本地不可变 `LocalCapabilityCeiling` 的 fail-closed 裁决：

- 仅收原始 WASM Component，禁用预编译反序列化：`validate_raw_wasm_component_bytes` 在暂存入口强制校验 8 字节 Component 魔数头（`\x00asm\x0d\x00\x01\x00`），显式拒绝核心 WASM module（`\x00asm\x01\x00\x00\x00`）、`.cwasm` 预编译产物与原生可执行体，全仓 `0` 处 `Component::deserialize*`。由于 `DeployRequest::wasm_bytes` 在 JSON 中采用小写十六进制编码（每原始字节占 2 个 ASCII 字符），在集群默认 `1 MiB` `max_body_bytes` 预算下单次经隧道直接上传的原始组件上限约为 `500 KiB`；将 `cluster.protocol_limits.max_body_bytes` 调至 `16 MiB` 后可支持近 `8 MiB`，更大体积（最高 `16 MiB`）可通过本地内容寻址库带外预置后下发签名指令激活。
- 清单越界直接拒签：若 `manifest.requested_capabilities` 或 `manifest.requested_limits` 本身超出 `LocalCapabilityCeiling`，`enforce_ceiling` 直接拒绝（不会因为授权信封收窄了范围而放行越界清单），随后再校验生效能力为清单子集且不超过本地上限。
- `BoundaryEnforcingHostIoProvider` 运行期双重拦截：
  - KV 前缀按精确相等或 `/` 路径段边界匹配（`kv_key_matches_boundary_prefix`：授予 `"tenant/a"` 仅放行 `"tenant/a"` 与 `"tenant/a/cfg"`，硬拒相邻前缀 `"tenant/ab"`）。
  - 出站 HTTP 主机白名单严格匹配 `(scheme, host, port)`（无端口 `"api.example.com"` 禁止被收窄为显式 `"api.example.com:443"`，防止放行 `http://api.example.com:443`），且强制 `allow_redirects == false`。
  - 当 `max_log_entries == 0` 或 `max_log_bytes == 0` 时自动收紧 `allow_log = false`。

### 单调序号防歧义、回滚重验信任、零 502 租约与崩溃恢复

`DeployAgent` 按 `DeploymentScope` 串行推进变更事务，同时保持在线业务调用在短读锁克隆租约后无锁并发执行：

1. 作用域单调序号与幂等/防歧义：每个作用域独立维护已提交序号历史与永不裁剪的防歧义索引。以相同 `(sequence, authorization_digest)` 重复重试会直接幂等返回已持久化的 `DeployReceipt`（即使前次因探活失败落盘为 `DeployOutcome::RolledBack` 也不会重跑探活）；以相同 `sequence` 提交不同授权内容则立即拒绝并返回 `DeployError::SequenceEquivocation`。
2. 回滚与重启动重验当前信任：`Rollback` 与 `Start` 必须携带序号递增的新签名授权，并重新针对 Worker 当前的 `LocalTrustRoot`（拦截已被吊销的旧发布者/授权者密钥）与当前 `LocalCapabilityCeiling` 执行完整核验。若候选版本在健康探活期间发生密钥吊销导致 `trust_epoch` 变化并失去法定门槛，提交前终检 `revalidate_before_commit` 会立即中止切流。
3. 每代际独立 `WasmRuntime` 与零 `502` 切流租约：每次激活均按 `EffectiveLimits::apply_to_runtime_limits` 创建该版本专属的有界 `WasmRuntime`，候选探活（`run_activation_probe`）在独立运行时上运行，不挤占在线业务并发许可。业务请求仅在短读锁内克隆 `Arc<ActiveGeneration>`，切流替换槽位不会中断在途旧代请求（切流窗口零 `502`），待最后一个 `Arc<ActiveGeneration>` 释放时自动关闭旧运行时并回收 Epoch 线程。
4. 受控 `Stop {}` 与 `Start`：提交 `DeployAction::Stop {}` 在落盘 `ModuleRuntimeState::Stopped` 并移除活跃槽位后，立即对旧代调用 `abort_immediately()` 主动取消在途请求，后续请求返回 `503`，直至收到合法的 `Start` 或新 `Activate` 授权。
5. 不可取消提交临界区、两级制品保留与崩溃自愈隔离：获取作用域锁后的第一步是调用 `reconcile_orphan_pending`，将任何前次中断遗留的孤儿 `in_progress` 记录归档为 `RolledBack` 并恢复前态。跨过最终取消裁决点后，作用域锁、候选运行时与槽位表整体移入不可取消的后台任务原子完成写盘与内存切换，避免隧道取消宽限期造成磁盘日志与内存状态分裂。`ArtifactRetentionTiers` 将活跃/暂停/锁定制品列入硬保护集，超 `max_retained_artifacts` 时按最老优先顺序淘汰软保留历史回滚制品并同步清理孤儿 `.manifest.json`。节点重启调用 `DeployAgent::open_and_recover` 时，会忽略历史授权的自然 TTL 过期（`verify_deployment_authorization_signature_only`），但严格重验密钥当前未吊销且配置未超出当前 `LocalCapabilityCeiling`；任何不再满足信任或上限约束的作用域均经 `mark_quarantined` 持久化标记为 `Quarantined` 隔离态，后续重启不再反复尝试加载。

## Worker + Deploy 配置文件接入示例

```rust
use std::sync::Arc;
use std::time::Duration;
use kastron_cluster::{TlsCertBundle, WorkerClient, WorkerTlsConfig};
use kastron_config::ConfigLoader;
use kastron_deploy::{DeployAgent, DeployWorkerHandler};
use kastron_plugin_wasm::NoopHostIoProvider;

pub async fn run_cluster_worker_with_deploy(
    config_path: &str,
    ca_pem: &[u8],
    worker_cert_pem: &[u8],
    worker_key_pem: &[u8],
) -> Result<(), Box<dyn std::error::Error>> {
    let file_cfg = ConfigLoader::new().load_file_with_process_env(config_path)?;

    let trust_root = file_cfg
        .to_deploy_trust_root()?
        .ok_or("deploy.enabled must be true")?;
    let ceiling = file_cfg
        .to_deploy_capability_ceiling()?
        .ok_or("deploy.enabled must be true")?;
    let agent_cfg = file_cfg
        .to_deploy_agent_config()?
        .ok_or("deploy.enabled must be true")?;
    let handler_cfg = file_cfg
        .to_deploy_worker_handler_config()?
        .ok_or("deploy.enabled must be true")?;

    let (agent, _recovery) = DeployAgent::open_and_recover(
        &file_cfg.deploy.state_dir,
        trust_root,
        ceiling,
        Arc::new(NoopHostIoProvider),
        agent_cfg,
    )
    .await?;

    let deploy_handler = Arc::new(DeployWorkerHandler::new(Arc::new(agent), handler_cfg)?);

    let bundle = TlsCertBundle::from_pem(worker_cert_pem, worker_key_pem)?;
    let worker_tls = WorkerTlsConfig::from_pem_ca(ca_pem, bundle, "master.kastron.internal")?;
    let worker_cfg = file_cfg.to_worker_cluster_config(worker_tls, None)?;

    let client = WorkerClient::start(worker_cfg, deploy_handler)?;
    let _session_id = client.wait_active(Duration::from_secs(10)).await?;
    Ok(())
}
```

## 相关文档

- [架构设计](../architecture.zh-CN.md)：`kastron-cluster`、`kastron-deploy` 与插件运行时之间的整体安全边界。
- [性能基线](../benchmarks.zh-CN.md)：单 TCP 与双 TCP 物理分离 Yamux 隧道在数据面饱和下的控制面心跳延迟实测对比。
- [WebAssembly Component 插件隔离](plugins-wasm.zh-CN.md)：每个部署代际内部执行的 WIT `kastron:plugin@1.0.0` 契约与 `WasmRuntime` 资源配额。
- [配置参考手册](../config/configuration-reference.zh-CN.md)：`[cluster]` 与 `[deploy]` 完整配置节与可替换注释示例。
