use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::sync::{mpsc, watch};

use crate::config::{
    DEFAULT_HANDSHAKE_TIMEOUT, DEFAULT_LEASE_TTL, MAX_ROUTE_BINDINGS, validate_identifier,
};
use crate::error::{ClusterError, ClusterResult};
use crate::identity::{ChannelKind, NodeIdentity, RevocationReader};
use crate::protocol::{CloseReason, ControlFrame, RouteBinding};
use crate::transport::YamuxHandle;

static SESSION_SEQ: AtomicU64 = AtomicU64::new(1);
static EPOCH_SEQ: AtomicU64 = AtomicU64::new(1);

/// 经过标识符规范校验的线协议会话标识（由 Worker 生成并在双通道绑定）。
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SessionId(String);

impl SessionId {
    pub fn new(value: impl Into<String>) -> ClusterResult<Self> {
        let raw = value.into();
        validate_identifier(&raw, "session_id")?;
        Ok(Self(raw))
    }

    /// 生成本进程内全局唯一且符合 `validate_identifier` 约束的新会话标识。
    pub fn generate() -> Self {
        let seq = SESSION_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        let pid = std::process::id();
        Self(format!("s-{nanos:016x}-{pid:x}-{seq:x}"))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn into_inner(self) -> String {
        self.0
    }
}

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for SessionId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// Master 内部单调递增、全局不可复用的会话代次凭据（H9）。
///
/// 即便故障或恶意 Worker 重复发送相同的字符串 `SessionId`，目录内每次配对都会分配全新
/// `SessionEpoch`，所有心跳、关闭与故障摘除回调均校验 `(node_id, session_id, session_epoch)`，
/// 彻底杜绝旧连接迟到事件误删新会话。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SessionEpoch(u64);

impl SessionEpoch {
    pub(crate) fn next() -> Self {
        Self(EPOCH_SEQ.fetch_add(1, Ordering::AcqRel))
    }

    pub fn as_u64(self) -> u64 {
        self.0
    }
}

impl fmt::Display for SessionEpoch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "epoch-{}", self.0)
    }
}

/// 节点会话生命周期状态机。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SessionState {
    /// 已由控制通道预留配对资格（或已完成双通道配对正等待 `SessionActivate` 确认），尚未开放调度。
    PendingPair,
    /// 双通道已配对、完成 `SessionActivate` 写出确认且通过吊销/证书有效期复核，具备实时调度资格。
    Active,
    /// 已下发摘流指令：不再接纳新请求，允许存量在途请求在截止时间内完成。
    Draining,
    /// 会话已正常关闭、租约到期或被新会话取代。
    Closed,
    /// 因节点/证书指纹热吊销或证书过期被强制终结。
    Revoked,
}

/// 控制面命令（`DrainNode` / `ResumeNode`）投递结果（Low #2）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ControlDeliveryStatus {
    /// 目录状态已更新且控制帧已成功入队待发。
    Delivered,
    /// 目标节点不存在活跃会话。
    NotFound,
    /// 目录状态已更新，但控制通道发送队列已满未能即时入队。
    QueueFull,
}

impl ControlDeliveryStatus {
    pub fn is_delivered(self) -> bool {
        matches!(self, Self::Delivered)
    }
}

/// Master 侧路由绑定授权策略（High #8）。
///
/// 在双通道 `SessionBind` 配对时强校 Worker 声明的路由前缀、HTTP 方法、数量与在途上限。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteAuthorizationPolicy {
    /// 允许声明的路由前缀白名单；为空表示允许任意合法的 `/` 绝对前缀。
    pub allowed_prefixes: Vec<String>,
    /// 允许声明的 HTTP 方法白名单；为空表示允许任意合法方法。
    pub allowed_methods: Vec<String>,
    /// 单节点最多声明的路由绑定条目数（硬封顶 [`MAX_ROUTE_BINDINGS`]）。
    pub max_routes_per_node: usize,
    /// 可选单路由最大 `max_inflight` 封顶值。
    pub max_route_inflight: Option<u32>,
}

impl Default for RouteAuthorizationPolicy {
    fn default() -> Self {
        Self {
            allowed_prefixes: Vec::new(),
            allowed_methods: Vec::new(),
            max_routes_per_node: MAX_ROUTE_BINDINGS,
            max_route_inflight: None,
        }
    }
}

impl RouteAuthorizationPolicy {
    pub fn with_allowed_prefixes<I, S>(mut self, prefixes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_prefixes = prefixes.into_iter().map(Into::into).collect();
        self
    }

    pub fn with_allowed_methods<I, S>(mut self, methods: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_methods = methods
            .into_iter()
            .map(|m| m.into().to_ascii_uppercase())
            .collect();
        self
    }

    pub fn with_max_routes_per_node(mut self, max_routes: usize) -> Self {
        self.max_routes_per_node = max_routes.min(MAX_ROUTE_BINDINGS);
        self
    }

    pub fn with_max_route_inflight(mut self, max_inflight: u32) -> Self {
        self.max_route_inflight = Some(max_inflight);
        self
    }

    pub fn validate(&self) -> ClusterResult<()> {
        if self.max_routes_per_node == 0 || self.max_routes_per_node > MAX_ROUTE_BINDINGS {
            return Err(ClusterError::InvalidConfig(format!(
                "max_routes_per_node must be within 1..={MAX_ROUTE_BINDINGS}"
            )));
        }
        for prefix in &self.allowed_prefixes {
            if !prefix.starts_with('/') || prefix.contains("..") {
                return Err(ClusterError::InvalidConfig(format!(
                    "invalid allowed_prefix `{prefix}`"
                )));
            }
        }
        Ok(())
    }
}

/// 节点目录行为与超时配置。
#[derive(Clone, Debug, PartialEq)]
pub struct DirectoryConfig {
    /// 半配对会话最大存活时间，超时自动回收并强断底层连接。
    pub pending_pair_timeout: Duration,
    /// 主机单调时钟维护的会话租约 TTL；超过该时间未收到合法心跳则自动摘除且禁止迟到心跳复活。
    pub lease_ttl: Duration,
    /// 控制通道预留的未配对半开会话表硬上限（业务通道严禁占用此表）。
    pub max_pending_sessions: usize,
    /// 主机实测 EWMA 延迟平滑因子 `(0.0, 1.0]`。
    pub ewma_alpha: f64,
    /// 触发调度降权及业务通道连续传输失败摘除的阈值（H9：防业务静默半开被控制心跳无限续租）。
    pub unhealthy_consecutive_failures: u32,
    /// 路由声明授权策略（High #8）。
    pub route_policy: RouteAuthorizationPolicy,
}

impl Default for DirectoryConfig {
    fn default() -> Self {
        Self {
            pending_pair_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            lease_ttl: DEFAULT_LEASE_TTL,
            max_pending_sessions: 256,
            ewma_alpha: 0.25,
            unhealthy_consecutive_failures: 5,
            route_policy: RouteAuthorizationPolicy::default(),
        }
    }
}

impl DirectoryConfig {
    pub fn validate(&self) -> ClusterResult<()> {
        if self.pending_pair_timeout.is_zero() {
            return Err(ClusterError::InvalidConfig(
                "pending_pair_timeout must be non-zero".to_string(),
            ));
        }
        if self.lease_ttl.is_zero() {
            return Err(ClusterError::InvalidConfig(
                "lease_ttl must be non-zero".to_string(),
            ));
        }
        if self.max_pending_sessions == 0 || self.max_pending_sessions > 4096 {
            return Err(ClusterError::InvalidConfig(
                "max_pending_sessions must be within 1..=4096".to_string(),
            ));
        }
        if !(self.ewma_alpha > 0.0 && self.ewma_alpha <= 1.0) || self.ewma_alpha.is_nan() {
            return Err(ClusterError::InvalidConfig(
                "ewma_alpha must be within (0.0, 1.0]".to_string(),
            ));
        }
        if self.unhealthy_consecutive_failures == 0 {
            return Err(ClusterError::InvalidConfig(
                "unhealthy_consecutive_failures must be non-zero".to_string(),
            ));
        }
        self.route_policy.validate()?;
        Ok(())
    }
}

/// 主机实测健康指标与节点自报只读观测快照。
#[derive(Clone, Debug, PartialEq)]
pub struct NodeHealthMetrics {
    pub total_requests: u64,
    pub failed_requests: u64,
    pub inflight: u32,
    pub ewma_latency_ms: f64,
    pub consecutive_failures: u32,
    pub consecutive_transport_failures: u32,
    pub last_heartbeat_age_ms: Option<u64>,
    pub lease_remaining_ms: u64,
    pub reported_inflight: u32,
    pub reported_cpu_milli: Option<u32>,
}

/// 目录中单个活跃/排空节点会话的只读摘要视图。
#[derive(Clone, Debug, PartialEq)]
pub struct NodeSessionSummary {
    pub node_id: String,
    pub environment: String,
    pub cert_sha256: [u8; 32],
    pub session_id: SessionId,
    pub session_epoch: SessionEpoch,
    pub state: SessionState,
    pub route_version: u64,
    pub routes: Vec<RouteBinding>,
    pub max_data_streams: u32,
    pub max_frame_bytes: u32,
    pub metrics: NodeHealthMetrics,
    pub drain_reason: Option<String>,
}

/// 向 `NodeDirectory` 提交单通道配对所需的注册参数。
pub struct ChannelRegistration {
    pub session_id: SessionId,
    pub identity: NodeIdentity,
    pub channel: ChannelKind,
    pub route_version: u64,
    pub routes: Vec<RouteBinding>,
    pub max_data_streams: u32,
    pub max_frame_bytes: u32,
    pub handle: YamuxHandle,
    /// 控制通道注册时必须提供，用于 Master 主动向控制流发送控制帧。
    pub control_tx: Option<mpsc::Sender<ControlFrame>>,
}

/// 双通道完成配对、准备写出 `SessionActivate` 并正式确认激活的会话凭据。
#[derive(Clone)]
pub struct ActivatedSession {
    pub node_id: String,
    pub session_id: SessionId,
    pub session_epoch: SessionEpoch,
    pub route_version: u64,
    pub control_tx: mpsc::Sender<ControlFrame>,
    pub cancel_rx: watch::Receiver<bool>,
}

/// 提交单通道注册后的结果。
pub enum PairOutcome {
    /// 控制通道已预留配对槽位，等待同 `SessionId` 的业务通道到达。
    Pending {
        session_id: SessionId,
        session_epoch: SessionEpoch,
        cancel_rx: watch::Receiver<bool>,
    },
    /// 双通道已配对成功但尚未对外开放调度，需先写出 `SessionActivate` 再调用 `confirm_activated` 置为 `Active`。
    ReadyToActivate { session: ActivatedSession },
}

/// 已从目录摘除的会话收尾句柄包。
///
/// 安全吊销/证书过期/故障场景在目录锁内已同步调用 `abort_immediately()`；
/// 优雅关闭场景同步触发 `trigger_close()`，外层释放锁后执行异步收尾。
pub struct SessionTeardown {
    pub node_id: String,
    pub session_id: SessionId,
    pub session_epoch: SessionEpoch,
    pub reason: CloseReason,
    pub abort_immediately: bool,
    pub control_handle: Option<YamuxHandle>,
    pub data_handle: Option<YamuxHandle>,
    pub control_tx: Option<mpsc::Sender<ControlFrame>>,
}

impl SessionTeardown {
    pub fn trigger_close_all(&self) {
        if self.abort_immediately {
            if let Some(ctrl) = &self.control_handle {
                ctrl.abort_immediately();
            }
            if let Some(data) = &self.data_handle {
                data.abort_immediately();
            }
            return;
        }
        if let Some(ctrl) = &self.control_handle {
            ctrl.trigger_close();
        }
        if let Some(data) = &self.data_handle {
            data.trigger_close();
        }
    }

    pub async fn close_all_with_grace(&self, grace: Duration) {
        if !self.abort_immediately {
            if let Some(tx) = &self.control_tx {
                let _ = tx.try_send(ControlFrame::SessionClose {
                    session_id: self.session_id.as_str().to_string(),
                    reason: self.reason,
                });
            }
        }
        self.trigger_close_all();
        if let Some(ctrl) = &self.control_handle {
            let _ = ctrl.close_with_grace(grace).await;
        }
        if let Some(data) = &self.data_handle {
            let _ = data.close_with_grace(grace).await;
        }
    }
}

/// 三步即时热吊销执行报告（跨全部存活热发布代际聚合）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevocationReport {
    pub generation: u64,
    pub revoked_active_sessions: Vec<(String, SessionId)>,
    pub revoked_pending_sessions: Vec<(String, SessionId)>,
}

const CPU_MILLI_PRESENT_BIT: u64 = 1u64 << 63;

/// 无锁原子运行态统计与租约时间戳（使高频心跳续租无需争抢目录大锁，High #5）。
pub(crate) struct SessionRuntimeStats {
    pub(crate) clock_origin: Instant,
    pub(crate) active: AtomicBool,
    pub(crate) inflight: AtomicU32,
    pub(crate) total_requests: AtomicU64,
    pub(crate) failed_requests: AtomicU64,
    pub(crate) consecutive_failures: AtomicU32,
    pub(crate) consecutive_transport_failures: AtomicU32,
    pub(crate) ewma_latency_us: AtomicU64,
    pub(crate) ewma_alpha: f64,
    /// 租约到期时间（相对 `clock_origin` 的毫秒数，单调时钟）。
    pub(crate) lease_deadline_ms: AtomicU64,
    /// 最近合法心跳时间（相对 `clock_origin` 的毫秒数）。
    pub(crate) last_heartbeat_ms: AtomicU64,
    pub(crate) reported_inflight: AtomicU32,
    pub(crate) reported_cpu_milli_packed: AtomicU64,
}

impl SessionRuntimeStats {
    pub(crate) fn new(
        clock_origin: Instant,
        now: Instant,
        lease_ttl: Duration,
        ewma_alpha: f64,
    ) -> Self {
        let now_ms = elapsed_ms_since(clock_origin, now);
        let ttl_ms = lease_ttl.as_millis().min(u64::MAX as u128) as u64;
        Self {
            clock_origin,
            active: AtomicBool::new(true),
            inflight: AtomicU32::new(0),
            total_requests: AtomicU64::new(0),
            failed_requests: AtomicU64::new(0),
            consecutive_failures: AtomicU32::new(0),
            consecutive_transport_failures: AtomicU32::new(0),
            ewma_latency_us: AtomicU64::new(0),
            ewma_alpha,
            lease_deadline_ms: AtomicU64::new(now_ms.saturating_add(ttl_ms)),
            last_heartbeat_ms: AtomicU64::new(now_ms),
            reported_inflight: AtomicU32::new(0),
            reported_cpu_milli_packed: AtomicU64::new(0),
        }
    }

    pub(crate) fn now_ms(&self, now: Instant) -> u64 {
        elapsed_ms_since(self.clock_origin, now)
    }

    pub(crate) fn is_lease_expired(&self, now: Instant) -> bool {
        self.now_ms(now) >= self.lease_deadline_ms.load(Ordering::Acquire)
    }

    pub(crate) fn lease_remaining_ms(&self, now: Instant) -> u64 {
        self.lease_deadline_ms
            .load(Ordering::Acquire)
            .saturating_sub(self.now_ms(now))
    }

    pub(crate) fn last_heartbeat_age_ms(&self, now: Instant) -> Option<u64> {
        let last = self.last_heartbeat_ms.load(Ordering::Acquire);
        Some(self.now_ms(now).saturating_sub(last))
    }

    pub(crate) fn reported_cpu_milli(&self) -> Option<u32> {
        let packed = self.reported_cpu_milli_packed.load(Ordering::Acquire);
        if (packed & CPU_MILLI_PRESENT_BIT) != 0 {
            Some((packed & 0xFFFF_FFFF) as u32)
        } else {
            None
        }
    }

    pub(crate) fn store_heartbeat(
        &self,
        now: Instant,
        lease_ttl: Duration,
        reported_inflight: u32,
        cpu_milli: Option<u32>,
    ) {
        let now_ms = self.now_ms(now);
        let ttl_ms = lease_ttl.as_millis().min(u64::MAX as u128) as u64;
        self.last_heartbeat_ms.store(now_ms, Ordering::Release);
        self.lease_deadline_ms
            .store(now_ms.saturating_add(ttl_ms), Ordering::Release);
        self.reported_inflight
            .store(reported_inflight, Ordering::Release);
        let packed = match cpu_milli {
            Some(v) => CPU_MILLI_PRESENT_BIT | (v as u64),
            None => 0,
        };
        self.reported_cpu_milli_packed
            .store(packed, Ordering::Release);
    }

    pub(crate) fn record_outcome(
        &self,
        succeeded: bool,
        transport_failure: bool,
        elapsed: Duration,
    ) -> u32 {
        self.total_requests.fetch_add(1, Ordering::AcqRel);
        let transport_consec = if succeeded {
            self.consecutive_failures.store(0, Ordering::Release);
            self.consecutive_transport_failures
                .store(0, Ordering::Release);
            0
        } else {
            self.failed_requests.fetch_add(1, Ordering::AcqRel);
            self.consecutive_failures.fetch_add(1, Ordering::AcqRel);
            if transport_failure {
                self.consecutive_transport_failures
                    .fetch_add(1, Ordering::AcqRel)
                    + 1
            } else {
                self.consecutive_transport_failures.load(Ordering::Acquire)
            }
        };

        let sample_us = elapsed.as_micros().min(u64::MAX as u128) as u64;
        let alpha = self.ewma_alpha;
        let mut prev = self.ewma_latency_us.load(Ordering::Acquire);
        loop {
            let next = if prev == 0 {
                sample_us.max(1)
            } else {
                (alpha * (sample_us as f64) + (1.0 - alpha) * (prev as f64))
                    .round()
                    .max(1.0) as u64
            };
            match self.ewma_latency_us.compare_exchange_weak(
                prev,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => prev = actual,
            }
        }
        transport_consec
    }

    pub(crate) fn ewma_latency_ms(&self) -> f64 {
        (self.ewma_latency_us.load(Ordering::Acquire) as f64) / 1000.0
    }
}

/// 业务派发阶段持有的在途 RAII 守卫。
///
/// 绑定选定会话的业务 `YamuxHandle`、不可复用 `SessionEpoch`、会话撤销信号与只读 `RevocationReader`；
/// 无论调用方正常结束、超时还是 Drop future，均 100% 自动归还节点在途计数。
pub struct DispatchLease {
    pub(crate) node_id: String,
    pub(crate) session_id: SessionId,
    pub(crate) session_epoch: SessionEpoch,
    pub(crate) identity: NodeIdentity,
    pub(crate) data_handle: YamuxHandle,
    pub(crate) max_frame_bytes: u32,
    pub(crate) cancel_rx: watch::Receiver<bool>,
    pub(crate) revocation_rx: watch::Receiver<u64>,
    pub(crate) revocations: RevocationReader,
    pub(crate) stats: Arc<SessionRuntimeStats>,
    pub(crate) started_at: Instant,
    pub(crate) recorded: bool,
}

impl DispatchLease {
    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    pub fn session_id(&self) -> &SessionId {
        &self.session_id
    }

    pub fn session_epoch(&self) -> SessionEpoch {
        self.session_epoch
    }

    pub fn identity(&self) -> &NodeIdentity {
        &self.identity
    }

    pub fn data_handle(&self) -> &YamuxHandle {
        &self.data_handle
    }

    pub fn max_frame_bytes(&self) -> u32 {
        self.max_frame_bytes
    }

    /// 实时核对当前会话是否仍可使用（吊销、证书到期、强中止、关闭任一命中即拒用）。
    pub fn check_usable(&self) -> ClusterResult<()> {
        self.revocations.check_identity(&self.identity)?;
        check_cert_not_expired(&self.identity)?;
        if *self.cancel_rx.borrow()
            || !self.stats.active.load(Ordering::Acquire)
            || self.data_handle.is_aborted()
            || self.data_handle.is_closed()
        {
            return Err(ClusterError::ConnectionClosed);
        }
        Ok(())
    }

    /// 异步等待本会话因热吊销、被新会话取代、租约超时或 Master 停机被取消。
    pub async fn wait_cancelled(&mut self) {
        if *self.cancel_rx.borrow() || self.revocations.check_identity(&self.identity).is_err() {
            return;
        }
        loop {
            tokio::select! {
                res = self.cancel_rx.changed() => {
                    if res.is_err() || *self.cancel_rx.borrow() {
                        return;
                    }
                }
                res = self.revocation_rx.changed() => {
                    if res.is_err() || self.revocations.check_identity(&self.identity).is_err() {
                        return;
                    }
                }
            }
        }
    }

    pub fn record_success(&mut self) {
        if !self.recorded {
            self.recorded = true;
            let _ = self
                .stats
                .record_outcome(true, false, self.started_at.elapsed());
        }
    }

    pub fn record_failure(&mut self) {
        if !self.recorded {
            self.recorded = true;
            let _ = self
                .stats
                .record_outcome(false, false, self.started_at.elapsed());
        }
    }

    /// 记录业务通道传输级/超时失败并返回更新后的连续传输失败计数（供上层触发半开摘除 H9）。
    pub fn record_transport_failure(&mut self) -> u32 {
        if !self.recorded {
            self.recorded = true;
            self.stats
                .record_outcome(false, true, self.started_at.elapsed())
        } else {
            self.stats
                .consecutive_transport_failures
                .load(Ordering::Acquire)
        }
    }
}

impl Drop for DispatchLease {
    fn drop(&mut self) {
        if !self.recorded {
            self.recorded = true;
            let _ = self
                .stats
                .record_outcome(false, false, self.started_at.elapsed());
        }
        self.stats.inflight.fetch_sub(1, Ordering::AcqRel);
    }
}

pub(crate) fn elapsed_ms_since(origin: Instant, now: Instant) -> u64 {
    now.saturating_duration_since(origin)
        .as_millis()
        .min(u64::MAX as u128) as u64
}

/// 校验权威证书当前 Unix 时间戳处于 `[not_before_unix, not_after_unix)` 有效期内。
pub(crate) fn check_cert_not_expired(identity: &NodeIdentity) -> ClusterResult<()> {
    let now = current_unix_seconds();
    if now < identity.not_before_unix || now >= identity.not_after_unix {
        return Err(ClusterError::CertificateRevoked {
            reason: format!(
                "certificate for `{}` is outside validity window [{}, {}) at {}",
                identity.node_id, identity.not_before_unix, identity.not_after_unix, now
            ),
        });
    }
    Ok(())
}

pub(crate) fn current_unix_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
