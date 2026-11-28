use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use tokio::sync::{Notify, mpsc, watch};

use crate::directory::entries::{ActiveSessionEntry, PendingSessionEntry};
use crate::directory::scheduler::{
    PurgeOutcome, purge_revoked_maps, select_best_lease, validate_registration,
};
use crate::directory::types::{
    ActivatedSession, ChannelRegistration, DirectoryConfig, DispatchLease, NodeSessionSummary,
    PairOutcome, SessionEpoch, SessionId, SessionRuntimeStats, SessionState, SessionTeardown,
    check_cert_not_expired,
};
use crate::error::{ClusterError, ClusterResult};
use crate::identity::{ChannelKind, NodeIdentity, RevocationReader};
use crate::protocol::{CloseReason, ControlFrame};

#[derive(Default)]
struct DirectoryState {
    pending: HashMap<SessionId, PendingSessionEntry>,
    active_by_node: HashMap<String, ActiveSessionEntry>,
    rr_cursor: u64,
}

pub(crate) struct NodeDirectoryInner {
    state: Mutex<DirectoryState>,
    revocations: RevocationReader,
    config: DirectoryConfig,
    clock_origin: Instant,
    closed: AtomicBool,
    control_reserved_notify: Notify,
}

impl std::fmt::Debug for NodeDirectoryInner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeDirectoryInner")
            .field("closed", &self.closed.load(Ordering::Acquire))
            .finish()
    }
}

/// 独立节点目录与强会话所有权注册中心。
///
/// 核心不变量：
/// - 仅控制通道可预留 `PendingPair` 配对槽，业务通道无控制预占立即拒收（High #5）；
/// - 每次配对由 Master 分配不可复用 `SessionEpoch`，彻底杜绝 `SessionId` 重用误删（High #7）；
/// - 双通道校验完整 `routes` 与 `route_version` 一致且符合策略，须先写出 `SessionActivate` 后调用
///   [`Self::confirm_activated`] 才开放 `Active` 调度（High #8）；
/// - 心跳续租基于原子单调时间戳 O(1) 无锁更新，且严禁已过期会话被迟到心跳复活（High #5/#9）；
/// - 停机后永久拒绝晚登记，吊销/证书到期一律触发 `abort_immediately()` 强中止（Critical #1 / High #1/#10）。
#[derive(Clone)]
pub struct NodeDirectory {
    inner: Arc<NodeDirectoryInner>,
}

impl NodeDirectory {
    pub fn new(revocations: RevocationReader, config: DirectoryConfig) -> ClusterResult<Self> {
        config.validate()?;
        Ok(Self {
            inner: Arc::new(NodeDirectoryInner {
                state: Mutex::new(DirectoryState::default()),
                revocations,
                config,
                clock_origin: Instant::now(),
                closed: AtomicBool::new(false),
                control_reserved_notify: Notify::new(),
            }),
        })
    }

    pub(crate) fn from_inner(inner: Arc<NodeDirectoryInner>) -> Self {
        Self { inner }
    }

    pub(crate) fn downgrade_inner(&self) -> Weak<NodeDirectoryInner> {
        Arc::downgrade(&self.inner)
    }

    pub fn revocations(&self) -> &RevocationReader {
        &self.inner.revocations
    }

    pub fn config(&self) -> &DirectoryConfig {
        &self.inner.config
    }

    pub fn is_closed(&self) -> bool {
        self.inner.closed.load(Ordering::Acquire)
    }

    pub(crate) fn has_pending_control(&self, session_id: &SessionId) -> bool {
        let guard = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
        guard.pending.contains_key(session_id)
    }

    pub(crate) fn notified_control_reserved(&self) -> tokio::sync::futures::Notified<'_> {
        self.inner.control_reserved_notify.notified()
    }

    /// 注册单条已认证通道。
    ///
    /// - `ChannelKind::Control` 预留 `PendingPair` 配对槽并分配全局不可复用 `SessionEpoch`；
    /// - `ChannelKind::Data` 必须匹配已存在的控制预留槽且校验身份、指纹、`route_version` 及完整 `routes` 一致；
    ///   成功后返回 `PairOutcome::ReadyToActivate`（尚未开放调度），等待控制流成功写出 `SessionActivate` 后调用
    ///   [`Self::confirm_activated`] 置为 `Active`。
    pub fn register_channel(&self, reg: ChannelRegistration) -> ClusterResult<PairOutcome> {
        if self.is_closed() {
            return Err(ClusterError::ConnectionClosed);
        }
        validate_registration(&reg, &self.inner.config.route_policy)?;
        check_cert_not_expired(&reg.identity)?;
        self.inner.revocations.check_identity(&reg.identity)?;

        let mut guard = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
        if self.inner.closed.load(Ordering::Acquire) {
            return Err(ClusterError::ConnectionClosed);
        }

        let now = Instant::now();
        self.inner.revocations.check_identity(&reg.identity)?;
        check_cert_not_expired(&reg.identity)?;

        match reg.channel {
            ChannelKind::Control => self.register_control_locked(&mut guard, reg, now),
            ChannelKind::Data => self.register_data_locked(&mut guard, reg, now),
        }
    }

    fn register_control_locked(
        &self,
        guard: &mut DirectoryState,
        reg: ChannelRegistration,
        now: Instant,
    ) -> ClusterResult<PairOutcome> {
        if guard.pending.contains_key(&reg.session_id) {
            return Err(ClusterError::ProtocolViolation(format!(
                "duplicate pending control session_id `{}`",
                reg.session_id
            )));
        }

        if guard.pending.len() >= self.inner.config.max_pending_sessions {
            reap_expired_pending_locked(&mut *guard, now, self.inner.config.pending_pair_timeout);
            if guard.pending.len() >= self.inner.config.max_pending_sessions {
                return Err(ClusterError::Overloaded {
                    retry_after: Some(Duration::from_secs(1)),
                });
            }
        }

        let control_tx = reg.control_tx.ok_or_else(|| {
            ClusterError::InvalidConfig("control channel requires control_tx".to_string())
        })?;
        let epoch = SessionEpoch::next();
        let (cancel_tx, cancel_rx) = watch::channel(false);

        guard.pending.insert(
            reg.session_id.clone(),
            PendingSessionEntry {
                session_id: reg.session_id.clone(),
                session_epoch: epoch,
                identity: reg.identity,
                route_version: reg.route_version,
                routes: reg.routes,
                max_data_streams: reg.max_data_streams,
                max_frame_bytes: reg.max_frame_bytes,
                created_at: now,
                control_handle: reg.handle,
                control_tx,
                data_handle: None,
                cancel_tx,
                cancel_rx: cancel_rx.clone(),
            },
        );
        self.inner.control_reserved_notify.notify_waiters();

        Ok(PairOutcome::Pending {
            session_id: reg.session_id,
            session_epoch: epoch,
            cancel_rx,
        })
    }

    fn register_data_locked(
        &self,
        guard: &mut DirectoryState,
        reg: ChannelRegistration,
        now: Instant,
    ) -> ClusterResult<PairOutcome> {
        let Some(mut pending) = guard.pending.remove(&reg.session_id) else {
            return Err(ClusterError::ProtocolViolation(
                "data channel arrived without control channel reservation".to_string(),
            ));
        };

        if now.saturating_duration_since(pending.created_at)
            >= self.inner.config.pending_pair_timeout
        {
            let _ = pending.terminate_into_teardown(CloseReason::LeaseExpired, true);
            return Err(ClusterError::Timeout {
                operation: "session_pair",
                timeout: self.inner.config.pending_pair_timeout,
            });
        }

        if pending.identity.node_id != reg.identity.node_id
            || pending.identity.cert_sha256 != reg.identity.cert_sha256
        {
            guard.pending.insert(pending.session_id.clone(), pending);
            return Err(ClusterError::IdentityMismatch {
                declared: reg.identity.node_id,
                authenticated: "pending session owner mismatch".to_string(),
            });
        }

        if pending.data_handle.is_some() {
            let _ = pending.terminate_into_teardown(CloseReason::ProtocolError, true);
            return Err(ClusterError::ProtocolViolation(
                "duplicate data channel for session".to_string(),
            ));
        }

        // 强校控制通道与业务通道的 route_version 与完整路由绑定一致（High #8）。
        if pending.route_version != reg.route_version || pending.routes != reg.routes {
            let _ = pending.terminate_into_teardown(CloseReason::ProtocolError, true);
            return Err(ClusterError::ProtocolViolation(
                "route_version or routes mismatch between control and data channels".to_string(),
            ));
        }

        if pending.control_handle.is_closed()
            || pending.control_handle.is_aborted()
            || reg.handle.is_closed()
            || reg.handle.is_aborted()
        {
            let _ = pending.terminate_into_teardown(CloseReason::ProtocolError, true);
            reg.handle.abort_immediately();
            return Err(ClusterError::ConnectionClosed);
        }

        pending.max_data_streams = pending.max_data_streams.min(reg.max_data_streams);
        pending.max_frame_bytes = pending.max_frame_bytes.min(reg.max_frame_bytes);
        pending.data_handle = Some(reg.handle);

        let activated = ActivatedSession {
            node_id: pending.identity.node_id.clone(),
            session_id: pending.session_id.clone(),
            session_epoch: pending.session_epoch,
            route_version: pending.route_version,
            control_tx: pending.control_tx.clone(),
            cancel_rx: pending.cancel_rx.clone(),
        };
        // 暂留在 pending 表等待 Master 控制流成功写出 SessionActivate 后再晋升 Active。
        guard.pending.insert(pending.session_id.clone(), pending);

        Ok(PairOutcome::ReadyToActivate { session: activated })
    }

    /// 在控制流成功写出 `SessionActivate` 后将已配对会话原子晋升为 `Active` 并正式开放调度（High #8）。
    pub fn confirm_activated(
        &self,
        node_id: &str,
        session_id: &SessionId,
        epoch: SessionEpoch,
    ) -> ClusterResult<Vec<SessionTeardown>> {
        let mut guard = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
        if self.inner.closed.load(Ordering::Acquire) {
            return Err(ClusterError::ConnectionClosed);
        }

        let Some(pending) = guard.pending.remove(session_id) else {
            return Err(ClusterError::ConnectionClosed);
        };
        if pending.identity.node_id != node_id || pending.session_epoch != epoch {
            guard.pending.insert(pending.session_id.clone(), pending);
            return Err(ClusterError::ConnectionClosed);
        }

        if let Err(err) = self
            .inner
            .revocations
            .check_identity(&pending.identity)
            .and_then(|_| check_cert_not_expired(&pending.identity))
        {
            let _ = pending.terminate_into_teardown(CloseReason::CertRevoked, true);
            return Err(err);
        }

        let Some(data_handle) = pending.data_handle else {
            let _ = pending.terminate_into_teardown(CloseReason::ProtocolError, true);
            return Err(ClusterError::ProtocolViolation(
                "cannot activate session without paired data channel".to_string(),
            ));
        };
        if pending.control_handle.is_closed()
            || pending.control_handle.is_aborted()
            || data_handle.is_closed()
            || data_handle.is_aborted()
        {
            let _ = pending.cancel_tx.send(true);
            pending.control_handle.abort_immediately();
            data_handle.abort_immediately();
            return Err(ClusterError::ConnectionClosed);
        }

        let now = Instant::now();
        let mut superseded = Vec::new();
        if let Some(old_active) = guard.active_by_node.remove(node_id) {
            superseded.push(old_active.terminate_into_teardown(
                SessionState::Closed,
                CloseReason::Superseded,
                false,
            ));
        }

        let stats = Arc::new(SessionRuntimeStats::new(
            self.inner.clock_origin,
            now,
            self.inner.config.lease_ttl,
            self.inner.config.ewma_alpha,
        ));
        let active = ActiveSessionEntry {
            session_id: pending.session_id,
            session_epoch: pending.session_epoch,
            identity: pending.identity,
            state: SessionState::Active,
            route_version: pending.route_version,
            routes: pending.routes,
            max_data_streams: pending.max_data_streams,
            max_frame_bytes: pending.max_frame_bytes,
            control_handle: pending.control_handle,
            control_tx: pending.control_tx,
            data_handle,
            cancel_tx: pending.cancel_tx,
            cancel_rx: pending.cancel_rx,
            drain_reason: None,
            stats,
        };
        guard.active_by_node.insert(node_id.to_string(), active);
        Ok(superseded)
    }

    /// 处理指定会话心跳续期（严格校验不可复用 `session_epoch`，且禁止已过期会话经迟到心跳复活 H9）。
    pub fn on_heartbeat(
        &self,
        node_id: &str,
        session_id: &SessionId,
        epoch: SessionEpoch,
        reported_inflight: u32,
        cpu_milli: Option<u32>,
    ) -> ClusterResult<()> {
        // 先以极短读查询拿到 Arc<SessionRuntimeStats> 与身份，再在无大锁状态下完成续期或摘除。
        let (stats, identity) = {
            let guard = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
            let Some(entry) = guard.active_by_node.get(node_id) else {
                return Err(ClusterError::ConnectionClosed);
            };
            if entry.session_id != *session_id || entry.session_epoch != epoch {
                return Err(ClusterError::ConnectionClosed);
            }
            (Arc::clone(&entry.stats), entry.identity.clone())
        };

        if let Err(err) = self
            .inner
            .revocations
            .check_identity(&identity)
            .and_then(|_| check_cert_not_expired(&identity))
        {
            let _ = self.on_session_closed_with_abort(
                node_id,
                session_id,
                epoch,
                CloseReason::CertRevoked,
                true,
            );
            return Err(err);
        }

        let now = Instant::now();
        // 严禁已到期租约经迟到心跳复活（High #9）。
        if !stats.active.load(Ordering::Acquire) || stats.is_lease_expired(now) {
            let _ = self.on_session_closed_with_abort(
                node_id,
                session_id,
                epoch,
                CloseReason::LeaseExpired,
                true,
            );
            return Err(ClusterError::Timeout {
                operation: "session_lease_expired",
                timeout: self.inner.config.lease_ttl,
            });
        }

        // O(1) 原子无锁刷新租约到期时间戳与只读自报观测字段（High #5）。
        stats.store_heartbeat(
            now,
            self.inner.config.lease_ttl,
            reported_inflight,
            cpu_milli,
        );
        Ok(())
    }

    /// 处理指定会话断开通知（严格校验 `session_id` + `session_epoch`，绝不误删新会话 H7/H9）。
    pub fn on_session_closed(
        &self,
        node_id: &str,
        session_id: &SessionId,
        epoch: SessionEpoch,
        reason: CloseReason,
    ) -> Option<SessionTeardown> {
        let abort_now = matches!(
            reason,
            CloseReason::CertRevoked | CloseReason::ProtocolError
        );
        self.on_session_closed_with_abort(node_id, session_id, epoch, reason, abort_now)
    }

    pub(crate) fn on_session_closed_with_abort(
        &self,
        node_id: &str,
        session_id: &SessionId,
        epoch: SessionEpoch,
        reason: CloseReason,
        abort_immediately: bool,
    ) -> Option<SessionTeardown> {
        let mut guard = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());

        if let Some(pending) = guard.pending.get(session_id) {
            if pending.identity.node_id == node_id && pending.session_epoch == epoch {
                if let Some(removed) = guard.pending.remove(session_id) {
                    return Some(removed.terminate_into_teardown(reason, abort_immediately));
                }
            }
        }

        if let Some(active) = guard.active_by_node.get(node_id) {
            if active.session_id == *session_id && active.session_epoch == epoch {
                if let Some(removed) = guard.active_by_node.remove(node_id) {
                    let final_state = if reason == CloseReason::CertRevoked {
                        SessionState::Revoked
                    } else {
                        SessionState::Closed
                    };
                    return Some(removed.terminate_into_teardown(
                        final_state,
                        reason,
                        abort_immediately,
                    ));
                }
            }
        }

        None
    }

    /// 当业务通道连续传输/超时失败达到阈值时立即摘除静默半开会话并 `abort_immediately()`（High #9）。
    pub fn evict_unhealthy_data_channel(
        &self,
        node_id: &str,
        session_id: &SessionId,
        epoch: SessionEpoch,
        consecutive_transport_failures: u32,
    ) -> Option<SessionTeardown> {
        if consecutive_transport_failures < self.inner.config.unhealthy_consecutive_failures {
            return None;
        }
        self.on_session_closed_with_abort(
            node_id,
            session_id,
            epoch,
            CloseReason::ProtocolError,
            true,
        )
    }

    pub fn drain_session(
        &self,
        node_id: &str,
        expected_epoch: Option<SessionEpoch>,
        reason: impl Into<String>,
    ) -> ClusterResult<Option<(SessionId, mpsc::Sender<ControlFrame>)>> {
        let mut guard = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
        let Some(entry) = guard.active_by_node.get_mut(node_id) else {
            return Ok(None);
        };
        if let Some(expected) = expected_epoch {
            if entry.session_epoch != expected {
                return Ok(None);
            }
        }
        if entry.state == SessionState::Active || entry.state == SessionState::Draining {
            entry.state = SessionState::Draining;
            entry.drain_reason = Some(reason.into());
            return Ok(Some((entry.session_id.clone(), entry.control_tx.clone())));
        }
        Ok(None)
    }

    pub fn resume_session(
        &self,
        node_id: &str,
        expected_epoch: Option<SessionEpoch>,
    ) -> ClusterResult<Option<(SessionId, mpsc::Sender<ControlFrame>)>> {
        let mut guard = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
        let Some(entry) = guard.active_by_node.get_mut(node_id) else {
            return Ok(None);
        };
        if let Some(expected) = expected_epoch {
            if entry.session_epoch != expected {
                return Ok(None);
            }
        }
        self.inner.revocations.check_identity(&entry.identity)?;
        check_cert_not_expired(&entry.identity)?;
        if entry.state == SessionState::Draining || entry.state == SessionState::Active {
            entry.state = SessionState::Active;
            entry.drain_reason = None;
            return Ok(Some((entry.session_id.clone(), entry.control_tx.clone())));
        }
        Ok(None)
    }

    /// 按谓词在目录锁内原子摘除并同步 `abort_immediately()` 全部命中吊销的活跃与半配对会话。
    pub(crate) fn purge_revoked_by_predicate<F>(&self, predicate: F) -> PurgeOutcome
    where
        F: Fn(&NodeIdentity) -> bool,
    {
        let mut guard = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
        let DirectoryState {
            active_by_node,
            pending,
            ..
        } = &mut *guard;
        purge_revoked_maps(active_by_node, pending, predicate)
    }

    /// 扫描并强断所有已吊销、证书到期、租约到期、连接断连或超时半配对会话（含可选 Master 自身证书过期判定）。
    pub fn reap_expired(&self) -> Vec<SessionTeardown> {
        self.reap_expired_with_master_valid(true)
    }

    pub fn reap_expired_with_master_valid(&self, master_cert_valid: bool) -> Vec<SessionTeardown> {
        let mut guard = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
        let now = Instant::now();
        let mut teardowns = if master_cert_valid {
            reap_expired_pending_locked(&mut guard, now, self.inner.config.pending_pair_timeout)
        } else {
            guard
                .pending
                .drain()
                .map(|(_, p)| p.terminate_into_teardown(CloseReason::CertRevoked, true))
                .collect()
        };

        // 半配对条目也实时复核吊销与有效期。
        if master_cert_valid {
            let bad_pending: Vec<SessionId> = guard
                .pending
                .iter()
                .filter(|(_, entry)| {
                    self.inner
                        .revocations
                        .check_identity(&entry.identity)
                        .is_err()
                        || check_cert_not_expired(&entry.identity).is_err()
                })
                .map(|(sid, _)| sid.clone())
                .collect();
            for sid in bad_pending {
                if let Some(removed) = guard.pending.remove(&sid) {
                    teardowns.push(removed.terminate_into_teardown(CloseReason::CertRevoked, true));
                }
            }
        }

        let expired_nodes: Vec<(String, SessionState, CloseReason, bool)> = guard
            .active_by_node
            .iter()
            .filter_map(|(node_id, entry)| {
                if !master_cert_valid
                    || self
                        .inner
                        .revocations
                        .check_identity(&entry.identity)
                        .is_err()
                    || check_cert_not_expired(&entry.identity).is_err()
                {
                    return Some((
                        node_id.clone(),
                        SessionState::Revoked,
                        CloseReason::CertRevoked,
                        true,
                    ));
                }
                if entry.stats.is_lease_expired(now) {
                    return Some((
                        node_id.clone(),
                        SessionState::Closed,
                        CloseReason::LeaseExpired,
                        true,
                    ));
                }
                if entry.control_handle.is_closed()
                    || entry.control_handle.is_aborted()
                    || entry.data_handle.is_closed()
                    || entry.data_handle.is_aborted()
                {
                    return Some((
                        node_id.clone(),
                        SessionState::Closed,
                        CloseReason::ProtocolError,
                        true,
                    ));
                }
                None
            })
            .collect();

        for (node_id, final_state, reason, abort_now) in expired_nodes {
            if let Some(removed) = guard.active_by_node.remove(&node_id) {
                teardowns.push(removed.terminate_into_teardown(final_state, reason, abort_now));
            }
        }
        teardowns
    }

    /// 按路由匹配规则与主机实测指标挑选最优健康活跃节点。
    pub fn select_for_dispatch(
        &self,
        method: &str,
        path: &str,
        target_node: Option<&str>,
    ) -> ClusterResult<DispatchLease> {
        let mut guard = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
        if self.inner.closed.load(Ordering::Acquire) {
            return Err(ClusterError::NodeUnavailable {
                retry_after: Some(Duration::from_secs(1)),
                reason: "directory is closed".to_string(),
            });
        }
        let DirectoryState {
            active_by_node,
            rr_cursor,
            ..
        } = &mut *guard;
        select_best_lease(
            active_by_node,
            rr_cursor,
            &self.inner.revocations,
            &self.inner.config,
            method,
            path,
            target_node,
            Instant::now(),
        )
    }

    /// 停机时永久关闭目录（拒绝后续一切晚登记，High #10）并原子摘除全部活跃与半配对会话。
    pub fn shutdown_all(&self, reason: CloseReason) -> Vec<SessionTeardown> {
        let mut guard = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
        self.inner.closed.store(true, Ordering::Release);
        self.inner.control_reserved_notify.notify_waiters();

        let mut teardowns = Vec::with_capacity(guard.active_by_node.len() + guard.pending.len());
        for (_, active) in guard.active_by_node.drain() {
            teardowns.push(active.terminate_into_teardown(SessionState::Closed, reason, false));
        }
        for (_, pending) in guard.pending.drain() {
            teardowns.push(pending.terminate_into_teardown(reason, true));
        }
        teardowns
    }

    pub fn snapshot(&self) -> Vec<NodeSessionSummary> {
        let guard = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
        let now = Instant::now();
        guard
            .active_by_node
            .values()
            .map(|entry| entry.summary(now))
            .collect()
    }

    pub fn get_node(&self, node_id: &str) -> Option<NodeSessionSummary> {
        let guard = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
        let now = Instant::now();
        guard
            .active_by_node
            .get(node_id)
            .map(|entry| entry.summary(now))
    }

    pub fn active_count(&self) -> usize {
        let guard = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
        guard
            .active_by_node
            .values()
            .filter(|e| e.state == SessionState::Active)
            .count()
    }

    pub fn pending_count(&self) -> usize {
        let guard = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
        guard.pending.len()
    }
}

fn reap_expired_pending_locked(
    state: &mut DirectoryState,
    now: Instant,
    timeout: Duration,
) -> Vec<SessionTeardown> {
    let expired_ids: Vec<SessionId> = state
        .pending
        .iter()
        .filter(|(_, entry)| now.saturating_duration_since(entry.created_at) >= timeout)
        .map(|(sid, _)| sid.clone())
        .collect();
    let mut out = Vec::with_capacity(expired_ids.len());
    for sid in expired_ids {
        if let Some(entry) = state.pending.remove(&sid) {
            out.push(entry.terminate_into_teardown(CloseReason::LeaseExpired, true));
        }
    }
    out
}
