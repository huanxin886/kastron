use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;

use tokio::sync::{mpsc, watch};

use crate::directory::types::{
    NodeHealthMetrics, NodeSessionSummary, SessionEpoch, SessionId, SessionRuntimeStats,
    SessionState, SessionTeardown,
};
use crate::identity::NodeIdentity;
use crate::protocol::{CloseReason, ControlFrame, RouteBinding};
use crate::transport::YamuxHandle;

pub(crate) struct PendingSessionEntry {
    pub(crate) session_id: SessionId,
    pub(crate) session_epoch: SessionEpoch,
    pub(crate) identity: NodeIdentity,
    pub(crate) route_version: u64,
    pub(crate) routes: Vec<RouteBinding>,
    pub(crate) max_data_streams: u32,
    pub(crate) max_frame_bytes: u32,
    pub(crate) created_at: Instant,
    pub(crate) control_handle: YamuxHandle,
    pub(crate) control_tx: mpsc::Sender<ControlFrame>,
    pub(crate) data_handle: Option<YamuxHandle>,
    pub(crate) cancel_tx: watch::Sender<bool>,
    pub(crate) cancel_rx: watch::Receiver<bool>,
}

impl PendingSessionEntry {
    pub(crate) fn terminate_into_teardown(
        self,
        reason: CloseReason,
        abort_immediately: bool,
    ) -> SessionTeardown {
        let _ = self.cancel_tx.send(true);
        if abort_immediately {
            self.control_handle.abort_immediately();
            if let Some(data) = &self.data_handle {
                data.abort_immediately();
            }
        } else {
            self.control_handle.trigger_close();
            if let Some(data) = &self.data_handle {
                data.trigger_close();
            }
        }
        SessionTeardown {
            node_id: self.identity.node_id,
            session_id: self.session_id,
            session_epoch: self.session_epoch,
            reason,
            abort_immediately,
            control_handle: Some(self.control_handle),
            data_handle: self.data_handle,
            control_tx: Some(self.control_tx),
        }
    }
}

pub(crate) struct ActiveSessionEntry {
    pub(crate) session_id: SessionId,
    pub(crate) session_epoch: SessionEpoch,
    pub(crate) identity: NodeIdentity,
    pub(crate) state: SessionState,
    pub(crate) route_version: u64,
    pub(crate) routes: Vec<RouteBinding>,
    pub(crate) max_data_streams: u32,
    pub(crate) max_frame_bytes: u32,
    pub(crate) control_handle: YamuxHandle,
    pub(crate) control_tx: mpsc::Sender<ControlFrame>,
    pub(crate) data_handle: YamuxHandle,
    pub(crate) cancel_tx: watch::Sender<bool>,
    pub(crate) cancel_rx: watch::Receiver<bool>,
    pub(crate) drain_reason: Option<String>,
    pub(crate) stats: Arc<SessionRuntimeStats>,
}

impl ActiveSessionEntry {
    pub(crate) fn terminate_into_teardown(
        mut self,
        final_state: SessionState,
        reason: CloseReason,
        abort_immediately: bool,
    ) -> SessionTeardown {
        self.state = final_state;
        self.stats.active.store(false, Ordering::Release);
        let _ = self.cancel_tx.send(true);
        if abort_immediately {
            self.control_handle.abort_immediately();
            self.data_handle.abort_immediately();
        } else {
            self.control_handle.trigger_close();
            self.data_handle.trigger_close();
        }
        SessionTeardown {
            node_id: self.identity.node_id,
            session_id: self.session_id,
            session_epoch: self.session_epoch,
            reason,
            abort_immediately,
            control_handle: Some(self.control_handle),
            data_handle: Some(self.data_handle),
            control_tx: Some(self.control_tx),
        }
    }

    pub(crate) fn summary(&self, now: Instant) -> NodeSessionSummary {
        NodeSessionSummary {
            node_id: self.identity.node_id.clone(),
            environment: self.identity.environment.clone(),
            cert_sha256: self.identity.cert_sha256,
            session_id: self.session_id.clone(),
            session_epoch: self.session_epoch,
            state: self.state,
            route_version: self.route_version,
            routes: self.routes.clone(),
            max_data_streams: self.max_data_streams,
            max_frame_bytes: self.max_frame_bytes,
            metrics: NodeHealthMetrics {
                total_requests: self.stats.total_requests.load(Ordering::Acquire),
                failed_requests: self.stats.failed_requests.load(Ordering::Acquire),
                inflight: self.stats.inflight.load(Ordering::Acquire),
                ewma_latency_ms: self.stats.ewma_latency_ms(),
                consecutive_failures: self.stats.consecutive_failures.load(Ordering::Acquire),
                consecutive_transport_failures: self
                    .stats
                    .consecutive_transport_failures
                    .load(Ordering::Acquire),
                last_heartbeat_age_ms: self.stats.last_heartbeat_age_ms(now),
                lease_remaining_ms: self.stats.lease_remaining_ms(now),
                reported_inflight: self.stats.reported_inflight.load(Ordering::Acquire),
                reported_cpu_milli: self.stats.reported_cpu_milli(),
            },
            drain_reason: self.drain_reason.clone(),
        }
    }
}
