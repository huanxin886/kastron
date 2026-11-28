use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;

use crate::config::{
    ClusterProtocolLimits, ClusterTransportConfig, MAX_DRAIN_REASON_BYTES, validate_identifier,
};
use crate::directory::{
    ClusterRevocationHub, ControlDeliveryStatus, NodeDirectory, RevocationReport,
};
use crate::error::{ClusterError, ClusterResult};
use crate::identity::{ChannelKind, DynamicTlsMaterial, RevocationReader, TlsCertBundle};
use crate::master::config::MasterClusterConfig;
use crate::master::conn::{run_accept_loop, run_reaper_loop, spawn_teardowns};
use crate::protocol::{CloseReason, ControlFrame, SupportMatrix};

/// Master 集群运行态只读指标快照。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MasterStats {
    pub active_nodes: usize,
    pub pending_pairs: usize,
    pub total_dispatched: u64,
    pub total_succeeded: u64,
    pub total_failed: u64,
    pub total_cancelled: u64,
    pub total_overloaded: u64,
    pub control_accepted: u64,
    pub data_accepted: u64,
    pub revocation_generation: u64,
    pub tls_cert_generation: u64,
}

pub(crate) struct MasterMetrics {
    pub(crate) total_dispatched: AtomicU64,
    pub(crate) total_succeeded: AtomicU64,
    pub(crate) total_failed: AtomicU64,
    pub(crate) total_cancelled: AtomicU64,
    pub(crate) total_overloaded: AtomicU64,
    pub(crate) control_accepted: AtomicU64,
    pub(crate) data_accepted: AtomicU64,
    pub(crate) next_request_id: AtomicU64,
}

impl Default for MasterMetrics {
    fn default() -> Self {
        Self {
            total_dispatched: AtomicU64::new(0),
            total_succeeded: AtomicU64::new(0),
            total_failed: AtomicU64::new(0),
            total_cancelled: AtomicU64::new(0),
            total_overloaded: AtomicU64::new(0),
            control_accepted: AtomicU64::new(0),
            data_accepted: AtomicU64::new(0),
            next_request_id: AtomicU64::new(1),
        }
    }
}

pub(crate) struct MasterRuntimeInner {
    pub(crate) control_addr: SocketAddr,
    pub(crate) data_addr: SocketAddr,
    pub(crate) expected_environment: String,
    pub(crate) directory: NodeDirectory,
    pub(crate) revocation_hub: ClusterRevocationHub,
    pub(crate) tls_material: DynamicTlsMaterial,
    pub(crate) transport: ClusterTransportConfig,
    pub(crate) support_matrix: SupportMatrix,
    pub(crate) global_inflight: Arc<Semaphore>,
    pub(crate) metrics: Arc<MasterMetrics>,
    pub(crate) shutting_down: AtomicBool,
    pub(crate) shutdown_tx: watch::Sender<bool>,
    shutdown_done_tx: watch::Sender<bool>,
    shutdown_done_rx: watch::Receiver<bool>,
    tasks: Mutex<JoinSet<()>>,
}

impl MasterRuntimeInner {
    /// 统一派生并监督所有后台任务（监听、握手、连接、吊销清理），停机时全部汇合防孤儿任务（High #10）。
    pub(crate) fn spawn_tracked<F>(&self, fut: F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        if self.shutting_down.load(Ordering::Acquire) {
            return;
        }
        let mut set = self.tasks.lock().unwrap_or_else(|p| p.into_inner());
        while set.try_join_next().is_some() {}
        if !self.shutting_down.load(Ordering::Acquire) {
            set.spawn(fut);
        }
    }
}

/// 受管 Master 集群网关运行时。
///
/// 物理隔离控制面（`kastron-ctrl/1`）与业务面（`kastron-data/1`）TLS-TCP 监听器与并发接入预算，
/// 管理节点身份校验、双通道控制优先配对、不可复用 `SessionEpoch`、跨代统一热吊销中心与 L1 有限隧道派发。
pub struct MasterCluster {
    pub(crate) inner: Arc<MasterRuntimeInner>,
}

impl MasterCluster {
    /// 校验配置并绑定（或接入共享）物理独立的控制与业务监听地址。
    pub async fn bind(config: MasterClusterConfig) -> ClusterResult<Self> {
        config.validate()?;
        let expected_environment = config.tls.resolved_environment()?;

        let revocation_hub = config
            .revocation_hub
            .clone()
            .unwrap_or_else(|| ClusterRevocationHub::from_list(config.tls.revocations().clone()));

        // Medium #1：强制将跨代唯一吊销中心只读视图绑定到控制/业务双通道 TLS Acceptor，杜绝配置分裂。
        let revocation_reader = revocation_hub.reader();
        let control_acceptor = config
            .tls
            .build_acceptor_with_reader(ChannelKind::Control, revocation_reader.clone())?;
        let data_acceptor = config
            .tls
            .build_acceptor_with_reader(ChannelKind::Data, revocation_reader)?;

        let (control_listener, control_addr, data_listener, data_addr) =
            if let Some(shared) = &config.shared_listeners {
                (
                    shared.control_listener(),
                    shared.control_addr(),
                    shared.data_listener(),
                    shared.data_addr(),
                )
            } else {
                let ctrl = Arc::new(TcpListener::bind(config.control_listen_addr).await?);
                let ctrl_addr = ctrl.local_addr()?;
                let data = Arc::new(TcpListener::bind(config.data_listen_addr).await?);
                let data_addr = data.local_addr()?;
                (ctrl, ctrl_addr, data, data_addr)
            };

        let tls_material = config.tls.material().clone();
        let directory = NodeDirectory::new(revocation_hub.reader(), config.directory.clone())?;
        revocation_hub.register_directory(&directory);

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (shutdown_done_tx, shutdown_done_rx) = watch::channel(false);

        let inner = Arc::new(MasterRuntimeInner {
            control_addr,
            data_addr,
            expected_environment,
            directory,
            revocation_hub,
            tls_material,
            transport: config.transport.clone(),
            support_matrix: config.support_matrix,
            global_inflight: Arc::new(Semaphore::new(config.max_total_inflight_requests)),
            metrics: Arc::new(MasterMetrics::default()),
            shutting_down: AtomicBool::new(false),
            shutdown_tx,
            shutdown_done_tx,
            shutdown_done_rx,
            tasks: Mutex::new(JoinSet::new()),
        });

        let control_permits = Arc::new(Semaphore::new(config.control_accept_permits));
        let data_permits = Arc::new(Semaphore::new(config.data_accept_permits));

        inner.spawn_tracked(run_accept_loop(
            control_listener,
            control_acceptor,
            ChannelKind::Control,
            control_permits,
            Arc::clone(&inner),
            shutdown_rx.clone(),
        ));
        inner.spawn_tracked(run_accept_loop(
            data_listener,
            data_acceptor,
            ChannelKind::Data,
            data_permits,
            Arc::clone(&inner),
            shutdown_rx.clone(),
        ));
        inner.spawn_tracked(run_reaper_loop(
            Arc::clone(&inner),
            config.reap_interval,
            shutdown_rx,
        ));

        Ok(Self { inner })
    }

    pub fn control_addr(&self) -> SocketAddr {
        self.inner.control_addr
    }

    pub fn data_addr(&self) -> SocketAddr {
        self.inner.data_addr
    }

    pub fn directory(&self) -> &NodeDirectory {
        &self.inner.directory
    }

    /// 返回只读吊销视图（严禁暴露裸写口绕过三步吊销事务，Critical #1）。
    pub fn revocations(&self) -> RevocationReader {
        self.inner.revocation_hub.reader()
    }

    /// 返回跨热发布代际唯一吊销中心引用（所有写入均强制走三步同步强中止事务）。
    pub fn revocation_hub(&self) -> &ClusterRevocationHub {
        &self.inner.revocation_hub
    }

    pub fn support_matrix(&self) -> SupportMatrix {
        self.inner.support_matrix
    }

    pub fn limits(&self) -> &ClusterProtocolLimits {
        &self.inner.transport.protocol
    }

    pub fn is_shutting_down(&self) -> bool {
        self.inner.shutting_down.load(Ordering::Acquire)
    }

    /// 按 `node_id` 经跨代吊销中心执行三步即时热吊销并强中止全部存活代际双通道（Critical #1 + High #1）。
    pub fn revoke_node(&self, node_id: &str) -> RevocationReport {
        let (report, teardowns) = self
            .inner
            .revocation_hub
            .revoke_node_with_teardowns(node_id);
        spawn_teardowns(
            &self.inner,
            teardowns,
            self.inner.transport.control.close_grace,
        );
        report
    }

    /// 按证书 DER SHA-256 指纹经跨代吊销中心执行三步即时热吊销并强中止全部存活代际双通道（Critical #1 + High #1）。
    pub fn revoke_cert_sha256(&self, fingerprint: [u8; 32]) -> RevocationReport {
        let (report, teardowns) = self
            .inner
            .revocation_hub
            .revoke_cert_sha256_with_teardowns(fingerprint);
        spawn_teardowns(
            &self.inner,
            teardowns,
            self.inner.transport.control.close_grace,
        );
        report
    }

    /// 主动将指定节点置为 `Draining` 并经控制流下发 `DrainNode` 帧（先验参并明确返回投递状态，Low #2）。
    pub fn drain_node(
        &self,
        node_id: &str,
        reason: impl Into<String>,
    ) -> ClusterResult<ControlDeliveryStatus> {
        validate_identifier(node_id, "node_id")?;
        let reason_str = reason.into();
        if reason_str.len() > MAX_DRAIN_REASON_BYTES {
            return Err(ClusterError::InvalidConfig(format!(
                "drain reason exceeds {MAX_DRAIN_REASON_BYTES} bytes"
            )));
        }
        let Some((session_id, control_tx)) =
            self.inner
                .directory
                .drain_session(node_id, None, reason_str.clone())?
        else {
            return Ok(ControlDeliveryStatus::NotFound);
        };
        match control_tx.try_send(ControlFrame::DrainNode {
            session_id: session_id.into_inner(),
            reason: reason_str,
        }) {
            Ok(()) => Ok(ControlDeliveryStatus::Delivered),
            Err(_) => Ok(ControlDeliveryStatus::QueueFull),
        }
    }

    /// 将处于 `Draining` 的节点恢复为 `Active` 并经控制流下发 `ResumeNode` 帧（先验参并明确返回投递状态，Low #2）。
    pub fn resume_node(&self, node_id: &str) -> ClusterResult<ControlDeliveryStatus> {
        validate_identifier(node_id, "node_id")?;
        let Some((session_id, control_tx)) = self.inner.directory.resume_session(node_id, None)?
        else {
            return Ok(ControlDeliveryStatus::NotFound);
        };
        match control_tx.try_send(ControlFrame::ResumeNode {
            session_id: session_id.into_inner(),
        }) {
            Ok(()) => Ok(ControlDeliveryStatus::Delivered),
            Err(_) => Ok(ControlDeliveryStatus::QueueFull),
        }
    }

    /// 运行时原子热轮换 Master 服务端证书链与私钥，新接入握手即时生效。
    pub fn rotate_master_cert(&self, bundle: &TlsCertBundle) -> ClusterResult<u64> {
        self.inner.tls_material.rotate(bundle)
    }

    /// 返回当前运行态只读指标快照。
    pub fn stats(&self) -> MasterStats {
        MasterStats {
            active_nodes: self.inner.directory.active_count(),
            pending_pairs: self.inner.directory.pending_count(),
            total_dispatched: self.inner.metrics.total_dispatched.load(Ordering::Acquire),
            total_succeeded: self.inner.metrics.total_succeeded.load(Ordering::Acquire),
            total_failed: self.inner.metrics.total_failed.load(Ordering::Acquire),
            total_cancelled: self.inner.metrics.total_cancelled.load(Ordering::Acquire),
            total_overloaded: self.inner.metrics.total_overloaded.load(Ordering::Acquire),
            control_accepted: self.inner.metrics.control_accepted.load(Ordering::Acquire),
            data_accepted: self.inner.metrics.data_accepted.load(Ordering::Acquire),
            revocation_generation: self.inner.revocation_hub.generation(),
            tls_cert_generation: self.inner.tls_material.generation(),
        }
    }

    /// 取消安全、共享终态的优雅停机（High #10 & Medium #3）：
    /// 首个调用方派生独立后台收尾任务并附 `Drop` 保底信号，即便调用方 Future 被提前取消，
    /// 后台收尾仍完整回收全部会话与任务，所有并发调用方统一等待共享终态。
    pub async fn shutdown(&self) {
        struct ShutdownDoneGuard(watch::Sender<bool>);
        impl Drop for ShutdownDoneGuard {
            fn drop(&mut self) {
                let _ = self.0.send_replace(true);
            }
        }

        if !self.inner.shutting_down.swap(true, Ordering::AcqRel) {
            let _ = self.inner.shutdown_tx.send_replace(true);
            let inner = Arc::clone(&self.inner);
            tokio::spawn(async move {
                let _guard = ShutdownDoneGuard(inner.shutdown_done_tx.clone());
                let teardowns = inner.directory.shutdown_all(CloseReason::GracefulShutdown);

                let grace = inner
                    .transport
                    .control
                    .close_grace
                    .min(Duration::from_secs(2));
                for td in teardowns {
                    td.close_all_with_grace(grace).await;
                }

                let mut tasks = {
                    let mut guard = inner.tasks.lock().unwrap_or_else(|p| p.into_inner());
                    std::mem::take(&mut *guard)
                };
                let _ = tokio::time::timeout(grace, async {
                    while tasks.join_next().await.is_some() {}
                })
                .await;
                tasks.abort_all();
                while tasks.join_next().await.is_some() {}
            });
        }

        let mut done_rx = self.inner.shutdown_done_rx.clone();
        if *done_rx.borrow_and_update() {
            return;
        }
        while done_rx.changed().await.is_ok() {
            if *done_rx.borrow_and_update() {
                return;
            }
        }
    }
}
