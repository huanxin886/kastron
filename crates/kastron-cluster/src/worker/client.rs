use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::directory::SessionId;
use crate::error::{ClusterError, ClusterResult};
use crate::identity::{ChannelKind, DynamicTlsMaterial, RevocationReader, TlsCertBundle};
use crate::protocol::CloseReason;
use crate::worker::config::{WorkerClusterConfig, WorkerHandler, WorkerState, WorkerStats};
use crate::worker::session::{WorkerSharedState, run_single_session};

static JITTER_COUNTER: AtomicU64 = AtomicU64::new(1);

/// 零入站受管 Worker 客户端。
///
/// 主动出站建立控制面（`kastron-ctrl/1`）与业务面（`kastron-data/1`）双 mTLS 1.3 通道，
/// 维护心跳与自动退避重连、支持双通道同代次证书热轮换与取消安全优雅停机。
pub struct WorkerClient {
    node_id: String,
    tls_material: DynamicTlsMaterial,
    shared: Arc<WorkerSharedState>,
    shutting_down: AtomicBool,
    shutdown_tx: watch::Sender<bool>,
    shutdown_done_tx: watch::Sender<bool>,
    shutdown_done_rx: watch::Receiver<bool>,
    reconnect_epoch: AtomicU64,
    reconnect_tx: watch::Sender<u64>,
    supervisor_task: Arc<Mutex<Option<JoinHandle<()>>>>,
    close_grace: Duration,
}

impl WorkerClient {
    /// 校验配置（含强 Master 环境边界）并启动零入站 Worker 后台连接监督协程。
    pub fn start(
        config: WorkerClusterConfig,
        handler: Arc<dyn WorkerHandler>,
    ) -> ClusterResult<Self> {
        Self::start_with_revocations(config, None, handler)
    }

    /// 带只读吊销视图启动 Worker，实时监听 Master 证书吊销并立即强断重连（High #3）。
    pub fn start_with_revocations(
        config: WorkerClusterConfig,
        revocations: Option<RevocationReader>,
        handler: Arc<dyn WorkerHandler>,
    ) -> ClusterResult<Self> {
        config.validate()?;
        let expected_master_env = config.tls.resolved_master_environment()?;
        // 启动前预验证 TLS 配置合法性（CA、环境边界、材料完整性）。
        let _ = config.tls.build_connector(ChannelKind::Control)?;
        let _ = config.tls.build_connector(ChannelKind::Data)?;

        let tls_material = config.tls.material().clone();
        let node_id = config.node_id.clone();
        let close_grace = config.transport.control.close_grace;

        let shared = Arc::new(WorkerSharedState::new());
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let (shutdown_done_tx, shutdown_done_rx) = watch::channel(false);
        let (reconnect_tx, mut reconnect_rx) = watch::channel(0u64);

        let shared_for_task = Arc::clone(&shared);
        let task = tokio::spawn(async move {
            let mut backoff = config.transport.reconnect_initial_backoff;
            let max_backoff = config.transport.reconnect_max_backoff;

            loop {
                if *shutdown_rx.borrow() {
                    break;
                }

                let outcome = run_single_session(
                    &config,
                    &expected_master_env,
                    revocations.as_ref(),
                    Arc::clone(&handler),
                    Arc::clone(&shared_for_task),
                    &mut shutdown_rx,
                    &mut reconnect_rx,
                )
                .await;

                if *shutdown_rx.borrow() {
                    break;
                }

                if outcome.close_reason == Some(CloseReason::CertRevoked) {
                    shared_for_task.set_state(WorkerState::Revoked);
                    if config.stop_on_revoked {
                        break;
                    }
                } else {
                    shared_for_task.set_state(WorkerState::Reconnecting);
                }

                // High #7：被同 node_id 新会话接管（Superseded）时强制增加退避，防止双实例乒乓抢占。
                if outcome.close_reason == Some(CloseReason::Superseded) {
                    backoff = backoff
                        .max(config.transport.reconnect_initial_backoff.saturating_mul(2))
                        .min(max_backoff);
                } else if outcome.was_activated {
                    backoff = config.transport.reconnect_initial_backoff;
                }

                let sleep_dur = apply_jitter(backoff);
                backoff = backoff.saturating_mul(2).min(max_backoff);

                tokio::select! {
                    biased;
                    _ = wait_bool_true(&mut shutdown_rx) => break,
                    _ = wait_u64_changed(&mut reconnect_rx) => {
                        backoff = config.transport.reconnect_initial_backoff;
                    }
                    _ = tokio::time::sleep(sleep_dur) => {}
                }
            }

            shared_for_task.set_active_session(None);
            shared_for_task.set_state(WorkerState::Stopped);
        });

        Ok(Self {
            node_id,
            tls_material,
            shared,
            shutting_down: AtomicBool::new(false),
            shutdown_tx,
            shutdown_done_tx,
            shutdown_done_rx,
            reconnect_epoch: AtomicU64::new(0),
            reconnect_tx,
            supervisor_task: Arc::new(Mutex::new(Some(task))),
            close_grace,
        })
    }

    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    pub fn stats(&self) -> WorkerStats {
        self.shared.snapshot(self.tls_material.generation())
    }

    /// 异步等待 Worker 完成双通道 mTLS 配对并激活会话（采用 `send_replace` 语义，先激活后调用亦立返，Low #1）。
    pub async fn wait_active(&self, timeout: Duration) -> ClusterResult<SessionId> {
        let mut rx = self.shared.active_tx.subscribe();
        if let Some(sid) = rx.borrow_and_update().clone() {
            return Ok(sid);
        }
        tokio::time::timeout(timeout, async move {
            loop {
                if rx.changed().await.is_err() {
                    return Err(ClusterError::ConnectionClosed);
                }
                if let Some(sid) = rx.borrow_and_update().clone() {
                    return Ok(sid);
                }
            }
        })
        .await
        .map_err(|_| ClusterError::Timeout {
            operation: "worker_wait_active",
            timeout,
        })?
    }

    /// 原子热轮换 Worker 客户端 mTLS 证书链与私钥，下次建连即时生效。
    pub fn rotate_worker_cert(&self, bundle: &TlsCertBundle) -> ClusterResult<u64> {
        self.tls_material.rotate(bundle)
    }

    /// 主动触发一次立即重连（常与 [`Self::rotate_worker_cert`] 搭配，使新证书立即切换上线）。
    pub fn trigger_reconnect(&self) {
        let next = self.reconnect_epoch.fetch_add(1, Ordering::AcqRel) + 1;
        let _ = self.reconnect_tx.send_replace(next);
    }

    /// 取消安全、并发幂等地优雅关闭 Worker（Medium #3）：
    /// 首个调用方派生独立后台收尾任务并附 `Drop` 保底信号，任何调用方被取消均不中断清理流程。
    pub async fn shutdown(&self) {
        struct ShutdownDoneGuard(watch::Sender<bool>);
        impl Drop for ShutdownDoneGuard {
            fn drop(&mut self) {
                let _ = self.0.send_replace(true);
            }
        }

        if !self.shutting_down.swap(true, Ordering::AcqRel) {
            let _ = self.shutdown_tx.send_replace(true);
            let done_tx = self.shutdown_done_tx.clone();
            let supervisor_slot = Arc::clone(&self.supervisor_task);
            let grace = self.close_grace.min(Duration::from_secs(3));
            tokio::spawn(async move {
                let _guard = ShutdownDoneGuard(done_tx);
                let task = {
                    let mut guard = supervisor_slot.lock().unwrap_or_else(|p| p.into_inner());
                    guard.take()
                };
                if let Some(mut handle) = task {
                    if tokio::time::timeout(grace, &mut handle).await.is_err() {
                        handle.abort();
                        let _ = handle.await;
                    }
                }
            });
        }

        let mut done_rx = self.shutdown_done_rx.clone();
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

/// 为指数退避叠加 ±20% 伪随机抖动，防止大规模 Worker 同时惊群重连。
fn apply_jitter(base: Duration) -> Duration {
    let base_ms = base.as_millis().max(1) as u64;
    let seq = JITTER_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(0);
    let mut x = nanos ^ seq.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    let pct = 80 + (x % 41);
    Duration::from_millis((base_ms.saturating_mul(pct) / 100).max(1))
}

async fn wait_bool_true(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    loop {
        if rx.changed().await.is_err() || *rx.borrow() {
            return;
        }
    }
}

async fn wait_u64_changed(rx: &mut watch::Receiver<u64>) {
    let initial = *rx.borrow();
    loop {
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
        if *rx.borrow() != initial {
            return;
        }
    }
}
