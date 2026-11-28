use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use tokio::sync::watch;

use crate::error::{ClusterError, ClusterResult};
use crate::identity::NodeIdentity;

#[derive(Default, Debug)]
struct RevocationState {
    revoked_nodes: HashSet<String>,
    revoked_certs: HashSet<[u8; 32]>,
}

#[derive(Debug)]
struct RevocationShared {
    state: RwLock<RevocationState>,
    generation: AtomicU64,
    tx: watch::Sender<u64>,
}

impl RevocationShared {
    fn new() -> Self {
        let (tx, _rx) = watch::channel(0u64);
        Self {
            state: RwLock::new(RevocationState::default()),
            generation: AtomicU64::new(0),
            tx,
        }
    }

    fn is_node_revoked(&self, node_id: &str) -> bool {
        let guard = self.state.read().unwrap_or_else(|p| p.into_inner());
        guard.revoked_nodes.contains(node_id)
    }

    fn is_cert_revoked(&self, fingerprint: &[u8; 32]) -> bool {
        let guard = self.state.read().unwrap_or_else(|p| p.into_inner());
        guard.revoked_certs.contains(fingerprint)
    }

    fn check_identity(&self, identity: &NodeIdentity) -> ClusterResult<()> {
        let guard = self.state.read().unwrap_or_else(|p| p.into_inner());
        if guard.revoked_certs.contains(&identity.cert_sha256) {
            return Err(ClusterError::CertificateRevoked {
                reason: format!(
                    "certificate fingerprint {} is revoked",
                    identity.fingerprint_hex()
                ),
            });
        }
        if guard.revoked_nodes.contains(&identity.node_id) {
            return Err(ClusterError::CertificateRevoked {
                reason: format!("node_id `{}` is revoked", identity.node_id),
            });
        }
        Ok(())
    }

    fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    fn counts(&self) -> (usize, usize) {
        let guard = self.state.read().unwrap_or_else(|p| p.into_inner());
        (guard.revoked_nodes.len(), guard.revoked_certs.len())
    }

    fn subscribe(&self) -> watch::Receiver<u64> {
        self.tx.subscribe()
    }
}

/// 吊销清单的只读视图与变更订阅句柄（严禁任何写入或解除吊销操作）。
///
/// 供 `MasterCluster::revocation_reader()` 对外暴露或供跨代热发布目录只读查询与实时监听，
/// 防止调用方绕过三步吊销事务直接修改底层状态。
#[derive(Clone, Debug)]
pub struct RevocationReader {
    shared: Arc<RevocationShared>,
}

impl RevocationReader {
    pub fn is_node_revoked(&self, node_id: &str) -> bool {
        self.shared.is_node_revoked(node_id)
    }

    pub fn is_cert_revoked(&self, fingerprint: &[u8; 32]) -> bool {
        self.shared.is_cert_revoked(fingerprint)
    }

    pub fn check_identity(&self, identity: &NodeIdentity) -> ClusterResult<()> {
        self.shared.check_identity(identity)
    }

    pub fn generation(&self) -> u64 {
        self.shared.generation()
    }

    pub fn counts(&self) -> (usize, usize) {
        self.shared.counts()
    }

    /// 订阅吊销代次变更通知（每次有效增删条目均推送最新代次，供跨代集群统一监听联动摘除）。
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.shared.subscribe()
    }
}

/// 线程安全共享的实时证书与节点吊销清单。
///
/// 同时支持按 `node_id`（逻辑节点整机吊销）和按 `cert_sha256`（单张泄露证书吊销）两个维度，
/// 每次有效变更单调递增 [`Self::generation`] 并通过 [`Self::subscribe`] 广播给全部订阅方。
#[derive(Clone, Debug)]
pub struct RevocationList {
    shared: Arc<RevocationShared>,
}

impl Default for RevocationList {
    fn default() -> Self {
        Self::new()
    }
}

impl RevocationList {
    pub fn new() -> Self {
        Self {
            shared: Arc::new(RevocationShared::new()),
        }
    }

    /// 创建不具备任何修改能力的只读视图 [`RevocationReader`]。
    pub fn reader(&self) -> RevocationReader {
        RevocationReader {
            shared: Arc::clone(&self.shared),
        }
    }

    /// 订阅吊销代次变更广播。
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.shared.subscribe()
    }

    /// 吊销指定 `node_id` 的全部连接与证书；返回当前最新代次。
    pub fn revoke_node(&self, node_id: impl Into<String>) -> u64 {
        let mut guard = self.shared.state.write().unwrap_or_else(|p| p.into_inner());
        if guard.revoked_nodes.insert(node_id.into()) {
            let next_gen = self.shared.generation.fetch_add(1, Ordering::AcqRel) + 1;
            let _ = self.shared.tx.send_replace(next_gen);
            next_gen
        } else {
            self.shared.generation()
        }
    }

    /// 解除指定 `node_id` 的吊销状态，返回是否确实发生了状态变更。
    pub fn unrevoke_node(&self, node_id: &str) -> bool {
        let mut guard = self.shared.state.write().unwrap_or_else(|p| p.into_inner());
        if guard.revoked_nodes.remove(node_id) {
            let next_gen = self.shared.generation.fetch_add(1, Ordering::AcqRel) + 1;
            let _ = self.shared.tx.send_replace(next_gen);
            true
        } else {
            false
        }
    }

    /// 按证书 DER SHA-256 指纹吊销单张证书（用于私钥泄露或轮换后立即作废旧证）。
    pub fn revoke_cert_sha256(&self, fingerprint: [u8; 32]) -> u64 {
        let mut guard = self.shared.state.write().unwrap_or_else(|p| p.into_inner());
        if guard.revoked_certs.insert(fingerprint) {
            let next_gen = self.shared.generation.fetch_add(1, Ordering::AcqRel) + 1;
            let _ = self.shared.tx.send_replace(next_gen);
            next_gen
        } else {
            self.shared.generation()
        }
    }

    /// 解除单张证书指纹的吊销状态。
    pub fn unrevoke_cert_sha256(&self, fingerprint: &[u8; 32]) -> bool {
        let mut guard = self.shared.state.write().unwrap_or_else(|p| p.into_inner());
        if guard.revoked_certs.remove(fingerprint) {
            let next_gen = self.shared.generation.fetch_add(1, Ordering::AcqRel) + 1;
            let _ = self.shared.tx.send_replace(next_gen);
            true
        } else {
            false
        }
    }

    pub fn is_node_revoked(&self, node_id: &str) -> bool {
        self.shared.is_node_revoked(node_id)
    }

    pub fn is_cert_revoked(&self, fingerprint: &[u8; 32]) -> bool {
        self.shared.is_cert_revoked(fingerprint)
    }

    /// 校验对端身份是否命中节点级或证书指纹级吊销规则。
    pub fn check_identity(&self, identity: &NodeIdentity) -> ClusterResult<()> {
        self.shared.check_identity(identity)
    }

    /// 单调递增的吊销列表代次，每次有效增删条目加一。
    pub fn generation(&self) -> u64 {
        self.shared.generation()
    }

    /// 返回 `(已吊销节点数, 已吊销证书指纹数)` 快照，供监控与测试观测。
    pub fn counts(&self) -> (usize, usize) {
        self.shared.counts()
    }
}
