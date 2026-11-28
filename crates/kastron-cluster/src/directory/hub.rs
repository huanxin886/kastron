use std::sync::{Arc, Mutex, Weak};

use tokio::sync::watch;

use crate::directory::scheduler::PurgeOutcome;
use crate::directory::store::{NodeDirectory, NodeDirectoryInner};
use crate::directory::types::{RevocationReport, SessionTeardown};
use crate::identity::{DynamicTlsMaterial, MasterTlsConfig, RevocationList, RevocationReader};
use rustls_pki_types::CertificateDer;

/// 跨热发布代际唯一吊销中心（Critical #1 + High #1）。
///
/// 唯一持有底层 [`RevocationList`] 写口并维护全部存活热发布代际 [`NodeDirectory`] 的弱引用注册表；
/// 任何按 `node_id` 或 `cert_sha256` 触发的热吊销均在同步事务中原子完成：
/// 1. 写入 `RevocationList` 并递增代次广播（新握手即时拒收）；
/// 2. 同步遍历全部存活代际目录撤销调度与半配对资格；
/// 3. 同步调用控制+业务双通道 `YamuxHandle::abort_immediately()` 强断存量连接与在途流。
#[derive(Clone, Debug)]
pub struct ClusterRevocationHub {
    list: RevocationList,
    directories: Arc<Mutex<Vec<Weak<NodeDirectoryInner>>>>,
}

impl Default for ClusterRevocationHub {
    fn default() -> Self {
        Self::new()
    }
}

impl ClusterRevocationHub {
    pub fn new() -> Self {
        Self::from_list(RevocationList::new())
    }

    pub fn from_list(list: RevocationList) -> Self {
        Self {
            list,
            directories: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// 返回不具备写能力的只读吊销视图（供 `MasterCluster::revocations()` 及验证器对外暴露）。
    pub fn reader(&self) -> RevocationReader {
        self.list.reader()
    }

    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.list.subscribe()
    }

    pub fn generation(&self) -> u64 {
        self.list.generation()
    }

    pub(crate) fn internal_list(&self) -> RevocationList {
        self.list.clone()
    }

    /// 构造与本吊销中心共享同一底层吊销表的 [`MasterTlsConfig`]，确保新握手与跨代热吊销严格同源。
    pub fn master_tls_config(
        &self,
        ca_certs: Vec<CertificateDer<'static>>,
        material: DynamicTlsMaterial,
    ) -> MasterTlsConfig {
        MasterTlsConfig::new(ca_certs, material, self.internal_list())
    }

    /// 登记一个存活的 `NodeDirectory` 实例，使其自动纳入跨代同步即时热吊销范围。
    pub fn register_directory(&self, directory: &NodeDirectory) {
        let mut guard = self.directories.lock().unwrap_or_else(|p| p.into_inner());
        guard.retain(|weak| weak.strong_count() > 0);
        let new_weak = directory.downgrade_inner();
        if !guard.iter().any(|existing| existing.ptr_eq(&new_weak)) {
            guard.push(new_weak);
        }
    }

    /// 按 `node_id` 跨全部存活热发布代际执行三步即时热吊销并强中止底层双通道。
    pub fn revoke_node(&self, node_id: &str) -> RevocationReport {
        let generation = self.list.revoke_node(node_id.to_string());
        let (report, teardowns) = self.purge_all_directories(generation, |dir| {
            dir.purge_revoked_by_predicate(|id| id.node_id == node_id)
        });
        for td in teardowns {
            td.trigger_close_all();
        }
        report
    }

    /// 按证书 DER SHA-256 指纹跨全部存活热发布代际执行三步即时热吊销并强中止底层双通道。
    pub fn revoke_cert_sha256(&self, fingerprint: [u8; 32]) -> RevocationReport {
        let generation = self.list.revoke_cert_sha256(fingerprint);
        let (report, teardowns) = self.purge_all_directories(generation, |dir| {
            dir.purge_revoked_by_predicate(|id| id.cert_sha256 == fingerprint)
        });
        for td in teardowns {
            td.trigger_close_all();
        }
        report
    }

    pub(crate) fn revoke_node_with_teardowns(
        &self,
        node_id: &str,
    ) -> (RevocationReport, Vec<SessionTeardown>) {
        let generation = self.list.revoke_node(node_id.to_string());
        self.purge_all_directories(generation, |dir| {
            dir.purge_revoked_by_predicate(|id| id.node_id == node_id)
        })
    }

    pub(crate) fn revoke_cert_sha256_with_teardowns(
        &self,
        fingerprint: [u8; 32],
    ) -> (RevocationReport, Vec<SessionTeardown>) {
        let generation = self.list.revoke_cert_sha256(fingerprint);
        self.purge_all_directories(generation, |dir| {
            dir.purge_revoked_by_predicate(|id| id.cert_sha256 == fingerprint)
        })
    }

    fn purge_all_directories<F>(
        &self,
        generation: u64,
        mut purge_fn: F,
    ) -> (RevocationReport, Vec<SessionTeardown>)
    where
        F: FnMut(&NodeDirectory) -> PurgeOutcome,
    {
        let live_dirs: Vec<NodeDirectory> = {
            let mut guard = self.directories.lock().unwrap_or_else(|p| p.into_inner());
            let mut dirs = Vec::with_capacity(guard.len());
            guard.retain(|weak| match weak.upgrade() {
                Some(inner) => {
                    dirs.push(NodeDirectory::from_inner(inner));
                    true
                }
                None => false,
            });
            dirs
        };

        let mut revoked_active = Vec::new();
        let mut revoked_pending = Vec::new();
        let mut teardowns = Vec::new();
        for dir in &live_dirs {
            let mut outcome = purge_fn(dir);
            revoked_active.append(&mut outcome.revoked_active);
            revoked_pending.append(&mut outcome.revoked_pending);
            teardowns.append(&mut outcome.teardowns);
        }

        (
            RevocationReport {
                generation,
                revoked_active_sessions: revoked_active,
                revoked_pending_sessions: revoked_pending,
            },
            teardowns,
        )
    }
}
