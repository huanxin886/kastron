use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use crate::auth::VerifiedCaller;

#[derive(Default)]
struct ScopedRevocationSet {
    global: RwLock<HashSet<Arc<str>>>,
    by_scheme: RwLock<HashMap<Arc<str>, HashSet<Arc<str>>>>,
}

impl ScopedRevocationSet {
    fn insert(&self, scheme: &str, id: &str) {
        let mut guard = self
            .by_scheme
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard
            .entry(Arc::from(scheme))
            .or_default()
            .insert(Arc::from(id));
    }

    fn insert_global(&self, id: &str) {
        self.global
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(Arc::from(id));
    }

    fn remove(&self, scheme: &str, id: &str) -> bool {
        let mut guard = self
            .by_scheme
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(domain) = guard.get_mut(scheme) {
            let existed = domain.remove(id);
            if domain.is_empty() {
                guard.remove(scheme);
            }
            existed
        } else {
            false
        }
    }

    fn remove_global(&self, id: &str) -> bool {
        self.global
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(id)
    }

    fn contains(&self, scheme: &str, id: &str) -> bool {
        if self
            .global
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .contains(id)
        {
            return true;
        }
        self.by_scheme
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(scheme)
            .is_some_and(|domain| domain.contains(id))
    }

    fn count(&self) -> usize {
        let global = self
            .global
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len();
        let scoped: usize = self
            .by_scheme
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .values()
            .map(HashSet::len)
            .sum();
        global + scoped
    }
}

#[derive(Default)]
struct RevocationLedgerInner {
    generation: AtomicU64,
    /// API Key `key_id` 专用吊销命名空间，严格与 `subject` 隔离，绝不因同名误伤其他有效密钥。
    revoked_key_ids: ScopedRevocationSet,
    /// 调用方主体 `subject` 专用吊销命名空间。
    revoked_subjects: ScopedRevocationSet,
}

/// 跨快照、跨凭据存储共享的线程安全凭据吊销墓碑账本（版本外墓碑）。
///
/// 严格分离 `key_id` 与 `subject` 两套命名空间，并支持同时按路由注册鉴权域键与验证器产出 `caller.scheme()`
/// 核查，消除鉴权域别名绕过与同名误伤。
#[derive(Clone, Default)]
pub struct RevocationLedger {
    inner: Arc<RevocationLedgerInner>,
}

impl fmt::Debug for RevocationLedger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RevocationLedger")
            .field("generation", &self.generation())
            .field("tombstone_count", &self.tombstone_count())
            .finish()
    }
}

impl RevocationLedger {
    pub fn new() -> Self {
        Self::default()
    }

    /// 返回当前单调递增的吊销代次，每次写入或显式解除墓碑均严格递增。
    pub fn generation(&self) -> u64 {
        self.inner.generation.load(Ordering::Acquire)
    }

    /// 在指定 `scheme` 域写入 API Key `key_id` 吊销墓碑（仅影响 `key_id` 命名空间，不误伤同名 `subject`）。
    pub fn revoke_key_id(&self, scheme: &str, key_id: &str) -> u64 {
        self.inner.revoked_key_ids.insert(scheme, key_id);
        self.inner.generation.fetch_add(1, Ordering::AcqRel) + 1
    }

    /// 跨所有鉴权 `scheme` 写入全局 `key_id` 吊销墓碑。
    pub fn revoke_key_id_any_scheme(&self, key_id: &str) -> u64 {
        self.inner.revoked_key_ids.insert_global(key_id);
        self.inner.generation.fetch_add(1, Ordering::AcqRel) + 1
    }

    /// 显式管理员操作：移除指定 `scheme` 域下的 `key_id` 墓碑。
    pub fn unrevoke_key_id(&self, scheme: &str, key_id: &str) -> bool {
        let removed = self.inner.revoked_key_ids.remove(scheme, key_id);
        if removed {
            self.inner.generation.fetch_add(1, Ordering::AcqRel);
        }
        removed
    }

    /// 显式管理员操作：移除全局域下的 `key_id` 墓碑。
    pub fn unrevoke_key_id_any_scheme(&self, key_id: &str) -> bool {
        let removed = self.inner.revoked_key_ids.remove_global(key_id);
        if removed {
            self.inner.generation.fetch_add(1, Ordering::AcqRel);
        }
        removed
    }

    /// 检查给定 `scheme` 与 `key_id` 是否命中 `key_id` 域内或全局墓碑。
    pub fn is_key_id_revoked(&self, scheme: &str, key_id: &str) -> bool {
        self.inner.revoked_key_ids.contains(scheme, key_id)
    }

    /// 在指定 `scheme` 域写入主体 `subject` 吊销墓碑（仅影响 `subject` 命名空间，不误伤同名 `key_id`）。
    pub fn revoke_subject(&self, scheme: &str, subject: &str) -> u64 {
        self.inner.revoked_subjects.insert(scheme, subject);
        self.inner.generation.fetch_add(1, Ordering::AcqRel) + 1
    }

    /// 跨所有鉴权 `scheme` 写入全局 `subject` 吊销墓碑。
    pub fn revoke_subject_any_scheme(&self, subject: &str) -> u64 {
        self.inner.revoked_subjects.insert_global(subject);
        self.inner.generation.fetch_add(1, Ordering::AcqRel) + 1
    }

    /// 显式管理员操作：移除指定 `scheme` 域下的 `subject` 墓碑。
    pub fn unrevoke_subject(&self, scheme: &str, subject: &str) -> bool {
        let removed = self.inner.revoked_subjects.remove(scheme, subject);
        if removed {
            self.inner.generation.fetch_add(1, Ordering::AcqRel);
        }
        removed
    }

    /// 显式管理员操作：移除全局域下的 `subject` 墓碑。
    pub fn unrevoke_subject_any_scheme(&self, subject: &str) -> bool {
        let removed = self.inner.revoked_subjects.remove_global(subject);
        if removed {
            self.inner.generation.fetch_add(1, Ordering::AcqRel);
        }
        removed
    }

    /// 检查给定 `scheme` 与 `subject` 是否命中 `subject` 域内或全局墓碑。
    pub fn is_subject_revoked(&self, scheme: &str, subject: &str) -> bool {
        self.inner.revoked_subjects.contains(scheme, subject)
    }

    /// 在指定鉴权 `scheme` 域写入主体凭据吊销墓碑（[`Self::revoke_subject`] 兼容别名；吊销 API Key 请用 [`Self::revoke_key_id`]）。
    pub fn revoke(&self, scheme: &str, subject_id: &str) -> u64 {
        self.revoke_subject(scheme, subject_id)
    }

    /// 跨所有鉴权 `scheme` 写入全局主体凭据吊销墓碑（[`Self::revoke_subject_any_scheme`] 兼容别名）。
    pub fn revoke_any_scheme(&self, subject_id: &str) -> u64 {
        self.revoke_subject_any_scheme(subject_id)
    }

    /// 移除指定鉴权 `scheme` 域下的主体墓碑（[`Self::unrevoke_subject`] 兼容别名）。
    pub fn unrevoke(&self, scheme: &str, subject_id: &str) -> bool {
        self.unrevoke_subject(scheme, subject_id)
    }

    /// 移除全局域下的主体墓碑（[`Self::unrevoke_subject_any_scheme`] 兼容别名）。
    pub fn unrevoke_any_scheme(&self, subject_id: &str) -> bool {
        self.unrevoke_subject_any_scheme(subject_id)
    }

    /// 检查给定 `scheme` 与 `subject_id` 是否命中主体吊销墓碑（[`Self::is_subject_revoked`] 兼容别名）。
    pub fn is_revoked(&self, scheme: &str, subject_id: &str) -> bool {
        self.is_subject_revoked(scheme, subject_id)
    }

    /// 检查已验签调用方是否命中版本外墓碑（同时核查路由注册 `registered_scheme` 与验证器产出 `caller.scheme()`，
    /// 且严格将 `key_id` 与 `subject` 分别匹配到各自独立命名空间）。
    pub fn is_caller_revoked_for_scheme(
        &self,
        registered_scheme: Option<&str>,
        caller: &VerifiedCaller,
    ) -> bool {
        let caller_scheme = caller.scheme();
        if let Some(key_id) = caller.attribute("key_id") {
            if self.is_key_id_revoked(caller_scheme, key_id) {
                return true;
            }
            if let Some(reg_scheme) = registered_scheme {
                if reg_scheme != caller_scheme && self.is_key_id_revoked(reg_scheme, key_id) {
                    return true;
                }
            }
        }
        let subject = caller.subject();
        if self.is_subject_revoked(caller_scheme, subject) {
            return true;
        }
        if let Some(reg_scheme) = registered_scheme {
            if reg_scheme != caller_scheme && self.is_subject_revoked(reg_scheme, subject) {
                return true;
            }
        }
        false
    }

    /// 检查已验签调用方身份是否命中版本外墓碑（仅基于 `caller.scheme()` 核查分离后的 `key_id` 与 `subject` 命名空间）。
    pub fn is_caller_revoked(&self, caller: &VerifiedCaller) -> bool {
        self.is_caller_revoked_for_scheme(None, caller)
    }

    /// 返回当前生效的墓碑总条数（`key_id` 与 `subject` 两套命名空间之和）。
    pub fn tombstone_count(&self) -> usize {
        self.inner.revoked_key_ids.count() + self.inner.revoked_subjects.count()
    }
}
