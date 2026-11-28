use std::any::{Any, TypeId};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

use crate::module::{ModuleError, ServiceKey};

#[derive(Clone)]
struct RegisteredService {
    value: Arc<dyn Any + Send + Sync>,
    type_name: &'static str,
}

#[derive(Default)]
struct ServiceContainerInner {
    services: RwLock<HashMap<ServiceKey, RegisteredService>>,
    frozen: AtomicBool,
}

#[derive(Clone)]
struct ModuleWriteScope {
    module_name: Arc<str>,
    allowed: Arc<HashSet<ServiceKey>>,
}

/// 线程安全的模块服务注册表与依赖查询容器。
///
/// 初始化期间支持按模块 `provides` 白名单约束写入权限，全部模块初始化完成后通过
/// [`Self::freeze`] 冻结容器，防止快照发布后被运行期任意写入破坏不可变边界。
#[derive(Clone, Default)]
pub struct ServiceContainer {
    inner: Arc<ServiceContainerInner>,
    write_scope: Option<ModuleWriteScope>,
}

impl fmt::Debug for ServiceContainer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.inner.services.read().map(|m| m.len()).unwrap_or(0);
        f.debug_struct("ServiceContainer")
            .field("service_count", &count)
            .field("frozen", &self.is_frozen())
            .finish()
    }
}

impl ServiceContainer {
    pub fn new() -> Self {
        Self::default()
    }

    /// 为指定模块构造受 `provides` 白名单约束的容器视图，仅允许写入其自身声明的服务键。
    pub(crate) fn scoped_for_module(
        &self,
        module_name: &'static str,
        provides: &[ServiceKey],
    ) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            write_scope: Some(ModuleWriteScope {
                module_name: Arc::from(module_name),
                allowed: Arc::new(provides.iter().copied().collect()),
            }),
        }
    }

    /// 冻结底层服务映射，禁止后续再执行任何 `register` 写入。
    pub fn freeze(&self) {
        self.inner.frozen.store(true, Ordering::Release);
    }

    pub fn is_frozen(&self) -> bool {
        self.inner.frozen.load(Ordering::Acquire)
    }

    /// 按显式 [`ServiceKey`] 注册共享服务实例；若容器已冻结、越权注册、类型不符或键已存在则返回错误。
    pub fn register<T>(&self, key: ServiceKey, service: Arc<T>) -> Result<(), ModuleError>
    where
        T: Send + Sync + 'static,
    {
        if self.inner.frozen.load(Ordering::Acquire) {
            return Err(ModuleError::ContainerFrozen {
                service: key.name().to_owned(),
            });
        }
        if let Some(scope) = &self.write_scope {
            if !scope.allowed.contains(&key) {
                return Err(ModuleError::UnauthorizedServiceRegistration {
                    module: scope.module_name.to_string(),
                    service: key.name().to_owned(),
                });
            }
        }
        let actual_type = std::any::type_name::<T>();
        if let Some(expected_id) = key.type_id() {
            if expected_id != TypeId::of::<T>() {
                return Err(ModuleError::ServiceTypeMismatch {
                    service: key.name().to_owned(),
                    expected_type: key.expected_type_name().unwrap_or("<unknown>"),
                    actual_type,
                });
            }
        }
        let mut guard = self
            .inner
            .services
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if self.inner.frozen.load(Ordering::Acquire) {
            return Err(ModuleError::ContainerFrozen {
                service: key.name().to_owned(),
            });
        }
        if guard.contains_key(&key) {
            return Err(ModuleError::ServiceAlreadyRegistered {
                service: key.name().to_owned(),
            });
        }
        guard.insert(
            key,
            RegisteredService {
                value: service,
                type_name: actual_type,
            },
        );
        Ok(())
    }

    /// 快捷方法：以 `ServiceKey::of::<T>()` 注册服务实例。
    pub fn register_type<T>(&self, service: Arc<T>) -> Result<(), ModuleError>
    where
        T: Send + Sync + 'static,
    {
        self.register(ServiceKey::of::<T>(), service)
    }

    /// 按 [`ServiceKey`] 获取并向下转型为 `Arc<T>`。
    pub fn get<T>(&self, key: ServiceKey) -> Option<Arc<T>>
    where
        T: Send + Sync + 'static,
    {
        let guard = self
            .inner
            .services
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let entry = guard.get(&key)?;
        Arc::clone(&entry.value).downcast::<T>().ok()
    }

    /// 快捷方法：以 `ServiceKey::of::<T>()` 获取服务实例。
    pub fn get_type<T>(&self) -> Option<Arc<T>>
    where
        T: Send + Sync + 'static,
    {
        self.get(ServiceKey::of::<T>())
    }

    /// 按 [`ServiceKey`] 获取必需服务，缺失或类型不匹配时返回明确错误（区分期望类型与实际已注册类型）。
    pub fn require<T>(&self, key: ServiceKey) -> Result<Arc<T>, ModuleError>
    where
        T: Send + Sync + 'static,
    {
        let guard = self
            .inner
            .services
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(entry) = guard.get(&key) else {
            return Err(ModuleError::ServiceNotFound {
                service: key.name().to_owned(),
            });
        };
        let actual_type = entry.type_name;
        Arc::clone(&entry.value)
            .downcast::<T>()
            .map_err(|_| ModuleError::ServiceTypeMismatch {
                service: key.name().to_owned(),
                expected_type: std::any::type_name::<T>(),
                actual_type,
            })
    }

    /// 快捷方法：以 `ServiceKey::of::<T>()` 获取必需服务。
    pub fn require_type<T>(&self) -> Result<Arc<T>, ModuleError>
    where
        T: Send + Sync + 'static,
    {
        self.require(ServiceKey::of::<T>())
    }

    pub fn contains(&self, key: ServiceKey) -> bool {
        self.inner
            .services
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .contains_key(&key)
    }

    pub fn keys(&self) -> Vec<ServiceKey> {
        self.inner
            .services
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .keys()
            .copied()
            .collect()
    }

    /// 浅克隆一份独立、未冻结且无模块写限制的容器映射（共享底层 `Arc` 实例），用于候选快照隔离预注入服务。
    pub fn fork(&self) -> Self {
        let cloned = self
            .inner
            .services
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        Self {
            inner: Arc::new(ServiceContainerInner {
                services: RwLock::new(cloned),
                frozen: AtomicBool::new(false),
            }),
            write_scope: None,
        }
    }
}
