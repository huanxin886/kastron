use std::any::TypeId;
use std::fmt;
use std::future::Future;
use std::hash::{Hash, Hasher};
use std::pin::Pin;

use crate::core::error::{KastronError, KastronResult};
use crate::core::router::KastronAppBuilder;

pub mod container;
pub mod graph;
pub mod lifecycle;
pub mod supervisor;
mod supervisor_signal;

pub use container::ServiceContainer;
pub use graph::resolve_module_order;
pub use lifecycle::{InitializedModules, ModuleContext, ModuleShutdownReport};
pub use supervisor::{CancellationSignal, TaskShutdownReport, TaskSupervisor};

/// 异步模块生命周期钩子的 dyn-safe 返回类型（按次可调用的 `Send` boxed future）。
///
/// 严禁在 [`KastronModule`] 中直接使用 `async fn`，确保 trait 始终保持 dyn-compatibility。
pub type ModuleFuture<'a> = Pin<Box<dyn Future<Output = KastronResult<()>> + Send + 'a>>;

#[derive(Clone, Copy)]
enum ServiceKeyName {
    Static(&'static str),
    TypeName(fn() -> &'static str),
}

/// 模块依赖声明与容器索引的强类型服务键。
///
/// 支持 `const` 静态构造，可直接写入 `KastronModule::provides` / `requires` 的 `&'static [ServiceKey]`
/// 切片，同时在运行期通过延迟求值的 [`TypeId`] 保持强类型安全（兼容 MSRV 1.85）。
#[derive(Clone, Copy)]
pub struct ServiceKey {
    name: ServiceKeyName,
    // Rust 1.85 中 `TypeId::of` 与 `type_name` 尚未稳定为 `const fn`，保存函数指针延迟求值以兼顾 const 切片与强类型校验。
    type_id_fn: Option<fn() -> TypeId>,
    type_name_fn: Option<fn() -> &'static str>,
}

impl ServiceKey {
    /// 构造按名称索引的服务键（不绑定特定 Rust 类型 `TypeId`）。
    pub const fn named(name: &'static str) -> Self {
        Self {
            name: ServiceKeyName::Static(name),
            type_id_fn: None,
            type_name_fn: None,
        }
    }

    /// 构造按 Rust 类型唯一标识的强类型服务键。
    pub const fn of<T: 'static>() -> Self {
        Self {
            name: ServiceKeyName::TypeName(std::any::type_name::<T>),
            type_id_fn: Some(TypeId::of::<T>),
            type_name_fn: Some(std::any::type_name::<T>),
        }
    }

    /// 构造同时绑定人类可读名称与 Rust 类型 `TypeId` 的强类型服务键。
    pub const fn typed<T: 'static>(name: &'static str) -> Self {
        Self {
            name: ServiceKeyName::Static(name),
            type_id_fn: Some(TypeId::of::<T>),
            type_name_fn: Some(std::any::type_name::<T>),
        }
    }

    pub fn name(&self) -> &'static str {
        match self.name {
            ServiceKeyName::Static(s) => s,
            ServiceKeyName::TypeName(f) => f(),
        }
    }

    pub fn type_id(&self) -> Option<TypeId> {
        self.type_id_fn.map(|f| f())
    }

    pub fn expected_type_name(&self) -> Option<&'static str> {
        self.type_name_fn.map(|f| f())
    }
}

impl PartialEq for ServiceKey {
    fn eq(&self, other: &Self) -> bool {
        self.name() == other.name() && self.type_id() == other.type_id()
    }
}

impl Eq for ServiceKey {}

impl Hash for ServiceKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.name().hash(state);
        self.type_id().hash(state);
    }
}

impl fmt::Debug for ServiceKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServiceKey")
            .field("name", &self.name())
            .field("typed", &self.type_id_fn.is_some())
            .finish()
    }
}

impl fmt::Display for ServiceKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// 模块只读元信息描述，便于过程宏展开与诊断输出。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModuleDescriptor {
    pub name: &'static str,
    pub provides: &'static [ServiceKey],
    pub requires: &'static [ServiceKey],
}

/// 异步模块生命周期与显式依赖声明 trait（严格 dyn-safe）。
pub trait KastronModule: Send + Sync + 'static {
    /// 模块全局唯一名称（必须非空）。
    fn name(&self) -> &'static str;

    /// 本模块在初始化期间向服务容器提供的服务键列表。
    fn provides(&self) -> &'static [ServiceKey] {
        &[]
    }

    /// 本模块初始化前必须已由其他模块或宿主提供的服务键列表。
    fn requires(&self) -> &'static [ServiceKey] {
        &[]
    }

    /// 同步声明式装配本模块的路由（在构建期静态预检阶段执行，绝不执行异步 I/O）。
    fn register_routes(&self, builder: KastronAppBuilder<()>) -> KastronAppBuilder<()> {
        builder
    }

    /// 按显式依赖拓扑序执行的异步初始化钩子。
    fn on_init<'a>(&'a self, ctx: &'a ModuleContext) -> ModuleFuture<'a> {
        let _ = ctx;
        Box::pin(async { Ok(()) })
    }

    /// 按逆拓扑序执行的异步停机/回滚清理钩子。
    fn on_shutdown<'a>(&'a self, ctx: &'a ModuleContext) -> ModuleFuture<'a> {
        let _ = ctx;
        Box::pin(async { Ok(()) })
    }

    /// 返回模块只读元数据描述。
    fn descriptor(&self) -> ModuleDescriptor {
        ModuleDescriptor {
            name: self.name(),
            provides: self.provides(),
            requires: self.requires(),
        }
    }
}

impl fmt::Debug for dyn KastronModule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KastronModule")
            .field("name", &self.name())
            .finish()
    }
}

/// 单个模块执行 `on_shutdown` 时的失败记录。
#[derive(Clone, Debug)]
pub struct ModuleShutdownError {
    pub module: String,
    pub source: KastronError,
}

impl fmt::Display for ModuleShutdownError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "module '{}' shutdown failed: {}",
            self.module, self.source
        )
    }
}

/// 模块拓扑校验、服务容器或初始化生命周期错误（无 `panic!`）。
#[derive(Clone, Debug)]
pub enum ModuleError {
    EmptyModuleName,
    DuplicateModuleName {
        name: String,
    },
    DuplicateServiceProvider {
        service: String,
        first_module: String,
        second_module: String,
    },
    MissingDependency {
        module: String,
        service: String,
    },
    CyclicDependency {
        cycle: Vec<String>,
    },
    ServiceAlreadyRegistered {
        service: String,
    },
    ServiceNotFound {
        service: String,
    },
    ServiceTypeMismatch {
        service: String,
        expected_type: &'static str,
        actual_type: &'static str,
    },
    UnauthorizedServiceRegistration {
        module: String,
        service: String,
    },
    MissingProvidedService {
        module: String,
        service: String,
    },
    ContainerFrozen {
        service: String,
    },
    SupervisorClosed,
    TaskFactoryPanicked {
        task: String,
    },
    MetadataPanicked {
        index: usize,
        hook: &'static str,
    },
    InitFailed {
        module: String,
        source: KastronError,
        rollback_errors: Vec<ModuleShutdownError>,
    },
}

impl fmt::Display for ModuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyModuleName => f.write_str("module name must not be empty"),
            Self::DuplicateModuleName { name } => {
                write!(f, "duplicate module name '{name}'")
            }
            Self::DuplicateServiceProvider {
                service,
                first_module,
                second_module,
            } => write!(
                f,
                "service '{service}' is provided by multiple modules: '{first_module}' and '{second_module}'"
            ),
            Self::MissingDependency { module, service } => {
                write!(f, "module '{module}' requires missing service '{service}'")
            }
            Self::CyclicDependency { cycle } => {
                write!(
                    f,
                    "cyclic module dependency detected: {}",
                    cycle.join(" -> ")
                )
            }
            Self::ServiceAlreadyRegistered { service } => {
                write!(f, "service '{service}' is already registered in container")
            }
            Self::ServiceNotFound { service } => {
                write!(f, "required service '{service}' not found in container")
            }
            Self::ServiceTypeMismatch {
                service,
                expected_type,
                actual_type,
            } => write!(
                f,
                "service '{service}' type mismatch (expected '{expected_type}', got '{actual_type}')"
            ),
            Self::UnauthorizedServiceRegistration { module, service } => write!(
                f,
                "module '{module}' attempted to register undeclared service '{service}'"
            ),
            Self::MissingProvidedService { module, service } => write!(
                f,
                "module '{module}' succeeded on_init without registering declared service '{service}'"
            ),
            Self::ContainerFrozen { service } => write!(
                f,
                "service container is frozen after initialization and cannot register '{service}'"
            ),
            Self::SupervisorClosed => {
                f.write_str("task supervisor is already closed and cannot accept new tasks")
            }
            Self::TaskFactoryPanicked { task } => {
                write!(f, "task factory for '{task}' panicked (sanitized)")
            }
            Self::MetadataPanicked { index, hook } => {
                write!(
                    f,
                    "module at index {index} panicked during metadata hook '{hook}' (sanitized)"
                )
            }
            Self::InitFailed {
                module,
                source,
                rollback_errors,
            } => {
                write!(f, "module '{module}' initialization failed: {source}")?;
                if !rollback_errors.is_empty() {
                    write!(
                        f,
                        " (rollback encountered {} error(s))",
                        rollback_errors.len()
                    )?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for ModuleError {}
