use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::{
    InitializedModules, KastronError, KastronModule, ModuleContext, ModuleError, ModuleFuture,
    ServiceContainer, ServiceKey, TaskSupervisor, resolve_module_order,
};

struct DbHandle(String);
struct CacheHandle(String);
struct ApiHandle(String);

const DB_KEY: ServiceKey = ServiceKey::of::<DbHandle>();
const CACHE_KEY: ServiceKey = ServiceKey::typed::<CacheHandle>("cache");
const API_KEY: ServiceKey = ServiceKey::named("api_facade");

struct RecordingModule {
    name: &'static str,
    provides: &'static [ServiceKey],
    requires: &'static [ServiceKey],
    events: Arc<Mutex<Vec<String>>>,
    fail_init: bool,
    spawn_bg_task: bool,
    bg_cancelled: Option<Arc<AtomicBool>>,
    register_db: bool,
    register_cache: bool,
    register_api: bool,
}

impl RecordingModule {
    fn new(
        name: &'static str,
        provides: &'static [ServiceKey],
        requires: &'static [ServiceKey],
        events: Arc<Mutex<Vec<String>>>,
    ) -> Self {
        Self {
            name,
            provides,
            requires,
            events,
            fail_init: false,
            spawn_bg_task: false,
            bg_cancelled: None,
            register_db: false,
            register_cache: false,
            register_api: false,
        }
    }
}

impl KastronModule for RecordingModule {
    fn name(&self) -> &'static str {
        self.name
    }

    fn provides(&self) -> &'static [ServiceKey] {
        self.provides
    }

    fn requires(&self) -> &'static [ServiceKey] {
        self.requires
    }

    fn on_init<'a>(&'a self, ctx: &'a ModuleContext) -> ModuleFuture<'a> {
        Box::pin(async move {
            self.events
                .lock()
                .unwrap()
                .push(format!("init:{}", self.name));

            if self.fail_init {
                return Err(KastronError::internal(format!("{} init boom", self.name)));
            }

            if self.register_db {
                ctx.services()
                    .register(DB_KEY, Arc::new(DbHandle("pg://primary".to_owned())))
                    .map_err(|e| KastronError::internal(e.to_string()))?;
            }
            if self.register_cache {
                let db = ctx
                    .services()
                    .require::<DbHandle>(DB_KEY)
                    .map_err(|e| KastronError::internal(e.to_string()))?;
                ctx.services()
                    .register(
                        CACHE_KEY,
                        Arc::new(CacheHandle(format!("cache-backed-by-{}", db.0))),
                    )
                    .map_err(|e| KastronError::internal(e.to_string()))?;
            }
            if self.register_api {
                let cache = ctx
                    .services()
                    .require::<CacheHandle>(CACHE_KEY)
                    .map_err(|e| KastronError::internal(e.to_string()))?;
                ctx.services()
                    .register(
                        API_KEY,
                        Arc::new(ApiHandle(format!("api-over-{}", cache.0))),
                    )
                    .map_err(|e| KastronError::internal(e.to_string()))?;
            }

            if self.spawn_bg_task {
                let flag = self.bg_cancelled.clone();
                ctx.spawn_cancellable_task(
                    format!("{}-worker", self.name),
                    move |mut sig| async move {
                        sig.cancelled().await;
                        if let Some(f) = flag {
                            f.store(true, Ordering::Release);
                        }
                    },
                )
                .map_err(|e| KastronError::internal(e.to_string()))?;
            }

            Ok(())
        })
    }

    fn on_shutdown<'a>(&'a self, _ctx: &'a ModuleContext) -> ModuleFuture<'a> {
        Box::pin(async move {
            self.events
                .lock()
                .unwrap()
                .push(format!("shutdown:{}", self.name));
            Ok(())
        })
    }
}

#[tokio::test]
async fn topological_sort_initializes_in_order_and_shuts_down_in_reverse() {
    let events = Arc::new(Mutex::new(Vec::new()));
    let mut mod_db = RecordingModule::new("db", &[DB_KEY], &[], Arc::clone(&events));
    mod_db.register_db = true;
    let mut mod_cache = RecordingModule::new("cache", &[CACHE_KEY], &[DB_KEY], Arc::clone(&events));
    mod_cache.register_cache = true;
    let mut mod_api = RecordingModule::new("api", &[API_KEY], &[CACHE_KEY], Arc::clone(&events));
    mod_api.register_api = true;

    // 故意乱序注册（api -> cache -> db），验证拓扑排序输出严格为 db -> cache -> api。
    let ordered = resolve_module_order(
        vec![Arc::new(mod_api), Arc::new(mod_cache), Arc::new(mod_db)],
        &[],
    )
    .expect("acyclic graph must resolve");
    let names: Vec<&str> = ordered.iter().map(|m| m.name()).collect();
    assert_eq!(names, vec!["db", "cache", "api"]);

    let initialized =
        InitializedModules::initialize(1, ordered, ServiceContainer::new(), Duration::from_secs(1))
            .await
            .expect("module init should succeed");

    let cache = initialized
        .context()
        .services()
        .require::<CacheHandle>(CACHE_KEY)
        .expect("cache service must be registered");
    assert_eq!(cache.0, "cache-backed-by-pg://primary");

    let report = initialized.shutdown(Duration::from_secs(1)).await;
    assert_eq!(report.shutdown_order, vec!["api", "cache", "db"]);
    assert!(report.module_errors.is_empty());

    assert_eq!(
        *events.lock().unwrap(),
        vec![
            "init:db",
            "init:cache",
            "init:api",
            "shutdown:api",
            "shutdown:cache",
            "shutdown:db",
        ]
    );
}

#[test]
fn detects_cycle_missing_dependency_and_duplicate_provider() {
    let events = Arc::new(Mutex::new(Vec::new()));

    // 1. 环路检测：a -> b -> c -> a
    let mod_a = RecordingModule::new("a", &[DB_KEY], &[API_KEY], Arc::clone(&events));
    let mod_b = RecordingModule::new("b", &[CACHE_KEY], &[DB_KEY], Arc::clone(&events));
    let mod_c = RecordingModule::new("c", &[API_KEY], &[CACHE_KEY], Arc::clone(&events));
    let err = resolve_module_order(vec![Arc::new(mod_a), Arc::new(mod_b), Arc::new(mod_c)], &[])
        .expect_err("cyclic graph must fail");
    match err {
        ModuleError::CyclicDependency { cycle } => {
            assert!(
                cycle.len() >= 4,
                "expected explicit cycle path, got {cycle:?}"
            );
            assert_eq!(cycle.first(), cycle.last());
        }
        other => panic!("expected CyclicDependency, got {other:?}"),
    }

    // 2. 自依赖检测
    let self_dep = RecordingModule::new("self", &[DB_KEY], &[DB_KEY], Arc::clone(&events));
    let err =
        resolve_module_order(vec![Arc::new(self_dep)], &[]).expect_err("self-dependency must fail");
    assert!(matches!(err, ModuleError::CyclicDependency { .. }));

    // 3. 缺失依赖检测
    let orphan = RecordingModule::new("orphan", &[], &[DB_KEY], Arc::clone(&events));
    let err = resolve_module_order(vec![Arc::new(orphan)], &[])
        .expect_err("missing dependency must fail");
    assert!(matches!(
        err,
        ModuleError::MissingDependency { ref module, .. } if module == "orphan"
    ));

    // 4. 重复提供者检测
    let dup1 = RecordingModule::new("db1", &[DB_KEY], &[], Arc::clone(&events));
    let dup2 = RecordingModule::new("db2", &[DB_KEY], &[], Arc::clone(&events));
    let err = resolve_module_order(vec![Arc::new(dup1), Arc::new(dup2)], &[])
        .expect_err("duplicate service provider must fail");
    assert!(matches!(
        err,
        ModuleError::DuplicateServiceProvider {
            ref first_module,
            ref second_module,
            ..
        } if first_module == "db1" && second_module == "db2"
    ));

    // 5. 空模块名与重复模块名
    let empty = RecordingModule::new("   ", &[], &[], Arc::clone(&events));
    assert!(matches!(
        resolve_module_order(vec![Arc::new(empty)], &[]),
        Err(ModuleError::EmptyModuleName)
    ));
    let same1 = RecordingModule::new("same", &[], &[], Arc::clone(&events));
    let same2 = RecordingModule::new("same", &[], &[], Arc::clone(&events));
    assert!(matches!(
        resolve_module_order(vec![Arc::new(same1), Arc::new(same2)], &[]),
        Err(ModuleError::DuplicateModuleName { ref name }) if name == "same"
    ));
}

#[test]
fn service_container_enforces_typed_keys_and_no_duplicates() {
    let container = ServiceContainer::new();
    let err = container
        .register(DB_KEY, Arc::new(CacheHandle("wrong".to_owned())))
        .expect_err("wrong type for typed key must fail");
    assert!(matches!(err, ModuleError::ServiceTypeMismatch { .. }));

    container
        .register(DB_KEY, Arc::new(DbHandle("ok".to_owned())))
        .expect("valid typed registration must succeed");
    assert!(matches!(
        container.register(DB_KEY, Arc::new(DbHandle("dup".to_owned()))),
        Err(ModuleError::ServiceAlreadyRegistered { .. })
    ));

    container
        .register(API_KEY, Arc::new(ApiHandle("v1".to_owned())))
        .expect("named service registration must succeed");
    assert!(matches!(
        container.require::<DbHandle>(API_KEY),
        Err(ModuleError::ServiceTypeMismatch { .. })
    ));
    assert_eq!(container.require::<ApiHandle>(API_KEY).unwrap().0, "v1");
}

#[tokio::test]
async fn failed_init_at_kth_module_rolls_back_prior_modules_in_reverse_and_cancels_tasks() {
    let events = Arc::new(Mutex::new(Vec::new()));
    let bg_cancelled = Arc::new(AtomicBool::new(false));

    let mut m0 = RecordingModule::new("m0", &[DB_KEY], &[], Arc::clone(&events));
    m0.register_db = true;
    m0.spawn_bg_task = true;
    m0.bg_cancelled = Some(Arc::clone(&bg_cancelled));

    let mut m1 = RecordingModule::new("m1", &[CACHE_KEY], &[DB_KEY], Arc::clone(&events));
    m1.register_cache = true;

    let mut m2 = RecordingModule::new("m2", &[API_KEY], &[CACHE_KEY], Arc::clone(&events));
    m2.fail_init = true;

    let m3 = RecordingModule::new("m3", &[], &[API_KEY], Arc::clone(&events));

    let ordered = resolve_module_order(
        vec![Arc::new(m3), Arc::new(m2), Arc::new(m1), Arc::new(m0)],
        &[],
    )
    .expect("order valid");

    let err =
        InitializedModules::initialize(2, ordered, ServiceContainer::new(), Duration::from_secs(1))
            .await
            .expect_err("m2 init must fail");

    assert!(matches!(
        err,
        ModuleError::InitFailed {
            ref module,
            ref rollback_errors,
            ..
        } if module == "m2" && rollback_errors.is_empty()
    ));

    assert!(
        bg_cancelled.load(Ordering::Acquire),
        "background task spawned by m0 must be cancelled during rollback"
    );
    assert_eq!(
        *events.lock().unwrap(),
        vec![
            "init:m0",
            "init:m1",
            "init:m2",
            "shutdown:m1",
            "shutdown:m0",
        ]
    );
}

#[tokio::test]
async fn task_supervisor_cancels_cleanly_and_aborts_stubborn_tasks_after_timeout() {
    let supervisor = TaskSupervisor::new();
    let cooperative_done = Arc::new(AtomicBool::new(false));
    let stubborn_dropped = Arc::new(AtomicBool::new(false));

    struct DropFlag(Arc<AtomicBool>);
    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }

    let coop_flag = Arc::clone(&cooperative_done);
    supervisor
        .spawn_with_signal("coop-worker", move |mut sig| async move {
            sig.cancelled().await;
            coop_flag.store(true, Ordering::Release);
        })
        .expect("spawn cooperative worker");

    let drop_flag = Arc::clone(&stubborn_dropped);
    supervisor
        .spawn("stubborn-worker", async move {
            let _guard = DropFlag(drop_flag);
            std::future::pending::<()>().await;
        })
        .expect("spawn stubborn worker");

    tokio::task::yield_now().await;
    assert_eq!(supervisor.active_task_count(), 2);

    let report = supervisor.shutdown(Duration::from_millis(60)).await;
    assert_eq!(report.completed_cleanly, 1);
    assert_eq!(report.forced_aborted, 1);
    assert_eq!(report.aborted_tasks, vec!["stubborn-worker"]);
    assert!(cooperative_done.load(Ordering::Acquire));
    assert!(stubborn_dropped.load(Ordering::Acquire));
    assert_eq!(supervisor.active_task_count(), 0);

    // 停机后严禁再接受新任务，避免产生孤儿任务。
    let err = supervisor
        .spawn("after-shutdown", async {})
        .expect_err("closed supervisor must reject spawn");
    assert!(matches!(err, ModuleError::SupervisorClosed));
}

#[tokio::test]
async fn task_supervisor_prunes_finished_handles_across_long_lifetime() {
    let supervisor = TaskSupervisor::new();
    for i in 0..32 {
        supervisor
            .spawn(format!("short-{i}"), async {})
            .expect("spawn short task");
        tokio::task::yield_now().await;
    }
    tokio::time::sleep(Duration::from_millis(15)).await;
    // 下一次 spawn 会清理先前已完结的旧句柄，仅剩少量未结束项。
    supervisor.spawn("probe", async {}).expect("spawn probe");
    let report = supervisor.shutdown(Duration::from_millis(200)).await;
    assert!(
        report.completed_cleanly <= 2,
        "finished handles should have been pruned before shutdown, got {}",
        report.completed_cleanly
    );
}

#[tokio::test]
async fn hanging_and_panicking_module_shutdown_are_bounded_and_sanitized() {
    struct HangingShutdownModule;
    impl KastronModule for HangingShutdownModule {
        fn name(&self) -> &'static str {
            "hanging"
        }

        fn on_shutdown<'a>(&'a self, _ctx: &'a ModuleContext) -> ModuleFuture<'a> {
            Box::pin(async {
                std::future::pending::<()>().await;
                Ok(())
            })
        }
    }

    struct PanickingShutdownModule;
    impl KastronModule for PanickingShutdownModule {
        fn name(&self) -> &'static str {
            "panicker"
        }

        fn on_shutdown<'a>(&'a self, _ctx: &'a ModuleContext) -> ModuleFuture<'a> {
            Box::pin(async {
                panic!("sensitive shutdown detail");
            })
        }
    }

    let ordered: Vec<Arc<dyn KastronModule>> = vec![
        Arc::new(HangingShutdownModule),
        Arc::new(PanickingShutdownModule),
    ];
    let initialized = InitializedModules::initialize(
        1,
        ordered,
        ServiceContainer::new(),
        Duration::from_millis(100),
    )
    .await
    .expect("init succeeds");

    let start = tokio::time::Instant::now();
    let report = initialized.shutdown(Duration::from_millis(70)).await;
    assert!(
        start.elapsed() < Duration::from_millis(400),
        "hanging module on_shutdown must be bounded by timeout"
    );
    assert_eq!(report.shutdown_order, vec!["panicker", "hanging"]);
    assert_eq!(report.module_errors.len(), 2);
    assert_eq!(report.module_errors[0].module, "panicker");
    assert_eq!(report.module_errors[1].module, "hanging");
}
