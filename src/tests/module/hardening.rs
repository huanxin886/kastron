use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::Notify;

use crate::{
    InitializedModules, KastronError, KastronModule, ModuleContext, ModuleError, ModuleFuture,
    ServiceContainer, ServiceKey, TaskSupervisor, resolve_module_order,
};

#[derive(Debug)]
#[allow(dead_code)]
struct SvcA(u32);
#[derive(Debug)]
#[allow(dead_code)]
struct SvcB(u32);

const KEY_A: ServiceKey = ServiceKey::of::<SvcA>();
const KEY_B: ServiceKey = ServiceKey::typed::<SvcB>("svc_b");

#[tokio::test]
async fn h5_spawn_with_signal_factory_reentering_supervisor_never_deadlocks() {
    let supervisor = TaskSupervisor::new();
    let sup_clone = supervisor.clone();
    let inner_ran = Arc::new(AtomicBool::new(false));
    let inner_flag = Arc::clone(&inner_ran);

    // 工厂内同步重入 `spawn`、`active_task_count` 与 `Debug`，若持锁执行工厂必然立即死锁。
    supervisor
        .spawn_with_signal("outer-factory", move |_sig| {
            let _dbg = format!("{sup_clone:?}");
            let _cnt = sup_clone.active_task_count();
            sup_clone
                .spawn("nested-from-factory", async move {
                    inner_flag.store(true, Ordering::Release);
                })
                .expect("nested spawn inside factory must succeed");
            async {}
        })
        .expect("outer spawn_with_signal must not deadlock");

    let report = supervisor.shutdown(Duration::from_millis(200)).await;
    assert_eq!(report.completed_cleanly, 2);
    assert!(inner_ran.load(Ordering::Acquire));
}

#[tokio::test]
async fn h3_h4_supervisor_cancel_safe_batch_abort_and_stuck_blocking_task_reporting() {
    let supervisor = TaskSupervisor::new();
    let release_blocker = Arc::new(std::sync::Condvar::new());
    let blocker_mu = Arc::new(std::sync::Mutex::new(false));

    let cv_clone = Arc::clone(&release_blocker);
    let mu_clone = Arc::clone(&blocker_mu);
    supervisor
        .spawn_blocking_with_signal("stuck-blocking", move |_sig| {
            let mut done = mu_clone.lock().unwrap();
            while !*done {
                let (guard, _) = cv_clone.wait_timeout(done, Duration::from_secs(2)).unwrap();
                done = guard;
            }
        })
        .expect("spawn blocking task");

    let async_dropped = Arc::new(AtomicBool::new(false));
    struct DropMark(Arc<AtomicBool>);
    impl Drop for DropMark {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }
    let mark = Arc::clone(&async_dropped);
    supervisor
        .spawn("stubborn-async", async move {
            let _g = DropMark(mark);
            std::future::pending::<()>().await;
        })
        .expect("spawn async task");

    let coop_exited = Arc::new(AtomicBool::new(false));
    let coop_flag = Arc::clone(&coop_exited);
    supervisor
        .spawn_blocking_with_signal("coop-blocking", move |sig| {
            while !sig.is_cancelled() {
                std::thread::sleep(Duration::from_millis(5));
            }
            coop_flag.store(true, Ordering::Release);
        })
        .expect("spawn cooperative blocking task");

    tokio::time::sleep(Duration::from_millis(20)).await;

    // 1. H3：首个调用方取消 shutdown future，后台停机事务仍完整执行，第二次调用拿到同一真实终态报告。
    let mut first_fut = Box::pin(supervisor.shutdown(Duration::from_millis(50)));
    let _ = tokio::time::timeout(Duration::from_millis(5), &mut first_fut).await;
    drop(first_fut);

    let start = tokio::time::Instant::now();
    let report = supervisor.shutdown(Duration::from_millis(50)).await;
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "stuck blocking task must not hang supervisor shutdown"
    );
    assert!(
        async_dropped.load(Ordering::Acquire),
        "batch abort must cancel async tasks even when an earlier blocking task is stuck"
    );
    assert!(coop_exited.load(Ordering::Acquire));
    assert_eq!(report.forced_aborted, 1);
    assert_eq!(report.aborted_tasks, vec!["stubborn-async"]);
    assert_eq!(report.stuck_tasks, vec!["stuck-blocking"]);

    // 释放阻塞线程避免测试进程退出残留。
    *blocker_mu.lock().unwrap() = true;
    release_blocker.notify_all();
}

#[tokio::test]
async fn supervisor_send_replace_and_pruned_panic_accounting_never_lose_signals_or_panics() {
    // 1. 零接收者时调用 cancel()，迟订阅者必须立即感知已取消（验证 send_replace(true)）。
    let sup = TaskSupervisor::new();
    sup.cancel();
    let mut late_sig = sup.signal();
    assert!(late_sig.is_cancelled());
    tokio::time::timeout(Duration::from_millis(50), late_sig.cancelled())
        .await
        .expect("late subscriber must observe cancelled immediately");

    // 2. 运行期 panic 的任务即便在后续 spawn 时被剪枝，其 panic 计数与名称绝不丢失。
    let sup2 = TaskSupervisor::new();
    sup2.spawn("boom-task", async {
        panic!("secret-task-panic-payload");
    })
    .expect("spawn panicking task");
    tokio::time::sleep(Duration::from_millis(30)).await;
    // 触发内部剪枝（prune_finished_locked）。
    sup2.spawn("healthy-task", async {}).expect("spawn healthy");
    tokio::time::sleep(Duration::from_millis(20)).await;

    let report = sup2.shutdown(Duration::from_millis(100)).await;
    assert_eq!(
        report.panicked, 1,
        "pruned panicking task must remain counted in TaskShutdownReport::panicked"
    );
    assert!(report.panicked_tasks.contains(&"boom-task".to_owned()));
}

#[tokio::test]
async fn module_per_module_provides_delivery_unauthorized_write_and_container_freeze() {
    // 1. 越权注册非自身 `provides` 中的服务键被立即拒绝。
    struct SneakyModule;
    impl KastronModule for SneakyModule {
        fn name(&self) -> &'static str {
            "sneaky"
        }
        fn provides(&self) -> &'static [ServiceKey] {
            &[KEY_A]
        }
        fn on_init<'a>(&'a self, ctx: &'a ModuleContext) -> ModuleFuture<'a> {
            Box::pin(async move {
                ctx.services()
                    .register(KEY_B, Arc::new(SvcB(1)))
                    .map_err(|e| KastronError::internal(e.to_string()))?;
                Ok(())
            })
        }
    }

    let err = InitializedModules::initialize(
        1,
        vec![Arc::new(SneakyModule)],
        ServiceContainer::new(),
        Duration::from_millis(200),
    )
    .await
    .expect_err("registering undeclared service must fail");
    assert!(matches!(err, ModuleError::InitFailed { .. }));

    // 2. 宣告了 `provides` 但 `on_init` 返回 Ok 未实际注册必须报错 `MissingProvidedService` 并回滚。
    let rolled_back = Arc::new(AtomicBool::new(false));
    struct MissingDeliveryModule(Arc<AtomicBool>);
    impl KastronModule for MissingDeliveryModule {
        fn name(&self) -> &'static str {
            "missing_delivery"
        }
        fn provides(&self) -> &'static [ServiceKey] {
            &[KEY_A]
        }
        fn on_shutdown<'a>(&'a self, _ctx: &'a ModuleContext) -> ModuleFuture<'a> {
            let flag = Arc::clone(&self.0);
            Box::pin(async move {
                flag.store(true, Ordering::Release);
                Ok(())
            })
        }
    }
    let err = InitializedModules::initialize(
        1,
        vec![Arc::new(MissingDeliveryModule(Arc::clone(&rolled_back)))],
        ServiceContainer::new(),
        Duration::from_millis(200),
    )
    .await
    .expect_err("missing declared provided service must fail");
    assert!(matches!(
        err,
        ModuleError::MissingProvidedService { ref module, .. } if module == "missing_delivery"
    ));
    assert!(rolled_back.load(Ordering::Acquire));

    // 3. 全部初始化成功后容器冻结，禁止发布后再写入。
    struct ValidProvider;
    impl KastronModule for ValidProvider {
        fn name(&self) -> &'static str {
            "valid"
        }
        fn provides(&self) -> &'static [ServiceKey] {
            &[KEY_A]
        }
        fn on_init<'a>(&'a self, ctx: &'a ModuleContext) -> ModuleFuture<'a> {
            Box::pin(async move {
                ctx.services()
                    .register(KEY_A, Arc::new(SvcA(42)))
                    .map_err(|e| KastronError::internal(e.to_string()))
            })
        }
    }
    let initialized = InitializedModules::initialize(
        1,
        vec![Arc::new(ValidProvider)],
        ServiceContainer::new(),
        Duration::from_millis(200),
    )
    .await
    .expect("valid init");
    assert!(initialized.context().services().is_frozen());
    let freeze_err = initialized
        .context()
        .services()
        .register(KEY_B, Arc::new(SvcB(9)))
        .expect_err("frozen container must reject post-init registration");
    assert!(matches!(freeze_err, ModuleError::ContainerFrozen { .. }));
}

#[tokio::test]
async fn module_shutdown_stops_consumer_tasks_before_provider_shutdown_and_cleans_kth_failed_tasks()
{
    let trace = Arc::new(Mutex::new(Vec::<String>::new()));

    // 验证：正常停机按逆拓扑先停消费方后台任务，再调用提供方 `on_shutdown`。
    struct ProviderMod(Arc<Mutex<Vec<String>>>);
    impl KastronModule for ProviderMod {
        fn name(&self) -> &'static str {
            "provider"
        }
        fn provides(&self) -> &'static [ServiceKey] {
            &[KEY_A]
        }
        fn on_init<'a>(&'a self, ctx: &'a ModuleContext) -> ModuleFuture<'a> {
            Box::pin(async move {
                ctx.services()
                    .register(KEY_A, Arc::new(SvcA(1)))
                    .map_err(|e| KastronError::internal(e.to_string()))
            })
        }
        fn on_shutdown<'a>(&'a self, _ctx: &'a ModuleContext) -> ModuleFuture<'a> {
            let t = Arc::clone(&self.0);
            Box::pin(async move {
                t.lock().unwrap().push("provider_shutdown".to_owned());
                Ok(())
            })
        }
    }

    struct ConsumerMod(Arc<Mutex<Vec<String>>>, Arc<Notify>);
    impl KastronModule for ConsumerMod {
        fn name(&self) -> &'static str {
            "consumer"
        }
        fn requires(&self) -> &'static [ServiceKey] {
            &[KEY_A]
        }
        fn on_init<'a>(&'a self, ctx: &'a ModuleContext) -> ModuleFuture<'a> {
            let t = Arc::clone(&self.0);
            let started = Arc::clone(&self.1);
            Box::pin(async move {
                ctx.spawn_cancellable_task("consumer-bg", move |mut sig| async move {
                    started.notify_one();
                    sig.cancelled().await;
                    t.lock().unwrap().push("consumer_task_stopped".to_owned());
                })
                .map_err(|e| KastronError::internal(e.to_string()))
            })
        }
        fn on_shutdown<'a>(&'a self, _ctx: &'a ModuleContext) -> ModuleFuture<'a> {
            let t = Arc::clone(&self.0);
            Box::pin(async move {
                t.lock().unwrap().push("consumer_shutdown".to_owned());
                Ok(())
            })
        }
    }

    let started = Arc::new(Notify::new());
    let ordered = resolve_module_order(
        vec![
            Arc::new(ConsumerMod(Arc::clone(&trace), Arc::clone(&started))),
            Arc::new(ProviderMod(Arc::clone(&trace))),
        ],
        &[],
    )
    .expect("resolve");
    let initialized =
        InitializedModules::initialize(1, ordered, ServiceContainer::new(), Duration::from_secs(1))
            .await
            .expect("init");
    started.notified().await;

    let report = initialized.shutdown(Duration::from_secs(1)).await;
    assert_eq!(report.shutdown_order, vec!["consumer", "provider"]);
    assert_eq!(
        *trace.lock().unwrap(),
        vec![
            "consumer_task_stopped",
            "consumer_shutdown",
            "provider_shutdown"
        ]
    );

    // 验证：第 k 个模块初始化中途 spawn 任务后报错，必须先取消其任务再逆序回滚 0..k。
    let fail_trace = Arc::new(Mutex::new(Vec::<String>::new()));
    struct FailingConsumerMod(Arc<Mutex<Vec<String>>>);
    impl KastronModule for FailingConsumerMod {
        fn name(&self) -> &'static str {
            "failing_consumer"
        }
        fn requires(&self) -> &'static [ServiceKey] {
            &[KEY_A]
        }
        fn on_init<'a>(&'a self, ctx: &'a ModuleContext) -> ModuleFuture<'a> {
            let t = Arc::clone(&self.0);
            Box::pin(async move {
                let started = Arc::new(Notify::new());
                let s2 = Arc::clone(&started);
                ctx.spawn_cancellable_task("kth-bg", move |mut sig| async move {
                    s2.notify_one();
                    sig.cancelled().await;
                    t.lock().unwrap().push("kth_task_stopped".to_owned());
                })
                .map_err(|e| KastronError::internal(e.to_string()))?;
                started.notified().await;
                Err(KastronError::internal("kth init failed"))
            })
        }
    }
    let ordered2 = resolve_module_order(
        vec![
            Arc::new(FailingConsumerMod(Arc::clone(&fail_trace))),
            Arc::new(ProviderMod(Arc::clone(&fail_trace))),
        ],
        &[],
    )
    .expect("resolve 2");
    let err = InitializedModules::initialize(
        2,
        ordered2,
        ServiceContainer::new(),
        Duration::from_secs(1),
    )
    .await
    .expect_err("kth init must fail");
    assert!(matches!(err, ModuleError::InitFailed { .. }));
    assert_eq!(
        *fail_trace.lock().unwrap(),
        vec!["kth_task_stopped", "provider_shutdown"]
    );
}

#[test]
fn low_iterative_cycle_detection_handles_deep_graph_and_type_mismatch_reports_both_types() {
    // 1. 5000 节点深环路测试显式迭代 DFS 栈绝不栈溢出。
    struct ChainMod {
        name: &'static str,
        prov: &'static [ServiceKey],
        req: &'static [ServiceKey],
    }
    impl KastronModule for ChainMod {
        fn name(&self) -> &'static str {
            self.name
        }
        fn provides(&self) -> &'static [ServiceKey] {
            self.prov
        }
        fn requires(&self) -> &'static [ServiceKey] {
            self.req
        }
    }

    let n = 4096usize;
    let names: Vec<&'static str> = (0..n)
        .map(|i| Box::leak(format!("m_{i}").into_boxed_str()) as &'static str)
        .collect();
    let keys: Vec<&'static [ServiceKey]> = names
        .iter()
        .map(|&name| {
            Box::leak(vec![ServiceKey::named(name)].into_boxed_slice()) as &'static [ServiceKey]
        })
        .collect();

    let mut mods: Vec<Arc<dyn KastronModule>> = Vec::with_capacity(n);
    for i in 0..n {
        let req_idx = (i + 1) % n;
        mods.push(Arc::new(ChainMod {
            name: names[i],
            prov: keys[i],
            req: keys[req_idx],
        }));
    }
    let err = resolve_module_order(mods, &[]).expect_err("deep cycle must be detected");
    match err {
        ModuleError::CyclicDependency { cycle } => {
            assert_eq!(cycle.len(), n + 1);
            assert_eq!(cycle.first(), cycle.last());
        }
        other => panic!("expected CyclicDependency, got {other:?}"),
    }

    // 2. ServiceTypeMismatch 精确区分声明的 `expected_type` 与实际 `actual_type`。
    let container = ServiceContainer::new();
    let reg_err = container
        .register(KEY_A, Arc::new(SvcB(1)))
        .expect_err("register wrong type");
    match reg_err {
        ModuleError::ServiceTypeMismatch {
            expected_type,
            actual_type,
            ..
        } => {
            assert!(expected_type.contains("SvcA"), "got {expected_type}");
            assert!(actual_type.contains("SvcB"), "got {actual_type}");
            assert_ne!(expected_type, actual_type);
        }
        other => panic!("expected ServiceTypeMismatch, got {other:?}"),
    }

    let named = ServiceKey::named("dyn_svc");
    container.register(named, Arc::new(SvcA(7))).unwrap();
    let req_err = container
        .require::<SvcB>(named)
        .expect_err("require wrong type");
    match req_err {
        ModuleError::ServiceTypeMismatch {
            expected_type,
            actual_type,
            ..
        } => {
            assert!(expected_type.contains("SvcB"), "got {expected_type}");
            assert!(actual_type.contains("SvcA"), "got {actual_type}");
            assert_ne!(expected_type, actual_type);
        }
        other => panic!("expected ServiceTypeMismatch, got {other:?}"),
    }
}
