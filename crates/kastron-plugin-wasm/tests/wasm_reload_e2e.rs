//! Kastron M6 `WasmPluginModule` 独占模式与共享运行时模式热发布全链路 E2E 测试（W6）。

#![forbid(unsafe_code)]
#![cfg(feature = "reload")]

mod common;

use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use bytes::Bytes;
use kastron::{
    AccessPolicy, DrainOutcome, InMemoryAuditSink, KastronApp, KastronModule, ModuleContext,
    ReloadConfig, RouteSpec, ServiceContainer, SnapshotCandidate, SnapshotPublisher,
    TaskSupervisor,
};
use kastron_plugin_wasm::{
    HostIoProvider, InMemoryKvHostProvider, PluginCapabilities, WasmPluginModule,
    WasmPluginRegistration, WasmRouteConfig, WasmRuntime, WasmRuntimeConfig,
};

use common::{
    ChannelGatedKvProvider, GateReleaseGuard, RunningReloadableTcpServer, host_kv_get_component,
    send_http, static_status_component, wait_until,
};

/// W6a：独占模式 `WasmPluginModule::new` v1→v2 热切、在途慢请求排空、旧代停机与跨代复用拒绝。
#[tokio::test]
async fn w6a_exclusive_wasm_plugin_module_hot_reload_drain_and_reuse_rejection() {
    let (v1_provider, mut v1_rx) = ChannelGatedKvProvider::new();

    let module_v1 = Arc::new(
        WasmPluginModule::new(WasmRuntimeConfig::default())
            .with_module_name("wasm-plugin-v1")
            .with_plugin(WasmPluginRegistration::new(
                "version",
                static_status_component(200, "wasm-v1"),
            ))
            .with_plugin(
                WasmPluginRegistration::new("slow", host_kv_get_component("cfg:slow", 1))
                    .with_capabilities(PluginCapabilities {
                        allowed_kv_prefixes: vec!["cfg:".to_string()],
                        ..PluginCapabilities::deny_all()
                    })
                    .with_host_io(v1_provider),
            )
            .with_route(
                RouteSpec::get("wasm.version", "/wasm/version", AccessPolicy::public()),
                WasmRouteConfig::new("version"),
            )
            .with_route(
                RouteSpec::get("wasm.slow", "/wasm/slow", AccessPolicy::public()),
                WasmRouteConfig::new("slow"),
            ),
    );

    let module_v2 = Arc::new(
        WasmPluginModule::new(WasmRuntimeConfig::default())
            .with_module_name("wasm-plugin-v2")
            .with_plugin(WasmPluginRegistration::new(
                "version",
                static_status_component(200, "wasm-v2"),
            ))
            .with_route(
                RouteSpec::get("wasm.version", "/wasm/version", AccessPolicy::public()),
                WasmRouteConfig::new("version"),
            ),
    );

    let audit = Arc::new(InMemoryAuditSink::new());
    let reload_cfg = ReloadConfig::new()
        .with_drain_timeout(Duration::from_secs(3))
        .with_module_shutdown_timeout(Duration::from_secs(3));

    let publisher = Arc::new(
        SnapshotPublisher::bootstrap(
            SnapshotCandidate::new(KastronApp::builder())
                .with_module_arc(Arc::clone(&module_v1) as Arc<dyn KastronModule>)
                .with_reason("bootstrap wasm v1"),
            audit,
            reload_cfg,
        )
        .await
        .expect("bootstrap v1"),
    );

    let v1_runtime = module_v1.runtime().expect("v1 runtime active");
    let server = RunningReloadableTcpServer::spawn(&publisher).await;
    let addr = server.addr;

    let r1 = send_http(addr, "GET", "/wasm/version", &[], b"").await;
    assert_eq!(r1.status, 200);
    assert_eq!(r1.body.as_slice(), b"wasm-v1");

    let inflight_v1 =
        tokio::spawn(async move { send_http(addr, "GET", "/wasm/slow", &[], b"").await });
    let v1_rel = tokio::time::timeout(Duration::from_secs(2), v1_rx.recv())
        .await
        .expect("v1 slow enter timeout")
        .expect("v1 release channel");

    let publish_handle = publisher
        .publish(
            SnapshotCandidate::new(KastronApp::builder())
                .with_module_arc(Arc::clone(&module_v2) as Arc<dyn KastronModule>)
                .with_reason("hot publish wasm v2"),
        )
        .await
        .expect("publish v2");
    let v2_runtime = module_v2.runtime().expect("v2 runtime active");

    let r2 = send_http(addr, "GET", "/wasm/version", &[], b"").await;
    assert_eq!(r2.status, 200);
    assert_eq!(r2.body.as_slice(), b"wasm-v2");

    v1_rel
        .send(Bytes::from_static(b"kv-unblocked"))
        .expect("release v1 slow");
    let slow_done = inflight_v1.await.expect("join inflight v1");
    assert_eq!(slow_done.status, 200);
    assert_eq!(slow_done.body.as_slice(), b"kv-unblocked");

    let drain_report = publish_handle.wait_drain().await;
    assert_eq!(drain_report.outcome, DrainOutcome::Clean);
    assert!(wait_until(Duration::from_secs(2), || v1_runtime.stats().is_shutdown).await);
    assert!(!v2_runtime.stats().is_shutdown);

    let reuse_err = publisher
        .publish(
            SnapshotCandidate::new(KastronApp::builder())
                .with_module_arc(Arc::clone(&module_v2) as Arc<dyn KastronModule>)
                .with_reason("forbidden reuse of v2 module"),
        )
        .await;
    assert!(reuse_err.is_err());
    assert_eq!(
        send_http(addr, "GET", "/wasm/version", &[], b"")
            .await
            .body
            .as_slice(),
        b"wasm-v2"
    );

    server.shutdown().await;
    let shutdown_report = publisher.shutdown().await;
    assert_eq!(shutdown_report.outcome, DrainOutcome::Clean);
    assert!(wait_until(Duration::from_secs(2), || v2_runtime.stats().is_shutdown).await);
}

/// W6b：共享运行时热发布全链路：
/// 1. 候选 `on_init` 使用相同逻辑名与相同 SHA 不改变在线旧代流量；
/// 2. 候选 `on_init` 失败与中途取消均精准回滚零泄漏且不删在线旧代；
/// 3. 同 SHA 不同能力/provider 两代切流后，旧代退役绝不误删新代且不关闭共享运行时；
/// 4. 模块直接 `Drop` 时精确清理自身 `RegistrationId`。
#[tokio::test]
async fn w6b_shared_runtime_generation_isolation_rollback_cancel_retire_and_drop() {
    let shared_runtime =
        Arc::new(WasmRuntime::new(WasmRuntimeConfig::default()).expect("shared runtime"));

    // 同一份 WASM Component 字节（相同 SHA-256），两代绑定不同 HostIoProvider 与权限配置。
    let same_component_bytes = host_kv_get_component("cfg:gen", 1);
    let kv_caps = PluginCapabilities {
        allowed_kv_prefixes: vec!["cfg:".to_string()],
        ..PluginCapabilities::deny_all()
    };

    let kv_v1: Arc<dyn HostIoProvider> = Arc::new(InMemoryKvHostProvider::from_pairs([(
        "cfg:gen",
        Bytes::from_static(b"shared-v1"),
    )]));
    let kv_v2: Arc<dyn HostIoProvider> = Arc::new(InMemoryKvHostProvider::from_pairs([(
        "cfg:gen",
        Bytes::from_static(b"shared-v2"),
    )]));

    let mod_v1 = Arc::new(
        WasmPluginModule::with_shared_runtime(Arc::clone(&shared_runtime))
            .with_module_name("shared-wasm-v1")
            .with_plugin(
                WasmPluginRegistration::new("app", same_component_bytes.clone())
                    .with_capabilities(kv_caps.clone())
                    .with_host_io(Arc::clone(&kv_v1)),
            )
            .with_route(
                RouteSpec::get("wasm.app", "/wasm/app", AccessPolicy::public()),
                WasmRouteConfig::new("app"),
            ),
    );

    let audit = Arc::new(InMemoryAuditSink::new());
    let reload_cfg = ReloadConfig::new()
        .with_drain_timeout(Duration::from_secs(3))
        .with_module_shutdown_timeout(Duration::from_secs(3));
    let publisher = Arc::new(
        SnapshotPublisher::bootstrap(
            SnapshotCandidate::new(KastronApp::builder())
                .with_module_arc(Arc::clone(&mod_v1) as Arc<dyn KastronModule>)
                .with_reason("bootstrap shared v1"),
            audit,
            reload_cfg,
        )
        .await
        .expect("bootstrap shared v1"),
    );
    let v1_reg_id = mod_v1.registration_id("app").expect("v1 reg id");
    assert!(shared_runtime.has_registration(v1_reg_id));
    assert_eq!(shared_runtime.stats().registered_plugins, 1);

    let server = RunningReloadableTcpServer::spawn(&publisher).await;
    let addr = server.addr;

    assert_eq!(
        send_http(addr, "GET", "/wasm/app", &[], b"")
            .await
            .body
            .as_slice(),
        b"shared-v1"
    );

    // 1. 候选 `on_init` 中途注册同名 `app` 后在第 2 个非法插件处失败：
    //    必须精准回滚自身 `RegistrationId`，零泄漏且绝不影响在线 v1！
    let mod_fail = WasmPluginModule::with_shared_runtime(Arc::clone(&shared_runtime))
        .with_module_name("shared-wasm-fail")
        .with_plugin(
            WasmPluginRegistration::new("app", same_component_bytes.clone())
                .with_capabilities(kv_caps.clone())
                .with_host_io(Arc::clone(&kv_v2)),
        )
        .with_plugin(WasmPluginRegistration::new(
            "broken",
            Bytes::from_static(b"invalid-wasm"),
        ))
        .with_route(
            RouteSpec::get("wasm.app", "/wasm/app", AccessPolicy::public()),
            WasmRouteConfig::new("app"),
        );
    let fail_res = publisher
        .publish(
            SnapshotCandidate::new(KastronApp::builder())
                .with_module(mod_fail)
                .with_reason("failing candidate must not affect v1"),
        )
        .await;
    assert!(fail_res.is_err());
    assert!(shared_runtime.has_registration(v1_reg_id));
    assert_eq!(
        shared_runtime.stats().registered_plugins,
        1,
        "failed candidate must leak zero registrations"
    );
    assert_eq!(
        send_http(addr, "GET", "/wasm/app", &[], b"")
            .await
            .body
            .as_slice(),
        b"shared-v1"
    );

    // 2. 候选 `on_init` 完成首个同名插件注册后在编译第 2 个插件期间被外部取消（Drop Future）：
    //    期间在线 v1 流量始终命中 `shared-v1`；取消后零注册泄漏且在线 v1 完好！
    let gate = Arc::new((Mutex::new((false, false)), Condvar::new()));
    let _gate_guard = GateReleaseGuard(Arc::clone(&gate));
    let gate_obs = Arc::clone(&gate);
    shared_runtime.set_compile_observer(Some(Arc::new(move |_sha| {
        let (lock, cvar) = &*gate_obs;
        let mut st = lock.lock().unwrap();
        st.0 = true;
        cvar.notify_all();
        while !st.1 {
            st = cvar.wait(st).unwrap();
        }
    })));

    let mod_cancel = Arc::new(
        WasmPluginModule::with_shared_runtime(Arc::clone(&shared_runtime))
            .with_module_name("shared-wasm-cancel")
            .with_plugin(
                WasmPluginRegistration::new("app", same_component_bytes.clone())
                    .with_capabilities(kv_caps.clone())
                    .with_host_io(Arc::clone(&kv_v2)),
            )
            .with_plugin(WasmPluginRegistration::new(
                "slow-second",
                static_status_component(200, "second-distinct-bytes"),
            )),
    );
    let cancel_ctx = ModuleContext::new(99, ServiceContainer::new(), TaskSupervisor::new());
    let mod_cancel_task = Arc::clone(&mod_cancel);
    let cancel_handle = tokio::spawn(async move { mod_cancel_task.on_init(&cancel_ctx).await });

    assert!(
        wait_until(Duration::from_secs(2), || {
            gate.0.lock().unwrap().0 && shared_runtime.stats().registered_plugins == 2
        })
        .await,
        "candidate registered first plugin and blocked on compiling second"
    );

    // 候选已注册同名 `app`（指向 kv_v2），但在线快照尚未切换，流量必须仍返回 `shared-v1`！
    assert_eq!(
        send_http(addr, "GET", "/wasm/app", &[], b"")
            .await
            .body
            .as_slice(),
        b"shared-v1",
        "candidate on_init must never overwrite live generation on shared runtime"
    );

    // 中途取消 `on_init` 任务，放行后台编译线程，验证候选首插件立即通过 `InitRollbackGuard` 精准回收！
    cancel_handle.abort();
    let _ = cancel_handle.await;
    {
        let (lock, cvar) = &*gate;
        let mut st = lock.lock().unwrap();
        st.1 = true;
        cvar.notify_all();
    }
    assert!(
        wait_until(Duration::from_secs(2), || {
            shared_runtime.stats().registered_plugins == 1
                && shared_runtime.stats().active_compiles == 0
        })
        .await,
        "aborted on_init must roll back its RegistrationId with zero leak"
    );
    shared_runtime.set_compile_observer(None);
    assert!(shared_runtime.has_registration(v1_reg_id));
    drop(mod_cancel);

    // 3. 正式热发布同逻辑名 + 同 SHA 但不同 provider 的 v2：
    //    旧代 v1 排空退役时仅注销 `v1_reg_id`，绝不误删 `v2_reg_id`，且共享运行时保持存活！
    let mod_v2 = Arc::new(
        WasmPluginModule::with_shared_runtime(Arc::clone(&shared_runtime))
            .with_module_name("shared-wasm-v2")
            .with_plugin(
                WasmPluginRegistration::new("app", same_component_bytes.clone())
                    .with_capabilities(kv_caps.clone())
                    .with_host_io(kv_v2),
            )
            .with_route(
                RouteSpec::get("wasm.app", "/wasm/app", AccessPolicy::public()),
                WasmRouteConfig::new("app"),
            ),
    );
    let publish_v2 = publisher
        .publish(
            SnapshotCandidate::new(KastronApp::builder())
                .with_module_arc(Arc::clone(&mod_v2) as Arc<dyn KastronModule>)
                .with_reason("publish shared v2 with same SHA"),
        )
        .await
        .expect("publish shared v2");
    let v2_reg_id = mod_v2.registration_id("app").expect("v2 reg id");
    assert_ne!(v1_reg_id, v2_reg_id);

    let drain_v2 = publish_v2.wait_drain().await;
    assert_eq!(drain_v2.outcome, DrainOutcome::Clean);
    assert!(
        wait_until(Duration::from_secs(2), || {
            !shared_runtime.has_registration(v1_reg_id)
        })
        .await,
        "retired v1 registration must be unregistered"
    );
    assert!(
        shared_runtime.has_registration(v2_reg_id),
        "retiring v1 with identical plugin_id & SHA-256 must never delete v2 registration"
    );
    assert!(!shared_runtime.stats().is_shutdown);
    assert_eq!(
        send_http(addr, "GET", "/wasm/app", &[], b"")
            .await
            .body
            .as_slice(),
        b"shared-v2"
    );

    // 4. 独立模块直接 Drop（未显式调 `on_shutdown`）也必须精确释放其 `RegistrationId`。
    {
        let ephemeral = WasmPluginModule::with_shared_runtime(Arc::clone(&shared_runtime))
            .with_plugin(
                WasmPluginRegistration::new("app", same_component_bytes)
                    .with_capabilities(kv_caps)
                    .with_host_io(kv_v1),
            );
        let ctx = ModuleContext::new(100, ServiceContainer::new(), TaskSupervisor::new());
        ephemeral.on_init(&ctx).await.expect("init ephemeral");
        let eph_id = ephemeral.registration_id("app").expect("ephemeral id");
        assert!(shared_runtime.has_registration(eph_id));
        drop(ephemeral);
        assert!(
            !shared_runtime.has_registration(eph_id),
            "Drop must clean up owned RegistrationId"
        );
        assert!(shared_runtime.has_registration(v2_reg_id));
    }

    server.shutdown().await;
    let shutdown_report = publisher.shutdown().await;
    assert_eq!(shutdown_report.outcome, DrainOutcome::Clean);
    assert!(!shared_runtime.has_registration(v2_reg_id));
    assert_eq!(shared_runtime.stats().registered_plugins, 0);
    assert!(
        !shared_runtime.stats().is_shutdown,
        "shared runtime must remain alive after all modules shut down"
    );
    shared_runtime.shutdown();
}
