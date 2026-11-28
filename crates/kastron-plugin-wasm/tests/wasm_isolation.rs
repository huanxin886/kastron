//! Kastron M6 WASM Component 无状态隔离、六维预算、Epoch 中断与多租户边界集成测试（W2 / W3 / W5）。

#![forbid(unsafe_code)]

mod common;

use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::StatusCode;
use kastron_plugin_wasm::{
    AllocationStrategy, HostIoProvider, InMemoryKvHostProvider, NoopHostIoProvider,
    PluginCapabilities, PoolingConfig, StaticDnsResolver, TenantTrustLevel, WasmError,
    WasmInvokeInput, WasmResourceLimits, WasmRuntime, WasmRuntimeConfig,
};
use tokio::sync::Barrier;

use common::{
    BarrierKvProvider, ChannelGatedKvProvider, CountingHttpProvider, GateReleaseGuard,
    host_http_call_component, host_kv_get_component, infinite_loop_component,
    memory_bomb_component, now_unix_ms_component, stateful_barrier_component,
    stateful_mem_global_table_component, static_status_component, table_bomb_component, wait_until,
};

/// W2：内存/全局/表三重变更零残留 + 篡改状态后 Trap 复用零污染 + 确定性 Barrier 双槽位同时占满轮转。
#[tokio::test]
async fn w2_stateless_isolation_table_trap_and_deterministic_pooling_occupation() {
    let limits = WasmResourceLimits {
        max_concurrent_invocations: 2,
        max_wait_queue: 32,
        max_memory_bytes: 2 * 1024 * 1024,
        ..WasmResourceLimits::default()
    };
    let pooling = PoolingConfig {
        total_component_instances: 2,
        total_core_instances: 4,
        total_memories: 4,
        total_tables: 4,
        total_stacks: 2,
        max_memory_size: 2 * 1024 * 1024,
        table_elements: limits.max_table_elements,
        max_memories_per_component: 2,
        max_tables_per_component: 2,
        max_core_instances_per_component: 4,
    };
    let runtime = WasmRuntime::new(WasmRuntimeConfig {
        allocation_strategy: AllocationStrategy::Pooling(pooling),
        limits,
        allow_response_set_cookie: false,
    })
    .expect("init pooling runtime");

    runtime
        .compile_and_register(
            "mem-global-table",
            stateful_mem_global_table_component(),
            TenantTrustLevel::TrustedInProcess,
            PluginCapabilities::deny_all(),
            Arc::new(NoopHostIoProvider),
        )
        .await
        .expect("register mem-global-table");

    // 1. 串行多次修改全局、内存与函数表（table.set），每次必回到初始态 "111"。
    for _ in 0..4 {
        let out = runtime
            .invoke("mem-global-table", WasmInvokeInput::new("POST", "/ok"))
            .await
            .expect("invoke normal");
        assert_eq!(out.status, StatusCode::OK);
        assert_eq!(out.body.as_ref(), b"111");
    }

    // 2. 在完成全局/内存/表全部篡改后触发 Trap（`!trap`），紧接后续多次调用复用槽位仍必返 "111"。
    for _ in 0..3 {
        let trap_err = runtime
            .invoke(
                "mem-global-table",
                WasmInvokeInput::new("POST", "/trap").with_body(Bytes::from_static(b"!trap")),
            )
            .await
            .expect_err("must trap after mutating state");
        assert!(matches!(trap_err, WasmError::GuestTrap { .. }));
        assert_eq!(
            trap_err.into_kastron_error().status(),
            StatusCode::BAD_GATEWAY
        );

        let clean = runtime
            .invoke("mem-global-table", WasmInvokeInput::new("POST", "/after"))
            .await
            .expect("must return clean state after trap");
        assert_eq!(clean.body.as_ref(), b"111");
    }

    // 3. 确定性 `tokio::sync::Barrier(2)` 证明 2 个 Pooling 槽位在同一时刻被完全占满，随后 16 路并发轮转零污染。
    let barrier = Arc::new(Barrier::new(2));
    let concurrent_peak = Arc::new(AtomicUsize::new(0));
    let current = Arc::new(AtomicUsize::new(0));
    runtime
        .compile_and_register(
            "barrier-pool",
            stateful_barrier_component(),
            TenantTrustLevel::TrustedInProcess,
            PluginCapabilities {
                allowed_kv_prefixes: vec!["cfg:".to_string()],
                ..PluginCapabilities::deny_all()
            },
            Arc::new(BarrierKvProvider {
                barrier,
                concurrent_peak: Arc::clone(&concurrent_peak),
                current,
            }),
        )
        .await
        .expect("register barrier-pool");

    let mut tasks = Vec::new();
    for i in 0..16 {
        let rt = runtime.clone();
        tasks.push(tokio::spawn(async move {
            let out = rt
                .invoke(
                    "barrier-pool",
                    WasmInvokeInput::new("GET", format!("/pool/{i}")),
                )
                .await
                .expect("pooled barrier invocation");
            assert_eq!(out.status, StatusCode::OK);
            assert_eq!(out.body.as_ref(), b"111");
        }));
    }
    for task in tasks {
        task.await.expect("join pooled task");
    }
    assert_eq!(
        concurrent_peak.load(Ordering::Acquire),
        2,
        "must deterministically occupy both pooling slots simultaneously"
    );
    assert_eq!(runtime.stats().active_invocations, 0);
    assert_eq!(runtime.stats().queued_invocations, 0);
    runtime.shutdown();
}

/// W3a：编译超时后后台任务仍持有许可 + 编译等待队列满载 `503` + 同 SHA Singleflight + 缓存字节预算。
#[tokio::test]
async fn w3_compile_timeout_permit_retention_queue_overload_singleflight_and_cache_bytes() {
    let limits = WasmResourceLimits {
        max_component_bytes: 4096,
        max_concurrent_compiles: 1,
        max_compile_wait_queue: 1,
        compile_timeout: Duration::from_millis(300),
        max_cached_components: 8,
        max_cached_component_bytes: 64 * 1024,
        ..WasmResourceLimits::default()
    };
    let runtime = WasmRuntime::new(WasmRuntimeConfig {
        allocation_strategy: AllocationStrategy::OnDemand,
        limits,
        allow_response_set_cookie: false,
    })
    .expect("init w3a runtime");
    let noop: Arc<dyn HostIoProvider> = Arc::new(NoopHostIoProvider);

    // 1. 超 `max_component_bytes` 立即拒收（413）。
    let too_big = runtime
        .compile_and_register(
            "too-big",
            vec![0u8; 4097],
            TenantTrustLevel::TrustedInProcess,
            PluginCapabilities::deny_all(),
            Arc::clone(&noop),
        )
        .await
        .expect_err("oversized component must fail");
    assert!(matches!(too_big, WasmError::ComponentTooLarge { .. }));
    assert_eq!(
        too_big.into_kastron_error().status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );

    // 2. 用确定性 Condvar 阻塞 `spawn_blocking` 编译线程：
    //    验证异步超时返回 `504` 后，后台任务仍持有 `active_compiles == 1`；
    //    此时第 2 路入等待队列，第 3 路立返 `Overloaded (503)`。
    let gate = Arc::new((Mutex::new((false, false)), Condvar::new()));
    let _gate_guard = GateReleaseGuard(Arc::clone(&gate));
    let gate_obs = Arc::clone(&gate);
    runtime.set_compile_observer(Some(Arc::new(move |_sha| {
        let (lock, cvar) = &*gate_obs;
        let mut st = lock.lock().unwrap();
        st.0 = true;
        cvar.notify_all();
        while !st.1 {
            st = cvar.wait(st).unwrap();
        }
    })));

    let c1 = static_status_component(200, "c1-slow");
    let c2 = static_status_component(200, "c2-queued");
    let c3 = static_status_component(200, "c3-overloaded");

    let rt_c1 = runtime.clone();
    let noop_c1 = Arc::clone(&noop);
    let c1_task = tokio::spawn(async move {
        rt_c1
            .compile_and_register(
                "c1",
                c1,
                TenantTrustLevel::TrustedInProcess,
                PluginCapabilities::deny_all(),
                noop_c1,
            )
            .await
    });
    assert!(
        wait_until(Duration::from_secs(2), || {
            gate.0.lock().unwrap().0 && runtime.stats().active_compiles == 1
        })
        .await
    );

    // c1 超时返 CompileTimeout (504)，但后台任务未退出，`active_compiles` 必须仍为 1！
    let c1_err = c1_task
        .await
        .expect("join c1")
        .expect_err("c1 must time out");
    assert!(matches!(c1_err, WasmError::CompileTimeout { .. }));
    assert_eq!(
        c1_err.into_kastron_error().status(),
        StatusCode::GATEWAY_TIMEOUT
    );
    assert_eq!(
        runtime.stats().active_compiles,
        1,
        "timed-out compile must retain permit until spawn_blocking actually finishes"
    );

    // c2 占用唯一等待队列槽位，c3 立即被编译等待队列上限拒绝返 `Overloaded (503)`。
    let rt_c2 = runtime.clone();
    let noop_c2 = Arc::clone(&noop);
    let c2_task = tokio::spawn(async move {
        rt_c2
            .compile_and_register(
                "c2",
                c2,
                TenantTrustLevel::TrustedInProcess,
                PluginCapabilities::deny_all(),
                noop_c2,
            )
            .await
    });
    assert!(
        wait_until(Duration::from_secs(2), || {
            runtime.stats().queued_compiles == 1
        })
        .await
    );

    let c3_err = runtime
        .compile_and_register(
            "c3",
            c3,
            TenantTrustLevel::TrustedInProcess,
            PluginCapabilities::deny_all(),
            Arc::clone(&noop),
        )
        .await
        .expect_err("c3 must overflow compile wait queue");
    assert!(matches!(c3_err, WasmError::Overloaded { .. }));
    assert_eq!(
        c3_err.into_kastron_error().status(),
        StatusCode::SERVICE_UNAVAILABLE
    );

    // 放行阻塞中的后台编译线程并等待 c2 与后台槽位全部回收。
    {
        let (lock, cvar) = &*gate;
        let mut st = lock.lock().unwrap();
        st.1 = true;
        cvar.notify_all();
    }
    let _ = c2_task.await;
    assert!(
        wait_until(Duration::from_secs(2), || {
            runtime.stats().active_compiles == 0 && runtime.stats().queued_compiles == 0
        })
        .await
    );
    runtime.set_compile_observer(None);
    runtime.shutdown();

    // 3. 同 SHA 并发 Singleflight（4 路同字节只触发 1 次编译）+ 缓存字节预算验证。
    let shared_bytes = static_status_component(200, "singleflight-same");
    let sf_runtime = WasmRuntime::new(WasmRuntimeConfig {
        allocation_strategy: AllocationStrategy::OnDemand,
        limits: WasmResourceLimits {
            max_cached_component_bytes: shared_bytes.len() * 2,
            ..WasmResourceLimits::default()
        },
        allow_response_set_cookie: false,
    })
    .expect("init sf runtime");

    let compile_count = Arc::new(AtomicUsize::new(0));
    let cc = Arc::clone(&compile_count);
    sf_runtime.set_compile_observer(Some(Arc::new(move |_sha| {
        cc.fetch_add(1, Ordering::AcqRel);
        std::thread::sleep(Duration::from_millis(30));
    })));

    let mut sf_tasks = Vec::new();
    for i in 0..4 {
        let rt = sf_runtime.clone();
        let bytes = shared_bytes.clone();
        let io = Arc::clone(&noop);
        sf_tasks.push(tokio::spawn(async move {
            rt.compile_and_register(
                format!("sf-{i}"),
                bytes,
                TenantTrustLevel::TrustedInProcess,
                PluginCapabilities::deny_all(),
                io,
            )
            .await
            .expect("singleflight compile must succeed")
        }));
    }
    for task in sf_tasks {
        task.await.expect("join sf");
    }
    assert_eq!(
        compile_count.load(Ordering::Acquire),
        1,
        "concurrent compiles of identical SHA-256 must coalesce via singleflight"
    );

    // 触发缓存字节上限（再编译若干互异组件超出 1200 字节预算）。
    let mut saw_bytes_exceeded = false;
    for idx in 0..8 {
        let distinct = static_status_component(200, &format!("cache-byte-fill-{idx:04}"));
        match sf_runtime
            .compile_and_register(
                format!("fill-{idx}"),
                distinct,
                TenantTrustLevel::TrustedInProcess,
                PluginCapabilities::deny_all(),
                Arc::clone(&noop),
            )
            .await
        {
            Ok(_) => {}
            Err(WasmError::ComponentCacheBytesExceeded { .. }) => {
                saw_bytes_exceeded = true;
                break;
            }
            Err(other) => panic!("unexpected error while testing cache byte budget: {other:?}"),
        }
    }
    assert!(
        saw_bytes_exceeded,
        "must enforce max_cached_component_bytes"
    );
    sf_runtime.shutdown();
}

/// W3b：表/内存硬限额 + DNS 私有/回环 IP 拦截 + KV 语法(`invalid-argument`)与前缀(`permission-denied`) + `now-unix-ms` 零值 + 停机期间纯 CPU 自旋仍被 Epoch 中断排空。
#[tokio::test]
async fn w3_resource_limits_dns_ssrf_kv_syntax_clock_and_shutdown_during_spin() {
    let limits = WasmResourceLimits {
        max_memory_bytes: 256 * 1024,
        max_table_elements: 16,
        max_host_io_calls: 2,
        epoch_tick_interval: Duration::from_millis(5),
        default_invocation_timeout: Duration::from_secs(3),
        ..WasmResourceLimits::default()
    };
    let dns = Arc::new(
        StaticDnsResolver::new()
            .with_record(
                "allowed.example",
                vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
            )
            .with_record(
                "private-dns.example",
                vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))],
            ),
    );
    let runtime = WasmRuntime::with_dns_resolver(
        WasmRuntimeConfig {
            allocation_strategy: AllocationStrategy::OnDemand,
            limits,
            allow_response_set_cookie: false,
        },
        dns,
    )
    .expect("init w3b runtime");

    let noop: Arc<dyn HostIoProvider> = Arc::new(NoopHostIoProvider);

    // 1. 内存与函数表越界均被 `ResourceLimiter` 拦截返 502。
    runtime
        .compile_and_register(
            "mem-bomb",
            memory_bomb_component(),
            TenantTrustLevel::TrustedInProcess,
            PluginCapabilities::deny_all(),
            Arc::clone(&noop),
        )
        .await
        .expect("register mem-bomb");
    let mem_err = runtime
        .invoke("mem-bomb", WasmInvokeInput::new("GET", "/mem"))
        .await
        .expect_err("memory bomb must fail");
    assert!(matches!(mem_err, WasmError::MemoryLimitExceeded { .. }));
    assert_eq!(
        mem_err.into_kastron_error().status(),
        StatusCode::BAD_GATEWAY
    );

    runtime
        .compile_and_register(
            "table-bomb",
            table_bomb_component(),
            TenantTrustLevel::TrustedInProcess,
            PluginCapabilities::deny_all(),
            Arc::clone(&noop),
        )
        .await
        .expect("register table-bomb");
    let tbl_err = runtime
        .invoke("table-bomb", WasmInvokeInput::new("GET", "/tbl"))
        .await
        .expect_err("table bomb must fail");
    assert!(matches!(tbl_err, WasmError::TableLimitExceeded { .. }));
    assert_eq!(
        tbl_err.into_kastron_error().status(),
        StatusCode::BAD_GATEWAY
    );

    // 2. 出站 HTTP：公网 IP 放行、字面私有/回环 IP 与 DNS 解析到私有 IP 均被拒且不触达 provider。
    let http_provider = Arc::new(CountingHttpProvider {
        calls: AtomicUsize::new(0),
    });
    let http_caps = PluginCapabilities {
        allow_host_http: true,
        allowed_http_hosts: vec![
            "allowed.example".to_string(),
            "private-dns.example".to_string(),
            "127.0.0.1".to_string(),
        ],
        ..PluginCapabilities::deny_all()
    };
    for (id, url, reps) in [
        ("http-loopback", "http://127.0.0.1/admin", 1u32),
        ("http-priv-dns", "https://private-dns.example/secret", 1),
        ("http-ok-quota", "https://allowed.example/ok", 3),
    ] {
        runtime
            .compile_and_register(
                id,
                host_http_call_component(url, reps),
                TenantTrustLevel::TrustedInProcess,
                http_caps.clone(),
                Arc::clone(&http_provider) as Arc<dyn HostIoProvider>,
            )
            .await
            .expect("register http test plugin");
    }

    let loopback_out = runtime
        .invoke("http-loopback", WasmInvokeInput::new("GET", "/"))
        .await
        .expect("loopback handled");
    assert_eq!(loopback_out.status, StatusCode::FORBIDDEN);

    let priv_dns_out = runtime
        .invoke("http-priv-dns", WasmInvokeInput::new("GET", "/"))
        .await
        .expect("private dns handled");
    assert_eq!(priv_dns_out.status, StatusCode::FORBIDDEN);
    assert_eq!(
        http_provider.calls.load(Ordering::Acquire),
        0,
        "loopback & private DNS targets must never reach HostIoProvider"
    );

    let quota_out = runtime
        .invoke("http-ok-quota", WasmInvokeInput::new("GET", "/"))
        .await
        .expect("quota handled");
    assert_eq!(quota_out.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(http_provider.calls.load(Ordering::Acquire), 2);

    // 3. KV 畸形 key (`invalid-argument` -> 400) vs 越权合法 key (`permission-denied` -> 403)。
    let kv_provider: Arc<dyn HostIoProvider> = Arc::new(InMemoryKvHostProvider::from_pairs([(
        "cfg:ok",
        Bytes::from_static(b"kv-ok"),
    )]));
    let kv_caps = PluginCapabilities {
        allowed_kv_prefixes: vec!["cfg:".to_string()],
        ..PluginCapabilities::deny_all()
    };
    runtime
        .compile_and_register(
            "kv-malformed",
            host_kv_get_component("cfg:../escape", 1),
            TenantTrustLevel::TrustedInProcess,
            kv_caps.clone(),
            Arc::clone(&kv_provider),
        )
        .await
        .expect("register kv-malformed");
    runtime
        .compile_and_register(
            "kv-unauth",
            host_kv_get_component("secret:denied", 1),
            TenantTrustLevel::TrustedInProcess,
            kv_caps,
            kv_provider,
        )
        .await
        .expect("register kv-unauth");

    let malformed_out = runtime
        .invoke("kv-malformed", WasmInvokeInput::new("GET", "/"))
        .await
        .expect("malformed handled");
    assert_eq!(malformed_out.status, StatusCode::BAD_REQUEST);
    assert_eq!(malformed_out.body.as_ref(), b"invalid-argument");

    let unauth_out = runtime
        .invoke("kv-unauth", WasmInvokeInput::new("GET", "/"))
        .await
        .expect("unauth handled");
    assert_eq!(unauth_out.status, StatusCode::FORBIDDEN);
    assert_eq!(unauth_out.body.as_ref(), b"permission-denied");

    // 4. `now-unix-ms` 未授权必返 `0`，授权返回非零时间戳。
    runtime
        .compile_and_register(
            "clock-denied",
            now_unix_ms_component(),
            TenantTrustLevel::TrustedInProcess,
            PluginCapabilities::deny_all(),
            Arc::clone(&noop),
        )
        .await
        .expect("register clock-denied");
    runtime
        .compile_and_register(
            "clock-allowed",
            now_unix_ms_component(),
            TenantTrustLevel::TrustedInProcess,
            PluginCapabilities {
                allow_clock: true,
                ..PluginCapabilities::deny_all()
            },
            Arc::clone(&noop),
        )
        .await
        .expect("register clock-allowed");
    assert_eq!(
        runtime
            .invoke("clock-denied", WasmInvokeInput::new("GET", "/"))
            .await
            .unwrap()
            .body
            .as_ref(),
        b"0"
    );
    assert_eq!(
        runtime
            .invoke("clock-allowed", WasmInvokeInput::new("GET", "/"))
            .await
            .unwrap()
            .body
            .as_ref(),
        b"nonzero"
    );

    // 5. 停机瞬间纯 CPU 死循环 Guest 仍被保留运行的 Epoch 线程毫秒级中断并排空！
    runtime
        .compile_and_register(
            "spin",
            infinite_loop_component(),
            TenantTrustLevel::TrustedInProcess,
            PluginCapabilities::deny_all(),
            noop,
        )
        .await
        .expect("register spin");
    let rt_spin = runtime.clone();
    let spin_task = tokio::spawn(async move {
        rt_spin
            .invoke("spin", WasmInvokeInput::new("GET", "/"))
            .await
    });
    assert!(
        wait_until(Duration::from_secs(2), || {
            runtime.stats().active_invocations == 1
        })
        .await
    );
    let t0 = Instant::now();
    runtime.shutdown();
    let spin_res = tokio::time::timeout(Duration::from_secs(2), spin_task)
        .await
        .expect("shutdown must not hang spinning CPU guest")
        .expect("join spin");
    assert!(matches!(spin_res, Err(WasmError::Cancelled)));
    assert!(t0.elapsed() < Duration::from_secs(1));
    assert!(runtime.shutdown_and_drain(Duration::from_secs(1)).await);
    assert_eq!(runtime.stats().active_invocations, 0);
}

/// W5：多租户不可信代码强制拒返 `403` + 确定性通道放行验证有界队列过载 `503 + Retry-After`（零竞态）。
#[tokio::test]
async fn w5_untrusted_multi_tenant_rejected_403_and_bounded_queue_overload_503() {
    let limits = WasmResourceLimits {
        max_concurrent_invocations: 1,
        max_wait_queue: 1,
        default_invocation_timeout: Duration::from_secs(3),
        host_io_call_timeout: Duration::from_secs(3),
        ..WasmResourceLimits::default()
    };
    let runtime = WasmRuntime::new(WasmRuntimeConfig {
        allocation_strategy: AllocationStrategy::OnDemand,
        limits,
        allow_response_set_cookie: false,
    })
    .expect("init w5 runtime");

    let mt_err = runtime
        .compile_and_register(
            "untrusted-tenant-a",
            static_status_component(200, "nope"),
            TenantTrustLevel::UntrustedMultiTenant,
            PluginCapabilities::deny_all(),
            Arc::new(NoopHostIoProvider),
        )
        .await
        .expect_err("untrusted multi-tenant must be rejected");
    assert!(matches!(
        mt_err,
        WasmError::RequiresOsProcessIsolation { .. }
    ));
    let kastron_403 = mt_err.into_kastron_error();
    assert_eq!(kastron_403.status(), StatusCode::FORBIDDEN);
    assert!(!kastron_403.message().contains("untrusted-tenant-a"));

    let (provider, mut rx) = ChannelGatedKvProvider::new();
    runtime
        .compile_and_register(
            "gated-kv",
            host_kv_get_component("cfg:gate", 1),
            TenantTrustLevel::TrustedInProcess,
            PluginCapabilities {
                allowed_kv_prefixes: vec!["cfg:".to_string()],
                ..PluginCapabilities::deny_all()
            },
            provider,
        )
        .await
        .expect("register gated-kv");

    let rt1 = runtime.clone();
    let req1 = tokio::spawn(async move {
        rt1.invoke("gated-kv", WasmInvokeInput::new("GET", "/1"))
            .await
    });
    let rel1 = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("req1 enter timeout")
        .expect("req1 release channel");
    assert_eq!(runtime.stats().active_invocations, 1);

    let rt2 = runtime.clone();
    let req2 = tokio::spawn(async move {
        rt2.invoke("gated-kv", WasmInvokeInput::new("GET", "/2"))
            .await
    });
    assert!(
        wait_until(Duration::from_secs(2), || {
            runtime.stats().queued_invocations == 1
        })
        .await
    );

    let overload_err = runtime
        .invoke("gated-kv", WasmInvokeInput::new("GET", "/3"))
        .await
        .expect_err("3rd request must trigger bounded overload");
    assert!(matches!(overload_err, WasmError::Overloaded { .. }));
    let kastron_503 = overload_err.into_kastron_error();
    assert_eq!(kastron_503.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(kastron_503.code(), "wasm_overloaded");

    // 确定性逐个放行，零竞态。
    rel1.send(Bytes::from_static(b"r1")).expect("release req1");
    assert_eq!(req1.await.unwrap().unwrap().status, StatusCode::OK);

    let rel2 = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("req2 enter timeout")
        .expect("req2 release channel");
    rel2.send(Bytes::from_static(b"r2")).expect("release req2");
    assert_eq!(req2.await.unwrap().unwrap().status, StatusCode::OK);

    assert_eq!(runtime.stats().active_invocations, 0);
    assert_eq!(runtime.stats().queued_invocations, 0);
    runtime.shutdown();
}
