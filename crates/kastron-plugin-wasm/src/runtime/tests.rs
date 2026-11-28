use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http::StatusCode;
use tokio::sync::Notify;

use crate::config::{
    AllocationStrategy, PluginCapabilities, PoolingConfig, TenantTrustLevel, WasmResourceLimits,
    WasmRuntimeConfig,
};
use crate::error::WasmError;
use crate::host::{
    CancellationToken, HostHttpRequest, HostHttpResponse, HostIoError, HostIoFuture,
    HostIoProvider, InMemoryKvHostProvider, NoopHostIoProvider, PluginLogLevel, StaticDnsResolver,
};
use crate::runtime::test_fixtures::{
    conditional_trap_component, host_http_call_component, host_kv_get_component,
    infinite_loop_component, memory_bomb_component, normal_and_headers_component,
    stateful_counter_component,
};
use crate::runtime::{WasmInvokeInput, WasmRuntime};

struct DropCounterGuard {
    counter: Arc<AtomicUsize>,
}

impl Drop for DropCounterGuard {
    fn drop(&mut self) {
        self.counter.fetch_add(1, Ordering::AcqRel);
    }
}

struct BlockingHostIoProvider {
    entered: Arc<Notify>,
    dropped: Arc<AtomicUsize>,
}

impl BlockingHostIoProvider {
    fn new() -> (Arc<Self>, Arc<Notify>, Arc<AtomicUsize>) {
        let entered = Arc::new(Notify::new());
        let dropped = Arc::new(AtomicUsize::new(0));
        let provider = Arc::new(Self {
            entered: Arc::clone(&entered),
            dropped: Arc::clone(&dropped),
        });
        (provider, entered, dropped)
    }
}

impl HostIoProvider for BlockingHostIoProvider {
    fn kv_get<'a>(
        &'a self,
        _key: &'a str,
        _max_value_bytes: usize,
    ) -> HostIoFuture<'a, Option<Bytes>> {
        let entered = Arc::clone(&self.entered);
        let dropped = Arc::clone(&self.dropped);
        Box::pin(async move {
            let _guard = DropCounterGuard { counter: dropped };
            entered.notify_waiters();
            std::future::pending::<Result<Option<Bytes>, HostIoError>>().await
        })
    }

    fn http_call(&self, _req: HostHttpRequest) -> HostIoFuture<'_, HostHttpResponse> {
        let entered = Arc::clone(&self.entered);
        let dropped = Arc::clone(&self.dropped);
        Box::pin(async move {
            let _guard = DropCounterGuard { counter: dropped };
            entered.notify_waiters();
            std::future::pending::<Result<HostHttpResponse, HostIoError>>().await
        })
    }
}

#[tokio::test]
async fn normal_invoke_sanitizes_headers_and_collects_logs() {
    let runtime = WasmRuntime::new(WasmRuntimeConfig::default()).expect("runtime");
    let mut caps = PluginCapabilities::deny_all();
    caps.allow_log = true;
    caps.allow_clock = true;

    let handle = runtime
        .compile_and_register(
            "echo-normal",
            normal_and_headers_component(),
            TenantTrustLevel::TrustedInProcess,
            caps,
            Arc::new(NoopHostIoProvider),
        )
        .await
        .expect("compiled");
    assert_eq!(handle.plugin_id, "echo-normal");
    assert_eq!(runtime.stats().cached_components, 1);

    let input = WasmInvokeInput::new("GET", "/hello")
        .with_headers(vec![
            (
                "Authorization".to_string(),
                "Bearer super-secret".to_string(),
            ),
            ("X-Trace".to_string(), "t1".to_string()),
        ])
        .with_caller("user-42", "api_key");

    let output = runtime
        .invoke("echo-normal", input)
        .await
        .expect("invoke succeeded");
    assert_eq!(output.status, StatusCode::OK);
    assert_eq!(output.body, Bytes::from_static(b"hello-wasm"));
    assert_eq!(output.headers.get("content-type").unwrap(), "text/plain");
    assert!(output.headers.get("content-length").is_none());
    assert!(output.headers.get("x-kastron-forged").is_none());
    assert!(output.headers.get("set-cookie").is_none());
    assert!(output.headers.get("x-hop-secret").is_none());
    assert_eq!(output.logs.len(), 1);
    assert_eq!(output.logs[0].level, PluginLogLevel::Info);
    assert_eq!(output.logs[0].message, "plugin-handled");
    assert_eq!(runtime.stats().active_invocations, 0);

    runtime.shutdown();
}

#[tokio::test]
async fn stateless_store_leaves_zero_cross_request_global_residue() {
    let runtime = WasmRuntime::new(WasmRuntimeConfig::default()).expect("runtime");
    runtime
        .compile_and_register(
            "counter",
            stateful_counter_component(),
            TenantTrustLevel::TrustedInProcess,
            PluginCapabilities::deny_all(),
            Arc::new(NoopHostIoProvider),
        )
        .await
        .expect("compiled");

    for _ in 0..5 {
        let out = runtime
            .invoke("counter", WasmInvokeInput::new("GET", "/count"))
            .await
            .expect("invoke");
        assert_eq!(out.body, Bytes::from_static(b"11"));
    }

    let mut tasks = Vec::new();
    for _ in 0..6 {
        let rt = runtime.clone();
        tasks.push(tokio::spawn(async move {
            rt.invoke("counter", WasmInvokeInput::new("GET", "/count"))
                .await
                .expect("concurrent invoke")
                .body
        }));
    }
    for task in tasks {
        assert_eq!(task.await.expect("join"), Bytes::from_static(b"11"));
    }
    assert_eq!(runtime.stats().active_invocations, 0);
    runtime.shutdown();
}

#[tokio::test]
async fn guest_trap_does_not_pollute_subsequent_invocations() {
    let runtime = WasmRuntime::new(WasmRuntimeConfig::default()).expect("runtime");
    runtime
        .compile_and_register(
            "trap-test",
            conditional_trap_component(),
            TenantTrustLevel::TrustedInProcess,
            PluginCapabilities::deny_all(),
            Arc::new(NoopHostIoProvider),
        )
        .await
        .expect("compiled");

    let err = runtime
        .invoke(
            "trap-test",
            WasmInvokeInput::new("POST", "/boom").with_body(Bytes::from_static(b"!trigger")),
        )
        .await
        .expect_err("expected trap");
    assert!(matches!(err, WasmError::GuestTrap { .. }));
    let kastron_err = err.into_kastron_error();
    assert_eq!(kastron_err.status(), StatusCode::BAD_GATEWAY);
    assert!(!kastron_err.message().contains("unreachable"));
    assert_eq!(runtime.stats().active_invocations, 0);
    assert_eq!(runtime.stats().total_traps, 1);

    let ok = runtime
        .invoke(
            "trap-test",
            WasmInvokeInput::new("POST", "/safe").with_body(Bytes::from_static(b"safe")),
        )
        .await
        .expect("clean subsequent invoke");
    assert_eq!(ok.status, StatusCode::OK);
    assert_eq!(ok.body, Bytes::from_static(b"ok"));
    runtime.shutdown();
}

#[tokio::test]
async fn infinite_loop_interrupted_by_epoch_returns_504() {
    let mut cfg = WasmRuntimeConfig::default();
    cfg.limits.epoch_tick_interval = Duration::from_millis(10);
    cfg.limits.default_invocation_timeout = Duration::from_millis(80);
    let runtime = WasmRuntime::new(cfg).expect("runtime");

    runtime
        .compile_and_register(
            "spin",
            infinite_loop_component(),
            TenantTrustLevel::TrustedInProcess,
            PluginCapabilities::deny_all(),
            Arc::new(NoopHostIoProvider),
        )
        .await
        .expect("compiled");

    let started = tokio::time::Instant::now();
    let err = runtime
        .invoke("spin", WasmInvokeInput::new("GET", "/spin"))
        .await
        .expect_err("expected epoch timeout");
    let elapsed = started.elapsed();

    assert!(matches!(err, WasmError::ExecutionTimeout { .. }));
    assert_eq!(
        err.into_kastron_error().status(),
        StatusCode::GATEWAY_TIMEOUT
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "epoch interruption should abort quickly, elapsed={elapsed:?}"
    );
    assert_eq!(runtime.stats().active_invocations, 0);
    assert_eq!(runtime.stats().total_timeouts, 1);
    runtime.shutdown();
}

#[tokio::test]
async fn memory_growth_exceeding_resource_limiter_is_blocked() {
    let mut cfg = WasmRuntimeConfig::default();
    cfg.limits.max_memory_bytes = 256 * 1024;
    let runtime = WasmRuntime::new(cfg).expect("runtime");

    runtime
        .compile_and_register(
            "mem-bomb",
            memory_bomb_component(),
            TenantTrustLevel::TrustedInProcess,
            PluginCapabilities::deny_all(),
            Arc::new(NoopHostIoProvider),
        )
        .await
        .expect("compiled");

    let err = runtime
        .invoke("mem-bomb", WasmInvokeInput::new("GET", "/oom"))
        .await
        .expect_err("expected memory limit violation");
    assert!(matches!(
        err,
        WasmError::MemoryLimitExceeded {
            limit_bytes: 262_144
        }
    ));
    assert_eq!(err.into_kastron_error().status(), StatusCode::BAD_GATEWAY);
    assert_eq!(runtime.stats().active_invocations, 0);
    runtime.shutdown();
}

#[tokio::test]
async fn host_kv_get_enforces_prefix_permissions_and_reads_values() {
    let runtime = WasmRuntime::new(WasmRuntimeConfig::default()).expect("runtime");
    let kv = Arc::new(InMemoryKvHostProvider::from_pairs([(
        "cfg:key", "kv-value",
    )]));

    runtime
        .compile_and_register(
            "kv-denied",
            host_kv_get_component(),
            TenantTrustLevel::TrustedInProcess,
            PluginCapabilities::deny_all(),
            kv.clone(),
        )
        .await
        .expect("compiled");

    let denied = runtime
        .invoke("kv-denied", WasmInvokeInput::new("GET", "/kv"))
        .await
        .expect("handled permission denied");
    assert_eq!(denied.status, StatusCode::FORBIDDEN);

    let mut caps = PluginCapabilities::deny_all();
    caps.allowed_kv_prefixes.push("cfg:".to_string());
    runtime
        .compile_and_register(
            "kv-allowed",
            host_kv_get_component(),
            TenantTrustLevel::TrustedInProcess,
            caps,
            kv,
        )
        .await
        .expect("compiled");

    assert_eq!(runtime.stats().cached_components, 1);

    let allowed = runtime
        .invoke("kv-allowed", WasmInvokeInput::new("GET", "/kv"))
        .await
        .expect("kv read succeeded");
    assert_eq!(allowed.status, StatusCode::OK);
    assert_eq!(allowed.body, Bytes::from_static(b"kv-value"));
    runtime.shutdown();
}

#[tokio::test]
async fn blocking_host_kv_and_http_cancel_immediately_and_release_permits() {
    let mut cfg = WasmRuntimeConfig::default();
    cfg.limits.host_io_call_timeout = Duration::from_secs(10);
    cfg.limits.default_invocation_timeout = Duration::from_secs(10);
    let dns = Arc::new(StaticDnsResolver::new().with_record(
        "allowed.example",
        vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
    ));
    let runtime = WasmRuntime::with_dns_resolver(cfg, dns).expect("runtime");

    let (kv_provider, kv_entered, kv_dropped) = BlockingHostIoProvider::new();
    let mut kv_caps = PluginCapabilities::deny_all();
    kv_caps.allowed_kv_prefixes.push("cfg:".to_string());
    runtime
        .compile_and_register(
            "blocking-kv",
            host_kv_get_component(),
            TenantTrustLevel::TrustedInProcess,
            kv_caps,
            kv_provider,
        )
        .await
        .expect("compiled kv");

    let cancel_token = CancellationToken::new();
    let rt_clone = runtime.clone();
    let signal = cancel_token.signal();
    let kv_notified = kv_entered.notified();
    let kv_task = tokio::spawn(async move {
        rt_clone
            .invoke(
                "blocking-kv",
                WasmInvokeInput::new("GET", "/slow-kv").with_cancellation(signal),
            )
            .await
    });

    kv_notified.await;
    assert_eq!(runtime.stats().active_invocations, 1);
    cancel_token.cancel();

    let kv_err = kv_task
        .await
        .expect("join")
        .expect_err("expected cancelled");
    assert!(matches!(kv_err, WasmError::Cancelled));
    assert_eq!(kv_dropped.load(Ordering::Acquire), 1);
    assert_eq!(runtime.stats().active_invocations, 0);
    assert_eq!(runtime.stats().queued_invocations, 0);

    let (http_provider, http_entered, http_dropped) = BlockingHostIoProvider::new();
    let mut http_caps = PluginCapabilities::deny_all();
    http_caps.allow_host_http = true;
    http_caps
        .allowed_http_hosts
        .push("allowed.example".to_string());
    runtime
        .compile_and_register(
            "blocking-http",
            host_http_call_component(),
            TenantTrustLevel::TrustedInProcess,
            http_caps,
            http_provider,
        )
        .await
        .expect("compiled http");

    let http_cancel = CancellationToken::new();
    let rt_clone = runtime.clone();
    let http_sig = http_cancel.signal();
    let http_notified = http_entered.notified();
    let http_task = tokio::spawn(async move {
        rt_clone
            .invoke(
                "blocking-http",
                WasmInvokeInput::new("GET", "/slow-http").with_cancellation(http_sig),
            )
            .await
    });

    http_notified.await;
    assert_eq!(runtime.stats().active_invocations, 1);
    http_cancel.cancel();

    let http_err = http_task
        .await
        .expect("join")
        .expect_err("expected cancelled");
    assert!(matches!(http_err, WasmError::Cancelled));
    assert_eq!(http_dropped.load(Ordering::Acquire), 1);
    assert_eq!(runtime.stats().active_invocations, 0);
    assert_eq!(runtime.stats().queued_invocations, 0);

    runtime.shutdown();
}

#[tokio::test]
async fn pooling_allocator_preserves_stateless_isolation_across_slot_reuse() {
    let mut cfg = WasmRuntimeConfig::default();
    cfg.limits.max_memory_bytes = 1024 * 1024;
    cfg.limits.max_concurrent_invocations = 4;
    cfg.allocation_strategy = AllocationStrategy::Pooling(PoolingConfig {
        total_component_instances: 4,
        total_core_instances: 8,
        total_memories: 8,
        total_tables: 8,
        total_stacks: 4,
        max_memory_size: 1024 * 1024,
        table_elements: 1024,
        max_memories_per_component: 2,
        max_tables_per_component: 4,
        max_core_instances_per_component: 4,
    });

    let runtime = WasmRuntime::new(cfg).expect("pooling runtime");
    runtime
        .compile_and_register(
            "pooled-counter",
            stateful_counter_component(),
            TenantTrustLevel::TrustedInProcess,
            PluginCapabilities::deny_all(),
            Arc::new(NoopHostIoProvider),
        )
        .await
        .expect("compiled");

    let mut handles = Vec::new();
    for _ in 0..12 {
        let rt = runtime.clone();
        handles.push(tokio::spawn(async move {
            rt.invoke("pooled-counter", WasmInvokeInput::new("GET", "/pool"))
                .await
                .expect("pooled invoke")
                .body
        }));
    }
    for handle in handles {
        assert_eq!(handle.await.expect("join"), Bytes::from_static(b"11"));
    }
    assert_eq!(runtime.stats().active_invocations, 0);
    runtime.shutdown();
}

#[tokio::test]
async fn untrusted_multi_tenant_is_strictly_rejected() {
    let runtime = WasmRuntime::new(WasmRuntimeConfig::default()).expect("runtime");
    let err = runtime
        .compile_and_register(
            "tenant-untrusted",
            stateful_counter_component(),
            TenantTrustLevel::UntrustedMultiTenant,
            PluginCapabilities::deny_all(),
            Arc::new(NoopHostIoProvider),
        )
        .await
        .expect_err("must reject untrusted multi-tenant");

    assert!(matches!(
        err,
        WasmError::RequiresOsProcessIsolation { ref plugin_id } if plugin_id == "tenant-untrusted"
    ));
    assert_eq!(err.into_kastron_error().status(), StatusCode::FORBIDDEN);
    assert_eq!(runtime.stats().cached_components, 0);
    assert_eq!(runtime.stats().registered_plugins, 0);
    runtime.shutdown();
}

#[tokio::test]
async fn bounded_queue_overflow_returns_503_with_retry_after() {
    let cfg = WasmRuntimeConfig {
        limits: WasmResourceLimits {
            max_concurrent_invocations: 1,
            max_wait_queue: 1,
            host_io_call_timeout: Duration::from_secs(10),
            default_invocation_timeout: Duration::from_secs(10),
            ..WasmResourceLimits::default()
        },
        ..WasmRuntimeConfig::default()
    };
    let runtime = WasmRuntime::new(cfg).expect("runtime");

    let (provider, entered, _dropped) = BlockingHostIoProvider::new();
    let mut caps = PluginCapabilities::deny_all();
    caps.allowed_kv_prefixes.push("cfg:".to_string());
    runtime
        .compile_and_register(
            "slow",
            host_kv_get_component(),
            TenantTrustLevel::TrustedInProcess,
            caps,
            provider,
        )
        .await
        .expect("compiled");

    let cancel = CancellationToken::new();
    let notified = entered.notified();
    let rt1 = runtime.clone();
    let sig1 = cancel.signal();
    let t1 = tokio::spawn(async move {
        rt1.invoke(
            "slow",
            WasmInvokeInput::new("GET", "/1").with_cancellation(sig1),
        )
        .await
    });
    notified.await;

    let rt2 = runtime.clone();
    let sig2 = cancel.signal();
    let t2 = tokio::spawn(async move {
        rt2.invoke(
            "slow",
            WasmInvokeInput::new("GET", "/2").with_cancellation(sig2),
        )
        .await
    });

    for _ in 0..50 {
        if runtime.stats().queued_invocations == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(runtime.stats().queued_invocations, 1);

    let err = runtime
        .invoke("slow", WasmInvokeInput::new("GET", "/3"))
        .await
        .expect_err("must reject when wait queue is full");
    assert!(matches!(err, WasmError::Overloaded { .. }));
    let kastron_err = err.into_kastron_error();
    assert_eq!(kastron_err.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(runtime.stats().total_overloaded, 1);

    cancel.cancel();
    let _ = t1.await;
    let _ = t2.await;
    assert_eq!(runtime.stats().active_invocations, 0);
    assert_eq!(runtime.stats().queued_invocations, 0);
    runtime.shutdown();
}
