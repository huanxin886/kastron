use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::time::Duration;

use bytes::Bytes;
use http::StatusCode;
use tokio::sync::Notify;

use crate::config::{
    AllocationStrategy, PluginCapabilities, PoolingConfig, TenantTrustLevel, WasmResourceLimits,
    WasmRuntimeConfig, validate_kv_key, validate_kv_prefix,
};
use crate::error::WasmError;
use crate::host::{
    HostHttpRequest, HostHttpResponse, HostIoFuture, HostIoProvider, InMemoryKvHostProvider,
    NoopHostIoProvider, StaticDnsResolver,
};
use crate::runtime::test_fixtures::{
    host_http_call_component, host_kv_get_component, infinite_loop_component,
    stateful_counter_component,
};
use crate::runtime::{WasmInvokeInput, WasmRuntime};

fn component_importing_bad_wit_version() -> Bytes {
    let wat = r#"(component
        (import "kastron:plugin/types@1.0.0" (instance $types
            (type $t-header (record (field "name" string) (field "value" string)))
            (export "header" (type $header (eq $t-header)))
            (type $t-list-header (list $header))
            (type $t-list-u8 (list u8))
            (type $t-opt-string (option string))
            (type $t-plugin-request (record
                (field "method" string)
                (field "path" string)
                (field "query" $t-opt-string)
                (field "headers" $t-list-header)
                (field "body" $t-list-u8)
                (field "caller-subject" $t-opt-string)
                (field "caller-scheme" $t-opt-string)
            ))
            (export "plugin-request" (type $plugin-request (eq $t-plugin-request)))
            (type $t-plugin-response (record
                (field "status" u16)
                (field "headers" $t-list-header)
                (field "body" $t-list-u8)
            ))
            (export "plugin-response" (type $plugin-response (eq $t-plugin-response)))
            (type $t-plugin-error (record
                (field "status" u16)
                (field "code" string)
                (field "message" string)
            ))
            (export "plugin-error" (type $plugin-error (eq $t-plugin-error)))
        ))
        (import "kastron:plugin/host-api@1.0.1" (instance $host-api
            (export "now-unix-ms" (func (result u64)))
        ))
        (alias export $types "plugin-request" (type $plugin-request))
        (alias export $types "plugin-response" (type $plugin-response))
        (alias export $types "plugin-error" (type $plugin-error))
        (type $handle-result (result $plugin-response (error $plugin-error)))
        (core module $m
            (memory (export "memory") 1)
            (func (export "realloc") (param i32 i32 i32 i32) (result i32) (i32.const 16384))
            (func (export "handle") (param i32) (result i32) (unreachable))
        )
        (core instance $inst (instantiate $m))
        (func (export "handle") (param "req" $plugin-request) (result $handle-result)
            (canon lift (core func $inst "handle") (memory $inst "memory") (realloc (func $inst "realloc")))
        )
    )"#;
    Bytes::from(wat::parse_str(wat).expect("valid wat"))
}

fn component_reading_clock_and_returning_status() -> Bytes {
    let wat = r#"(component
        (import "kastron:plugin/types@1.0.0" (instance $types
            (type $t-header (record (field "name" string) (field "value" string)))
            (export "header" (type $header (eq $t-header)))
            (type $t-list-header (list $header))
            (type $t-list-u8 (list u8))
            (type $t-opt-string (option string))
            (type $t-plugin-request (record
                (field "method" string)
                (field "path" string)
                (field "query" $t-opt-string)
                (field "headers" $t-list-header)
                (field "body" $t-list-u8)
                (field "caller-subject" $t-opt-string)
                (field "caller-scheme" $t-opt-string)
            ))
            (export "plugin-request" (type $plugin-request (eq $t-plugin-request)))
            (type $t-plugin-response (record
                (field "status" u16)
                (field "headers" $t-list-header)
                (field "body" $t-list-u8)
            ))
            (export "plugin-response" (type $plugin-response (eq $t-plugin-response)))
            (type $t-plugin-error (record
                (field "status" u16)
                (field "code" string)
                (field "message" string)
            ))
            (export "plugin-error" (type $plugin-error (eq $t-plugin-error)))
        ))
        (import "kastron:plugin/host-api@1.0.0" (instance $host-api
            (export "now-unix-ms" (func (result u64)))
        ))
        (alias export $types "plugin-request" (type $plugin-request))
        (alias export $types "plugin-response" (type $plugin-response))
        (alias export $types "plugin-error" (type $plugin-error))
        (type $handle-result (result $plugin-response (error $plugin-error)))
        (alias export $host-api "now-unix-ms" (func $host-now))
        (core func $lower-now (canon lower (func $host-now)))
        (core module $m
            (import "host" "now" (func $now (result i64)))
            (memory (export "memory") 1)
            (global $heap (mut i32) (i32.const 16384))
            (func (export "realloc") (param i32 i32 i32 i32) (result i32)
                (local $ptr i32)
                (local.set $ptr (global.get $heap))
                (global.set $heap (i32.add (local.get $ptr) (i32.const 64)))
                (local.get $ptr)
            )
            (data (i32.const 1024) "zero")
            (data (i32.const 1040) "live")
            (func (export "handle") (param i32) (result i32)
                (i32.store8 (i32.const 3072) (i32.const 0))
                (i32.store16 (i32.const 3076) (i32.const 200))
                (i32.store (i32.const 3080) (i32.const 0))
                (i32.store (i32.const 3084) (i32.const 0))
                (if (i64.eq (call $now) (i64.const 0))
                    (then
                        (i32.store (i32.const 3088) (i32.const 1024))
                        (i32.store (i32.const 3092) (i32.const 4))
                    )
                    (else
                        (i32.store (i32.const 3088) (i32.const 1040))
                        (i32.store (i32.const 3092) (i32.const 4))
                    )
                )
                (i32.const 3072)
            )
        )
        (core instance $inst (instantiate $m
            (with "host" (instance (export "now" (func $lower-now))))
        ))
        (func (export "handle") (param "req" $plugin-request) (result $handle-result)
            (canon lift (core func $inst "handle") (memory $inst "memory") (realloc (func $inst "realloc")))
        )
    )"#;
    Bytes::from(wat::parse_str(wat).expect("valid wat"))
}

fn component_calling_kv_with_key(key: &str) -> Bytes {
    let len = key.len();
    let wat = format!(
        r#"(component
        (import "kastron:plugin/types@1.0.0" (instance $types
            (type $t-header (record (field "name" string) (field "value" string)))
            (export "header" (type $header (eq $t-header)))
            (type $t-list-header (list $header))
            (type $t-list-u8 (list u8))
            (type $t-opt-string (option string))
            (type $t-plugin-request (record
                (field "method" string)
                (field "path" string)
                (field "query" $t-opt-string)
                (field "headers" $t-list-header)
                (field "body" $t-list-u8)
                (field "caller-subject" $t-opt-string)
                (field "caller-scheme" $t-opt-string)
            ))
            (export "plugin-request" (type $plugin-request (eq $t-plugin-request)))
            (type $t-plugin-response (record
                (field "status" u16)
                (field "headers" $t-list-header)
                (field "body" $t-list-u8)
            ))
            (export "plugin-response" (type $plugin-response (eq $t-plugin-response)))
            (type $t-plugin-error (record
                (field "status" u16)
                (field "code" string)
                (field "message" string)
            ))
            (export "plugin-error" (type $plugin-error (eq $t-plugin-error)))
            (type $t-host-error (variant
                (case "permission-denied" string)
                (case "quota-exceeded" string)
                (case "invalid-argument" string)
                (case "timeout")
                (case "cancelled")
                (case "upstream-failed" string)
            ))
            (export "host-error" (type $host-error (eq $t-host-error)))
        ))
        (alias export $types "plugin-request" (type $plugin-request))
        (alias export $types "plugin-response" (type $plugin-response))
        (alias export $types "plugin-error" (type $plugin-error))
        (alias export $types "host-error" (type $host-error))
        (type $handle-result (result $plugin-response (error $plugin-error)))
        (import "kastron:plugin/host-api@1.0.0" (instance $host-api
            (alias outer 1 $host-error (type $h-error))
            (type $h-list-u8 (list u8))
            (type $h-opt-bytes (option $h-list-u8))
            (export "kv-get" (func (param "key" string) (result (result $h-opt-bytes (error $h-error)))))
        ))
        (alias export $host-api "kv-get" (func $host-kv-get))
        (core module $mem-mod
            (memory (export "memory") 1)
            (global $heap (mut i32) (i32.const 16384))
            (func (export "realloc") (param i32 i32 i32 i32) (result i32)
                (local $ptr i32)
                (local.set $ptr (global.get $heap))
                (global.set $heap (i32.add (local.get $ptr) (i32.const 128)))
                (local.get $ptr)
            )
        )
        (core instance $mem-inst (instantiate $mem-mod))
        (alias core export $mem-inst "memory" (core memory $mem))
        (alias core export $mem-inst "realloc" (core func $realloc))
        (core func $lower-kv-get (canon lower (func $host-kv-get) (memory $mem) (realloc $realloc)))
        (core module $m
            (import "env" "memory" (memory 1))
            (import "host" "kv-get" (func $kv_get (param i32 i32 i32)))
            (data (i32.const 1024) "{key}")
            (func (export "handle") (param i32) (result i32)
                (local $tag i32)
                (call $kv_get (i32.const 1024) (i32.const {len}) (i32.const 2048))
                (i32.store8 (i32.const 3072) (i32.const 0))
                (i32.store (i32.const 3080) (i32.const 0))
                (i32.store (i32.const 3084) (i32.const 0))
                (i32.store (i32.const 3088) (i32.const 0))
                (i32.store (i32.const 3092) (i32.const 0))
                (if (i32.eq (i32.load8_u (i32.const 2048)) (i32.const 0))
                    (then (i32.store16 (i32.const 3076) (i32.const 200)))
                    (else
                        (local.set $tag (i32.load8_u (i32.const 2052)))
                        ;; host-error variant: 0=permission-denied -> 403, 2=invalid-argument -> 400
                        (if (i32.eq (local.get $tag) (i32.const 2))
                            (then (i32.store16 (i32.const 3076) (i32.const 400)))
                            (else (i32.store16 (i32.const 3076) (i32.const 403)))
                        )
                    )
                )
                (i32.const 3072)
            )
        )
        (core instance $inst (instantiate $m
            (with "env" (instance (export "memory" (memory $mem))))
            (with "host" (instance (export "kv-get" (func $lower-kv-get))))
        ))
        (func (export "handle") (param "req" $plugin-request) (result $handle-result)
            (canon lift (core func $inst "handle") (memory $mem) (realloc $realloc))
        )
    )"#
    );
    Bytes::from(wat::parse_str(&wat).expect("valid wat"))
}

struct InspectHttpProvider {
    seen_calls: Arc<AtomicUsize>,
    response_status: u16,
}

impl HostIoProvider for InspectHttpProvider {
    fn kv_get<'a>(
        &'a self,
        _key: &'a str,
        _max_value_bytes: usize,
    ) -> HostIoFuture<'a, Option<Bytes>> {
        Box::pin(async { Ok(None) })
    }

    fn http_call(&self, req: HostHttpRequest) -> HostIoFuture<'_, HostHttpResponse> {
        let seen = Arc::clone(&self.seen_calls);
        let status = self.response_status;
        Box::pin(async move {
            assert!(!req.target.resolved_addrs.is_empty());
            assert!(!req.target.follow_redirects);
            assert!(req.max_response_bytes > 0);
            seen.fetch_add(1, Ordering::AcqRel);
            Ok(HostHttpResponse {
                status,
                headers: vec![],
                body: Bytes::from_static(b"ok"),
            })
        })
    }
}

#[tokio::test]
async fn shutdown_keeps_epoch_running_until_spinning_guest_drains() {
    let mut cfg = WasmRuntimeConfig::default();
    cfg.limits.epoch_tick_interval = Duration::from_millis(5);
    cfg.limits.default_invocation_timeout = Duration::from_secs(10);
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

    let rt = runtime.clone();
    let task = tokio::spawn(async move {
        rt.invoke("spin", WasmInvokeInput::new("GET", "/spin"))
            .await
    });

    // 等到纯 CPU 自旋 Guest 实际进入活跃状态
    for _ in 0..200 {
        if runtime.stats().active_invocations == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert_eq!(runtime.stats().active_invocations, 1);

    // 触发停机与排空：Epoch 线程必须持续运行直至自旋 Guest 被取消中断，不能死锁
    let drained = runtime.shutdown_and_drain(Duration::from_secs(2)).await;
    assert!(drained, "spinning guest must drain cleanly during shutdown");

    let res = task.await.expect("join");
    assert!(matches!(res, Err(WasmError::Cancelled)));
    assert_eq!(runtime.stats().active_invocations, 0);
}

#[tokio::test]
async fn generational_registration_handles_isolate_same_logical_name_and_sha() {
    let runtime = WasmRuntime::new(WasmRuntimeConfig::default()).expect("runtime");
    let kv_v1 = Arc::new(InMemoryKvHostProvider::from_pairs([("cfg:key", "gen-v1")]));
    let kv_v2 = Arc::new(InMemoryKvHostProvider::from_pairs([("cfg:key", "gen-v2")]));

    let mut caps = PluginCapabilities::deny_all();
    caps.allowed_kv_prefixes.push("cfg:".to_string());

    let h1 = runtime
        .compile_and_register_handle(
            "shared-plugin",
            host_kv_get_component(),
            TenantTrustLevel::TrustedInProcess,
            caps.clone(),
            kv_v1,
        )
        .await
        .expect("v1 handle");

    let h2 = runtime
        .compile_and_register_handle(
            "shared-plugin",
            host_kv_get_component(),
            TenantTrustLevel::TrustedInProcess,
            caps,
            kv_v2,
        )
        .await
        .expect("v2 handle");

    assert_ne!(h1.id(), h2.id());
    assert_eq!(h1.sha256(), h2.sha256());
    // 同 SHA-256 共享 1 份编译产物，但有 2 个独立代际注册
    assert_eq!(runtime.stats().cached_components, 1);
    assert_eq!(runtime.stats().registered_plugins, 2);

    let r1 = runtime
        .invoke_by_registration(h1.id(), WasmInvokeInput::new("GET", "/"))
        .await
        .expect("v1 invoke");
    let r2 = runtime
        .invoke_by_registration(h2.id(), WasmInvokeInput::new("GET", "/"))
        .await
        .expect("v2 invoke");
    assert_eq!(r1.body, Bytes::from_static(b"gen-v1"));
    assert_eq!(r2.body, Bytes::from_static(b"gen-v2"));

    // 释放旧代句柄，绝不能影响新代（同逻辑名 + 同 SHA）
    let h1_id = h1.id();
    drop(h1);
    assert!(!runtime.has_registration(h1_id));
    assert!(runtime.has_registration(h2.id()));
    assert_eq!(runtime.stats().cached_components, 1);
    assert_eq!(runtime.stats().registered_plugins, 1);

    let r2_after = runtime
        .invoke_by_registration(h2.id(), WasmInvokeInput::new("GET", "/"))
        .await
        .expect("v2 still healthy");
    assert_eq!(r2_after.body, Bytes::from_static(b"gen-v2"));

    drop(h2);
    assert_eq!(runtime.stats().cached_components, 0);
    assert_eq!(runtime.stats().cached_component_bytes, 0);
    assert_eq!(runtime.stats().registered_plugins, 0);
    runtime.shutdown();
}

#[tokio::test]
async fn compile_timeout_retains_permit_until_blocking_task_exits_and_bounds_queue() {
    let mut cfg = WasmRuntimeConfig::default();
    cfg.limits.max_concurrent_compiles = 1;
    cfg.limits.max_compile_wait_queue = 1;
    cfg.limits.compile_timeout = Duration::from_millis(60);
    let runtime = WasmRuntime::new(cfg).expect("runtime");

    let entered = Arc::new(Notify::new());
    let release = Arc::new(Barrier::new(2));
    let entered_obs = Arc::clone(&entered);
    let release_obs = Arc::clone(&release);
    runtime.set_compile_observer(Some(Arc::new(move |_| {
        entered_obs.notify_waiters();
        release_obs.wait();
    })));

    let entered_wait = entered.notified();
    let rt1 = runtime.clone();
    let t1 = tokio::spawn(async move {
        rt1.compile_and_register(
            "c1",
            stateful_counter_component(),
            TenantTrustLevel::TrustedInProcess,
            PluginCapabilities::deny_all(),
            Arc::new(NoopHostIoProvider),
        )
        .await
    });

    entered_wait.await;
    assert_eq!(runtime.stats().active_compiles, 1);

    // c1 即将超时，但其后台 Cranelift 线程仍被 barrier 卡住，许可必须仍被占用
    let err1 = t1.await.expect("join").expect_err("c1 timeout");
    assert!(matches!(err1, WasmError::CompileTimeout { .. }));
    assert_eq!(
        runtime.stats().active_compiles,
        1,
        "permit must remain held until blocking thread exits"
    );

    // 第二个不同组件进入编译等待队列（容量=1），第三个立即 503 Overloaded
    let rt2 = runtime.clone();
    let t2 = tokio::spawn(async move {
        rt2.compile_and_register(
            "c2",
            infinite_loop_component(),
            TenantTrustLevel::TrustedInProcess,
            PluginCapabilities::deny_all(),
            Arc::new(NoopHostIoProvider),
        )
        .await
    });
    for _ in 0..50 {
        if runtime.stats().queued_compiles == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert_eq!(runtime.stats().queued_compiles, 1);

    let err3 = runtime
        .compile_and_register(
            "c3",
            host_kv_get_component(),
            TenantTrustLevel::TrustedInProcess,
            PluginCapabilities::deny_all(),
            Arc::new(NoopHostIoProvider),
        )
        .await
        .expect_err("compile wait queue full");
    assert!(matches!(err3, WasmError::Overloaded { .. }));
    assert_eq!(
        err3.into_kastron_error().status(),
        StatusCode::SERVICE_UNAVAILABLE
    );

    // 放行 c1 后台线程并取消观察器，确认排空归零
    runtime.set_compile_observer(None);
    release.wait();
    let _ = t2.await;
    for _ in 0..50 {
        if runtime.stats().active_compiles == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(runtime.stats().active_compiles, 0);
    assert_eq!(runtime.stats().queued_compiles, 0);
    runtime.shutdown();
}

#[tokio::test]
async fn outbound_http_rejects_private_dns_and_allows_public_resolved_target() {
    let private_dns = Arc::new(StaticDnsResolver::new().with_record(
        "allowed.example",
        vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))],
    ));
    let rt_private =
        WasmRuntime::with_dns_resolver(WasmRuntimeConfig::default(), private_dns).expect("rt");
    let seen_private = Arc::new(AtomicUsize::new(0));
    let mut caps = PluginCapabilities::deny_all();
    caps.allow_host_http = true;
    caps.allowed_http_hosts.push("allowed.example".to_string());

    rt_private
        .compile_and_register(
            "http-private",
            host_http_call_component(),
            TenantTrustLevel::TrustedInProcess,
            caps.clone(),
            Arc::new(InspectHttpProvider {
                seen_calls: Arc::clone(&seen_private),
                response_status: 200,
            }),
        )
        .await
        .expect("compiled");

    // 域名解析到 127.0.0.1 时，宿主在进入 provider 前即拒绝，fixture 收到 host-error 后 trap
    let err = rt_private
        .invoke("http-private", WasmInvokeInput::new("GET", "/"))
        .await
        .expect_err("private ip must be rejected");
    assert!(matches!(err, WasmError::GuestTrap { .. }));
    assert_eq!(seen_private.load(Ordering::Acquire), 0);
    rt_private.shutdown();

    // 解析到公网 IP 且上游返回合法 200 时放行，provider 收到已校验地址与禁止重定向标志
    let public_dns = Arc::new(StaticDnsResolver::new().with_record(
        "allowed.example",
        vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
    ));
    let rt_public =
        WasmRuntime::with_dns_resolver(WasmRuntimeConfig::default(), public_dns).expect("rt");
    let seen_public = Arc::new(AtomicUsize::new(0));
    rt_public
        .compile_and_register(
            "http-public",
            host_http_call_component(),
            TenantTrustLevel::TrustedInProcess,
            caps,
            Arc::new(InspectHttpProvider {
                seen_calls: Arc::clone(&seen_public),
                response_status: 200,
            }),
        )
        .await
        .expect("compiled");

    let out = rt_public
        .invoke("http-public", WasmInvokeInput::new("GET", "/"))
        .await
        .expect("public http call allowed");
    assert_eq!(out.status, StatusCode::OK);
    assert_eq!(seen_public.load(Ordering::Acquire), 1);
    rt_public.shutdown();
}

#[tokio::test]
async fn kv_syntax_distinguishes_invalid_argument_from_permission_denied() {
    assert!(validate_kv_key("cfg/app:v1").is_ok());
    assert!(validate_kv_key("cfg/../secret").is_err());
    assert!(validate_kv_key("/leading").is_err());
    assert!(validate_kv_key("a//b").is_err());
    assert!(validate_kv_key("bad\\slash").is_err());
    assert!(validate_kv_key("bad%2fenc").is_err());
    assert!(validate_kv_prefix("cfg/").is_ok());
    assert!(validate_kv_prefix("../bad").is_err());

    let runtime = WasmRuntime::new(WasmRuntimeConfig::default()).expect("runtime");
    let mut caps = PluginCapabilities::deny_all();
    caps.allowed_kv_prefixes.push("cfg/".to_string());

    runtime
        .compile_and_register(
            "kv-malformed",
            component_calling_kv_with_key("cfg/../secret"),
            TenantTrustLevel::TrustedInProcess,
            caps.clone(),
            Arc::new(NoopHostIoProvider),
        )
        .await
        .expect("compiled");
    let malformed = runtime
        .invoke("kv-malformed", WasmInvokeInput::new("GET", "/"))
        .await
        .expect("guest mapped invalid-argument");
    assert_eq!(malformed.status, StatusCode::BAD_REQUEST);

    runtime
        .compile_and_register(
            "kv-unauth",
            component_calling_kv_with_key("other/key"),
            TenantTrustLevel::TrustedInProcess,
            caps,
            Arc::new(NoopHostIoProvider),
        )
        .await
        .expect("compiled");
    let denied = runtime
        .invoke("kv-unauth", WasmInvokeInput::new("GET", "/"))
        .await
        .expect("guest mapped permission-denied");
    assert_eq!(denied.status, StatusCode::FORBIDDEN);
    runtime.shutdown();
}

#[tokio::test]
async fn exact_wit_version_clock_contract_and_pooling_validation() {
    // 1. Pooling 槽位小于 max_concurrent_invocations 必须配置校验失败
    let bad_pool_cfg = WasmRuntimeConfig {
        limits: WasmResourceLimits {
            max_concurrent_invocations: 8,
            ..WasmResourceLimits::default()
        },
        allocation_strategy: AllocationStrategy::Pooling(PoolingConfig {
            total_component_instances: 4,
            ..PoolingConfig::default()
        }),
        ..WasmRuntimeConfig::default()
    };
    assert!(matches!(
        WasmRuntime::new(bad_pool_cfg),
        Err(WasmError::InvalidConfig(_))
    ));

    // 2. 精确 WIT 版本校验：拒绝 @1.0.1
    let runtime = WasmRuntime::new(WasmRuntimeConfig::default()).expect("runtime");
    let ver_err = runtime
        .compile_and_register(
            "bad-ver",
            component_importing_bad_wit_version(),
            TenantTrustLevel::TrustedInProcess,
            PluginCapabilities::deny_all(),
            Arc::new(NoopHostIoProvider),
        )
        .await
        .expect_err("must reject @1.0.1");
    assert!(matches!(ver_err, WasmError::LinkFailed { .. }));

    // 3. now-unix-ms 未授权返回 0，授权后返回非 0
    runtime
        .compile_and_register(
            "clock-denied",
            component_reading_clock_and_returning_status(),
            TenantTrustLevel::TrustedInProcess,
            PluginCapabilities::deny_all(),
            Arc::new(NoopHostIoProvider),
        )
        .await
        .expect("compiled");
    let out0 = runtime
        .invoke("clock-denied", WasmInvokeInput::new("GET", "/"))
        .await
        .expect("ok");
    assert_eq!(out0.body, Bytes::from_static(b"zero"));

    let mut clock_caps = PluginCapabilities::deny_all();
    clock_caps.allow_clock = true;
    runtime
        .compile_and_register(
            "clock-allowed",
            component_reading_clock_and_returning_status(),
            TenantTrustLevel::TrustedInProcess,
            clock_caps,
            Arc::new(NoopHostIoProvider),
        )
        .await
        .expect("compiled");
    let out1 = runtime
        .invoke("clock-allowed", WasmInvokeInput::new("GET", "/"))
        .await
        .expect("ok");
    assert_eq!(out1.body, Bytes::from_static(b"live"));

    runtime.shutdown();
}
