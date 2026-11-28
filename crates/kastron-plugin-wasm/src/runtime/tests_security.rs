use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::time::Duration;

use bytes::Bytes;
use http::StatusCode;
use tokio::sync::Notify;

use crate::config::{PluginCapabilities, TenantTrustLevel, WasmRuntimeConfig};
use crate::error::WasmError;
use crate::host::{DnsResolveFuture, DnsResolver, HostIoError, NoopHostIoProvider};
use crate::runtime::test_fixtures::{
    host_http_call_component, infinite_loop_component, stateful_counter_component,
};
use crate::runtime::{WasmInvokeInput, WasmRuntime};

/// 构造在 `handle` 返回路径实施指针别名 OOM 放大的恶意组件：
/// 线性内存仅 64 KiB，但在偏移 4096 处构造 `header_count` 条 `header`，
/// 全部指向偏移 1024 处同一段 2048 字节的 ASCII 数据，企图放大为 `header_count * 4096` 字节。
fn aliased_response_headers_component(header_count: u32) -> Bytes {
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
        ))
        (alias export $types "plugin-request" (type $plugin-request))
        (alias export $types "plugin-response" (type $plugin-response))
        (alias export $types "plugin-error" (type $plugin-error))
        (type $handle-result (result $plugin-response (error $plugin-error)))
        (core module $m
            (memory (export "memory") 2)
            (global $heap (mut i32) (i32.const 65536))
            (func (export "realloc") (param i32 i32 i32 i32) (result i32)
                (local $ptr i32)
                (local.set $ptr (global.get $heap))
                (global.set $heap (i32.add (local.get $ptr) (i32.const 128)))
                (local.get $ptr)
            )
            (func (export "handle") (param i32) (result i32)
                (local $i i32)
                (local $entry i32)
                ;; 在偏移 1024 填充 2048 字节 'a'
                (local.set $i (i32.const 0))
                (loop $fill
                    (i32.store8 (i32.add (i32.const 1024) (local.get $i)) (i32.const 97))
                    (local.set $i (i32.add (local.get $i) (i32.const 1)))
                    (br_if $fill (i32.lt_u (local.get $i) (i32.const 2048)))
                )
                ;; 在偏移 4096 写入 header_count 条别名 header（每条 16 字节，全部指向同一 2048 字节）
                (local.set $i (i32.const 0))
                (loop $hdrs
                    (local.set $entry (i32.add (i32.const 4096) (i32.mul (local.get $i) (i32.const 16))))
                    (i32.store (local.get $entry) (i32.const 1024))
                    (i32.store (i32.add (local.get $entry) (i32.const 4)) (i32.const 2048))
                    (i32.store (i32.add (local.get $entry) (i32.const 8)) (i32.const 1024))
                    (i32.store (i32.add (local.get $entry) (i32.const 12)) (i32.const 2048))
                    (local.set $i (i32.add (local.get $i) (i32.const 1)))
                    (br_if $hdrs (i32.lt_u (local.get $i) (i32.const {header_count})))
                )
                (i32.store8 (i32.const 256) (i32.const 0))
                (i32.store16 (i32.const 260) (i32.const 200))
                (i32.store (i32.const 264) (i32.const 4096))
                (i32.store (i32.const 268) (i32.const {header_count}))
                (i32.store (i32.const 272) (i32.const 0))
                (i32.store (i32.const 276) (i32.const 0))
                (i32.const 256)
            )
        )
        (core instance $inst (instantiate $m))
        (func (export "handle") (param "req" $plugin-request) (result $handle-result)
            (canon lift (core func $inst "handle") (memory $inst "memory") (realloc (func $inst "realloc")))
        )
    )"#
    );
    Bytes::from(wat::parse_str(&wat).expect("valid aliased response wat"))
}

/// 构造返回超长 `plugin-error.message`（4096 字节 > 1024 上限）的组件。
fn oversized_plugin_error_component() -> Bytes {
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
        (alias export $types "plugin-request" (type $plugin-request))
        (alias export $types "plugin-response" (type $plugin-response))
        (alias export $types "plugin-error" (type $plugin-error))
        (type $handle-result (result $plugin-response (error $plugin-error)))
        (core module $m
            (memory (export "memory") 1)
            (global $heap (mut i32) (i32.const 16384))
            (func (export "realloc") (param i32 i32 i32 i32) (result i32)
                (local $ptr i32)
                (local.set $ptr (global.get $heap))
                (global.set $heap (i32.add (local.get $ptr) (i32.const 128)))
                (local.get $ptr)
            )
            (data (i32.const 1024) "bad_req")
            (func (export "handle") (param i32) (result i32)
                (local $i i32)
                (local.set $i (i32.const 0))
                (loop $fill
                    (i32.store8 (i32.add (i32.const 2048) (local.get $i)) (i32.const 120))
                    (local.set $i (i32.add (local.get $i) (i32.const 1)))
                    (br_if $fill (i32.lt_u (local.get $i) (i32.const 4096)))
                )
                (i32.store8 (i32.const 256) (i32.const 1))
                (i32.store16 (i32.const 260) (i32.const 400))
                (i32.store (i32.const 264) (i32.const 1024))
                (i32.store (i32.const 268) (i32.const 7))
                (i32.store (i32.const 272) (i32.const 2048))
                (i32.store (i32.const 276) (i32.const 4096))
                (i32.const 256)
            )
        )
        (core instance $inst (instantiate $m))
        (func (export "handle") (param "req" $plugin-request) (result $handle-result)
            (canon lift (core func $inst "handle") (memory $inst "memory") (realloc (func $inst "realloc")))
        )
    )"#;
    Bytes::from(wat::parse_str(wat).expect("valid error wat"))
}

struct CountingDnsResolver {
    calls: Arc<AtomicUsize>,
}

impl DnsResolver for CountingDnsResolver {
    fn resolve<'a>(&'a self, _host: &'a str, port: u16) -> DnsResolveFuture<'a> {
        let calls = Arc::clone(&self.calls);
        Box::pin(async move {
            calls.fetch_add(1, Ordering::AcqRel);
            Ok::<_, HostIoError>(vec![SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                port,
            )])
        })
    }
}

#[tokio::test]
async fn zero_alloc_wit_lift_blocks_aliased_header_amplification_and_oversized_plugin_error() {
    let runtime = WasmRuntime::new(WasmRuntimeConfig::default()).expect("runtime");

    // 1. count=2048 > max_headers(64): O(1) 纳秒拦截
    runtime
        .compile_and_register(
            "alias-many",
            aliased_response_headers_component(2048),
            TenantTrustLevel::TrustedInProcess,
            PluginCapabilities::deny_all(),
            Arc::new(NoopHostIoProvider),
        )
        .await
        .expect("compiled");
    let err_many = runtime
        .invoke("alias-many", WasmInvokeInput::new("GET", "/"))
        .await
        .expect_err("must reject excessive header count");
    assert!(matches!(
        err_many,
        WasmError::ResponseLimitExceeded {
            kind: "headers",
            size: 2048,
            ..
        }
    ));
    assert_eq!(
        err_many.into_kastron_error().status(),
        StatusCode::BAD_GATEWAY
    );

    // 2. count=16 <= 64 但每条指向 2048+2048=4096 字节（总计 64 KiB > 16 KiB）：逐条借用累计拦截
    runtime
        .compile_and_register(
            "alias-bytes",
            aliased_response_headers_component(16),
            TenantTrustLevel::TrustedInProcess,
            PluginCapabilities::deny_all(),
            Arc::new(NoopHostIoProvider),
        )
        .await
        .expect("compiled");
    let err_bytes = runtime
        .invoke("alias-bytes", WasmInvokeInput::new("GET", "/"))
        .await
        .expect_err("must reject aliased header byte amplification");
    assert!(matches!(
        err_bytes,
        WasmError::ResponseLimitExceeded {
            kind: "header_bytes",
            ..
        }
    ));

    // 3. 超长 PluginError.message 被拦截映射 502
    runtime
        .compile_and_register(
            "big-err",
            oversized_plugin_error_component(),
            TenantTrustLevel::TrustedInProcess,
            PluginCapabilities::deny_all(),
            Arc::new(NoopHostIoProvider),
        )
        .await
        .expect("compiled");
    let err_msg = runtime
        .invoke("big-err", WasmInvokeInput::new("GET", "/"))
        .await
        .expect_err("must reject oversized plugin error message");
    assert!(matches!(
        err_msg,
        WasmError::ResponseLimitExceeded {
            kind: "error_message",
            ..
        }
    ));
    assert_eq!(
        err_msg.into_kastron_error().status(),
        StatusCode::BAD_GATEWAY
    );
    runtime.shutdown();
}

#[tokio::test]
async fn http_call_charges_io_quota_before_dns_lookup() {
    let mut cfg = WasmRuntimeConfig::default();
    cfg.limits.max_host_io_calls = 0;
    let dns_calls = Arc::new(AtomicUsize::new(0));
    let resolver = Arc::new(CountingDnsResolver {
        calls: Arc::clone(&dns_calls),
    });
    let runtime = WasmRuntime::with_dns_resolver(cfg, resolver).expect("runtime");

    let mut caps = PluginCapabilities::deny_all();
    caps.allow_host_http = true;
    caps.allowed_http_hosts.push("allowed.example".to_string());

    runtime
        .compile_and_register(
            "dns-zero-quota",
            host_http_call_component(),
            TenantTrustLevel::TrustedInProcess,
            caps,
            Arc::new(NoopHostIoProvider),
        )
        .await
        .expect("compiled");

    let _ = runtime
        .invoke("dns-zero-quota", WasmInvokeInput::new("GET", "/"))
        .await
        .expect_err("zero io quota rejects http_call");
    assert_eq!(
        dns_calls.load(Ordering::Acquire),
        0,
        "DNS resolver must never be invoked when host_io_calls quota is exhausted"
    );
    runtime.shutdown();
}

#[test]
fn portless_http_host_allowlist_only_permits_default_scheme_ports() {
    let mut caps = PluginCapabilities::deny_all();
    caps.allow_host_http = true;
    caps.allowed_http_hosts.push("api.example.com".to_string());
    caps.allowed_http_hosts
        .push("custom.example.com:8443".to_string());

    // 无端口白名单仅允许默认端口（http=80, https=443）
    assert!(caps.is_http_url_allowed("https://api.example.com/v1"));
    assert!(caps.is_http_url_allowed("https://api.example.com:443/v1"));
    assert!(caps.is_http_url_allowed("http://api.example.com/v1"));
    assert!(caps.is_http_url_allowed("http://api.example.com:80/v1"));
    assert!(!caps.is_http_url_allowed("https://api.example.com:8443/v1"));
    assert!(!caps.is_http_url_allowed("http://api.example.com:8080/v1"));

    // 显式 host:port 仅匹配该端口
    assert!(caps.is_http_url_allowed("https://custom.example.com:8443/v1"));
    assert!(!caps.is_http_url_allowed("https://custom.example.com/v1"));
    assert!(!caps.is_http_url_allowed("https://custom.example.com:9443/v1"));
}

#[tokio::test]
async fn singleflight_follower_promotes_when_leader_cancels_before_start() {
    let mut cfg = WasmRuntimeConfig::default();
    cfg.limits.max_concurrent_compiles = 1;
    cfg.limits.max_compile_wait_queue = 4;
    cfg.limits.compile_timeout = Duration::from_secs(5);
    let runtime = WasmRuntime::new(cfg).expect("runtime");

    // 先用 c_blocker 占满唯一编译槽位
    let blocker_entered = Arc::new(Notify::new());
    let blocker_release = Arc::new(Barrier::new(2));
    let entered_obs = Arc::clone(&blocker_entered);
    let release_obs = Arc::clone(&blocker_release);
    let first_only = Arc::new(AtomicUsize::new(0));
    runtime.set_compile_observer(Some(Arc::new(move |_| {
        if first_only.fetch_add(1, Ordering::AcqRel) == 0 {
            entered_obs.notify_waiters();
            release_obs.wait();
        }
    })));

    let wait_entered = blocker_entered.notified();
    let rt_b = runtime.clone();
    let blocker_task = tokio::spawn(async move {
        rt_b.compile_and_register(
            "blocker",
            infinite_loop_component(),
            TenantTrustLevel::TrustedInProcess,
            PluginCapabilities::deny_all(),
            Arc::new(NoopHostIoProvider),
        )
        .await
    });
    wait_entered.await;

    // Leader（等待信号量中）和 Follower（singleflight 等待中）并发编译同一组件
    let shared_bytes = stateful_counter_component();
    let rt_l = runtime.clone();
    let bytes_l = shared_bytes.clone();
    let leader_task = tokio::spawn(async move {
        rt_l.compile_and_register(
            "sf-leader",
            bytes_l,
            TenantTrustLevel::TrustedInProcess,
            PluginCapabilities::deny_all(),
            Arc::new(NoopHostIoProvider),
        )
        .await
    });
    for _ in 0..50 {
        if runtime.stats().queued_compiles >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }

    let rt_f = runtime.clone();
    let follower_task = tokio::spawn(async move {
        rt_f.compile_and_register(
            "sf-follower",
            shared_bytes,
            TenantTrustLevel::TrustedInProcess,
            PluginCapabilities::deny_all(),
            Arc::new(NoopHostIoProvider),
        )
        .await
    });
    // 等待 Follower 进入 queued_compiles（同时验证 Follower 字节计入排队队列）
    for _ in 0..50 {
        if runtime.stats().queued_compiles >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert_eq!(runtime.stats().queued_compiles, 2);
    assert!(runtime.stats().queued_compile_bytes > 0);

    // 强制中止等待中的 Leader，放行 blocker；Follower 必须自动晋升为新 Leader 并成功完成注册！
    leader_task.abort();
    let _ = leader_task.await;
    runtime.set_compile_observer(None);
    blocker_release.wait();

    let _ = blocker_task
        .await
        .expect("blocker join")
        .expect("blocker ok");
    let follower_handle = follower_task
        .await
        .expect("follower join")
        .expect("follower must promote and succeed");
    assert_eq!(follower_handle.plugin_id, "sf-follower");
    assert_eq!(runtime.stats().queued_compiles, 0);
    assert_eq!(runtime.stats().queued_compile_bytes, 0);
    runtime.shutdown();
}
