//! Kastron M6 WIT 零堆分配指针别名 OOM 放大拦截、超长 `PluginError` 限制与默认端口白名单约束集成测试（W3c）。

#![forbid(unsafe_code)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use http::StatusCode;
use kastron_plugin_wasm::{
    AllocationStrategy, HostIoProvider, NoopHostIoProvider, PluginCapabilities, TenantTrustLevel,
    WasmError, WasmInvokeInput, WasmResourceLimits, WasmRuntime, WasmRuntimeConfig,
};

use common::{
    CountingHttpProvider, aliased_http_call_headers_component, aliased_response_headers_component,
    host_http_call_component, oversized_plugin_error_component, test_public_dns,
};

/// W3c：WIT `list<header>` 指针别名 OOM 放大零堆分配预检拦截（`handle` 返回 + `http-call`）+ 超长 `PluginError` 拦截 + 无端口白名单拒非默认端口。
#[tokio::test]
async fn w3c_wit_pointer_aliasing_oom_amplification_plugin_error_cap_and_default_port_policy() {
    let limits = WasmResourceLimits {
        max_headers: 64,
        max_header_bytes: 16 * 1024,
        max_host_io_calls: 4,
        ..WasmResourceLimits::default()
    };
    let runtime = WasmRuntime::with_dns_resolver(
        WasmRuntimeConfig {
            allocation_strategy: AllocationStrategy::OnDemand,
            limits,
            allow_response_set_cookie: false,
        },
        test_public_dns(&["allowed.example"]),
    )
    .expect("init w3c runtime");

    let noop: Arc<dyn HostIoProvider> = Arc::new(NoopHostIoProvider);
    let http_provider = Arc::new(CountingHttpProvider {
        calls: AtomicUsize::new(0),
    });

    // 1. `handle` 返回路径：32 个别名条目（<= max_headers=64），每个指向同一 4 KiB 线性内存片，
    //    逻辑总字节 131 KiB >> max_header_bytes(16 KiB)，必须在拷贝至宿主堆前毫秒级拦截返 `502`！
    runtime
        .compile_and_register(
            "alias-resp-bytes",
            aliased_response_headers_component(32, 4096),
            TenantTrustLevel::TrustedInProcess,
            PluginCapabilities::deny_all(),
            Arc::clone(&noop),
        )
        .await
        .expect("register alias-resp-bytes");

    // 1024 个别名条目（>> max_headers=64），O(1) 条数预检即拦截返 `502`。
    runtime
        .compile_and_register(
            "alias-resp-count",
            aliased_response_headers_component(1024, 4096),
            TenantTrustLevel::TrustedInProcess,
            PluginCapabilities::deny_all(),
            Arc::clone(&noop),
        )
        .await
        .expect("register alias-resp-count");

    let t0 = Instant::now();
    let resp_bytes_err = runtime
        .invoke("alias-resp-bytes", WasmInvokeInput::new("GET", "/"))
        .await
        .expect_err("aliased response headers exceeding max_header_bytes must be rejected");
    assert!(matches!(
        resp_bytes_err,
        WasmError::ResponseLimitExceeded {
            kind: "header_bytes",
            ..
        }
    ));
    assert_eq!(
        resp_bytes_err.into_kastron_error().status(),
        StatusCode::BAD_GATEWAY
    );
    assert!(t0.elapsed() < Duration::from_secs(1));

    let resp_count_err = runtime
        .invoke("alias-resp-count", WasmInvokeInput::new("GET", "/"))
        .await
        .expect_err("aliased response headers exceeding max_headers must be rejected");
    assert!(matches!(
        resp_count_err,
        WasmError::ResponseLimitExceeded {
            kind: "headers",
            ..
        }
    ));
    assert_eq!(
        resp_count_err.into_kastron_error().status(),
        StatusCode::BAD_GATEWAY
    );

    // 2. `http-call` 路径：32 个指针别名头（131 KiB）与 512 个指针别名头均在零堆分配预检处拒收，绝不触达 `HostIoProvider`！
    let portless_caps = PluginCapabilities {
        allow_host_http: true,
        allowed_http_hosts: vec!["allowed.example".to_string()],
        ..PluginCapabilities::deny_all()
    };
    runtime
        .compile_and_register(
            "alias-http-bytes",
            aliased_http_call_headers_component("https://allowed.example/ok", 32, 4096),
            TenantTrustLevel::TrustedInProcess,
            portless_caps.clone(),
            Arc::clone(&http_provider) as Arc<dyn HostIoProvider>,
        )
        .await
        .expect("register alias-http-bytes");
    runtime
        .compile_and_register(
            "alias-http-count",
            aliased_http_call_headers_component("https://allowed.example/ok", 512, 4096),
            TenantTrustLevel::TrustedInProcess,
            portless_caps.clone(),
            Arc::clone(&http_provider) as Arc<dyn HostIoProvider>,
        )
        .await
        .expect("register alias-http-count");

    let http_bytes_out = runtime
        .invoke("alias-http-bytes", WasmInvokeInput::new("GET", "/"))
        .await
        .expect("alias http bytes handled");
    assert!(
        matches!(
            http_bytes_out.status,
            StatusCode::BAD_REQUEST | StatusCode::TOO_MANY_REQUESTS
        ),
        "unexpected status for aliased http headers: {}",
        http_bytes_out.status
    );

    let http_count_out = runtime
        .invoke("alias-http-count", WasmInvokeInput::new("GET", "/"))
        .await
        .expect("alias http count handled");
    assert!(
        matches!(
            http_count_out.status,
            StatusCode::BAD_REQUEST | StatusCode::TOO_MANY_REQUESTS
        ),
        "unexpected status for aliased http header count: {}",
        http_count_out.status
    );
    assert_eq!(
        http_provider.calls.load(Ordering::Acquire),
        0,
        "aliased OOM amplification http-call must never reach HostIoProvider"
    );

    // 3. 超长 `PluginError::message`（4096B >> 1024B 硬上限）在零堆分配预检阶段被拦截返 `502`。
    runtime
        .compile_and_register(
            "big-plugin-err",
            oversized_plugin_error_component(4096),
            TenantTrustLevel::TrustedInProcess,
            PluginCapabilities::deny_all(),
            noop,
        )
        .await
        .expect("register big-plugin-err");
    let big_err = runtime
        .invoke("big-plugin-err", WasmInvokeInput::new("GET", "/"))
        .await
        .expect_err("oversized PluginError must be rejected");
    assert!(matches!(
        big_err,
        WasmError::ResponseLimitExceeded { .. } | WasmError::HostQuotaExceeded { .. }
    ));
    assert_eq!(
        big_err.into_kastron_error().status(),
        StatusCode::BAD_GATEWAY
    );

    // 4. 无端口白名单 `"allowed.example"` 仅放行 scheme 默认端口（https=443），必须拒绝非默认端口 `:8443`；
    //    显式配置 `"allowed.example:8443"` 时则合法放行！
    runtime
        .compile_and_register(
            "non-default-port-denied",
            host_http_call_component("https://allowed.example:8443/api", 1),
            TenantTrustLevel::TrustedInProcess,
            portless_caps,
            Arc::clone(&http_provider) as Arc<dyn HostIoProvider>,
        )
        .await
        .expect("register non-default-port-denied");
    runtime
        .compile_and_register(
            "non-default-port-allowed",
            host_http_call_component("https://allowed.example:8443/api", 1),
            TenantTrustLevel::TrustedInProcess,
            PluginCapabilities {
                allow_host_http: true,
                allowed_http_hosts: vec!["allowed.example:8443".to_string()],
                ..PluginCapabilities::deny_all()
            },
            Arc::clone(&http_provider) as Arc<dyn HostIoProvider>,
        )
        .await
        .expect("register non-default-port-allowed");

    let port_denied = runtime
        .invoke("non-default-port-denied", WasmInvokeInput::new("GET", "/"))
        .await
        .expect("non-default port handled");
    assert_eq!(port_denied.status, StatusCode::FORBIDDEN);
    assert_eq!(port_denied.body.as_ref(), b"permission-denied");
    assert_eq!(
        http_provider.calls.load(Ordering::Acquire),
        0,
        "portless allowlist must block non-default port before HostIoProvider"
    );

    let port_allowed = runtime
        .invoke("non-default-port-allowed", WasmInvokeInput::new("GET", "/"))
        .await
        .expect("explicit host:port must succeed");
    assert_eq!(port_allowed.status, StatusCode::OK);
    assert_eq!(http_provider.calls.load(Ordering::Acquire), 1);

    runtime.shutdown();
}
