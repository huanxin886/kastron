use kastron_plugin_wasm::WasmResourceLimits;

use crate::ceiling::{
    LocalCapabilityCeiling, enforce_ceiling, is_http_target_allowed_by_plan,
    kv_key_matches_boundary_prefix,
};
use crate::error::DeployError;
use crate::trust::{
    ARTIFACT_MANIFEST_VERSION, ArtifactManifest, DEPLOYMENT_AUTH_VERSION, DeployAction,
    DeploymentAuthorization, DeploymentScope, RequestedCapabilities, RequestedLimits,
    SUPPORTED_WIT_INTERFACE, hex_encode_lower, sha256_bytes,
};

fn base_manifest(caps: RequestedCapabilities) -> ArtifactManifest {
    ArtifactManifest {
        manifest_version: ARTIFACT_MANIFEST_VERSION,
        artifact_id: "orders".to_string(),
        artifact_version: "1.2.0".to_string(),
        artifact_sha256: hex_encode_lower(&sha256_bytes(b"component")),
        artifact_size_bytes: 4096,
        wit_interface: SUPPORTED_WIT_INTERFACE.to_string(),
        requested_capabilities: caps,
        requested_limits: RequestedLimits {
            max_memory_bytes: 2 * 1024 * 1024,
            max_invocation_timeout_ms: 1000,
            max_host_io_calls: 4,
            max_host_alloc_bytes: 256 * 1024,
            max_log_entries: 10,
            max_log_bytes: 2048,
        },
        issued_at_unix_secs: 100,
        expires_at_unix_secs: 1000,
    }
}

fn base_auth(
    env: &str,
    node_group: &str,
    manifest: &ArtifactManifest,
    effective_capabilities: Option<RequestedCapabilities>,
) -> DeploymentAuthorization {
    DeploymentAuthorization {
        auth_version: DEPLOYMENT_AUTH_VERSION,
        scope: DeploymentScope::new(env, node_group, "orders").unwrap(),
        deploy_seq: 1,
        action: DeployAction::Activate {
            artifact_sha256: manifest.artifact_sha256.clone(),
            manifest_sha256: manifest.manifest_digest_hex().unwrap(),
            probe_path: "/health".to_string(),
            probe_expected_status: 200,
        },
        effective_capabilities,
        issued_at_unix_secs: 100,
        expires_at_unix_secs: 500,
    }
}

#[test]
fn enforces_valid_narrowed_capabilities_and_strict_kv_http_helpers() {
    let mut c = LocalCapabilityCeiling::restrictive("prod", "cn-east").unwrap();
    c.allow_log = true;
    c.allow_clock = true;
    c.allowed_kv_prefixes = vec!["orders".into()];
    c.allowed_http_hosts = vec!["api.example.com".into(), "pay.example.com:8443".into()];

    let m = base_manifest(RequestedCapabilities {
        allow_log: true,
        allow_clock: true,
        allowed_kv_prefixes: vec!["orders".into()],
        allow_host_http: true,
        allowed_http_hosts: vec!["API.EXAMPLE.COM".into(), "pay.example.com:8443".into()],
        ..RequestedCapabilities::deny_all()
    });
    let narrowed = RequestedCapabilities {
        allow_log: true,
        allowed_kv_prefixes: vec!["orders/read".into()],
        allow_host_http: true,
        allowed_http_hosts: vec!["api.example.com".into()],
        ..RequestedCapabilities::deny_all()
    };

    let plan = enforce_ceiling(&m, &base_auth("prod", "cn-east", &m, Some(narrowed)), &c).unwrap();
    assert!(plan.capabilities.allow_log && !plan.capabilities.allow_clock);
    assert_eq!(plan.capabilities.allowed_kv_prefixes, vec!["orders/read"]);
    assert_eq!(
        plan.capabilities.allowed_http_hosts,
        vec!["api.example.com"]
    );
    assert!(kv_key_matches_boundary_prefix("orders/read", "orders"));
    assert!(!kv_key_matches_boundary_prefix("orders2", "orders"));
    assert!(is_http_target_allowed_by_plan(
        "https",
        "api.example.com",
        443,
        &plan.capabilities.allowed_http_hosts
    ));
    assert!(!is_http_target_allowed_by_plan(
        "http",
        "api.example.com",
        443,
        &plan.capabilities.allowed_http_hosts
    ));
}

#[test]
fn rejects_manifest_ceiling_breach_port_narrowing_redirects_and_unfulfillable_limits() {
    let mut c = LocalCapabilityCeiling::restrictive("prod", "cn-east").unwrap();
    c.allowed_kv_prefixes = vec!["tenant/a".into()];
    c.allowed_http_hosts = vec!["api.example.com".into()];
    let deny = RequestedCapabilities::deny_all;

    // 1. 清单本身越过 ceiling（即使授权收窄为 deny_all）也必须 fail-closed 拒签。
    let over = base_manifest(RequestedCapabilities {
        allow_log: true,
        ..deny()
    });
    assert!(matches!(
        enforce_ceiling(
            &over,
            &base_auth("prod", "cn-east", &over, Some(deny())),
            &c
        ),
        Err(DeployError::CapabilityCeilingExceeded(_))
    ));

    // 2. 无端口白名单不可收窄为显式 `:443`；allow_redirects=true 永远拒绝。
    for caps in [
        RequestedCapabilities {
            allow_host_http: true,
            allowed_http_hosts: vec!["api.example.com:443".into()],
            ..deny()
        },
        RequestedCapabilities {
            allow_host_http: true,
            allowed_http_hosts: vec!["api.example.com".into()],
            allow_redirects: true,
            ..deny()
        },
    ] {
        let m = base_manifest(caps);
        assert!(matches!(
            enforce_ceiling(&m, &base_auth("prod", "cn-east", &m, None), &c),
            Err(DeployError::CapabilityCeilingExceeded(_))
        ));
    }

    // 3. 0 日志配额同步收紧 allow_log=false；超出 base 运行时承载能力拒绝激活。
    c.allow_log = true;
    let mut zero_log = base_manifest(RequestedCapabilities {
        allow_log: true,
        ..deny()
    });
    zero_log.requested_limits.max_log_entries = 0;
    let plan = enforce_ceiling(
        &zero_log,
        &base_auth("prod", "cn-east", &zero_log, None),
        &c,
    )
    .unwrap();
    assert!(!plan.capabilities.allow_log);

    let small_base = WasmResourceLimits {
        max_memory_bytes: 1024 * 1024,
        ..WasmResourceLimits::default()
    };
    assert!(matches!(
        plan.limits.apply_to_runtime_limits(&small_base),
        Err(DeployError::CapabilityCeilingExceeded(_))
    ));
}
