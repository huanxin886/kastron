//! D1：本地独立信任根、TUF 2-of-3 双角色验签、防篡改、时钟策略、
//! 原始 WASM Component 硬校验、本地能力上限防提权以及真实 WASM 执行配额与边界拦截验收测试。

#![forbid(unsafe_code)]

mod common;

use std::sync::Arc;

use bytes::Bytes;
use kastron_deploy::{
    BoundaryEnforcingHostIoProvider, DeployAction, DeployAgentConfig, DeployError, DeployRequest,
    DeploymentScope, LocalTrustRoot, RequestedCapabilities, RoleKeySet, enforce_ceiling,
    enforce_scope_ceiling, hex_encode_lower, sha256_bytes, sign_artifact_manifest,
    sign_deployment_authorization, validate_raw_wasm_component_bytes, verify_artifact_binding,
    verify_artifact_manifest, verify_deployment_authorization,
};
use kastron_plugin_wasm::{
    HostHttpRequest, HostIoError, HostIoProvider, InMemoryKvHostProvider, NoopHostIoProvider,
    PluginCapabilities, ValidatedHttpTarget, WasmInvokeInput,
};

use common::{
    DEFAULT_ENV, DEFAULT_MODULE_ID, DEFAULT_NODE_GROUP, TestTrustSuite,
    conditional_memory_grow_component, core_wasm_module_bytes, fake_cwasm_elf_bytes,
    host_kv_get_component, host_log_component, now_unix_secs, spawn_test_agent,
    spawn_test_agent_with_host_io, static_status_component,
};

#[test]
fn d1_tuf_2_of_3_threshold_duplicate_signers_and_role_isolation() {
    let suite = TestTrustSuite::new();
    let trust = suite.trust_root();
    let now = now_unix_secs();
    let wasm = static_status_component(200, "v1");
    let manifest = suite.build_manifest(DEFAULT_MODULE_ID, "1.0.0", &wasm, now);

    // 正常 2-of-3 双签名通过。
    let signed_manifest = suite.sign_manifest(manifest.clone());
    let verified_art =
        verify_artifact_manifest(&trust, &signed_manifest, &wasm, now).expect("2-of-3 passes");
    assert_eq!(verified_art.verified_signers.len(), 2);

    // 仅 1 把有效密钥签名 -> 硬拒。
    let single_sig = suite.sign_manifest_with(manifest.clone(), &[0]);
    assert!(matches!(
        verify_artifact_manifest(&trust, &single_sig, &wasm, now),
        Err(DeployError::SignatureVerificationFailed(_))
    ));

    // 同一发布者重复签名两次绝不计作 2 票 -> 硬拒。
    let dup_sig = suite.sign_manifest_with(manifest.clone(), &[0, 0]);
    assert!(matches!(
        verify_artifact_manifest(&trust, &dup_sig, &wasm, now),
        Err(DeployError::SignatureVerificationFailed(_))
    ));

    // 角色隔离：部署授权者私钥不能签署制品清单。
    let wrong_role_manifest = sign_artifact_manifest(
        manifest.clone(),
        &[&suite.auth_keys[0], &suite.auth_keys[1]],
    )
    .expect("sign with wrong role");
    assert!(matches!(
        verify_artifact_manifest(&trust, &wrong_role_manifest, &wasm, now),
        Err(DeployError::SignatureVerificationFailed(_))
    ));

    // 角色隔离：制品发布者私钥不能签署部署授权。
    let auth = suite.build_auth(
        suite.default_scope(),
        1,
        TestTrustSuite::activate_action(&manifest),
        now,
    );
    let wrong_role_auth =
        sign_deployment_authorization(auth, &[&suite.pub_keys[0], &suite.pub_keys[1]])
            .expect("sign auth with publisher keys");
    assert!(matches!(
        verify_deployment_authorization(&trust, &wrong_role_auth, now),
        Err(DeployError::SignatureVerificationFailed(_))
    ));

    // 信任根构造期禁止两个角色共享同一公钥。
    let overlapping_pubs = RoleKeySet::new(
        1,
        [
            suite.pub_keys[0].verifying_key(),
            suite.auth_keys[0].verifying_key(),
        ],
    )
    .expect("valid set");
    let authorizers = RoleKeySet::new(1, [suite.auth_keys[0].verifying_key()]).expect("valid set");
    assert!(matches!(
        LocalTrustRoot::new(overlapping_pubs, authorizers),
        Err(DeployError::InvalidTrustRoot(_))
    ));
}

#[test]
fn d1_revoked_keys_tampering_manifest_binding_and_module_ownership() {
    let suite = TestTrustSuite::new();
    let mut trust = suite.trust_root();
    let now = now_unix_secs();
    let wasm = static_status_component(200, "v1");
    let manifest = suite.build_manifest(DEFAULT_MODULE_ID, "1.0.0", &wasm, now);
    let signed_manifest_01 = suite.sign_manifest_with(manifest.clone(), &[0, 1]);
    let signed_manifest_12 = suite.sign_manifest_with(manifest.clone(), &[1, 2]);

    // 吊销 pub[0] 后 [0,1] 拒签、[1,2] 通过。
    trust.revoke_key(suite.pub_key_id(0));
    assert!(matches!(
        verify_artifact_manifest(&trust, &signed_manifest_01, &wasm, now),
        Err(DeployError::SignatureVerificationFailed(_))
    ));
    let verified_art = verify_artifact_manifest(&trust, &signed_manifest_12, &wasm, now)
        .expect("unrevoked quorum [1,2] passes");

    // 篡改 WASM 字节 -> 摘要不匹配。
    let mut tampered_wasm = wasm.to_vec();
    tampered_wasm[12] ^= 0x01;
    assert!(matches!(
        verify_artifact_manifest(&trust, &signed_manifest_12, &tampered_wasm, now),
        Err(DeployError::ArtifactDigestMismatch { .. })
    ));

    // 篡改清单摘要绑定（同字节不同 manifest_sha256）-> 硬拒。
    let other_man_sha = hex_encode_lower(&sha256_bytes(b"different-manifest"));
    let mismatch_manifest_auth = suite.sign_auth(suite.build_auth(
        suite.default_scope(),
        2,
        DeployAction::Activate {
            artifact_sha256: manifest.artifact_sha256.clone(),
            manifest_sha256: other_man_sha,
            probe_path: "/healthz".to_string(),
            probe_expected_status: 200,
        },
        now,
    ));
    let verified_mismatch =
        verify_deployment_authorization(&trust, &mismatch_manifest_auth, now).expect("auth valid");
    assert!(matches!(
        verify_artifact_binding(&verified_art, &verified_mismatch),
        Err(DeployError::ArtifactDigestMismatch { .. })
    ));

    // 模块归属绑定：`artifact_id != scope.module_id` -> 硬拒！
    let wrong_module_scope =
        DeploymentScope::new(DEFAULT_ENV, DEFAULT_NODE_GROUP, "other-mod").unwrap();
    let wrong_owner_auth = suite.sign_auth(suite.build_auth(
        wrong_module_scope,
        3,
        TestTrustSuite::activate_action(&manifest),
        now,
    ));
    let verified_wrong_owner =
        verify_deployment_authorization(&trust, &wrong_owner_auth, now).expect("auth valid");
    assert!(matches!(
        verify_artifact_binding(&verified_art, &verified_wrong_owner),
        Err(DeployError::ScopeMismatch { .. })
    ));
}

#[test]
fn d1_clock_skew_expiry_ttl_and_wit_interface_enforced() {
    let suite = TestTrustSuite::new();
    let trust = suite.trust_root();
    let now = now_unix_secs();
    let wasm = static_status_component(200, "v1");

    // 排他过期边界：`now == expires_at` 即已过期。
    let mut at_expiry = suite.build_manifest(DEFAULT_MODULE_ID, "1.0.0", &wasm, now);
    at_expiry.issued_at_unix_secs = now - 600;
    at_expiry.expires_at_unix_secs = now;
    assert!(matches!(
        verify_artifact_manifest(&trust, &suite.sign_manifest(at_expiry), &wasm, now),
        Err(DeployError::MetadataExpired { .. })
    ));

    // 未来时钟偏移超限。
    let mut future_auth = suite.build_auth(suite.default_scope(), 1, DeployAction::Stop {}, now);
    future_auth.issued_at_unix_secs = now + trust.clock_policy.max_clock_skew_secs + 120;
    future_auth.expires_at_unix_secs = future_auth.issued_at_unix_secs + 300;
    assert!(matches!(
        verify_deployment_authorization(&trust, &suite.sign_auth(future_auth), now),
        Err(DeployError::MetadataNotYetValid { .. })
    ));

    // TTL 超限。
    let mut long_ttl = suite.build_auth(suite.default_scope(), 1, DeployAction::Stop {}, now);
    long_ttl.expires_at_unix_secs =
        long_ttl.issued_at_unix_secs + trust.clock_policy.max_auth_ttl_secs + 60;
    assert!(matches!(
        verify_deployment_authorization(&trust, &suite.sign_auth(long_ttl), now),
        Err(DeployError::MetadataTtlExceeded { .. })
    ));

    // WIT 接口版本不匹配。
    let mut bad_wit = suite.build_manifest(DEFAULT_MODULE_ID, "1.0.0", &wasm, now);
    bad_wit.wit_interface = "kastron:plugin/host-api@2.0.0".to_string();
    assert!(matches!(
        verify_artifact_manifest(&trust, &suite.sign_manifest(bad_wit), &wasm, now),
        Err(DeployError::InvalidEnvelope(_))
    ));
}

#[tokio::test]
async fn d1_reject_core_wasm_module_and_precompiled_cwasm_even_when_signed() {
    let suite = TestTrustSuite::new();
    let ceiling = suite.default_ceiling();
    let (_dir, agent) = spawn_test_agent(&suite, ceiling, DeployAgentConfig::default()).await;
    let now = now_unix_secs();

    assert!(matches!(
        validate_raw_wasm_component_bytes(b"MZ\x90\x00\x03\x00\x00\x00"),
        Err(DeployError::InvalidWasmComponent(_))
    ));
    assert!(matches!(
        validate_raw_wasm_component_bytes(&[0xcf, 0xfa, 0xed, 0xfe, 0, 0, 0, 0]),
        Err(DeployError::InvalidWasmComponent(_))
    ));

    for (seq, bad_bytes) in [
        (1u64, core_wasm_module_bytes()),
        (2u64, fake_cwasm_elf_bytes()),
    ] {
        let manifest = suite.build_manifest(DEFAULT_MODULE_ID, "1.0.0", &bad_bytes, now);
        let auth = suite.build_auth(
            suite.default_scope(),
            seq,
            TestTrustSuite::activate_action(&manifest),
            now,
        );
        let req = DeployRequest::activate(
            suite.sign_auth(auth),
            suite.sign_manifest(manifest),
            bad_bytes,
        );
        let err = agent
            .apply_deploy(req)
            .await
            .expect_err("must reject non-component artifact");
        assert!(matches!(err, DeployError::InvalidWasmComponent(_)));
        assert_eq!(agent.staging().current_staging_bytes(), 0);
    }
}

#[test]
fn d1_ceiling_blocks_http_port_narrowing_redirects_and_manifest_escalation() {
    let suite = TestTrustSuite::new();
    let ceiling = suite.default_ceiling();
    let now = now_unix_secs();
    let wasm = static_status_component(200, "v1");
    let base_manifest = suite.build_manifest(DEFAULT_MODULE_ID, "1.0.0", &wasm, now);
    let base_auth = suite.build_auth(
        suite.default_scope(),
        1,
        TestTrustSuite::activate_action(&base_manifest),
        now,
    );

    // 1. 无端口白名单 `api.example.com` 不可收窄为显式 `:443` 或 `:80`（防 M6 放行 http://...:443）。
    for explicit_port in [
        "api.example.com:443",
        "api.example.com:80",
        "api.example.com:8443",
    ] {
        let mut m = base_manifest.clone();
        m.requested_capabilities.allow_host_http = true;
        m.requested_capabilities.allowed_http_hosts = vec![explicit_port.to_string()];
        assert!(matches!(
            enforce_ceiling(&m, &base_auth, &ceiling),
            Err(DeployError::CapabilityCeilingExceeded(_))
        ));
    }

    // 2. 清单合法声明无端口 `api.example.com`，授权试图收窄为显式 `:443` -> 硬拒。
    let mut ok_http_manifest = base_manifest.clone();
    ok_http_manifest.requested_capabilities.allow_host_http = true;
    ok_http_manifest.requested_capabilities.allowed_http_hosts =
        vec!["api.example.com".to_string()];
    let mut bad_narrow_auth = base_auth.clone();
    bad_narrow_auth.effective_capabilities = Some(RequestedCapabilities {
        allow_host_http: true,
        allowed_http_hosts: vec!["api.example.com:443".to_string()],
        ..RequestedCapabilities::deny_all()
    });
    assert!(matches!(
        enforce_ceiling(&ok_http_manifest, &bad_narrow_auth, &ceiling),
        Err(DeployError::CapabilityCeilingExceeded(_))
    ));

    // 3. `allow_redirects: true` 一律 fail-closed 拒绝。
    let mut redirect_manifest = ok_http_manifest.clone();
    redirect_manifest.requested_capabilities.allow_redirects = true;
    assert!(matches!(
        enforce_ceiling(&redirect_manifest, &base_auth, &ceiling),
        Err(DeployError::CapabilityCeilingExceeded(_))
    ));

    // 4. 清单本身越界即使授权收窄也必须 fail-closed 拒签（Critical #1）。
    let mut over_manifest = base_manifest.clone();
    over_manifest.requested_capabilities.allowed_kv_prefixes = vec!["tenant/other".to_string()];
    let mut narrow_to_deny = base_auth.clone();
    narrow_to_deny.effective_capabilities = Some(RequestedCapabilities::deny_all());
    assert!(matches!(
        enforce_ceiling(&over_manifest, &narrow_to_deny, &ceiling),
        Err(DeployError::CapabilityCeilingExceeded(_))
    ));

    // 5. env / node_group 目标不匹配 -> 硬拒。
    let wrong_env = suite.build_auth(
        DeploymentScope::new("staging", DEFAULT_NODE_GROUP, DEFAULT_MODULE_ID).unwrap(),
        1,
        DeployAction::Stop {},
        now,
    );
    assert!(matches!(
        enforce_scope_ceiling(&wrong_env, &ceiling),
        Err(DeployError::CapabilityCeilingExceeded(_))
    ));
}

#[tokio::test]
async fn d1_real_wasm_enforces_memory_io_log_quotas_kv_boundary_and_http_provider() {
    let suite = TestTrustSuite::new();
    let ceiling = suite.default_ceiling();
    let kv = Arc::new(InMemoryKvHostProvider::from_pairs([
        ("tenant/a/ok", Bytes::from_static(b"allowed-value")),
        ("tenant/ab", Bytes::from_static(b"neighbor-secret")),
    ]));
    let (_dir, agent) =
        spawn_test_agent_with_host_io(&suite, ceiling, kv, DeployAgentConfig::default()).await;
    let now = now_unix_secs();

    // A. 真实执行内存上限：申请 128 KiB（2 页），插件尝试 `memory.grow(4)` -> 必须被 Wasm Store 拒绝 trap！
    let scope_mem = DeploymentScope::new(DEFAULT_ENV, DEFAULT_NODE_GROUP, "mem-mod").unwrap();
    let wasm_mem = conditional_memory_grow_component(4);
    let mut m_mem = suite.build_manifest("mem-mod", "1.0.0", &wasm_mem, now);
    m_mem.requested_limits.max_memory_bytes = 128 * 1024;
    let auth_mem = suite.build_auth(
        scope_mem.clone(),
        1,
        TestTrustSuite::activate_action(&m_mem),
        now,
    );
    agent
        .apply_deploy(DeployRequest::activate(
            suite.sign_auth(auth_mem),
            suite.sign_manifest(m_mem),
            wasm_mem,
        ))
        .await
        .expect("activate mem-mod");
    let mem_err = agent
        .invoke_module(
            &scope_mem,
            WasmInvokeInput::new("POST", "/grow").with_body(Bytes::from_static(b"x")),
        )
        .await
        .expect_err("memory.grow beyond approved 128KiB must fail");
    assert!(matches!(mem_err, DeployError::Runtime(_)));

    // B. 真实执行 KV 段边界隔离：获准 `tenant/a` 读 `tenant/a/ok` 返 200，读 `tenant/ab` 必须被拦截返 403！
    let scope_kv_ok = DeploymentScope::new(DEFAULT_ENV, DEFAULT_NODE_GROUP, "kv-ok-mod").unwrap();
    let wasm_kv_ok = host_kv_get_component("tenant/a/ok", 1, true);
    let mut m_kv_ok = suite.build_manifest("kv-ok-mod", "1.0.0", &wasm_kv_ok, now);
    m_kv_ok.requested_capabilities.allowed_kv_prefixes = vec!["tenant/a".to_string()];
    agent
        .apply_deploy(DeployRequest::activate(
            suite.sign_auth(suite.build_auth(
                scope_kv_ok.clone(),
                1,
                TestTrustSuite::activate_action(&m_kv_ok),
                now,
            )),
            suite.sign_manifest(m_kv_ok),
            wasm_kv_ok,
        ))
        .await
        .expect("activate kv-ok-mod");
    let out_ok = agent
        .invoke_module(
            &scope_kv_ok,
            WasmInvokeInput::new("POST", "/read").with_body(Bytes::from_static(b"1")),
        )
        .await
        .expect("read tenant/a/ok");
    assert_eq!(out_ok.status.as_u16(), 200);
    assert_eq!(out_ok.body.as_ref(), b"allowed-value");

    let scope_kv_bad = DeploymentScope::new(DEFAULT_ENV, DEFAULT_NODE_GROUP, "kv-bad-mod").unwrap();
    let wasm_kv_bad = host_kv_get_component("tenant/ab", 1, true);
    let mut m_kv_bad = suite.build_manifest("kv-bad-mod", "1.0.0", &wasm_kv_bad, now);
    m_kv_bad.requested_capabilities.allowed_kv_prefixes = vec!["tenant/a".to_string()];
    agent
        .apply_deploy(DeployRequest::activate(
            suite.sign_auth(suite.build_auth(
                scope_kv_bad.clone(),
                1,
                TestTrustSuite::activate_action(&m_kv_bad),
                now,
            )),
            suite.sign_manifest(m_kv_bad),
            wasm_kv_bad,
        ))
        .await
        .expect("activate kv-bad-mod");
    let out_bad = agent
        .invoke_module(
            &scope_kv_bad,
            WasmInvokeInput::new("POST", "/read").with_body(Bytes::from_static(b"1")),
        )
        .await
        .expect("kv-bad invocation returns sanitized 403");
    assert_eq!(out_bad.status.as_u16(), 403);
    assert_eq!(out_bad.body.as_ref(), b"permission-denied");

    // C. 真实执行 `max_host_io_calls` 配额：批准 2 次，插件调用 3 次 -> 第 3 次返 429 quota-exceeded！
    let scope_io = DeploymentScope::new(DEFAULT_ENV, DEFAULT_NODE_GROUP, "io-quota-mod").unwrap();
    let wasm_io = host_kv_get_component("tenant/a/ok", 3, true);
    let mut m_io = suite.build_manifest("io-quota-mod", "1.0.0", &wasm_io, now);
    m_io.requested_capabilities.allowed_kv_prefixes = vec!["tenant/a".to_string()];
    m_io.requested_limits.max_host_io_calls = 2;
    agent
        .apply_deploy(DeployRequest::activate(
            suite.sign_auth(suite.build_auth(
                scope_io.clone(),
                1,
                TestTrustSuite::activate_action(&m_io),
                now,
            )),
            suite.sign_manifest(m_io),
            wasm_io,
        ))
        .await
        .expect("activate io-quota-mod");
    let out_io = agent
        .invoke_module(
            &scope_io,
            WasmInvokeInput::new("POST", "/io").with_body(Bytes::from_static(b"1")),
        )
        .await
        .expect("io quota invocation");
    assert_eq!(out_io.status.as_u16(), 429);
    assert_eq!(out_io.body.as_ref(), b"quota-exceeded");

    // D. 真实执行 `max_log_entries` 配额：批准 2 条，插件打 3 条 -> 第 3 条返 429 quota-exceeded！
    let scope_log = DeploymentScope::new(DEFAULT_ENV, DEFAULT_NODE_GROUP, "log-quota-mod").unwrap();
    let wasm_log = host_log_component(3);
    let mut m_log = suite.build_manifest("log-quota-mod", "1.0.0", &wasm_log, now);
    m_log.requested_capabilities.allow_log = true;
    m_log.requested_limits.max_log_entries = 2;
    agent
        .apply_deploy(DeployRequest::activate(
            suite.sign_auth(suite.build_auth(
                scope_log.clone(),
                1,
                TestTrustSuite::activate_action(&m_log),
                now,
            )),
            suite.sign_manifest(m_log),
            wasm_log,
        ))
        .await
        .expect("activate log-quota-mod");
    let out_log = agent
        .invoke_module(
            &scope_log,
            WasmInvokeInput::new("POST", "/log").with_body(Bytes::from_static(b"1")),
        )
        .await
        .expect("log quota invocation");
    assert_eq!(out_log.status.as_u16(), 429);
    assert_eq!(out_log.body.as_ref(), b"quota-exceeded");

    // E. 宿主拦截器 HTTP 策略双重校验：阻断 follow_redirects=true 与 `http://api.example.com:443`。
    let caps = PluginCapabilities {
        allow_host_http: true,
        allowed_http_hosts: vec!["api.example.com".to_string()],
        ..PluginCapabilities::deny_all()
    };
    let provider = BoundaryEnforcingHostIoProvider::new(Arc::new(NoopHostIoProvider), &caps);
    let req_redirect = HostHttpRequest {
        method: "GET".to_string(),
        url: "https://api.example.com/v1".to_string(),
        target: ValidatedHttpTarget {
            normalized_url: "https://api.example.com/v1".to_string(),
            scheme: "https".to_string(),
            host: "api.example.com".to_string(),
            port: 443,
            resolved_addrs: Vec::new(),
            follow_redirects: true,
        },
        headers: Vec::new(),
        body: Bytes::new(),
        max_response_bytes: 1024,
    };
    assert!(matches!(
        provider.http_call(req_redirect).await,
        Err(HostIoError::PermissionDenied(_))
    ));
    let req_http_443 = HostHttpRequest {
        method: "GET".to_string(),
        url: "http://api.example.com:443/v1".to_string(),
        target: ValidatedHttpTarget {
            normalized_url: "http://api.example.com:443/v1".to_string(),
            scheme: "http".to_string(),
            host: "api.example.com".to_string(),
            port: 443,
            resolved_addrs: Vec::new(),
            follow_redirects: false,
        },
        headers: Vec::new(),
        body: Bytes::new(),
        max_response_bytes: 1024,
    };
    assert!(matches!(
        provider.http_call(req_http_443).await,
        Err(HostIoError::PermissionDenied(_))
    ));
}

#[test]
fn d1_deterministic_interop_signing_vector() {
    use ed25519_dalek::SigningKey;
    use kastron_deploy::{
        ARTIFACT_MANIFEST_VERSION, ArtifactManifest, DOMAIN_ARTIFACT_MANIFEST_V1,
        DOMAIN_AUTHORIZATION_DIGEST_V1, DOMAIN_DEPLOYMENT_AUTHORIZATION_V1, KeyId,
        RequestedCapabilities, RequestedLimits, SUPPORTED_WIT_INTERFACE, canonical_json_bytes,
    };

    assert_eq!(
        DOMAIN_ARTIFACT_MANIFEST_V1,
        b"KASTRON-DEPLOY-ARTIFACT-MANIFEST-V1\0"
    );
    assert_eq!(
        DOMAIN_DEPLOYMENT_AUTHORIZATION_V1,
        b"KASTRON-DEPLOY-AUTHORIZATION-V1\0"
    );
    assert_eq!(
        DOMAIN_AUTHORIZATION_DIGEST_V1,
        b"KASTRON-DEPLOY-AUTH-DIGEST-V1\0"
    );

    let sk = SigningKey::from_bytes(&[0x11; 32]);
    let vk_hex = hex_encode_lower(sk.verifying_key().as_bytes());
    let key_id = KeyId::from_verifying_key(&sk.verifying_key());
    let manifest = ArtifactManifest {
        manifest_version: ARTIFACT_MANIFEST_VERSION,
        artifact_id: "billing-api".to_string(),
        artifact_version: "1.0.0".to_string(),
        artifact_sha256: "00".repeat(32),
        artifact_size_bytes: 1024,
        wit_interface: SUPPORTED_WIT_INTERFACE.to_string(),
        requested_capabilities: RequestedCapabilities::deny_all(),
        requested_limits: RequestedLimits {
            max_memory_bytes: 8_388_608,
            max_invocation_timeout_ms: 1_000,
            max_host_io_calls: 4,
            max_host_alloc_bytes: 262_144,
            max_log_entries: 16,
            max_log_bytes: 4_096,
        },
        issued_at_unix_secs: 1_700_000_000,
        expires_at_unix_secs: 1_700_003_600,
    };
    let canonical = canonical_json_bytes(&manifest).unwrap();
    let manifest_digest = manifest.manifest_digest_hex().unwrap();
    let payload = manifest.signing_payload().unwrap();
    let payload_sha256 = hex_encode_lower(&sha256_bytes(&payload));
    let signed = sign_artifact_manifest(manifest, &[&sk]).unwrap();
    let sig_hex = &signed.signatures[0].signature_hex;

    assert_eq!(
        vk_hex,
        "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737"
    );
    assert_eq!(
        key_id.as_str(),
        "10ba682c8ad13513971e8b56881aab8bd702bb807796eca81932c735a94d6e6d"
    );
    assert_eq!(
        String::from_utf8(canonical).unwrap(),
        r#"{"artifact_id":"billing-api","artifact_sha256":"0000000000000000000000000000000000000000000000000000000000000000","artifact_size_bytes":1024,"artifact_version":"1.0.0","expires_at_unix_secs":1700003600,"issued_at_unix_secs":1700000000,"manifest_version":1,"requested_capabilities":{"allow_clock":false,"allow_host_http":false,"allow_log":false,"allow_private_ips":false,"allow_redirects":false,"allowed_http_hosts":[],"allowed_kv_prefixes":[]},"requested_limits":{"max_host_alloc_bytes":262144,"max_host_io_calls":4,"max_invocation_timeout_ms":1000,"max_log_bytes":4096,"max_log_entries":16,"max_memory_bytes":8388608},"wit_interface":"kastron:plugin/host-api@1.0.0"}"#
    );
    assert_eq!(
        manifest_digest,
        "f312398f42da5c74121d992cbb2b2355841b2be6e51c2593b41291c70e9fd94c"
    );
    assert_eq!(
        payload_sha256,
        "12a1e0d8751c4e5c21d1e52da119c1194d10b087ed3471e90d90c93cdae173ec"
    );
    assert_eq!(
        sig_hex,
        "31235c3acd19686e42fbee90a28e357bb2a0ccf84861bb2386a5533c9b1535f3b3b9a2ee1fdb2993aeb336e769b68ec574e11ce52a1a2a4e1a527d3482ccc50d"
    );
}
