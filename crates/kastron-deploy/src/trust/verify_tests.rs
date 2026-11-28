use ed25519_dalek::SigningKey;

use crate::error::DeployError;
use crate::trust::{
    ARTIFACT_MANIFEST_VERSION, ArtifactManifest, DEPLOYMENT_AUTH_VERSION, DeployAction,
    DeploymentAuthorization, DeploymentScope, LocalTrustRoot, RequestedCapabilities,
    RequestedLimits, RoleKeySet, SUPPORTED_WIT_INTERFACE, hex_encode_lower, sha256_bytes,
    sign_artifact_manifest, sign_deployment_authorization, verify_artifact_binding,
    verify_artifact_manifest, verify_deployment_authorization,
    verify_deployment_authorization_signature_only,
};

fn sk(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn sample_wasm() -> Vec<u8> {
    let mut bytes = vec![0x00, b'a', b's', b'm', 0x0d, 0x00, 0x01, 0x00];
    bytes.extend_from_slice(b"kastron-test-component-body");
    bytes
}

fn sample_manifest(id: &str, wasm: &[u8], issued: u64, expires: u64) -> ArtifactManifest {
    ArtifactManifest {
        manifest_version: ARTIFACT_MANIFEST_VERSION,
        artifact_id: id.to_string(),
        artifact_version: "1.0.0".to_string(),
        artifact_sha256: hex_encode_lower(&sha256_bytes(wasm)),
        artifact_size_bytes: wasm.len() as u64,
        wit_interface: SUPPORTED_WIT_INTERFACE.to_string(),
        requested_capabilities: RequestedCapabilities::deny_all(),
        requested_limits: RequestedLimits {
            max_memory_bytes: 4 * 1024 * 1024,
            max_invocation_timeout_ms: 1000,
            max_host_io_calls: 4,
            max_host_alloc_bytes: 512 * 1024,
            max_log_entries: 16,
            max_log_bytes: 4096,
        },
        issued_at_unix_secs: issued,
        expires_at_unix_secs: expires,
    }
}

fn sample_auth(
    m: &ArtifactManifest,
    seq: u64,
    issued: u64,
    expires: u64,
) -> DeploymentAuthorization {
    DeploymentAuthorization {
        auth_version: DEPLOYMENT_AUTH_VERSION,
        scope: DeploymentScope::new("prod", "edge-cn", &m.artifact_id).unwrap(),
        deploy_seq: seq,
        action: DeployAction::Activate {
            artifact_sha256: m.artifact_sha256.clone(),
            manifest_sha256: m.manifest_digest_hex().unwrap(),
            probe_path: "/health".to_string(),
            probe_expected_status: 200,
        },
        effective_capabilities: None,
        issued_at_unix_secs: issued,
        expires_at_unix_secs: expires,
    }
}

#[test]
fn binds_module_id_and_manifest_digest_and_splits_signature_vs_time_window() {
    let (p1, p2, a1, a2) = (sk(10), sk(11), sk(20), sk(21));
    let root = LocalTrustRoot::new(
        RoleKeySet::new(2, [p1.verifying_key(), p2.verifying_key()]).unwrap(),
        RoleKeySet::new(2, [a1.verifying_key(), a2.verifying_key()]).unwrap(),
    )
    .unwrap();

    let wasm = sample_wasm();
    let m1 = sample_manifest("billing", &wasm, 1000, 5000);
    let v_art1 = verify_artifact_manifest(
        &root,
        &sign_artifact_manifest(m1.clone(), &[&p1, &p2]).unwrap(),
        &wasm,
        1500,
    )
    .unwrap();

    // 同一份 WASM 字节但不同版本的另一份合法清单，必须被 manifest_sha256 绑定拦下。
    let mut m2 = m1.clone();
    m2.artifact_version = "2.0.0".to_string();
    let v_art2 = verify_artifact_manifest(
        &root,
        &sign_artifact_manifest(m2, &[&p1, &p2]).unwrap(),
        &wasm,
        1500,
    )
    .unwrap();

    let auth = sample_auth(&m1, 1, 1000, 2000);
    let signed_auth = sign_deployment_authorization(auth, &[&a1, &a2]).unwrap();
    let v_auth = verify_deployment_authorization(&root, &signed_auth, 1500).unwrap();
    verify_artifact_binding(&v_art1, &v_auth).unwrap();
    assert!(matches!(
        verify_artifact_binding(&v_art2, &v_auth),
        Err(DeployError::ArtifactDigestMismatch { .. })
    ));

    // 跨 module_id 绑定必须返回 ScopeMismatch。
    let m_other = sample_manifest("other-mod", &wasm, 1000, 5000);
    let v_other = verify_artifact_manifest(
        &root,
        &sign_artifact_manifest(m_other, &[&p1, &p2]).unwrap(),
        &wasm,
        1500,
    )
    .unwrap();
    assert!(matches!(
        verify_artifact_binding(&v_other, &v_auth),
        Err(DeployError::ScopeMismatch { .. })
    ));

    // 过期后：signature_only 仍可通过（供幂等查询/恢复），完整验签拒绝。
    verify_deployment_authorization_signature_only(&root, &signed_auth).unwrap();
    assert!(matches!(
        verify_deployment_authorization(&root, &signed_auth, 2000),
        Err(DeployError::MetadataExpired { .. })
    ));
}

#[test]
fn stop_action_rejects_unknown_fields_and_raw_json_duplicate_keys() {
    let stop_ok: DeployAction = serde_json::from_str(r#"{"type":"stop"}"#).unwrap();
    assert_eq!(stop_ok, DeployAction::Stop {});
    assert!(serde_json::from_str::<DeployAction>(r#"{"type":"stop","extra":1}"#).is_err());

    let dup_scope = r#"{"env":"prod","env":"staging","node_group":"g1","module_id":"m1"}"#;
    assert!(serde_json::from_str::<DeploymentScope>(dup_scope).is_err());
}
