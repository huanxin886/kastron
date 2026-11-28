use std::collections::BTreeSet;

use ed25519_dalek::SigningKey;
use tempfile::tempdir;

use crate::error::DeployError;
use crate::journal::{
    ArtifactStagingStore, WASM_COMPONENT_MAGIC, validate_raw_wasm_component_bytes,
};
use crate::trust::{
    ARTIFACT_MANIFEST_VERSION, ArtifactManifest, RequestedCapabilities, RequestedLimits,
    SUPPORTED_WIT_INTERFACE, SignedArtifactManifest, hex_encode_lower, sha256_bytes,
    sign_artifact_manifest,
};

fn make_component(tag: &[u8]) -> Vec<u8> {
    let mut out = WASM_COMPONENT_MAGIC.to_vec();
    out.extend_from_slice(tag);
    out
}

fn make_signed_manifest(wasm: &[u8], version: &str) -> SignedArtifactManifest {
    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let manifest = ArtifactManifest {
        manifest_version: ARTIFACT_MANIFEST_VERSION,
        artifact_id: "mod-a".to_string(),
        artifact_version: version.to_string(),
        artifact_sha256: hex_encode_lower(&sha256_bytes(wasm)),
        artifact_size_bytes: wasm.len() as u64,
        wit_interface: SUPPORTED_WIT_INTERFACE.to_string(),
        requested_capabilities: RequestedCapabilities::deny_all(),
        requested_limits: RequestedLimits {
            max_memory_bytes: 1024 * 1024,
            max_invocation_timeout_ms: 500,
            max_host_io_calls: 0,
            max_host_alloc_bytes: 64 * 1024,
            max_log_entries: 0,
            max_log_bytes: 0,
        },
        issued_at_unix_secs: 100,
        expires_at_unix_secs: 1000,
    };
    sign_artifact_manifest(manifest, &[&sk]).unwrap()
}

#[test]
fn rejects_non_component_and_enforces_pin_quota_and_immutable_manifests() {
    validate_raw_wasm_component_bytes(&make_component(b"ok")).unwrap();
    let core_module = wat::parse_str("(module)").unwrap();
    assert!(matches!(
        validate_raw_wasm_component_bytes(&core_module),
        Err(DeployError::InvalidWasmComponent(_))
    ));
    assert!(matches!(
        validate_raw_wasm_component_bytes(b"\x7fELF\x02\x01\x01\x00xxxx"),
        Err(DeployError::InvalidWasmComponent(_))
    ));

    let dir = tempdir().unwrap();
    let store = ArtifactStagingStore::open(dir.path(), 4096, 8192, 2).unwrap();
    assert!(matches!(
        ArtifactStagingStore::open(dir.path(), 4096, 8192, 2),
        Err(DeployError::StoreLocked(_))
    ));

    // 同一份 WASM 对应两份不同版本清单时，按 manifest_sha256 独立不可变存储互不覆盖。
    let w1 = make_component(b"v1-shared-bytes");
    let m1_a = make_signed_manifest(&w1, "1.0.0");
    let m1_b = make_signed_manifest(&w1, "1.0.1");
    let (r1_a, pin1_a) = store
        .commit_staged(
            store.stage_raw_component(&w1).unwrap(),
            &m1_a,
            &BTreeSet::new(),
        )
        .unwrap();
    let (r1_b, _pin1_b) = store
        .commit_staged(
            store.stage_raw_component(&w1).unwrap(),
            &m1_b,
            &BTreeSet::new(),
        )
        .unwrap();
    assert_eq!(r1_a.sha256_hex, r1_b.sha256_hex);
    assert_ne!(r1_a.manifest_sha256_hex, r1_b.manifest_sha256_hex);
    assert!(store.has_artifact_pair(&r1_a.sha256_hex, &r1_a.manifest_sha256_hex));
    assert!(store.has_artifact_pair(&r1_b.sha256_hex, &r1_b.manifest_sha256_hex));

    // 2 个保留槽全被 pin 占满，第 3 个新制品必须 fail-closed 返回 StagingQuotaExceeded。
    let w2 = make_component(b"v2-pinned");
    let m2 = make_signed_manifest(&w2, "2.0.0");
    let (r2, pin2) = store
        .commit_staged(
            store.stage_raw_component(&w2).unwrap(),
            &m2,
            &BTreeSet::new(),
        )
        .unwrap();

    let w3 = make_component(b"v3-overflow");
    let m3 = make_signed_manifest(&w3, "3.0.0");
    assert!(matches!(
        store.commit_staged(
            store.stage_raw_component(&w3).unwrap(),
            &m3,
            &BTreeSet::new()
        ),
        Err(DeployError::StagingQuotaExceeded { .. })
    ));

    // 释放 w2 的 pin 后再提交 w3，应自动回收 w2 而保护被 pin1_a 固定的 w1。
    drop(pin2);
    let (r3, _pin3) = store
        .commit_staged(
            store.stage_raw_component(&w3).unwrap(),
            &m3,
            &BTreeSet::new(),
        )
        .unwrap();
    assert_eq!(r3.pruned_artifacts, vec![r2.sha256_hex]);
    assert!(store.has_artifact_pair(&r1_a.sha256_hex, &r1_a.manifest_sha256_hex));

    // load_artifact_pair 返回内容与 Pin 守卫，并校验限长与双摘要。
    let (loaded_wasm, loaded_man, _load_pin) = store
        .load_artifact_pair(&r1_a.sha256_hex, &r1_a.manifest_sha256_hex)
        .unwrap();
    assert_eq!(loaded_wasm, w1);
    assert_eq!(loaded_man.manifest.artifact_version, "1.0.0");
    drop(pin1_a);
}

#[test]
fn tiered_retention_evicts_oldest_soft_rollback_targets_and_orphan_manifests() {
    use crate::journal::{ArtifactManifestRef, ArtifactRetentionTiers};

    let dir = tempdir().unwrap();
    let store = ArtifactStagingStore::open(dir.path(), 4096, 8192, 2).unwrap();

    // 连续落地 v1 -> v2 -> v3，v1 为最老软保留、v2 为硬保护活跃版本，上限 2 时淘汰 v1 及孤儿 manifest。
    let w1 = make_component(b"tier-v1");
    let m1 = make_signed_manifest(&w1, "1.0.0");
    let (r1, p1) = store
        .commit_staged_tiered(
            store.stage_raw_component(&w1).unwrap(),
            &m1,
            &ArtifactRetentionTiers::default(),
        )
        .unwrap();
    drop(p1);
    let ref1 = ArtifactManifestRef::new(&r1.sha256_hex, &r1.manifest_sha256_hex);

    let w2 = make_component(b"tier-v2");
    let m2 = make_signed_manifest(&w2, "2.0.0");
    let mut tiers = ArtifactRetentionTiers {
        hard_protected: BTreeSet::from([ref1.clone()]),
        soft_ordered_oldest_first: Vec::new(),
    };
    let (r2, p2) = store
        .commit_staged_tiered(store.stage_raw_component(&w2).unwrap(), &m2, &tiers)
        .unwrap();
    drop(p2);
    let ref2 = ArtifactManifestRef::new(&r2.sha256_hex, &r2.manifest_sha256_hex);

    // 切流后 v2 成为硬保护，v1 降级为软保留；升级 v3 时应滚动淘汰 v1 及其孤儿 .manifest.json！
    tiers = ArtifactRetentionTiers {
        hard_protected: BTreeSet::from([ref2.clone()]),
        soft_ordered_oldest_first: vec![ref1.clone()],
    };
    let w3 = make_component(b"tier-v3");
    let m3 = make_signed_manifest(&w3, "3.0.0");
    let (r3, _p3) = store
        .commit_staged_tiered(store.stage_raw_component(&w3).unwrap(), &m3, &tiers)
        .unwrap();

    assert_eq!(r3.pruned_artifacts, vec![r1.sha256_hex.clone()]);
    assert!(!store.has_artifact_pair(&r1.sha256_hex, &r1.manifest_sha256_hex));
    assert!(!store.has_manifest(&r1.manifest_sha256_hex));
    assert!(store.has_artifact_pair(&r2.sha256_hex, &r2.manifest_sha256_hex));
    assert!(store.has_artifact_pair(&r3.sha256_hex, &r3.manifest_sha256_hex));
}
