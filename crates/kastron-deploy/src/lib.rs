//! Kastron M7 `kastron-deploy`：签名远程发布、独立本地信任根、能力上限与崩溃可恢复生命周期日志。
//!
//! 本 crate 全量强制 `#![forbid(unsafe_code)]` 且兼容 MSRV 1.85.0。
//! 远端发布输入仅接受原始 WASM Component 二进制，严禁调用任何 `Component::deserialize*`。

#![forbid(unsafe_code)]

pub mod agent;
pub mod ceiling;
pub mod error;
pub mod journal;
pub mod trust;

pub use agent::{
    ActiveSlotInfo, AgentRecoverySummary, BoundaryEnforcingHostIoProvider,
    DEFAULT_DEPLOY_ENDPOINT_PATH, DEFAULT_MAX_ACTIVE_SCOPES, DEFAULT_MAX_SCOPE_LOCKS,
    DEFAULT_PROBE_TIMEOUT, DeployAgent, DeployAgentConfig, DeployRequest, DeployWorkerHandler,
    DeployWorkerHandlerConfig, HARD_MAX_ACTIVE_SCOPES, HARD_MAX_PROBE_TIMEOUT, ProbeOutcome,
    QuarantinedScope, run_activation_probe,
};

pub use ceiling::{
    DEFAULT_MAX_RETAINED_ARTIFACTS, DEFAULT_MAX_STAGING_BYTES, EffectiveLimits,
    EnforcedDeploymentPlan, HARD_MAX_RETAINED_ARTIFACTS, HARD_MAX_STAGING_BYTES,
    LocalCapabilityCeiling, enforce_ceiling, enforce_scope_ceiling,
    ensure_capabilities_not_widened, is_http_target_allowed_by_plan,
    kv_key_matches_boundary_prefix, parse_canonical_http_host,
    validate_requested_capabilities_syntax,
};
pub use error::{DeployError, DeployResult};
pub use journal::{
    ArtifactManifestRef, ArtifactPinGuard, ArtifactRetentionTiers, ArtifactStagingStore,
    CommitPhase, CommittedRecord, DEFAULT_MAX_COMMITTED_HISTORY, DEFAULT_MAX_ROLLBACK_TARGETS,
    DeployJournalStore, DeployOutcome, DeployReceipt, MAX_STORED_MANIFEST_BYTES,
    ModuleRuntimeState, PendingDeployRecord, RolledBackTransaction, RunningScopeRecord,
    SCOPE_JOURNAL_SCHEMA_VERSION, ScopeJournalState, SequenceDecision, StagedArtifactGuard,
    StartupRecoveryReport, StoredArtifactRecord, WASM_COMPONENT_MAGIC, WASM_CORE_MODULE_MAGIC,
    validate_raw_wasm_component_bytes,
};
pub use trust::{
    ARTIFACT_MANIFEST_VERSION, ArtifactManifest, DEFAULT_MAX_ARTIFACT_TTL_SECS,
    DEFAULT_MAX_AUTH_TTL_SECS, DEFAULT_MAX_CLOCK_SKEW_SECS, DEPLOYMENT_AUTH_VERSION,
    DOMAIN_ARTIFACT_MANIFEST_V1, DOMAIN_AUTHORIZATION_DIGEST_V1,
    DOMAIN_DEPLOYMENT_AUTHORIZATION_V1, DeployAction, DeploymentAuthorization, DeploymentScope,
    EnvelopeSignature, KeyId, LocalTrustRoot, MAX_SIGNATURES_PER_ENVELOPE, RequestedCapabilities,
    RequestedLimits, RoleKeySet, SUPPORTED_WIT_INTERFACE, SignedArtifactManifest,
    SignedDeploymentAuthorization, TrustClockPolicy, VerifiedArtifact, VerifiedAuthorization,
    canonical_json_bytes, constant_time_eq_32, constant_time_eq_hex32, constant_time_eq_hex32_pair,
    domain_separated_payload, hex_decode_lower_fixed, hex_encode_lower,
    is_canonical_ed25519_encoding, parse_verifying_key_hex, sha256_bytes, sign_artifact_manifest,
    sign_deployment_authorization, validate_time_window, validate_verifying_key_strong,
    verify_artifact_binding, verify_artifact_manifest, verify_authorization_time_window,
    verify_deployment_authorization, verify_deployment_authorization_signature_only,
    verify_threshold_signatures,
};
