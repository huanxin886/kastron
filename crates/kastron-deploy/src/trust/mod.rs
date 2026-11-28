//! TUF 风格本地独立信任根、规范化序列化与双签名验签子模块。

pub mod canonical;
pub mod keys;
pub mod verify;

pub use canonical::{
    DOMAIN_ARTIFACT_MANIFEST_V1, DOMAIN_AUTHORIZATION_DIGEST_V1,
    DOMAIN_DEPLOYMENT_AUTHORIZATION_V1, canonical_json_bytes, constant_time_eq_32,
    constant_time_eq_hex32, constant_time_eq_hex32_pair, domain_separated_payload,
    hex_decode_lower_fixed, hex_encode_lower, sha256_bytes,
};
pub use keys::{
    DEFAULT_MAX_ARTIFACT_TTL_SECS, DEFAULT_MAX_AUTH_TTL_SECS, DEFAULT_MAX_CLOCK_SKEW_SECS,
    EnvelopeSignature, KeyId, LocalTrustRoot, MAX_SIGNATURES_PER_ENVELOPE, RoleKeySet,
    TrustClockPolicy, is_canonical_ed25519_encoding, parse_verifying_key_hex, validate_time_window,
    validate_verifying_key_strong, verify_threshold_signatures,
};
pub use verify::{
    ARTIFACT_MANIFEST_VERSION, ArtifactManifest, DEPLOYMENT_AUTH_VERSION, DeployAction,
    DeploymentAuthorization, DeploymentScope, RequestedCapabilities, RequestedLimits,
    SUPPORTED_WIT_INTERFACE, SignedArtifactManifest, SignedDeploymentAuthorization,
    VerifiedArtifact, VerifiedAuthorization, sign_artifact_manifest, sign_deployment_authorization,
    verify_artifact_binding, verify_artifact_manifest, verify_authorization_time_window,
    verify_deployment_authorization, verify_deployment_authorization_signature_only,
};
