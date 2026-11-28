//! TUF 风格双签名数据结构（`ArtifactManifest` 与 `DeploymentAuthorization`）及其严格验证逻辑。

use std::fmt;

use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};

use crate::ceiling::validate_requested_capabilities_syntax;
use crate::error::{DeployError, DeployResult};
use crate::trust::canonical::{
    DOMAIN_ARTIFACT_MANIFEST_V1, DOMAIN_AUTHORIZATION_DIGEST_V1,
    DOMAIN_DEPLOYMENT_AUTHORIZATION_V1, canonical_json_bytes, constant_time_eq_32,
    constant_time_eq_hex32, domain_separated_payload, hex_decode_lower_fixed, hex_encode_lower,
    sha256_bytes,
};
use crate::trust::keys::{
    EnvelopeSignature, KeyId, LocalTrustRoot, TrustClockPolicy, validate_time_window,
    verify_threshold_signatures,
};

/// 当前支持的制品清单架构版本。
pub const ARTIFACT_MANIFEST_VERSION: u32 = 1;
/// 当前支持的部署授权架构版本。
pub const DEPLOYMENT_AUTH_VERSION: u32 = 1;
/// 当前唯一允许的 M6 WASM Component WIT 宿主接口版本。
pub const SUPPORTED_WIT_INTERFACE: &str = "kastron:plugin/host-api@1.0.0";

/// 制品声明或部署授权收窄所使用的可序列化宿主能力集合。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestedCapabilities {
    pub allow_log: bool,
    pub allow_clock: bool,
    pub allowed_kv_prefixes: Vec<String>,
    pub allow_host_http: bool,
    pub allowed_http_hosts: Vec<String>,
    pub allow_private_ips: bool,
    pub allow_redirects: bool,
}

impl RequestedCapabilities {
    /// 构造默认全拒绝的能力集合。
    pub fn deny_all() -> Self {
        Self::default()
    }
}

/// 制品声明的单次执行资源配额请求。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestedLimits {
    pub max_memory_bytes: u64,
    pub max_invocation_timeout_ms: u64,
    pub max_host_io_calls: u32,
    pub max_host_alloc_bytes: u64,
    pub max_log_entries: u32,
    pub max_log_bytes: u64,
}

impl RequestedLimits {
    /// 校验制品清单声明的资源配额本身非退化（关键预算不可为 0）。
    pub fn validate_nonzero(&self) -> DeployResult<()> {
        for (name, val) in [
            ("max_memory_bytes", self.max_memory_bytes),
            ("max_invocation_timeout_ms", self.max_invocation_timeout_ms),
            ("max_host_alloc_bytes", self.max_host_alloc_bytes),
        ] {
            if val == 0 {
                return Err(DeployError::InvalidEnvelope(format!(
                    "requested_limits.{name} must be > 0"
                )));
            }
        }
        Ok(())
    }
}

/// 由 `artifact_publishers` 签名的制品清单元数据。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactManifest {
    pub manifest_version: u32,
    pub artifact_id: String,
    pub artifact_version: String,
    pub artifact_sha256: String,
    pub artifact_size_bytes: u64,
    pub wit_interface: String,
    pub requested_capabilities: RequestedCapabilities,
    pub requested_limits: RequestedLimits,
    pub issued_at_unix_secs: u64,
    pub expires_at_unix_secs: u64,
}

impl ArtifactManifest {
    /// 校验制品清单静态结构约束（不含签名与时钟）。
    pub fn validate_structure(&self) -> DeployResult<[u8; 32]> {
        if self.manifest_version != ARTIFACT_MANIFEST_VERSION {
            return Err(DeployError::InvalidEnvelope(format!(
                "unsupported manifest_version {}, expected {ARTIFACT_MANIFEST_VERSION}",
                self.manifest_version
            )));
        }
        kastron_plugin_wasm::validate_plugin_id(&self.artifact_id).map_err(|err| {
            DeployError::InvalidEnvelope(format!(
                "invalid artifact_id `{}`: {err}",
                self.artifact_id
            ))
        })?;
        kastron_cluster::validate_identifier(&self.artifact_version, "artifact_version")
            .map_err(|err| DeployError::InvalidEnvelope(err.to_string()))?;
        let digest = hex_decode_lower_fixed::<32>(&self.artifact_sha256).map_err(|reason| {
            DeployError::InvalidEnvelope(format!("invalid artifact_sha256: {reason}"))
        })?;
        if self.artifact_size_bytes == 0 {
            return Err(DeployError::InvalidEnvelope(
                "artifact_size_bytes must be > 0".to_string(),
            ));
        }
        if self.wit_interface != SUPPORTED_WIT_INTERFACE {
            return Err(DeployError::InvalidEnvelope(format!(
                "unsupported wit_interface `{}`, expected `{SUPPORTED_WIT_INTERFACE}`",
                self.wit_interface
            )));
        }
        validate_requested_capabilities_syntax(&self.requested_capabilities)?;
        self.requested_limits.validate_nonzero()?;
        Ok(digest)
    }

    /// 构造带领域分离前缀的规范签名载荷。
    pub fn signing_payload(&self) -> DeployResult<Vec<u8>> {
        domain_separated_payload(DOMAIN_ARTIFACT_MANIFEST_V1, self)
    }

    /// 基于确定性规范 JSON 计算清单 SHA-256 摘要，用于与部署授权双向强绑定及独立内容寻址。
    pub fn manifest_digest(&self) -> DeployResult<[u8; 32]> {
        Ok(sha256_bytes(&canonical_json_bytes(self)?))
    }

    /// 以 64 位小写 hex 返回清单规范 JSON 的 SHA-256 摘要。
    pub fn manifest_digest_hex(&self) -> DeployResult<String> {
        Ok(hex_encode_lower(&self.manifest_digest()?))
    }
}

/// 携带 `artifact_publishers` 阈值签名的制品清单信封。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedArtifactManifest {
    pub manifest: ArtifactManifest,
    pub signatures: Vec<EnvelopeSignature>,
}

/// 部署序号与生命周期状态机的隔离作用域。
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeploymentScope {
    pub env: String,
    pub node_group: String,
    pub module_id: String,
}

impl DeploymentScope {
    pub fn new(
        env: impl Into<String>,
        node_group: impl Into<String>,
        module_id: impl Into<String>,
    ) -> DeployResult<Self> {
        let scope = Self {
            env: env.into(),
            node_group: node_group.into(),
            module_id: module_id.into(),
        };
        scope.validate()?;
        Ok(scope)
    }

    /// 校验作用域三元组，拒绝路径穿越、空值或非法字符。
    pub fn validate(&self) -> DeployResult<()> {
        kastron_cluster::validate_identifier(&self.env, "scope.env")
            .map_err(|err| DeployError::InvalidEnvelope(err.to_string()))?;
        kastron_cluster::validate_identifier(&self.node_group, "scope.node_group")
            .map_err(|err| DeployError::InvalidEnvelope(err.to_string()))?;
        kastron_plugin_wasm::validate_plugin_id(&self.module_id).map_err(|err| {
            DeployError::InvalidEnvelope(format!("invalid scope.module_id: {err}"))
        })?;
        if self.module_id == "."
            || self.module_id == ".."
            || self.module_id.starts_with('.')
            || self.module_id.ends_with('.')
        {
            return Err(DeployError::InvalidEnvelope(
                "scope.module_id cannot start/end with `.` or be a relative path segment"
                    .to_string(),
            ));
        }
        Ok(())
    }

    /// 生成跨平台、免疫大小写折叠与路径注入的确定性存储文件名键（64 位小写 hex）。
    pub fn storage_key(&self) -> String {
        let mut raw =
            Vec::with_capacity(self.env.len() + self.node_group.len() + self.module_id.len() + 2);
        raw.extend_from_slice(self.env.as_bytes());
        raw.push(0);
        raw.extend_from_slice(self.node_group.as_bytes());
        raw.push(0);
        raw.extend_from_slice(self.module_id.as_bytes());
        hex_encode_lower(&sha256_bytes(&raw))
    }
}

impl fmt::Display for DeploymentScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}/{}", self.env, self.node_group, self.module_id)
    }
}

/// 受控远程部署与模块生命周期动作。
///
/// `Stop {}` 使用空结构体变体而非单元变体，确保 serde 内部标签配合 `deny_unknown_fields`
/// 拒绝任何额外或重复未知字段。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum DeployAction {
    Activate {
        artifact_sha256: String,
        manifest_sha256: String,
        probe_path: String,
        probe_expected_status: u16,
    },
    Rollback {
        artifact_sha256: String,
        manifest_sha256: String,
        probe_path: String,
        probe_expected_status: u16,
    },
    Start {
        artifact_sha256: String,
        manifest_sha256: String,
        probe_path: String,
        probe_expected_status: u16,
    },
    Stop {},
}

impl DeployAction {
    fn target_parts(&self) -> Option<(&str, &str, &str, u16)> {
        match self {
            Self::Activate {
                artifact_sha256,
                manifest_sha256,
                probe_path,
                probe_expected_status,
            }
            | Self::Rollback {
                artifact_sha256,
                manifest_sha256,
                probe_path,
                probe_expected_status,
            }
            | Self::Start {
                artifact_sha256,
                manifest_sha256,
                probe_path,
                probe_expected_status,
            } => Some((
                artifact_sha256.as_str(),
                manifest_sha256.as_str(),
                probe_path.as_str(),
                *probe_expected_status,
            )),
            Self::Stop {} => None,
        }
    }

    /// 若动作绑定目标制品，则返回其 64 字符小写 hex SHA-256。
    pub fn target_artifact_sha256(&self) -> Option<&str> {
        self.target_parts().map(|(art, _, _, _)| art)
    }

    /// 若动作绑定目标制品清单，则返回清单规范 JSON 的 64 字符小写 hex SHA-256。
    pub fn target_manifest_sha256(&self) -> Option<&str> {
        self.target_parts().map(|(_, man, _, _)| man)
    }

    /// 若动作需要激活前探活，则返回 `(probe_path, probe_expected_status)`。
    pub fn probe_spec(&self) -> Option<(&str, u16)> {
        self.target_parts()
            .map(|(_, _, path, status)| (path, status))
    }

    pub fn kind_name(&self) -> &'static str {
        match self {
            Self::Activate { .. } => "activate",
            Self::Rollback { .. } => "rollback",
            Self::Start { .. } => "start",
            Self::Stop {} => "stop",
        }
    }

    /// 校验动作字段合法性（制品与清单 SHA-256 格式、探活路径安全语义、有效 HTTP 状态码）。
    pub fn validate(&self) -> DeployResult<()> {
        let Some((artifact_sha256, manifest_sha256, probe_path, probe_expected_status)) =
            self.target_parts()
        else {
            return Ok(());
        };
        hex_decode_lower_fixed::<32>(artifact_sha256).map_err(|reason| {
            DeployError::InvalidEnvelope(format!("invalid action.artifact_sha256: {reason}"))
        })?;
        hex_decode_lower_fixed::<32>(manifest_sha256).map_err(|reason| {
            DeployError::InvalidEnvelope(format!("invalid action.manifest_sha256: {reason}"))
        })?;
        validate_probe_path(probe_path)?;
        http::StatusCode::from_u16(probe_expected_status).map_err(|_| {
            DeployError::InvalidEnvelope(format!(
                "invalid probe_expected_status: {probe_expected_status}"
            ))
        })?;
        Ok(())
    }
}

fn validate_probe_path(path: &str) -> DeployResult<()> {
    if path.is_empty() || path.len() > 512 || !path.starts_with('/') {
        return Err(DeployError::InvalidEnvelope(format!(
            "invalid probe_path `{path}`: must start with `/` and be 1..=512 bytes"
        )));
    }
    if path.contains("//")
        || path.contains('\\')
        || path.contains("/./")
        || path.contains("/../")
        || path.ends_with("/.")
        || path.ends_with("/..")
        || path.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(DeployError::InvalidEnvelope(format!(
            "probe_path `{path}` contains ambiguous or control characters"
        )));
    }
    Ok(())
}

/// 由 `deployment_authorizers` 签名的部署授权指令。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeploymentAuthorization {
    pub auth_version: u32,
    pub scope: DeploymentScope,
    pub deploy_seq: u64,
    pub action: DeployAction,
    pub effective_capabilities: Option<RequestedCapabilities>,
    pub issued_at_unix_secs: u64,
    pub expires_at_unix_secs: u64,
}

impl DeploymentAuthorization {
    /// 校验部署授权静态结构约束（不含签名与时钟）。
    pub fn validate_structure(&self) -> DeployResult<()> {
        if self.auth_version != DEPLOYMENT_AUTH_VERSION {
            return Err(DeployError::InvalidEnvelope(format!(
                "unsupported auth_version {}, expected {DEPLOYMENT_AUTH_VERSION}",
                self.auth_version
            )));
        }
        self.scope.validate()?;
        if self.deploy_seq == 0 {
            return Err(DeployError::InvalidEnvelope(
                "deploy_seq must be >= 1".to_string(),
            ));
        }
        self.action.validate()?;
        if let Some(caps) = &self.effective_capabilities {
            if matches!(self.action, DeployAction::Stop {}) {
                return Err(DeployError::InvalidEnvelope(
                    "Stop action must not carry effective_capabilities".to_string(),
                ));
            }
            validate_requested_capabilities_syntax(caps)?;
        }
        Ok(())
    }

    /// 构造带领域分离前缀的规范签名载荷。
    pub fn signing_payload(&self) -> DeployResult<Vec<u8>> {
        domain_separated_payload(DOMAIN_DEPLOYMENT_AUTHORIZATION_V1, self)
    }

    /// 计算部署授权的确定性规范摘要（用于序号幂等重试与同序号异授权检测）。
    pub fn authorization_digest(&self) -> DeployResult<[u8; 32]> {
        let payload = domain_separated_payload(DOMAIN_AUTHORIZATION_DIGEST_V1, self)?;
        Ok(sha256_bytes(&payload))
    }

    /// 以 64 位小写 hex 返回部署授权的规范摘要。
    pub fn authorization_digest_hex(&self) -> DeployResult<String> {
        Ok(hex_encode_lower(&self.authorization_digest()?))
    }
}

/// 携带 `deployment_authorizers` 阈值签名的部署授权信封。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedDeploymentAuthorization {
    pub authorization: DeploymentAuthorization,
    pub signatures: Vec<EnvelopeSignature>,
}

/// 通过 `artifact_publishers` 验签、有效期及原始 WASM 摘要校验的制品结果。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedArtifact {
    pub manifest: ArtifactManifest,
    pub artifact_sha256: [u8; 32],
    pub artifact_sha256_hex: String,
    pub manifest_sha256: [u8; 32],
    pub manifest_sha256_hex: String,
    pub verified_signers: Vec<KeyId>,
}

/// 通过 `deployment_authorizers` 验签的授权结果。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedAuthorization {
    pub authorization: DeploymentAuthorization,
    pub auth_digest: [u8; 32],
    pub auth_digest_hex: String,
    pub verified_signers: Vec<KeyId>,
}

/// 使用一组制品发布者私钥签署 `ArtifactManifest`。
pub fn sign_artifact_manifest(
    manifest: ArtifactManifest,
    signers: &[&SigningKey],
) -> DeployResult<SignedArtifactManifest> {
    let payload = manifest.signing_payload()?;
    let signatures = sign_payload("ArtifactManifest", &payload, signers)?;
    Ok(SignedArtifactManifest {
        manifest,
        signatures,
    })
}

/// 使用一组部署授权者私钥签署 `DeploymentAuthorization`。
pub fn sign_deployment_authorization(
    authorization: DeploymentAuthorization,
    signers: &[&SigningKey],
) -> DeployResult<SignedDeploymentAuthorization> {
    let payload = authorization.signing_payload()?;
    let signatures = sign_payload("DeploymentAuthorization", &payload, signers)?;
    Ok(SignedDeploymentAuthorization {
        authorization,
        signatures,
    })
}

fn sign_payload(
    kind: &str,
    payload: &[u8],
    signers: &[&SigningKey],
) -> DeployResult<Vec<EnvelopeSignature>> {
    if signers.is_empty() {
        return Err(DeployError::InvalidConfig(format!(
            "at least one signing key is required to sign {kind}"
        )));
    }
    Ok(signers
        .iter()
        .map(|sk| {
            let key_id = KeyId::from_verifying_key(&sk.verifying_key());
            EnvelopeSignature::new(key_id, &sk.sign(payload))
        })
        .collect())
}

/// 严格校验 `SignedArtifactManifest` 及其对应的原始 WASM 字节。
pub fn verify_artifact_manifest(
    trust_root: &LocalTrustRoot,
    signed: &SignedArtifactManifest,
    wasm_bytes: &[u8],
    now_unix_secs: u64,
) -> DeployResult<VerifiedArtifact> {
    trust_root.validate()?;
    let expected_digest = signed.manifest.validate_structure()?;

    validate_time_window(
        "artifact_manifest",
        signed.manifest.issued_at_unix_secs,
        signed.manifest.expires_at_unix_secs,
        now_unix_secs,
        trust_root.clock_policy.max_clock_skew_secs,
        trust_root.clock_policy.max_artifact_ttl_secs,
    )?;

    let payload = signed.manifest.signing_payload()?;
    let verified_signers = verify_threshold_signatures(
        "artifact_publishers",
        &trust_root.artifact_publishers,
        &trust_root.revoked_keys,
        &payload,
        &signed.signatures,
    )?;

    let actual_size = wasm_bytes.len() as u64;
    if actual_size != signed.manifest.artifact_size_bytes {
        return Err(DeployError::ArtifactSizeMismatch {
            expected: signed.manifest.artifact_size_bytes,
            actual: actual_size,
        });
    }

    let actual_digest = sha256_bytes(wasm_bytes);
    let actual_hex = hex_encode_lower(&actual_digest);
    if !constant_time_eq_32(&expected_digest, &actual_digest) {
        return Err(DeployError::ArtifactDigestMismatch {
            expected: signed.manifest.artifact_sha256.clone(),
            actual: actual_hex,
        });
    }

    let manifest_sha256 = signed.manifest.manifest_digest()?;
    let manifest_sha256_hex = hex_encode_lower(&manifest_sha256);
    Ok(VerifiedArtifact {
        manifest: signed.manifest.clone(),
        artifact_sha256: actual_digest,
        artifact_sha256_hex: actual_hex,
        manifest_sha256,
        manifest_sha256_hex,
        verified_signers,
    })
}

/// 仅校验部署授权的结构、`verify_strict` 阈值签名与当前未吊销状态（不检查 `now < expires_at`）。
///
/// 供控制器用于：
/// 1. 未拿 scope 锁前的快速鉴权（防止未验签请求污染锁表）；
/// 2. 过期但已提交授权的幂等回执查询；
/// 3. 开机崩溃恢复时校验原授权者密钥在当前信任根中未被吊销。
pub fn verify_deployment_authorization_signature_only(
    trust_root: &LocalTrustRoot,
    signed: &SignedDeploymentAuthorization,
) -> DeployResult<VerifiedAuthorization> {
    trust_root.validate()?;
    signed.authorization.validate_structure()?;

    let payload = signed.authorization.signing_payload()?;
    let verified_signers = verify_threshold_signatures(
        "deployment_authorizers",
        &trust_root.deployment_authorizers,
        &trust_root.revoked_keys,
        &payload,
        &signed.signatures,
    )?;

    let auth_digest = signed.authorization.authorization_digest()?;
    let auth_digest_hex = hex_encode_lower(&auth_digest);
    Ok(VerifiedAuthorization {
        authorization: signed.authorization.clone(),
        auth_digest,
        auth_digest_hex,
        verified_signers,
    })
}

/// 单独校验部署授权相对于指定时钟的时间窗（`issued_at <= now + skew`、`now < expires_at`、`ttl <= max`）。
pub fn verify_authorization_time_window(
    auth: &DeploymentAuthorization,
    now_unix_secs: u64,
    clock_policy: &TrustClockPolicy,
) -> DeployResult<()> {
    validate_time_window(
        "deployment_authorization",
        auth.issued_at_unix_secs,
        auth.expires_at_unix_secs,
        now_unix_secs,
        clock_policy.max_clock_skew_secs,
        clock_policy.max_auth_ttl_secs,
    )
}

/// 完整校验 `SignedDeploymentAuthorization`（结构 + 严格阈值签名 + 当前未吊销 + 有效期时间窗）。
pub fn verify_deployment_authorization(
    trust_root: &LocalTrustRoot,
    signed: &SignedDeploymentAuthorization,
    now_unix_secs: u64,
) -> DeployResult<VerifiedAuthorization> {
    let verified = verify_deployment_authorization_signature_only(trust_root, signed)?;
    verify_authorization_time_window(
        &verified.authorization,
        now_unix_secs,
        &trust_root.clock_policy,
    )?;
    Ok(verified)
}

/// 强制校验制品与部署授权的双向强绑定：模块归属、制品字节摘要与清单规范摘要三者均须一致。
pub fn verify_artifact_binding(
    artifact: &VerifiedArtifact,
    auth: &VerifiedAuthorization,
) -> DeployResult<()> {
    let (Some(target_art), Some(target_man)) = (
        auth.authorization.action.target_artifact_sha256(),
        auth.authorization.action.target_manifest_sha256(),
    ) else {
        return Err(DeployError::InvalidEnvelope(
            "Stop action cannot be bound to an artifact".to_string(),
        ));
    };
    if artifact.manifest.artifact_id != auth.authorization.scope.module_id {
        return Err(DeployError::ScopeMismatch {
            expected: auth.authorization.scope.module_id.clone(),
            actual: artifact.manifest.artifact_id.clone(),
        });
    }
    let art_ok = constant_time_eq_hex32(target_art, &artifact.artifact_sha256).map_err(|r| {
        DeployError::InvalidEnvelope(format!("invalid action.artifact_sha256: {r}"))
    })?;
    if !art_ok {
        return Err(DeployError::ArtifactDigestMismatch {
            expected: target_art.to_string(),
            actual: artifact.artifact_sha256_hex.clone(),
        });
    }
    let man_ok = constant_time_eq_hex32(target_man, &artifact.manifest_sha256).map_err(|r| {
        DeployError::InvalidEnvelope(format!("invalid action.manifest_sha256: {r}"))
    })?;
    if !man_ok {
        return Err(DeployError::ArtifactDigestMismatch {
            expected: target_man.to_string(),
            actual: artifact.manifest_sha256_hex.clone(),
        });
    }
    Ok(())
}

#[cfg(test)]
#[path = "verify_tests.rs"]
mod tests;
