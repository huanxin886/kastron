use rustls_pki_types::CertificateDer;
use sha2::{Digest, Sha256};
use x509_parser::extensions::GeneralName;
use x509_parser::parse_x509_certificate;

use crate::config::validate_identifier;
use crate::error::{ClusterError, ClusterResult};
use crate::identity::{NodeIdentity, NodeRole};

/// Kastron 集群固定 SPIFFE 信任域前缀：`spiffe://kastron/<env>/<role>/<node_id>`。
pub const SPIFFE_PREFIX: &str = "spiffe://kastron/";

/// 计算 X.509 证书 DER 字节的 SHA-256 指纹。
pub fn cert_der_sha256(cert: &CertificateDer<'_>) -> [u8; 32] {
    let digest = Sha256::digest(cert.as_ref());
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// 严格解析单个 SPIFFE URI：`spiffe://kastron/<env>/<role>/<node_id>`。
///
/// 拒绝任何大小写漂移、多余路径段、查询串、片段、空白或非法标识符字符。
pub fn parse_spiffe_uri(uri: &str) -> ClusterResult<(String, NodeRole, String)> {
    let Some(rest) = uri.strip_prefix(SPIFFE_PREFIX) else {
        return Err(ClusterError::IdentityInvalid(format!(
            "URI SAN `{uri}` does not match required prefix `{SPIFFE_PREFIX}`"
        )));
    };
    if rest.contains('?') || rest.contains('#') || rest.contains('\\') {
        return Err(ClusterError::IdentityInvalid(
            "SPIFFE URI must not contain query, fragment, or backslash".to_string(),
        ));
    }

    let mut segments = rest.split('/');
    let env = segments.next().unwrap_or("");
    let role_str = segments.next().unwrap_or("");
    let node_id = segments.next().unwrap_or("");
    if segments.next().is_some() {
        return Err(ClusterError::IdentityInvalid(
            "SPIFFE URI must have exactly three path segments: <env>/<role>/<node_id>".to_string(),
        ));
    }

    validate_identifier(env, "spiffe.environment")
        .map_err(|e| ClusterError::IdentityInvalid(e.to_string()))?;
    let role = NodeRole::parse_segment(role_str)?;
    validate_identifier(node_id, "spiffe.node_id")
        .map_err(|e| ClusterError::IdentityInvalid(e.to_string()))?;

    Ok((env.to_string(), role, node_id.to_string()))
}

/// 从 X.509 证书中提取唯一权威 [`NodeIdentity`]。
///
/// 安全不变量：
/// - 证书必须包含有效的 SubjectAlternativeName 扩展；
/// - SAN 中必须**恰好存在 1 个** URI 条目且符合 `spiffe://kastron/<env>/<role>/<node_id>`；
/// - 只要出现多个 URI SAN（哪怕全部合法）或出现非 Kastron SPIFFE URI，均视为身份不唯一/冲突并立即拒绝。
pub fn extract_node_identity(cert: &CertificateDer<'_>) -> ClusterResult<NodeIdentity> {
    let (rem, x509) = parse_x509_certificate(cert.as_ref())
        .map_err(|e| ClusterError::IdentityInvalid(format!("failed to parse x509 cert: {e}")))?;
    if !rem.is_empty() {
        return Err(ClusterError::IdentityInvalid(
            "x509 certificate contains trailing unparsed bytes".to_string(),
        ));
    }

    let san_ext = x509
        .subject_alternative_name()
        .map_err(|e| ClusterError::IdentityInvalid(format!("malformed SAN extension: {e}")))?
        .ok_or_else(|| {
            ClusterError::IdentityInvalid(
                "certificate is missing required SubjectAlternativeName extension".to_string(),
            )
        })?;

    let mut parsed_identity: Option<(String, NodeRole, String)> = None;
    for name in &san_ext.value.general_names {
        if let GeneralName::URI(uri) = name {
            if parsed_identity.is_some() {
                return Err(ClusterError::IdentityInvalid(
                    "certificate contains multiple URI SAN entries; identity must be unique"
                        .to_string(),
                ));
            }
            parsed_identity = Some(parse_spiffe_uri(uri)?);
        }
    }

    let (environment, role, node_id) = parsed_identity.ok_or_else(|| {
        ClusterError::IdentityInvalid(
            "certificate SAN does not contain a Kastron SPIFFE URI".to_string(),
        )
    })?;

    let validity = x509.validity();
    let not_before_unix = validity.not_before.timestamp();
    let not_after_unix = validity.not_after.timestamp();
    if not_after_unix <= not_before_unix {
        return Err(ClusterError::IdentityInvalid(
            "certificate validity window is inverted or empty".to_string(),
        ));
    }

    Ok(NodeIdentity {
        node_id,
        environment,
        role,
        cert_sha256: cert_der_sha256(cert),
        not_before_unix,
        not_after_unix,
    })
}

/// 提取节点身份并校验其角色与期望一致（例如 Master 侧仅允许 `NodeRole::Worker` 接入）。
pub fn extract_node_identity_for_role(
    cert: &CertificateDer<'_>,
    expected_role: NodeRole,
) -> ClusterResult<NodeIdentity> {
    let identity = extract_node_identity(cert)?;
    if identity.role != expected_role {
        return Err(ClusterError::IdentityInvalid(format!(
            "certificate role `{}` does not match expected role `{}`",
            identity.role, expected_role
        )));
    }
    Ok(identity)
}
