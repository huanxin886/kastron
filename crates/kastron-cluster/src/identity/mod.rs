pub mod material;
pub mod revocation;
pub mod spiffe;
pub mod tls;

#[cfg(test)]
mod tests;

use std::fmt;

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::error::{ClusterError, ClusterResult};

pub use revocation::{RevocationList, RevocationReader};
pub use spiffe::{
    SPIFFE_PREFIX, extract_node_identity, extract_node_identity_for_role, parse_spiffe_uri,
};
pub use tls::{
    DynamicTlsMaterial, MasterTlsConfig, RevokingClientCertVerifier, RevokingServerCertVerifier,
    TlsCertBundle, TlsMaterialSnapshot, WorkerTlsConfig, verify_accepted_server_tls,
    verify_accepted_worker_tls, verify_connected_client_tls, verify_connected_master_tls,
};

/// 控制通道 ALPN 协议标识（严格隔离控制面与业务面）。
pub const ALPN_CONTROL: &[u8] = b"kastron-ctrl/1";

/// 业务隧道通道 ALPN 协议标识。
pub const ALPN_DATA: &[u8] = b"kastron-data/1";

/// 双通道传输类型（控制面与业务面物理独立，ALPN 强绑定）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelKind {
    Control,
    Data,
}

impl ChannelKind {
    pub fn alpn(self) -> &'static [u8] {
        match self {
            Self::Control => ALPN_CONTROL,
            Self::Data => ALPN_DATA,
        }
    }

    pub fn from_alpn(alpn: &[u8]) -> Option<Self> {
        if alpn == ALPN_CONTROL {
            Some(Self::Control)
        } else if alpn == ALPN_DATA {
            Some(Self::Data)
        } else {
            None
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Control => "control",
            Self::Data => "data",
        }
    }
}

impl fmt::Display for ChannelKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 集群节点角色（对应 SPIFFE URI 中的 `<role>` 段）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeRole {
    Master,
    Worker,
}

impl NodeRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Master => "master",
            Self::Worker => "worker",
        }
    }

    pub fn parse_segment(segment: &str) -> ClusterResult<Self> {
        match segment {
            "master" => Ok(Self::Master),
            "worker" => Ok(Self::Worker),
            other => Err(ClusterError::IdentityInvalid(format!(
                "unsupported SPIFFE role segment `{other}`"
            ))),
        }
    }
}

impl fmt::Display for NodeRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 从 mTLS 证书提取的唯一权威节点身份。
///
/// 节点身份完全由 X.509 证书中的唯一 SPIFFE SAN URI (`spiffe://kastron/<env>/<role>/<node_id>`)
/// 与证书 DER SHA-256 指纹确定，业务帧中自报的 `declared_node_id` 必须与本结构完全一致。
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct NodeIdentity {
    pub node_id: String,
    pub environment: String,
    pub role: NodeRole,
    pub cert_sha256: [u8; 32],
    pub not_before_unix: i64,
    pub not_after_unix: i64,
}

impl NodeIdentity {
    /// 返回规范化 SPIFFE URI 字符串。
    pub fn spiffe_uri(&self) -> String {
        format!(
            "{}{}/{}/{}",
            SPIFFE_PREFIX,
            self.environment,
            self.role.as_str(),
            self.node_id
        )
    }

    /// 返回小写十六进制编码的证书 SHA-256 指纹（用于审计与运维吊销）。
    pub fn fingerprint_hex(&self) -> String {
        let mut out = String::with_capacity(64);
        for byte in self.cert_sha256 {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "{byte:02x}");
        }
        out
    }

    /// 强校对端在 `SessionBind` 帧中自报的 `declared_node_id` 与 mTLS 权威证书身份一致。
    pub fn verify_declared_node_id(&self, declared_node_id: &str) -> ClusterResult<()> {
        let eq: bool = declared_node_id
            .as_bytes()
            .ct_eq(self.node_id.as_bytes())
            .into();
        if !eq {
            return Err(ClusterError::IdentityMismatch {
                declared: declared_node_id.to_string(),
                authenticated: self.node_id.clone(),
            });
        }
        Ok(())
    }
}
