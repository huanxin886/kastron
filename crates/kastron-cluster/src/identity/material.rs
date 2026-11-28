use std::fmt;
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use rustls::SignatureScheme;
use rustls::client::ResolvesClientCert;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use x509_parser::parse_x509_certificate;

use crate::error::{ClusterError, ClusterResult};
use crate::identity::spiffe::{
    cert_der_sha256, extract_node_identity, extract_node_identity_for_role,
};
use crate::identity::{NodeIdentity, NodeRole};

/// 证书链与私钥材料包（`Debug` 脱敏，绝不输出私钥字节）。
pub struct TlsCertBundle {
    pub cert_chain: Vec<CertificateDer<'static>>,
    pub private_key: PrivateKeyDer<'static>,
}

impl TlsCertBundle {
    pub fn new(
        cert_chain: Vec<CertificateDer<'static>>,
        private_key: PrivateKeyDer<'static>,
    ) -> Self {
        Self {
            cert_chain,
            private_key,
        }
    }

    pub fn clone_bundle(&self) -> Self {
        Self {
            cert_chain: self.cert_chain.clone(),
            private_key: self.private_key.clone_key(),
        }
    }
}

impl fmt::Debug for TlsCertBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsCertBundle")
            .field("cert_chain_len", &self.cert_chain.len())
            .field("private_key", &"<redacted>")
            .finish()
    }
}

/// 不可变原子 TLS 材料快照，绑定单一代次的证书链/私钥、指纹与有效期。
///
/// 实现 [`ResolvesServerCert`] 与 [`ResolvesClientCert`]，允许 Worker 或 Master
/// 在双通道（控制面 + 业务面）配对握手时锁定完全一致的证书代次，防止换证竞态引发指纹不一致。
pub struct TlsMaterialSnapshot {
    certified_key: Arc<CertifiedKey>,
    generation: u64,
    leaf_sha256: [u8; 32],
    not_before_unix: i64,
    not_after_unix: i64,
    identity: Option<NodeIdentity>,
}

impl fmt::Debug for TlsMaterialSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsMaterialSnapshot")
            .field("generation", &self.generation)
            .field("not_before_unix", &self.not_before_unix)
            .field("not_after_unix", &self.not_after_unix)
            .field("identity", &self.identity)
            .finish()
    }
}

impl TlsMaterialSnapshot {
    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn leaf_sha256(&self) -> [u8; 32] {
        self.leaf_sha256
    }

    pub fn not_before_unix(&self) -> i64 {
        self.not_before_unix
    }

    pub fn not_after_unix(&self) -> i64 {
        self.not_after_unix
    }

    pub fn identity(&self) -> Option<&NodeIdentity> {
        self.identity.as_ref()
    }

    pub fn is_valid_at(&self, now_unix: i64) -> bool {
        now_unix >= self.not_before_unix && now_unix < self.not_after_unix
    }

    pub fn is_expired_now(&self) -> bool {
        !self.is_valid_at(current_unix_secs())
    }
}

impl ResolvesServerCert for TlsMaterialSnapshot {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.certified_key))
    }
}

impl ResolvesClientCert for TlsMaterialSnapshot {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.certified_key))
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// 运行时可热轮换的 TLS 证书与私钥材料。
///
/// 内部以单一原子 [`TlsMaterialSnapshot`] 发布 `(certified_key, generation, leaf_sha256, not_after_unix)`，
/// 确保 [`Self::rotate`] 校验通过后全字段同步切换且不产生代次/指纹撕裂。
#[derive(Clone)]
pub struct DynamicTlsMaterial {
    current: Arc<RwLock<Arc<TlsMaterialSnapshot>>>,
}

impl fmt::Debug for DynamicTlsMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let snap = self.current_material_snapshot();
        f.debug_struct("DynamicTlsMaterial")
            .field("generation", &snap.generation)
            .field("not_after_unix", &snap.not_after_unix)
            .finish()
    }
}

impl DynamicTlsMaterial {
    /// 从证书包构造运行时材料，强制验证公私钥真实匹配并提取叶证书指纹与有效期。
    pub fn from_bundle(bundle: &TlsCertBundle) -> ClusterResult<Self> {
        let snapshot = build_snapshot(bundle, 1, None, false)?;
        Ok(Self {
            current: Arc::new(RwLock::new(Arc::new(snapshot))),
        })
    }

    /// 严格构造运行时材料：除公私钥匹配外，强制校验唯一 SPIFFE 角色匹配且证书当前未过期。
    pub fn from_bundle_strict(
        bundle: &TlsCertBundle,
        expected_role: NodeRole,
    ) -> ClusterResult<Self> {
        let snapshot = build_snapshot(bundle, 1, Some(expected_role), true)?;
        Ok(Self {
            current: Arc::new(RwLock::new(Arc::new(snapshot))),
        })
    }

    /// 原子热轮换当前证书链与私钥。
    ///
    /// 切换前强制验证：① 证书公钥与私钥真实匹配；② 叶证书含唯一合法 SPIFFE 身份且角色与环境均与旧证一致；
    /// ③ 证书当前处于有效期内（未过期且已生效）。校验失败保持旧快照丝毫不变。
    pub fn rotate(&self, bundle: &TlsCertBundle) -> ClusterResult<u64> {
        let current_snap = self.current_material_snapshot();
        let old_identity = current_snap.identity.as_ref();
        let expected_role = old_identity.map(|id| id.role);
        let next_gen = current_snap.generation.saturating_add(1);
        let validated = build_snapshot(bundle, next_gen, expected_role, true)?;
        let Some(new_identity) = validated.identity.as_ref() else {
            return Err(ClusterError::TlsConfig(
                "rotated certificate must contain a valid unique Kastron SPIFFE URI".to_string(),
            ));
        };
        if let Some(old_id) = old_identity {
            if new_identity.environment != old_id.environment {
                return Err(ClusterError::TlsConfig(format!(
                    "rotated certificate environment `{}` mismatches current environment `{}`",
                    new_identity.environment, old_id.environment
                )));
            }
        }

        let mut guard = self.current.write().unwrap_or_else(|p| p.into_inner());
        let final_gen = guard.generation.saturating_add(1);
        let next_snap = Arc::new(TlsMaterialSnapshot {
            certified_key: validated.certified_key,
            generation: final_gen,
            leaf_sha256: validated.leaf_sha256,
            not_before_unix: validated.not_before_unix,
            not_after_unix: validated.not_after_unix,
            identity: validated.identity,
        });
        *guard = next_snap;
        Ok(final_gen)
    }

    /// 获取当前完整原子快照，供双通道握手使用完全一致的证书代次与有效期元数据。
    pub fn current_material_snapshot(&self) -> Arc<TlsMaterialSnapshot> {
        let guard = self.current.read().unwrap_or_else(|p| p.into_inner());
        Arc::clone(&guard)
    }

    pub fn generation(&self) -> u64 {
        self.current_material_snapshot().generation
    }

    /// 返回当前叶证书的 SHA-256 指纹。
    pub fn current_leaf_sha256(&self) -> Option<[u8; 32]> {
        Some(self.current_material_snapshot().leaf_sha256)
    }

    /// 返回当前叶证书的过期 UNIX 时间戳（秒），供存量会话寿命监控使用。
    pub fn current_not_after_unix(&self) -> i64 {
        self.current_material_snapshot().not_after_unix
    }
}

impl ResolvesServerCert for DynamicTlsMaterial {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.current_material_snapshot().certified_key))
    }
}

impl ResolvesClientCert for DynamicTlsMaterial {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.current_material_snapshot().certified_key))
    }

    fn has_certs(&self) -> bool {
        true
    }
}

pub(crate) fn current_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn build_snapshot(
    bundle: &TlsCertBundle,
    generation: u64,
    expected_role: Option<NodeRole>,
    require_valid_now: bool,
) -> ClusterResult<TlsMaterialSnapshot> {
    let leaf = bundle.cert_chain.first().ok_or_else(|| {
        ClusterError::TlsConfig("certificate chain must not be empty".to_string())
    })?;
    let signing_key = rustls::crypto::ring::sign::any_supported_type(&bundle.private_key)
        .map_err(|e| ClusterError::TlsConfig(format!("invalid private key: {e}")))?;
    let certified = CertifiedKey::new(bundle.cert_chain.clone(), signing_key);
    // 强制校验叶证书公钥与私钥真实匹配，防止错误配对材料在热轮换后导致全集群握手瘫痪。
    certified.keys_match().map_err(|e| {
        ClusterError::TlsConfig(format!(
            "certificate public key does not match private key: {e}"
        ))
    })?;

    let (rem, x509) = parse_x509_certificate(leaf.as_ref())
        .map_err(|e| ClusterError::TlsConfig(format!("failed to parse leaf x509 cert: {e}")))?;
    if !rem.is_empty() {
        return Err(ClusterError::TlsConfig(
            "leaf x509 certificate contains trailing unparsed bytes".to_string(),
        ));
    }
    let validity = x509.validity();
    let not_before_unix = validity.not_before.timestamp();
    let not_after_unix = validity.not_after.timestamp();
    if not_after_unix <= not_before_unix {
        return Err(ClusterError::TlsConfig(
            "leaf certificate validity window is inverted or empty".to_string(),
        ));
    }
    if require_valid_now {
        let now = current_unix_secs();
        if now < not_before_unix || now >= not_after_unix {
            return Err(ClusterError::TlsConfig(
                "certificate is expired or not yet valid".to_string(),
            ));
        }
    }

    let identity = match expected_role {
        Some(role) => Some(extract_node_identity_for_role(leaf, role)?),
        None => extract_node_identity(leaf).ok(),
    };

    Ok(TlsMaterialSnapshot {
        certified_key: Arc::new(certified),
        generation,
        leaf_sha256: cert_der_sha256(leaf),
        not_before_unix,
        not_after_unix,
        identity,
    })
}
