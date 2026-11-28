use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{ResolvesClientCert, Resumption, WebPkiServerVerifier};
use rustls::crypto::CryptoProvider;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{NoServerSessionStorage, WebPkiClientVerifier};
use rustls::{
    CertificateError, ClientConfig, ClientConnection, DigitallySignedStruct, DistinguishedName,
    ProtocolVersion, RootCertStore, ServerConfig, ServerConnection, SignatureScheme,
};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::config::validate_identifier;
use crate::error::{ClusterError, ClusterResult};
use crate::identity::material::current_unix_secs;
use crate::identity::revocation::{RevocationList, RevocationReader};
use crate::identity::spiffe::extract_node_identity_for_role;
use crate::identity::{ChannelKind, NodeIdentity, NodeRole};

pub use crate::identity::material::{DynamicTlsMaterial, TlsCertBundle, TlsMaterialSnapshot};

/// 包装 `WebPkiClientVerifier` 的实时吊销与 SPIFFE 身份强校验客户端证书验证器。
///
/// 强制锁定客户端角色为 [`NodeRole::Worker`] 且必须匹配明确的 `expected_environment`，不可关闭。
#[derive(Debug)]
pub struct RevokingClientCertVerifier {
    inner: Arc<dyn ClientCertVerifier>,
    revocations: RevocationReader,
    expected_environment: String,
}

impl RevokingClientCertVerifier {
    pub fn new(
        roots: Arc<RootCertStore>,
        revocations: RevocationReader,
        expected_environment: String,
    ) -> ClusterResult<Self> {
        validate_identifier(&expected_environment, "expected_environment")?;
        let provider = ring_provider();
        let inner = WebPkiClientVerifier::builder_with_provider(roots, provider)
            .build()
            .map_err(|e| {
                ClusterError::TlsConfig(format!("build client cert verifier failed: {e}"))
            })?;
        Ok(Self {
            inner,
            revocations,
            expected_environment,
        })
    }
}

impl ClientCertVerifier for RevokingClientCertVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.inner.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        let verified = self
            .inner
            .verify_client_cert(end_entity, intermediates, now)?;

        let identity =
            extract_node_identity_for_role(end_entity, NodeRole::Worker).map_err(|e| {
                rustls::Error::InvalidCertificate(CertificateError::Other(rustls::OtherError(
                    Arc::new(e),
                )))
            })?;

        if identity.environment != self.expected_environment {
            return Err(rustls::Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }
        if self.revocations.check_identity(&identity).is_err() {
            return Err(rustls::Error::InvalidCertificate(CertificateError::Revoked));
        }

        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }

    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }
}

/// 包装 `WebPkiServerVerifier` 的服务端证书强校验器。
///
/// 在完成 CA 链、有效期与 `ServerName` SAN 校验后，强制校验 Master 唯一 SPIFFE URI、
/// 固定角色 [`NodeRole::Master`]、`expected_master_environment` 以及可选吊销清单。
#[derive(Debug)]
pub struct RevokingServerCertVerifier {
    inner: Arc<WebPkiServerVerifier>,
    revocations: Option<RevocationReader>,
    expected_master_environment: String,
}

impl RevokingServerCertVerifier {
    pub fn new(
        roots: Arc<RootCertStore>,
        revocations: Option<RevocationReader>,
        expected_master_environment: String,
    ) -> ClusterResult<Self> {
        validate_identifier(&expected_master_environment, "expected_master_environment")?;
        let provider = ring_provider();
        let inner = WebPkiServerVerifier::builder_with_provider(roots, provider)
            .build()
            .map_err(|e| {
                ClusterError::TlsConfig(format!("build server cert verifier failed: {e}"))
            })?;
        Ok(Self {
            inner,
            revocations,
            expected_master_environment,
        })
    }
}

impl ServerCertVerifier for RevokingServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let verified = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;

        let identity =
            extract_node_identity_for_role(end_entity, NodeRole::Master).map_err(|e| {
                rustls::Error::InvalidCertificate(CertificateError::Other(rustls::OtherError(
                    Arc::new(e),
                )))
            })?;
        if identity.environment != self.expected_master_environment {
            return Err(rustls::Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }
        if let Some(revocations) = &self.revocations {
            if revocations.check_identity(&identity).is_err() {
                return Err(rustls::Error::InvalidCertificate(CertificateError::Revoked));
            }
        }

        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Master 侧强制 mTLS 1.3 + ALPN + 动态吊销 + 证书热轮换配置构造器。
///
/// 强制锁定接入对端角色为 [`NodeRole::Worker`] 与确定环境边界，绝不允许跳过角色或环境校验。
#[derive(Clone, Debug)]
pub struct MasterTlsConfig {
    ca_certs: Vec<CertificateDer<'static>>,
    material: DynamicTlsMaterial,
    revocations: RevocationList,
    expected_environment: Option<String>,
}

impl MasterTlsConfig {
    pub fn new(
        ca_certs: Vec<CertificateDer<'static>>,
        material: DynamicTlsMaterial,
        revocations: RevocationList,
    ) -> Self {
        Self {
            ca_certs,
            material,
            revocations,
            expected_environment: None,
        }
    }

    /// 推荐构造器：显式指定集群环境边界。
    pub fn with_environment(
        ca_certs: Vec<CertificateDer<'static>>,
        material: DynamicTlsMaterial,
        revocations: RevocationList,
        expected_environment: impl Into<String>,
    ) -> Self {
        Self::new(ca_certs, material, revocations).with_expected_environment(expected_environment)
    }

    pub fn with_expected_environment(mut self, environment: impl Into<String>) -> Self {
        self.expected_environment = Some(environment.into());
        self
    }

    /// 返回只读吊销视图（避免暴露裸写口绕过目录三步事务）。
    pub fn revocation_reader(&self) -> RevocationReader {
        self.revocations.reader()
    }

    pub(crate) fn revocations(&self) -> &RevocationList {
        &self.revocations
    }

    pub fn material(&self) -> &DynamicTlsMaterial {
        &self.material
    }

    /// 解析生效的环境边界：优先使用显式配置，否则从 Master 自身叶证书 SPIFFE URI 提取；均缺失则拒绝构造。
    pub fn resolved_environment(&self) -> ClusterResult<String> {
        let env = match &self.expected_environment {
            Some(env) => env.clone(),
            None => self
                .material
                .current_material_snapshot()
                .identity()
                .map(|id| id.environment.clone())
                .ok_or_else(|| {
                    ClusterError::TlsConfig(
                        "MasterTlsConfig requires explicit expected_environment or a SPIFFE master cert"
                            .to_string(),
                    )
                })?,
        };
        validate_identifier(&env, "expected_environment")?;
        Ok(env)
    }

    /// 构造绑定指定 [`RevocationReader`]（例如共享跨代 `ClusterRevocationHub::reader()`）的 `ServerConfig`。
    pub fn build_server_config_with_reader(
        &self,
        channel: ChannelKind,
        reader: RevocationReader,
    ) -> ClusterResult<Arc<ServerConfig>> {
        let env = self.resolved_environment()?;
        let roots = build_root_store(&self.ca_certs)?;
        let verifier = RevokingClientCertVerifier::new(roots, reader, env)?;
        let provider = ring_provider();
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| ClusterError::TlsConfig(format!("configure TLS 1.3 failed: {e}")))?
            .with_client_cert_verifier(Arc::new(verifier))
            .with_cert_resolver(Arc::new(self.material.clone()));

        config.alpn_protocols = vec![channel.alpn().to_vec()];
        // 显式关闭 0-RTT 与任何形式的服务端会话票据/缓存恢复，消除重放窗口并确保热吊销即时阻断重连。
        config.max_early_data_size = 0;
        config.session_storage = Arc::new(NoServerSessionStorage {});
        config.send_tls13_tickets = 0;
        Ok(Arc::new(config))
    }

    /// 构造严格锁定 TLS 1.3、禁用 0-RTT 与会话恢复、强制 mTLS (`NodeRole::Worker` + 环境边界) 与单通道 ALPN 的 `ServerConfig`。
    pub fn build_server_config(&self, channel: ChannelKind) -> ClusterResult<Arc<ServerConfig>> {
        self.build_server_config_with_reader(channel, self.revocations.reader())
    }

    pub fn build_acceptor(&self, channel: ChannelKind) -> ClusterResult<TlsAcceptor> {
        Ok(TlsAcceptor::from(self.build_server_config(channel)?))
    }

    /// 使用指定的只读吊销视图构造 `TlsAcceptor`，供跨代共享 `ClusterRevocationHub` 绑定到新旧两代 TLS 握手层。
    pub fn build_acceptor_with_reader(
        &self,
        channel: ChannelKind,
        reader: RevocationReader,
    ) -> ClusterResult<TlsAcceptor> {
        Ok(TlsAcceptor::from(
            self.build_server_config_with_reader(channel, reader)?,
        ))
    }
}

/// Worker 侧强制 mTLS 1.3 + ServerName SAN + Master SPIFFE 角色与环境校验 + ALPN 配置构造器。
#[derive(Clone, Debug)]
pub struct WorkerTlsConfig {
    ca_certs: Vec<CertificateDer<'static>>,
    material: DynamicTlsMaterial,
    server_name: ServerName<'static>,
    revocations: Option<RevocationReader>,
    expected_master_environment: Option<String>,
}

impl WorkerTlsConfig {
    pub fn new(
        ca_certs: Vec<CertificateDer<'static>>,
        material: DynamicTlsMaterial,
        server_name: ServerName<'static>,
    ) -> Self {
        Self {
            ca_certs,
            material,
            server_name,
            revocations: None,
            expected_master_environment: None,
        }
    }

    /// 推荐构造器：显式指定期望的 Master 环境边界。
    pub fn with_environment(
        ca_certs: Vec<CertificateDer<'static>>,
        material: DynamicTlsMaterial,
        server_name: ServerName<'static>,
        expected_master_environment: impl Into<String>,
    ) -> Self {
        Self::new(ca_certs, material, server_name)
            .with_expected_master_environment(expected_master_environment)
    }

    pub fn with_revocations(mut self, revocations: RevocationList) -> Self {
        self.revocations = Some(revocations.reader());
        self
    }

    pub fn with_revocation_reader(mut self, reader: RevocationReader) -> Self {
        self.revocations = Some(reader);
        self
    }

    pub fn with_expected_master_environment(mut self, environment: impl Into<String>) -> Self {
        self.expected_master_environment = Some(environment.into());
        self
    }

    pub fn server_name(&self) -> &ServerName<'static> {
        &self.server_name
    }

    pub fn material(&self) -> &DynamicTlsMaterial {
        &self.material
    }

    /// 解析期望的 Master 环境边界：优先使用显式配置，否则继承 Worker 自身 SPIFFE 证书环境；均缺失则拒绝构造。
    pub fn resolved_master_environment(&self) -> ClusterResult<String> {
        let env = match &self.expected_master_environment {
            Some(env) => env.clone(),
            None => self
                .material
                .current_material_snapshot()
                .identity()
                .map(|id| id.environment.clone())
                .ok_or_else(|| {
                    ClusterError::TlsConfig(
                        "WorkerTlsConfig requires explicit expected_master_environment or a SPIFFE worker cert"
                            .to_string(),
                    )
                })?,
        };
        validate_identifier(&env, "expected_master_environment")?;
        Ok(env)
    }

    /// 构造强制校验 Master SPIFFE (`NodeRole::Master` + 环境) 与 `ServerName` SAN 的 `ClientConfig`。
    pub fn build_client_config(&self, channel: ChannelKind) -> ClusterResult<Arc<ClientConfig>> {
        self.build_client_config_with_resolver(channel, Arc::new(self.material.clone()))
    }

    /// 使用指定的不可变 [`TlsMaterialSnapshot`] 构造 `ClientConfig`，保证双通道握手采用同一证书代次。
    pub fn build_client_config_with_snapshot(
        &self,
        channel: ChannelKind,
        snapshot: Arc<TlsMaterialSnapshot>,
    ) -> ClusterResult<Arc<ClientConfig>> {
        self.build_client_config_with_resolver(channel, snapshot)
    }

    fn build_client_config_with_resolver(
        &self,
        channel: ChannelKind,
        resolver: Arc<dyn ResolvesClientCert>,
    ) -> ClusterResult<Arc<ClientConfig>> {
        let env = self.resolved_master_environment()?;
        let roots = build_root_store(&self.ca_certs)?;
        let provider = ring_provider();
        let verifier = RevokingServerCertVerifier::new(roots, self.revocations.clone(), env)?;
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| ClusterError::TlsConfig(format!("configure TLS 1.3 failed: {e}")))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_client_cert_resolver(resolver);

        config.alpn_protocols = vec![channel.alpn().to_vec()];
        config.enable_early_data = false;
        config.resumption = Resumption::disabled();
        Ok(Arc::new(config))
    }

    pub fn build_connector(&self, channel: ChannelKind) -> ClusterResult<TlsConnector> {
        Ok(TlsConnector::from(self.build_client_config(channel)?))
    }

    /// 使用固定代次快照构造 `TlsConnector`，供双通道配对握手防换证指纹竞态。
    pub fn build_connector_with_snapshot(
        &self,
        channel: ChannelKind,
        snapshot: Arc<TlsMaterialSnapshot>,
    ) -> ClusterResult<TlsConnector> {
        Ok(TlsConnector::from(
            self.build_client_config_with_snapshot(channel, snapshot)?,
        ))
    }
}

/// 在 Master 侧完成 TLS 握手后执行二次强校验，提取权威 [`NodeIdentity`]。
///
/// 校验 TLS 1.3、精确 ALPN、强制 `NodeRole::Worker` SPIFFE 身份、证书有效期与最新吊销状态。
pub fn verify_accepted_server_tls(
    conn: &ServerConnection,
    expected_channel: ChannelKind,
    revocations: &RevocationList,
) -> ClusterResult<NodeIdentity> {
    verify_accepted_worker_tls(conn, expected_channel, None, &revocations.reader())
}

/// Master 侧带显式环境与只读吊销视图的握手后二次强校验。
pub fn verify_accepted_worker_tls(
    conn: &ServerConnection,
    expected_channel: ChannelKind,
    expected_environment: Option<&str>,
    revocations: &RevocationReader,
) -> ClusterResult<NodeIdentity> {
    if conn.protocol_version() != Some(ProtocolVersion::TLSv1_3) {
        return Err(ClusterError::TlsHandshake(
            "negotiated TLS version is not TLS 1.3".to_string(),
        ));
    }
    verify_alpn(conn.alpn_protocol(), expected_channel)?;
    let peer_certs = conn.peer_certificates().ok_or_else(|| {
        ClusterError::IdentityInvalid("mTLS peer did not present client certificate".to_string())
    })?;
    let leaf = peer_certs.first().ok_or_else(|| {
        ClusterError::IdentityInvalid("mTLS client certificate chain is empty".to_string())
    })?;
    let identity = extract_node_identity_for_role(leaf, NodeRole::Worker)?;
    if let Some(env) = expected_environment {
        if identity.environment != env {
            return Err(ClusterError::IdentityInvalid(format!(
                "worker environment `{}` mismatches expected `{env}`",
                identity.environment
            )));
        }
    }
    verify_not_expired(&identity)?;
    revocations.check_identity(&identity)?;
    Ok(identity)
}

/// 在 Worker 侧完成 TLS 握手后强校验 TLS 1.3、ALPN 及 Master 唯一 SPIFFE 身份（不再静默吞错）。
pub fn verify_connected_client_tls(
    conn: &ClientConnection,
    expected_channel: ChannelKind,
) -> ClusterResult<Option<NodeIdentity>> {
    verify_connected_master_tls(conn, expected_channel, None, None).map(Some)
}

/// Worker 侧带显式环境与可选只读吊销视图的 Master 握手后二次强校验。
pub fn verify_connected_master_tls(
    conn: &ClientConnection,
    expected_channel: ChannelKind,
    expected_environment: Option<&str>,
    revocations: Option<&RevocationReader>,
) -> ClusterResult<NodeIdentity> {
    if conn.protocol_version() != Some(ProtocolVersion::TLSv1_3) {
        return Err(ClusterError::TlsHandshake(
            "negotiated TLS version is not TLS 1.3".to_string(),
        ));
    }
    verify_alpn(conn.alpn_protocol(), expected_channel)?;
    let peer_certs = conn.peer_certificates().ok_or_else(|| {
        ClusterError::TlsHandshake("server certificate missing after handshake".to_string())
    })?;
    let leaf = peer_certs.first().ok_or_else(|| {
        ClusterError::TlsHandshake("server certificate chain is empty".to_string())
    })?;
    let identity = extract_node_identity_for_role(leaf, NodeRole::Master)?;
    if let Some(env) = expected_environment {
        if identity.environment != env {
            return Err(ClusterError::IdentityInvalid(format!(
                "master environment `{}` mismatches expected `{env}`",
                identity.environment
            )));
        }
    }
    verify_not_expired(&identity)?;
    if let Some(reader) = revocations {
        reader.check_identity(&identity)?;
    }
    Ok(identity)
}

fn verify_alpn(actual: Option<&[u8]>, expected_channel: ChannelKind) -> ClusterResult<()> {
    let expected = expected_channel.alpn();
    if actual != Some(expected) {
        return Err(ClusterError::AlpnMismatch {
            expected: String::from_utf8_lossy(expected).into_owned(),
            actual: actual.map(|b| String::from_utf8_lossy(b).into_owned()),
        });
    }
    Ok(())
}

fn verify_not_expired(identity: &NodeIdentity) -> ClusterResult<()> {
    let now = current_unix_secs();
    if now < identity.not_before_unix || now >= identity.not_after_unix {
        return Err(ClusterError::IdentityInvalid(
            "peer certificate is expired or not yet valid".to_string(),
        ));
    }
    Ok(())
}

fn ring_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn build_root_store(ca_certs: &[CertificateDer<'static>]) -> ClusterResult<Arc<RootCertStore>> {
    if ca_certs.is_empty() {
        return Err(ClusterError::TlsConfig(
            "at least one CA root certificate is required".to_string(),
        ));
    }
    let mut roots = RootCertStore::empty();
    let (added, _) = roots.add_parsable_certificates(ca_certs.iter().cloned());
    if added == 0 {
        return Err(ClusterError::TlsConfig(
            "no valid CA root certificates could be loaded".to_string(),
        ));
    }
    Ok(Arc::new(roots))
}
