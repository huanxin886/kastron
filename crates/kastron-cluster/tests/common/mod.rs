//! `kastron-cluster` 集成测试公共证书 PKI 与环回 mTLS 工具模块。
//!
//! 基于 `rcgen` 在测试现场签发真实自签名 CA、Master 证书（合法 SAN 与错误 SAN）以及
//! 多类 Worker SPIFFE SAN 证书（合法、已过期、待热轮换新证、冲突多 SAN、错误角色/环境）。

#![allow(dead_code)]

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use kastron::{KastronApp, KastronServer};
use kastron_cluster::{
    ChannelKind, ClusterRevocationHub, DynamicTlsMaterial, MasterTlsConfig, RevocationList,
    TlsCertBundle, WorkerTlsConfig,
};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, ExtendedKeyUsagePurpose,
    IsCa, KeyPair, KeyUsagePurpose, SanType, date_time_ymd,
};
use rustls::RootCertStore;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_rustls::{TlsAcceptor, TlsConnector};

pub const DEFAULT_MASTER_DNS: &str = "master.kastron.local";
pub const DEFAULT_ENV: &str = "prod";
pub const HTTP_IO_TIMEOUT: Duration = Duration::from_secs(5);

/// 证书生效时间窗口（UTC 年-月-日）。
#[derive(Clone, Copy, Debug)]
pub struct CertValidityYmd {
    pub not_before: (i32, u8, u8),
    pub not_after: (i32, u8, u8),
}

/// 现场签发测试证书的自签名 CA。
pub struct TestCa {
    cert: Certificate,
    key: KeyPair,
}

impl TestCa {
    pub fn generate(common_name: &str) -> Self {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let mut dn = DistinguishedName::new();
        dn.push(rcgen::DnType::CommonName, common_name);
        params.distinguished_name = dn;
        let key = KeyPair::generate().expect("generate test CA keypair");
        let cert = params.self_signed(&key).expect("self-sign test CA");
        Self { cert, key }
    }

    pub fn der(&self) -> CertificateDer<'static> {
        self.cert.der().clone()
    }

    /// 签发具备指定 DNS SAN、URI SAN 以及可选生效时间窗口的叶证书。
    pub fn issue_leaf_with_validity(
        &self,
        dns_names: &[&str],
        uris: &[&str],
        validity: Option<CertValidityYmd>,
    ) -> TlsCertBundle {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        if let Some(CertValidityYmd {
            not_before: (y1, m1, d1),
            not_after: (y2, m2, d2),
        }) = validity
        {
            params.not_before = date_time_ymd(y1, m1, d1);
            params.not_after = date_time_ymd(y2, m2, d2);
        }
        for dns in dns_names {
            params
                .subject_alt_names
                .push(SanType::DnsName((*dns).try_into().expect("valid DNS SAN")));
        }
        for uri in uris {
            params
                .subject_alt_names
                .push(SanType::URI((*uri).try_into().expect("valid URI SAN")));
        }
        let key = KeyPair::generate().expect("generate leaf keypair");
        let cert = params
            .signed_by(&key, &self.cert, &self.key)
            .expect("sign leaf certificate");
        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        TlsCertBundle::new(vec![cert.der().clone()], private_key)
    }

    /// 签发常规有效期的叶证书。
    pub fn issue_leaf(&self, dns_names: &[&str], uris: &[&str]) -> TlsCertBundle {
        self.issue_leaf_with_validity(dns_names, uris, None)
    }

    /// 签发合法 Master 证书（含 DNS SAN 与 `spiffe://kastron/<env>/master/<id>`）。
    pub fn issue_master(&self, env: &str, master_id: &str, dns_name: &str) -> TlsCertBundle {
        let spiffe = format!("spiffe://kastron/{env}/master/{master_id}");
        self.issue_leaf(&[dns_name], &[&spiffe])
    }

    /// 签发合法 Worker SPIFFE 证书（`spiffe://kastron/<env>/worker/<node_id>`）。
    pub fn issue_worker(&self, env: &str, node_id: &str) -> TlsCertBundle {
        let spiffe = format!("spiffe://kastron/{env}/worker/{node_id}");
        self.issue_leaf(&[], &[&spiffe])
    }

    /// 签发已过期 Worker 证书（2020-01-01 ~ 2021-01-01）。
    pub fn issue_expired_worker(&self, env: &str, node_id: &str) -> TlsCertBundle {
        let spiffe = format!("spiffe://kastron/{env}/worker/{node_id}");
        self.issue_leaf_with_validity(
            &[],
            &[&spiffe],
            Some(CertValidityYmd {
                not_before: (2020, 1, 1),
                not_after: (2021, 1, 1),
            }),
        )
    }

    /// 签发已过期 Master 证书（2020-01-01 ~ 2021-01-01）。
    pub fn issue_expired_master(
        &self,
        env: &str,
        master_id: &str,
        dns_name: &str,
    ) -> TlsCertBundle {
        let spiffe = format!("spiffe://kastron/{env}/master/{master_id}");
        self.issue_leaf_with_validity(
            &[dns_name],
            &[&spiffe],
            Some(CertValidityYmd {
                not_before: (2020, 1, 1),
                not_after: (2021, 1, 1),
            }),
        )
    }

    /// 签发指定秒数后过期的真实短期 Worker 证书（用于 High #3 存量会话证书到期自动强断验证）。
    pub fn issue_short_lived_worker(
        &self,
        env: &str,
        node_id: &str,
        valid_for: Duration,
    ) -> TlsCertBundle {
        let spiffe = format!("spiffe://kastron/{env}/worker/{node_id}");
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        let now = SystemTime::now();
        params.not_before = (now - Duration::from_secs(60)).into();
        params.not_after = (now + valid_for).into();
        params
            .subject_alt_names
            .push(SanType::URI(spiffe.as_str().try_into().expect("valid URI")));
        let key = KeyPair::generate().expect("generate short-lived keypair");
        let cert = params
            .signed_by(&key, &self.cert, &self.key)
            .expect("sign short-lived leaf cert");
        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        TlsCertBundle::new(vec![cert.der().clone()], private_key)
    }

    /// 签发含冲突双 SPIFFE SAN 的非法 Worker 证书。
    pub fn issue_conflicting_spiffe_worker(
        &self,
        env: &str,
        node_a: &str,
        node_b: &str,
    ) -> TlsCertBundle {
        let uri_a = format!("spiffe://kastron/{env}/worker/{node_a}");
        let uri_b = format!("spiffe://kastron/{env}/worker/{node_b}");
        self.issue_leaf(&[], &[&uri_a, &uri_b])
    }
}

/// 组装完整的测试集群 PKI 套件，包含主 CA、备选轮换 CA、Master 证书与默认吊销中心。
pub struct TestClusterPki {
    pub primary_ca: TestCa,
    pub rotated_ca: TestCa,
    pub master_bundle: TlsCertBundle,
    pub master_material: DynamicTlsMaterial,
    pub revocations: RevocationList,
    pub hub: ClusterRevocationHub,
}

impl TestClusterPki {
    pub fn new() -> Self {
        let primary_ca = TestCa::generate("kastron-test-ca-v1");
        let rotated_ca = TestCa::generate("kastron-test-ca-v2");
        let master_bundle = primary_ca.issue_master(DEFAULT_ENV, "master-01", DEFAULT_MASTER_DNS);
        let master_material =
            DynamicTlsMaterial::from_bundle(&master_bundle).expect("master dynamic material");
        let revocations = RevocationList::new();
        let hub = ClusterRevocationHub::from_list(revocations.clone());
        Self {
            primary_ca,
            rotated_ca,
            master_bundle,
            master_material,
            revocations,
            hub,
        }
    }

    /// 返回包含双 CA（旧 CA + 新 CA）的信任根列表，用于模拟 CA 平滑过渡热轮换。
    pub fn dual_ca_roots(&self) -> Vec<CertificateDer<'static>> {
        vec![self.primary_ca.der(), self.rotated_ca.der()]
    }

    pub fn master_tls_config(&self) -> MasterTlsConfig {
        self.hub
            .master_tls_config(self.dual_ca_roots(), self.master_material.clone())
            .with_expected_environment(DEFAULT_ENV)
    }

    pub fn issue_worker_material(&self, node_id: &str) -> (TlsCertBundle, DynamicTlsMaterial) {
        let bundle = self.primary_ca.issue_worker(DEFAULT_ENV, node_id);
        let material = DynamicTlsMaterial::from_bundle(&bundle).expect("worker dynamic material");
        (bundle, material)
    }

    pub fn worker_tls_config(&self, worker_material: DynamicTlsMaterial) -> WorkerTlsConfig {
        WorkerTlsConfig::new(
            self.dual_ca_roots(),
            worker_material,
            default_master_server_name(),
        )
        .with_expected_master_environment(DEFAULT_ENV)
    }
}

pub fn default_master_server_name() -> ServerName<'static> {
    ServerName::try_from(DEFAULT_MASTER_DNS).expect("valid master server name")
}

/// 构造不提供客户端证书的裸 TLS 1.3 客户端配置（用于验证 Master 强制拒绝无客户端证书连接）。
pub fn build_no_client_auth_connector(
    ca_certs: &[CertificateDer<'static>],
    alpn: &[u8],
) -> TlsConnector {
    let mut roots = RootCertStore::empty();
    for ca in ca_certs {
        roots.add(ca.clone()).expect("add CA root");
    }
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .expect("TLS 1.3 client builder")
    .with_root_certificates(roots)
    .with_no_client_auth();
    cfg.alpn_protocols = vec![alpn.to_vec()];
    TlsConnector::from(Arc::new(cfg))
}

/// 在真实 `127.0.0.1:0` TCP 环回套接字上执行一次双向 mTLS 握手。
pub async fn run_mtls_handshake(
    acceptor: TlsAcceptor,
    connector: TlsConnector,
    server_name: ServerName<'static>,
) -> (
    std::io::Result<tokio_rustls::server::TlsStream<TcpStream>>,
    std::io::Result<tokio_rustls::client::TlsStream<TcpStream>>,
) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback listener");
    let addr = listener.local_addr().expect("listener local addr");

    let srv_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await?;
        acceptor.accept(tcp).await
    });
    let cli_task = tokio::spawn(async move {
        let tcp = TcpStream::connect(addr).await?;
        connector.connect(server_name, tcp).await
    });

    let (srv, cli) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(srv_task, cli_task)
    })
    .await
    .expect("mTLS handshake timed out");

    (
        srv.expect("server task join"),
        cli.expect("client task join"),
    )
}

/// 辅助函数：构造自定义 ALPN 的 Worker TLS 连接器（用于验证非预期 ALPN 被拒）。
pub fn build_custom_alpn_worker_connector(
    ca_certs: &[CertificateDer<'static>],
    worker_material: DynamicTlsMaterial,
    alpn_protocols: Vec<Vec<u8>>,
) -> TlsConnector {
    let worker_cfg = WorkerTlsConfig::new(
        ca_certs.to_vec(),
        worker_material,
        default_master_server_name(),
    );
    let base = worker_cfg
        .build_client_config(ChannelKind::Control)
        .expect("build base client config");
    let mut cloned = (*base).clone();
    cloned.alpn_protocols = alpn_protocols;
    TlsConnector::from(Arc::new(cloned))
}

/// 轮询等待异步条件在指定截止时间内成立。
pub async fn wait_until<F, Fut>(timeout: Duration, desc: &str, mut cond: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = Instant::now() + timeout;
    loop {
        if cond().await {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out after {timeout:?} waiting for: {desc}"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

/// 真实本地回环 TCP 上的 `KastronServer` 测试句柄。
pub struct RunningTcpServer {
    pub addr: SocketAddr,
    shutdown_tx: Option<oneshot::Sender<()>>,
    handle: tokio::task::JoinHandle<io::Result<()>>,
}

impl RunningTcpServer {
    pub async fn spawn(app: KastronApp) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral tcp listener");
        let addr = listener.local_addr().expect("read local tcp addr");
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let handle = tokio::spawn(async move {
            KastronServer::new(listener, app)
                .drain_timeout(Duration::from_secs(2))
                .run_with_graceful_shutdown(async move {
                    let _ = shutdown_rx.await;
                })
                .await
        });
        Self {
            addr,
            shutdown_tx: Some(shutdown_tx),
            handle,
        }
    }

    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let res = tokio::time::timeout(Duration::from_secs(4), self.handle)
            .await
            .expect("tcp server shutdown timeout")
            .expect("tcp server task join");
        assert!(res.is_ok(), "tcp server exited with error: {res:?}");
    }
}

/// 真实本地回环 TCP 上的热发布 `KastronServer::new_reloadable` 测试句柄。
#[cfg(feature = "reload")]
pub struct RunningReloadableTcpServer {
    pub addr: SocketAddr,
    shutdown_tx: Option<oneshot::Sender<()>>,
    handle: tokio::task::JoinHandle<io::Result<()>>,
}

#[cfg(feature = "reload")]
impl RunningReloadableTcpServer {
    pub async fn spawn(publisher: &kastron::SnapshotPublisher) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral reloadable listener");
        let addr = listener.local_addr().expect("read local addr");
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let service = publisher.service();
        let handle = tokio::spawn(async move {
            KastronServer::new_reloadable(listener, service)
                .drain_timeout(Duration::from_secs(2))
                .run_with_graceful_shutdown(async move {
                    let _ = shutdown_rx.await;
                })
                .await
        });
        Self {
            addr,
            shutdown_tx: Some(shutdown_tx),
            handle,
        }
    }

    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let res = tokio::time::timeout(Duration::from_secs(4), self.handle)
            .await
            .expect("reloadable server shutdown timeout")
            .expect("reloadable server task join");
        assert!(res.is_ok(), "reloadable server exited with error: {res:?}");
    }
}

/// 原始 HTTP/1.1 响应解析结果（完整保留多值响应头，绝不覆盖重复头名）。
#[derive(Debug)]
pub struct RawHttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl RawHttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        let needle = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| *k == needle)
            .map(|(_, v)| v.as_str())
    }

    pub fn headers_all(&self, name: &str) -> Vec<&str> {
        let needle = name.to_ascii_lowercase();
        self.headers
            .iter()
            .filter(|(k, _)| *k == needle)
            .map(|(_, v)| v.as_str())
            .collect()
    }

    pub fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body).unwrap_or_else(|err| {
            panic!(
                "invalid json body (status={}): {err}; raw={}",
                self.status,
                String::from_utf8_lossy(&self.body)
            )
        })
    }
}

/// 通过真实 TCP 连接发送单个定长 HTTP/1.1 请求（`Connection: close`）并在硬超时内完整解析响应。
pub async fn send_http(
    addr: SocketAddr,
    method: &str,
    target: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> RawHttpResponse {
    let mut raw = format!("{method} {target} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n");
    for (k, v) in headers {
        raw.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty() {
        raw.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    raw.push_str("\r\n");

    let mut req_bytes = raw.into_bytes();
    req_bytes.extend_from_slice(body);
    exchange_raw_http(addr, &req_bytes, HTTP_IO_TIMEOUT).await
}

async fn exchange_raw_http(
    addr: SocketAddr,
    req_bytes: &[u8],
    timeout: Duration,
) -> RawHttpResponse {
    tokio::time::timeout(timeout, async move {
        let mut stream = TcpStream::connect(addr)
            .await
            .expect("connect to local kastron tcp server");
        let _ = stream.write_all(req_bytes).await;
        let _ = stream.flush().await;
        let mut buf = Vec::new();
        stream
            .read_to_end(&mut buf)
            .await
            .expect("read raw http response");
        parse_http_response(&buf)
    })
    .await
    .expect("http request/response exceeded test io timeout")
}

fn parse_http_response(raw: &[u8]) -> RawHttpResponse {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or_else(|| {
            panic!(
                "missing http header separator in response: {}",
                String::from_utf8_lossy(raw)
            )
        });
    let head = std::str::from_utf8(&raw[..sep]).expect("utf8 http response head");
    let mut lines = head.split("\r\n");
    let status_line = lines.next().expect("http status line");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .expect("status code token")
        .parse::<u16>()
        .expect("numeric status code");

    let mut headers = Vec::new();
    for line in lines {
        let (k, v) = line
            .split_once(':')
            .unwrap_or_else(|| panic!("malformed http header line: {line}"));
        headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
    }

    let raw_body = &raw[sep + 4..];
    let is_chunked = headers
        .iter()
        .any(|(k, v)| k == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked"));
    let body = if is_chunked {
        decode_chunked_body_strict(raw_body)
    } else {
        if let Some((_, len_str)) = headers.iter().find(|(k, _)| k == "content-length") {
            let expected: usize = len_str.parse().expect("valid content-length");
            assert_eq!(raw_body.len(), expected, "mismatched response body length");
        }
        raw_body.to_vec()
    };

    RawHttpResponse {
        status,
        headers,
        body,
    }
}

fn decode_chunked_body_strict(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut idx = 0usize;
    loop {
        let crlf_rel = raw[idx..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .expect("chunk size CRLF");
        let size_line = std::str::from_utf8(&raw[idx..idx + crlf_rel]).expect("utf8 chunk size");
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16).expect("hex chunk size");
        idx += crlf_rel + 2;
        if chunk_len == 0 {
            return out;
        }
        let end = idx + chunk_len;
        out.extend_from_slice(&raw[idx..end]);
        idx = end + 2;
    }
}

/// 构造原始 20 字节集群二进制帧头，用于魔数/版本/flags/长度边界注入测试。
pub fn build_raw_header(
    magic: [u8; 4],
    version: u16,
    frame_type: u8,
    flags: u8,
    req_id: u64,
    payload_len: u32,
) -> [u8; kastron_cluster::FRAME_HEADER_LEN] {
    let mut raw = [0u8; kastron_cluster::FRAME_HEADER_LEN];
    raw[0..4].copy_from_slice(&magic);
    raw[4..6].copy_from_slice(&version.to_be_bytes());
    raw[6] = frame_type;
    raw[7] = flags;
    raw[8..16].copy_from_slice(&req_id.to_be_bytes());
    raw[16..20].copy_from_slice(&payload_len.to_be_bytes());
    raw
}

/// 断言使用指定 Worker 证书包发起 mTLS 控制通道握手被 Master 拒绝。
pub async fn assert_worker_bundle_rejected(
    pki: &TestClusterPki,
    acceptor: &TlsAcceptor,
    bundle: &TlsCertBundle,
    msg: &str,
) {
    let connector = pki
        .worker_tls_config(DynamicTlsMaterial::from_bundle(bundle).unwrap())
        .build_connector(ChannelKind::Control)
        .unwrap();
    let (srv, _cli) =
        run_mtls_handshake(acceptor.clone(), connector, default_master_server_name()).await;
    assert!(srv.is_err(), "{msg}");
}

/// 返回适合环回 E2E 测试的紧凑传输配置（短心跳/租约/退避窗口，仍保留真实流控与硬上限）。
pub fn fast_transport_config() -> kastron_cluster::ClusterTransportConfig {
    kastron_cluster::ClusterTransportConfig {
        handshake_timeout: Duration::from_secs(3),
        heartbeat_interval: Duration::from_millis(120),
        heartbeat_timeout: Duration::from_millis(300),
        heartbeat_miss_limit: 2,
        lease_ttl: Duration::from_millis(700),
        default_request_timeout: Duration::from_secs(3),
        reconnect_initial_backoff: Duration::from_millis(40),
        reconnect_max_backoff: Duration::from_millis(160),
        ..kastron_cluster::ClusterTransportConfig::default()
    }
}

pub fn ephemeral_loopback() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 0))
}

pub fn default_worker_routes() -> Vec<kastron_cluster::RouteBinding> {
    vec![kastron_cluster::RouteBinding {
        prefix: "/v1".to_string(),
        methods: vec!["GET".to_string(), "POST".to_string(), "PUT".to_string()],
        weight: 100,
        max_inflight: 64,
    }]
}

/// 真实本地 TCP 透明中继，可按通道随时强断在途连接以模拟单通道断链或半开故障。
pub struct KillableTcpRelay {
    pub listen_addr: SocketAddr,
    cut_tx: tokio::sync::watch::Sender<u64>,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
    accept_task: tokio::task::JoinHandle<()>,
}

impl KillableTcpRelay {
    pub async fn start(upstream: SocketAddr) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind tcp relay");
        let listen_addr = listener.local_addr().expect("relay local addr");
        let (cut_tx, cut_rx) = tokio::sync::watch::channel(0u64);
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);

        let accept_task = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => break,
                    res = listener.accept() => res,
                };
                let Ok((mut inbound, _)) = accepted else {
                    break;
                };
                let mut my_cut = cut_rx.clone();
                let mut my_shutdown = shutdown_rx.clone();
                let _ = my_cut.borrow_and_update();
                tokio::spawn(async move {
                    let Ok(mut outbound) = TcpStream::connect(upstream).await else {
                        return;
                    };
                    let _ = inbound.set_nodelay(true);
                    let _ = outbound.set_nodelay(true);
                    tokio::select! {
                        _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound) => {}
                        _ = my_cut.changed() => {}
                        _ = my_shutdown.changed() => {}
                    }
                });
            }
        });

        Self {
            listen_addr,
            cut_tx,
            shutdown_tx,
            accept_task,
        }
    }

    /// 立即切断该中继上全部当前活跃 TCP 连接，同时保持监听以接受后续自动重连。
    pub fn cut_active_connections(&self) {
        let next = self.cut_tx.borrow().wrapping_add(1);
        let _ = self.cut_tx.send(next);
    }

    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        self.cut_active_connections();
        let _ = tokio::time::timeout(Duration::from_secs(2), self.accept_task).await;
    }
}

/// 断言 `SupportMatrix` 拒绝结果与对外脱敏 HTTP 状态码严格匹配预期。
pub fn assert_unsupported(
    res: Result<(), kastron_cluster::ClusterError>,
    expected_kind: &'static str,
    expected_status: u16,
) {
    let err = res.expect_err("expected UnsupportedProtocol error");
    match &err {
        kastron_cluster::ClusterError::UnsupportedProtocol { kind, status, .. } => {
            assert_eq!(*kind, expected_kind);
            assert_eq!(*status, expected_status);
        }
        other => panic!("unexpected error variant: {other:?}"),
    }
    assert_eq!(err.into_kastron_error().status().as_u16(), expected_status);
}
