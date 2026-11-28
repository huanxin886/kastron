#![forbid(unsafe_code)]

use std::sync::Arc;

use http::Request;
use kastron::{AuthVerifier, RouteId};
use kastron_cluster::{
    ClusterRevocationHub, DynamicTlsMaterial, MasterTlsConfig, RevocationList, TlsCertBundle,
    WorkerTlsConfig,
};
use kastron_config::{ConfigError, ConfigLoader};
use kastron_pilot_hx::{
    ApiKeySeed, AuthCredentialStore, HxApiKeyTotpVerifier, SqliteWalStorage, compute_totp_token,
};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, ExtendedKeyUsagePurpose,
    IsCa, KeyPair, KeyUsagePurpose, SanType,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};

struct TestCa {
    cert: Certificate,
    key: KeyPair,
}

impl TestCa {
    fn generate() -> Self {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let mut dn = DistinguishedName::new();
        dn.push(rcgen::DnType::CommonName, "kastron-config-test-ca");
        params.distinguished_name = dn;
        let key = KeyPair::generate().expect("generate ca key");
        let cert = params.self_signed(&key).expect("self sign ca");
        Self { cert, key }
    }

    fn der(&self) -> CertificateDer<'static> {
        self.cert.der().clone()
    }

    fn issue_leaf(&self, dns: &[&str], spiffe_uri: &str) -> TlsCertBundle {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        for name in dns {
            params
                .subject_alt_names
                .push(SanType::DnsName((*name).try_into().expect("valid dns")));
        }
        params
            .subject_alt_names
            .push(SanType::URI(spiffe_uri.try_into().expect("valid spiffe")));
        let key = KeyPair::generate().expect("generate leaf key");
        let cert = params
            .signed_by(&key, &self.cert, &self.key)
            .expect("sign leaf");
        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        TlsCertBundle::new(vec![cert.der().clone()], private_key)
    }
}

#[tokio::test]
async fn hx_verifier_enforces_configured_headers_bearer_fallback_and_totp() {
    let db_dir = std::env::temp_dir().join(format!("kastron_cfg_hx_auth_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&db_dir);
    std::fs::create_dir_all(&db_dir).expect("create temp db dir");
    let db_path = db_dir.join("hx_auth.db");
    let db_path_toml = db_path.to_string_lossy().replace('\\', "/");

    let cfg_toml = format!(
        r#"
[auth]
enabled = true
api_key_header = "x-custom-api-key"
allow_bearer_fallback = false
totp_header = "x-custom-totp"
require_totp = true
totp_window_steps = 1

[storage.sqlite_wal]
enabled = true
db_path = "{db_path_toml}"
totp_window_steps = 1
"#
    );

    let cfg = ConfigLoader::new()
        .load_toml_str(&cfg_toml)
        .expect("auth + sqlite_wal config must validate");
    let wal_cfg = cfg.to_wal_storage_config().unwrap().expect("wal enabled");
    let policy = cfg.to_hx_auth_policy().unwrap().expect("auth enabled");

    let storage = Arc::new(SqliteWalStorage::open(wal_cfg).expect("open sqlite wal"));
    let totp_secret = b"01234567890123456789012345678901".to_vec();
    let seed = ApiKeySeed::from_secret("k_demo", "s_demo_secret_value")
        .with_subject("tenant-a")
        .with_totp_secret(totp_secret.clone())
        .with_require_totp(true);
    storage.upsert_api_key(&seed).await.expect("seed api key");
    storage
        .set_allowed_endpoints("k_demo", &["/api/v1/echo".to_string()])
        .await
        .expect("seed endpoint whitelist");

    let fixed_now: u64 = 1_700_000_100;
    let valid_totp = compute_totp_token(&totp_secret, fixed_now);
    let route_id = RouteId::new("hx.echo");

    let auth_store: Arc<dyn AuthCredentialStore> = storage.clone();
    // 1. 严格自定义头 + 禁用 Bearer 回退 + 启用 TOTP
    let strict_verifier = HxApiKeyTotpVerifier::new(Arc::clone(&auth_store), policy)
        .with_clock(Arc::new(move || fixed_now));

    // Bearer 回退已禁用 -> 必须拒绝
    let (bearer_parts, ()) = Request::builder()
        .uri("/api/v1/echo")
        .header("authorization", "Bearer k_demo.s_demo_secret_value")
        .header("x-custom-totp", &valid_totp)
        .body(())
        .unwrap()
        .into_parts();
    assert!(
        strict_verifier
            .verify(&bearer_parts, &route_id)
            .await
            .is_err(),
        "Authorization: Bearer must be rejected when allow_bearer_fallback = false"
    );

    // 默认旧头 x-api-key 不匹配配置的 x-custom-api-key -> 必须拒绝
    let (default_hdr_parts, ()) = Request::builder()
        .uri("/api/v1/echo")
        .header("x-api-key", "k_demo.s_demo_secret_value")
        .header("x-custom-totp", &valid_totp)
        .body(())
        .unwrap()
        .into_parts();
    assert!(
        strict_verifier
            .verify(&default_hdr_parts, &route_id)
            .await
            .is_err(),
        "default x-api-key must be rejected when custom api_key_header is configured"
    );

    // 缺少自定义 TOTP 头 -> 必须拒绝
    let (missing_totp_parts, ()) = Request::builder()
        .uri("/api/v1/echo")
        .header("x-custom-api-key", "k_demo.s_demo_secret_value")
        .body(())
        .unwrap()
        .into_parts();
    assert!(
        strict_verifier
            .verify(&missing_totp_parts, &route_id)
            .await
            .is_err(),
        "missing totp header must be rejected when require_totp = true"
    );

    // 携带配置的自定义 api_key_header 与 totp_header -> 通过鉴权
    let (ok_parts, ()) = Request::builder()
        .uri("/api/v1/echo")
        .header("x-custom-api-key", "k_demo.s_demo_secret_value")
        .header("x-custom-totp", &valid_totp)
        .body(())
        .unwrap()
        .into_parts();
    let caller = strict_verifier
        .verify(&ok_parts, &route_id)
        .await
        .expect("valid custom headers + TOTP must succeed");
    assert_eq!(caller.subject(), "tenant-a");

    // 2. 切换配置：require_totp = false + allow_bearer_fallback = true -> Bearer 无 TOTP 直接通过
    let bearer_ok_cfg = ConfigLoader::new()
        .load_toml_str(
            "[auth]\nenabled = true\napi_key_header = \"x-custom-api-key\"\nallow_bearer_fallback = true\nrequire_totp = false\n",
        )
        .unwrap();
    let bearer_policy = bearer_ok_cfg.to_hx_auth_policy().unwrap().unwrap();
    assert!(!bearer_policy.require_totp);
    assert!(bearer_policy.allow_bearer_fallback);

    let seed_no_totp = ApiKeySeed::from_secret("k_plain", "s_plain_secret")
        .with_subject("tenant-plain")
        .with_require_totp(false);
    storage
        .upsert_api_key(&seed_no_totp)
        .await
        .expect("seed plain key");
    storage
        .set_allowed_endpoints("k_plain", &["/api/v1/echo".to_string()])
        .await
        .expect("seed plain endpoint");

    let relaxed_verifier = HxApiKeyTotpVerifier::new(Arc::clone(&auth_store), bearer_policy)
        .with_clock(Arc::new(move || fixed_now));
    let (bearer_plain_parts, ()) = Request::builder()
        .uri("/api/v1/echo")
        .header("authorization", "Bearer k_plain.s_plain_secret")
        .body(())
        .unwrap()
        .into_parts();
    let plain_caller = relaxed_verifier
        .verify(&bearer_plain_parts, &route_id)
        .await
        .expect("Bearer fallback with require_totp = false must succeed");
    assert_eq!(plain_caller.subject(), "tenant-plain");

    let _ = storage.shutdown().await;
    let _ = std::fs::remove_dir_all(&db_dir);
}

#[test]
fn master_and_worker_cluster_config_conversions_enforce_role_and_env_binding() {
    let ca = TestCa::generate();
    let master_bundle = ca.issue_leaf(
        &["master.kastron.local"],
        "spiffe://kastron/prod/master/master-01",
    );
    let worker_bundle = ca.issue_leaf(
        &["worker.kastron.local"],
        "spiffe://kastron/prod/worker/worker-01",
    );
    let staging_master_bundle = ca.issue_leaf(
        &["master.kastron.local"],
        "spiffe://kastron/staging/master/master-02",
    );

    let master_tls = MasterTlsConfig::new(
        vec![ca.der()],
        DynamicTlsMaterial::from_bundle(&master_bundle).expect("master tls material"),
        RevocationList::new(),
    );
    let staging_master_tls = MasterTlsConfig::new(
        vec![ca.der()],
        DynamicTlsMaterial::from_bundle(&staging_master_bundle).expect("staging tls material"),
        RevocationList::new(),
    );
    let worker_tls = WorkerTlsConfig::new(
        vec![ca.der()],
        DynamicTlsMaterial::from_bundle(&worker_bundle).expect("worker tls material"),
        ServerName::try_from("master.kastron.local".to_string()).expect("server name"),
    );

    let loader = ConfigLoader::new();

    // 1. Master 节点转换成功，且错误调用 to_worker_cluster_config 或 TLS env 不匹配均被拒绝
    let master_cfg_file = loader
        .load_toml_str(
            r#"
[cluster]
enabled = true
role = "master"
trust_domain = "kastron"
env = "prod"
node_group = "control"
node_id = "master-01"
control_bind_addr = "127.0.0.1:7443"
data_bind_addr = "127.0.0.1:7444"
cert_pem_path = "certs/master.pem"
key_pem_path = "certs/master.key"
ca_pem_path = "certs/ca.pem"
"#,
        )
        .expect("master cluster config must validate");

    let hub = ClusterRevocationHub::new();
    let master_runtime = master_cfg_file
        .to_master_cluster_config(master_tls.clone(), Some(hub.clone()))
        .expect("to_master_cluster_config must succeed")
        .expect("cluster enabled");
    assert_eq!(master_runtime.control_listen_addr.port(), 7443);
    assert_eq!(master_runtime.data_listen_addr.port(), 7444);

    let err_env = master_cfg_file
        .to_master_cluster_config(staging_master_tls, None)
        .unwrap_err();
    assert!(matches!(
        err_env,
        ConfigError::Validation {
            section: "cluster",
            ref field,
            ..
        } if field == "env"
    ));

    let err_wrong_role = master_cfg_file
        .to_worker_cluster_config(worker_tls.clone(), None)
        .unwrap_err();
    assert!(matches!(
        err_wrong_role,
        ConfigError::Validation {
            section: "cluster",
            ref field,
            ..
        } if field == "role"
    ));

    // 2. Worker 节点转换成功，且错误调用 to_master_cluster_config 被拒绝
    let worker_cfg_file = loader
        .load_toml_str(
            r#"
[cluster]
enabled = true
role = "worker"
trust_domain = "kastron"
env = "prod"
node_group = "edge"
node_id = "worker-01"
master_control_addr = "10.0.0.10:7443"
master_data_addr = "10.0.0.10:7444"
cert_pem_path = "certs/worker.pem"
key_pem_path = "certs/worker.key"
ca_pem_path = "certs/ca.pem"
"#,
        )
        .expect("worker cluster config must validate");

    let worker_runtime = worker_cfg_file
        .to_worker_cluster_config(worker_tls, Some(hub.reader()))
        .expect("to_worker_cluster_config must succeed")
        .expect("cluster enabled");
    assert_eq!(worker_runtime.node_id, "worker-01");
    assert_eq!(worker_runtime.master_control_addr.port(), 7443);
    assert_eq!(worker_runtime.master_data_addr.port(), 7444);

    let err_master_on_worker = worker_cfg_file
        .to_master_cluster_config(master_tls, None)
        .unwrap_err();
    assert!(matches!(
        err_master_on_worker,
        ConfigError::Validation {
            section: "cluster",
            ref field,
            ..
        } if field == "role"
    ));
}
