#![forbid(unsafe_code)]

use std::time::Duration;

use kastron::{AccessPolicy, ApiKeyHeaderSource, DocsUiMode, KastronApp, LevelFilter, LogFormat};
use kastron_cluster::ClusterProtocolLimits;
use kastron_config::{
    ConfigError, ConfigLoader, HumanBytes, HumanDuration, MAX_CONFIG_FILE_BYTES, ServerPreset,
};
use kastron_plugin_ipc::PrivilegeMode;
use kastron_plugin_wasm::AllocationStrategy;

// 角色分离的 RFC 8032 规范非弱 Ed25519 测试公钥向量
const PUBKEY_PUBLISHER_1: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
const PUBKEY_AUTHORIZER_1: &str =
    "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";
const WEAK_ZERO_PUBKEY: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn build_all_11_sections_toml() -> String {
    format!(
        r#"
[server]
bind_addr = "0.0.0.0:8443"
preset = "8c16g"
worker_threads = 8
max_connections = 4096
max_concurrency = 512
max_wait_queue = 1024
max_body_bytes = "32MiB"
drain_grace_period = "15s"
peak_rss_target_bytes = "2GiB"

[timeouts]
header_read = "10s"
body_read = "60s"
handler_header = "45s"
stream_idle = "120s"

[auth]
enabled = true
api_key_header = "x-kastron-api-key"
allow_bearer_fallback = false
totp_header = "x-kastron-totp"
require_totp = true
totp_window_steps = 2

[logging]
enabled = true
format = "json"
ansi = false
level = "debug"
queue_capacity = 4096

[openapi]
enabled = true
title = "Kastron Full-Stack API"
version = "2.0.0"
summary = "Unified M0-M7 Gateway"
description = "All 11 M0-M7 sections enabled simultaneously"
docs_ui_mode = "scalar_cdn"
spec_path = "/v2/openapi.json"
docs_path = "/v2/docs"
spec_route_id = "kastron.v2.openapi.json"
docs_route_id = "kastron.v2.openapi.docs"
include_self_routes = true
scalar_script_url = "https://cdn.jsdelivr.net/npm/@scalar/api-reference@1.25.0/dist/browser/standalone.js"
scalar_integrity = "sha384-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

[[openapi.servers]]
url = "https://api.example.com/v2"
description = "Primary production gateway"

[reload]
enabled = true
snapshot_drain_timeout = "12s"
module_shutdown_timeout = "6s"
force_cancel_grace = "500ms"

[storage.sqlite_wal]
enabled = true
db_path = "data/full_stack.db"
read_pool_size = 8
busy_timeout = "300ms"
write_wait_budget = "200ms"
max_write_queue = 256
wal_autocheckpoint_pages = 1000
max_wal_bytes_soft = "32MiB"
metrics_flush_interval = "1s"
totp_window_steps = 2
usage_touch_debounce = "45s"
login_failure_window = "10m"
login_failure_ban_threshold = 6
login_failure_ban_duration = "20m"

[wasm]
enabled = true
allocation_strategy = "pooling"
allow_response_set_cookie = false

[wasm.pooling]
total_component_instances = 64
total_core_instances = 128
total_memories = 128
total_tables = 128
total_stacks = 64
max_memory_size = "32MiB"
table_elements = 2048
max_memories_per_component = 4
max_tables_per_component = 8
max_core_instances_per_component = 8

[wasm.limits]
max_component_bytes = "8MiB"
max_concurrent_compiles = 4
max_compile_wait_queue = 32
max_compile_queued_bytes = "64MiB"
compile_timeout = "15s"
max_cached_components = 128
max_cached_component_bytes = "128MiB"
max_concurrent_invocations = 64
max_wait_queue = 128
max_memory_bytes = "32MiB"
max_table_elements = 2048
max_instances = 8
max_tables = 8
max_memories = 4
max_host_alloc_bytes = "8MiB"
max_host_handles = 32
max_host_io_calls = 16
max_log_entries = 64
max_log_bytes = "16KiB"
max_request_body_bytes = "2MiB"
max_response_body_bytes = "2MiB"
max_headers = 64
max_header_bytes = "16KiB"
epoch_tick_interval = "10ms"
default_invocation_timeout = "5s"
host_io_call_timeout = "2s"

[wasm.default_capabilities]
allow_log = true
allow_clock = true
allowed_kv_prefixes = ["tenant/", "feature/"]
allow_host_http = true
allowed_http_hosts = ["api.example.com", "hooks.example.com:8443"]
allow_private_ips = false
allow_redirects = false

[ipc]
enabled = true

[[ipc.plugins]]
plugin_id = "sidecar-restricted"
executable_path = "C:/kastron/plugins/restricted.exe"
expected_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
working_dir = "C:/kastron/work/restricted"
args = ["--stdio", "--mode=fast"]
privilege_mode = "restricted_current_user"

[ipc.plugins.protocol_budgets]
max_frame_bytes = "2MiB"
max_headers = 64
max_header_bytes = "16KiB"
max_body_bytes = "1MiB"
max_inflight = 32
max_queue = 64
handshake_timeout = "5s"
default_request_timeout = "10s"
allowed_request_headers = ["accept", "content-type", "x-request-id", "x-trace-id"]

[ipc.plugins.resource_policy]
allowed_env = {{ LOG_FORMAT = "json" }}
memory_limit_bytes = "256MiB"
active_process_limit = 4
inherit_stdio = false

[ipc.plugins.supervisor]
heartbeat_interval = "5s"
heartbeat_timeout = "15s"
restart_backoff_initial = "200ms"
restart_backoff_max = "10s"
restart_backoff_multiplier = 2
circuit_window = "30s"
circuit_failure_threshold = 5
circuit_cooldown = "15s"
shutdown_grace = "5s"
session_token_ttl = "30s"

[[ipc.plugins]]
plugin_id = "sidecar-external-sid"
executable_path = "C:/kastron/plugins/external.exe"
working_dir = "C:/kastron/work/external"
privilege_mode = "external_low_privilege_sid"
allowed_peer_sid = "S-1-5-21-3623811015-3361044348-30300820-1013"

[cluster]
enabled = true
role = "worker"
trust_domain = "kastron"
env = "prod"
node_group = "cn-east"
node_id = "worker-01"
master_control_addr = "10.10.0.1:7443"
master_data_addr = "10.10.0.1:7444"
cert_pem_path = "certs/worker.pem"
key_pem_path = "certs/worker.key"
ca_pem_path = "certs/ca.pem"
revocation_list_path = "certs/revoked.json"

[cluster.transport]
tcp_nodelay = true
handshake_timeout = "6s"
heartbeat_interval = "5s"
heartbeat_timeout = "3s"
heartbeat_miss_limit = 3
lease_ttl = "20s"
reconnect_initial_backoff = "500ms"
reconnect_max_backoff = "30s"
request_timeout = "15s"
stream_open_timeout = "2s"
close_grace = "4s"

[cluster.transport.control_yamux]
max_num_streams = 16
max_connection_receive_window = "4MiB"
split_send_size = "16KiB"
open_queue_capacity = 64
inbound_queue_capacity = 64

[cluster.transport.data_yamux]
max_num_streams = 64
max_connection_receive_window = "16MiB"
split_send_size = "16KiB"
open_queue_capacity = 64
inbound_queue_capacity = 64

[cluster.protocol_limits]
max_frame_bytes = "2MiB"
max_headers = 64
max_header_bytes = "16KiB"
max_body_bytes = "1MiB"

[deploy]
enabled = true
state_dir = "data/deploy"
admin_path = "/__kastron_deploy/apply"
max_deploy_body_bytes = "8MiB"
probe_timeout = "5s"
max_active_scopes = 32
max_scope_locks = 64
max_committed_history = 128

[[deploy.routes]]
prefix = "/plugins/echo"
env = "prod"
node_group = "cn-east"
module_id = "echo-v2"

[deploy.trust_root]
artifact_publisher_threshold = 1
artifact_publisher_pubkeys_hex = ["{PUBKEY_PUBLISHER_1}"]
deployment_authorizer_threshold = 1
deployment_authorizer_pubkeys_hex = ["{PUBKEY_AUTHORIZER_1}"]
revoked_key_ids = []
max_clock_skew = "60s"
max_artifact_ttl = "90d"
max_auth_ttl = "24h"

[deploy.capability_ceiling]
allowed_env = "prod"
allowed_node_group = "cn-east"
allow_log = true
allow_clock = true
allowed_kv_prefixes = ["tenant/"]
allowed_http_hosts = ["api.example.com"]
allow_private_ips = false
allow_redirects = false
max_memory_bytes = "32MiB"
max_invocation_timeout = "5s"
max_host_io_calls = 16
max_host_alloc_bytes = "8MiB"
max_log_entries = 64
max_log_bytes = "16KiB"
max_artifact_bytes = "8MiB"
max_staging_bytes = "32MiB"
max_retained_artifacts = 12
"#
    )
}

#[test]
fn all_11_sections_toml_and_json_convert_to_every_runtime_type() {
    let loader = ConfigLoader::new();
    let cfg_toml = loader
        .load_toml_str(&build_all_11_sections_toml())
        .expect("all 11 sections TOML must parse and validate");

    let json_path =
        std::env::temp_dir().join(format!("kastron_full_stack_{}.json", std::process::id()));
    std::fs::write(
        &json_path,
        serde_json::to_string_pretty(&cfg_toml).expect("serialize json"),
    )
    .expect("write temp json");
    let cfg_json = loader
        .load_file(&json_path)
        .expect("full JSON file must parse and validate");
    let _ = std::fs::remove_file(&json_path);

    assert_eq!(cfg_toml, cfg_json);
    assert_eq!(cfg_toml.server.preset, ServerPreset::C8G16);

    let kastron_cfg = cfg_toml.to_kastron_config().unwrap();
    let profile = cfg_toml.to_runtime_profile().unwrap();
    assert_eq!(profile.max_body_bytes, 32 * 1024 * 1024);
    assert_eq!(kastron_cfg.max_body_bytes, 32 * 1024 * 1024);

    assert!(matches!(
        cfg_toml.to_api_key_header_source().unwrap(),
        Some(ApiKeyHeaderSource::HeaderOnly { ref header_name }) if header_name == "x-kastron-api-key"
    ));
    let hx_auth = cfg_toml.to_hx_auth_policy().unwrap().unwrap();
    assert_eq!(hx_auth.api_key_header, "x-kastron-api-key");
    assert!(!hx_auth.allow_bearer_fallback);
    assert_eq!(hx_auth.totp_header, "x-kastron-totp");
    assert!(hx_auth.require_totp);
    assert_eq!(hx_auth.totp_window_steps, 2);

    let logging = cfg_toml.to_logging_config().unwrap().unwrap();
    assert_eq!(logging.format, LogFormat::Json);
    assert!(!logging.ansi);
    assert_eq!(logging.initial_level, LevelFilter::DEBUG);

    let oas_info = cfg_toml.to_openapi_info().unwrap().unwrap();
    assert_eq!(oas_info.summary.as_deref(), Some("Unified M0-M7 Gateway"));
    assert_eq!(oas_info.servers.len(), 1);
    let oas_cfg = cfg_toml
        .to_openapi_config(AccessPolicy::Public)
        .unwrap()
        .unwrap();
    assert!(matches!(oas_cfg.docs_ui, DocsUiMode::ScalarCdn { .. }));
    assert_eq!(oas_cfg.json_route_id.as_str(), "kastron.v2.openapi.json");
    assert_eq!(oas_cfg.docs_route_id.as_str(), "kastron.v2.openapi.docs");

    let app = KastronApp::builder()
        .max_body_bytes(kastron_cfg.max_body_bytes)
        .header_read_timeout(kastron_cfg.header_read_timeout)
        .body_read_timeout(kastron_cfg.body_read_timeout)
        .handler_header_timeout(kastron_cfg.handler_header_timeout)
        .stream_idle_timeout(kastron_cfg.stream_idle_timeout)
        .max_concurrency(kastron_cfg.max_concurrency)
        .max_connections(kastron_cfg.max_connections)
        .max_wait_queue(kastron_cfg.max_wait_queue)
        .mount_openapi(oas_cfg)
        .build()
        .expect("KastronApp::builder() must build cleanly");
    drop(app);

    let reload = cfg_toml.to_reload_config().unwrap().unwrap();
    assert_eq!(reload.drain_timeout, Duration::from_secs(12));

    let wal = cfg_toml.to_wal_storage_config().unwrap().unwrap();
    let pilot = cfg_toml.to_pilot_config().unwrap().unwrap();
    assert_eq!(pilot.profile, profile);
    assert_eq!(pilot.storage, wal);

    let wasm_cfg = cfg_toml.to_wasm_runtime_config().unwrap().unwrap();
    assert!(matches!(
        wasm_cfg.allocation_strategy,
        AllocationStrategy::Pooling(_)
    ));
    let wasm_caps = cfg_toml.to_wasm_default_capabilities().unwrap().unwrap();
    assert!(wasm_caps.allow_host_http);

    let ipc_plugins = cfg_toml.to_ipc_plugin_configs().unwrap().unwrap();
    assert_eq!(ipc_plugins.len(), 2);
    assert_eq!(
        ipc_plugins[0].privilege,
        PrivilegeMode::RestrictedCurrentUser
    );
    assert!(matches!(
        ipc_plugins[1].privilege,
        PrivilegeMode::ExternalLowPrivilegeSid { .. }
    ));

    let cluster_transport = cfg_toml.to_cluster_transport_config().unwrap().unwrap();
    let cluster_limits: ClusterProtocolLimits =
        cfg_toml.to_cluster_protocol_limits().unwrap().unwrap();
    assert_eq!(cluster_transport.protocol, cluster_limits);

    let trust_root = cfg_toml.to_deploy_trust_root().unwrap().unwrap();
    assert!(trust_root.has_quorum());
    let ceiling = cfg_toml.to_deploy_capability_ceiling().unwrap().unwrap();
    assert_eq!(ceiling.allowed_env, "prod");
    let agent_cfg = cfg_toml.to_deploy_agent_config().unwrap().unwrap();
    assert_eq!(agent_cfg.base_runtime_config, wasm_cfg);
    let handler_cfg = cfg_toml.to_deploy_worker_handler_config().unwrap().unwrap();
    assert_eq!(handler_cfg.max_deploy_body_bytes, 8 * 1024 * 1024);
    assert_eq!(handler_cfg.routes.len(), 1);
    assert_eq!(handler_cfg.routes[0].0, "/plugins/echo");
}

#[test]
fn duration_and_bytes_boundary_overflow_and_wire_precision_checks() {
    // HumanDuration: u64::MAX 毫秒、纳秒无损往返、组合溢出拒绝
    let max_ms: HumanDuration = serde_json::from_str(&u64::MAX.to_string()).expect("u64::MAX ms");
    assert_eq!(max_ms.as_duration(), Duration::from_millis(u64::MAX));
    let ns_roundtrip = HumanDuration::parse_str("1s500ns").expect("ns compound");
    assert_eq!(ns_roundtrip.to_string(), "1s500ns");
    assert_eq!(
        HumanDuration::parse_str(&ns_roundtrip.to_string()).unwrap(),
        ns_roundtrip
    );
    assert!(HumanDuration::parse_str("18446744073709551615s1s").is_err());
    assert!(HumanDuration::parse_str("999999999999999999999d").is_err());

    // HumanBytes: u64::MAX 合法，溢出拒绝
    let max_b: HumanBytes = serde_json::from_str(&u64::MAX.to_string()).expect("u64::MAX bytes");
    assert_eq!(max_b.as_u64(), u64::MAX);
    assert!(HumanBytes::parse_str("18446744073709551616B").is_err());
    assert!(HumanBytes::parse_str("18446744073709551615TiB").is_err());

    let loader = ConfigLoader::new();

    // Cluster & IPC 超大时长（u64::MAX 秒 / > 365d）与 "1ns" 截断拒绝，均断言精确变体与字段路径
    let cluster_huge = format!(
        r#"
[cluster]
enabled = true
role = "worker"
master_control_addr = "10.0.0.1:7443"
master_data_addr = "10.0.0.1:7444"
cert_pem_path = "certs/w.pem"
key_pem_path = "certs/w.key"
ca_pem_path = "certs/ca.pem"
[cluster.transport]
request_timeout = "{}s"
"#,
        u64::MAX
    );
    let err = loader.load_toml_str(&cluster_huge).unwrap_err();
    assert!(matches!(
        err,
        ConfigError::Validation {
            section: "cluster.transport",
            ref field,
            ..
        } if field == "request_timeout"
    ));

    let cluster_1ns = r#"
[cluster]
enabled = true
role = "worker"
master_control_addr = "10.0.0.1:7443"
master_data_addr = "10.0.0.1:7444"
cert_pem_path = "certs/w.pem"
key_pem_path = "certs/w.key"
ca_pem_path = "certs/ca.pem"
[cluster.transport]
heartbeat_interval = "1ns"
"#;
    let err = loader.load_toml_str(cluster_1ns).unwrap_err();
    assert!(matches!(
        err,
        ConfigError::Validation {
            section: "cluster.transport",
            ref field,
            ..
        } if field == "heartbeat_interval"
    ));

    let ipc_1ns = r#"
[ipc]
enabled = true
[[ipc.plugins]]
plugin_id = "sub-ms"
executable_path = "C:/kastron/plugins/p.exe"
working_dir = "C:/kastron/work/p"
[ipc.plugins.protocol_budgets]
handshake_timeout = "1ns"
"#;
    let err = loader.load_toml_str(ipc_1ns).unwrap_err();
    assert!(matches!(
        err,
        ConfigError::Validation {
            section: "ipc",
            ref field,
            ..
        } if field == "protocol_budgets.handshake_timeout"
    ));

    let ipc_huge = format!(
        r#"
[ipc]
enabled = true
[[ipc.plugins]]
plugin_id = "huge-timeout"
executable_path = "C:/kastron/plugins/p.exe"
working_dir = "C:/kastron/work/p"
[ipc.plugins.supervisor]
session_token_ttl = "{}s"
"#,
        u64::MAX
    );
    let err = loader.load_toml_str(&ipc_huge).unwrap_err();
    assert!(matches!(
        err,
        ConfigError::Validation {
            section: "ipc",
            ref field,
            ..
        } if field == "supervisor.session_token_ttl"
    ));
}

#[test]
fn strong_assertions_for_validation_cross_section_and_security_rejections() {
    let loader = ConfigLoader::new();

    // 1. 未知字段拼写错误 -> ParseJson
    let err = loader
        .load_toml_str("[timeouts]\nheader_raed = \"5s\"\n")
        .unwrap_err();
    assert!(matches!(err, ConfigError::ParseJson { .. }));

    // 2. 越界超时与体大小 -> 精确段与字段
    let err = loader
        .load_toml_str("[timeouts]\nheader_read = \"0s\"\n")
        .unwrap_err();
    assert!(matches!(
        err,
        ConfigError::Validation {
            section: "timeouts",
            ref field,
            ..
        } if field == "header_read"
    ));

    let err = loader
        .load_toml_str("[server]\nmax_body_bytes = \"129MiB\"\n")
        .unwrap_err();
    assert!(matches!(
        err,
        ConfigError::Conversion {
            section: "server",
            ..
        }
    ));

    // 3. 跨段不一致：TOTP 窗口漂移 + Worker allowed_env 不匹配
    let err = loader
        .load_toml_str(
            "[auth]\nenabled = true\nrequire_totp = true\ntotp_window_steps = 2\n[storage.sqlite_wal]\nenabled = true\ntotp_window_steps = 0\n",
        )
        .unwrap_err();
    assert!(matches!(
        err,
        ConfigError::Validation {
            section: "auth",
            ref field,
            ..
        } if field == "totp_window_steps"
    ));

    let worker_env_mismatch = format!(
        r#"
[cluster]
enabled = true
role = "worker"
env = "prod"
node_group = "edge-a"
master_control_addr = "10.0.0.1:7443"
master_data_addr = "10.0.0.1:7444"
cert_pem_path = "certs/w.pem"
key_pem_path = "certs/w.key"
ca_pem_path = "certs/ca.pem"
[deploy]
enabled = true
[deploy.trust_root]
artifact_publisher_pubkeys_hex = ["{PUBKEY_PUBLISHER_1}"]
deployment_authorizer_pubkeys_hex = ["{PUBKEY_AUTHORIZER_1}"]
[deploy.capability_ceiling]
allowed_env = "staging"
allowed_node_group = "edge-a"
"#
    );
    let err = loader.load_toml_str(&worker_env_mismatch).unwrap_err();
    assert!(matches!(
        err,
        ConfigError::Validation {
            section: "deploy.capability_ceiling",
            ref field,
            ..
        } if field == "allowed_env"
    ));

    // 4. 非 "kastron" 信任域拒绝 + Worker 入站地址拒绝 + Master 同端口拒绝
    let err = loader
        .load_toml_str(
            "[cluster]\nenabled = true\nrole = \"worker\"\ntrust_domain = \"other\"\nmaster_control_addr = \"10.0.0.1:7443\"\nmaster_data_addr = \"10.0.0.1:7444\"\ncert_pem_path = \"certs/w.pem\"\nkey_pem_path = \"certs/w.key\"\nca_pem_path = \"certs/ca.pem\"\n",
        )
        .unwrap_err();
    assert!(matches!(
        err,
        ConfigError::Validation {
            section: "cluster",
            ref field,
            ..
        } if field == "trust_domain"
    ));

    let err = loader
        .load_toml_str(
            "[cluster]\nenabled = true\nrole = \"worker\"\ndata_bind_addr = \"0.0.0.0:7444\"\nmaster_control_addr = \"10.0.0.1:7443\"\nmaster_data_addr = \"10.0.0.1:7444\"\ncert_pem_path = \"certs/w.pem\"\nkey_pem_path = \"certs/w.key\"\nca_pem_path = \"certs/ca.pem\"\n",
        )
        .unwrap_err();
    assert!(matches!(
        err,
        ConfigError::Validation {
            section: "cluster",
            ref field,
            ..
        } if field == "control_bind_addr"
    ));

    let err = loader
        .load_toml_str(
            "[cluster]\nenabled = true\nrole = \"master\"\ncontrol_bind_addr = \"0.0.0.0:7443\"\ndata_bind_addr = \"0.0.0.0:7443\"\ncert_pem_path = \"certs/m.pem\"\nkey_pem_path = \"certs/m.key\"\nca_pem_path = \"certs/ca.pem\"\n",
        )
        .unwrap_err();
    assert!(matches!(
        err,
        ConfigError::Validation {
            section: "cluster",
            ref field,
            ..
        } if field == "data_bind_addr"
    ));

    // 5. OpenAPI 含 `?` 路径拒绝
    let err = loader
        .load_toml_str("[openapi]\nenabled = true\nspec_path = \"/openapi.json?v=1\"\n")
        .unwrap_err();
    assert!(matches!(
        err,
        ConfigError::Validation {
            section: "openapi",
            ref field,
            ..
        } if field == "spec_path"
    ));

    // 6. SQLite 亚毫秒 / 亚秒超时拒绝
    let err = loader
        .load_toml_str("[storage.sqlite_wal]\nenabled = true\nbusy_timeout = \"500us\"\n")
        .unwrap_err();
    assert!(matches!(
        err,
        ConfigError::Conversion {
            section: "storage.sqlite_wal",
            ..
        }
    ));
    let err = loader
        .load_toml_str("[storage.sqlite_wal]\nenabled = true\nusage_touch_debounce = \"500ms\"\n")
        .unwrap_err();
    assert!(matches!(
        err,
        ConfigError::Conversion {
            section: "storage.sqlite_wal",
            ..
        }
    ));

    // 7. WASM allowed_http_hosts 越界端口 :65536 拒绝且不回显原始条目
    let bad_host = "api.example.com:65536";
    let err = loader
        .load_toml_str(&format!(
            "[wasm]\nenabled = true\n[wasm.default_capabilities]\nallowed_http_hosts = [\"{bad_host}\"]\n"
        ))
        .unwrap_err();
    assert!(matches!(
        err,
        ConfigError::Conversion {
            section: "wasm.default_capabilities",
            ..
        }
    ));
    assert!(!err.to_string().contains(bad_host));
    assert!(!format!("{err:?}").contains(bad_host));

    // 8. Deploy allow_redirects = true 与弱全零公钥拒绝
    let err = loader
        .load_toml_str(&format!(
            "[deploy]\nenabled = true\n[deploy.trust_root]\nartifact_publisher_pubkeys_hex = [\"{PUBKEY_PUBLISHER_1}\"]\ndeployment_authorizer_pubkeys_hex = [\"{PUBKEY_AUTHORIZER_1}\"]\n[deploy.capability_ceiling]\nallow_redirects = true\n"
        ))
        .unwrap_err();
    assert!(matches!(
        err,
        ConfigError::Conversion {
            section: "deploy.capability_ceiling",
            ..
        }
    ));

    let err = loader
        .load_toml_str(&format!(
            "[deploy]\nenabled = true\n[deploy.trust_root]\nartifact_publisher_pubkeys_hex = [\"{WEAK_ZERO_PUBKEY}\"]\ndeployment_authorizer_pubkeys_hex = [\"{PUBKEY_AUTHORIZER_1}\"]\n"
        ))
        .unwrap_err();
    assert!(matches!(
        err,
        ConfigError::Validation {
            section: "deploy.trust_root",
            ref field,
            ..
        } if field == "artifact_publisher_pubkeys_hex"
    ));

    // 9. 超 2 MiB 文件与不支持后缀错误仅暴露脱敏文件名，绝不暴露父目录路径
    let dir = std::env::temp_dir().join(format!("kastron_secret_dir_check_{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create temp dir");

    let oversize_path = dir.join("oversize.toml");
    std::fs::write(&oversize_path, "#".repeat(MAX_CONFIG_FILE_BYTES + 1)).expect("write oversize");
    let err_big = loader.load_file(&oversize_path).unwrap_err();
    assert!(matches!(
        err_big,
        ConfigError::FileTooLarge {
            ref file_name,
            max_bytes,
            ..
        } if file_name == "oversize.toml" && max_bytes == MAX_CONFIG_FILE_BYTES
    ));
    assert!(!err_big.to_string().contains("kastron_secret_dir_check_"));
    assert!(!format!("{err_big:?}").contains("kastron_secret_dir_check_"));

    let bad_ext_path = dir.join("config.yaml");
    std::fs::write(&bad_ext_path, "server: {}\n").expect("write yaml");
    let err_ext = loader.load_file(&bad_ext_path).unwrap_err();
    assert!(matches!(
        err_ext,
        ConfigError::UnsupportedFormat { ref file_name } if file_name == "config.yaml"
    ));
    assert!(!err_ext.to_string().contains("kastron_secret_dir_check_"));
    assert!(!format!("{err_ext:?}").contains("kastron_secret_dir_check_"));

    let _ = std::fs::remove_dir_all(&dir);
}
