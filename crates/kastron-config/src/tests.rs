use std::time::Duration;

use kastron::{AccessPolicy, ApiKeyHeaderSource, DocsUiMode, LevelFilter, LogFormat};
use kastron_pilot_hx::{HARD_MAX_BODY_BYTES, RuntimeProfile};
use kastron_plugin_ipc::PrivilegeMode;
use kastron_plugin_wasm::AllocationStrategy;
use serde_json::Value;

use crate::env_schema::lookup_static_env_field_kind;
use crate::{ConfigError, ConfigLoader, KastronFileConfig, ServerPreset};

// 两个合法且角色分离的 RFC 8032 规范非弱 Ed25519 公钥（测试向量：由已知种子派生）
const TEST_PUBLISHER_PUBKEY_HEX: &str =
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
const TEST_AUTHORIZER_PUBKEY_HEX: &str =
    "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";

#[test]
fn static_env_schema_covers_every_leaf_of_default_config() {
    fn walk(value: &Value, path: &mut Vec<String>) {
        if let Value::Object(map) = value {
            for (k, v) in map {
                path.push(k.clone());
                walk(v, path);
                path.pop();
            }
        } else {
            let refs: Vec<&str> = path.iter().map(String::as_str).collect();
            assert!(
                lookup_static_env_field_kind(&refs).is_some(),
                "missing static env schema metadata for path `{}`",
                refs.join(".")
            );
        }
    }

    let root = serde_json::to_value(KastronFileConfig::default()).expect("serialize default");
    let mut path = Vec::new();
    walk(&root, &mut path);
}

#[test]
fn defaults_validate_and_convert_cleanly() {
    let cfg = ConfigLoader::new().load_toml_str("").expect("empty toml");
    assert_eq!(cfg.server.preset, ServerPreset::Custom);
    assert_eq!(cfg.server.bind_addr, "127.0.0.1:8080");
    assert_eq!(cfg.to_runtime_profile().unwrap(), RuntimeProfile::custom());
    assert!(cfg.to_logging_config().unwrap().is_some());
    assert!(cfg.to_openapi_info().unwrap().is_none());
    assert!(cfg.to_reload_config().unwrap().is_none());
    assert!(cfg.to_wal_storage_config().unwrap().is_none());
    assert!(cfg.to_wasm_runtime_config().unwrap().is_none());
    assert!(cfg.to_ipc_plugin_configs().unwrap().is_none());
    assert!(cfg.to_cluster_transport_config().unwrap().is_none());
    assert!(cfg.to_deploy_trust_root().unwrap().is_none());
}

#[test]
fn layered_precedence_preset_then_file_then_env_and_cross_representation() {
    // 文件使用裸整数毫秒/字节，环境变量使用单位字符串覆盖（High #2）
    let toml_input = r#"
[server]
preset = " 2C2G "
max_body_bytes = 1048576

[timeouts]
body_read = 5000
handler_header = "45s"
"#;

    let env = [
        ("KASTRON__SERVER__MAX_BODY_BYTES", "64MiB"),
        ("KASTRON__TIMEOUTS__BODY_READ", "30s"),
        ("KASTRON__STORAGE__SQLITE_WAL__ENABLED", "true"),
        ("KASTRON__STORAGE__SQLITE_WAL__READ_POOL_SIZE", "8"),
        (
            "KASTRON__WASM__DEFAULT_CAPABILITIES__ALLOWED_KV_PREFIXES",
            "app/,tenant/",
        ),
        ("UNRELATED_PATH_VAR", "ignored"),
    ];

    let cfg = ConfigLoader::new()
        .load_toml_str_with_env(toml_input, env)
        .expect("layered load");

    assert_eq!(cfg.server.preset, ServerPreset::C2G2);
    assert_eq!(cfg.server.worker_threads, 2);
    assert_eq!(cfg.server.max_connections, 256);
    assert_eq!(cfg.server.max_concurrency, 64);
    assert_eq!(
        cfg.timeouts.stream_idle.as_duration(),
        Duration::from_secs(30)
    );
    assert_eq!(
        cfg.timeouts.handler_header.as_duration(),
        Duration::from_secs(45)
    );
    assert_eq!(cfg.server.max_body_bytes.as_u64(), 64 * 1024 * 1024);
    assert_eq!(
        cfg.timeouts.body_read.as_duration(),
        Duration::from_secs(30)
    );
    assert_eq!(cfg.storage.sqlite_wal.read_pool_size, 8);
    assert_eq!(
        cfg.wasm.default_capabilities.allowed_kv_prefixes,
        vec!["app/".to_string(), "tenant/".to_string()]
    );

    let kastron_cfg = cfg.to_kastron_config().unwrap();
    assert_eq!(kastron_cfg.max_body_bytes, 64 * 1024 * 1024);
    assert!(kastron_cfg.max_body_bytes <= HARD_MAX_BODY_BYTES);
    let pilot_cfg = cfg.to_pilot_config().unwrap().expect("pilot enabled");
    assert_eq!(pilot_cfg.storage.read_pool_size, 8);
    assert_eq!(pilot_cfg.profile.max_body_bytes, 64 * 1024 * 1024);
}

#[test]
fn env_preset_normalization_numeric_ms_and_json_array() {
    let env = [
        ("KASTRON__SERVER__PRESET", " 8C16G "),
        ("KASTRON__TIMEOUTS__HEADER_READ", "2500"),
        (
            "KASTRON__WASM__DEFAULT_CAPABILITIES__ALLOWED_KV_PREFIXES",
            r#"["orders/","billing/"]"#,
        ),
    ];
    let cfg = ConfigLoader::new()
        .load_from_env_iter(env)
        .expect("env load");
    assert_eq!(cfg.server.preset, ServerPreset::C8G16);
    assert_eq!(cfg.server.worker_threads, 8);
    assert_eq!(cfg.server.max_connections, 4096);
    assert_eq!(cfg.server.max_concurrency, 512);
    assert_eq!(cfg.server.max_wait_queue, 1024);
    assert_eq!(cfg.server.max_body_bytes.as_u64(), 2 * 1024 * 1024);
    assert_eq!(
        cfg.timeouts.header_read.as_duration(),
        Duration::from_millis(2500)
    );
    assert_eq!(
        cfg.wasm.default_capabilities.allowed_kv_prefixes,
        vec!["orders/".to_string(), "billing/".to_string()]
    );
}

#[test]
fn rejects_unknown_and_duplicate_keys_and_redacts_both_display_and_debug() {
    let bad_toml = r#"
[server]
unknown_typo_field = 123
"#;
    let err = ConfigLoader::new().load_toml_str(bad_toml).unwrap_err();
    assert!(matches!(err, ConfigError::ParseJson { .. }));
    assert!(err.to_string().contains("unknown_typo_field"));

    // TOML 语法错误绝不回显原始源码行中的敏感内容
    let secret_line = "SUPER_SECRET_PASSWORD_XYZ_98765";
    let bad_toml_syntax = format!("[server]\nbind_addr = \"{secret_line}\n");
    let err_syntax = ConfigLoader::new()
        .load_toml_str(&bad_toml_syntax)
        .unwrap_err();
    assert!(matches!(
        err_syntax,
        ConfigError::ParseToml { line: Some(_), .. }
    ));
    assert!(!err_syntax.to_string().contains(secret_line));
    assert!(!format!("{err_syntax:?}").contains(secret_line));

    // JSON 重复键必须拒绝（Medium #3）
    let dup_json = r#"{"server":{"worker_threads":2,"worker_threads":4}}"#;
    let err_dup_json = ConfigLoader::new().load_json_str(dup_json).unwrap_err();
    assert!(matches!(
        err_dup_json,
        ConfigError::DuplicateKey {
            source_kind: "json",
            ref key
        } if key == "worker_threads"
    ));

    // 规范化环境变量重复键必须拒绝
    let dup_env = [
        ("KASTRON__SERVER__WORKER_THREADS", "2"),
        ("KASTRON__server__worker_threads", "4"),
    ];
    let err_dup_env = ConfigLoader::new().load_from_env_iter(dup_env).unwrap_err();
    assert!(matches!(
        err_dup_env,
        ConfigError::DuplicateKey {
            source_kind: "env",
            ..
        }
    ));

    // 环境变量未知键默认 fail-closed 拒绝，开启 allow_unknown_env(true) 后放行
    let env = [("KASTRON__SERVER__UNKNOWN_KEY", "42")];
    let err_unk = ConfigLoader::new().load_from_env_iter(env).unwrap_err();
    assert!(
        matches!(err_unk, ConfigError::UnknownEnvKey { ref key } if key == "KASTRON__SERVER__UNKNOWN_KEY")
    );
    assert!(
        ConfigLoader::new()
            .allow_unknown_env(true)
            .load_from_env_iter(env)
            .is_ok()
    );

    // 含凭据的非法 WASM 白名单条目在 Display 与 Debug 中均不得回显
    let secret_url = "https://admin:topsecret_pass_999@api.example.com:65536";
    let bad_wasm = format!(
        r#"
[wasm]
enabled = true
[wasm.default_capabilities]
allow_host_http = true
allowed_http_hosts = ["{secret_url}"]
"#
    );
    let err_wasm = ConfigLoader::new().load_toml_str(&bad_wasm).unwrap_err();
    assert!(!err_wasm.to_string().contains("topsecret_pass_999"));
    assert!(!format!("{err_wasm:?}").contains("topsecret_pass_999"));
}

#[test]
fn lossless_toml_roundtrip_for_disabled_admin_path_and_unlimited_ipc_memory() {
    let json_input = r#"{
        "ipc": {
            "enabled": true,
            "plugins": [{
                "plugin_id": "echo-unlimited",
                "executable_path": "C:/plugins/echo.exe",
                "working_dir": "C:/plugin-work/echo",
                "resource_policy": {
                    "memory_limit_bytes": null
                }
            }]
        },
        "deploy": {
            "enabled": false,
            "admin_path": null
        }
    }"#;
    let cfg = ConfigLoader::new()
        .load_json_str(json_input)
        .expect("load json with nulls");
    assert_eq!(cfg.deploy.admin_path, None);
    assert_eq!(cfg.ipc.plugins[0].resource_policy.memory_limit_bytes, None);

    let toml_out = toml::to_string(&cfg).expect("serialize to toml");
    let reloaded = ConfigLoader::new()
        .load_toml_str(&toml_out)
        .expect("reload from toml");
    assert_eq!(reloaded.deploy.admin_path, None);
    assert_eq!(
        reloaded.ipc.plugins[0].resource_policy.memory_limit_bytes,
        None
    );
    assert_eq!(cfg, reloaded);
}

#[test]
fn loads_and_converts_all_m0_to_m7_modules_from_toml_and_json() {
    let full_toml = format!(
        r#"
[server]
bind_addr = "0.0.0.0:9090"
preset = "4c8g"
max_body_bytes = "16MiB"

[timeouts]
header_read = "8s"
body_read = "20s"
handler_header = "25s"
stream_idle = "90s"

[auth]
enabled = true
api_key_header = "x-custom-key"
allow_bearer_fallback = false
totp_header = "x-custom-totp"
require_totp = true
totp_window_steps = 2

[logging]
enabled = true
format = "json"
level = "debug"
queue_capacity = 2048

[openapi]
enabled = true
title = "Kastron Unified API"
version = "1.2.3"
summary = "Unified gateway"
description = "Full M0-M7 stack"
docs_ui_mode = "inline_minimal"
spec_path = "/api/openapi.json"
docs_path = "/api/docs"
spec_route_id = "custom.oas.spec"
docs_route_id = "custom.oas.docs"

[[openapi.servers]]
url = "https://api.example.com"
description = "Production"

[reload]
enabled = true
snapshot_drain_timeout = "12s"
module_shutdown_timeout = "6s"
force_cancel_grace = "500ms"

[storage.sqlite_wal]
enabled = true
db_path = "data/prod.db"
read_pool_size = 6
busy_timeout = "300ms"
write_wait_budget = "200ms"
max_write_queue = 256
wal_autocheckpoint_pages = 500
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
total_component_instances = 32
total_core_instances = 64
total_memories = 64
total_tables = 64
total_stacks = 32
max_memory_size = "16MiB"
table_elements = 1024

[wasm.limits]
max_component_bytes = "4MiB"
max_concurrent_invocations = 32
max_memory_bytes = "16MiB"
default_invocation_timeout = "5s"

[wasm.default_capabilities]
allow_log = true
allow_clock = true
allowed_kv_prefixes = ["tenant/"]
allow_host_http = true
allowed_http_hosts = ["api.example.com"]
allow_private_ips = false
allow_redirects = false

[ipc]
enabled = true

[[ipc.plugins]]
plugin_id = "echo-worker"
executable_path = "C:/plugins/echo.exe"
working_dir = "C:/plugin-work/echo"
expected_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
args = ["--stdio"]
privilege_mode = "restricted_current_user"

[cluster]
enabled = true
role = "worker"
trust_domain = "kastron"
env = "prod"
node_group = "edge-cn"
node_id = "worker-01"
master_control_addr = "10.0.0.1:7443"
master_data_addr = "10.0.0.1:7444"
cert_pem_path = "certs/worker.pem"
key_pem_path = "certs/worker.key"
ca_pem_path = "certs/ca.pem"

[cluster.transport]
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
node_group = "edge-cn"
module_id = "echo-mod"

[deploy.trust_root]
artifact_publisher_threshold = 1
artifact_publisher_pubkeys_hex = ["{TEST_PUBLISHER_PUBKEY_HEX}"]
deployment_authorizer_threshold = 1
deployment_authorizer_pubkeys_hex = ["{TEST_AUTHORIZER_PUBKEY_HEX}"]
max_clock_skew = "60s"
max_artifact_ttl = "30d"
max_auth_ttl = "12h"

[deploy.capability_ceiling]
allowed_env = "prod"
allowed_node_group = "edge-cn"
allow_log = true
allow_clock = false
allowed_kv_prefixes = ["tenant/"]
allowed_http_hosts = ["api.example.com"]
allow_private_ips = false
allow_redirects = false
max_memory_bytes = "16MiB"
max_invocation_timeout = "5s"
max_host_io_calls = 8
max_host_alloc_bytes = "4MiB"
max_log_entries = 32
max_log_bytes = "8KiB"
max_artifact_bytes = "4MiB"
max_staging_bytes = "16MiB"
max_retained_artifacts = 8
"#
    );

    let cfg = ConfigLoader::new()
        .load_toml_str(&full_toml)
        .expect("full M0-M7 toml should load and validate");

    let json_str = serde_json::to_string_pretty(&cfg).expect("serialize to json");
    let cfg_from_json = ConfigLoader::new()
        .load_json_str(&json_str)
        .expect("reload from json");
    assert_eq!(cfg, cfg_from_json);

    assert_eq!(
        cfg.to_kastron_config().unwrap().max_body_bytes,
        16 * 1024 * 1024
    );
    assert!(matches!(
        cfg.to_api_key_header_source().unwrap(),
        Some(ApiKeyHeaderSource::HeaderOnly { .. })
    ));
    let hx_auth = cfg.to_hx_auth_policy().unwrap().unwrap();
    assert_eq!(hx_auth.api_key_header, "x-custom-key");
    assert!(!hx_auth.allow_bearer_fallback);
    assert_eq!(hx_auth.totp_header, "x-custom-totp");
    assert!(hx_auth.require_totp);
    assert_eq!(hx_auth.totp_window_steps, 2);

    let log_cfg = cfg.to_logging_config().unwrap().unwrap();
    assert_eq!(log_cfg.format, LogFormat::Json);
    assert!(!log_cfg.ansi);
    assert_eq!(log_cfg.initial_level, LevelFilter::DEBUG);
    assert_eq!(log_cfg.queue_capacity, 2048);

    let oas = cfg
        .to_openapi_config(AccessPolicy::Public)
        .unwrap()
        .unwrap();
    assert_eq!(oas.docs_ui, DocsUiMode::InlineMinimal);
    assert_eq!(oas.json_path, "/api/openapi.json");
    assert_eq!(oas.docs_path.as_deref(), Some("/api/docs"));
    assert_eq!(oas.json_route_id.as_str(), "custom.oas.spec");
    assert_eq!(oas.docs_route_id.as_str(), "custom.oas.docs");
    assert_eq!(oas.info.summary.as_deref(), Some("Unified gateway"));
    assert_eq!(oas.info.servers.len(), 1);

    let reload = cfg.to_reload_config().unwrap().unwrap();
    assert_eq!(reload.drain_timeout, Duration::from_secs(12));

    let wal = cfg.to_wal_storage_config().unwrap().unwrap();
    assert_eq!(wal.read_pool_size, 6);
    assert_eq!(wal.max_wal_bytes_soft, 32 * 1024 * 1024);

    let wasm_cfg = cfg.to_wasm_runtime_config().unwrap().unwrap();
    assert!(matches!(
        wasm_cfg.allocation_strategy,
        AllocationStrategy::Pooling(_)
    ));
    let wasm_caps = cfg.to_wasm_default_capabilities().unwrap().unwrap();
    assert!(wasm_caps.allow_log);
    assert!(wasm_caps.allow_host_http);

    let ipc_plugins = cfg.to_ipc_plugin_configs().unwrap().unwrap();
    assert_eq!(ipc_plugins.len(), 1);
    assert_eq!(ipc_plugins[0].plugin_id, "echo-worker");
    assert_eq!(
        ipc_plugins[0].privilege,
        PrivilegeMode::RestrictedCurrentUser
    );

    let cluster_transport = cfg.to_cluster_transport_config().unwrap().unwrap();
    assert_eq!(
        cluster_transport.default_request_timeout,
        Duration::from_secs(15)
    );
    assert_eq!(cluster_transport.protocol.max_frame_bytes, 2 * 1024 * 1024);

    let trust_root = cfg.to_deploy_trust_root().unwrap().unwrap();
    assert!(trust_root.has_quorum());
    assert_eq!(trust_root.clock_policy.max_artifact_ttl_secs, 30 * 86_400);

    let ceiling = cfg.to_deploy_capability_ceiling().unwrap().unwrap();
    assert_eq!(ceiling.allowed_env, "prod");
    assert_eq!(ceiling.allowed_node_group, "edge-cn");

    let agent_cfg = cfg.to_deploy_agent_config().unwrap().unwrap();
    assert_eq!(agent_cfg.max_active_scopes, 32);
    let handler_cfg = cfg.to_deploy_worker_handler_config().unwrap().unwrap();
    assert_eq!(
        handler_cfg.deploy_endpoint_path.as_deref(),
        Some("/__kastron_deploy/apply")
    );
    assert_eq!(handler_cfg.max_deploy_body_bytes, 8 * 1024 * 1024);
    assert_eq!(handler_cfg.routes.len(), 1);
    assert_eq!(handler_cfg.routes[0].0, "/plugins/echo");
}

#[test]
fn rejects_non_kastron_trust_domain_sub_ms_wire_timeouts_and_bad_openapi_path() {
    // 非 kastron 信任域拒绝
    let bad_td = r#"
[cluster]
enabled = true
role = "worker"
trust_domain = "custom-domain"
master_control_addr = "10.0.0.1:7443"
master_data_addr = "10.0.0.1:7444"
cert_pem_path = "certs/w.pem"
key_pem_path = "certs/w.key"
ca_pem_path = "certs/ca.pem"
"#;
    let err = ConfigLoader::new().load_toml_str(bad_td).unwrap_err();
    assert!(matches!(
        err,
        ConfigError::Validation {
            section: "cluster",
            ref field,
            ..
        } if field == "trust_domain"
    ));

    // 集群心跳 "1ns" 截断为 0ms 拒绝
    let sub_ms = r#"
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
    let err = ConfigLoader::new().load_toml_str(sub_ms).unwrap_err();
    assert!(matches!(
        err,
        ConfigError::Validation {
            section: "cluster.transport",
            ref field,
            ..
        } if field == "heartbeat_interval"
    ));

    // OpenAPI spec_path 含 `?` 拒绝
    let bad_oas = r#"
[openapi]
enabled = true
spec_path = "/openapi.json?x=1"
"#;
    let err = ConfigLoader::new().load_toml_str(bad_oas).unwrap_err();
    assert!(matches!(
        err,
        ConfigError::Validation {
            section: "openapi",
            ref field,
            ..
        } if field == "spec_path"
    ));

    // 文件路径错误仅暴露脱敏 basename，不泄露父目录路径
    let secret_dir = std::env::temp_dir().join("secret_parent_dir_token_xyz");
    let missing_file = secret_dir.join("kastron.toml");
    let err = ConfigLoader::new().load_file(&missing_file).unwrap_err();
    assert!(!err.to_string().contains("secret_parent_dir_token_xyz"));
    assert!(!format!("{err:?}").contains("secret_parent_dir_token_xyz"));
}
