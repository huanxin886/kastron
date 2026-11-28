#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

use kastron::{AccessPolicy, ApiKeyHeaderSource, LevelFilter, LogFormat};
use kastron_config::{
    ConfigError, ConfigLoader, KastronFileConfig, ServerPreset, is_sensitive_key, redact_for_key,
    sanitize_file_name,
};
use kastron_pilot_hx::{HARD_MAX_BODY_BYTES, RuntimeProfile};

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("crates/kastron-config must reside two levels under workspace root")
        .to_path_buf()
}

fn assert_error_never_leaks(err: &ConfigError, forbidden_substrings: &[&str]) {
    let display = err.to_string();
    let debug = format!("{err:?}");
    for needle in forbidden_substrings {
        assert!(
            !display.contains(needle),
            "ConfigError Display leaked `{needle}`: {display}"
        );
        assert!(
            !debug.contains(needle),
            "ConfigError Debug leaked `{needle}`: {debug}"
        );
    }
}

/// 从模板注释中提取 `>>> {marker}_START` 与 `<<< {marker}_END` 之间的完整示例并取消首层 `# ` 注释。
fn extract_commented_example(template: &str, marker: &str) -> String {
    let start_tag = format!("# >>> {marker}_START");
    let end_tag = format!("# <<< {marker}_END");
    let mut collecting = false;
    let mut lines = Vec::new();
    for line in template.lines() {
        let trimmed = line.trim();
        if trimmed == start_tag {
            collecting = true;
            continue;
        }
        if trimmed == end_tag {
            assert!(collecting, "end tag `{end_tag}` found before start tag");
            return lines.join("\n");
        }
        if collecting {
            if let Some(rest) = line.strip_prefix("# ") {
                lines.push(rest);
            } else if line == "#" {
                lines.push("");
            } else {
                lines.push(line);
            }
        }
    }
    panic!("missing commented example block `{marker}`");
}

/// 替换模板中从独立表头行 `section_header` 开始直至下一个独立表头行 `next_header`（或文件尾）之间的整段配置。
fn replace_toml_region(
    template: &str,
    section_header: &str,
    next_header: Option<&str>,
    replacement: &str,
) -> String {
    let lines: Vec<&str> = template.lines().collect();
    let start_idx = lines
        .iter()
        .position(|line| line.trim() == section_header)
        .unwrap_or_else(|| panic!("section header line `{section_header}` not found"));
    let end_idx = match next_header {
        Some(next) => lines[start_idx + 1..]
            .iter()
            .position(|line| line.trim() == next)
            .map(|offset| start_idx + 1 + offset)
            .unwrap_or_else(|| {
                panic!("next header line `{next}` not found after `{section_header}`")
            }),
        None => lines.len(),
    };
    let mut out = Vec::with_capacity(lines.len());
    out.extend_from_slice(&lines[..start_idx]);
    out.push(replacement);
    out.extend_from_slice(&lines[end_idx..]);
    out.join("\n")
}

#[test]
fn bilingual_example_templates_parse_validate_and_match_identically() {
    let root = workspace_root();
    let zh_path = root.join("config").join("kastron.example.zh-CN.toml");
    let en_path = root.join("config").join("kastron.example.en-US.toml");

    let loader = ConfigLoader::new();
    let zh_cfg = loader
        .load_file(&zh_path)
        .expect("zh-CN template must parse and validate cleanly");
    let en_cfg = loader
        .load_file(&en_path)
        .expect("en-US template must parse and validate cleanly");

    // 铁律：双语模板解析结果必须完全一致且对齐默认安全基线（零双语漂移）。
    assert_eq!(zh_cfg, en_cfg, "zh-CN and en-US templates must never drift");
    assert_eq!(zh_cfg, KastronFileConfig::default());

    assert_eq!(
        zh_cfg.server.parsed_bind_addr().unwrap().to_string(),
        "127.0.0.1:8080"
    );
    assert_eq!(
        zh_cfg.to_runtime_profile().unwrap(),
        RuntimeProfile::custom()
    );
    let kastron_cfg = zh_cfg.to_kastron_config().unwrap();
    assert_eq!(kastron_cfg.max_body_bytes, 1024 * 1024);

    assert!(matches!(
        zh_cfg.to_api_key_header_source().unwrap(),
        Some(ApiKeyHeaderSource::HeaderOrBearer { .. })
    ));
    let hx_auth = zh_cfg.to_hx_auth_policy().unwrap().expect("auth enabled");
    assert_eq!(hx_auth.api_key_header, "x-api-key");
    assert!(hx_auth.allow_bearer_fallback);
    assert_eq!(hx_auth.totp_header, "x-totp-token");
    assert!(!hx_auth.require_totp);
    assert_eq!(hx_auth.totp_window_steps, 1);

    let logging = zh_cfg
        .to_logging_config()
        .unwrap()
        .expect("logging enabled");
    assert_eq!(logging.format, LogFormat::Compact);
    assert!(logging.ansi);
    assert_eq!(logging.initial_level, LevelFilter::INFO);

    assert!(zh_cfg.to_openapi_info().unwrap().is_none());
    assert!(
        zh_cfg
            .to_openapi_config(AccessPolicy::Public)
            .unwrap()
            .is_none()
    );
    assert!(zh_cfg.to_reload_config().unwrap().is_none());
    assert!(zh_cfg.to_wal_storage_config().unwrap().is_none());
    assert!(zh_cfg.to_pilot_config().unwrap().is_none());
    assert!(zh_cfg.to_wasm_runtime_config().unwrap().is_none());
    assert!(zh_cfg.to_wasm_default_capabilities().unwrap().is_none());
    assert!(zh_cfg.to_ipc_plugin_configs().unwrap().is_none());
    assert!(zh_cfg.to_cluster_transport_config().unwrap().is_none());
    assert!(zh_cfg.to_cluster_protocol_limits().unwrap().is_none());
    assert!(zh_cfg.to_deploy_trust_root().unwrap().is_none());
    assert!(zh_cfg.to_deploy_capability_ceiling().unwrap().is_none());
    assert!(zh_cfg.to_deploy_agent_config().unwrap().is_none());
    assert!(zh_cfg.to_deploy_worker_handler_config().unwrap().is_none());
}

#[test]
fn commented_template_examples_activate_cleanly_in_both_languages() {
    let root = workspace_root();
    let zh_raw =
        std::fs::read_to_string(root.join("config/kastron.example.zh-CN.toml")).expect("read zh");
    let en_raw =
        std::fs::read_to_string(root.join("config/kastron.example.en-US.toml")).expect("read en");
    let loader = ConfigLoader::new();

    for (lang, raw) in [("zh-CN", &zh_raw), ("en-US", &en_raw)] {
        // 1. 启用 OpenAPI CDN + Servers 示例
        let oas_block = extract_commented_example(raw, "EXAMPLE_OPENAPI_CDN");
        let with_oas = replace_toml_region(raw, "[openapi]", Some("[reload]"), &oas_block);
        let cfg = loader
            .load_toml_str(&with_oas)
            .unwrap_or_else(|e| panic!("{lang} OpenAPI CDN example failed: {e}"));
        let oas = cfg
            .to_openapi_config(AccessPolicy::Public)
            .unwrap()
            .expect("openapi enabled");
        assert_eq!(oas.info.servers.len(), 1);

        // 2. 启用 IPC 侧车插件示例
        let ipc_block = extract_commented_example(raw, "EXAMPLE_IPC");
        let with_ipc = replace_toml_region(raw, "[ipc]", Some("[cluster]"), &ipc_block);
        let cfg = loader
            .load_toml_str(&with_ipc)
            .unwrap_or_else(|e| panic!("{lang} IPC example failed: {e}"));
        let plugins = cfg.to_ipc_plugin_configs().unwrap().expect("ipc enabled");
        assert_eq!(plugins.len(), 1);
        assert_eq!(plugins[0].plugin_id, "echo-worker");

        // 3. 启用 Cluster Master 示例
        let master_block = extract_commented_example(raw, "EXAMPLE_CLUSTER_MASTER");
        let with_master =
            replace_toml_region(raw, "[cluster]", Some("[cluster.transport]"), &master_block);
        let cfg = loader
            .load_toml_str(&with_master)
            .unwrap_or_else(|e| panic!("{lang} Cluster Master example failed: {e}"));
        assert!(cfg.to_cluster_transport_config().unwrap().is_some());

        // 4. 联合启用 Cluster Worker + Deploy 示例（含 env/node_group 跨段一致校验与 [[deploy.routes]]）
        let worker_block = extract_commented_example(raw, "EXAMPLE_CLUSTER_WORKER");
        let deploy_block = extract_commented_example(raw, "EXAMPLE_DEPLOY");
        let with_worker =
            replace_toml_region(raw, "[cluster]", Some("[cluster.transport]"), &worker_block);
        let with_worker_deploy = replace_toml_region(&with_worker, "[deploy]", None, &deploy_block);
        let cfg = loader
            .load_toml_str(&with_worker_deploy)
            .unwrap_or_else(|e| panic!("{lang} Worker + Deploy example failed: {e}"));
        assert!(cfg.to_cluster_transport_config().unwrap().is_some());
        assert!(cfg.to_deploy_trust_root().unwrap().unwrap().has_quorum());
        let handler = cfg.to_deploy_worker_handler_config().unwrap().unwrap();
        assert_eq!(handler.routes.len(), 1);
        assert_eq!(handler.routes[0].0, "/plugins/echo");
    }
}

#[test]
fn calibrated_presets_preset_normalization_and_zero_wait_queue() {
    let loader = ConfigLoader::new();

    let cases = [
        ("2c2g", ServerPreset::C2G2, RuntimeProfile::preset_2c2g()),
        ("4c8g", ServerPreset::C4G8, RuntimeProfile::preset_4c8g()),
        ("8c16g", ServerPreset::C8G16, RuntimeProfile::preset_8c16g()),
        ("custom", ServerPreset::Custom, RuntimeProfile::custom()),
    ];

    for (name, expected_preset, expected_profile) in cases {
        let toml_src = format!("[server]\npreset = \"{name}\"\n");
        let cfg = loader
            .load_toml_str(&toml_src)
            .unwrap_or_else(|err| panic!("preset {name} failed: {err}"));
        assert_eq!(cfg.server.preset, expected_preset);
        assert_eq!(cfg.to_runtime_profile().unwrap(), expected_profile);
    }

    // 验证校准后的 8c16g 预设与大小写/空白规范化（文件与环境变量双路径）
    let file_norm = loader
        .load_toml_str("[server]\npreset = \" 8C16G \"\n")
        .expect("file preset should normalize");
    assert_eq!(file_norm.server.preset, ServerPreset::C8G16);
    assert_eq!(file_norm.server.worker_threads, 8);
    assert_eq!(file_norm.server.max_connections, 4096);
    assert_eq!(file_norm.server.max_concurrency, 512);
    assert_eq!(file_norm.server.max_wait_queue, 1024);
    assert_eq!(file_norm.server.max_body_bytes.as_u64(), 2 * 1024 * 1024);

    let env_norm = loader
        .load_from_env_iter([("KASTRON__SERVER__PRESET", "  8C16G\t")])
        .expect("env preset should normalize");
    assert_eq!(env_norm, file_norm);

    // 验证 max_wait_queue = 0（立即拒绝）与 32 MiB / 128 MiB 大请求体突破旧 4 MiB 上限
    let custom_large = loader
        .load_toml_str(
            "[server]\npreset = \"2c2g\"\nmax_wait_queue = 0\nmax_body_bytes = \"32MiB\"\n",
        )
        .expect("2c2g with max_wait_queue=0 and 32MiB body must succeed");
    assert_eq!(custom_large.server.max_wait_queue, 0);
    assert_eq!(
        custom_large.to_runtime_profile().unwrap().max_body_bytes,
        32 * 1024 * 1024
    );

    let at_cap = loader
        .load_toml_str("[server]\nmax_body_bytes = \"128MiB\"\n")
        .expect("128MiB cap must succeed");
    assert_eq!(
        at_cap.to_runtime_profile().unwrap().max_body_bytes,
        HARD_MAX_BODY_BYTES
    );
}

#[test]
fn cross_representation_env_overrides_and_lossless_toml_disabled_states() {
    let loader = ConfigLoader::new();

    // High #2：静态 Schema 支持文件数字 <-> 环境变量单位字符串双向覆盖
    let num_file = r#"
[server]
max_body_bytes = 1048576

[timeouts]
body_read = 5000
"#;
    let cfg_str_env = loader
        .load_toml_str_with_env(
            num_file,
            [
                ("KASTRON__SERVER__MAX_BODY_BYTES", "32MiB"),
                ("KASTRON__TIMEOUTS__BODY_READ", "30s"),
            ],
        )
        .expect("string env overriding numeric file values must succeed");
    assert_eq!(cfg_str_env.server.max_body_bytes.as_u64(), 32 * 1024 * 1024);
    assert_eq!(
        cfg_str_env.timeouts.body_read.as_duration(),
        Duration::from_secs(30)
    );

    let str_file = r#"
[server]
max_body_bytes = "2MiB"

[timeouts]
body_read = "15s"
"#;
    let cfg_num_env = loader
        .load_toml_str_with_env(
            str_file,
            [
                ("KASTRON__SERVER__MAX_BODY_BYTES", "33554432"),
                ("KASTRON__TIMEOUTS__BODY_READ", "5000"),
            ],
        )
        .expect("numeric env overriding string file values must succeed");
    assert_eq!(cfg_num_env.server.max_body_bytes.as_u64(), 32 * 1024 * 1024);
    assert_eq!(
        cfg_num_env.timeouts.body_read.as_duration(),
        Duration::from_millis(5000)
    );

    // load_from_os_env_iter 过滤前缀，正常覆盖并忽略无关变量
    let os_cfg = loader
        .load_from_os_env_iter([
            (
                OsString::from("KASTRON__SERVER__WORKER_THREADS"),
                OsString::from("7"),
            ),
            (
                OsString::from("UNRELATED_OS_VAR"),
                OsString::from("ignored"),
            ),
        ])
        .expect("load_from_os_env_iter must succeed");
    assert_eq!(os_cfg.server.worker_threads, 7);

    // High #5：TOML 无损关闭态往返（deploy.admin_path = "" & ipc.memory_limit_bytes = "0B"）
    let disabled_json = r#"{
        "deploy": { "admin_path": null },
        "ipc": {
            "enabled": true,
            "plugins": [{
                "plugin_id": "unlimited-mem",
                "executable_path": "C:/kastron/plugins/p.exe",
                "working_dir": "C:/kastron/work/p",
                "resource_policy": { "memory_limit_bytes": null }
            }]
        }
    }"#;
    let from_json = loader
        .load_json_str(disabled_json)
        .expect("JSON null disabled states must load");
    assert_eq!(from_json.deploy.admin_path, None);
    assert_eq!(
        from_json.ipc.plugins[0].resource_policy.memory_limit_bytes,
        None
    );

    let roundtrip_toml = toml::to_string(&from_json).expect("serialize to TOML");
    assert!(
        roundtrip_toml.contains("admin_path = \"\""),
        "admin_path=None must serialize as empty string in TOML"
    );
    assert!(
        roundtrip_toml.contains("memory_limit_bytes = \"0B\""),
        "memory_limit_bytes=None must serialize as 0B in TOML"
    );
    let reloaded = loader
        .load_toml_str(&roundtrip_toml)
        .expect("TOML roundtrip must preserve None without reviving defaults");
    assert_eq!(reloaded.deploy.admin_path, None);
    assert_eq!(
        reloaded.ipc.plugins[0].resource_policy.memory_limit_bytes,
        None
    );

    // 也验证直接通过环境变量清空 deploy.admin_path 并往返 TOML 不复活
    let env_disabled = loader
        .load_from_env_iter([("KASTRON__DEPLOY__ADMIN_PATH", "")])
        .expect("empty env should set deploy.admin_path = None");
    assert_eq!(env_disabled.deploy.admin_path, None);
    let env_roundtrip = loader
        .load_toml_str(&toml::to_string(&env_disabled).unwrap())
        .unwrap();
    assert_eq!(env_roundtrip.deploy.admin_path, None);
}

#[test]
fn duplicate_keys_unknown_env_and_full_error_sanitization_display_and_debug() {
    let loader = ConfigLoader::new();

    // 1. JSON 重复键拒绝
    let dup_json = r#"{"server":{"worker_threads":2,"worker_threads":4}}"#;
    let err_dup_json = loader.load_json_str(dup_json).unwrap_err();
    assert!(matches!(
        err_dup_json,
        ConfigError::DuplicateKey {
            source_kind: "json",
            ref key
        } if key == "worker_threads"
    ));

    // 2. 规范化环境变量重复键拒绝
    let err_dup_env = loader
        .load_from_env_iter([
            ("KASTRON__SERVER__WORKER_THREADS", "2"),
            ("KASTRON__server__worker_threads", "4"),
        ])
        .unwrap_err();
    assert!(matches!(
        err_dup_env,
        ConfigError::DuplicateKey {
            source_kind: "env",
            ref key
        } if key == "KASTRON__server__worker_threads"
    ));

    // 3. 未知环境变量 fail-closed 与 allow_unknown_env(true)
    for bad_key in [
        "KASTRON__SERVER__TYPO_FIELD",
        "KASTRON__SERVER",
        "KASTRON__SERVER__",
        "KASTRON__",
    ] {
        let err = loader.load_from_env_iter([(bad_key, "1")]).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::UnknownEnvKey { ref key } if key == bad_key
        ));
    }
    let allowed = ConfigLoader::new()
        .allow_unknown_env(true)
        .load_from_env_iter([
            ("KASTRON__SERVER__TYPO_FIELD", "123"),
            ("KASTRON__SERVER__WORKER_THREADS", "5"),
        ])
        .expect("allow_unknown_env(true) ignores unknown keys");
    assert_eq!(allowed.server.worker_threads, 5);

    // 4. 脱敏辅助函数核验
    assert!(is_sensitive_key("KASTRON__AUTH__API_KEY_HEADER"));
    assert_eq!(redact_for_key("DB_SECRET_TOKEN", "raw"), "<redacted>");
    assert_eq!(
        sanitize_file_name(Path::new("C:/secret_parent_dir/kastron.toml")),
        "kastron.toml"
    );
    assert_eq!(
        sanitize_file_name(Path::new("C:/secret_parent_dir/prod_secret_key.toml")),
        "<redacted-file>"
    );

    // 5. TOML 语法错误绝不在 Display 或 Debug 中泄露源码行上的明文凭据
    let secret_toml_line = "SUPER_SECRET_INLINE_TOKEN_987654";
    let bad_toml = format!("[auth]\napi_key_header = \"{secret_toml_line}\"\nbad_syntax = [1, 2\n");
    let err_toml = loader.load_toml_str(&bad_toml).unwrap_err();
    assert!(matches!(err_toml, ConfigError::ParseToml { .. }));
    assert_error_never_leaks(&err_toml, &[secret_toml_line]);

    // 6. 文件 I/O 错误不泄露父目录路径与敏感文件名
    let secret_parent = "secret_tenant_dir_xyz_999";
    let secret_fname = "my_private_secret_token.toml";
    let missing = std::env::temp_dir().join(secret_parent).join(secret_fname);
    let err_io = loader.load_file(&missing).unwrap_err();
    assert!(matches!(
        err_io,
        ConfigError::Io { ref file_name, .. } if file_name == "<redacted-file>"
    ));
    assert_error_never_leaks(&err_io, &[secret_parent, secret_fname]);

    // 7. 下游验证错误（WASM 含凭据 URL、Deploy 非法密钥、Auth 非法头）在 Display 与 Debug 中零泄露
    let secret_url = "https://user:topsecretpass@evil.example.com/path";
    let bad_wasm = format!(
        "[wasm]\nenabled = true\n[wasm.default_capabilities]\nallowed_http_hosts = [\"{secret_url}\"]\n"
    );
    let err_wasm = loader.load_toml_str(&bad_wasm).unwrap_err();
    assert!(matches!(
        err_wasm,
        ConfigError::Conversion {
            section: "wasm.default_capabilities",
            ..
        }
    ));
    assert_error_never_leaks(&err_wasm, &[secret_url, "topsecretpass"]);

    let secret_hex = "secret_not_hex_payload_424242";
    let err_deploy = loader
        .load_from_env_iter([
            ("KASTRON__DEPLOY__ENABLED", "true"),
            (
                "KASTRON__DEPLOY__TRUST_ROOT__ARTIFACT_PUBLISHER_PUBKEYS_HEX",
                secret_hex,
            ),
        ])
        .unwrap_err();
    assert!(matches!(
        err_deploy,
        ConfigError::Validation {
            section: "deploy.trust_root",
            ref field,
            ..
        } if field == "artifact_publisher_pubkeys_hex"
    ));
    assert_error_never_leaks(&err_deploy, &[secret_hex]);

    let secret_header = "SECRET_BAD HEADER\r\nVALUE";
    let err_auth = loader
        .load_from_env_iter([("KASTRON__AUTH__API_KEY_HEADER", secret_header)])
        .unwrap_err();
    assert!(matches!(
        err_auth,
        ConfigError::Validation {
            section: "auth",
            ref field,
            ..
        } if field == "api_key_header"
    ));
    assert_error_never_leaks(&err_auth, &[secret_header, "SECRET_BAD"]);
}
