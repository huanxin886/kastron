/// 静态 Schema 环境变量目标字段类型，避免依据配置文件中已有值的运行时 JSON 类型做猜测。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EnvFieldKind {
    Bool,
    NullableBool,
    Integer,
    PlainString,
    NullableString,
    Preset,
    Duration,
    Bytes,
    StringList,
    JsonArray,
}

/// 根据归一化小写路径段查找静态 Schema 字段类型；未知路径或中间表节点均返回 `None`。
pub(crate) fn lookup_static_env_field_kind(path: &[&str]) -> Option<EnvFieldKind> {
    use EnvFieldKind as K;

    match path {
        // [server]
        ["server", "bind_addr"] => Some(K::PlainString),
        ["server", "preset"] => Some(K::Preset),
        ["server", "worker_threads"]
        | ["server", "max_connections"]
        | ["server", "max_concurrency"]
        | ["server", "max_wait_queue"] => Some(K::Integer),
        ["server", "max_body_bytes"] | ["server", "peak_rss_target_bytes"] => Some(K::Bytes),
        ["server", "drain_grace_period"] => Some(K::Duration),

        // [timeouts]
        ["timeouts", "header_read"]
        | ["timeouts", "body_read"]
        | ["timeouts", "handler_header"]
        | ["timeouts", "stream_idle"] => Some(K::Duration),

        // [auth]
        ["auth", "enabled"] | ["auth", "allow_bearer_fallback"] | ["auth", "require_totp"] => {
            Some(K::Bool)
        }
        ["auth", "api_key_header"] | ["auth", "totp_header"] => Some(K::PlainString),
        ["auth", "totp_window_steps"] => Some(K::Integer),

        // [logging]
        ["logging", "enabled"] => Some(K::Bool),
        ["logging", "ansi"] => Some(K::NullableBool),
        ["logging", "format"] | ["logging", "level"] => Some(K::PlainString),
        ["logging", "queue_capacity"] => Some(K::Integer),

        // [openapi]
        ["openapi", "enabled"] | ["openapi", "include_self_routes"] => Some(K::Bool),
        ["openapi", "title"]
        | ["openapi", "version"]
        | ["openapi", "docs_ui_mode"]
        | ["openapi", "spec_path"]
        | ["openapi", "docs_path"]
        | ["openapi", "spec_route_id"]
        | ["openapi", "docs_route_id"] => Some(K::PlainString),
        ["openapi", "summary"]
        | ["openapi", "description"]
        | ["openapi", "scalar_script_url"]
        | ["openapi", "scalar_integrity"]
        | ["openapi", "swagger_css_url"]
        | ["openapi", "swagger_css_integrity"]
        | ["openapi", "swagger_bundle_js_url"]
        | ["openapi", "swagger_bundle_js_integrity"] => Some(K::NullableString),
        ["openapi", "servers"] => Some(K::JsonArray),

        // [reload]
        ["reload", "enabled"] => Some(K::Bool),
        ["reload", "snapshot_drain_timeout"]
        | ["reload", "module_shutdown_timeout"]
        | ["reload", "force_cancel_grace"] => Some(K::Duration),

        // [storage.sqlite_wal]
        ["storage", "sqlite_wal", "enabled"] => Some(K::Bool),
        ["storage", "sqlite_wal", "db_path"] => Some(K::PlainString),
        ["storage", "sqlite_wal", "read_pool_size"]
        | ["storage", "sqlite_wal", "max_write_queue"]
        | ["storage", "sqlite_wal", "wal_autocheckpoint_pages"]
        | ["storage", "sqlite_wal", "totp_window_steps"]
        | ["storage", "sqlite_wal", "login_failure_ban_threshold"] => Some(K::Integer),
        ["storage", "sqlite_wal", "max_wal_bytes_soft"] => Some(K::Bytes),
        ["storage", "sqlite_wal", "busy_timeout"]
        | ["storage", "sqlite_wal", "write_wait_budget"]
        | ["storage", "sqlite_wal", "metrics_flush_interval"]
        | ["storage", "sqlite_wal", "usage_touch_debounce"]
        | ["storage", "sqlite_wal", "login_failure_window"]
        | ["storage", "sqlite_wal", "login_failure_ban_duration"] => Some(K::Duration),

        // [wasm]
        ["wasm", "enabled"] | ["wasm", "allow_response_set_cookie"] => Some(K::Bool),
        ["wasm", "allocation_strategy"] => Some(K::PlainString),
        ["wasm", "pooling", "total_component_instances"]
        | ["wasm", "pooling", "total_core_instances"]
        | ["wasm", "pooling", "total_memories"]
        | ["wasm", "pooling", "total_tables"]
        | ["wasm", "pooling", "total_stacks"]
        | ["wasm", "pooling", "table_elements"]
        | ["wasm", "pooling", "max_memories_per_component"]
        | ["wasm", "pooling", "max_tables_per_component"]
        | ["wasm", "pooling", "max_core_instances_per_component"] => Some(K::Integer),
        ["wasm", "pooling", "max_memory_size"] => Some(K::Bytes),
        ["wasm", "limits", "max_component_bytes"]
        | ["wasm", "limits", "max_compile_queued_bytes"]
        | ["wasm", "limits", "max_cached_component_bytes"]
        | ["wasm", "limits", "max_memory_bytes"]
        | ["wasm", "limits", "max_host_alloc_bytes"]
        | ["wasm", "limits", "max_log_bytes"]
        | ["wasm", "limits", "max_request_body_bytes"]
        | ["wasm", "limits", "max_response_body_bytes"]
        | ["wasm", "limits", "max_header_bytes"] => Some(K::Bytes),
        ["wasm", "limits", "compile_timeout"]
        | ["wasm", "limits", "epoch_tick_interval"]
        | ["wasm", "limits", "default_invocation_timeout"]
        | ["wasm", "limits", "host_io_call_timeout"] => Some(K::Duration),
        ["wasm", "limits", "max_concurrent_compiles"]
        | ["wasm", "limits", "max_compile_wait_queue"]
        | ["wasm", "limits", "max_cached_components"]
        | ["wasm", "limits", "max_concurrent_invocations"]
        | ["wasm", "limits", "max_wait_queue"]
        | ["wasm", "limits", "max_table_elements"]
        | ["wasm", "limits", "max_instances"]
        | ["wasm", "limits", "max_tables"]
        | ["wasm", "limits", "max_memories"]
        | ["wasm", "limits", "max_host_handles"]
        | ["wasm", "limits", "max_host_io_calls"]
        | ["wasm", "limits", "max_log_entries"]
        | ["wasm", "limits", "max_headers"] => Some(K::Integer),
        ["wasm", "default_capabilities", "allow_log"]
        | ["wasm", "default_capabilities", "allow_clock"]
        | ["wasm", "default_capabilities", "allow_host_http"]
        | ["wasm", "default_capabilities", "allow_private_ips"]
        | ["wasm", "default_capabilities", "allow_redirects"] => Some(K::Bool),
        ["wasm", "default_capabilities", "allowed_kv_prefixes"]
        | ["wasm", "default_capabilities", "allowed_http_hosts"] => Some(K::StringList),

        // [ipc]
        ["ipc", "enabled"] => Some(K::Bool),
        ["ipc", "plugins"] => Some(K::JsonArray),

        // [cluster]
        ["cluster", "enabled"] => Some(K::Bool),
        ["cluster", "role"]
        | ["cluster", "trust_domain"]
        | ["cluster", "env"]
        | ["cluster", "node_group"]
        | ["cluster", "node_id"] => Some(K::PlainString),
        ["cluster", "control_bind_addr"]
        | ["cluster", "data_bind_addr"]
        | ["cluster", "master_control_addr"]
        | ["cluster", "master_data_addr"]
        | ["cluster", "cert_pem_path"]
        | ["cluster", "key_pem_path"]
        | ["cluster", "ca_pem_path"]
        | ["cluster", "revocation_list_path"] => Some(K::NullableString),
        ["cluster", "transport", "tcp_nodelay"] => Some(K::Bool),
        ["cluster", "transport", "heartbeat_miss_limit"] => Some(K::Integer),
        ["cluster", "transport", "handshake_timeout"]
        | ["cluster", "transport", "heartbeat_interval"]
        | ["cluster", "transport", "heartbeat_timeout"]
        | ["cluster", "transport", "lease_ttl"]
        | ["cluster", "transport", "reconnect_initial_backoff"]
        | ["cluster", "transport", "reconnect_max_backoff"]
        | ["cluster", "transport", "request_timeout"]
        | ["cluster", "transport", "stream_open_timeout"]
        | ["cluster", "transport", "close_grace"] => Some(K::Duration),
        [
            "cluster",
            "transport",
            "control_yamux" | "data_yamux",
            "max_num_streams",
        ]
        | [
            "cluster",
            "transport",
            "control_yamux" | "data_yamux",
            "open_queue_capacity",
        ]
        | [
            "cluster",
            "transport",
            "control_yamux" | "data_yamux",
            "inbound_queue_capacity",
        ] => Some(K::Integer),
        [
            "cluster",
            "transport",
            "control_yamux" | "data_yamux",
            "max_connection_receive_window",
        ]
        | [
            "cluster",
            "transport",
            "control_yamux" | "data_yamux",
            "split_send_size",
        ] => Some(K::Bytes),
        ["cluster", "protocol_limits", "max_headers"] => Some(K::Integer),
        ["cluster", "protocol_limits", "max_frame_bytes"]
        | ["cluster", "protocol_limits", "max_header_bytes"]
        | ["cluster", "protocol_limits", "max_body_bytes"] => Some(K::Bytes),

        // [deploy]
        ["deploy", "enabled"] => Some(K::Bool),
        ["deploy", "state_dir"] => Some(K::PlainString),
        ["deploy", "admin_path"] => Some(K::NullableString),
        ["deploy", "max_deploy_body_bytes"] => Some(K::Bytes),
        ["deploy", "routes"] => Some(K::JsonArray),
        ["deploy", "probe_timeout"] => Some(K::Duration),
        ["deploy", "max_active_scopes"]
        | ["deploy", "max_scope_locks"]
        | ["deploy", "max_committed_history"] => Some(K::Integer),
        ["deploy", "trust_root", "artifact_publisher_threshold"]
        | ["deploy", "trust_root", "deployment_authorizer_threshold"] => Some(K::Integer),
        ["deploy", "trust_root", "artifact_publisher_pubkeys_hex"]
        | ["deploy", "trust_root", "deployment_authorizer_pubkeys_hex"]
        | ["deploy", "trust_root", "revoked_key_ids"] => Some(K::StringList),
        ["deploy", "trust_root", "max_clock_skew"]
        | ["deploy", "trust_root", "max_artifact_ttl"]
        | ["deploy", "trust_root", "max_auth_ttl"] => Some(K::Duration),
        ["deploy", "capability_ceiling", "allowed_env"]
        | ["deploy", "capability_ceiling", "allowed_node_group"] => Some(K::PlainString),
        ["deploy", "capability_ceiling", "allow_log"]
        | ["deploy", "capability_ceiling", "allow_clock"]
        | ["deploy", "capability_ceiling", "allow_private_ips"]
        | ["deploy", "capability_ceiling", "allow_redirects"] => Some(K::Bool),
        ["deploy", "capability_ceiling", "allowed_kv_prefixes"]
        | ["deploy", "capability_ceiling", "allowed_http_hosts"] => Some(K::StringList),
        ["deploy", "capability_ceiling", "max_memory_bytes"]
        | ["deploy", "capability_ceiling", "max_host_alloc_bytes"]
        | ["deploy", "capability_ceiling", "max_log_bytes"]
        | ["deploy", "capability_ceiling", "max_artifact_bytes"]
        | ["deploy", "capability_ceiling", "max_staging_bytes"] => Some(K::Bytes),
        ["deploy", "capability_ceiling", "max_invocation_timeout"] => Some(K::Duration),
        ["deploy", "capability_ceiling", "max_host_io_calls"]
        | ["deploy", "capability_ceiling", "max_log_entries"]
        | ["deploy", "capability_ceiling", "max_retained_artifacts"] => Some(K::Integer),

        _ => None,
    }
}
