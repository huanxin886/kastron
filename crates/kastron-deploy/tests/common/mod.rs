//! `kastron-deploy` 集成测试公共夹具：TUF 2-of-3 密钥套件、可变时钟与原始 WASM Component 构造器。

#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use ed25519_dalek::SigningKey;
use kastron_deploy::{
    ARTIFACT_MANIFEST_VERSION, ArtifactManifest, DEPLOYMENT_AUTH_VERSION, DeployAction,
    DeployAgent, DeployAgentConfig, DeploymentAuthorization, DeploymentScope, KeyId,
    LocalCapabilityCeiling, LocalTrustRoot, RequestedCapabilities, RequestedLimits, RoleKeySet,
    SUPPORTED_WIT_INTERFACE, SignedArtifactManifest, SignedDeploymentAuthorization,
    hex_encode_lower, sha256_bytes, sign_artifact_manifest, sign_deployment_authorization,
};
use kastron_plugin_wasm::{HostIoProvider, NoopHostIoProvider};
use tempfile::TempDir;

pub const DEFAULT_ENV: &str = "prod";
pub const DEFAULT_NODE_GROUP: &str = "edge-a";
pub const DEFAULT_MODULE_ID: &str = "billing-api";

const WIT_TYPES_IMPORT: &str = r#"
    (import "kastron:plugin/types@1.0.0" (instance $types
        (type $t-header (record (field "name" string) (field "value" string)))
        (export "header" (type $header (eq $t-header)))
        (type $t-list-header (list $header))
        (type $t-list-u8 (list u8))
        (type $t-opt-string (option string))
        (type $t-plugin-request (record
            (field "method" string)
            (field "path" string)
            (field "query" $t-opt-string)
            (field "headers" $t-list-header)
            (field "body" $t-list-u8)
            (field "caller-subject" $t-opt-string)
            (field "caller-scheme" $t-opt-string)
        ))
        (export "plugin-request" (type $plugin-request (eq $t-plugin-request)))
        (type $t-plugin-response (record
            (field "status" u16)
            (field "headers" $t-list-header)
            (field "body" $t-list-u8)
        ))
        (export "plugin-response" (type $plugin-response (eq $t-plugin-response)))
        (type $t-plugin-error (record
            (field "status" u16)
            (field "code" string)
            (field "message" string)
        ))
        (export "plugin-error" (type $plugin-error (eq $t-plugin-error)))
        (type $t-log-level (enum "trace" "debug" "info" "warn" "error"))
        (export "log-level" (type $log-level (eq $t-log-level)))
        (type $t-host-http-request (record
            (field "method" string)
            (field "url" string)
            (field "headers" $t-list-header)
            (field "body" $t-list-u8)
        ))
        (export "host-http-request" (type $host-http-request (eq $t-host-http-request)))
        (type $t-host-http-response (record
            (field "status" u16)
            (field "headers" $t-list-header)
            (field "body" $t-list-u8)
        ))
        (export "host-http-response" (type $host-http-response (eq $t-host-http-response)))
        (type $t-host-error (variant
            (case "permission-denied" string)
            (case "quota-exceeded" string)
            (case "invalid-argument" string)
            (case "timeout")
            (case "cancelled")
            (case "upstream-failed" string)
        ))
        (export "host-error" (type $host-error (eq $t-host-error)))
    ))
    (alias export $types "plugin-request" (type $plugin-request))
    (alias export $types "plugin-response" (type $plugin-response))
    (alias export $types "plugin-error" (type $plugin-error))
    (alias export $types "log-level" (type $log-level))
    (alias export $types "host-http-request" (type $host-http-request))
    (alias export $types "host-http-response" (type $host-http-response))
    (alias export $types "host-error" (type $host-error))
    (type $handle-result (result $plugin-response (error $plugin-error)))
"#;

const WIT_HOST_API_IMPORT: &str = r#"
    (import "kastron:plugin/host-api@1.0.0" (instance $host-api
        (alias outer 1 $log-level (type $h-log-level))
        (alias outer 1 $host-http-request (type $h-http-req))
        (alias outer 1 $host-http-response (type $h-http-resp))
        (alias outer 1 $host-error (type $h-error))
        (type $h-list-u8 (list u8))
        (type $h-opt-bytes (option $h-list-u8))
        (export "log" (func (param "level" $h-log-level) (param "message" string) (result (result (error $h-error)))))
        (export "kv-get" (func (param "key" string) (result (result $h-opt-bytes (error $h-error)))))
        (export "http-call" (func (param "req" $h-http-req) (result (result $h-http-resp (error $h-error)))))
        (export "now-unix-ms" (func (result u64)))
    ))
"#;

const CORE_BUMP_ALLOC: &str = r#"
    (global $heap (mut i32) (i32.const 16384))
    (func (export "realloc") (param $old_ptr i32) (param $old_len i32) (param $align i32) (param $new_len i32) (result i32)
        (local $ptr i32)
        (local $mask i32)
        (local.set $mask (i32.sub (local.get $align) (i32.const 1)))
        (local.set $ptr (i32.and (i32.add (global.get $heap) (local.get $mask)) (i32.xor (local.get $mask) (i32.const -1))))
        (global.set $heap (i32.add (local.get $ptr) (local.get $new_len)))
        (local.get $ptr)
    )
"#;

fn escape_wat_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(ch),
        }
    }
    out
}

/// 构造返回指定状态码与静态文本体的合法原始 WASM Component 字节。
pub fn static_status_component(status: u16, body: &str) -> Bytes {
    let body_esc = escape_wat_str(body);
    let body_len = body.len();
    let wat = format!(
        r#"(component
            {WIT_TYPES_IMPORT}
            (core module $m
                (memory (export "memory") 1)
                {CORE_BUMP_ALLOC}
                (data (i32.const 1024) "{body_esc}")
                (data (i32.const 2048) "content-type")
                (data (i32.const 2070) "text/plain")

                (func (export "handle") (param $req_ptr i32) (result i32)
                    (i32.store (i32.const 4096) (i32.const 2048))
                    (i32.store (i32.const 4100) (i32.const 12))
                    (i32.store (i32.const 4104) (i32.const 2070))
                    (i32.store (i32.const 4108) (i32.const 10))
                    (i32.store8 (i32.const 3072) (i32.const 0))
                    (i32.store16 (i32.const 3076) (i32.const {status}))
                    (i32.store (i32.const 3080) (i32.const 4096))
                    (i32.store (i32.const 3084) (i32.const 1))
                    (i32.store (i32.const 3088) (i32.const 1024))
                    (i32.store (i32.const 3092) (i32.const {body_len}))
                    (i32.const 3072)
                )
            )
            (core instance $inst (instantiate $m))
            (func (export "handle") (param "req" $plugin-request) (result $handle-result)
                (canon lift (core func $inst "handle") (memory $inst "memory") (realloc (func $inst "realloc")))
            )
        )"#
    );
    Bytes::from(wat::parse_str(&wat).expect("valid static status component WAT"))
}

/// 构造纯 CPU 死循环的原始 WASM Component 字节。
pub fn infinite_loop_component() -> Bytes {
    let wat = format!(
        r#"(component
            {WIT_TYPES_IMPORT}
            (core module $m
                (memory (export "memory") 1)
                {CORE_BUMP_ALLOC}
                (func (export "handle") (param $req_ptr i32) (result i32)
                    (loop $inf (br $inf))
                    (unreachable)
                )
            )
            (core instance $inst (instantiate $m))
            (func (export "handle") (param "req" $plugin-request) (result $handle-result)
                (canon lift (core func $inst "handle") (memory $inst "memory") (realloc (func $inst "realloc")))
            )
        )"#
    );
    Bytes::from(wat::parse_str(&wat).expect("valid infinite loop component WAT"))
}

/// 构造按请求体触发内存增长的组件：当请求体非空时执行 `memory.grow(grow_pages)`，失败即 trap；探活空体直接返 200。
pub fn conditional_memory_grow_component(grow_pages: u32) -> Bytes {
    let wat = format!(
        r#"(component
            {WIT_TYPES_IMPORT}
            (core module $m
                (memory (export "memory") 1)
                {CORE_BUMP_ALLOC}
                (data (i32.const 1024) "grown-ok")
                (func (export "handle") (param $req_ptr i32) (result i32)
                    (local $body_len i32)
                    (local.set $body_len (i32.load (i32.add (local.get $req_ptr) (i32.const 40))))
                    (if (i32.gt_u (local.get $body_len) (i32.const 0))
                        (then
                            (if (i32.eq (memory.grow (i32.const {grow_pages})) (i32.const -1))
                                (then (unreachable))
                            )
                        )
                    )
                    (i32.store8 (i32.const 3072) (i32.const 0))
                    (i32.store16 (i32.const 3076) (i32.const 200))
                    (i32.store (i32.const 3080) (i32.const 0))
                    (i32.store (i32.const 3084) (i32.const 0))
                    (i32.store (i32.const 3088) (i32.const 1024))
                    (i32.store (i32.const 3092) (i32.const 8))
                    (i32.const 3072)
                )
            )
            (core instance $inst (instantiate $m))
            (func (export "handle") (param "req" $plugin-request) (result $handle-result)
                (canon lift (core func $inst "handle") (memory $inst "memory") (realloc (func $inst "realloc")))
            )
        )"#
    );
    Bytes::from(wat::parse_str(&wat).expect("valid memory grow component WAT"))
}

/// 构造调用 `host-api.kv-get(key)` `repeat_count` 次的组件；权限被拒返 `403`，配额耗尽返 `429`，成功返 `200` + KV 值。
/// 若 `only_when_body_nonempty` 为 true，则空请求体（如探活）直接返 200 `"probe-ok"`。
pub fn host_kv_get_component(key: &str, repeat_count: u32, only_when_body_nonempty: bool) -> Bytes {
    let key_esc = escape_wat_str(key);
    let key_len = key.len();
    let gate_flag = if only_when_body_nonempty { 1 } else { 0 };
    let wat = format!(
        r#"(component
            {WIT_TYPES_IMPORT}
            {WIT_HOST_API_IMPORT}
            (alias export $host-api "kv-get" (func $host-kv-get))
            (core module $mem-mod (memory (export "memory") 1) {CORE_BUMP_ALLOC})
            (core instance $mem-inst (instantiate $mem-mod))
            (alias core export $mem-inst "memory" (core memory $mem))
            (alias core export $mem-inst "realloc" (core func $realloc))
            (core func $lower-kv-get (canon lower (func $host-kv-get) (memory $mem) (realloc $realloc)))

            (core module $m
                (import "env" "memory" (memory 1))
                (import "host" "kv-get" (func $kv_get (param i32 i32 i32)))
                (data (i32.const 1024) "{key_esc}")
                (data (i32.const 1400) "probe-ok")
                (data (i32.const 1500) "permission-denied")
                (data (i32.const 1530) "quota-exceeded")
                (data (i32.const 1560) "invalid-argument")
                (data (i32.const 1590) "timeout")

                (func (export "handle") (param $req_ptr i32) (result i32)
                    (local $i i32)
                    (local $val_ptr i32)
                    (local $val_len i32)
                    (local $err_tag i32)
                    (local $body_len i32)
                    (local.set $body_len (i32.load (i32.add (local.get $req_ptr) (i32.const 40))))
                    (if (i32.and (i32.eq (i32.const {gate_flag}) (i32.const 1)) (i32.eq (local.get $body_len) (i32.const 0)))
                        (then
                            (i32.store8 (i32.const 3072) (i32.const 0))
                            (i32.store16 (i32.const 3076) (i32.const 200))
                            (i32.store (i32.const 3080) (i32.const 0))
                            (i32.store (i32.const 3084) (i32.const 0))
                            (i32.store (i32.const 3088) (i32.const 1400))
                            (i32.store (i32.const 3092) (i32.const 8))
                            (return (i32.const 3072))
                        )
                    )
                    (block $done
                        (loop $again
                            (br_if $done (i32.ge_u (local.get $i) (i32.const {repeat_count})))
                            (call $kv_get (i32.const 1024) (i32.const {key_len}) (i32.const 2048))
                            (if (i32.eq (i32.load8_u (i32.const 2048)) (i32.const 0))
                                (then
                                    (if (i32.eq (i32.load8_u (i32.const 2052)) (i32.const 1))
                                        (then
                                            (local.set $val_ptr (i32.load (i32.const 2056)))
                                            (local.set $val_len (i32.load (i32.const 2060)))
                                        )
                                        (else (local.set $val_ptr (i32.const 0)) (local.set $val_len (i32.const 0)))
                                    )
                                )
                                (else
                                    (local.set $err_tag (i32.load8_u (i32.const 2052)))
                                    (if (i32.eq (local.get $err_tag) (i32.const 0))
                                        (then
                                            (i32.store8 (i32.const 3072) (i32.const 0))
                                            (i32.store16 (i32.const 3076) (i32.const 403))
                                            (i32.store (i32.const 3080) (i32.const 0))
                                            (i32.store (i32.const 3084) (i32.const 0))
                                            (i32.store (i32.const 3088) (i32.const 1500))
                                            (i32.store (i32.const 3092) (i32.const 17))
                                            (return (i32.const 3072))
                                        )
                                    )
                                    (if (i32.eq (local.get $err_tag) (i32.const 1))
                                        (then
                                            (i32.store8 (i32.const 3072) (i32.const 0))
                                            (i32.store16 (i32.const 3076) (i32.const 429))
                                            (i32.store (i32.const 3080) (i32.const 0))
                                            (i32.store (i32.const 3084) (i32.const 0))
                                            (i32.store (i32.const 3088) (i32.const 1530))
                                            (i32.store (i32.const 3092) (i32.const 14))
                                            (return (i32.const 3072))
                                        )
                                    )
                                    (unreachable)
                                )
                            )
                            (local.set $i (i32.add (local.get $i) (i32.const 1)))
                            (br $again)
                        )
                    )
                    (i32.store8 (i32.const 3072) (i32.const 0))
                    (i32.store16 (i32.const 3076) (i32.const 200))
                    (i32.store (i32.const 3080) (i32.const 0))
                    (i32.store (i32.const 3084) (i32.const 0))
                    (i32.store (i32.const 3088) (local.get $val_ptr))
                    (i32.store (i32.const 3092) (local.get $val_len))
                    (i32.const 3072)
                )
            )
            (core instance $inst (instantiate $m
                (with "env" (instance (export "memory" (memory $mem))))
                (with "host" (instance (export "kv-get" (func $lower-kv-get))))
            ))
            (func (export "handle") (param "req" $plugin-request) (result $handle-result)
                (canon lift (core func $inst "handle") (memory $mem) (realloc $realloc))
            )
        )"#
    );
    Bytes::from(wat::parse_str(&wat).expect("valid host kv component WAT"))
}

/// 构造按非空请求体循环调用 `host-api.log(info, "msg")` `repeat_count` 次的组件；
/// 权限被拒返 `403`，配额耗尽返 `429`，空请求体（探活）直接返 `200 "ok"`。
pub fn host_log_component(repeat_count: u32) -> Bytes {
    let wat = format!(
        r#"(component
            {WIT_TYPES_IMPORT}
            {WIT_HOST_API_IMPORT}
            (alias export $host-api "log" (func $host-log))
            (core module $mem-mod (memory (export "memory") 1) {CORE_BUMP_ALLOC})
            (core instance $mem-inst (instantiate $mem-mod))
            (alias core export $mem-inst "memory" (core memory $mem))
            (alias core export $mem-inst "realloc" (core func $realloc))
            (core func $lower-log (canon lower (func $host-log) (memory $mem) (realloc $realloc)))

            (core module $m
                (import "env" "memory" (memory 1))
                (import "host" "log" (func $log (param i32 i32 i32 i32)))
                (data (i32.const 1024) "hello-log")
                (data (i32.const 1400) "ok")
                (data (i32.const 1500) "permission-denied")
                (data (i32.const 1530) "quota-exceeded")

                (func (export "handle") (param $req_ptr i32) (result i32)
                    (local $i i32)
                    (local $err_tag i32)
                    (local $body_len i32)
                    (local.set $body_len (i32.load (i32.add (local.get $req_ptr) (i32.const 40))))
                    (if (i32.eq (local.get $body_len) (i32.const 0))
                        (then
                            (i32.store8 (i32.const 3072) (i32.const 0))
                            (i32.store16 (i32.const 3076) (i32.const 200))
                            (i32.store (i32.const 3080) (i32.const 0))
                            (i32.store (i32.const 3084) (i32.const 0))
                            (i32.store (i32.const 3088) (i32.const 1400))
                            (i32.store (i32.const 3092) (i32.const 2))
                            (return (i32.const 3072))
                        )
                    )
                    (block $done
                        (loop $again
                            (br_if $done (i32.ge_u (local.get $i) (i32.const {repeat_count})))
                            (call $log (i32.const 2) (i32.const 1024) (i32.const 9) (i32.const 2048))
                            (if (i32.ne (i32.load8_u (i32.const 2048)) (i32.const 0))
                                (then
                                    (local.set $err_tag (i32.load8_u (i32.const 2052)))
                                    (if (i32.eq (local.get $err_tag) (i32.const 0))
                                        (then
                                            (i32.store8 (i32.const 3072) (i32.const 0))
                                            (i32.store16 (i32.const 3076) (i32.const 403))
                                            (i32.store (i32.const 3080) (i32.const 0))
                                            (i32.store (i32.const 3084) (i32.const 0))
                                            (i32.store (i32.const 3088) (i32.const 1500))
                                            (i32.store (i32.const 3092) (i32.const 17))
                                            (return (i32.const 3072))
                                        )
                                    )
                                    (if (i32.eq (local.get $err_tag) (i32.const 1))
                                        (then
                                            (i32.store8 (i32.const 3072) (i32.const 0))
                                            (i32.store16 (i32.const 3076) (i32.const 429))
                                            (i32.store (i32.const 3080) (i32.const 0))
                                            (i32.store (i32.const 3084) (i32.const 0))
                                            (i32.store (i32.const 3088) (i32.const 1530))
                                            (i32.store (i32.const 3092) (i32.const 14))
                                            (return (i32.const 3072))
                                        )
                                    )
                                    (unreachable)
                                )
                            )
                            (local.set $i (i32.add (local.get $i) (i32.const 1)))
                            (br $again)
                        )
                    )
                    (i32.store8 (i32.const 3072) (i32.const 0))
                    (i32.store16 (i32.const 3076) (i32.const 200))
                    (i32.store (i32.const 3080) (i32.const 0))
                    (i32.store (i32.const 3084) (i32.const 0))
                    (i32.store (i32.const 3088) (i32.const 1400))
                    (i32.store (i32.const 3092) (i32.const 2))
                    (i32.const 3072)
                )
            )
            (core instance $inst (instantiate $m
                (with "env" (instance (export "memory" (memory $mem))))
                (with "host" (instance (export "log" (func $lower-log))))
            ))
            (func (export "handle") (param "req" $plugin-request) (result $handle-result)
                (canon lift (core func $inst "handle") (memory $mem) (realloc $realloc))
            )
        )"#
    );
    Bytes::from(wat::parse_str(&wat).expect("valid host log component WAT"))
}

/// 构造核心 WASM module 字节（魔数 `\x00asm\x01\x00\x00\x00`），必须被 M7 硬拒绝。
pub fn core_wasm_module_bytes() -> Bytes {
    Bytes::from(wat::parse_str("(module)").expect("valid core wasm module"))
}

/// 构造伪造 `.cwasm` ELF 预编译载荷，必须被 M7 硬拒绝。
pub fn fake_cwasm_elf_bytes() -> Bytes {
    let mut buf = vec![0x7f, b'E', b'L', b'F', 2, 1, 1, 0];
    buf.extend_from_slice(&[0u8; 64]);
    Bytes::from(buf)
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn make_atomic_clock(
    initial: u64,
) -> (Arc<AtomicU64>, kastron_deploy::agent::types::DeployClock) {
    let ts = Arc::new(AtomicU64::new(initial));
    let ts_clone = Arc::clone(&ts);
    (ts, Arc::new(move || ts_clone.load(Ordering::SeqCst)))
}

pub fn deterministic_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

/// TUF 2-of-3 双角色测试密钥套件。
pub struct TestTrustSuite {
    pub pub_keys: [SigningKey; 3],
    pub auth_keys: [SigningKey; 3],
}

impl TestTrustSuite {
    pub fn new() -> Self {
        Self {
            pub_keys: [
                deterministic_key(11),
                deterministic_key(12),
                deterministic_key(13),
            ],
            auth_keys: [
                deterministic_key(21),
                deterministic_key(22),
                deterministic_key(23),
            ],
        }
    }

    pub fn trust_root(&self) -> LocalTrustRoot {
        let publishers = RoleKeySet::new(2, self.pub_keys.iter().map(SigningKey::verifying_key))
            .expect("valid publisher key set");
        let authorizers = RoleKeySet::new(2, self.auth_keys.iter().map(SigningKey::verifying_key))
            .expect("valid authorizer key set");
        LocalTrustRoot::new(publishers, authorizers).expect("valid local trust root")
    }

    pub fn pub_key_id(&self, idx: usize) -> KeyId {
        KeyId::from_verifying_key(&self.pub_keys[idx].verifying_key())
    }

    pub fn auth_key_id(&self, idx: usize) -> KeyId {
        KeyId::from_verifying_key(&self.auth_keys[idx].verifying_key())
    }

    pub fn default_scope(&self) -> DeploymentScope {
        DeploymentScope::new(DEFAULT_ENV, DEFAULT_NODE_GROUP, DEFAULT_MODULE_ID)
            .expect("valid default scope")
    }

    pub fn default_ceiling(&self) -> LocalCapabilityCeiling {
        let mut ceiling = LocalCapabilityCeiling::restrictive(DEFAULT_ENV, DEFAULT_NODE_GROUP)
            .expect("valid restrictive ceiling");
        ceiling.allow_log = true;
        ceiling.allow_clock = true;
        ceiling.allowed_kv_prefixes = vec!["tenant/a".to_string()];
        ceiling.allowed_http_hosts = vec!["api.example.com".to_string()];
        ceiling
    }

    pub fn default_requested_limits(&self) -> RequestedLimits {
        RequestedLimits {
            max_memory_bytes: 8 * 1024 * 1024,
            max_invocation_timeout_ms: 1_000,
            max_host_io_calls: 4,
            max_host_alloc_bytes: 256 * 1024,
            max_log_entries: 16,
            max_log_bytes: 4 * 1024,
        }
    }

    pub fn build_manifest(
        &self,
        artifact_id: &str,
        artifact_version: &str,
        wasm_bytes: &[u8],
        now: u64,
    ) -> ArtifactManifest {
        ArtifactManifest {
            manifest_version: ARTIFACT_MANIFEST_VERSION,
            artifact_id: artifact_id.to_string(),
            artifact_version: artifact_version.to_string(),
            artifact_sha256: hex_encode_lower(&sha256_bytes(wasm_bytes)),
            artifact_size_bytes: wasm_bytes.len() as u64,
            wit_interface: SUPPORTED_WIT_INTERFACE.to_string(),
            requested_capabilities: RequestedCapabilities::deny_all(),
            requested_limits: self.default_requested_limits(),
            issued_at_unix_secs: now.saturating_sub(10),
            expires_at_unix_secs: now.saturating_add(3600),
        }
    }

    pub fn sign_manifest_with(
        &self,
        manifest: ArtifactManifest,
        idxs: &[usize],
    ) -> SignedArtifactManifest {
        let signers: Vec<&SigningKey> = idxs.iter().map(|&i| &self.pub_keys[i]).collect();
        sign_artifact_manifest(manifest, &signers).expect("sign artifact manifest")
    }

    pub fn sign_manifest(&self, manifest: ArtifactManifest) -> SignedArtifactManifest {
        self.sign_manifest_with(manifest, &[0, 1])
    }

    pub fn activate_action(manifest: &ArtifactManifest) -> DeployAction {
        DeployAction::Activate {
            artifact_sha256: manifest.artifact_sha256.clone(),
            manifest_sha256: manifest.manifest_digest_hex().expect("manifest digest"),
            probe_path: "/healthz".to_string(),
            probe_expected_status: 200,
        }
    }

    pub fn rollback_action(manifest: &ArtifactManifest) -> DeployAction {
        DeployAction::Rollback {
            artifact_sha256: manifest.artifact_sha256.clone(),
            manifest_sha256: manifest.manifest_digest_hex().expect("manifest digest"),
            probe_path: "/healthz".to_string(),
            probe_expected_status: 200,
        }
    }

    pub fn start_action(manifest: &ArtifactManifest) -> DeployAction {
        DeployAction::Start {
            artifact_sha256: manifest.artifact_sha256.clone(),
            manifest_sha256: manifest.manifest_digest_hex().expect("manifest digest"),
            probe_path: "/healthz".to_string(),
            probe_expected_status: 200,
        }
    }

    pub fn build_auth(
        &self,
        scope: DeploymentScope,
        deploy_seq: u64,
        action: DeployAction,
        now: u64,
    ) -> DeploymentAuthorization {
        DeploymentAuthorization {
            auth_version: DEPLOYMENT_AUTH_VERSION,
            scope,
            deploy_seq,
            action,
            effective_capabilities: None,
            issued_at_unix_secs: now.saturating_sub(10),
            expires_at_unix_secs: now.saturating_add(600),
        }
    }

    pub fn sign_auth_with(
        &self,
        auth: DeploymentAuthorization,
        idxs: &[usize],
    ) -> SignedDeploymentAuthorization {
        let signers: Vec<&SigningKey> = idxs.iter().map(|&i| &self.auth_keys[i]).collect();
        sign_deployment_authorization(auth, &signers).expect("sign deployment authorization")
    }

    pub fn sign_auth(&self, auth: DeploymentAuthorization) -> SignedDeploymentAuthorization {
        self.sign_auth_with(auth, &[0, 1])
    }
}

/// 便捷启动一套带临时目录与统一配置装配的 `DeployAgent`。
pub async fn spawn_test_agent(
    suite: &TestTrustSuite,
    ceiling: LocalCapabilityCeiling,
    config: DeployAgentConfig,
) -> (TempDir, DeployAgent) {
    spawn_test_agent_with_host_io(suite, ceiling, Arc::new(NoopHostIoProvider), config).await
}

pub async fn spawn_test_agent_with_host_io(
    suite: &TestTrustSuite,
    ceiling: LocalCapabilityCeiling,
    host_io: Arc<dyn HostIoProvider>,
    config: DeployAgentConfig,
) -> (TempDir, DeployAgent) {
    let dir = tempfile::tempdir().expect("tempdir");
    let (agent, _summary) =
        DeployAgent::open_and_recover(dir.path(), suite.trust_root(), ceiling, host_io, config)
            .await
            .expect("open_and_recover");
    (dir, agent)
}
