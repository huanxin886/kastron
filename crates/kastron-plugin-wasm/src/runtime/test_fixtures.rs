use bytes::Bytes;

/// 导入 `kastron:plugin/types@1.0.0` 并导出类型别名的标准 Component Model 序言。
///
/// Component Model 规范要求导出函数签名中引用的名义类型（record/variant/enum）
/// 必须源自导入或导出接口实例，不能引用组件内部未导出的匿名类型。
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

/// 简单线性 bump 分配器核心片段，供 Canonical ABI 写入请求/返回值。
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

fn parse_component(wat_src: &str) -> Bytes {
    Bytes::from(wat::parse_str(wat_src).expect("valid component WAT"))
}

/// 正常响应 + 宿主 `log`/`now-unix-ms` + 多种敏感/走私响应头测试组件。
pub(crate) fn normal_and_headers_component() -> Bytes {
    let wat = format!(
        r#"(component
            {WIT_TYPES_IMPORT}
            {WIT_HOST_API_IMPORT}

            (alias export $host-api "log" (func $host-log))
            (alias export $host-api "now-unix-ms" (func $host-now))

            (core module $mem-mod
                (memory (export "memory") 1)
                {CORE_BUMP_ALLOC}
            )
            (core instance $mem-inst (instantiate $mem-mod))
            (alias core export $mem-inst "memory" (core memory $mem))
            (alias core export $mem-inst "realloc" (core func $realloc))

            (core func $lower-log (canon lower (func $host-log) (memory $mem) (realloc $realloc)))
            (core func $lower-now (canon lower (func $host-now)))

            (core module $m
                (import "env" "memory" (memory 1))
                (import "env" "realloc" (func $realloc (param i32 i32 i32 i32) (result i32)))
                (import "host" "log" (func $log (param i32 i32 i32 i32)))
                (import "host" "now" (func $now (result i64)))

                (data (i32.const 1024) "hello-wasm")
                (data (i32.const 1040) "plugin-handled")
                (data (i32.const 1100) "content-type")
                (data (i32.const 1120) "text/plain")
                (data (i32.const 1140) "content-length")
                (data (i32.const 1160) "99999")
                (data (i32.const 1170) "x-kastron-forged")
                (data (i32.const 1190) "evil")
                (data (i32.const 1200) "set-cookie")
                (data (i32.const 1220) "sid=hijack")
                (data (i32.const 1240) "connection")
                (data (i32.const 1260) "x-hop-secret")
                (data (i32.const 1280) "x-hop-secret")
                (data (i32.const 1300) "drop-me")

                (func (export "handle") (param $req_ptr i32) (result i32)
                    (local $ret i32)
                    (local $hdrs i32)
                    (if (i64.eq (call $now) (i64.const 0))
                        (then (unreachable))
                    )
                    (call $log (i32.const 2) (i32.const 1040) (i32.const 14) (i32.const 2048))

                    (local.set $hdrs (i32.const 4096))
                    (i32.store (i32.add (local.get $hdrs) (i32.const 0)) (i32.const 1100))
                    (i32.store (i32.add (local.get $hdrs) (i32.const 4)) (i32.const 12))
                    (i32.store (i32.add (local.get $hdrs) (i32.const 8)) (i32.const 1120))
                    (i32.store (i32.add (local.get $hdrs) (i32.const 12)) (i32.const 10))

                    (i32.store (i32.add (local.get $hdrs) (i32.const 16)) (i32.const 1140))
                    (i32.store (i32.add (local.get $hdrs) (i32.const 20)) (i32.const 14))
                    (i32.store (i32.add (local.get $hdrs) (i32.const 24)) (i32.const 1160))
                    (i32.store (i32.add (local.get $hdrs) (i32.const 28)) (i32.const 5))

                    (i32.store (i32.add (local.get $hdrs) (i32.const 32)) (i32.const 1170))
                    (i32.store (i32.add (local.get $hdrs) (i32.const 36)) (i32.const 14))
                    (i32.store (i32.add (local.get $hdrs) (i32.const 40)) (i32.const 1190))
                    (i32.store (i32.add (local.get $hdrs) (i32.const 44)) (i32.const 4))

                    (i32.store (i32.add (local.get $hdrs) (i32.const 48)) (i32.const 1200))
                    (i32.store (i32.add (local.get $hdrs) (i32.const 52)) (i32.const 10))
                    (i32.store (i32.add (local.get $hdrs) (i32.const 56)) (i32.const 1220))
                    (i32.store (i32.add (local.get $hdrs) (i32.const 60)) (i32.const 10))

                    (i32.store (i32.add (local.get $hdrs) (i32.const 64)) (i32.const 1240))
                    (i32.store (i32.add (local.get $hdrs) (i32.const 68)) (i32.const 10))
                    (i32.store (i32.add (local.get $hdrs) (i32.const 72)) (i32.const 1260))
                    (i32.store (i32.add (local.get $hdrs) (i32.const 76)) (i32.const 12))

                    (i32.store (i32.add (local.get $hdrs) (i32.const 80)) (i32.const 1280))
                    (i32.store (i32.add (local.get $hdrs) (i32.const 84)) (i32.const 12))
                    (i32.store (i32.add (local.get $hdrs) (i32.const 88)) (i32.const 1300))
                    (i32.store (i32.add (local.get $hdrs) (i32.const 92)) (i32.const 7))

                    (local.set $ret (i32.const 3072))
                    (i32.store8 (i32.add (local.get $ret) (i32.const 0)) (i32.const 0))
                    (i32.store16 (i32.add (local.get $ret) (i32.const 4)) (i32.const 200))
                    (i32.store (i32.add (local.get $ret) (i32.const 8)) (local.get $hdrs))
                    (i32.store (i32.add (local.get $ret) (i32.const 12)) (i32.const 6))
                    (i32.store (i32.add (local.get $ret) (i32.const 16)) (i32.const 1024))
                    (i32.store (i32.add (local.get $ret) (i32.const 20)) (i32.const 10))
                    (local.get $ret)
                )
            )
            (core instance $inst (instantiate $m
                (with "env" (instance (export "memory" (memory $mem)) (export "realloc" (func $realloc))))
                (with "host" (instance (export "log" (func $lower-log)) (export "now" (func $lower-now))))
            ))
            (func (export "handle") (param "req" $plugin-request) (result $handle-result)
                (canon lift (core func $inst "handle") (memory $mem) (realloc $realloc))
            )
        )"#
    );
    parse_component(&wat)
}

/// 每次调用修改全局计数器与线性内存，用于证明无状态 `Store` 零跨请求残留。
pub(crate) fn stateful_counter_component() -> Bytes {
    let wat = format!(
        r#"(component
            {WIT_TYPES_IMPORT}
            (core module $m
                (memory (export "memory") 1)
                {CORE_BUMP_ALLOC}
                (global $counter (mut i32) (i32.const 0))

                (func (export "handle") (param $req_ptr i32) (result i32)
                    (local $next i32)
                    (local $mem_byte i32)
                    (local.set $next (i32.add (global.get $counter) (i32.const 1)))
                    (global.set $counter (local.get $next))
                    (local.set $mem_byte (i32.add (i32.load8_u (i32.const 1024)) (i32.const 1)))
                    (i32.store8 (i32.const 1024) (local.get $mem_byte))

                    (i32.store8 (i32.const 2048) (i32.add (i32.const 48) (local.get $next)))
                    (i32.store8 (i32.const 2049) (i32.add (i32.const 48) (local.get $mem_byte)))

                    (i32.store8 (i32.const 3072) (i32.const 0))
                    (i32.store16 (i32.const 3076) (i32.const 200))
                    (i32.store (i32.const 3080) (i32.const 0))
                    (i32.store (i32.const 3084) (i32.const 0))
                    (i32.store (i32.const 3088) (i32.const 2048))
                    (i32.store (i32.const 3092) (i32.const 2))
                    (i32.const 3072)
                )
            )
            (core instance $inst (instantiate $m))
            (func (export "handle") (param "req" $plugin-request) (result $handle-result)
                (canon lift (core func $inst "handle") (memory $inst "memory") (realloc (func $inst "realloc")))
            )
        )"#
    );
    parse_component(&wat)
}

/// 当请求体首字节为 `'!'` (0x21) 时触发 Guest Trap，否则返回 200 "ok"。
pub(crate) fn conditional_trap_component() -> Bytes {
    let wat = format!(
        r#"(component
            {WIT_TYPES_IMPORT}
            (core module $m
                (memory (export "memory") 1)
                {CORE_BUMP_ALLOC}
                (data (i32.const 1024) "ok")

                (func (export "handle") (param $req_ptr i32) (result i32)
                    (local $body_ptr i32)
                    (local $body_len i32)
                    (local.set $body_ptr (i32.load (i32.add (local.get $req_ptr) (i32.const 36))))
                    (local.set $body_len (i32.load (i32.add (local.get $req_ptr) (i32.const 40))))
                    (if (i32.gt_u (local.get $body_len) (i32.const 0))
                        (then
                            (if (i32.eq (i32.load8_u (local.get $body_ptr)) (i32.const 33))
                                (then (unreachable))
                            )
                        )
                    )
                    (i32.store8 (i32.const 3072) (i32.const 0))
                    (i32.store16 (i32.const 3076) (i32.const 200))
                    (i32.store (i32.const 3080) (i32.const 0))
                    (i32.store (i32.const 3084) (i32.const 0))
                    (i32.store (i32.const 3088) (i32.const 1024))
                    (i32.store (i32.const 3092) (i32.const 2))
                    (i32.const 3072)
                )
            )
            (core instance $inst (instantiate $m))
            (func (export "handle") (param "req" $plugin-request) (result $handle-result)
                (canon lift (core func $inst "handle") (memory $inst "memory") (realloc (func $inst "realloc")))
            )
        )"#
    );
    parse_component(&wat)
}

/// 纯 CPU 死循环组件，用于验证 Epoch 毫秒级中断。
pub(crate) fn infinite_loop_component() -> Bytes {
    let wat = format!(
        r#"(component
            {WIT_TYPES_IMPORT}
            (core module $m
                (memory (export "memory") 1)
                {CORE_BUMP_ALLOC}
                (func (export "handle") (param $req_ptr i32) (result i32)
                    (loop $inf
                        (br $inf)
                    )
                    (unreachable)
                )
            )
            (core instance $inst (instantiate $m))
            (func (export "handle") (param "req" $plugin-request) (result $handle-result)
                (canon lift (core func $inst "handle") (memory $inst "memory") (realloc (func $inst "realloc")))
            )
        )"#
    );
    parse_component(&wat)
}

/// 尝试扩张线性内存超出 `ResourceLimiter` 上限的组件。
pub(crate) fn memory_bomb_component() -> Bytes {
    let wat = format!(
        r#"(component
            {WIT_TYPES_IMPORT}
            (core module $m
                (memory (export "memory") 1)
                {CORE_BUMP_ALLOC}
                (func (export "handle") (param $req_ptr i32) (result i32)
                    (if (i32.eq (memory.grow (i32.const 16)) (i32.const -1))
                        (then (unreachable))
                    )
                    (i32.store8 (i32.const 3072) (i32.const 0))
                    (i32.store16 (i32.const 3076) (i32.const 200))
                    (i32.store (i32.const 3080) (i32.const 0))
                    (i32.store (i32.const 3084) (i32.const 0))
                    (i32.store (i32.const 3088) (i32.const 0))
                    (i32.store (i32.const 3092) (i32.const 0))
                    (i32.const 3072)
                )
            )
            (core instance $inst (instantiate $m))
            (func (export "handle") (param "req" $plugin-request) (result $handle-result)
                (canon lift (core func $inst "handle") (memory $inst "memory") (realloc (func $inst "realloc")))
            )
        )"#
    );
    parse_component(&wat)
}

/// 调用宿主 `kv-get("cfg:key")` 并将值作为响应体返回；权限被拒返回 403。
pub(crate) fn host_kv_get_component() -> Bytes {
    let wat = format!(
        r#"(component
            {WIT_TYPES_IMPORT}
            {WIT_HOST_API_IMPORT}
            (alias export $host-api "kv-get" (func $host-kv-get))

            (core module $mem-mod
                (memory (export "memory") 1)
                {CORE_BUMP_ALLOC}
            )
            (core instance $mem-inst (instantiate $mem-mod))
            (alias core export $mem-inst "memory" (core memory $mem))
            (alias core export $mem-inst "realloc" (core func $realloc))
            (core func $lower-kv-get (canon lower (func $host-kv-get) (memory $mem) (realloc $realloc)))

            (core module $m
                (import "env" "memory" (memory 1))
                (import "host" "kv-get" (func $kv_get (param i32 i32 i32)))
                (data (i32.const 1024) "cfg:key")

                (func (export "handle") (param $req_ptr i32) (result i32)
                    (local $val_ptr i32)
                    (local $val_len i32)
                    (call $kv_get (i32.const 1024) (i32.const 7) (i32.const 2048))
                    (if (i32.eq (i32.load8_u (i32.const 2048)) (i32.const 0))
                        (then
                            (if (i32.eq (i32.load8_u (i32.const 2052)) (i32.const 1))
                                (then
                                    (local.set $val_ptr (i32.load (i32.const 2056)))
                                    (local.set $val_len (i32.load (i32.const 2060)))
                                )
                            )
                            (i32.store8 (i32.const 3072) (i32.const 0))
                            (i32.store16 (i32.const 3076) (i32.const 200))
                            (i32.store (i32.const 3080) (i32.const 0))
                            (i32.store (i32.const 3084) (i32.const 0))
                            (i32.store (i32.const 3088) (local.get $val_ptr))
                            (i32.store (i32.const 3092) (local.get $val_len))
                            (return (i32.const 3072))
                        )
                    )
                    (if (i32.eq (i32.load8_u (i32.const 2052)) (i32.const 0))
                        (then
                            (i32.store8 (i32.const 3072) (i32.const 0))
                            (i32.store16 (i32.const 3076) (i32.const 403))
                            (i32.store (i32.const 3080) (i32.const 0))
                            (i32.store (i32.const 3084) (i32.const 0))
                            (i32.store (i32.const 3088) (i32.const 0))
                            (i32.store (i32.const 3092) (i32.const 0))
                            (return (i32.const 3072))
                        )
                    )
                    (unreachable)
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
    parse_component(&wat)
}

/// 调用宿主 `http-call(GET https://allowed.example/slow)` 的组件。
pub(crate) fn host_http_call_component() -> Bytes {
    let wat = format!(
        r#"(component
            {WIT_TYPES_IMPORT}
            {WIT_HOST_API_IMPORT}
            (alias export $host-api "http-call" (func $host-http-call))

            (core module $mem-mod
                (memory (export "memory") 1)
                {CORE_BUMP_ALLOC}
            )
            (core instance $mem-inst (instantiate $mem-mod))
            (alias core export $mem-inst "memory" (core memory $mem))
            (alias core export $mem-inst "realloc" (core func $realloc))
            (core func $lower-http-call (canon lower (func $host-http-call) (memory $mem) (realloc $realloc)))

            (core module $m
                (import "env" "memory" (memory 1))
                (import "host" "http-call" (func $http_call (param i32 i32 i32 i32 i32 i32 i32 i32 i32)))
                (data (i32.const 1024) "GET")
                (data (i32.const 1040) "https://allowed.example/slow")

                (func (export "handle") (param $req_ptr i32) (result i32)
                    (call $http_call
                        (i32.const 1024) (i32.const 3)
                        (i32.const 1040) (i32.const 28)
                        (i32.const 0) (i32.const 0)
                        (i32.const 0) (i32.const 0)
                        (i32.const 2048)
                    )
                    (if (i32.ne (i32.load8_u (i32.const 2048)) (i32.const 0))
                        (then (unreachable))
                    )
                    (i32.store8 (i32.const 3072) (i32.const 0))
                    (i32.store16 (i32.const 3076) (i32.const 200))
                    (i32.store (i32.const 3080) (i32.const 0))
                    (i32.store (i32.const 3084) (i32.const 0))
                    (i32.store (i32.const 3088) (i32.const 0))
                    (i32.store (i32.const 3092) (i32.const 0))
                    (i32.const 3072)
                )
            )
            (core instance $inst (instantiate $m
                (with "env" (instance (export "memory" (memory $mem))))
                (with "host" (instance (export "http-call" (func $lower-http-call))))
            ))
            (func (export "handle") (param "req" $plugin-request) (result $handle-result)
                (canon lift (core func $inst "handle") (memory $mem) (realloc $realloc))
            )
        )"#
    );
    parse_component(&wat)
}
