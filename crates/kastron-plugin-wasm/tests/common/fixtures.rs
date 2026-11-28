#![forbid(unsafe_code)]
#![allow(dead_code)]

use bytes::Bytes;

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

fn parse_component(wat_src: &str) -> Bytes {
    Bytes::from(wat::parse_str(wat_src).expect("valid component WAT"))
}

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

/// 回显路径、只读调用方、全部入站头与体，并刻意附加伪造 `Content-Length` 与敏感/逐跳响应头。
pub fn echo_inspect_component() -> Bytes {
    let wat = format!(
        r#"(component
            {WIT_TYPES_IMPORT}
            (core module $m
                (memory (export "memory") 2)
                {CORE_BUMP_ALLOC}
                (global $out_cur (mut i32) (i32.const 8192))

                (data (i32.const 1024) "subject=")
                (data (i32.const 1040) "scheme=")
                (data (i32.const 1056) "path=")
                (data (i32.const 1072) "body=")
                (data (i32.const 1088) "hdr:")
                (data (i32.const 1104) "<none>")
                (data (i32.const 1120) "\n=")

                (data (i32.const 1200) "content-type")
                (data (i32.const 1220) "text/plain")
                (data (i32.const 1240) "x-plugin-ok")
                (data (i32.const 1260) "yes")
                (data (i32.const 1270) "content-length")
                (data (i32.const 1290) "99999")
                (data (i32.const 1300) "x-kastron-forged")
                (data (i32.const 1320) "evil")
                (data (i32.const 1330) "set-cookie")
                (data (i32.const 1350) "sid=hijack")
                (data (i32.const 1370) "connection")
                (data (i32.const 1390) "x-hop-resp")
                (data (i32.const 1410) "x-hop-resp")
                (data (i32.const 1430) "drop-me")

                (func $append (param $src i32) (param $len i32)
                    (local $i i32)
                    (block $done
                        (loop $copy
                            (br_if $done (i32.ge_u (local.get $i) (local.get $len)))
                            (i32.store8
                                (i32.add (global.get $out_cur) (local.get $i))
                                (i32.load8_u (i32.add (local.get $src) (local.get $i)))
                            )
                            (local.set $i (i32.add (local.get $i) (i32.const 1)))
                            (br $copy)
                        )
                    )
                    (global.set $out_cur (i32.add (global.get $out_cur) (local.get $len)))
                )

                (func (export "handle") (param $req_ptr i32) (result i32)
                    (local $i i32)
                    (local $hdr_ptr i32)
                    (local $hdr_len i32)
                    (local $entry i32)
                    (local $hdrs i32)
                    (local $ret i32)

                    (call $append (i32.const 1024) (i32.const 8))
                    (if (i32.eq (i32.load8_u (i32.add (local.get $req_ptr) (i32.const 44))) (i32.const 1))
                        (then (call $append (i32.load (i32.add (local.get $req_ptr) (i32.const 48))) (i32.load (i32.add (local.get $req_ptr) (i32.const 52)))))
                        (else (call $append (i32.const 1104) (i32.const 6)))
                    )
                    (call $append (i32.const 1120) (i32.const 1))

                    (call $append (i32.const 1040) (i32.const 7))
                    (if (i32.eq (i32.load8_u (i32.add (local.get $req_ptr) (i32.const 56))) (i32.const 1))
                        (then (call $append (i32.load (i32.add (local.get $req_ptr) (i32.const 60))) (i32.load (i32.add (local.get $req_ptr) (i32.const 64)))))
                        (else (call $append (i32.const 1104) (i32.const 6)))
                    )
                    (call $append (i32.const 1120) (i32.const 1))

                    (call $append (i32.const 1056) (i32.const 5))
                    (call $append (i32.load (i32.add (local.get $req_ptr) (i32.const 8))) (i32.load (i32.add (local.get $req_ptr) (i32.const 12))))
                    (call $append (i32.const 1120) (i32.const 1))

                    (call $append (i32.const 1072) (i32.const 5))
                    (call $append (i32.load (i32.add (local.get $req_ptr) (i32.const 36))) (i32.load (i32.add (local.get $req_ptr) (i32.const 40))))
                    (call $append (i32.const 1120) (i32.const 1))

                    (local.set $hdr_ptr (i32.load (i32.add (local.get $req_ptr) (i32.const 28))))
                    (local.set $hdr_len (i32.load (i32.add (local.get $req_ptr) (i32.const 32))))
                    (block $hdr_done
                        (loop $hdr_loop
                            (br_if $hdr_done (i32.ge_u (local.get $i) (local.get $hdr_len)))
                            (local.set $entry (i32.add (local.get $hdr_ptr) (i32.mul (local.get $i) (i32.const 16))))
                            (call $append (i32.const 1088) (i32.const 4))
                            (call $append (i32.load (local.get $entry)) (i32.load (i32.add (local.get $entry) (i32.const 4))))
                            (call $append (i32.const 1121) (i32.const 1))
                            (call $append (i32.load (i32.add (local.get $entry) (i32.const 8))) (i32.load (i32.add (local.get $entry) (i32.const 12))))
                            (call $append (i32.const 1120) (i32.const 1))
                            (local.set $i (i32.add (local.get $i) (i32.const 1)))
                            (br $hdr_loop)
                        )
                    )

                    (local.set $hdrs (i32.const 4096))
                    (i32.store (i32.add (local.get $hdrs) (i32.const 0)) (i32.const 1200))
                    (i32.store (i32.add (local.get $hdrs) (i32.const 4)) (i32.const 12))
                    (i32.store (i32.add (local.get $hdrs) (i32.const 8)) (i32.const 1220))
                    (i32.store (i32.add (local.get $hdrs) (i32.const 12)) (i32.const 10))
                    (i32.store (i32.add (local.get $hdrs) (i32.const 16)) (i32.const 1240))
                    (i32.store (i32.add (local.get $hdrs) (i32.const 20)) (i32.const 11))
                    (i32.store (i32.add (local.get $hdrs) (i32.const 24)) (i32.const 1260))
                    (i32.store (i32.add (local.get $hdrs) (i32.const 28)) (i32.const 3))
                    (i32.store (i32.add (local.get $hdrs) (i32.const 32)) (i32.const 1270))
                    (i32.store (i32.add (local.get $hdrs) (i32.const 36)) (i32.const 14))
                    (i32.store (i32.add (local.get $hdrs) (i32.const 40)) (i32.const 1290))
                    (i32.store (i32.add (local.get $hdrs) (i32.const 44)) (i32.const 5))
                    (i32.store (i32.add (local.get $hdrs) (i32.const 48)) (i32.const 1300))
                    (i32.store (i32.add (local.get $hdrs) (i32.const 52)) (i32.const 14))
                    (i32.store (i32.add (local.get $hdrs) (i32.const 56)) (i32.const 1320))
                    (i32.store (i32.add (local.get $hdrs) (i32.const 60)) (i32.const 4))
                    (i32.store (i32.add (local.get $hdrs) (i32.const 64)) (i32.const 1330))
                    (i32.store (i32.add (local.get $hdrs) (i32.const 68)) (i32.const 10))
                    (i32.store (i32.add (local.get $hdrs) (i32.const 72)) (i32.const 1350))
                    (i32.store (i32.add (local.get $hdrs) (i32.const 76)) (i32.const 10))
                    (i32.store (i32.add (local.get $hdrs) (i32.const 80)) (i32.const 1370))
                    (i32.store (i32.add (local.get $hdrs) (i32.const 84)) (i32.const 10))
                    (i32.store (i32.add (local.get $hdrs) (i32.const 88)) (i32.const 1390))
                    (i32.store (i32.add (local.get $hdrs) (i32.const 92)) (i32.const 10))
                    (i32.store (i32.add (local.get $hdrs) (i32.const 96)) (i32.const 1410))
                    (i32.store (i32.add (local.get $hdrs) (i32.const 100)) (i32.const 10))
                    (i32.store (i32.add (local.get $hdrs) (i32.const 104)) (i32.const 1430))
                    (i32.store (i32.add (local.get $hdrs) (i32.const 108)) (i32.const 7))

                    (local.set $ret (i32.const 3072))
                    (i32.store8 (local.get $ret) (i32.const 0))
                    (i32.store16 (i32.add (local.get $ret) (i32.const 4)) (i32.const 200))
                    (i32.store (i32.add (local.get $ret) (i32.const 8)) (local.get $hdrs))
                    (i32.store (i32.add (local.get $ret) (i32.const 12)) (i32.const 7))
                    (i32.store (i32.add (local.get $ret) (i32.const 16)) (i32.const 8192))
                    (i32.store (i32.add (local.get $ret) (i32.const 20)) (i32.sub (global.get $out_cur) (i32.const 8192)))
                    (local.get $ret)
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

/// 返回指定状态码与静态响应体，并附带伪造 `Content-Length: 99999` 的测试组件。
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
                (data (i32.const 2048) "content-length")
                (data (i32.const 2070) "99999")
                (data (i32.const 2080) "x-wasm-static")
                (data (i32.const 2100) "ok")

                (func (export "handle") (param $req_ptr i32) (result i32)
                    (i32.store (i32.const 4096) (i32.const 2048))
                    (i32.store (i32.const 4100) (i32.const 14))
                    (i32.store (i32.const 4104) (i32.const 2070))
                    (i32.store (i32.const 4108) (i32.const 5))
                    (i32.store (i32.const 4112) (i32.const 2080))
                    (i32.store (i32.const 4116) (i32.const 13))
                    (i32.store (i32.const 4120) (i32.const 2100))
                    (i32.store (i32.const 4124) (i32.const 2))
                    (i32.store8 (i32.const 3072) (i32.const 0))
                    (i32.store16 (i32.const 3076) (i32.const {status}))
                    (i32.store (i32.const 3080) (i32.const 4096))
                    (i32.store (i32.const 3084) (i32.const 2))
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
    parse_component(&wat)
}

/// 每次调用修改全局计数器与线性内存，用于证明无状态 `Store` 与池化轮转零残留。
pub fn stateful_counter_component() -> Bytes {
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

/// 当请求体首字节为 `'!'` (0x21) 时触发 Guest Trap，否则返回 200 `"ok"`。
pub fn conditional_trap_component() -> Bytes {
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
                        (then (if (i32.eq (i32.load8_u (local.get $body_ptr)) (i32.const 33)) (then (unreachable))))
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
    parse_component(&wat)
}

/// 尝试扩张线性内存超出 `ResourceLimiter` 上限的组件。
pub fn memory_bomb_component() -> Bytes {
    let wat = format!(
        r#"(component
            {WIT_TYPES_IMPORT}
            (core module $m
                (memory (export "memory") 1)
                {CORE_BUMP_ALLOC}
                (func (export "handle") (param $req_ptr i32) (result i32)
                    (if (i32.eq (memory.grow (i32.const 16)) (i32.const -1)) (then (unreachable)))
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

/// 循环调用 `host-api.kv-get(key)` `repeat_count` 次；权限被拒返 `403`，配额耗尽返 `429`。
pub fn host_kv_get_component(key: &str, repeat_count: u32) -> Bytes {
    let key_esc = escape_wat_str(key);
    let key_len = key.len();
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
                (data (i32.const 1500) "permission-denied")
                (data (i32.const 1530) "quota-exceeded")
                (data (i32.const 1560) "invalid-argument")
                (data (i32.const 1590) "timeout")

                (func (export "handle") (param $req_ptr i32) (result i32)
                    (local $i i32)
                    (local $val_ptr i32)
                    (local $val_len i32)
                    (local $err_tag i32)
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
                                    (if (i32.eq (local.get $err_tag) (i32.const 2))
                                        (then
                                            (i32.store8 (i32.const 3072) (i32.const 0))
                                            (i32.store16 (i32.const 3076) (i32.const 400))
                                            (i32.store (i32.const 3080) (i32.const 0))
                                            (i32.store (i32.const 3084) (i32.const 0))
                                            (i32.store (i32.const 3088) (i32.const 1560))
                                            (i32.store (i32.const 3092) (i32.const 16))
                                            (return (i32.const 3072))
                                        )
                                    )
                                    (if (i32.eq (local.get $err_tag) (i32.const 3))
                                        (then
                                            (i32.store8 (i32.const 3072) (i32.const 0))
                                            (i32.store16 (i32.const 3076) (i32.const 504))
                                            (i32.store (i32.const 3080) (i32.const 0))
                                            (i32.store (i32.const 3084) (i32.const 0))
                                            (i32.store (i32.const 3088) (i32.const 1590))
                                            (i32.store (i32.const 3092) (i32.const 7))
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
    parse_component(&wat)
}

/// 循环调用 `host-api.http-call(GET url)` `repeat_count` 次；权限被拒返 `403`，配额耗尽返 `429`。
pub fn host_http_call_component(url: &str, repeat_count: u32) -> Bytes {
    let url_esc = escape_wat_str(url);
    let url_len = url.len();
    let wat = format!(
        r#"(component
            {WIT_TYPES_IMPORT}
            {WIT_HOST_API_IMPORT}
            (alias export $host-api "http-call" (func $host-http-call))
            (core module $mem-mod (memory (export "memory") 1) {CORE_BUMP_ALLOC})
            (core instance $mem-inst (instantiate $mem-mod))
            (alias core export $mem-inst "memory" (core memory $mem))
            (alias core export $mem-inst "realloc" (core func $realloc))
            (core func $lower-http-call (canon lower (func $host-http-call) (memory $mem) (realloc $realloc)))

            (core module $m
                (import "env" "memory" (memory 1))
                (import "host" "http-call" (func $http_call (param i32 i32 i32 i32 i32 i32 i32 i32 i32)))
                (data (i32.const 1024) "GET")
                (data (i32.const 1040) "{url_esc}")
                (data (i32.const 1500) "permission-denied")
                (data (i32.const 1530) "quota-exceeded")
                (data (i32.const 1560) "invalid-argument")
                (data (i32.const 1590) "timeout")

                (func (export "handle") (param $req_ptr i32) (result i32)
                    (local $i i32)
                    (local $body_ptr i32)
                    (local $body_len i32)
                    (local $err_tag i32)
                    (block $done
                        (loop $again
                            (br_if $done (i32.ge_u (local.get $i) (i32.const {repeat_count})))
                            (call $http_call
                                (i32.const 1024) (i32.const 3)
                                (i32.const 1040) (i32.const {url_len})
                                (i32.const 0) (i32.const 0)
                                (i32.const 0) (i32.const 0)
                                (i32.const 2048)
                            )
                            (if (i32.eq (i32.load8_u (i32.const 2048)) (i32.const 0))
                                (then
                                    (local.set $body_ptr (i32.load (i32.const 2064)))
                                    (local.set $body_len (i32.load (i32.const 2068)))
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
                                    (if (i32.eq (local.get $err_tag) (i32.const 2))
                                        (then
                                            (i32.store8 (i32.const 3072) (i32.const 0))
                                            (i32.store16 (i32.const 3076) (i32.const 400))
                                            (i32.store (i32.const 3080) (i32.const 0))
                                            (i32.store (i32.const 3084) (i32.const 0))
                                            (i32.store (i32.const 3088) (i32.const 1560))
                                            (i32.store (i32.const 3092) (i32.const 16))
                                            (return (i32.const 3072))
                                        )
                                    )
                                    (if (i32.eq (local.get $err_tag) (i32.const 3))
                                        (then
                                            (i32.store8 (i32.const 3072) (i32.const 0))
                                            (i32.store16 (i32.const 3076) (i32.const 504))
                                            (i32.store (i32.const 3080) (i32.const 0))
                                            (i32.store (i32.const 3084) (i32.const 0))
                                            (i32.store (i32.const 3088) (i32.const 1590))
                                            (i32.store (i32.const 3092) (i32.const 7))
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
                    (i32.store (i32.const 3088) (local.get $body_ptr))
                    (i32.store (i32.const 3092) (local.get $body_len))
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
