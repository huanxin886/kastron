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

/// 同时修改全局变量、线性内存和函数表（`table.set` + `call_indirect`）的测试组件。
///
/// - 正常调用返回 3 字节 `"111"`（初始 counter=1, mem=1, table_slot0=1），随后篡改表槽为返回 `2`；
/// - 若请求体首字节为 `'!'` (0x21)，则在**完成内存/全局/表全部篡改之后**触发 `unreachable` Trap，
///   用于验证 Trap 后的池槽位复用依然 100% 零残留。
pub fn stateful_mem_global_table_component() -> Bytes {
    let wat = format!(
        r#"(component
            {WIT_TYPES_IMPORT}
            (core module $m
                (memory (export "memory") 1)
                {CORE_BUMP_ALLOC}
                (type $sig_i32 (func (result i32)))
                (table $tbl 4 funcref)
                (elem (i32.const 0) $fn_one)
                (elem declare func $fn_two)
                (global $counter (mut i32) (i32.const 0))

                (func $fn_one (result i32) (i32.const 1))
                (func $fn_two (result i32) (i32.const 2))

                (func (export "handle") (param $req_ptr i32) (result i32)
                    (local $next i32)
                    (local $mem_byte i32)
                    (local $tbl_val i32)
                    (local $body_ptr i32)
                    (local $body_len i32)

                    (local.set $tbl_val (call_indirect $tbl (type $sig_i32) (i32.const 0)))
                    (table.set $tbl (i32.const 0) (ref.func $fn_two))

                    (local.set $next (i32.add (global.get $counter) (i32.const 1)))
                    (global.set $counter (local.get $next))
                    (local.set $mem_byte (i32.add (i32.load8_u (i32.const 1024)) (i32.const 1)))
                    (i32.store8 (i32.const 1024) (local.get $mem_byte))

                    (local.set $body_ptr (i32.load (i32.add (local.get $req_ptr) (i32.const 36))))
                    (local.set $body_len (i32.load (i32.add (local.get $req_ptr) (i32.const 40))))
                    (if (i32.gt_u (local.get $body_len) (i32.const 0))
                        (then
                            (if (i32.eq (i32.load8_u (local.get $body_ptr)) (i32.const 33))
                                (then (unreachable))
                            )
                        )
                    )

                    (i32.store8 (i32.const 2048) (i32.add (i32.const 48) (local.get $next)))
                    (i32.store8 (i32.const 2049) (i32.add (i32.const 48) (local.get $mem_byte)))
                    (i32.store8 (i32.const 2050) (i32.add (i32.const 48) (local.get $tbl_val)))

                    (i32.store8 (i32.const 3072) (i32.const 0))
                    (i32.store16 (i32.const 3076) (i32.const 200))
                    (i32.store (i32.const 3080) (i32.const 0))
                    (i32.store (i32.const 3084) (i32.const 0))
                    (i32.store (i32.const 3088) (i32.const 2048))
                    (i32.store (i32.const 3092) (i32.const 3))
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

/// 持有池槽位期间调用 `host-api.kv-get("cfg:barrier")` 与外部 `tokio::sync::Barrier` 同步，
/// 同时修改全局变量、线性内存与函数表并返回 `"111"`，用于确定性证明双槽位同时占满且复用零污染。
pub fn stateful_barrier_component() -> Bytes {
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
                (type $sig_i32 (func (result i32)))
                (table $tbl 4 funcref)
                (elem (i32.const 0) $fn_one)
                (elem declare func $fn_two)
                (global $counter (mut i32) (i32.const 0))
                (data (i32.const 1050) "cfg:barrier")

                (func $fn_one (result i32) (i32.const 1))
                (func $fn_two (result i32) (i32.const 2))

                (func (export "handle") (param $req_ptr i32) (result i32)
                    (local $next i32)
                    (local $mem_byte i32)
                    (local $tbl_val i32)

                    (local.set $tbl_val (call_indirect $tbl (type $sig_i32) (i32.const 0)))
                    (table.set $tbl (i32.const 0) (ref.func $fn_two))
                    (local.set $next (i32.add (global.get $counter) (i32.const 1)))
                    (global.set $counter (local.get $next))
                    (local.set $mem_byte (i32.add (i32.load8_u (i32.const 1024)) (i32.const 1)))
                    (i32.store8 (i32.const 1024) (local.get $mem_byte))

                    (call $kv_get (i32.const 1050) (i32.const 11) (i32.const 2048))

                    (i32.store8 (i32.const 2100) (i32.add (i32.const 48) (local.get $next)))
                    (i32.store8 (i32.const 2101) (i32.add (i32.const 48) (local.get $mem_byte)))
                    (i32.store8 (i32.const 2102) (i32.add (i32.const 48) (local.get $tbl_val)))

                    (i32.store8 (i32.const 3072) (i32.const 0))
                    (i32.store16 (i32.const 3076) (i32.const 200))
                    (i32.store (i32.const 3080) (i32.const 0))
                    (i32.store (i32.const 3084) (i32.const 0))
                    (i32.store (i32.const 3088) (i32.const 2100))
                    (i32.store (i32.const 3092) (i32.const 3))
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

/// 尝试扩张函数表超出 `max_table_elements` 的组件（由 `InvocationLimiter::table_growing` 强制拦截）。
pub fn table_bomb_component() -> Bytes {
    let wat = format!(
        r#"(component
            {WIT_TYPES_IMPORT}
            (core module $m
                (memory (export "memory") 1)
                {CORE_BUMP_ALLOC}
                (table $tbl 1 funcref)

                (func (export "handle") (param $req_ptr i32) (result i32)
                    (drop (table.grow $tbl (ref.null func) (i32.const 64)))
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

/// 探测 `host-api.now-unix-ms`：返回 `0` 时输出 `"0"`，否则输出 `"nonzero"`。
pub fn now_unix_ms_component() -> Bytes {
    let wat = format!(
        r#"(component
            {WIT_TYPES_IMPORT}
            {WIT_HOST_API_IMPORT}
            (alias export $host-api "now-unix-ms" (func $host-now))
            (core module $mem-mod (memory (export "memory") 1) {CORE_BUMP_ALLOC})
            (core instance $mem-inst (instantiate $mem-mod))
            (alias core export $mem-inst "memory" (core memory $mem))
            (alias core export $mem-inst "realloc" (core func $realloc))
            (core func $lower-now (canon lower (func $host-now)))

            (core module $m
                (import "env" "memory" (memory 1))
                (import "host" "now" (func $now (result i64)))
                (data (i32.const 1024) "0")
                (data (i32.const 1040) "nonzero")

                (func (export "handle") (param $req_ptr i32) (result i32)
                    (i32.store8 (i32.const 3072) (i32.const 0))
                    (i32.store16 (i32.const 3076) (i32.const 200))
                    (i32.store (i32.const 3080) (i32.const 0))
                    (i32.store (i32.const 3084) (i32.const 0))
                    (if (i64.eq (call $now) (i64.const 0))
                        (then
                            (i32.store (i32.const 3088) (i32.const 1024))
                            (i32.store (i32.const 3092) (i32.const 1))
                        )
                        (else
                            (i32.store (i32.const 3088) (i32.const 1040))
                            (i32.store (i32.const 3092) (i32.const 7))
                        )
                    )
                    (i32.const 3072)
                )
            )
            (core instance $inst (instantiate $m
                (with "env" (instance (export "memory" (memory $mem))))
                (with "host" (instance (export "now" (func $lower-now))))
            ))
            (func (export "handle") (param "req" $plugin-request) (result $handle-result)
                (canon lift (core func $inst "handle") (memory $mem) (realloc $realloc))
            )
        )"#
    );
    parse_component(&wat)
}

/// 构造 `list<header>` 指针别名 OOM 放大响应组件：
/// 在线性内存 `8192` 写入单份 `value_len` 字节数据，再构造 `header_count` 个全部指向同一偏移的头条目，
/// 验证宿主在零堆分配 `WasmStr`/`WasmList` 预检阶段即毫秒级拦截（无 OOM 放大）。
pub fn aliased_response_headers_component(header_count: u32, value_len: u32) -> Bytes {
    let wat = format!(
        r#"(component
            {WIT_TYPES_IMPORT}
            (core module $m
                (memory (export "memory") 4)
                {CORE_BUMP_ALLOC}
                (data (i32.const 1024) "x-alias")

                (func (export "handle") (param $req_ptr i32) (result i32)
                    (local $i i32)
                    (local $entry i32)

                    ;; 在偏移 8192 填充单份 value_len 字节 ASCII 'A'（共享同一片线性内存）
                    (block $fill_done
                        (loop $fill
                            (br_if $fill_done (i32.ge_u (local.get $i) (i32.const {value_len})))
                            (i32.store8 (i32.add (i32.const 8192) (local.get $i)) (i32.const 65))
                            (local.set $i (i32.add (local.get $i) (i32.const 1)))
                            (br $fill)
                        )
                    )

                    ;; 在偏移 32768 构造 header_count 个指针别名条目，全部指向 (1024, 7) 与 (8192, value_len)
                    (local.set $i (i32.const 0))
                    (block $hdr_done
                        (loop $hdr
                            (br_if $hdr_done (i32.ge_u (local.get $i) (i32.const {header_count})))
                            (local.set $entry (i32.add (i32.const 32768) (i32.mul (local.get $i) (i32.const 16))))
                            (i32.store (local.get $entry) (i32.const 1024))
                            (i32.store (i32.add (local.get $entry) (i32.const 4)) (i32.const 7))
                            (i32.store (i32.add (local.get $entry) (i32.const 8)) (i32.const 8192))
                            (i32.store (i32.add (local.get $entry) (i32.const 12)) (i32.const {value_len}))
                            (local.set $i (i32.add (local.get $i) (i32.const 1)))
                            (br $hdr)
                        )
                    )

                    (i32.store8 (i32.const 3072) (i32.const 0))
                    (i32.store16 (i32.const 3076) (i32.const 200))
                    (i32.store (i32.const 3080) (i32.const 32768))
                    (i32.store (i32.const 3084) (i32.const {header_count}))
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

/// 构造 `http-call` 路径的 `list<header>` 指针别名 OOM 放大攻击组件：
/// `quota-exceeded` 返回 `429`，`invalid-argument` 返回 `400`，`permission-denied` 返回 `403`。
pub fn aliased_http_call_headers_component(url: &str, header_count: u32, value_len: u32) -> Bytes {
    let url_len = url.len();
    let wat = format!(
        r#"(component
            {WIT_TYPES_IMPORT}
            {WIT_HOST_API_IMPORT}
            (alias export $host-api "http-call" (func $host-http-call))
            (core module $mem-mod (memory (export "memory") 4) {CORE_BUMP_ALLOC})
            (core instance $mem-inst (instantiate $mem-mod))
            (alias core export $mem-inst "memory" (core memory $mem))
            (alias core export $mem-inst "realloc" (core func $realloc))
            (core func $lower-http-call (canon lower (func $host-http-call) (memory $mem) (realloc $realloc)))

            (core module $m
                (import "env" "memory" (memory 4))
                (import "host" "http-call" (func $http_call (param i32 i32 i32 i32 i32 i32 i32 i32 i32)))
                (data (i32.const 1024) "GET")
                (data (i32.const 1040) "{url}")
                (data (i32.const 1300) "x-alias")
                (data (i32.const 1500) "permission-denied")
                (data (i32.const 1530) "quota-exceeded")
                (data (i32.const 1560) "invalid-argument")

                (func (export "handle") (param $req_ptr i32) (result i32)
                    (local $i i32)
                    (local $entry i32)
                    (local $err_tag i32)

                    (block $fill_done
                        (loop $fill
                            (br_if $fill_done (i32.ge_u (local.get $i) (i32.const {value_len})))
                            (i32.store8 (i32.add (i32.const 8192) (local.get $i)) (i32.const 66))
                            (local.set $i (i32.add (local.get $i) (i32.const 1)))
                            (br $fill)
                        )
                    )

                    (local.set $i (i32.const 0))
                    (block $hdr_done
                        (loop $hdr
                            (br_if $hdr_done (i32.ge_u (local.get $i) (i32.const {header_count})))
                            (local.set $entry (i32.add (i32.const 32768) (i32.mul (local.get $i) (i32.const 16))))
                            (i32.store (local.get $entry) (i32.const 1300))
                            (i32.store (i32.add (local.get $entry) (i32.const 4)) (i32.const 7))
                            (i32.store (i32.add (local.get $entry) (i32.const 8)) (i32.const 8192))
                            (i32.store (i32.add (local.get $entry) (i32.const 12)) (i32.const {value_len}))
                            (local.set $i (i32.add (local.get $i) (i32.const 1)))
                            (br $hdr)
                        )
                    )

                    (call $http_call
                        (i32.const 1024) (i32.const 3)
                        (i32.const 1040) (i32.const {url_len})
                        (i32.const 32768) (i32.const {header_count})
                        (i32.const 0) (i32.const 0)
                        (i32.const 2048)
                    )
                    (if (i32.eq (i32.load8_u (i32.const 2048)) (i32.const 0))
                        (then
                            (i32.store8 (i32.const 3072) (i32.const 0))
                            (i32.store16 (i32.const 3076) (i32.const 200))
                            (i32.store (i32.const 3080) (i32.const 0))
                            (i32.store (i32.const 3084) (i32.const 0))
                            (i32.store (i32.const 3088) (i32.const 0))
                            (i32.store (i32.const 3092) (i32.const 0))
                            (return (i32.const 3072))
                        )
                    )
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
                    (unreachable)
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

/// 返回超长 `plugin-error.message`（`msg_len` 字节）的组件，用于验证 `Err(RawPluginError)` 零堆分配预检拦截。
pub fn oversized_plugin_error_component(msg_len: u32) -> Bytes {
    let wat = format!(
        r#"(component
            {WIT_TYPES_IMPORT}
            (core module $m
                (memory (export "memory") 2)
                {CORE_BUMP_ALLOC}
                (data (i32.const 1024) "bad_err")

                (func (export "handle") (param $req_ptr i32) (result i32)
                    (local $i i32)
                    (block $fill_done
                        (loop $fill
                            (br_if $fill_done (i32.ge_u (local.get $i) (i32.const {msg_len})))
                            (i32.store8 (i32.add (i32.const 8192) (local.get $i)) (i32.const 69))
                            (local.set $i (i32.add (local.get $i) (i32.const 1)))
                            (br $fill)
                        )
                    )
                    ;; result::err(plugin-error: status=400, code="bad_err", message=[8192..8192+msg_len])
                    (i32.store8 (i32.const 3072) (i32.const 1))
                    (i32.store16 (i32.const 3076) (i32.const 400))
                    (i32.store (i32.const 3080) (i32.const 1024))
                    (i32.store (i32.const 3084) (i32.const 7))
                    (i32.store (i32.const 3088) (i32.const 8192))
                    (i32.store (i32.const 3092) (i32.const {msg_len}))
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
