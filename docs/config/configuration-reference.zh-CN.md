[English](configuration-reference.md) | 简体中文

# 配置参考手册

`kastron-config` 提供支持 TOML、JSON 与 `KASTRON__*` 环境变量的分层声明式配置加载器，负责执行跨段校验并转换为各子系统的强类型运行时配置结构体。

默认注释模板：

- 简体中文全注释模板：[`config/kastron.example.zh-CN.toml`](../../config/kastron.example.zh-CN.toml)
- 英文全注释模板：[`config/kastron.example.en-US.toml`](../../config/kastron.example.en-US.toml)

平台支持说明：当前 `kastron-config` 直接依赖 Windows 首发支持的 `kastron-plugin-ipc` 子 crate。在非 Windows 目标平台构建 `kastron-config` 需待后续版本补齐对应平台的 IPC 适配层。

## 目录

1. [分层加载优先级与校验规则](#1-分层加载优先级与校验规则)
2. [`HumanDuration` 与 `HumanBytes` 格式](#2-humanduration-与-humanbytes-格式)
3. [环境变量覆盖与脱敏规则（`KASTRON__*`）](#3-环境变量覆盖与脱敏规则kastron__)
4. [`[server].preset` 容量预设对照表](#4-serverpreset-容量预设对照表)
5. [全模块配置节逐字段参考（全部 11 节）](#5-全模块配置节逐字段参考全部-11-节)
   - [5.1 `[server]`](#51-server)
   - [5.2 `[timeouts]`](#52-timeouts)
   - [5.3 `[auth]`](#53-auth)
   - [5.4 `[logging]`](#54-logging)
   - [5.5 `[openapi]`](#55-openapi)
   - [5.6 `[reload]`](#56-reload)
   - [5.7 `[storage.sqlite_wal]`](#57-storagesqlite_wal)
   - [5.8 `[wasm]`](#58-wasm)
   - [5.9 `[ipc]`](#59-ipc)
   - [5.10 `[cluster]`](#510-cluster)
   - [5.11 `[deploy]`](#511-deploy)
6. [跨段安全不变量](#6-跨段安全不变量)
7. [Rust 加载与运行时装配示例](#7-rust-加载与运行时装配示例)

## 1. 分层加载优先级与校验规则

`ConfigLoader` 按自底向上的 5 个阶段合并配置。高层仅覆盖显式指定的叶子字段，未指定的字段直接继承低层基线：

1. `KastronFileConfig::default()` 内置安全默认值，其中扩展子系统（`openapi`、`reload`、`storage.sqlite_wal`、`wasm`、`ipc`、`cluster`、`deploy`）默认均为 `enabled = false`。
2. `[server].preset` 容量预设底板（`2c2g`、`4c8g`、`8c16g` 或 `custom`）。当配置文件或 `KASTRON__SERVER__PRESET` 指定预设时，加载器先去除首尾空白并转为小写写回合并树，再按该规格初始化 `[server]` 与 `[timeouts]`（环境变量 `KASTRON__SERVER__PRESET` 优先于文件中的 `server.preset`）。
3. TOML 或 JSON 配置文件中的显式字段，深度合并覆盖预设底板。JSON 解析严格拒绝任何层级的重复对象键（返回 `ConfigError::DuplicateKey { source_kind: "json", .. }`）。
4. `KASTRON__*` 环境变量覆盖，基于静态 Schema 字段类型表解析目标类型，支持文件写整数与环境变量写带单位字符串的双向覆盖，并拒绝大小写归一化后的重复环境变量键（返回 `ConfigError::DuplicateKey { source_kind: "env", .. }`）。
5. 调用 `KastronFileConfig::validate()` 执行全量 Schema 结构体、下游子 crate 边界条件与跨段安全不变量检查。

### 安全与健壮性保证

- 全部配置结构体均标注 `#[serde(deny_unknown_fields)]`，字段名拼写错误会在启动反序列化阶段直接报错，不会静默忽略。
- `ConfigLoader` 单文件默认大小上限为 `MAX_CONFIG_FILE_BYTES = 2 MiB`（可通过 `ConfigLoader::with_max_file_bytes()` 调整），超限返回 `ConfigError::FileTooLarge`；非合法 UTF-8 返回 `ConfigError::InvalidUtf8`；文件后缀仅支持 `.toml` 与 `.json`（其余返回 `ConfigError::UnsupportedFormat`）。
- `load_from_process_env()` 与 `load_file_with_process_env()` 内部使用 `std::env::vars_os()` 并先按前缀过滤，无关的非 UTF-8 系统环境变量不会触发 panic；同时导出 `load_from_os_env_iter()` 与 `load_file_with_os_env()` 供确定性测试调用。
- `ConfigError` 手写 `Debug` 与 `Display` 均执行脱敏：文件错误仅输出文件名（不含父目录路径，敏感文件名经 `sanitize_file_name()` 替换为 `<redacted-file>`）；TOML 与 JSON 解析错误仅输出行列号和静态原因分类，不回显源码片段或原始输入值；反序列化与下游校验错误不回显凭据明文。
- 可选关闭态在 TOML 往返时保持无损：`[deploy].admin_path = None` 固定序列化为 `""`（接受 `""`、JSON `null` 或空环境变量），`[[ipc.plugins]].resource_policy.memory_limit_bytes = None` 固定序列化为 `"0B"`（接受 `"0B"`、`0`、`"unlimited"`、`"none"` 或 JSON `null`），重新加载后不会复活默认值。
- 集成测试直接解析仓库内中英文两份模板文件，校验 `zh == en == KastronFileConfig::default()`，并对模板内所有注释示例块执行自动替换校验。

## 2. `HumanDuration` 与 `HumanBytes` 格式

### 2.1 `HumanDuration`

反序列化接受两种无歧义形式：

| 输入形式 | 示例 | 语义说明 |
| --- | --- | --- |
| 组合后缀字符串 | `"250ms"`, `"10s"`, `"15m"`, `"1h30m"`, `"1d12h"`, `"500us"`, `"500µs"`, `"100ns"` | 支持单位：`d`（天=86400s）、`h`（小时=3600s）、`m`（分钟=60s）、`s`（秒）、`ms`（毫秒）、`us`/`µs`（微秒）、`ns`（纳秒）。可组合多个不同单位。 |
| 非负整数 | `250`, `5000` | 严格按毫秒（`ms`）解释，消除秒与毫秒混淆。 |

以下输入会被直接拒绝：空串、带正负号（`"-5s"`、`"+10s"`、负整数 `-1`）、无单位的纯数字字符串（`"10"`）、重复单位（`"10s5s"`）、未知单位（`"10x"`）及算术溢出。

序列化统一输出规范无损字符串（如 `0ms`、`1h30m`、`250ms`、`500ns`）。各模块精度约束：

- `[storage.sqlite_wal]` 中，`busy_timeout`、`write_wait_budget`、`metrics_flush_interval` 须为整毫秒且 `>= 1ms`；`usage_touch_debounce`、`login_failure_window`、`login_failure_ban_duration` 须为整秒且 `>= 1s`。
- `[ipc]` 与 `[cluster]` 的全部超时字段须满足 `1ms..=365d`，拒绝 `"1ns"` 等截断为 `0ms` 的亚毫秒值以及使 `Instant` 溢出的超大值。
- `[deploy.trust_root]` 中，`max_clock_skew`、`max_artifact_ttl`、`max_auth_ttl` 须为整秒；`[deploy.capability_ceiling].max_invocation_timeout` 须为整毫秒；`[deploy].probe_timeout` 须 `>= 1ms`。

### 2.2 `HumanBytes`

反序列化严格区分二进制 IEC 单位与十进制 SI 单位：

| 输入形式 | 单位（大小写不敏感） | 换算倍率 | 示例 |
| --- | --- | --- | --- |
| 二进制 IEC 字符串 | `KiB` / `MiB` / `GiB` / `TiB` | $1024^1$ / $1024^2$ / $1024^3$ / $1024^4$ | `"256KiB"` = 262,144 B，`"16MiB"` = 16,777,216 B |
| 十进制 SI 字符串 | `B`（或空后缀）/ `KB` / `MB` / `GB` / `TB` | $1$ / $1000^1$ / $1000^2$ / $1000^3$ / $1000^4$ | `"4KB"` = 4,000 B，`"10MB"` = 10,000,000 B，`"1024"` = 1,024 B |
| 非负整数 | 无 | 1（字节） | `4096` = 4,096 B |

以下输入会被直接拒绝：空串、带正负号（`"-1MiB"`、负整数）、小数（`"1.5MiB"`）、未知后缀（`"16Mi"`、`"16XB"`）及超出 `u64`（或在 `usize` 字段上超出平台 `usize::MAX`）的数值。

## 3. 环境变量覆盖与脱敏规则（`KASTRON__*`）

### 3.1 命名规则与重复键拒绝

默认前缀为 `KASTRON`（可通过 `ConfigLoader::with_env_prefix(...)` 自定义），前缀与各嵌套层级之间使用双下划线 `__` 分隔，映射时统一转为小写键名：

```text
KASTRON__<SECTION>__<FIELD>
KASTRON__<SECTION>__<SUBSECTION>__<FIELD>
```

示例：

- `KASTRON__SERVER__PRESET=" 8C16G "`（自动规范化为 `"8c16g"`）
- `KASTRON__SERVER__MAX_BODY_BYTES=32MiB`（即使配置文件中写整数 `1048576` 也可正常覆盖）
- `KASTRON__TIMEOUTS__BODY_READ=30s`（或纯数字毫秒 `30000`，无论文件中是数字还是字符串均可覆盖）
- `KASTRON__STORAGE__SQLITE_WAL__ENABLED=true`
- `KASTRON__CLUSTER__TRANSPORT__CONTROL_YAMUX__MAX_NUM_STREAMS=32`

若同一目标路径在归一化后出现多次（例如同时传入 `KASTRON__SERVER__WORKER_THREADS` 与 `KASTRON__server__worker_threads`），加载器立即返回 `ConfigError::DuplicateKey { source_kind: "env", .. }`。不以 `<PREFIX>__` 开头的进程环境变量在 `vars_os()` 阶段即被过滤忽略。

### 3.2 静态 Schema 值类型与列表解析

`ConfigLoader` 通过静态 Schema 叶子字段类型表决定环境变量解析方式，不依赖合并前 JSON 节点的运行时类型：

| 目标字段类型 | 环境变量解析规则 |
| --- | --- |
| 布尔值（`bool`） | 接受 `true`、`1`、`false`、`0`（不区分大小写）。 |
| 可选布尔值（`logging.ansi`） | 空串、`null`、`none` 设为 `None`；其余按布尔值解析。 |
| 整数（`usize` / `u32` / `u64`） | 非负十进制无符号整数。 |
| 预设（`server.preset`） | 去空白并小写校验（`custom`、`2c2g`、`4c8g`、`8c16g`），规范值写回合并树。 |
| 可选字符串（`openapi.summary`、`openapi.description`、`cluster.*_path`、`deploy.admin_path`） | 空串或 `null` 设为 `None`；其余保留原始字符串。 |
| 时长 / 字节（`HumanDuration` / `HumanBytes`） | 纯 ASCII 数字串按整数（毫秒/字节）解析；带单位字符串交由对应解析器处理。 |
| 字符串列表（`Vec<String>`） | 支持三种写法：(1) 空串 -> `[]`；(2) `[` 开头 -> 严格 JSON 字符串数组（如 `'["orders/","billing/"]'`）；(3) 逗号分隔列表（如 `app/,tenant/`，自动裁剪首尾空白，拒绝空项）。 |
| 结构化数组（`openapi.servers`、`ipc.plugins`、`deploy.routes`） | 要求合法 JSON 数组字符串（拒绝重复对象键）。 |

### 3.3 默认拒绝未知环境变量

默认 `allow_unknown_env = false`：任何以 `KASTRON__` 开头却无法映射到静态 Schema 已知叶子字段的环境变量（包括拼写错误、`KASTRON__SERVER__` 空段、或指向中间表的 `KASTRON__SERVER`）都会立即返回 `ConfigError::UnknownEnvKey`。

如需兼容托管平台额外注入的 `KASTRON__*` 元数据变量，可显式调用 `ConfigLoader::new().allow_unknown_env(true)`。

### 3.4 敏感键自动脱敏

`is_sensitive_key(key)` 对键名做大小写不敏感子串匹配，命中以下任一标记即视为敏感键：

`KEY`、`SECRET`、`TOKEN`、`PASS`、`CREDENTIAL`、`PRIVATE`、`AUTH`、`CERT`、`PEM`

`ConfigError` 的 `Display` 与 `Debug` 实现均不输出原始 TOML/JSON 源码片段、敏感环境变量明文或完整父目录路径，并将敏感文件名替换为 `<redacted-file>`。`is_sensitive_key`、`redact_for_key` 与 `sanitize_file_name` 已公开导出供宿主启动日志复用。

## 4. `[server].preset` 容量预设对照表

选择 `[server].preset` 后，`ConfigLoader` 先用对应规格填充 `[server]` 与 `[timeouts]` 的基线字段，随后仍可在配置文件或环境变量中覆盖任意单项（包括将 `max_body_bytes` 调整至最大 `128MiB`）：

| 配置项 | `2c2g`（轻量单机） | `4c8g`（常规生产单机） | `8c16g`（高配校准规格） | `custom`（默认，同 `KastronConfig::default`） |
| --- | --- | --- | --- | --- |
| `server.worker_threads` | `2` | `4` | `8` | `4` |
| `server.max_connections` | `256` | `1024` | `4096` | `4096` |
| `server.max_concurrency` | `64` | `256` | `512` | `1024` |
| `server.max_wait_queue` | `128` | `512` | `1024` | `1024` |
| `server.max_body_bytes` | `256KiB` | `2MiB` | `2MiB` | `1MiB` |
| `server.drain_grace_period` | `5s` | `10s` | `15s` | `10s` |
| `server.peak_rss_target_bytes` | `128MiB` | `512MiB` | `2GiB` | `512MiB` |
| `timeouts.header_read` | `10s` | `10s` | `10s` | `10s` |
| `timeouts.body_read` | `15s` | `30s` | `60s` | `15s` |
| `timeouts.handler_header` | `15s` | `30s` | `60s` | `30s` |
| `timeouts.stream_idle` | `30s` | `60s` | `120s` | `60s` |

## 5. 全模块配置节逐字段参考（全部 11 节）

### 5.1 `[server]`

| 键名 | 类型 | 默认值（`custom`） | 合法范围 / 约束 | 说明 |
| --- | --- | --- | --- | --- |
| `bind_addr` | `String` | `"127.0.0.1:8080"` | 合法 `SocketAddr` | TCP 监听地址与端口 |
| `preset` | `ServerPreset` | `"custom"` | `"custom"` \| `"2c2g"` \| `"4c8g"` \| `"8c16g"`（自动去空白并转小写） | 快捷容量预设底板 |
| `worker_threads` | `usize` | `4` | `>= 1` | Tokio 工作线程数 |
| `max_connections` | `usize` | `4096` | `1..=Semaphore::MAX_PERMITS` | 最大并发 TCP 连接数 |
| `max_concurrency` | `usize` | `1024` | `1..=max_connections` | 最大在途并发请求数 |
| `max_wait_queue` | `usize` | `1024` | `0..=Semaphore::MAX_PERMITS`（`0` 表示满载立即拒绝），且与 `max_concurrency` 相加不溢出 | 并发饱和时的有界排队槽位上限 |
| `max_body_bytes` | `HumanBytes` | `"1MiB"` | `1B..=128MiB`（`HARD_MAX_BODY_BYTES`） | 单请求体最大字节数 |
| `drain_grace_period` | `HumanDuration` | `"10s"` | `> 0` 且 `<= 365d`（`MAX_TIMEOUT_DURATION`，且 `Instant` 加法不溢出） | 优雅停机或热切换在途排空宽限期 |
| `peak_rss_target_bytes` | `HumanBytes` | `"512MiB"` | `>= 16MiB` | 单进程峰值 RSS 预算参考目标 |

### 5.2 `[timeouts]`

| 键名 | 类型 | 默认值（`custom`） | 合法范围 / 约束 | 说明 |
| --- | --- | --- | --- | --- |
| `header_read` | `HumanDuration` | `"10s"` | `> 0` 且 `<= 365d` | 读取完整 HTTP 请求头超时 |
| `body_read` | `HumanDuration` | `"15s"` | `> 0` 且 `<= 365d` | 请求体帧读取空闲超时（每收到非空数据帧重置计时，非完整请求体总时限） |
| `handler_header` | `HumanDuration` | `"30s"` | `> 0` 且 `<= 365d` | 路由处理器返回响应头（TTFB）超时 |
| `stream_idle` | `HumanDuration` | `"60s"` | `> 0` 且 `<= 365d` | 流式响应无数据帧空闲超时 |

### 5.3 `[auth]`

| 键名 | 类型 | 默认值 | 合法范围 / 约束 | 说明 |
| --- | --- | --- | --- | --- |
| `enabled` | `bool` | `true` | `true` / `false`（`false` 时转换方法返回 `Ok(None)`） | 是否启用鉴权配置转换 |
| `api_key_header` | `String` | `"x-api-key"` | 非空、合法 HTTP `HeaderName`、禁止 `"authorization"`、不可与 `totp_header` 同名 | API Key 自定义请求头名称（`HxApiKeyTotpVerifier` 实际按此字段提取） |
| `allow_bearer_fallback` | `bool` | `true` | `true` / `false` | 未携带 `api_key_header` 时是否允许回退读取 `Authorization: Bearer`（`false` 时拒绝 Bearer） |
| `totp_header` | `String` | `"x-totp-token"` | 非空、合法 HTTP `HeaderName`、禁止 `"authorization"`、不可与 `api_key_header` 同名 | 双因子 TOTP 自定义请求头名称（`HxApiKeyTotpVerifier` 实际按此字段提取） |
| `require_totp` | `bool` | `false` | `true` / `false` | 是否强制双因子 TOTP 校验（`AuthConfig` 默认 `false`，代码侧 `HxAuthPolicy::default()` 默认 `true`；`to_hx_auth_policy()` 原样透传全部 5 个字段） |
| `totp_window_steps` | `u64` | `1` | `0..=2`；启用 `require_totp` 与 `storage.sqlite_wal` 时须与存储侧一致 | TOTP 允许的前后时间步容忍窗口（每步 30s） |

### 5.4 `[logging]`

| 键名 | 类型 | 默认值 | 合法范围 / 约束 | 说明 |
| --- | --- | --- | --- | --- |
| `enabled` | `bool` | `true` | `true` / `false` | 是否启用内置非阻塞日志配置 |
| `format` | `LogFormatChoice` | `"pretty"` | `"json"` \| `"pretty"` \| `"compact"` | 日志格式（`json` 映射 `LogFormat::Json`，`pretty`/`compact` 映射 `LogFormat::Compact`） |
| `ansi` | `Option<bool>` | `None` | `true` / `false` / 省略 | 是否输出 ANSI 颜色；省略时 `json` 默认 `false`，其余默认 `true` |
| `level` | `LogLevelChoice` | `"info"` | `"off"` \| `"error"` \| `"warn"` \| `"info"` \| `"debug"` \| `"trace"` | 初始全局日志过滤级别 |
| `queue_capacity` | `usize` | `1024` | `1..=1_048_576` | 非阻塞异步写通道有界队列容量 |

### 5.5 `[openapi]`

| 键名 | 类型 | 默认值 | 合法范围 / 约束 | 说明 |
| --- | --- | --- | --- | --- |
| `enabled` | `bool` | `false` | `true` / `false` | 是否启用 OpenAPI 3.1 规范与文档路由 |
| `title` | `String` | `"Kastron API"` | 启用时非空白 | OpenAPI 文档标题 |
| `version` | `String` | `"0.1.0"` | 启用时非空白 | OpenAPI 文档版本号 |
| `summary` | `Option<String>` | `None` | 可选字符串 | OpenAPI 文档简短摘要（`openapi.info.summary`） |
| `description` | `Option<String>` | `None` | 可选字符串 | OpenAPI 文档详细描述（`openapi.info.description`） |
| `servers` | `Vec<OpenApiServerConfig>` | `[]` | 每项 `url` 须为非空可打印 ASCII 无空白字符串，`description` 可选 | OpenAPI 3.1 服务器地址列表（`[[openapi.servers]]`） |
| `docs_ui_mode` | `OpenApiDocsUiMode` | `"inline_minimal"` | `"disabled"` \| `"inline_minimal"` \| `"scalar_cdn"`（别名 `"scalar"`） \| `"swagger_cdn"`（别名 `"swagger"`） | 文档 UI 渲染模式（对应 `kastron::DocsUiMode`） |
| `spec_path` | `String` | `"/openapi.json"` | 以 `/` 开头、仅可打印 ASCII；禁止 `//`、`\`、`?`、`#`、`{`、`}`、`.`/`..`、编码穿越（`%2e`/`%2f`/`%5c`/`%00`）、`:param`、`*wildcard` | OpenAPI JSON 路由路径 |
| `docs_path` | `String` | `"/docs"` | 同 `spec_path`；非 `disabled` 时不可等于 `spec_path` | 交互文档页面路由路径 |
| `spec_route_id` | `String` | `"kastron.openapi.json"` | 启用时非空白 | OpenAPI JSON 路由内部 `RouteId` |
| `docs_route_id` | `String` | `"kastron.openapi.docs"` | 非 `disabled` 时非空白且不得等于 `spec_route_id` | 交互文档路由内部 `RouteId` |
| `include_self_routes` | `bool` | `false` | `true` / `false` | 是否在规范中包含 `spec_path` / `docs_path` 自身 |
| `scalar_script_url` | `Option<String>` | `None` | `scalar_cdn` 模式必填；不可变固定版本 HTTPS URL | Scalar 独立脚本 CDN URL |
| `scalar_integrity` | `Option<String>` | `None` | `scalar_cdn` 模式必填；合法 SRI（如 `sha384-...`） | Scalar 脚本 SRI 完整性校验值 |
| `swagger_css_url` | `Option<String>` | `None` | `swagger_cdn` 模式必填；固定版本 HTTPS URL | Swagger UI CSS CDN URL |
| `swagger_css_integrity` | `Option<String>` | `None` | `swagger_cdn` 模式必填；合法 SRI | Swagger UI CSS SRI 校验值 |
| `swagger_bundle_js_url` | `Option<String>` | `None` | `swagger_cdn` 模式必填；固定版本 HTTPS URL | Swagger UI Bundle JS CDN URL |
| `swagger_bundle_js_integrity` | `Option<String>` | `None` | `swagger_cdn` 模式必填；合法 SRI | Swagger UI Bundle JS SRI 校验值 |

### 5.6 `[reload]`

| 键名 | 类型 | 默认值 | 合法范围 / 约束 | 说明 |
| --- | --- | --- | --- | --- |
| `enabled` | `bool` | `false` | `true` / `false` | 是否启用热发布排空配置 |
| `snapshot_drain_timeout` | `HumanDuration` | `"10s"` | `> 0` 且 `<= 365d` | 旧快照在途请求排空最大等待时间 |
| `module_shutdown_timeout` | `HumanDuration` | `"5s"` | `> 0` 且 `<= 365d` | 旧代模块优雅停机钩子超时 |
| `force_cancel_grace` | `HumanDuration` | `"200ms"` | `> 0` 且 `<= 365d` | 排空超时后的强制取消宽限期 |

### 5.7 `[storage.sqlite_wal]`

| 键名 | 类型 | 默认值 | 合法范围 / 约束 | 说明 |
| --- | --- | --- | --- | --- |
| `enabled` | `bool` | `false` | `true` / `false` | 是否启用单机 SQLite WAL 存储 |
| `db_path` | `PathBuf` | `"data/kastron.db"` | 非空，禁止 `":memory:"` | SQLite 文件路径 |
| `read_pool_size` | `usize` | `4` | `1..=64` | 独立只读连接池大小（`PRAGMA query_only=ON`） |
| `busy_timeout` | `HumanDuration` | `"250ms"` | 整毫秒，`1ms..=30s` | SQLite 内核锁等待超时 |
| `write_wait_budget` | `HumanDuration` | `"150ms"` | 整毫秒，`1ms..=30s` | 单笔写任务从排队到提交的总等待预算 |
| `max_write_queue` | `usize` | `128` | `1..=4096` | 单写者串行队列最大深度 |
| `wal_autocheckpoint_pages` | `u32` | `1000` | `>= 1` | 自动 Checkpoint 页数阈值 |
| `max_wal_bytes_soft` | `HumanBytes` | `"16MiB"` | `>= 64KiB` | 触发在线 `PASSIVE` / `TRUNCATE` 回收的 WAL 软体积阈值 |
| `metrics_flush_interval` | `HumanDuration` | `"500ms"` | 整毫秒，`>= 1ms` | 内存聚合指标定时幂等批刷周期 |
| `totp_window_steps` | `u64` | `1` | `0..=2` | 存储侧 TOTP 原子防重放允许步长 |
| `usage_touch_debounce` | `HumanDuration` | `"30s"` | 整秒，`>= 1s` | API Key `last_used_at` 回写防抖间隔 |
| `login_failure_window` | `HumanDuration` | `"15m"` | 整秒，`>= 1s` | 登录/鉴权失败频次滑动窗口 |
| `login_failure_ban_threshold` | `u32` | `5` | `>= 1` | 窗口内触发对端 IP 封禁的失败次数阈值 |
| `login_failure_ban_duration` | `HumanDuration` | `"15m"` | 整秒，`>= 1s` | 对端 IP 临时封禁持续时长 |

### 5.8 `[wasm]`

#### 顶层 `[wasm]`

| 键名 | 类型 | 默认值 | 合法范围 / 约束 | 说明 |
| --- | --- | --- | --- | --- |
| `enabled` | `bool` | `false` | `true` / `false` | 是否启用进程内无状态 WASM 沙箱 |
| `allocation_strategy` | `WasmAllocationStrategyKind` | `"on_demand"` | `"on_demand"` \| `"pooling"` | Wasmtime 实例与线性内存分配策略 |
| `allow_response_set_cookie` | `bool` | `false` | `true` / `false` | 是否允许插件响应携带 `Set-Cookie` 头 |

#### `[wasm.pooling]`（`allocation_strategy = "pooling"` 时生效）

| 键名 | 类型 | 默认值 | 合法范围 / 约束 | 说明 |
| --- | --- | --- | --- | --- |
| `total_component_instances` | `u32` | `32` | `1..=1024`，pooling 时 `>= limits.max_concurrent_invocations` | Component 实例池容量 |
| `total_core_instances` | `u32` | `64` | `1..=4096` | Core 实例池容量 |
| `total_memories` | `u32` | `64` | `1..=4096`，pooling 时 `>= limits.max_concurrent_invocations` | 线性内存槽位总数 |
| `total_tables` | `u32` | `64` | `1..=4096`，pooling 时 `>= limits.max_concurrent_invocations` | 函数表槽位总数 |
| `total_stacks` | `u32` | `32` | `1..=1024`，pooling 时 `>= limits.max_concurrent_invocations` | 异步执行栈槽位总数 |
| `max_memory_size` | `HumanBytes` | `"16MiB"` | `64KiB..=256MiB`，pooling 时 `>= limits.max_memory_bytes` | 单线性内存槽位最大字节数 |
| `table_elements` | `usize` | `1024` | `1..=65536`，pooling 时 `>= limits.max_table_elements` | 单函数表槽位最大元素数 |
| `max_memories_per_component` | `u32` | `4` | `1..=16` | 单 Component 最大线性内存数 |
| `max_tables_per_component` | `u32` | `8` | `1..=64` | 单 Component 最大函数表数 |
| `max_core_instances_per_component` | `u32` | `8` | `1..=64` | 单 Component 最大 Core 实例数 |

#### `[wasm.limits]`

| 键名 | 类型 | 默认值 | 合法范围 / 约束 | 说明 |
| --- | --- | --- | --- | --- |
| `max_component_bytes` | `HumanBytes` | `"4MiB"` | `1KiB..=16MiB` | 单个 Component 二进制字节上限 |
| `max_concurrent_compiles` | `usize` | `2` | `1..=16` | 最大并发编译任务数 |
| `max_compile_wait_queue` | `usize` | `16` | `0..=256` | 编译等待队列最大长度 |
| `max_compile_queued_bytes` | `HumanBytes` | `"32MiB"` | `0B..=512MiB` | 等待编译队列总字节上限 |
| `compile_timeout` | `HumanDuration` | `"10s"` | `10ms..=60s` | 单次编译超时 |
| `max_cached_components` | `usize` | `64` | `1..=1024` | LRU 已编译组件缓存数量上限 |
| `max_cached_component_bytes` | `HumanBytes` | `"64MiB"` | `1KiB..=1GiB` | 已编译组件缓存总字节上限 |
| `max_concurrent_invocations` | `usize` | `32` | `1..=1024` | 最大并发调用数 |
| `max_wait_queue` | `usize` | `64` | `0..=4096` | 执行等待队列最大长度 |
| `max_memory_bytes` | `HumanBytes` | `"16MiB"` | `64KiB..=256MiB` | 单次调用 Guest 线性内存上限 |
| `max_table_elements` | `usize` | `1024` | `1..=65536` | 单次调用函数表元素上限 |
| `max_instances` | `usize` | `8` | `1..=64` | 单次调用最大实例数 |
| `max_tables` | `usize` | `8` | `1..=64` | 单次调用最大函数表数 |
| `max_memories` | `usize` | `4` | `1..=16` | 单次调用最大线性内存数 |
| `max_host_alloc_bytes` | `HumanBytes` | `"4MiB"` | `1KiB..=64MiB` | 单次调用宿主侧分配字节上限 |
| `max_host_handles` | `usize` | `16` | `1..=256` | 单次调用宿主句柄数上限 |
| `max_host_io_calls` | `usize` | `8` | `0..=128` | 单次调用宿主 I/O 次数上限 |
| `max_log_entries` | `usize` | `32` | `0..=512` | 单次调用日志条数上限 |
| `max_log_bytes` | `HumanBytes` | `"8KiB"` | `0B..=256KiB` | 单次调用日志总字节上限 |
| `max_request_body_bytes` | `HumanBytes` | `"1MiB"` | `0B..=16MiB` | 插件请求体最大字节数 |
| `max_response_body_bytes` | `HumanBytes` | `"1MiB"` | `0B..=16MiB` | 插件响应体最大字节数 |
| `max_headers` | `usize` | `64` | `0..=256` | 请求/响应最大头数量 |
| `max_header_bytes` | `HumanBytes` | `"16KiB"` | `0B..=128KiB` | 请求/响应头总字节上限 |
| `epoch_tick_interval` | `HumanDuration` | `"10ms"` | `1ms..=1s` | Epoch 中断滴答间隔 |
| `default_invocation_timeout` | `HumanDuration` | `"5s"` | `5ms..=60s` | 单次调用默认超时 |
| `host_io_call_timeout` | `HumanDuration` | `"1s"` | `5ms..=30s` | 单次宿主 I/O 超时 |

#### `[wasm.default_capabilities]`

| 键名 | 类型 | 默认值 | 合法范围 / 约束 | 说明 |
| --- | --- | --- | --- | --- |
| `allow_log` | `bool` | `false` | `true` / `false` | 是否允许写入宿主日志 |
| `allow_clock` | `bool` | `false` | `true` / `false` | 是否允许读取 Unix 毫秒时钟 |
| `allowed_kv_prefixes` | `Vec<String>` | `[]` | 规范非空 KV 前缀 | 允许读取的 KV 键前缀白名单 |
| `allow_host_http` | `bool` | `false` | `true` / `false` | 是否允许发起宿主出站 HTTP 调用 |
| `allowed_http_hosts` | `Vec<String>` | `[]` | 精确小写 `host` 或 `host:port`（`1..=65535`），校验期拒绝 `:0` / `:65536` / `*` / `/` / `@` / 空白，且报错不回显原始条目 | 出站 HTTP 目标主机白名单 |
| `allow_private_ips` | `bool` | `false` | `true` / `false` | 是否允许访问私有/回环/链路本地/CGNAT/ULA 地址 |
| `allow_redirects` | `bool` | `false` | `true` / `false` | 是否允许自动跟随 HTTP 重定向 |

### 5.9 `[ipc]`

#### 顶层 `[ipc]` 与 `[[ipc.plugins]]`

| 键名 | 类型 | 默认值 | 合法范围 / 约束 | 说明 |
| --- | --- | --- | --- | --- |
| `enabled` | `bool` | `false` | `true` / `false` | 是否启用进程外受管 IPC 插件侧车 |
| `plugins` | `Vec<IpcPluginSectionConfig>` | `[]` | `plugin_id` 不可重复 | 受管侧车插件配置列表 |
| `plugins[].plugin_id` | `String` | 必填 | `1..=64` ASCII 字母/数字/`.`/`_`/`-`，不可为 `.`/`..` | 插件唯一标识 |
| `plugins[].executable_path` | `PathBuf` | 必填 | 绝对路径，无 `..`；`restricted_current_user` 模式下禁止位于 `working_dir` 内 | 插件可执行文件绝对路径 |
| `plugins[].expected_sha256` | `Option<String>` | `None` | 64 字符小写十六进制 | 可选二进制 SHA-256 白名单摘要 |
| `plugins[].working_dir` | `PathBuf` | 必填 | 绝对路径，无 `..` | 插件隔离工作目录 |
| `plugins[].args` | `Vec<String>` | `[]` | 不可包含 NUL 字节 | 启动命令行参数 |
| `plugins[].privilege_mode` | `IpcPrivilegeModeKind` | `"restricted_current_user"` | `"restricted_current_user"` \| `"external_low_privilege_sid"` | 权限隔离模式 |
| `plugins[].allowed_peer_sid` | `Option<String>` | `None` | 仅 `external_low_privilege_sid` 模式必填；须为合法 `S-1-...` 且禁止 Everyone/内置组等宽泛 SID | 允许接入管道的外部低权账号 SID |

#### `[[ipc.plugins]].protocol_budgets`

| 键名 | 类型 | 默认值 | 合法范围 / 约束 | 说明 |
| --- | --- | --- | --- | --- |
| `max_frame_bytes` | `HumanBytes` | `"1088KiB"` | `1KiB..=16MiB` | 最大 IPC 线协议帧大小（1 MiB + 64 KiB） |
| `max_headers` | `usize` | `64` | `1..=256` | 最大请求头数 |
| `max_header_bytes` | `HumanBytes` | `"16KiB"` | `256B..=128KiB` 且 `<= max_frame_bytes` | 请求头总字节上限 |
| `max_body_bytes` | `HumanBytes` | `"1MiB"` | `0B..=16MiB` 且 `<= max_frame_bytes` | 请求/响应体最大字节数 |
| `max_inflight` | `usize` | `32` | `1..=1024` | 最大并发在途请求数 |
| `max_queue` | `usize` | `64` | `0..=4096` | 最大排队请求数 |
| `handshake_timeout` | `HumanDuration` | `"5s"` | `1ms..=365d` | 命名管道握手超时 |
| `default_request_timeout` | `HumanDuration` | `"10s"` | `1ms..=365d` | 单请求默认超时 |
| `allowed_request_headers` | `Vec<String>` | `["accept", "content-type", "x-request-id"]` | 合法头名，禁止 `authorization`/`x-api-key`/`cookie`/`x-kastron-*` 与逐跳头 | 允许透传给侧车的请求头白名单 |

#### `[[ipc.plugins]].resource_policy`

| 键名 | 类型 | 默认值 | 合法范围 / 约束 | 说明 |
| --- | --- | --- | --- | --- |
| `allowed_env` | `BTreeMap<String, String>` | `{}` | 键非空且无 `=`/NUL，值无 NUL | 白名单注入子进程的环境变量 |
| `memory_limit_bytes` | `Option<HumanBytes>` | `Some("256MiB")` | 正值须 `>= 1MiB`；`"0B"`、`0`、`"unlimited"`、`"none"` 或 `null` 表示 `None`（无限制，TOML 序列化固定写出 `"0B"` 无损往返） | Windows Job Object 内存硬上限 |
| `active_process_limit` | `u32` | `4` | `>= 1` | Job Object 允许的最大活跃进程数 |
| `inherit_stdio` | `bool` | `false` | `true` / `false` | 是否继承宿主标准输入输出 |

#### `[[ipc.plugins]].supervisor`

| 键名 | 类型 | 默认值 | 合法范围 / 约束 | 说明 |
| --- | --- | --- | --- | --- |
| `heartbeat_interval` | `HumanDuration` | `"5s"` | `1ms..=365d` | 监督器心跳发送间隔 |
| `heartbeat_timeout` | `HumanDuration` | `"15s"` | `1ms..=365d`，毫秒级严格 `> heartbeat_interval` | 心跳超时判定阈值 |
| `restart_backoff_initial` | `HumanDuration` | `"200ms"` | `1ms..=365d` | 崩溃重启初始退避时长 |
| `restart_backoff_max` | `HumanDuration` | `"10s"` | `1ms..=365d`，毫秒级 `>= restart_backoff_initial` | 崩溃重启最大退避时长 |
| `restart_backoff_multiplier` | `u32` | `2` | `>= 1` | 退避倍率 |
| `circuit_window` | `HumanDuration` | `"30s"` | `1ms..=365d` | 熔断器故障滑动窗口 |
| `circuit_failure_threshold` | `u32` | `5` | `>= 1` | 窗口内触发熔断的失败次数阈值 |
| `circuit_cooldown` | `HumanDuration` | `"15s"` | `1ms..=365d` | 熔断打开后冷却时间 |
| `shutdown_grace` | `HumanDuration` | `"5s"` | `1ms..=365d` | 优雅停机宽限期 |
| `session_token_ttl` | `HumanDuration` | `"30s"` | `1ms..=365d` | 会话握手令牌有效期 |

### 5.10 `[cluster]`

#### 顶层 `[cluster]`

| 键名 | 类型 | 默认值 | 合法范围 / 约束 | 说明 |
| --- | --- | --- | --- | --- |
| `enabled` | `bool` | `false` | `true` / `false` | 是否启用集群模式 |
| `role` | `ClusterRoleChoice` | `"worker"` | `"master"` \| `"worker"` | 节点角色 |
| `trust_domain` | `String` | `"kastron"` | 锁定为 `"kastron"`（`REQUIRED_CLUSTER_TRUST_DOMAIN`），匹配 `spiffe://kastron/` | mTLS SPIFFE 信任域 |
| `env` | `String` | `"dev"` | 合法集群标识符 | 环境标识 |
| `node_group` | `String` | `"default"` | 合法集群标识符 | 节点分组标识 |
| `node_id` | `String` | `"node-01"` | 合法集群标识符 | 节点唯一标识 |
| `control_bind_addr` | `Option<String>` | `None` | Master 必填合法 `SocketAddr`；Worker 禁止设置 | Master 控制通道监听地址 |
| `data_bind_addr` | `Option<String>` | `None` | Master 必填合法 `SocketAddr` 且须与 `control_bind_addr` 物理独立端口（除非端口为 0）；Worker 禁止设置 | Master 数据通道监听地址 |
| `master_control_addr` | `Option<String>` | `None` | Worker 必填合法 `SocketAddr` | Worker 拨号 Master 控制通道地址 |
| `master_data_addr` | `Option<String>` | `None` | Worker 必填合法 `SocketAddr` | Worker 拨号 Master 数据通道地址 |
| `cert_pem_path` | `Option<PathBuf>` | `None` | 启用时必填，非空无 `..` | 节点 mTLS 证书 PEM 路径 |
| `key_pem_path` | `Option<PathBuf>` | `None` | 启用时必填，非空无 `..` | 节点 mTLS 私钥 PEM 路径 |
| `ca_pem_path` | `Option<PathBuf>` | `None` | 启用时必填，非空无 `..` | 集群 CA 根证书 PEM 路径 |
| `revocation_list_path` | `Option<PathBuf>` | `None` | 设置时非空无 `..` | 可选节点证书吊销列表路径 |

#### `[cluster.transport]`

| 键名 | 类型 | 默认值 | 合法范围 / 约束 | 说明 |
| --- | --- | --- | --- | --- |
| `tcp_nodelay` | `bool` | `true` | `true` / `false` | 是否开启 `TCP_NODELAY` |
| `handshake_timeout` | `HumanDuration` | `"5s"` | `1ms..=365d` | TLS 与控制面握手超时 |
| `heartbeat_interval` | `HumanDuration` | `"5s"` | `1ms..=365d` | 心跳发送间隔 |
| `heartbeat_timeout` | `HumanDuration` | `"3s"` | `1ms..=365d` | 单次心跳等待确认超时 |
| `heartbeat_miss_limit` | `u32` | `3` | `>= 1` | 连续丢心跳断链阈值 |
| `lease_ttl` | `HumanDuration` | `"15s"` | `1ms..=365d`，毫秒级严格 `> heartbeat_interval` | Master 节点租约 TTL |
| `reconnect_initial_backoff` | `HumanDuration` | `"500ms"` | `1ms..=365d` | Worker 重连初始退避 |
| `reconnect_max_backoff` | `HumanDuration` | `"30s"` | `1ms..=365d`，毫秒级 `>= reconnect_initial_backoff` | Worker 重连最大退避 |
| `request_timeout` | `HumanDuration` | `"10s"` | `1ms..=365d` | 跨隧道请求默认超时 |
| `stream_open_timeout` | `HumanDuration` | `"2s"` | `1ms..=365d` | 打开 Yamux 子流超时 |
| `close_grace` | `HumanDuration` | `"3s"` | `1ms..=365d` | 通道关闭优雅收尾期 |

#### `[cluster.transport.control_yamux]` 与 `[cluster.transport.data_yamux]`

| 键名 | 类型 | `control_yamux` 默认值 | `data_yamux` 默认值 | 合法范围 / 约束 | 说明 |
| --- | --- | --- | --- | --- | --- |
| `max_num_streams` | `usize` | `16` | `64` | `1..=512` | 最大并发子流数 |
| `max_connection_receive_window` | `HumanBytes` | `"4MiB"` | `"16MiB"` | `max_num_streams * 256KiB ..= 128MiB` | 单连接总接收窗口上限 |
| `split_send_size` | `HumanBytes` | `"16KiB"` | `"16KiB"` | `1KiB..=256KiB` | 写入帧分片粒度 |
| `open_queue_capacity` | `usize` | `64` | `64` | `1..=1024` | 主动开流有界队列容量 |
| `inbound_queue_capacity` | `usize` | `64` | `64` | `1..=1024` | 入站子流有界队列容量 |

#### `[cluster.protocol_limits]`

| 键名 | 类型 | 默认值 | 合法范围 / 约束 | 说明 |
| --- | --- | --- | --- | --- |
| `max_frame_bytes` | `HumanBytes` | `"1088KiB"` | `1KiB..=16MiB` | 单帧最大字节数（1 MiB + 64 KiB） |
| `max_headers` | `usize` | `64` | `1..=256` | 最大 HTTP 头数 |
| `max_header_bytes` | `HumanBytes` | `"16KiB"` | `256B..=128KiB` 且 `<= max_frame_bytes` | HTTP 头总字节上限 |
| `max_body_bytes` | `HumanBytes` | `"1MiB"` | `0B..=16MiB` 且 `<= max_frame_bytes` | 请求/响应体最大字节数 |

### 5.11 `[deploy]`

#### 顶层 `[deploy]`

| 键名 | 类型 | 默认值 | 合法范围 / 约束 | 说明 |
| --- | --- | --- | --- | --- |
| `enabled` | `bool` | `false` | `true` / `false` | 是否启用签名远程 WASM 发布代理 |
| `state_dir` | `PathBuf` | `"data/deploy"` | 启用时非空无 `..` | 暂存区与崩溃恢复日志本地目录 |
| `admin_path` | `Option<String>` | `Some("/__kastron_deploy/apply")` | 安全路径且不可为 `"/"`；`""`、JSON `null` 或空环境变量显式表示 `None`（TOML 序列化固定写出 `""` 无损往返） | 受控部署管理端点路径 |
| `max_deploy_body_bytes` | `HumanBytes` | `"16MiB"` | `>= 1KiB` | 部署管理端点允许接收的最大 JSON 载荷字节数 |
| `routes` | `Vec<DeployRouteMapping>` | `[]` | 每项含安全路径 `prefix` 与合法标识符 `env`、`node_group`、`module_id` | 业务路径前缀到 `DeploymentScope` 的映射表（`[[deploy.routes]]`） |
| `probe_timeout` | `HumanDuration` | `"5s"` | `1ms..=30s` | 激活前探活最大超时 |
| `max_active_scopes` | `usize` | `64` | `1..=512` | 最大在线并发部署作用域数 |
| `max_scope_locks` | `usize` | `128` | `1..=2048` | 最大作用域串行锁数 |
| `max_committed_history` | `usize` | `64` | `>= 1` | 每作用域保留近期提交回执条数 |

#### `[deploy.trust_root]`

| 键名 | 类型 | 默认值 | 合法范围 / 约束 | 说明 |
| --- | --- | --- | --- | --- |
| `artifact_publisher_threshold` | `usize` | `1` | `1..=min(len(pubkeys), 32)` | 制品清单多签门槛 |
| `artifact_publisher_pubkeys_hex` | `Vec<String>` | `[]` | 启用时非空；64 位小写 hex 规范非弱 Ed25519 公钥 | 制品发布者公钥列表 |
| `deployment_authorizer_threshold` | `usize` | `1` | `1..=min(len(pubkeys), 32)` | 部署授权多签门槛 |
| `deployment_authorizer_pubkeys_hex` | `Vec<String>` | `[]` | 启用时非空；须与发布者公钥集合完全不相交 | 部署授权者公钥列表 |
| `revoked_key_ids` | `Vec<String>` | `[]` | 合法 `KeyId`（SHA-256 hex）；吊销后两角色仍须满足门槛法定人数 | 已吊销密钥 ID 列表 |
| `max_clock_skew` | `HumanDuration` | `"60s"` | 整秒，`>= 0s` | 最大允许时钟超前偏移 |
| `max_artifact_ttl` | `HumanDuration` | `"90d"` | 整秒，`>= 1s` | 制品清单最长有效期跨度 |
| `max_auth_ttl` | `HumanDuration` | `"24h"` | 整秒，`>= 1s` | 部署授权最长有效期跨度 |

#### `[deploy.capability_ceiling]`

| 键名 | 类型 | 默认值 | 合法范围 / 约束 | 说明 |
| --- | --- | --- | --- | --- |
| `allowed_env` | `String` | `"dev"` | 合法集群标识符；Worker 集群模式下须等于 `cluster.env` | 允许部署的环境上限 |
| `allowed_node_group` | `String` | `"default"` | 合法集群标识符；Worker 集群模式下须等于 `cluster.node_group` | 允许部署的节点分组上限 |
| `allow_log` | `bool` | `false` | `true` / `false` | 是否允许远端模块申请日志权限 |
| `allow_clock` | `bool` | `false` | `true` / `false` | 是否允许远端模块申请时钟权限 |
| `allowed_kv_prefixes` | `Vec<String>` | `[]` | 规范 KV 前缀白名单 | 允许申请的 KV 前缀上界 |
| `allowed_http_hosts` | `Vec<String>` | `[]` | 规范 HTTP 主机白名单 | 允许申请的出站 HTTP 主机上界 |
| `allow_private_ips` | `bool` | `false` | `true` / `false` | 是否允许访问私有/回环 IP |
| `allow_redirects` | `bool` | `false` | 仅允许 `false`（设为 `true` 强制拒绝） | 禁止重定向绕过主机白名单 |
| `max_memory_bytes` | `HumanBytes` | `"16MiB"` | `64KiB..=256MiB` | 远端模块线性内存上限 |
| `max_invocation_timeout` | `HumanDuration` | `"5s"` | 整毫秒，`5ms..=60s` | 远端模块调用超时上限 |
| `max_host_io_calls` | `u32` | `8` | `0..=128` | 单次调用宿主 I/O 次数上限 |
| `max_host_alloc_bytes` | `HumanBytes` | `"4MiB"` | `1KiB..=64MiB` | 单次调用宿主分配字节上限 |
| `max_log_entries` | `u32` | `32` | `0..=512` | 单次调用日志条数上限 |
| `max_log_bytes` | `HumanBytes` | `"8KiB"` | `0B..=256KiB` | 单次调用日志总字节上限 |
| `max_artifact_bytes` | `HumanBytes` | `"4MiB"` | `1KiB..=16MiB` | 单个 WASM 制品最大字节上限 |
| `max_staging_bytes` | `HumanBytes` | `"16MiB"` | `max_artifact_bytes..=256MiB` | 本地暂存区总字节上限 |
| `max_retained_artifacts` | `usize` | `8` | `1..=256` | 暂存区最大保留历史制品份数 |

## 6. 跨段安全不变量

`KastronFileConfig::validate()` 除校验单节边界外，还强制执行以下 6 项跨段不变量：

1. 当 `auth.enabled && auth.require_totp && storage.sqlite_wal.enabled` 时，`auth.totp_window_steps` 必须等于 `storage.sqlite_wal.totp_window_steps`。
2. 当 `cluster.enabled` 时，`cluster.trust_domain` 必须等于 `"kastron"`（匹配 `kastron-cluster` 的 `spiffe://kastron/`）。
3. 当 `cluster.enabled && cluster.role == "worker"` 时，禁止设置 `control_bind_addr` 或 `data_bind_addr`，保持 Worker 零入站监听。
4. 当 `deploy.enabled && cluster.enabled && cluster.role == "worker"` 时，`deploy.capability_ceiling.allowed_env` 必须等于 `cluster.env`，且 `deploy.capability_ceiling.allowed_node_group` 必须等于 `cluster.node_group`。
5. 当 `deploy.enabled` 时，若 `wasm.enabled = true`，则以生效的 `WasmRuntimeConfig` 装配并校验 `DeployAgentConfig`；否则使用 `WasmRuntimeConfig::default()`。
6. `deploy.trust_root` 拒绝弱公钥与非规范 Ed25519 编码、拒绝发布者与授权者密钥重叠，并校验扣除 `revoked_key_ids` 后两个角色仍满足法定门槛。

## 7. Rust 加载与运行时装配示例

以下示例从 TOML 或 JSON 文件与 `KASTRON__*` 环境变量加载配置，并转换为各子系统的强类型运行时配置对象：

```rust
use std::sync::Arc;

use kastron::{AccessPolicy, KastronApp, try_init_logging};
use kastron_cluster::{
    ClusterProtocolLimits, ClusterTransportConfig, MasterTlsConfig, WorkerTlsConfig,
};
use kastron_config::{ClusterRoleChoice, ConfigLoader, KastronFileConfig};
use kastron_deploy::{DeployAgent, DeployWorkerHandler};
use kastron_pilot_hx::{HxApiKeyTotpVerifier, PilotConfig, RuntimeProfile, SqliteWalStorage};
use kastron_plugin_wasm::{HostIoProvider, WasmRuntime};

pub async fn bootstrap_from_config(
    config_path: &str,
    host_io: Arc<dyn HostIoProvider>,
    master_tls: Option<MasterTlsConfig>,
    worker_tls: Option<WorkerTlsConfig>,
) -> Result<(), Box<dyn std::error::Error>> {
    // 1. 加载配置文件并叠加当前进程 KASTRON__* 环境变量（内部使用 vars_os()，不受无关非 UTF-8 变量影响）
    let file_cfg: KastronFileConfig = ConfigLoader::new()
        .load_file_with_process_env(config_path)?;

    // 2. 初始化结构化非阻塞日志（[logging]）
    let _log_handle = if let Some(logging_cfg) = file_cfg.to_logging_config()? {
        Some(try_init_logging(logging_cfg)?)
    } else {
        None
    };

    // 3. 构建核心 KastronConfig 与通用 RuntimeProfile（[server] + [timeouts]）
    let bind_addr = file_cfg.server.parsed_bind_addr()?;
    let kastron_cfg = file_cfg.to_kastron_config()?;
    let runtime_profile: RuntimeProfile = file_cfg.to_runtime_profile()?;
    let _ = (bind_addr, runtime_profile.worker_threads);

    let mut app_builder = KastronApp::builder()
        .max_body_bytes(kastron_cfg.max_body_bytes)
        .header_read_timeout(kastron_cfg.header_read_timeout)
        .body_read_timeout(kastron_cfg.body_read_timeout)
        .handler_header_timeout(kastron_cfg.handler_header_timeout)
        .stream_idle_timeout(kastron_cfg.stream_idle_timeout)
        .max_concurrency(kastron_cfg.max_concurrency)
        .max_connections(kastron_cfg.max_connections)
        .max_wait_queue(kastron_cfg.max_wait_queue);

    // 4. 可选挂载 OpenAPI 3.1 规范与文档页（[openapi]，含 summary/servers/route_ids）
    if let Some(openapi_cfg) = file_cfg.to_openapi_config(AccessPolicy::Public)? {
        app_builder = app_builder.mount_openapi(openapi_cfg);
    }

    // 5. 可选获取热发布排空配置（[reload]）与鉴权策略（[auth]）
    let _reload_cfg = file_cfg.to_reload_config()?;
    let _api_key_source = file_cfg.to_api_key_header_source()?;
    let hx_auth_policy = file_cfg.to_hx_auth_policy()?;

    // 6. 可选初始化 PilotConfig、SQLite WAL 窄存储与 HxApiKeyTotpVerifier（[storage.sqlite_wal]）
    if let Some(pilot_cfg) = file_cfg.to_pilot_config()? {
        let pilot_cfg: PilotConfig = pilot_cfg;
        let storage = Arc::new(SqliteWalStorage::open(pilot_cfg.storage.clone())?);
        if let Some(policy) = hx_auth_policy {
            let _verifier = HxApiKeyTotpVerifier::new(storage, policy);
        }
    }

    let _app = app_builder.build()?;

    // 7. 可选初始化无状态 WASM 运行时与默认能力集合（[wasm]）
    if let Some(wasm_cfg) = file_cfg.to_wasm_runtime_config()? {
        let _wasm_runtime = WasmRuntime::new(wasm_cfg)?;
        let _default_caps = file_cfg.to_wasm_default_capabilities()?;
    }

    // 8. 可选获取受管 IPC 侧车插件配置列表（[ipc]）
    if let Some(ipc_plugins) = file_cfg.to_ipc_plugin_configs()? {
        let _plugin_count = ipc_plugins.len();
    }

    // 9. 可选获取集群双通道传输、线协议预算与 Master/Worker 节点配置（[cluster]）
    if let Some(cluster_transport) = file_cfg.to_cluster_transport_config()? {
        let _transport: ClusterTransportConfig = cluster_transport;
        let _limits: Option<ClusterProtocolLimits> = file_cfg.to_cluster_protocol_limits()?;
        match file_cfg.cluster.role {
            ClusterRoleChoice::Master => {
                if let Some(tls) = master_tls {
                    let _master_cfg = file_cfg.to_master_cluster_config(tls, None)?;
                }
            }
            ClusterRoleChoice::Worker => {
                if let Some(tls) = worker_tls {
                    let _worker_cfg = file_cfg.to_worker_cluster_config(tls, None)?;
                }
            }
        }
    }

    // 10. 可选初始化签名远程部署代理与集群桥接处理器（[deploy]）
    if let Some(trust_root) = file_cfg.to_deploy_trust_root()? {
        let ceiling = file_cfg
            .to_deploy_capability_ceiling()?
            .expect("deploy enabled");
        let agent_cfg = file_cfg
            .to_deploy_agent_config()?
            .expect("deploy enabled");
        let handler_cfg = file_cfg
            .to_deploy_worker_handler_config()?
            .expect("deploy enabled");

        let (agent, _recovery) = DeployAgent::open_and_recover(
            &file_cfg.deploy.state_dir,
            trust_root,
            ceiling,
            host_io,
            agent_cfg,
        )
        .await?;
        let _worker_handler = DeployWorkerHandler::new(Arc::new(agent), handler_cfg)?;
    }

    Ok(())
}
```
