use kastron::{
    KastronSchema, KastronValidate, ValidationErrors, validate_char_len, validate_range,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::storage::{EndpointCatalogItem, EndpointMetrics, SessionRecord, WalHealthSnapshot};

fn default_echo_repeat() -> u8 {
    1
}

/// `GET /api/v1/example/yiyan` 查询参数。
#[derive(Clone, Debug, Default, Deserialize)]
pub struct YiyanQuery {
    pub c: Option<String>,
    pub min_length: Option<usize>,
    pub max_length: Option<usize>,
    pub encode: Option<String>,
}

/// 单条一言语录响应体数据。
#[kastron::schema]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct YiyanData {
    #[schema(example = 1001, description = "Synthetic quote identifier")]
    pub id: u32,
    #[schema(
        example = "守住边界，系统才能长久稳态运行。",
        description = "Quote text content"
    )]
    pub text: String,
    #[schema(example = "a", description = "Quote category code")]
    pub category: String,
    #[schema(example = "Kastron 设计笔记", description = "Quote source label")]
    pub from: String,
    #[schema(example = 16, description = "Quote character length")]
    pub length: usize,
    #[schema(example = "v1", description = "Active snapshot release tag")]
    pub release: String,
}

/// `GET /api/v1/example/yiyan` JSON 模式统一信封。
#[kastron::schema]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct YiyanResponse {
    #[schema(example = true, description = "Request success indicator")]
    pub success: bool,
    pub data: YiyanData,
}

/// `POST /api/v1/example/echo` 受保护回显请求体。
#[kastron::schema]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EchoRequest {
    #[validate(length(min = 1, max = 512))]
    #[schema(
        example = "hello kastron pilot",
        description = "Message to echo back (1..=512 chars)"
    )]
    pub message: String,
    #[serde(default = "default_echo_repeat")]
    #[validate(range(min = 1, max = 20))]
    #[schema(example = 2, description = "Repeat count (1..=20)")]
    pub repeat: u8,
    #[serde(default)]
    #[validate(length(max = 10))]
    #[schema(description = "Optional metadata tags (at most 10 items)")]
    pub tags: Vec<String>,
}

/// 已通过双因子鉴权的调用方脱敏视图（绝不包含密钥或 TOTP 明文）。
#[kastron::schema]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EchoCallerInfo {
    #[schema(example = "pilot-client", description = "Authenticated subject")]
    pub subject: String,
    #[schema(
        example = "hx_api_key_totp",
        description = "Verified authentication scheme"
    )]
    pub scheme: String,
    #[schema(example = "hx_pilot_key", description = "Non-secret key identifier")]
    pub key_id: Option<String>,
    #[schema(description = "Granted permission scopes")]
    pub scopes: Vec<String>,
}

/// `POST /api/v1/example/echo` 数据载荷。
#[kastron::schema]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EchoData {
    #[schema(
        example = "hello kastron pilot hello kastron pilot",
        description = "Repeated echo text"
    )]
    pub echoed: String,
    #[schema(example = 2, description = "Applied repeat count")]
    pub repeat: u8,
    #[schema(description = "Echoed tags")]
    pub tags: Vec<String>,
    #[schema(example = "v1", description = "Active snapshot release tag")]
    pub release: String,
    pub caller: EchoCallerInfo,
}

/// `POST /api/v1/example/echo` 统一响应信封。
#[kastron::schema]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EchoResponse {
    #[schema(example = true, description = "Request success indicator")]
    pub success: bool,
    #[schema(example = "ok", description = "Status message")]
    pub message: String,
    pub data: EchoData,
}

/// 合并只读统计后的端点信息视图。
#[kastron::schema]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndpointInfoView {
    #[schema(example = "/api/v1/example/yiyan", description = "Endpoint HTTP path")]
    pub path: String,
    #[schema(example = "GET", description = "HTTP method")]
    pub method: String,
    #[schema(example = "Synthetic Yiyan", description = "Endpoint display name")]
    pub name: String,
    #[schema(example = "example", description = "Endpoint category")]
    pub category: String,
    #[schema(
        example = "Returns a synthetic quote",
        description = "Endpoint summary"
    )]
    pub description: String,
    #[schema(example = true, description = "Whether endpoint is publicly listed")]
    pub is_public: bool,
    #[schema(example = true, description = "Whether endpoint is currently enabled")]
    pub enabled: bool,
    #[schema(example = 120, description = "Configured per-minute rate limit hint")]
    pub rate_limit_per_min: u32,
    #[schema(
        example = 42,
        description = "Observed total hit count (persisted + in-memory)"
    )]
    pub total_hits: u64,
    #[schema(example = 40, description = "Observed successful hit count")]
    pub ok_hits: u64,
    #[schema(example = 2, description = "Observed error hit count")]
    pub error_hits: u64,
}

impl EndpointInfoView {
    pub fn from_catalog_and_metrics(
        item: EndpointCatalogItem,
        metrics: Option<EndpointMetrics>,
    ) -> Self {
        let (total_hits, ok_hits, error_hits) = match metrics {
            Some(m) => (m.total_hits, m.ok_hits, m.error_hits),
            None => (0, 0, 0),
        };
        Self {
            path: item.path,
            method: item.method,
            name: item.name,
            category: item.category,
            description: item.description,
            is_public: item.is_public,
            enabled: item.enabled,
            rate_limit_per_min: item.rate_limit_per_min,
            total_hits,
            ok_hits,
            error_hits,
        }
    }
}

/// `GET /api/v1/info/list` 数据体。
#[kastron::schema]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndpointListData {
    #[schema(example = 1, description = "Total listed public endpoints")]
    pub total: usize,
    #[schema(example = "v1", description = "Active snapshot release tag")]
    pub release: String,
    pub items: Vec<EndpointInfoView>,
}

/// `GET /api/v1/info/list` 响应信封。
#[kastron::schema]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndpointListResponse {
    #[schema(example = true, description = "Request success indicator")]
    pub success: bool,
    pub data: EndpointListData,
}

/// `GET /api/v1/info/detail/{*path}` 响应信封。
#[kastron::schema]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndpointDetailResponse {
    #[schema(example = true, description = "Request success indicator")]
    pub success: bool,
    pub data: EndpointInfoView,
}

/// `POST /api/v1/session/create` 公开匿名会话创建请求体。
///
/// 禁止调用方自报 `user_id` 伪造已认证主体；会话标识统一由服务端经 OS CSPRNG 签发 `anon:<hex>`。
/// 手写 `KastronSchema`（带 `additionalProperties: false`）与 `#[serde(deny_unknown_fields)]` 保持严格一致。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateSessionRequest {
    #[serde(default)]
    pub payload: String,
    pub ttl_secs: Option<u64>,
}

impl KastronValidate for CreateSessionRequest {
    fn validate(&self) -> Result<(), ValidationErrors> {
        let mut errors = ValidationErrors::new();
        self.validate_with("", &mut errors);
        errors.into_result()
    }

    fn validate_with(&self, prefix: &str, errors: &mut ValidationErrors) {
        let field = |name: &str| {
            if prefix.is_empty() {
                name.to_owned()
            } else {
                format!("{prefix}.{name}")
            }
        };
        validate_char_len(&field("payload"), &self.payload, None, Some(1024), errors);
        if let Some(ttl) = self.ttl_secs {
            validate_range(
                &field("ttl_secs"),
                &ttl,
                Some(&60u64),
                Some(&86_400u64),
                errors,
            );
        }
    }
}

impl KastronSchema for CreateSessionRequest {
    fn schema_name() -> &'static str {
        "CreateSessionRequest"
    }

    fn json_schema() -> Value {
        json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "payload": {
                    "type": "string",
                    "maxLength": 1024,
                    "description": "Bounded opaque session payload (<= 1024 chars)",
                    "example": "role=reader"
                },
                "ttl_secs": {
                    "type": ["integer", "null"],
                    "minimum": 60,
                    "maximum": 86400,
                    "description": "Optional TTL in seconds (60..=86400)",
                    "example": 3600
                }
            }
        })
    }

    fn example() -> Option<Value> {
        Some(json!({
            "payload": "role=reader",
            "ttl_secs": 3600
        }))
    }
}

/// `POST /api/v1/session/create` 返回体（明文令牌仅通过 HttpOnly `Set-Cookie` 下发）。
#[kastron::schema]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionCreateData {
    #[schema(
        example = "anon:0123456789abcdef0123456789abcdef",
        description = "Server-issued unforgeable anonymous session subject (anon:<hex>)"
    )]
    pub subject: String,
    #[schema(
        example = 1_800_000_000,
        description = "Session expiration UNIX timestamp (seconds)"
    )]
    pub expires_at_unix: u64,
    #[schema(example = 3600, description = "Effective TTL in seconds")]
    pub ttl_secs: u64,
}

/// `POST /api/v1/session/create` 响应信封。
#[kastron::schema]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionCreateResponse {
    #[schema(example = true, description = "Request success indicator")]
    pub success: bool,
    pub data: SessionCreateData,
}

/// `GET /api/v1/session/validate` 会话详情视图。
#[kastron::schema]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionValidateData {
    #[schema(
        example = "anon:0123456789abcdef0123456789abcdef",
        description = "Server-issued anonymous or verified session subject"
    )]
    pub subject: String,
    #[schema(example = "role=reader", description = "Session payload")]
    pub payload: String,
    #[schema(
        example = 1_799_996_400,
        description = "Creation UNIX timestamp (seconds)"
    )]
    pub created_at_unix: u64,
    #[schema(
        example = 1_800_000_000,
        description = "Expiration UNIX timestamp (seconds)"
    )]
    pub expires_at_unix: u64,
    #[schema(
        example = 1_799_996_500,
        description = "Last seen UNIX timestamp (seconds)"
    )]
    pub last_seen_at_unix: u64,
}

impl From<SessionRecord> for SessionValidateData {
    fn from(value: SessionRecord) -> Self {
        Self {
            subject: value.user_id,
            payload: value.payload,
            created_at_unix: value.created_at_unix,
            expires_at_unix: value.expires_at_unix,
            last_seen_at_unix: value.last_seen_at_unix,
        }
    }
}

/// `GET /api/v1/session/validate` 响应信封。
#[kastron::schema]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionValidateResponse {
    #[schema(example = true, description = "Request success indicator")]
    pub success: bool,
    pub data: SessionValidateData,
}

/// `POST /api/v1/session/revoke` 数据体。
#[kastron::schema]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionRevokeData {
    #[schema(example = true, description = "Whether session was revoked")]
    pub revoked: bool,
}

/// `POST /api/v1/session/revoke` 响应信封。
#[kastron::schema]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionRevokeResponse {
    #[schema(example = true, description = "Request success indicator")]
    pub success: bool,
    pub data: SessionRevokeData,
}

/// `GET /api/v1/health/wal` 脱敏健康摘要（严禁包含任何本地文件路径或连接句柄信息）。
#[kastron::schema]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalHealthResponse {
    #[schema(example = 4096, description = "Current SQLite WAL file size in bytes")]
    pub wal_bytes: u64,
    #[schema(
        example = 65536,
        description = "Peak observed SQLite WAL file size in bytes"
    )]
    pub peak_wal_bytes: u64,
    #[schema(example = 32768, description = "Current SQLite SHM file size in bytes")]
    pub shm_bytes: u64,
    #[schema(example = 0, description = "Pending single-writer queue depth")]
    pub write_queue_depth: usize,
    #[schema(
        example = 128,
        description = "Configured bounded writer queue capacity"
    )]
    pub max_write_queue: usize,
    #[schema(
        example = 0,
        description = "Cumulative write wait budget timeout count"
    )]
    pub write_wait_timeouts: u64,
    #[schema(
        example = 0,
        description = "Cumulative write queue overload rejection count"
    )]
    pub write_overloads: u64,
    #[schema(example = 1, description = "Cumulative WAL checkpoint executions")]
    pub checkpoint_runs: u64,
    #[schema(example = 0, description = "Cumulative failed WAL checkpoint attempts")]
    pub checkpoint_failures: u64,
    #[schema(
        example = 0,
        description = "Busy flag returned by the most recent WAL checkpoint"
    )]
    pub last_checkpoint_busy: i64,
    #[schema(
        example = 12,
        description = "Total WAL frames seen in the most recent checkpoint"
    )]
    pub last_checkpoint_log_frames: i64,
    #[schema(
        example = 12,
        description = "Frames checkpointed in the most recent checkpoint"
    )]
    pub last_checkpoint_checkpointed_frames: i64,
    #[schema(
        example = 0,
        description = "Remaining uncheckpointed WAL frames after last checkpoint"
    )]
    pub uncheckpointed_frames: i64,
    #[schema(
        example = 0,
        description = "Pending in-memory metric hits awaiting batch flush"
    )]
    pub pending_metric_hits: u64,
    #[schema(example = false, description = "Whether storage shutdown has started")]
    pub is_shutdown: bool,
    #[schema(example = "v1", description = "Active snapshot release tag")]
    pub release: String,
}

impl WalHealthResponse {
    pub fn from_snapshot(snap: WalHealthSnapshot, release: impl Into<String>) -> Self {
        Self {
            wal_bytes: snap.wal_bytes,
            peak_wal_bytes: snap.peak_wal_bytes,
            shm_bytes: snap.shm_bytes,
            write_queue_depth: snap.write_queue_depth,
            max_write_queue: snap.max_write_queue,
            write_wait_timeouts: snap.write_wait_timeouts,
            write_overloads: snap.write_overloads,
            checkpoint_runs: snap.checkpoint_runs,
            checkpoint_failures: snap.checkpoint_failures,
            last_checkpoint_busy: snap.last_checkpoint_busy,
            last_checkpoint_log_frames: snap.last_checkpoint_log_frames,
            last_checkpoint_checkpointed_frames: snap.last_checkpoint_checkpointed_frames,
            uncheckpointed_frames: snap.uncheckpointed_frames,
            pending_metric_hits: snap.pending_metric_hits,
            is_shutdown: snap.is_shutdown,
            release: release.into(),
        }
    }
}

/// `GET /api/v1/health/wal` 统一响应信封。
#[kastron::schema]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalHealthEnvelope {
    #[schema(example = true, description = "Request success indicator")]
    pub success: bool,
    pub data: WalHealthResponse,
}
