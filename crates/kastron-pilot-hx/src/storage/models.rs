use std::fmt;

use serde::{Deserialize, Serialize};

use crate::auth::sha256_bytes;

/// API Key 写入种子，用于启动期或受控管理接口注册凭据。
///
/// 手写 [`fmt::Debug`] 无条件遮蔽密钥摘要与 TOTP 密钥，避免意外流入日志或崩溃堆栈。
#[derive(Clone)]
pub struct ApiKeySeed {
    pub key_id: String,
    pub secret_sha256: [u8; 32],
    pub subject: String,
    pub scopes: Vec<String>,
    pub totp_secret: Option<Vec<u8>>,
    pub require_totp: bool,
    pub revoked: bool,
    pub disabled: bool,
    pub expires_at_unix: Option<u64>,
    pub allowed_endpoints: Vec<String>,
}

impl ApiKeySeed {
    /// 对高熵随机 `secret` 计算 SHA-256 摘要并丢弃明文。
    pub fn from_secret(key_id: impl Into<String>, secret: &str) -> Self {
        let key_id = key_id.into();
        let subject = key_id.clone();
        Self {
            key_id,
            secret_sha256: sha256_bytes(secret.as_bytes()),
            subject,
            scopes: Vec::new(),
            totp_secret: None,
            require_totp: true,
            revoked: false,
            disabled: false,
            expires_at_unix: None,
            allowed_endpoints: Vec::new(),
        }
    }

    pub fn with_subject(mut self, subject: impl Into<String>) -> Self {
        self.subject = subject.into();
        self
    }

    pub fn with_scopes<I, S>(mut self, scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.scopes = scopes.into_iter().map(Into::into).collect();
        self
    }

    pub fn with_totp_secret(mut self, secret: impl Into<Vec<u8>>) -> Self {
        self.totp_secret = Some(secret.into());
        self
    }

    pub fn with_require_totp(mut self, require_totp: bool) -> Self {
        self.require_totp = require_totp;
        self
    }

    pub fn with_revoked(mut self, revoked: bool) -> Self {
        self.revoked = revoked;
        self
    }

    pub fn with_disabled(mut self, disabled: bool) -> Self {
        self.disabled = disabled;
        self
    }

    pub fn with_expires_at_unix(mut self, expires_at_unix: Option<u64>) -> Self {
        self.expires_at_unix = expires_at_unix;
        self
    }

    pub fn with_allowed_endpoints<I, S>(mut self, paths: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_endpoints = paths.into_iter().map(Into::into).collect();
        self
    }
}

impl fmt::Debug for ApiKeySeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiKeySeed")
            .field("key_id", &self.key_id)
            .field("secret_sha256", &"<redacted>")
            .field("subject", &self.subject)
            .field("scopes", &self.scopes)
            .field("has_totp_secret", &self.totp_secret.is_some())
            .field("require_totp", &self.require_totp)
            .field("revoked", &self.revoked)
            .field("disabled", &self.disabled)
            .field("expires_at_unix", &self.expires_at_unix)
            .field("allowed_endpoints", &self.allowed_endpoints)
            .finish()
    }
}

/// 从窄存储读取出的 API Key 记录（仅用于鉴权器内部校验，绝不序列化给客户端）。
#[derive(Clone)]
pub struct StoredApiKey {
    pub key_id: String,
    pub secret_sha256: [u8; 32],
    pub subject: String,
    pub scopes: Vec<String>,
    pub totp_secret: Option<Vec<u8>>,
    pub require_totp: bool,
    pub revoked: bool,
    pub disabled: bool,
    pub version: u64,
    pub expires_at_unix: Option<u64>,
    pub last_used_at_unix: Option<u64>,
}

impl fmt::Debug for StoredApiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredApiKey")
            .field("key_id", &self.key_id)
            .field("secret_sha256", &"<redacted>")
            .field("subject", &self.subject)
            .field("scopes", &self.scopes)
            .field("has_totp_secret", &self.totp_secret.is_some())
            .field("require_totp", &self.require_totp)
            .field("revoked", &self.revoked)
            .field("disabled", &self.disabled)
            .field("version", &self.version)
            .field("expires_at_unix", &self.expires_at_unix)
            .field("last_used_at_unix", &self.last_used_at_unix)
            .finish()
    }
}

/// 单事务原子鉴权与 TOTP 消费请求。
///
/// 手写 [`fmt::Debug`] 遮蔽 `secret_sha256` 与 `totp_token`，防止明文或摘要泄露。
#[derive(Clone)]
pub struct AuthVerificationRequest {
    /// 若客户端未能提供合法格式凭据则为 `None`，仍会在同一事务中执行 IP 封禁检查与失败计数。
    pub credentials: Option<(String, [u8; 32])>,
    pub request_path: String,
    pub totp_token: Option<String>,
    pub require_totp: bool,
    pub totp_window_steps: u64,
    pub enforce_endpoint_whitelist: bool,
    pub client_ip: Option<String>,
    pub now_unix: u64,
}

impl fmt::Debug for AuthVerificationRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthVerificationRequest")
            .field(
                "key_id",
                &self.credentials.as_ref().map(|(id, _)| id.as_str()),
            )
            .field("secret_sha256", &"<redacted>")
            .field("request_path", &self.request_path)
            .field("has_totp_token", &self.totp_token.is_some())
            .field("require_totp", &self.require_totp)
            .field("totp_window_steps", &self.totp_window_steps)
            .field(
                "enforce_endpoint_whitelist",
                &self.enforce_endpoint_whitelist,
            )
            .field("client_ip", &self.client_ip)
            .field("now_unix", &self.now_unix)
            .finish()
    }
}

/// 单事务原子鉴权结果。
#[derive(Clone, Debug)]
pub enum AuthVerificationOutcome {
    Allowed {
        caller_key: StoredApiKey,
        totp_verified: bool,
    },
    Unauthenticated {
        reason: &'static str,
    },
    Forbidden {
        reason: &'static str,
    },
    IpBanned {
        retry_after_secs: u64,
    },
}

/// 公开或受控端点目录项。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointCatalogItem {
    pub path: String,
    pub method: String,
    pub name: String,
    pub category: String,
    pub description: String,
    pub is_public: bool,
    pub enabled: bool,
    pub rate_limit_per_min: u32,
}

/// 单次原子限流判定结果。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RateLimitDecision {
    pub allowed: bool,
    pub limit: u64,
    pub current_count: u64,
    pub remaining: u64,
    pub retry_after_secs: u64,
}

/// 会话创建结果：明文 `raw_token` 仅在创建瞬间返回一次，持久化层只存 `token_hash`。
#[derive(Clone)]
pub struct CreatedSession {
    pub raw_token: String,
    pub token_hash: [u8; 32],
    pub user_id: String,
    pub expires_at_unix: u64,
}

impl fmt::Debug for CreatedSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreatedSession")
            .field("raw_token", &"<redacted>")
            .field("token_hash", &"<redacted>")
            .field("user_id", &self.user_id)
            .field("expires_at_unix", &self.expires_at_unix)
            .finish()
    }
}

/// 已验证会话记录（不含任何明文令牌）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRecord {
    pub user_id: String,
    pub payload: String,
    pub created_at_unix: u64,
    pub expires_at_unix: u64,
    pub last_seen_at_unix: u64,
}

/// IP 登录失败累计与封禁状态。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginFailureStatus {
    pub failures: u32,
    pub banned: bool,
    pub banned_until_unix: Option<u64>,
}

/// 端点调用统计视图（合并已落盘数据与内存尚未批刷的实时增量）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointMetrics {
    pub path: String,
    pub total_hits: u64,
    pub ok_hits: u64,
    pub error_hits: u64,
    pub last_flushed_at_unix: Option<u64>,
}

/// 指标批刷结果。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricsFlushReport {
    pub paths_flushed: usize,
    pub hits_flushed: u64,
}

/// SQLite WAL Checkpoint 模式。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CheckpointMode {
    Passive,
    Full,
    Restart,
    Truncate,
}

impl CheckpointMode {
    pub(crate) fn pragma_sql(self) -> &'static str {
        match self {
            Self::Passive => "PRAGMA wal_checkpoint(PASSIVE)",
            Self::Full => "PRAGMA wal_checkpoint(FULL)",
            Self::Restart => "PRAGMA wal_checkpoint(RESTART)",
            Self::Truncate => "PRAGMA wal_checkpoint(TRUNCATE)",
        }
    }
}

/// 单次 `PRAGMA wal_checkpoint(...)` 返回结果。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointResult {
    pub busy: i64,
    pub log_frames: i64,
    pub checkpointed_frames: i64,
}

/// WAL 存储实时健康快照。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalHealthSnapshot {
    pub wal_bytes: u64,
    pub peak_wal_bytes: u64,
    pub shm_bytes: u64,
    pub write_queue_depth: usize,
    pub max_write_queue: usize,
    pub write_wait_timeouts: u64,
    pub write_overloads: u64,
    pub checkpoint_runs: u64,
    pub checkpoint_failures: u64,
    pub last_checkpoint_busy: i64,
    pub last_checkpoint_log_frames: i64,
    pub last_checkpoint_checkpointed_frames: i64,
    pub uncheckpointed_frames: i64,
    pub pending_metric_hits: u64,
    pub is_shutdown: bool,
}

/// 优雅停机执行报告。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShutdownReport {
    pub metrics_flushed: MetricsFlushReport,
    pub final_checkpoint: Option<CheckpointResult>,
    pub reader_drained: bool,
    pub already_shutdown: bool,
}

/// 对明文会话令牌做 SHA-256 摘要，供 [`crate::storage::SessionStore`] 查询与吊销。
pub fn hash_session_token(raw_token: &str) -> [u8; 32] {
    sha256_bytes(raw_token.as_bytes())
}
