use std::future::Future;
use std::pin::Pin;

use crate::error::PilotResult;
use crate::storage::models::{
    AuthVerificationOutcome, AuthVerificationRequest, CreatedSession, EndpointCatalogItem,
    EndpointMetrics, LoginFailureStatus, MetricsFlushReport, RateLimitDecision, SessionRecord,
    StoredApiKey,
};

/// 领域窄存储统一的 boxed `Send` 异步返回类型，确保全部 5 大存储 Trait 对象安全。
pub type PilotFuture<'a, T> = Pin<Box<dyn Future<Output = PilotResult<T>> + Send + 'a>>;

/// 领域窄存储 1：API Key 凭据、端点白名单与 TOTP 原子防重放存储。
pub trait AuthCredentialStore: Send + Sync + 'static {
    fn lookup_api_key<'a>(&'a self, key_id: &'a str) -> PilotFuture<'a, Option<StoredApiKey>>;

    fn is_endpoint_allowed<'a>(&'a self, key_id: &'a str, path: &'a str) -> PilotFuture<'a, bool>;

    /// 原子消费指定 `(key_id, time_step, token_hash)`：
    /// 同一三元组在高并发下严格仅首次返回 `Ok(true)`，后续所有重放均返回 `Ok(false)`。
    fn consume_totp_once<'a>(
        &'a self,
        key_id: &'a str,
        time_step: u64,
        token_hash: [u8; 32],
        expires_at_unix: u64,
    ) -> PilotFuture<'a, bool>;

    /// 单一 SQLite 写事务原子提交点：
    /// 依次核验来源 IP 封禁、API Key 有效态/版本号/哈希、端点白名单（未授权直接 403 不消费 TOTP）、
    /// 全匹配步长 TOTP 防重放消费与失败 IP 计数封禁。
    fn verify_and_consume_auth<'a>(
        &'a self,
        req: &'a AuthVerificationRequest,
    ) -> PilotFuture<'a, AuthVerificationOutcome>;

    /// 去抖更新 API Key 最后使用时间，避免热路径每次鉴权同步写库。
    fn touch_key_usage_debounced<'a>(&'a self, key_id: &'a str) -> PilotFuture<'a, ()>;

    fn revoke_api_key<'a>(&'a self, key_id: &'a str) -> PilotFuture<'a, bool>;
}

/// 领域窄存储 2：接口目录存储（查询热路径零写副作用）。
pub trait EndpointCatalogStore: Send + Sync + 'static {
    /// 仅限启动期或管理接口同步目录元数据。
    fn sync_endpoints<'a>(&'a self, items: &'a [EndpointCatalogItem]) -> PilotFuture<'a, usize>;

    /// 纯只读列出公开且启用的接口目录，严禁触发任何数据库写入。
    fn list_public_endpoints(&self) -> PilotFuture<'_, Vec<EndpointCatalogItem>>;

    fn get_endpoint_detail<'a>(
        &'a self,
        path: &'a str,
    ) -> PilotFuture<'a, Option<EndpointCatalogItem>>;
}

/// 领域窄存储 3：单语句原子 UPSERT 限流计数存储。
pub trait RateLimitStore: Send + Sync + 'static {
    fn check_and_consume<'a>(
        &'a self,
        scope_key: &'a str,
        limit: u64,
        window_secs: u64,
    ) -> PilotFuture<'a, RateLimitDecision>;
}

/// 领域窄存储 4：仅存哈希摘要的会话存储与 IP 登录失败封禁存储。
pub trait SessionStore: Send + Sync + 'static {
    fn create_session<'a>(
        &'a self,
        user_id: &'a str,
        payload: &'a str,
        ttl_secs: u64,
    ) -> PilotFuture<'a, CreatedSession>;

    fn validate_and_touch_session(
        &self,
        token_hash: [u8; 32],
    ) -> PilotFuture<'_, Option<SessionRecord>>;

    fn revoke_session(&self, token_hash: [u8; 32]) -> PilotFuture<'_, bool>;

    fn record_login_failure<'a>(&'a self, ip: &'a str) -> PilotFuture<'a, LoginFailureStatus>;

    fn is_ip_banned<'a>(&'a self, ip: &'a str) -> PilotFuture<'a, bool>;
}

/// 领域窄存储 5：热路径内存原子累加 + 定时/停机批刷指标存储。
pub trait MetricsStore: Send + Sync + 'static {
    /// 热路径纯内存原子累加，绝不触发同步数据库写入。
    fn record_hit(&self, path: &str, ok: bool);

    /// 将当前内存聚合增量批量持久化至 `endpoint_metrics` 表，由后台串行刷盘器幂等提交。
    fn flush_now(&self) -> PilotFuture<'_, MetricsFlushReport>;

    fn get_metrics<'a>(&'a self, path: &'a str) -> PilotFuture<'a, Option<EndpointMetrics>>;
}
