use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use http::request::Parts;
use http::{HeaderMap, HeaderName, HeaderValue, header};
use sha2::{Digest, Sha256};

use crate::auth::{AuthError, AuthFuture, AuthVerifier, RevocationLedger, VerifiedCaller};
use crate::core::types::RouteId;
use crate::http::edge::validation::is_valid_www_authenticate_value;

pub const X_API_KEY_HEADER: HeaderName = HeaderName::from_static("x-api-key");
pub const MAX_API_KEY_CREDENTIAL_LEN: usize = 512;

/// 保留身份属性键：始终由验证器强制绑定为已验签的 `record.key_id`，禁止自定义属性覆盖。
const RESERVED_KEY_ID_ATTR: &str = "key_id";

/// `HeaderOnly` 模式下默认返回的 RFC 9110 `WWW-Authenticate` 挑战值。
const DEFAULT_HEADER_ONLY_CHALLENGE: &str = "ApiKey realm=\"kastron\"";

/// 未知 `key_id` 时参与定长比较的伪摘要。
const DUMMY_SECRET_SHA256: [u8; 32] = [0xA5; 32];

/// 默认系统时钟全局单调高水位，防止宿主机 `SystemTime` 回拨使已过期 API Key 复活。
static SYSTEM_CLOCK_HIGH_WATER: AtomicU64 = AtomicU64::new(0);

pub type ApiKeyLookupFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Option<ApiKeyRecord>, ApiKeyStoreError>> + Send + 'a>>;

pub type ApiKeyMutateFuture<'a> =
    Pin<Box<dyn Future<Output = Result<bool, ApiKeyStoreError>> + Send + 'a>>;

pub type UnixClockFn = Arc<dyn Fn() -> u64 + Send + Sync + 'static>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApiKeyStoreError {
    message: String,
}

impl ApiKeyStoreError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for ApiKeyStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ApiKeyStoreError {}

/// 单条 API Key 元数据与 SHA-256 密钥摘要记录。
///
/// # 密码学与发行安全前提
/// - 本结构仅保存单次 SHA-256 摘要，绝不留存明文；手写 [`fmt::Debug`] 无条件隐藏 `secret_sha256` 摘要字节；
/// - 单次 SHA-256 摘要校验的安全前提是**发行端使用密码学安全随机源（CSPRNG）生成高熵随机密钥（建议 ≥ 256 bit）**，
///   严禁用于低熵人工口令或可猜测字符串。
#[derive(Clone)]
pub struct ApiKeyRecord {
    key_id: Arc<str>,
    secret_sha256: [u8; 32],
    subject: Arc<str>,
    log_subject: Option<Arc<str>>,
    scopes: Arc<[String]>,
    attributes: Arc<BTreeMap<String, String>>,
    revoked: bool,
    disabled: bool,
    expires_at: Option<u64>,
}

impl fmt::Debug for ApiKeyRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiKeyRecord")
            .field("key_id", &self.key_id)
            .field("secret_sha256", &"<redacted>")
            .field("subject", &self.subject)
            .field("scopes", &self.scopes)
            .field("revoked", &self.revoked)
            .field("disabled", &self.disabled)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

impl ApiKeyRecord {
    /// 计算高熵随机 `secret` 的 SHA-256 摘要并立即丢弃明文输入，默认 `subject` 与 `log_subject` 等于 `key_id`。
    pub fn from_secret(key_id: impl Into<Arc<str>>, secret: &str) -> Self {
        Self::from_sha256_hash(key_id, sha256_bytes(secret.as_bytes()))
    }

    pub fn from_sha256_hash(key_id: impl Into<Arc<str>>, secret_sha256: [u8; 32]) -> Self {
        let key_id = key_id.into();
        let subject = Arc::clone(&key_id);
        let log_subject = Some(Arc::clone(&key_id));
        Self {
            key_id,
            secret_sha256,
            subject,
            log_subject,
            scopes: Arc::from([]),
            attributes: Arc::new(BTreeMap::new()),
            revoked: false,
            disabled: false,
            expires_at: None,
        }
    }

    /// 设置业务主体标识；为防敏感主体意外流入访问日志，此方法绝不隐式覆盖 `log_subject`
    /// （默认仍保持非敏感 `key_id`，如需在日志中使用自定义非敏感 ID 请显式调用 [`Self::with_log_subject`]）。
    pub fn with_subject(mut self, subject: impl Into<Arc<str>>) -> Self {
        self.subject = subject.into();
        self
    }

    /// 显式覆盖或关闭写入访问日志的非敏感主体 ID（传入 `None` 时访问日志隐藏主体）。
    pub fn with_log_subject(mut self, log_subject: Option<Arc<str>>) -> Self {
        self.log_subject = log_subject;
        self
    }

    pub fn with_scopes<I, S>(mut self, scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let vec: Vec<String> = scopes.into_iter().map(Into::into).collect();
        self.scopes = Arc::from(vec);
        self
    }

    /// 附加自定义只读属性；保留键 `"key_id"` 不可被覆盖，传入时会被安全忽略。
    pub fn with_attribute(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        let key = key.into();
        if key != RESERVED_KEY_ID_ATTR {
            Arc::make_mut(&mut self.attributes).insert(key, value.into());
        }
        self
    }

    /// 设置过期时间（UTC Unix 秒级时间戳；单调时钟 `now >= expires_at` 时立即视为已过期返回 `401`）。
    pub fn with_expires_at(mut self, unix_timestamp_secs: Option<u64>) -> Self {
        self.expires_at = unix_timestamp_secs;
        self
    }

    pub fn with_disabled(mut self, disabled: bool) -> Self {
        self.disabled = disabled;
        self
    }

    pub fn with_revoked(mut self, revoked: bool) -> Self {
        self.revoked = revoked;
        self
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn subject(&self) -> &str {
        &self.subject
    }

    pub fn log_subject(&self) -> Option<&str> {
        self.log_subject.as_deref()
    }

    pub fn scopes(&self) -> &[String] {
        &self.scopes
    }

    pub fn attributes(&self) -> &BTreeMap<String, String> {
        &self.attributes
    }

    pub fn is_revoked(&self) -> bool {
        self.revoked
    }

    pub fn is_disabled(&self) -> bool {
        self.disabled
    }

    pub fn expires_at(&self) -> Option<u64> {
        self.expires_at
    }
}

/// 供 `ApiKeyVerifier` 热路径依赖的只读凭据查询窄接口（与写/撤销能力隔离）。
pub trait ApiKeyStore: Send + Sync + 'static {
    fn lookup<'a>(&'a self, key_id: &'a str) -> ApiKeyLookupFuture<'a>;
}

/// 独立的实时凭据撤销窄接口。
pub trait ApiKeyRevoker: Send + Sync + 'static {
    fn revoke_key<'a>(&'a self, key_id: &'a str) -> ApiKeyMutateFuture<'a>;
}

#[derive(Default)]
struct InMemoryStoreInner {
    records: HashMap<Arc<str>, ApiKeyRecord>,
    revoked_tombstones: HashSet<Arc<str>>,
}

/// 单机进程内内存态 API Key 存储（含不可静默覆盖的撤销墓碑表）。
///
/// # 持久化与并发分界语义
/// - **内存态重启丢失**：所有记录与撤销墓碑仅驻留进程内存，重启后不保留；持久化场景应为 [`ApiKeyStore`] 对接外部存储；
/// - **撤销墓碑不可静默覆盖**：一旦 [`Self::revoke`] 标记了某个 `key_id`，常规 [`Self::insert`] / [`Self::insert_secret`]
///   重新写入同 `key_id` 将返回明确错误，杜绝配置重载意外复活已撤销密钥；必须通过显式 [`Self::rotate`] 换发新 `key_id`
///   或显式管理员 [`Self::unrevoke`] 解除墓碑；
/// - **撤销与验签并发分界**：`revoke` 在写锁内同步置位墓碑与 `revoked = true`，返回后发起的所有 `lookup` 立即看到撤销态；
///   在 `revoke` 返回前已完成 `lookup` 快照的在途请求按该快照语义完成。
#[derive(Clone, Default)]
pub struct InMemoryApiKeyStore {
    inner: Arc<RwLock<InMemoryStoreInner>>,
}

impl fmt::Debug for InMemoryApiKeyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (count, tombstones) = self
            .inner
            .read()
            .map(|g| (g.records.len(), g.revoked_tombstones.len()))
            .unwrap_or((0, 0));
        f.debug_struct("InMemoryApiKeyStore")
            .field("record_count", &count)
            .field("revoked_tombstone_count", &tombstones)
            .field("records", &"<redacted>")
            .finish()
    }
}

impl InMemoryApiKeyStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// 插入或更新未撤销的密钥记录；若目标 `key_id` 已被撤销（位于墓碑表中），拒绝静默覆盖并返回错误。
    pub fn insert(&self, record: ApiKeyRecord) -> Result<(), ApiKeyStoreError> {
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.revoked_tombstones.contains(&record.key_id)
            || guard
                .records
                .get(&record.key_id)
                .is_some_and(|existing| existing.revoked)
        {
            return Err(ApiKeyStoreError::new(format!(
                "cannot overwrite revoked api key '{}'; use rotate() for a new key_id or explicit unrevoke()",
                record.key_id
            )));
        }
        if record.revoked {
            guard.revoked_tombstones.insert(Arc::clone(&record.key_id));
        }
        guard.records.insert(Arc::clone(&record.key_id), record);
        Ok(())
    }

    pub fn insert_secret(
        &self,
        key_id: impl Into<Arc<str>>,
        secret: &str,
    ) -> Result<ApiKeyRecord, ApiKeyStoreError> {
        let record = ApiKeyRecord::from_secret(key_id, secret);
        self.insert(record.clone())?;
        Ok(record)
    }

    /// 立即撤销指定 `key_id` 并写入不可静默覆盖的撤销墓碑（即便当前无记录也预置墓碑），返回原记录是否存在。
    pub fn revoke(&self, key_id: &str) -> bool {
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let key_arc: Arc<str> = Arc::from(key_id);
        guard.revoked_tombstones.insert(key_arc);
        if let Some(rec) = guard.records.get_mut(key_id) {
            rec.revoked = true;
            true
        } else {
            false
        }
    }

    /// 原子轮换密钥：单把写锁内撤销 `old_key_id`（写入墓碑）并激活拥有全新 `key_id` 的 `new_record`。
    pub fn rotate(
        &self,
        old_key_id: &str,
        new_record: ApiKeyRecord,
    ) -> Result<(), ApiKeyStoreError> {
        if new_record.key_id.as_ref() == old_key_id {
            return Err(ApiKeyStoreError::new(
                "rotate() requires a distinct new key_id; refusing to reuse revoked key_id",
            ));
        }
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.revoked_tombstones.contains(&new_record.key_id)
            || guard
                .records
                .get(&new_record.key_id)
                .is_some_and(|existing| existing.revoked)
        {
            return Err(ApiKeyStoreError::new(format!(
                "rotation target key_id '{}' is already revoked",
                new_record.key_id
            )));
        }
        guard.revoked_tombstones.insert(Arc::from(old_key_id));
        if let Some(old_rec) = guard.records.get_mut(old_key_id) {
            old_rec.revoked = true;
        }
        if new_record.revoked {
            guard
                .revoked_tombstones
                .insert(Arc::clone(&new_record.key_id));
        }
        guard
            .records
            .insert(Arc::clone(&new_record.key_id), new_record);
        Ok(())
    }

    /// 显式管理员恢复操作：清除指定 `key_id` 的撤销墓碑并将已存记录恢复为未撤销态，返回此前是否处于撤销态。
    pub fn unrevoke(&self, key_id: &str) -> bool {
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let had_tombstone = guard.revoked_tombstones.remove(key_id);
        let was_revoked = if let Some(rec) = guard.records.get_mut(key_id) {
            let prev = rec.revoked;
            rec.revoked = false;
            prev
        } else {
            false
        };
        had_tombstone || was_revoked
    }

    pub fn is_revoked_tombstone(&self, key_id: &str) -> bool {
        self.inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .revoked_tombstones
            .contains(key_id)
    }

    pub fn set_disabled(&self, key_id: &str, disabled: bool) -> bool {
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(rec) = guard.records.get_mut(key_id) {
            rec.disabled = disabled;
            true
        } else {
            false
        }
    }

    pub fn len(&self) -> usize {
        self.inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .records
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl ApiKeyStore for InMemoryApiKeyStore {
    fn lookup<'a>(&'a self, key_id: &'a str) -> ApiKeyLookupFuture<'a> {
        let found = {
            let guard = self
                .inner
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.records.get(key_id).cloned().map(|mut rec| {
                if guard.revoked_tombstones.contains(key_id) {
                    rec.revoked = true;
                }
                rec
            })
        };
        Box::pin(async move { Ok(found) })
    }
}

impl ApiKeyRevoker for InMemoryApiKeyStore {
    fn revoke_key<'a>(&'a self, key_id: &'a str) -> ApiKeyMutateFuture<'a> {
        let existed = self.revoke(key_id);
        Box::pin(async move { Ok(existed) })
    }
}

/// 允许提取 API Key 凭据的请求头来源策略。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApiKeyHeaderSource {
    /// 同时接受 `X-API-Key: <token>` 或 `Authorization: Bearer <token>`（若请求同时携带双头则作为歧义拒绝）。
    HeaderOrBearer { header_name: HeaderName },
    /// 仅接受指定请求头（如 `X-API-Key`），默认 `WWW-Authenticate` 挑战为 `ApiKey realm="kastron"`。
    HeaderOnly { header_name: HeaderName },
    /// 仅接受 `Authorization: Bearer <token>`（按 RFC 6750 §2.1 校验 `b64token` 语法）。
    BearerOnly,
}

/// 单机 API Key 验证器（SHA-256 摘要 + 定长按位比对 + 单调过期高水位 + 撤销墓碑校验）。
///
/// # 安全边界说明
/// - 摘要比对基于单次 SHA-256，要求发行端提供高熵 CSPRNG 随机密钥（≥ 256 bit）；
/// - 定长异或比对结合 `black_box` 旨在降低摘要比较阶段的分支时序差异，但 Rust 用户态与哈希表查表路径
///   无法提供硬件级绝对恒定时间保证，生产部署应辅以边缘限流与异常监控。
#[derive(Clone)]
pub struct ApiKeyVerifier<S = InMemoryApiKeyStore> {
    scheme_name: Arc<str>,
    source: ApiKeyHeaderSource,
    key_prefix: Option<Arc<str>>,
    challenge: HeaderValue,
    challenge_overridden: bool,
    store: Arc<S>,
    revocation_ledger: Option<RevocationLedger>,
    clock: UnixClockFn,
    clock_high_water: Arc<AtomicU64>,
}

impl<S> fmt::Debug for ApiKeyVerifier<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiKeyVerifier")
            .field("scheme_name", &self.scheme_name)
            .field("source", &self.source)
            .field("key_prefix", &self.key_prefix)
            .field("store", &"<redacted>")
            .finish()
    }
}

impl<S: ApiKeyStore> ApiKeyVerifier<S> {
    pub fn new(scheme_name: impl Into<Arc<str>>, store: S) -> Self {
        Self::from_shared_store(scheme_name, Arc::new(store))
    }

    pub fn from_shared_store(scheme_name: impl Into<Arc<str>>, store: Arc<S>) -> Self {
        Self {
            scheme_name: scheme_name.into(),
            source: ApiKeyHeaderSource::HeaderOrBearer {
                header_name: X_API_KEY_HEADER,
            },
            key_prefix: None,
            challenge: HeaderValue::from_static("Bearer"),
            challenge_overridden: false,
            store,
            revocation_ledger: None,
            clock: Arc::new(monotonic_system_unix_timestamp_secs),
            clock_high_water: Arc::new(AtomicU64::new(0)),
        }
    }

    /// 绑定共享版本外 [`RevocationLedger`]，使单机验证器调用亦可实时核查共享 `key_id` 吊销墓碑。
    pub fn with_revocation_ledger(mut self, ledger: RevocationLedger) -> Self {
        self.revocation_ledger = Some(ledger);
        self
    }

    pub fn with_source(mut self, source: ApiKeyHeaderSource) -> Self {
        if !self.challenge_overridden {
            self.challenge = default_challenge_for_source(&source);
        }
        self.source = source;
        self
    }

    /// 要求凭据以固定前缀开头（如 `"ak_live_"`），剥离前缀后再解析 `<key_id>.<secret>`。
    pub fn with_key_prefix(mut self, prefix: impl Into<Arc<str>>) -> Self {
        self.key_prefix = Some(prefix.into());
        self
    }

    pub fn with_challenge(mut self, challenge: HeaderValue) -> Self {
        if is_valid_www_authenticate_value(&challenge) {
            self.challenge = challenge;
            self.challenge_overridden = true;
        }
        self
    }

    pub fn with_clock<F>(mut self, clock: F) -> Self
    where
        F: Fn() -> u64 + Send + Sync + 'static,
    {
        self.clock = Arc::new(clock);
        self.clock_high_water = Arc::new(AtomicU64::new(0));
        self
    }

    pub fn store(&self) -> &Arc<S> {
        &self.store
    }

    fn current_monotonic_unix_secs(&self) -> u64 {
        let observed = (self.clock)();
        advance_high_water(&self.clock_high_water, observed)
    }

    fn unauth(&self, message: &'static str) -> AuthError {
        AuthError::unauthenticated_with_challenge(message, self.challenge.clone())
    }

    fn extract_raw_credential<'a>(&self, headers: &'a HeaderMap) -> Result<&'a str, AuthError> {
        match &self.source {
            ApiKeyHeaderSource::HeaderOnly { header_name } => {
                extract_unique_header_str(headers, header_name)
                    .map_err(|msg| self.unauth(msg))?
                    .ok_or_else(|| self.unauth("missing authentication credentials"))
            }
            ApiKeyHeaderSource::BearerOnly => {
                let raw = extract_unique_header_str(headers, &header::AUTHORIZATION)
                    .map_err(|msg| self.unauth(msg))?
                    .ok_or_else(|| self.unauth("missing authentication credentials"))?;
                strip_bearer_scheme(raw)
                    .ok_or_else(|| self.unauth("invalid Bearer authentication token syntax"))
            }
            ApiKeyHeaderSource::HeaderOrBearer { header_name } => {
                let api_hdr = extract_unique_header_str(headers, header_name)
                    .map_err(|msg| self.unauth(msg))?;
                let auth_hdr = extract_unique_header_str(headers, &header::AUTHORIZATION)
                    .map_err(|msg| self.unauth(msg))?;
                match (api_hdr, auth_hdr) {
                    // 同时携带双凭据头会导致审计与身份绑定歧义，一律拒绝。
                    (Some(_), Some(_)) => Err(self.unauth("ambiguous multiple credential headers")),
                    (Some(token), None) => Ok(token),
                    (None, Some(raw_auth)) => strip_bearer_scheme(raw_auth)
                        .ok_or_else(|| self.unauth("invalid Bearer authentication token syntax")),
                    (None, None) => Err(self.unauth("missing authentication credentials")),
                }
            }
        }
    }

    fn split_credential<'a>(&self, raw: &'a str) -> Result<(&'a str, &'a str), AuthError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.len() > MAX_API_KEY_CREDENTIAL_LEN {
            return Err(self.unauth("malformed api key credential"));
        }

        let body = if let Some(prefix) = self.key_prefix.as_deref() {
            trimmed
                .strip_prefix(prefix)
                .ok_or_else(|| self.unauth("invalid api key prefix"))?
        } else {
            trimmed
        };

        let Some((key_id, secret)) = body.split_once('.') else {
            return Err(self.unauth("malformed api key format"));
        };
        if key_id.is_empty()
            || secret.is_empty()
            || key_id.bytes().any(|b| b <= 0x20 || b >= 0x7F)
            || secret.bytes().any(|b| b <= 0x20 || b >= 0x7F)
        {
            return Err(self.unauth("malformed api key components"));
        }
        Ok((key_id, secret))
    }
}

impl<S: ApiKeyStore> AuthVerifier for ApiKeyVerifier<S> {
    fn verify<'a>(&'a self, parts: &'a Parts, _route_id: &'a RouteId) -> AuthFuture<'a> {
        Box::pin(async move {
            let raw = self.extract_raw_credential(&parts.headers)?;
            let (key_id, secret) = self.split_credential(raw)?;

            let candidate_hash = sha256_bytes(secret.as_bytes());
            let record_opt = self
                .store
                .lookup(key_id)
                .await
                .map_err(|_| self.unauth("authentication store unavailable"))?;

            let Some(record) = record_opt else {
                let _ = constant_time_eq_32(&candidate_hash, &DUMMY_SECRET_SHA256);
                return Err(self.unauth("invalid api key credentials"));
            };

            // 校验自定义 ApiKeyStore 返回的记录 key_id 与请求提取的 key_id 严格一致，防存储实现串号。
            if record.key_id.as_ref() != key_id {
                let _ = constant_time_eq_32(&candidate_hash, &DUMMY_SECRET_SHA256);
                return Err(self.unauth("invalid api key credentials"));
            }

            // 必须先完成定长密钥哈希校验，再检查 revoked / expires_at / disabled，防止未持密钥者探测 key 状态。
            if !constant_time_eq_32(&candidate_hash, &record.secret_sha256) {
                return Err(self.unauth("invalid api key credentials"));
            }

            if record.revoked {
                return Err(self.unauth("api key has been revoked"));
            }

            if let Some(exp) = record.expires_at {
                let now = self.current_monotonic_unix_secs();
                if now >= exp {
                    return Err(self.unauth("api key has expired"));
                }
            }

            if record.disabled {
                return Err(AuthError::forbidden("api key is disabled"));
            }

            let mut caller =
                VerifiedCaller::new(Arc::clone(&record.subject), Arc::clone(&self.scheme_name))
                    .with_scopes(record.scopes.iter().cloned());
            if let Some(log_subj) = &record.log_subject {
                caller = caller.with_log_subject(Arc::clone(log_subj));
            }
            for (k, v) in record.attributes.as_ref() {
                if k != RESERVED_KEY_ID_ATTR {
                    caller = caller.with_attribute(k.clone(), v.clone());
                }
            }
            // 最后强制绑定保留字段 `key_id`，确保绝不被自定义属性覆盖。
            caller = caller.with_attribute(RESERVED_KEY_ID_ATTR, record.key_id.as_ref());

            // 统一双核查共享墓碑账本的 `key_id` 与 `subject` 两套命名空间，与热发布网关语义完全对齐。
            if self
                .revocation_ledger
                .as_ref()
                .is_some_and(|ledger| ledger.is_caller_revoked(&caller))
            {
                return Err(self.unauth("api key has been revoked"));
            }

            Ok(caller)
        })
    }
}

fn default_challenge_for_source(source: &ApiKeyHeaderSource) -> HeaderValue {
    match source {
        ApiKeyHeaderSource::HeaderOnly { .. } => {
            HeaderValue::from_static(DEFAULT_HEADER_ONLY_CHALLENGE)
        }
        ApiKeyHeaderSource::BearerOnly | ApiKeyHeaderSource::HeaderOrBearer { .. } => {
            HeaderValue::from_static("Bearer")
        }
    }
}

fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(input);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// 固定 32 字节按位异或定长比较，配合 `black_box` 尽力阻止编译器改写为短路 `memcmp`。
#[inline(never)]
pub(crate) fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    let mut i = 0usize;
    while i < 32 {
        diff |= std::hint::black_box(a[i]) ^ std::hint::black_box(b[i]);
        i += 1;
    }
    std::hint::black_box(diff) == 0
}

fn extract_unique_header_str<'a>(
    headers: &'a HeaderMap,
    name: &HeaderName,
) -> Result<Option<&'a str>, &'static str> {
    let mut iter = headers.get_all(name).iter();
    let Some(first) = iter.next() else {
        return Ok(None);
    };
    if iter.next().is_some() {
        return Err("duplicate authentication header");
    }
    let s = first
        .to_str()
        .map_err(|_| "malformed authentication header")?;
    // 拒绝经代理以逗号合并的多值认证头（如 `X-API-Key: k1, k2` 或 `Authorization: Bearer a, Bearer b`）。
    if s.contains(',') {
        return Err("merged multi-value authentication header is forbidden");
    }
    Ok(Some(s))
}

/// 按 RFC 6750 §2.1 解析 `Bearer <b64token>`：`b64token = 1*( ALPHA / DIGIT / "-" / "." / "_" / "~" / "+" / "/" ) *"="`。
fn strip_bearer_scheme(raw: &str) -> Option<&str> {
    let prefix = "Bearer ";
    if raw.len() < prefix.len() || !raw[..prefix.len()].eq_ignore_ascii_case(prefix) {
        return None;
    }
    // RFC 6750 §2.1 允许 scheme 与 token 间存在 1*SP，禁止尾随额外 token 或非法字符。
    let rest = raw[prefix.len()..].trim_start_matches(' ');
    if rest.is_empty() {
        return None;
    }
    let trimmed_end = rest.trim_end_matches('=');
    if trimmed_end.is_empty() {
        return None;
    }
    let valid_body = trimmed_end
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'+' | b'/'));
    if !valid_body {
        return None;
    }
    Some(rest)
}

fn advance_high_water(cell: &AtomicU64, observed: u64) -> u64 {
    let prev = cell.fetch_max(observed, Ordering::AcqRel);
    prev.max(observed)
}

fn monotonic_system_unix_timestamp_secs() -> u64 {
    let raw = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    advance_high_water(&SYSTEM_CLOCK_HIGH_WATER, raw)
}
