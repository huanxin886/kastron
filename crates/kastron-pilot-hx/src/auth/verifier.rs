use std::fmt;
use std::sync::Arc;

use http::request::Parts;
use http::{HeaderMap, HeaderName, HeaderValue, header};
use kastron::{AuthError, AuthFuture, AuthVerifier, ClientPeerAddr, RouteId, VerifiedCaller};
use subtle::ConstantTimeEq;

use crate::auth::totp::{MAX_TOTP_WINDOW_STEPS, UnixClockFn, default_unix_clock, sha256_bytes};
use crate::config::{DEFAULT_TOTP_WINDOW_STEPS, WalStorageConfig};
use crate::error::PilotError;
use crate::storage::{AuthCredentialStore, AuthVerificationOutcome, AuthVerificationRequest};

pub const X_API_KEY_HEADER: HeaderName = HeaderName::from_static("x-api-key");
pub const X_TOTP_TOKEN_HEADER: HeaderName = HeaderName::from_static("x-totp-token");
pub const DEFAULT_HX_AUTH_SCHEME: &str = "hx_api_key_totp";

const MAX_CREDENTIAL_LEN: usize = 512;
const DEFAULT_CHALLENGE: &str = "Bearer realm=\"hx-api\"";

/// 双因子 API Key + TOTP 鉴权策略。
#[derive(Clone, Debug)]
pub struct HxAuthPolicy {
    pub scheme_name: Arc<str>,
    pub api_key_header: String,
    pub allow_bearer_fallback: bool,
    pub totp_header: String,
    pub require_totp: bool,
    pub totp_window_steps: u64,
    pub enforce_endpoint_whitelist: bool,
    pub www_authenticate: HeaderValue,
}

impl Default for HxAuthPolicy {
    fn default() -> Self {
        Self {
            scheme_name: Arc::from(DEFAULT_HX_AUTH_SCHEME),
            api_key_header: X_API_KEY_HEADER.as_str().to_owned(),
            allow_bearer_fallback: true,
            totp_header: X_TOTP_TOKEN_HEADER.as_str().to_owned(),
            require_totp: true,
            totp_window_steps: DEFAULT_TOTP_WINDOW_STEPS,
            enforce_endpoint_whitelist: true,
            www_authenticate: HeaderValue::from_static(DEFAULT_CHALLENGE),
        }
    }
}

impl HxAuthPolicy {
    /// 从 [`WalStorageConfig`] 统一继承 `totp_window_steps`，消除存储配置与鉴权策略窗口漂移。
    pub fn from_storage_config(config: &WalStorageConfig) -> Self {
        Self::default().with_totp_window_steps(config.totp_window_steps)
    }

    pub fn with_scheme_name(mut self, name: impl Into<Arc<str>>) -> Self {
        self.scheme_name = name.into();
        self
    }

    pub fn with_api_key_header(mut self, header: impl Into<String>) -> Self {
        self.api_key_header = header.into();
        self
    }

    pub fn with_allow_bearer_fallback(mut self, allow: bool) -> Self {
        self.allow_bearer_fallback = allow;
        self
    }

    pub fn with_totp_header(mut self, header: impl Into<String>) -> Self {
        self.totp_header = header.into();
        self
    }

    pub fn with_require_totp(mut self, require: bool) -> Self {
        self.require_totp = require;
        self
    }

    pub fn with_totp_window_steps(mut self, steps: u64) -> Self {
        self.totp_window_steps = steps.min(MAX_TOTP_WINDOW_STEPS);
        self
    }

    pub fn with_enforce_endpoint_whitelist(mut self, enforce: bool) -> Self {
        self.enforce_endpoint_whitelist = enforce;
        self
    }

    pub fn with_www_authenticate(mut self, value: HeaderValue) -> Self {
        self.www_authenticate = value;
        self
    }
}

/// 实现 [`kastron::AuthVerifier`] 的双因子 API Key + 原子防重放 TOTP 鉴权器。
///
/// 校验流程通过 [`AuthCredentialStore::verify_and_consume_auth`] 在单一 SQLite 事务内原子闭环：
/// 1. 读取由 `KastronServer` 注入的不可伪造 [`ClientPeerAddr`] 核查来源 IP 封禁状态；
/// 2. 从 `X-API-Key` 或 `Authorization: Bearer <key_id>.<secret>` 解析凭据并拒绝冲突多头；
/// 3. 在同一写事务内完成 API Key 哈希/吊销/版本号校验、端点白名单先检（403 不消耗 TOTP）、
///    窗口全匹配步长 TOTP 防重放消费与失败 IP 自动封禁；
/// 4. 后端过载、写预算超时或锁争用统一返回 `AuthError::ServiceUnavailable`（HTTP `503 + Retry-After`），
///    绝不误降格为 `401`。
#[derive(Clone)]
pub struct HxApiKeyTotpVerifier {
    store: Arc<dyn AuthCredentialStore>,
    policy: HxAuthPolicy,
    clock: UnixClockFn,
}

impl fmt::Debug for HxApiKeyTotpVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HxApiKeyTotpVerifier")
            .field("policy", &self.policy)
            .finish()
    }
}

impl HxApiKeyTotpVerifier {
    pub fn new(store: Arc<dyn AuthCredentialStore>, policy: HxAuthPolicy) -> Self {
        Self {
            store,
            policy,
            clock: default_unix_clock(),
        }
    }

    pub fn with_default_policy(store: Arc<dyn AuthCredentialStore>) -> Self {
        Self::new(store, HxAuthPolicy::default())
    }

    pub fn from_storage_config(
        store: Arc<dyn AuthCredentialStore>,
        config: &WalStorageConfig,
    ) -> Self {
        Self::new(store, HxAuthPolicy::from_storage_config(config))
    }

    pub fn with_clock(mut self, clock: UnixClockFn) -> Self {
        self.clock = clock;
        self
    }

    pub fn policy(&self) -> &HxAuthPolicy {
        &self.policy
    }

    fn unauthenticated(&self, message: &'static str) -> AuthError {
        AuthError::unauthenticated_with_challenge(message, self.policy.www_authenticate.clone())
    }
}

fn extract_single_header<'a>(
    headers: &'a HeaderMap,
    name: &HeaderName,
) -> Result<Option<&'a str>, ()> {
    let mut iter = headers.get_all(name).iter();
    let Some(first) = iter.next() else {
        return Ok(None);
    };
    if iter.next().is_some() {
        return Err(());
    }
    let text = first.to_str().map_err(|_| ())?.trim();
    if text.is_empty() || text.len() > MAX_CREDENTIAL_LEN {
        return Err(());
    }
    Ok(Some(text))
}

fn extract_bearer_credential(headers: &HeaderMap) -> Result<Option<&str>, ()> {
    let Some(raw) = extract_single_header(headers, &header::AUTHORIZATION)? else {
        return Ok(None);
    };
    let mut parts = raw.splitn(2, ' ');
    let scheme = parts.next().unwrap_or_default();
    let token = parts.next().map(str::trim).unwrap_or_default();
    if !scheme.eq_ignore_ascii_case("bearer") || token.is_empty() {
        return Err(());
    }
    Ok(Some(token))
}

fn parse_policy_header_name(raw: &str) -> Result<HeaderName, ()> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("authorization") {
        return Err(());
    }
    HeaderName::from_bytes(trimmed.to_ascii_lowercase().as_bytes()).map_err(|_| ())
}

fn extract_api_key_pair<'a>(
    headers: &'a HeaderMap,
    api_key_header: &HeaderName,
    allow_bearer_fallback: bool,
) -> Result<(&'a str, &'a str), ()> {
    let from_x_header = extract_single_header(headers, api_key_header)?;
    let from_bearer = if allow_bearer_fallback {
        extract_bearer_credential(headers)?
    } else {
        None
    };

    let raw_credential = match (from_x_header, from_bearer) {
        (Some(a), Some(b)) => {
            if a.len() != b.len() || !bool::from(a.as_bytes().ct_eq(b.as_bytes())) {
                return Err(());
            }
            a
        }
        (Some(a), None) => a,
        (None, Some(b)) => b,
        (None, None) => return Err(()),
    };

    if raw_credential
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(());
    }

    let (key_id, secret) = raw_credential.split_once('.').ok_or(())?;
    if key_id.is_empty() || secret.is_empty() {
        return Err(());
    }
    Ok((key_id, secret))
}

fn map_storage_err_to_auth_error(err: PilotError) -> AuthError {
    match err {
        PilotError::Overloaded { retry_after_secs }
        | PilotError::WriteWaitTimeout { retry_after_secs }
        | PilotError::StorageUnavailable {
            retry_after_secs, ..
        } => AuthError::service_unavailable(
            "authentication service temporarily overloaded",
            retry_after_secs,
        ),
        _ => AuthError::service_unavailable("authentication service temporarily unavailable", 1),
    }
}

impl AuthVerifier for HxApiKeyTotpVerifier {
    fn verify<'a>(&'a self, parts: &'a Parts, route_id: &'a RouteId) -> AuthFuture<'a> {
        Box::pin(async move {
            let client_ip = parts
                .extensions
                .get::<ClientPeerAddr>()
                .map(|peer| peer.ip().to_string());

            let credentials = match parse_policy_header_name(&self.policy.api_key_header).and_then(
                |api_key_hdr| {
                    extract_api_key_pair(
                        &parts.headers,
                        &api_key_hdr,
                        self.policy.allow_bearer_fallback,
                    )
                },
            ) {
                Ok((key_id, secret)) => Some((key_id.to_owned(), sha256_bytes(secret.as_bytes()))),
                Err(()) => {
                    // 无来源 IP 上下文时直接快返 401；若存在可信对端 IP 则送入单事务记录失败与封禁。
                    if client_ip.is_none() {
                        return Err(self.unauthenticated("invalid or missing api key"));
                    }
                    None
                }
            };

            let totp_token = match parse_policy_header_name(&self.policy.totp_header)
                .and_then(|totp_hdr| extract_single_header(&parts.headers, &totp_hdr))
            {
                Ok(opt) => opt.map(str::to_owned),
                Err(()) => None,
            };

            let req = AuthVerificationRequest {
                credentials,
                request_path: parts.uri.path().to_owned(),
                totp_token,
                require_totp: self.policy.require_totp,
                totp_window_steps: self.policy.totp_window_steps.min(MAX_TOTP_WINDOW_STEPS),
                enforce_endpoint_whitelist: self.policy.enforce_endpoint_whitelist,
                client_ip,
                now_unix: (self.clock)(),
            };

            let outcome = self
                .store
                .verify_and_consume_auth(&req)
                .await
                .map_err(map_storage_err_to_auth_error)?;

            match outcome {
                AuthVerificationOutcome::Allowed {
                    caller_key,
                    totp_verified,
                } => {
                    // 去抖更新最近使用时间；非关键遥测写入失败不阻断已完成校验的请求。
                    let _ = self
                        .store
                        .touch_key_usage_debounced(&caller_key.key_id)
                        .await;

                    let caller = VerifiedCaller::new(
                        caller_key.subject,
                        Arc::clone(&self.policy.scheme_name),
                    )
                    .with_log_subject(caller_key.key_id.clone())
                    .with_scopes(caller_key.scopes)
                    .with_attribute("key_id", caller_key.key_id)
                    .with_attribute("key_version", caller_key.version.to_string())
                    .with_attribute(
                        "totp_verified",
                        if totp_verified { "true" } else { "false" },
                    )
                    .with_attribute("route_id", route_id.as_str());

                    Ok(caller)
                }
                AuthVerificationOutcome::Unauthenticated { reason } => {
                    Err(self.unauthenticated(reason))
                }
                AuthVerificationOutcome::Forbidden { reason } => Err(AuthError::forbidden(reason)),
                AuthVerificationOutcome::IpBanned { .. } => {
                    Err(AuthError::forbidden("client ip is temporarily banned"))
                }
            }
        })
    }
}
