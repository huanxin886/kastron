#[cfg(feature = "auth")]
pub mod api_key;
pub mod revocation;

pub use revocation::RevocationLedger;

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::convert::Infallible;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use axum::body::Body;
use axum::extract::{FromRequestParts, OptionalFromRequestParts, Request};
use axum::response::{IntoResponse, Response};
use http::request::Parts;
use http::{HeaderName, HeaderValue, StatusCode, header};
use tower_service::Service;

use crate::core::error::{
    KastronError, KastronErrorMeta, OriginalHeadBodyExactLen, run_in_sanitized_panic_scope,
};
use crate::core::types::RouteId;
use crate::http::body::{
    EffectiveBodyLimit, HardLimitedRequestBody, RequestBodyTrackerExt,
    parse_and_check_content_length,
};
use crate::http::edge::validation::is_valid_www_authenticate_value;

pub type AuthFuture<'a> =
    Pin<Box<dyn Future<Output = Result<VerifiedCaller, AuthError>> + Send + 'a>>;

/// 路由访问控制策略。
///
/// 故意不实现 `Default`，强制每条路由与自定义 `fallback` 在编译期显式声明公开或受保护策略，
/// 从根源消除因漏配参数导致的意外裸奔接口。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AccessPolicy {
    Public,
    Protected(Arc<str>),
}

impl AccessPolicy {
    pub fn public() -> Self {
        Self::Public
    }

    pub fn protected(scheme: impl Into<Arc<str>>) -> Self {
        Self::Protected(scheme.into())
    }

    pub fn scheme(&self) -> Option<&str> {
        match self {
            Self::Public => None,
            Self::Protected(s) => Some(s),
        }
    }
}

/// 经方法内侧 `AuthGate` 校验通过后注入私有扩展槽的只读调用方身份。
///
/// 提取器仅读取框架私有 `VerifiedCallerExt`，使外层 Tower 中间件向 `Request::extensions`
/// 注入的裸 `VerifiedCaller` 无法伪造通过任何 `Public` 或 `Protected` 路由。
///
/// 为防止自定义验证器把明文凭据或 PII 塞进 `subject` 后意外流入访问日志，
/// 访问日志仅记录通过 [`Self::with_log_subject`] 明确标记的非敏感主体 ID。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedCaller {
    subject: Arc<str>,
    log_subject: Option<Arc<str>>,
    scheme: Arc<str>,
    scopes: Arc<[String]>,
    attributes: Arc<BTreeMap<String, String>>,
}

/// 仅限 crate 内部 `AuthGateService` 写入的已验证身份私有扩展键。
#[derive(Clone, Debug)]
pub(crate) struct VerifiedCallerExt(pub(crate) VerifiedCaller);

impl VerifiedCaller {
    /// 构造默认不自动输出至访问日志的已验证身份；若需在访问日志中记录非敏感主体 ID，
    /// 请显式调用 [`Self::with_log_subject`]。
    pub fn new(subject: impl Into<Arc<str>>, scheme: impl Into<Arc<str>>) -> Self {
        Self {
            subject: subject.into(),
            log_subject: None,
            scheme: scheme.into(),
            scopes: Arc::from([]),
            attributes: Arc::new(BTreeMap::new()),
        }
    }

    /// 显式绑定经审查的非敏感可记录主体 ID，供 `kastron::access` 白名单日志使用。
    pub fn with_log_subject(mut self, log_subject: impl Into<Arc<str>>) -> Self {
        self.log_subject = Some(log_subject.into());
        self
    }

    /// 显式禁止在访问日志中输出任何主体标识。
    pub fn redact_log_subject(mut self) -> Self {
        self.log_subject = None;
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

    pub fn with_attribute(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        Arc::make_mut(&mut self.attributes).insert(key.into(), value.into());
        self
    }

    pub fn subject(&self) -> &str {
        &self.subject
    }

    pub fn log_subject(&self) -> Option<&str> {
        self.log_subject.as_deref()
    }

    #[cfg(feature = "logging")]
    pub(crate) fn log_subject_arc(&self) -> Option<Arc<str>> {
        self.log_subject.clone()
    }

    pub fn scheme(&self) -> &str {
        &self.scheme
    }

    pub fn scopes(&self) -> &[String] {
        &self.scopes
    }

    pub fn has_scope(&self, scope: &str) -> bool {
        self.scopes.iter().any(|s| s == scope)
    }

    pub fn attribute(&self, key: &str) -> Option<&str> {
        self.attributes.get(key).map(String::as_str)
    }
}

impl<S: Send + Sync> FromRequestParts<S> for VerifiedCaller {
    type Rejection = KastronError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<VerifiedCallerExt>()
            .map(|ext| ext.0.clone())
            .ok_or_else(|| KastronError::unauthorized("verified caller required"))
    }
}

impl<S: Send + Sync> OptionalFromRequestParts<S> for VerifiedCaller {
    type Rejection = Infallible;

    async fn from_request_parts(
        parts: &mut Parts,
        _state: &S,
    ) -> Result<Option<Self>, Self::Rejection> {
        Ok(parts
            .extensions
            .get::<VerifiedCallerExt>()
            .map(|ext| ext.0.clone()))
    }
}

fn sanitize_challenge(challenge: HeaderValue) -> HeaderValue {
    if is_valid_www_authenticate_value(&challenge) {
        challenge
    } else {
        HeaderValue::from_static("Bearer")
    }
}

/// 鉴权拒绝原因，由 `AuthGate` 在读取请求体之前短路转为 `401`（必带合法 `WWW-Authenticate`）、
/// `403` 或后端过载/不可用时的 `503 Service Unavailable + Retry-After` 响应。
#[derive(Clone, Debug)]
pub enum AuthError {
    Unauthenticated {
        message: String,
        www_authenticate: HeaderValue,
    },
    Forbidden {
        message: String,
    },
    ServiceUnavailable {
        message: Cow<'static, str>,
        retry_after_secs: u64,
    },
}

impl AuthError {
    /// 创建 `401 Unauthenticated` 错误，默认携带符合 RFC 9110 §15.5.2 的 `WWW-Authenticate: Bearer`。
    pub fn unauthenticated(message: impl Into<String>) -> Self {
        Self::Unauthenticated {
            message: message.into(),
            www_authenticate: HeaderValue::from_static("Bearer"),
        }
    }

    pub fn bearer_challenge(message: impl Into<String>) -> Self {
        Self::unauthenticated(message)
    }

    pub fn unauthenticated_with_challenge(
        message: impl Into<String>,
        challenge: HeaderValue,
    ) -> Self {
        Self::Unauthenticated {
            message: message.into(),
            www_authenticate: sanitize_challenge(challenge),
        }
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::Forbidden {
            message: message.into(),
        }
    }

    /// 创建 `503 Service Unavailable` 鉴权后端暂不可用错误，并强制携带至少 `1s` 的 `Retry-After`。
    pub fn service_unavailable(
        message: impl Into<Cow<'static, str>>,
        retry_after_secs: u64,
    ) -> Self {
        Self::ServiceUnavailable {
            message: message.into(),
            retry_after_secs: retry_after_secs.max(1),
        }
    }

    pub(crate) fn into_kastron_error(self) -> KastronError {
        match self {
            Self::Unauthenticated {
                message,
                www_authenticate,
            } => KastronError::unauthorized(message)
                .with_www_authenticate(sanitize_challenge(www_authenticate)),
            Self::Forbidden { message } => KastronError::forbidden(message),
            Self::ServiceUnavailable {
                message,
                retry_after_secs,
            } => {
                let retry_after = HeaderValue::from_str(&retry_after_secs.max(1).to_string())
                    .unwrap_or_else(|_| HeaderValue::from_static("1"));
                KastronError::service_unavailable(message)
                    .with_code("auth_service_unavailable")
                    .with_retry_after(retry_after)
            }
        }
    }
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unauthenticated { message, .. } => write!(f, "unauthenticated: {message}"),
            Self::Forbidden { message } => write!(f, "forbidden: {message}"),
            Self::ServiceUnavailable {
                message,
                retry_after_secs,
            } => write!(
                f,
                "service unavailable: {message} (retry after {retry_after_secs}s)"
            ),
        }
    }
}

impl std::error::Error for AuthError {}

/// 核心窄鉴权验证器接口。
///
/// 签名仅接收只读 `&Parts` 与 `&RouteId`，在类型层面保证验证器不可能提前消费或污染请求体流。
pub trait AuthVerifier: Send + Sync + 'static {
    fn verify<'a>(&'a self, parts: &'a Parts, route_id: &'a RouteId) -> AuthFuture<'a>;
}

#[derive(Clone)]
enum TokenEntry {
    Active(VerifiedCaller),
    Forbidden(String),
}

/// 供单元测试与最小示例验证鉴权闭环的内存静态令牌验证器。
#[derive(Clone)]
pub struct StaticTokenVerifier {
    scheme_name: Arc<str>,
    header_name: HeaderName,
    prefix: Option<Arc<str>>,
    tokens: Arc<HashMap<String, TokenEntry>>,
}

impl fmt::Debug for StaticTokenVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StaticTokenVerifier")
            .field("scheme_name", &self.scheme_name)
            .field("header_name", &self.header_name)
            .field("has_prefix", &self.prefix.is_some())
            .field("token_count", &self.tokens.len())
            .field("tokens", &"<redacted>")
            .finish()
    }
}

impl StaticTokenVerifier {
    pub fn bearer(scheme_name: impl Into<Arc<str>>) -> Self {
        Self {
            scheme_name: scheme_name.into(),
            header_name: header::AUTHORIZATION,
            prefix: Some(Arc::from("Bearer ")),
            tokens: Arc::new(HashMap::new()),
        }
    }

    pub fn header(scheme_name: impl Into<Arc<str>>, header_name: HeaderName) -> Self {
        Self {
            scheme_name: scheme_name.into(),
            header_name,
            prefix: None,
            tokens: Arc::new(HashMap::new()),
        }
    }

    pub fn with_token(mut self, token: impl Into<String>, subject: impl Into<Arc<str>>) -> Self {
        let subject_arc: Arc<str> = subject.into();
        let caller = VerifiedCaller::new(Arc::clone(&subject_arc), Arc::clone(&self.scheme_name))
            .with_log_subject(subject_arc);
        Arc::make_mut(&mut self.tokens).insert(token.into(), TokenEntry::Active(caller));
        self
    }

    pub fn with_caller(mut self, token: impl Into<String>, caller: VerifiedCaller) -> Self {
        Arc::make_mut(&mut self.tokens).insert(token.into(), TokenEntry::Active(caller));
        self
    }

    pub fn with_forbidden_token(
        mut self,
        token: impl Into<String>,
        reason: impl Into<String>,
    ) -> Self {
        Arc::make_mut(&mut self.tokens).insert(token.into(), TokenEntry::Forbidden(reason.into()));
        self
    }

    fn challenge(&self) -> HeaderValue {
        if self.header_name == header::AUTHORIZATION && self.prefix.as_deref() == Some("Bearer ") {
            HeaderValue::from_static("Bearer")
        } else {
            HeaderValue::from_str(&self.scheme_name)
                .ok()
                .filter(is_valid_www_authenticate_value)
                .unwrap_or_else(|| HeaderValue::from_static("Bearer"))
        }
    }

    fn make_unauth(&self, msg: &'static str) -> AuthError {
        AuthError::Unauthenticated {
            message: msg.to_owned(),
            www_authenticate: self.challenge(),
        }
    }
}

impl AuthVerifier for StaticTokenVerifier {
    fn verify<'a>(&'a self, parts: &'a Parts, _route_id: &'a RouteId) -> AuthFuture<'a> {
        Box::pin(async move {
            let Some(raw_val) = parts.headers.get(&self.header_name) else {
                return Err(self.make_unauth("missing authentication credentials"));
            };
            let Ok(raw_str) = raw_val.to_str() else {
                return Err(self.make_unauth("malformed authentication credentials"));
            };

            let token = if let Some(prefix) = self.prefix.as_deref() {
                // RFC 9110 §11.1：认证 scheme 名称大小写不敏感（如 `bearer <token>` 与 `Bearer <token>`）。
                if raw_str.len() < prefix.len()
                    || !raw_str[..prefix.len()].eq_ignore_ascii_case(prefix)
                {
                    return Err(self.make_unauth("invalid authentication scheme"));
                }
                raw_str[prefix.len()..].trim()
            } else {
                raw_str.trim()
            };

            if token.is_empty() {
                return Err(self.make_unauth("empty authentication token"));
            }

            match self.tokens.get(token) {
                Some(TokenEntry::Active(caller)) => Ok(caller.clone()),
                Some(TokenEntry::Forbidden(reason)) => Err(AuthError::forbidden(reason.clone())),
                None => Err(self.make_unauth("invalid or expired authentication token")),
            }
        })
    }
}

#[derive(Clone)]
pub(crate) enum CompiledAccess {
    Public,
    Protected {
        scheme: Arc<str>,
        verifier: Arc<dyn AuthVerifier>,
    },
}

/// 路由鉴权门卫绑定元数据；关闭 `logging` 特性时在物理结构上完全移除 `path_template`，保证零分配零引用计数开销。
#[derive(Clone)]
pub(crate) struct AuthGateBinding {
    pub(crate) route_id: RouteId,
    #[cfg(feature = "logging")]
    pub(crate) path_template: Arc<str>,
    pub(crate) effective_body_limit: usize,
    pub(crate) access: CompiledAccess,
    pub(crate) revocation_ledger: Option<RevocationLedger>,
}

/// 绑定在每个 HTTP Method 分支内侧的鉴权与硬限额门卫服务。
#[derive(Clone)]
pub(crate) struct AuthGateService<S> {
    binding: AuthGateBinding,
    inner: S,
}

impl<S> AuthGateService<S> {
    pub(crate) fn new(binding: AuthGateBinding, inner: S) -> Self {
        Self { binding, inner }
    }
}

impl<S> Service<Request> for AuthGateService<S>
where
    S: Service<Request, Response = Response, Error = Infallible> + Clone + Send + 'static,
    S::Future: Send + 'static,
{
    type Response = Response;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Response, Infallible>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: Request) -> Self::Future {
        let binding = self.binding.clone();
        let mut inner = self.inner.clone();

        Box::pin(async move {
            let (mut parts, body) = req.into_parts();
            let is_head_method = parts.method == http::Method::HEAD;
            parts.extensions.remove::<VerifiedCallerExt>();
            parts.extensions.remove::<VerifiedCaller>();
            parts.extensions.insert(binding.route_id.clone());
            parts
                .extensions
                .insert(EffectiveBodyLimit(binding.effective_body_limit));

            #[cfg(feature = "logging")]
            let log_ctx = parts
                .extensions
                .get::<crate::logging::RequestLogContextExt>()
                .map(|ext| Arc::clone(&ext.0));
            #[cfg(feature = "logging")]
            if let Some(ctx) = &log_ctx {
                ctx.record_matched_route(
                    binding.route_id.clone(),
                    Arc::clone(&binding.path_template),
                );
            }

            if let CompiledAccess::Protected { scheme, verifier } = &binding.access {
                match verifier.verify(&parts, &binding.route_id).await {
                    Ok(caller) => {
                        // 同时按路由注册的鉴权域键与验证器产出的 caller.scheme() 核查版本外共享墓碑，
                        // 彻底封堵验证器内部别名与路由 scheme 不一致导致的吊销绕过。
                        if binding.revocation_ledger.as_ref().is_some_and(|ledger| {
                            ledger.is_caller_revoked_for_scheme(Some(scheme.as_ref()), &caller)
                        }) {
                            drop(body);
                            return Ok(AuthError::unauthenticated("credential has been revoked")
                                .into_kastron_error()
                                .into_response());
                        }
                        #[cfg(feature = "logging")]
                        if let Some(ctx) = &log_ctx {
                            if let Some(log_id) = caller.log_subject_arc() {
                                ctx.record_caller_subject(log_id);
                            }
                        }
                        parts.extensions.insert(VerifiedCallerExt(caller));
                    }
                    Err(auth_err) => {
                        drop(body);
                        return Ok(auth_err.into_kastron_error().into_response());
                    }
                }
            }

            let tracker = parts
                .extensions
                .get::<RequestBodyTrackerExt>()
                .map(|ext| Arc::clone(&ext.0));

            // 鉴权通过后在进入任何 Handler 提取器前统一预检定长 `Content-Length`。
            if let Err(err) =
                parse_and_check_content_length(&parts.headers, binding.effective_body_limit)
            {
                if err.status() == StatusCode::PAYLOAD_TOO_LARGE {
                    if let Some(t) = tracker.as_ref() {
                        t.mark_limit_exceeded();
                    }
                }
                drop(body);
                return Ok(err.into_response());
            }

            let guarded_body = Body::new(HardLimitedRequestBody::new(
                body,
                binding.effective_body_limit,
                tracker.clone(),
            ));
            let req = Request::from_parts(parts, guarded_body);
            let mut res = inner.call(req).await?;

            // 若原生提取器或 Handler 在响应头提交前已触发硬上限/读超时，强制映射为结构化 `413` / `408`。
            if let Some(t) = tracker.as_ref() {
                if t.is_limit_exceeded() {
                    let already_413 = res
                        .extensions()
                        .get::<KastronErrorMeta>()
                        .is_some_and(|m| m.status == StatusCode::PAYLOAD_TOO_LARGE);
                    if !already_413 {
                        return Ok(KastronError::payload_too_large(
                            "request payload exceeds maximum allowed size",
                        )
                        .into_response());
                    }
                } else if t.is_idle_timeout() {
                    let already_408 = res
                        .extensions()
                        .get::<KastronErrorMeta>()
                        .is_some_and(|m| m.status == StatusCode::REQUEST_TIMEOUT);
                    if !already_408 {
                        return Ok(KastronError::request_timeout("request body read timed out")
                            .into_response());
                    }
                }
            }

            // 在 Axum `RouteFuture` 提前将 HEAD 响应体替换为空体之前，于脱敏作用域内记录原始 Body 是否具备已知精确长度。
            if is_head_method && res.extensions().get::<KastronErrorMeta>().is_none() {
                use http_body::Body as _;
                match run_in_sanitized_panic_scope(|| res.body().size_hint().exact()) {
                    Ok(exact_opt) => {
                        res.extensions_mut()
                            .insert(OriginalHeadBodyExactLen(exact_opt));
                    }
                    Err(()) => {
                        let _ = run_in_sanitized_panic_scope(move || drop(res));
                        return Ok(KastronError::internal("internal server error").into_response());
                    }
                }
            }

            Ok(res)
        })
    }
}
