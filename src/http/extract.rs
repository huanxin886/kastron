use std::ops::{Deref, DerefMut};
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{FromRequest, FromRequestParts, Path, Query, Request};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use http::request::Parts;
use http::{HeaderMap, HeaderValue, StatusCode, header};
use serde::Serialize;
use serde::de::DeserializeOwned;

pub use axum::extract::{FromRef, MatchedPath, OriginalUri, State};

use crate::core::error::KastronError;
use crate::http::body::{
    DEFAULT_MAX_BODY_BYTES, EffectiveBodyLimit, RequestBodyTrackerExt, collect_limited_bytes,
};
use crate::schema::{KastronValidate, ValidationErrors};

/// 受全局与路由级硬上限约束的结构化 JSON 提取器。
///
/// 拒绝裸露 `axum::Json` 默认纯文本错误信息（避免泄露原始输入片段或内部字段结构），
/// 严格按 RFC 9110 §8.3.1 校验唯一 `Content-Type` 媒体类型与参数语法，
/// 并将超限、帧空闲超时、媒体类型不匹配、语法错误与语义错误精确映射为 `KastronError` 两段式响应。
#[derive(Clone, Copy, Debug, Default)]
pub struct ValidJson<T>(pub T);

impl<T> ValidJson<T> {
    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T> Deref for ValidJson<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T> DerefMut for ValidJson<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

fn is_rfc9110_tchar(b: u8) -> bool {
    matches!(
        b,
        b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.'
            | b'^' | b'_' | b'`' | b'|' | b'~' | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z'
    )
}

fn is_valid_token(bytes: &[u8]) -> bool {
    !bytes.is_empty() && bytes.iter().all(|&b| is_rfc9110_tchar(b))
}

/// RFC 6838 §4.2 具体注册媒体类型/子类型命名语法（禁止 `*` 通配符或非字母数字首字符）。
fn is_rfc6838_restricted_name(bytes: &[u8]) -> bool {
    let Some((&first, rest)) = bytes.split_first() else {
        return false;
    };
    if bytes.len() > 127 || !first.is_ascii_alphanumeric() {
        return false;
    }
    rest.iter().all(|&b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'!' | b'#' | b'$' | b'&' | b'-' | b'^' | b'_' | b'.' | b'+'
            )
    })
}

fn trim_ows(mut bytes: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = bytes.split_first() {
        if first == b' ' || first == b'\t' {
            bytes = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = bytes.split_last() {
        if last == b' ' || last == b'\t' {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

fn parse_quoted_string(bytes: &[u8]) -> Option<(Vec<u8>, &[u8])> {
    let rest = bytes.strip_prefix(b"\"")?;
    let mut unescaped = Vec::with_capacity(rest.len());
    let mut i = 0usize;
    while i < rest.len() {
        match rest[i] {
            b'"' => return Some((unescaped, &rest[i + 1..])),
            b'\\' => {
                i += 1;
                if i >= rest.len() {
                    return None;
                }
                let esc = rest[i];
                // RFC 9110 §5.6.4: quoted-pair = "\" ( HTAB / SP / VCHAR / obs-text )
                if !(esc == b'\t' || esc == b' ' || (0x21..=0x7E).contains(&esc) || esc >= 0x80) {
                    return None;
                }
                unescaped.push(esc);
                i += 1;
            }
            b => {
                // qdtext = HTAB / SP / %x21 / %x23-5B / %x5D-7E / obs-text
                if !(b == b'\t'
                    || b == b' '
                    || b == 0x21
                    || (0x23..=0x5B).contains(&b)
                    || (0x5D..=0x7E).contains(&b)
                    || b >= 0x80)
                {
                    return None;
                }
                unescaped.push(b);
                i += 1;
            }
        }
    }
    None
}

/// 按 RFC 9110 §8.3.1 解析并校验唯一 `Content-Type` 是否为合法的 `application/json` 或 `application/*+json`。
pub(crate) fn has_valid_json_content_type(headers: &HeaderMap) -> bool {
    let mut values = headers.get_all(header::CONTENT_TYPE).iter();
    let Some(content_type) = values.next() else {
        return false;
    };
    // 明确拒绝重复 `Content-Type` 头，消除不同解析层选头不一致风险。
    if values.next().is_some() {
        return false;
    }

    let raw = trim_ows(content_type.as_bytes());
    let Some(slash_pos) = raw.iter().position(|&b| b == b'/') else {
        return false;
    };
    let ty = &raw[..slash_pos];
    if !is_rfc6838_restricted_name(ty) || !ty.eq_ignore_ascii_case(b"application") {
        return false;
    }

    let after_slash = &raw[slash_pos + 1..];
    let (subtype, mut params_rest) = match after_slash
        .iter()
        .position(|&b| b == b';' || b == b' ' || b == b'\t')
    {
        Some(idx) => (&after_slash[..idx], &after_slash[idx..]),
        None => (after_slash, &[][..]),
    };

    if !is_rfc6838_restricted_name(subtype) {
        return false;
    }

    let is_json_subtype = if subtype.eq_ignore_ascii_case(b"json") {
        true
    } else if let Some(plus_idx) = subtype.iter().rposition(|&b| b == b'+') {
        let prefix = &subtype[..plus_idx];
        let suffix = &subtype[plus_idx + 1..];
        is_rfc6838_restricted_name(prefix) && suffix.eq_ignore_ascii_case(b"json")
    } else {
        false
    };
    if !is_json_subtype {
        return false;
    }

    // 逐项校验 `; parameter-name=parameter-value`，禁止尾随空分号与未闭合引号。
    loop {
        params_rest = trim_ows(params_rest);
        if params_rest.is_empty() {
            break;
        }
        let Some(after_semi) = params_rest.strip_prefix(b";") else {
            return false;
        };
        let after_semi = trim_ows(after_semi);
        if after_semi.is_empty() {
            return false;
        }
        let Some(eq_pos) = after_semi.iter().position(|&b| b == b'=') else {
            return false;
        };
        let param_name = &after_semi[..eq_pos];
        if !is_valid_token(param_name) {
            return false;
        }

        let val_start = &after_semi[eq_pos + 1..];
        let (param_val_bytes, next_rest) = if val_start.starts_with(b"\"") {
            let Some((val_vec, rem)) = parse_quoted_string(val_start) else {
                return false;
            };
            if !rem.is_empty() && !matches!(rem[0], b';' | b' ' | b'\t') {
                return false;
            }
            if param_name.eq_ignore_ascii_case(b"charset")
                && !val_vec.eq_ignore_ascii_case(b"utf-8")
            {
                return false;
            }
            (None, rem)
        } else {
            let end = val_start
                .iter()
                .position(|&b| b == b';' || b == b' ' || b'\t' == b)
                .unwrap_or(val_start.len());
            let token_val = &val_start[..end];
            if !is_valid_token(token_val) {
                return false;
            }
            (Some(token_val), &val_start[end..])
        };

        if let Some(tv) = param_val_bytes {
            if param_name.eq_ignore_ascii_case(b"charset") && !tv.eq_ignore_ascii_case(b"utf-8") {
                return false;
            }
        }

        params_rest = next_rest;
    }

    true
}

impl<T, S> FromRequest<S> for ValidJson<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = KastronError;

    async fn from_request(req: Request, _state: &S) -> Result<Self, Self::Rejection> {
        if !has_valid_json_content_type(req.headers()) {
            return Err(KastronError::unsupported_media_type(
                "expected valid application/json content-type",
            ));
        }

        let hard_limit = req
            .extensions()
            .get::<EffectiveBodyLimit>()
            .map(|l| l.0)
            .unwrap_or(DEFAULT_MAX_BODY_BYTES);
        let tracker = req
            .extensions()
            .get::<RequestBodyTrackerExt>()
            .map(|ext| Arc::clone(&ext.0));

        let (parts, body) = req.into_parts();
        let bytes = collect_limited_bytes(&parts.headers, body, hard_limit, tracker).await?;

        let value = serde_json::from_slice::<T>(&bytes).map_err(|err| {
            use serde_json::error::Category;
            match err.classify() {
                Category::Syntax | Category::Eof => {
                    KastronError::bad_request("malformed JSON payload")
                }
                Category::Data => {
                    KastronError::unprocessable_entity("invalid JSON payload schema or field types")
                }
                Category::Io => KastronError::bad_request("failed to decode JSON payload"),
            }
        })?;

        Ok(Self(value))
    }
}

/// 在 [`ValidJson`] 严格媒体类型与硬限额基础上自动执行 [`KastronValidate`] 的 JSON 提取器。
///
/// 字段校验失败时统一映射为 `422 Unprocessable Entity`，并在 `error.details.violations`
/// 中携带结构化 [`crate::schema::FieldViolation`] 数组。
#[derive(Clone, Copy, Debug, Default)]
pub struct ValidatedJson<T>(pub T);

impl<T> ValidatedJson<T> {
    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T> Deref for ValidatedJson<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T> DerefMut for ValidatedJson<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl<T, S> FromRequest<S> for ValidatedJson<T>
where
    T: DeserializeOwned + KastronValidate,
    S: Send + Sync,
{
    type Rejection = KastronError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let ValidJson(value) = ValidJson::<T>::from_request(req, state).await?;
        let mut errors = ValidationErrors::new();
        value.validate_with("", &mut errors);
        errors
            .into_result()
            .map_err(ValidationErrors::into_kastron_error)?;
        Ok(Self(value))
    }
}

/// 包装路径参数提取器，将解码或类型不匹配统一映射为两段式 `KastronError` `400 Bad Request`。
#[derive(Clone, Copy, Debug, Default)]
pub struct KastronPath<T>(pub T);

impl<T> KastronPath<T> {
    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T> Deref for KastronPath<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T> DerefMut for KastronPath<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl<T, S> FromRequestParts<S> for KastronPath<T>
where
    T: DeserializeOwned + Send,
    S: Send + Sync,
{
    type Rejection = KastronError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        Path::<T>::from_request_parts(parts, state)
            .await
            .map(|Path(v)| Self(v))
            .map_err(|_| KastronError::bad_request("invalid path parameters"))
    }
}

/// 包装查询参数提取器，将解析失败统一映射为两段式 `KastronError` `400 Bad Request`。
#[derive(Clone, Copy, Debug, Default)]
pub struct KastronQuery<T>(pub T);

impl<T> KastronQuery<T> {
    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T> Deref for KastronQuery<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T> DerefMut for KastronQuery<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl<T, S> FromRequestParts<S> for KastronQuery<T>
where
    T: DeserializeOwned + Send,
    S: Send + Sync,
{
    type Rejection = KastronError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        Query::<T>::from_request_parts(parts, state)
            .await
            .map(|Query(v)| Self(v))
            .map_err(|_| KastronError::bad_request("invalid query parameters"))
    }
}

/// 结构化 JSON 成功响应包装。
#[derive(Clone, Copy, Debug)]
pub struct ApiOk<T> {
    status: StatusCode,
    data: T,
}

impl<T> ApiOk<T> {
    pub fn new(data: T) -> Self {
        Self {
            status: StatusCode::OK,
            data,
        }
    }

    pub fn created(data: T) -> Self {
        Self {
            status: StatusCode::CREATED,
            data,
        }
    }

    pub fn with_status(mut self, status: StatusCode) -> Self {
        self.status = status;
        self
    }

    pub fn into_inner(self) -> T {
        self.data
    }
}

impl<T: Serialize> IntoResponse for ApiOk<T> {
    fn into_response(self) -> Response {
        match serde_json::to_vec(&self.data) {
            Ok(vec) => {
                let mut res = Response::new(Body::from(Bytes::from(vec)));
                *res.status_mut() = self.status;
                res.headers_mut().insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                );
                res
            }
            Err(_) => {
                KastronError::internal("failed to serialize response payload").into_response()
            }
        }
    }
}
