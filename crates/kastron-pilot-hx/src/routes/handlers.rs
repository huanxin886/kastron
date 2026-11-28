use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use kastron::{
    ApiOk, ClientPeerAddr, KastronError, KastronPath, KastronQuery, KastronResult, State,
    ValidatedJson, VerifiedCaller,
};
use subtle::ConstantTimeEq;

use crate::error::{PilotError, StorageErrorKind};
use crate::routes::schemas::{
    CreateSessionRequest, EchoCallerInfo, EchoData, EchoRequest, EchoResponse,
    EndpointDetailResponse, EndpointInfoView, EndpointListData, EndpointListResponse,
    SessionCreateData, SessionCreateResponse, SessionRevokeData, SessionRevokeResponse,
    SessionValidateData, SessionValidateResponse, WalHealthEnvelope, WalHealthResponse, YiyanData,
    YiyanQuery, YiyanResponse,
};
use crate::routes::{
    PATH_ECHO, PATH_HEALTH_WAL, PATH_SESSION_CREATE, PATH_SESSION_REVOKE, PATH_SESSION_VALIDATE,
    PATH_YIYAN, PilotState,
};
use crate::storage::hash_session_token;

pub const X_HX_SESSION_HEADER: HeaderName = HeaderName::from_static("x-hx-session");

const MAX_TAG_CHARS: usize = 64;
const MAX_SESSION_TOKEN_LEN: usize = 256;
const CACHE_CONTROL_PRIVATE_NO_STORE: &str = "private, no-store";
const LOCAL_TEST_PEER_IP: &str = "local-test";

fn private_no_store_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(CACHE_CONTROL_PRIVATE_NO_STORE),
    );
    headers
}

fn no_store_err(err: KastronError) -> (HeaderMap, KastronError) {
    (private_no_store_headers(), err)
}

/// 仅从内核 TCP accept 边界注入的不可伪造 [`ClientPeerAddr`] 提取来源 IP。
///
/// 严禁读取客户端自报的 `x-client-id` 或未验证代理头作为限流主体；仅在无 TCP 连接的进程内单测回退固定标识。
fn resolve_trusted_peer_ip(peer: Option<ClientPeerAddr>) -> String {
    match peer {
        Some(addr) => addr.ip().to_string(),
        None => LOCAL_TEST_PEER_IP.to_owned(),
    }
}

/// 使用 OS CSPRNG 签发不可伪造的匿名会话主体标识（`anon:<32位小写hex>`）。
fn generate_anonymous_subject() -> Result<String, KastronError> {
    let mut entropy = [0u8; 16];
    getrandom::getrandom(&mut entropy).map_err(|_| {
        PilotError::storage_internal(StorageErrorKind::EntropyUnavailable).into_kastron_error()
    })?;
    let mut subject = String::with_capacity(5 + 32);
    subject.push_str("anon:");
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for byte in entropy {
        subject.push(HEX[(byte >> 4) as usize] as char);
        subject.push(HEX[(byte & 0x0f) as usize] as char);
    }
    Ok(subject)
}

fn build_session_cookie_header(
    cookie_name: &str,
    token_value: &str,
    max_age_secs: u64,
    secure: bool,
) -> Result<HeaderValue, KastronError> {
    let secure_attr = if secure { "; Secure" } else { "" };
    let raw = format!(
        "{cookie_name}={token_value}; HttpOnly{secure_attr}; SameSite=Lax; Path=/; Max-Age={max_age_secs}"
    );
    HeaderValue::from_str(&raw)
        .map_err(|_| KastronError::internal("failed to format session cookie header"))
}

fn extract_cookie_value<'a>(
    headers: &'a HeaderMap,
    cookie_name: &str,
) -> Result<Option<&'a str>, ()> {
    let mut found: Option<&'a str> = None;
    for header_val in headers.get_all(header::COOKIE) {
        let Ok(raw) = header_val.to_str() else {
            return Err(());
        };
        for part in raw.split(';') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Some((name, value)) = trimmed.split_once('=') else {
                continue;
            };
            if name.trim() == cookie_name {
                let token = value.trim();
                if token.is_empty() || token.len() > MAX_SESSION_TOKEN_LEN {
                    return Err(());
                }
                if let Some(prev) = found {
                    // 同一请求携带重复会话 Cookie 且值不一致时直接拒收，消除解析歧义。
                    if prev.len() != token.len()
                        || !bool::from(prev.as_bytes().ct_eq(token.as_bytes()))
                    {
                        return Err(());
                    }
                } else {
                    found = Some(token);
                }
            }
        }
    }
    Ok(found)
}

fn extract_header_session_token(headers: &HeaderMap) -> Result<Option<&str>, ()> {
    let mut iter = headers.get_all(&X_HX_SESSION_HEADER).iter();
    let Some(first) = iter.next() else {
        return Ok(None);
    };
    if iter.next().is_some() {
        return Err(());
    }
    let text = first.to_str().map_err(|_| ())?.trim();
    if text.is_empty() || text.len() > MAX_SESSION_TOKEN_LEN {
        return Err(());
    }
    Ok(Some(text))
}

/// 从 `Cookie` 或显式 `x-hx-session` 提取令牌；同时存在时要求定长逐字节一致。
fn extract_session_token<'a>(
    headers: &'a HeaderMap,
    cookie_name: &str,
) -> Result<&'a str, KastronError> {
    let from_cookie = extract_cookie_value(headers, cookie_name)
        .map_err(|()| KastronError::unauthorized("invalid session cookie"))?;
    let from_header = extract_header_session_token(headers)
        .map_err(|()| KastronError::unauthorized("invalid session header"))?;

    let token = match (from_cookie, from_header) {
        (Some(a), Some(b)) => {
            if a.len() != b.len() || !bool::from(a.as_bytes().ct_eq(b.as_bytes())) {
                return Err(KastronError::unauthorized(
                    "conflicting session credentials",
                ));
            }
            a
        }
        (Some(a), None) => a,
        (None, Some(b)) => b,
        (None, None) => return Err(KastronError::unauthorized("missing session token")),
    };

    if token
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(KastronError::unauthorized("malformed session token"));
    }

    Ok(token)
}

fn normalize_detail_path(raw: &str) -> Result<String, KastronError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 256
        || trimmed.contains("..")
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(KastronError::bad_request("invalid endpoint path parameter"));
    }
    if trimmed.starts_with('/') {
        Ok(trimmed.to_owned())
    } else {
        Ok(format!("/{trimmed}"))
    }
}

/// 路由 1：`GET /api/v1/example/yiyan`（公开，基于不可伪造对端 IP 原子限流 + 纯内存指标计次）。
pub(crate) async fn handle_yiyan(
    State(state): State<PilotState>,
    peer: Option<ClientPeerAddr>,
    KastronQuery(query): KastronQuery<YiyanQuery>,
) -> KastronResult<(StatusCode, HeaderMap, Bytes)> {
    let encode = query.encode.as_deref().unwrap_or("json");
    if encode != "json" && encode != "text" {
        state.record_metric_hit(PATH_YIYAN, false);
        return Err(KastronError::bad_request(
            "encode must be either 'json' or 'text'",
        ));
    }
    if let (Some(min_len), Some(max_len)) = (query.min_length, query.max_length) {
        if min_len > max_len {
            state.record_metric_hit(PATH_YIYAN, false);
            return Err(KastronError::bad_request(
                "min_length must not exceed max_length",
            ));
        }
    }

    let peer_ip = resolve_trusted_peer_ip(peer);
    let scope_key = format!("yiyan:{peer_ip}");
    let cfg = state.route_config();
    let decision = state
        .rate_limit_store()
        .check_and_consume(
            &scope_key,
            cfg.yiyan_rate_limit_per_window,
            cfg.yiyan_rate_limit_window_secs,
        )
        .await
        .map_err(|err| {
            state.record_metric_hit(PATH_YIYAN, false);
            err.into_kastron_error()
        })?;

    if !decision.allowed {
        state.record_metric_hit(PATH_YIYAN, false);
        return Err(PilotError::rate_limited(decision.retry_after_secs).into_kastron_error());
    }

    let Some(quote) = state
        .yiyan()
        .select(query.c.as_deref(), query.min_length, query.max_length)
    else {
        state.record_metric_hit(PATH_YIYAN, false);
        return Err(KastronError::not_found(
            "no quote matched the requested filter",
        ));
    };

    state.record_metric_hit(PATH_YIYAN, true);

    let mut resp_headers = HeaderMap::new();
    if encode == "text" {
        resp_headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        );
        return Ok((
            StatusCode::OK,
            resp_headers,
            Bytes::from(quote.text.clone()),
        ));
    }

    let payload = YiyanResponse {
        success: true,
        data: YiyanData {
            id: quote.id,
            text: quote.text.clone(),
            category: quote.category.clone(),
            from: quote.from.clone(),
            length: quote.char_len,
            release: cfg.release_tag.clone(),
        },
    };
    let body = serde_json::to_vec(&payload)
        .map_err(|_| KastronError::internal("failed to serialize yiyan response"))?;
    resp_headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    Ok((StatusCode::OK, resp_headers, Bytes::from(body)))
}

/// 路由 2：`POST /api/v1/example/echo`（受 API Key + 原子防重放 TOTP 保护）。
pub(crate) async fn handle_echo(
    State(state): State<PilotState>,
    caller: VerifiedCaller,
    ValidatedJson(req): ValidatedJson<EchoRequest>,
) -> KastronResult<ApiOk<EchoResponse>> {
    if req
        .tags
        .iter()
        .any(|tag| tag.chars().count() > MAX_TAG_CHARS)
    {
        state.record_metric_hit(PATH_ECHO, false);
        return Err(KastronError::unprocessable_entity(
            "each tag must be at most 64 characters",
        ));
    }

    let echoed = std::iter::repeat_n(req.message.as_str(), usize::from(req.repeat))
        .collect::<Vec<_>>()
        .join(" ");

    state.record_metric_hit(PATH_ECHO, true);

    let caller_info = EchoCallerInfo {
        subject: caller.subject().to_owned(),
        scheme: caller.scheme().to_owned(),
        key_id: caller.attribute("key_id").map(str::to_owned),
        scopes: caller.scopes().to_vec(),
    };
    Ok(ApiOk::new(EchoResponse {
        success: true,
        message: "ok".to_owned(),
        data: EchoData {
            echoed,
            repeat: req.repeat,
            tags: req.tags,
            release: state.route_config().release_tag.clone(),
            caller: caller_info,
        },
    }))
}

/// 路由 3a：`GET /api/v1/info/list`（彻底零写放大：不记入 `MetricsStore`，仅只读查询目录与统计）。
pub(crate) async fn handle_info_list(
    State(state): State<PilotState>,
) -> KastronResult<ApiOk<EndpointListResponse>> {
    let items = state
        .catalog_store()
        .list_public_endpoints()
        .await
        .map_err(PilotError::into_kastron_error)?;

    let mut views = Vec::with_capacity(items.len());
    for item in items {
        let metrics = state
            .metrics_store()
            .get_metrics(&item.path)
            .await
            .map_err(PilotError::into_kastron_error)?;
        views.push(EndpointInfoView::from_catalog_and_metrics(item, metrics));
    }

    let total = views.len();
    Ok(ApiOk::new(EndpointListResponse {
        success: true,
        data: EndpointListData {
            total,
            release: state.route_config().release_tag.clone(),
            items: views,
        },
    }))
}

/// 路由 3b：`GET /api/v1/info/detail/{*path}`（彻底零写放大：不记入 `MetricsStore`，隐藏非公开端点）。
pub(crate) async fn handle_info_detail(
    State(state): State<PilotState>,
    KastronPath(raw_path): KastronPath<String>,
) -> KastronResult<ApiOk<EndpointDetailResponse>> {
    let normalized = normalize_detail_path(&raw_path)?;

    let detail = state
        .catalog_store()
        .get_endpoint_detail(&normalized)
        .await
        .map_err(PilotError::into_kastron_error)?;

    let Some(item) = detail.filter(|item| item.is_public && item.enabled) else {
        return Err(KastronError::not_found("endpoint metadata not found"));
    };

    let metrics = state
        .metrics_store()
        .get_metrics(&item.path)
        .await
        .map_err(PilotError::into_kastron_error)?;

    Ok(ApiOk::new(EndpointDetailResponse {
        success: true,
        data: EndpointInfoView::from_catalog_and_metrics(item, metrics),
    }))
}

/// 路由 4：`POST /api/v1/session/create`（基于可信 IP 限流与封禁校验、OS CSPRNG 签发匿名主体、仅存哈希、全响应 `no-store`）。
pub(crate) async fn handle_session_create(
    State(state): State<PilotState>,
    peer: Option<ClientPeerAddr>,
    body_res: Result<ValidatedJson<CreateSessionRequest>, KastronError>,
) -> Result<(HeaderMap, ApiOk<SessionCreateResponse>), (HeaderMap, KastronError)> {
    let peer_ip = resolve_trusted_peer_ip(peer);

    if let Ok(true) = state.session_store().is_ip_banned(&peer_ip).await {
        state.record_metric_hit(PATH_SESSION_CREATE, false);
        return Err(no_store_err(KastronError::forbidden(
            "client IP is temporarily banned",
        )));
    }

    let cfg = state.route_config();
    let scope_key = format!("session_create:{peer_ip}");
    let decision = state
        .rate_limit_store()
        .check_and_consume(
            &scope_key,
            cfg.session_create_rate_limit_per_window,
            cfg.session_create_rate_limit_window_secs,
        )
        .await
        .map_err(|err| {
            state.record_metric_hit(PATH_SESSION_CREATE, false);
            no_store_err(err.into_kastron_error())
        })?;
    if !decision.allowed {
        state.record_metric_hit(PATH_SESSION_CREATE, false);
        return Err(no_store_err(
            PilotError::rate_limited(decision.retry_after_secs).into_kastron_error(),
        ));
    }

    let ValidatedJson(req) = match body_res {
        Ok(v) => v,
        Err(err) => {
            state.record_metric_hit(PATH_SESSION_CREATE, false);
            return Err(no_store_err(err));
        }
    };

    let subject = generate_anonymous_subject().map_err(|err| {
        state.record_metric_hit(PATH_SESSION_CREATE, false);
        no_store_err(err)
    })?;
    let ttl_secs = req.ttl_secs.unwrap_or(cfg.default_session_ttl_secs);

    let created = state
        .session_store()
        .create_session(&subject, &req.payload, ttl_secs)
        .await
        .map_err(|err| {
            state.record_metric_hit(PATH_SESSION_CREATE, false);
            no_store_err(err.into_kastron_error())
        })?;

    let mut headers = private_no_store_headers();
    let cookie_val = build_session_cookie_header(
        &cfg.session_cookie_name,
        &created.raw_token,
        ttl_secs,
        cfg.secure_cookie,
    )
    .map_err(|err| {
        state.record_metric_hit(PATH_SESSION_CREATE, false);
        no_store_err(err)
    })?;
    headers.insert(header::SET_COOKIE, cookie_val);

    state.record_metric_hit(PATH_SESSION_CREATE, true);
    Ok((
        headers,
        ApiOk::created(SessionCreateResponse {
            success: true,
            data: SessionCreateData {
                subject: created.user_id,
                expires_at_unix: created.expires_at_unix,
                ttl_secs,
            },
        }),
    ))
}

/// 路由 5a：`GET /api/v1/session/validate`（按 SHA-256 哈希校验并刷新，成功与失败均附 `private, no-store`）。
pub(crate) async fn handle_session_validate(
    State(state): State<PilotState>,
    headers: HeaderMap,
) -> Result<(HeaderMap, ApiOk<SessionValidateResponse>), (HeaderMap, KastronError)> {
    let raw_token = match extract_session_token(&headers, &state.route_config().session_cookie_name)
    {
        Ok(token) => token,
        Err(err) => {
            state.record_metric_hit(PATH_SESSION_VALIDATE, false);
            return Err(no_store_err(err));
        }
    };

    let token_hash = hash_session_token(raw_token);
    let record = state
        .session_store()
        .validate_and_touch_session(token_hash)
        .await
        .map_err(|err| {
            state.record_metric_hit(PATH_SESSION_VALIDATE, false);
            no_store_err(err.into_kastron_error())
        })?;

    let Some(session) = record else {
        state.record_metric_hit(PATH_SESSION_VALIDATE, false);
        return Err(no_store_err(KastronError::unauthorized(
            "invalid or expired session",
        )));
    };

    state.record_metric_hit(PATH_SESSION_VALIDATE, true);
    Ok((
        private_no_store_headers(),
        ApiOk::new(SessionValidateResponse {
            success: true,
            data: SessionValidateData::from(session),
        }),
    ))
}

/// 路由 5b：`POST /api/v1/session/revoke`（吊销会话并清除 Cookie，成功与失败均附 `private, no-store`）。
pub(crate) async fn handle_session_revoke(
    State(state): State<PilotState>,
    headers: HeaderMap,
) -> Result<(HeaderMap, ApiOk<SessionRevokeResponse>), (HeaderMap, KastronError)> {
    let cfg = state.route_config();
    let raw_token = match extract_session_token(&headers, &cfg.session_cookie_name) {
        Ok(token) => token,
        Err(err) => {
            state.record_metric_hit(PATH_SESSION_REVOKE, false);
            return Err(no_store_err(err));
        }
    };

    let token_hash = hash_session_token(raw_token);
    let revoked = state
        .session_store()
        .revoke_session(token_hash)
        .await
        .map_err(|err| {
            state.record_metric_hit(PATH_SESSION_REVOKE, false);
            no_store_err(err.into_kastron_error())
        })?;

    if !revoked {
        state.record_metric_hit(PATH_SESSION_REVOKE, false);
        return Err(no_store_err(KastronError::unauthorized(
            "session not found or already revoked",
        )));
    }

    let mut resp_headers = private_no_store_headers();
    let clear_cookie =
        build_session_cookie_header(&cfg.session_cookie_name, "", 0, cfg.secure_cookie).map_err(
            |err| {
                state.record_metric_hit(PATH_SESSION_REVOKE, false);
                no_store_err(err)
            },
        )?;
    resp_headers.insert(header::SET_COOKIE, clear_cookie);

    state.record_metric_hit(PATH_SESSION_REVOKE, true);
    Ok((
        resp_headers,
        ApiOk::new(SessionRevokeResponse {
            success: true,
            data: SessionRevokeData { revoked: true },
        }),
    ))
}

/// 路由 6：`GET /api/v1/health/wal`（受保护运维健康接口，严格脱敏禁止泄漏文件路径）。
pub(crate) async fn handle_health_wal(
    State(state): State<PilotState>,
    _caller: VerifiedCaller,
) -> KastronResult<(HeaderMap, ApiOk<WalHealthEnvelope>)> {
    let snap = state.storage().wal_health();
    state.record_metric_hit(PATH_HEALTH_WAL, true);
    Ok((
        private_no_store_headers(),
        ApiOk::new(WalHealthEnvelope {
            success: true,
            data: WalHealthResponse::from_snapshot(snap, state.route_config().release_tag.clone()),
        }),
    ))
}
