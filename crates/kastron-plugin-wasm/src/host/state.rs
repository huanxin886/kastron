use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use tokio::time::Instant;
use wasmtime::component::{WasmList, WasmStr};
use wasmtime::{AsContextMut, Result as WasmtimeResult, StoreContextMut};

use crate::config::{PluginCapabilities, WasmResourceLimits, validate_kv_key};
use crate::error::WasmError;
use crate::host::cancellation::CombinedCancellation;
use crate::host::headers::sanitize_host_http_headers;
use crate::host::network::{
    DnsResolver, ValidatedHttpTarget, normalize_http_url, validate_resolved_addrs,
};
use crate::host::provider::{HostHttpRequest, HostIoError, HostIoProvider};
use crate::limits::{HostBudgetTracker, InvocationLimiter};
use crate::runtime::bindings::{
    LowerHeader, LowerHostError, LowerHostHttpResponse, RawHostHttpRequest, RawLogLevel,
    RawWitHeader,
};

/// 插件通过宿主 `log` 接口输出的日志级别。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PluginLogLevel {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
}

impl From<RawLogLevel> for PluginLogLevel {
    fn from(value: RawLogLevel) -> Self {
        match value {
            RawLogLevel::Trace => Self::Trace,
            RawLogLevel::Debug => Self::Debug,
            RawLogLevel::Info => Self::Info,
            RawLogLevel::Warn => Self::Warn,
            RawLogLevel::Error => Self::Error,
        }
    }
}

/// 单条由宿主采集并受配额约束的插件日志记录。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PluginLogEntry {
    pub level: PluginLogLevel,
    pub message: String,
}

/// 每调用独立的 Wasmtime `Store` 状态。
///
/// 该结构体随单次请求创建并在调用结束或取消时立即销毁，保证跨请求零状态残留。
pub(crate) struct InvocationState {
    pub(crate) limiter: InvocationLimiter,
    pub(crate) budget: HostBudgetTracker,
    pub(crate) capabilities: Arc<PluginCapabilities>,
    pub(crate) host_io: Arc<dyn HostIoProvider>,
    pub(crate) dns_resolver: Arc<dyn DnsResolver>,
    pub(crate) limits: WasmResourceLimits,
    pub(crate) deadline: Instant,
    pub(crate) cancel: CombinedCancellation,
    pub(crate) logs: Vec<PluginLogEntry>,
    pub(crate) cancelled_in_host: bool,
    pub(crate) timed_out_in_host: bool,
}

impl InvocationState {
    pub(crate) fn new(
        limits: WasmResourceLimits,
        capabilities: Arc<PluginCapabilities>,
        host_io: Arc<dyn HostIoProvider>,
        dns_resolver: Arc<dyn DnsResolver>,
        deadline: Instant,
        cancel: CombinedCancellation,
    ) -> Self {
        let limiter = InvocationLimiter::from_limits(&limits);
        let budget = HostBudgetTracker::from_limits(&limits);
        Self {
            limiter,
            budget,
            capabilities,
            host_io,
            dns_resolver,
            limits,
            deadline,
            cancel,
            logs: Vec::new(),
            cancelled_in_host: false,
            timed_out_in_host: false,
        }
    }

    pub(crate) fn effective_io_deadline(&self) -> Instant {
        let now = Instant::now();
        let per_call = now + self.limits.host_io_call_timeout;
        if per_call < self.deadline {
            per_call
        } else {
            self.deadline
        }
    }
}

fn map_budget_error(err: WasmError) -> LowerHostError {
    match err {
        WasmError::HostQuotaExceeded { resource } => {
            LowerHostError::QuotaExceeded(format!("host quota exceeded: {resource}"))
        }
        other => LowerHostError::UpstreamFailed(other.to_string()),
    }
}

fn map_host_io_error(err: HostIoError) -> LowerHostError {
    match err {
        HostIoError::PermissionDenied(msg) => LowerHostError::PermissionDenied(msg),
        HostIoError::QuotaExceeded(msg) => LowerHostError::QuotaExceeded(msg),
        HostIoError::InvalidArgument(msg) => LowerHostError::InvalidArgument(msg),
        HostIoError::Timeout => LowerHostError::Timeout,
        HostIoError::Cancelled => LowerHostError::Cancelled,
        HostIoError::UpstreamFailed(msg) => LowerHostError::UpstreamFailed(msg),
    }
}

/// 零堆分配预检并提取 `WasmList<RawWitHeader>`：在向宿主堆拷贝任何字段前校验条数、总字节与剩余分配预算。
pub(crate) fn read_checked_wit_headers(
    mut store: StoreContextMut<'_, InvocationState>,
    list: &WasmList<RawWitHeader>,
    max_headers: usize,
    max_header_bytes: usize,
    extra_bytes_to_reserve: usize,
) -> Result<(Vec<(String, String)>, usize), WitHeaderReadError> {
    let count = list.len();
    if count > max_headers {
        return Err(WitHeaderReadError::TooManyHeaders {
            count,
            max: max_headers,
        });
    }

    let remaining_alloc = store.data().budget.remaining_host_alloc_bytes();
    if extra_bytes_to_reserve > remaining_alloc {
        return Err(WitHeaderReadError::HostAllocExceeded);
    }

    // 第一阶段：逐元素借用切片累加总字节，不分配宿主 Vec/String，彻底封死指针别名 OOM 放大。
    let mut total_bytes = 0usize;
    for idx in 0..count {
        let raw = list
            .get(&mut store, idx)
            .ok_or(WitHeaderReadError::InvalidEncoding)?
            .map_err(|_| WitHeaderReadError::InvalidEncoding)?;
        let name_len = raw
            .name
            .to_str(&store)
            .map_err(|_| WitHeaderReadError::InvalidEncoding)?
            .len();
        let value_len = raw
            .value
            .to_str(&store)
            .map_err(|_| WitHeaderReadError::InvalidEncoding)?
            .len();
        total_bytes = total_bytes
            .saturating_add(name_len)
            .saturating_add(value_len);
        if total_bytes > max_header_bytes {
            return Err(WitHeaderReadError::HeaderBytesExceeded {
                size: total_bytes,
                max: max_header_bytes,
            });
        }
        if total_bytes.saturating_add(extra_bytes_to_reserve) > remaining_alloc {
            return Err(WitHeaderReadError::HostAllocExceeded);
        }
    }

    // 第二阶段：确认所有头总字节均在上限与宿主配额内，再拷贝出有界宿主 Vec。
    let mut out = Vec::with_capacity(count);
    for idx in 0..count {
        let raw = list
            .get(&mut store, idx)
            .ok_or(WitHeaderReadError::InvalidEncoding)?
            .map_err(|_| WitHeaderReadError::InvalidEncoding)?;
        let name = raw
            .name
            .to_str(&store)
            .map_err(|_| WitHeaderReadError::InvalidEncoding)?
            .into_owned();
        let value = raw
            .value
            .to_str(&store)
            .map_err(|_| WitHeaderReadError::InvalidEncoding)?
            .into_owned();
        out.push((name, value));
    }

    Ok((out, total_bytes))
}

#[derive(Debug)]
pub(crate) enum WitHeaderReadError {
    TooManyHeaders { count: usize, max: usize },
    HeaderBytesExceeded { size: usize, max: usize },
    HostAllocExceeded,
    InvalidEncoding,
}

/// 零堆分配预检 `host-api.log` 异步宿主实现。
pub(crate) async fn host_log_impl(
    mut store: StoreContextMut<'_, InvocationState>,
    level: RawLogLevel,
    message: WasmStr,
) -> WasmtimeResult<(Result<(), LowerHostError>,)> {
    if !store.data().capabilities.allow_log {
        return Ok((Err(LowerHostError::PermissionDenied(
            "log capability is not granted".to_string(),
        )),));
    }

    let msg_owned = {
        let borrowed = match message.to_str(&store) {
            Ok(s) => s,
            Err(_) => {
                return Ok((Err(LowerHostError::InvalidArgument(
                    "invalid utf-8 in log message".to_string(),
                )),));
            }
        };
        let msg_len = borrowed.len();
        let budget = &store.data().budget;
        if !budget.can_charge_log(msg_len) {
            return Ok((Err(LowerHostError::QuotaExceeded(
                "host quota exceeded: log".to_string(),
            )),));
        }
        if !budget.can_charge_alloc(msg_len) {
            return Ok((Err(LowerHostError::QuotaExceeded(
                "host quota exceeded: host_alloc_bytes".to_string(),
            )),));
        }
        borrowed.into_owned()
    };

    let state = store.data_mut();
    if let Err(err) = state.budget.try_charge_log(msg_owned.len()) {
        return Ok((Err(map_budget_error(err)),));
    }
    if let Err(err) = state.budget.try_charge_alloc(msg_owned.len()) {
        return Ok((Err(map_budget_error(err)),));
    }
    state.logs.push(PluginLogEntry {
        level: PluginLogLevel::from(level),
        message: msg_owned,
    });
    Ok((Ok(()),))
}

/// 零堆分配预检 `host-api.kv-get` 异步宿主实现。
pub(crate) async fn host_kv_get_impl(
    mut store: StoreContextMut<'_, InvocationState>,
    key: WasmStr,
) -> WasmtimeResult<(Result<Option<Vec<u8>>, LowerHostError>,)> {
    // 在复制任何键字节前先零拷贝借用校验规范语法、前缀权限、取消状态与配额。
    let key_owned = {
        let borrowed = match key.to_str(&store) {
            Ok(s) => s,
            Err(_) => {
                return Ok((Err(LowerHostError::InvalidArgument(
                    "invalid utf-8 in kv key".to_string(),
                )),));
            }
        };
        if let Err(reason) = validate_kv_key(&borrowed) {
            return Ok((Err(LowerHostError::InvalidArgument(reason.to_string())),));
        }
        let state = store.data();
        if !state.capabilities.is_kv_key_allowed(&borrowed) {
            return Ok((Err(LowerHostError::PermissionDenied(
                "kv key prefix is not granted".to_string(),
            )),));
        }
        if state.cancel.is_cancelled() {
            store.data_mut().cancelled_in_host = true;
            return Ok((Err(LowerHostError::Cancelled),));
        }
        if Instant::now() >= state.deadline {
            store.data_mut().timed_out_in_host = true;
            return Ok((Err(LowerHostError::Timeout),));
        }
        if !state.budget.can_charge_io_call() {
            return Ok((Err(LowerHostError::QuotaExceeded(
                "host quota exceeded: host_io_calls".to_string(),
            )),));
        }
        if !state.budget.can_charge_alloc(borrowed.len()) {
            return Ok((Err(LowerHostError::QuotaExceeded(
                "host quota exceeded: host_alloc_bytes".to_string(),
            )),));
        }
        borrowed.into_owned()
    };

    let state = store.data_mut();
    let _handle = match state.budget.acquire_handle() {
        Ok(h) => h,
        Err(err) => return Ok((Err(map_budget_error(err)),)),
    };
    if let Err(err) = state.budget.try_charge_io_call() {
        return Ok((Err(map_budget_error(err)),));
    }
    if let Err(err) = state.budget.try_charge_alloc(key_owned.len()) {
        return Ok((Err(map_budget_error(err)),));
    }

    let max_value_bytes = state
        .limits
        .max_response_body_bytes
        .min(state.budget.remaining_host_alloc_bytes());
    let io_deadline = state.effective_io_deadline();
    let host_io = Arc::clone(&state.host_io);
    let outcome = tokio::select! {
        biased;
        () = state.cancel.cancelled() => {
            state.cancelled_in_host = true;
            return Ok((Err(LowerHostError::Cancelled),));
        }
        () = tokio::time::sleep_until(io_deadline) => {
            if Instant::now() >= state.deadline {
                state.timed_out_in_host = true;
            }
            return Ok((Err(LowerHostError::Timeout),));
        }
        res = host_io.kv_get(&key_owned, max_value_bytes) => match res {
            Ok(val) => val,
            Err(err) => return Ok((Err(map_host_io_error(err)),)),
        },
    };

    match outcome {
        None => Ok((Ok(None),)),
        Some(bytes) => {
            if bytes.len() > max_value_bytes {
                return Ok((Err(LowerHostError::QuotaExceeded(
                    "kv value exceeds max response or host allocation budget".to_string(),
                )),));
            }
            if let Err(err) = state.budget.try_charge_alloc(bytes.len()) {
                return Ok((Err(map_budget_error(err)),));
            }
            Ok((Ok(Some(bytes.to_vec())),))
        }
    }
}

/// 零堆分配预检 `host-api.http-call` 异步宿主实现（DNS 解析前先扣句柄/调用次数/分配预算）。
pub(crate) async fn host_http_call_impl(
    mut store: StoreContextMut<'_, InvocationState>,
    req: RawHostHttpRequest,
) -> WasmtimeResult<(Result<LowerHostHttpResponse, LowerHostError>,)> {
    // 1. O(1) 零堆分配检查体长度与头数量，第一时间阻断指针别名 OOM 放大。
    let (max_req_body, max_headers, max_header_bytes) = {
        let limits = &store.data().limits;
        (
            limits.max_request_body_bytes,
            limits.max_headers,
            limits.max_header_bytes,
        )
    };
    let body_len = req.body.len();
    if body_len > max_req_body {
        return Ok((Err(LowerHostError::QuotaExceeded(
            "host http request body exceeds limit".to_string(),
        )),));
    }
    if req.headers.len() > max_headers {
        return Ok((Err(LowerHostError::QuotaExceeded(
            "host http header count exceeded".to_string(),
        )),));
    }

    // 2. 零拷贝借用校验 URL、主机/默认端口白名单与 HTTP 方法。
    let (normalized, method) = {
        let url_borrowed = match req.url.to_str(&store) {
            Ok(s) => s,
            Err(_) => {
                return Ok((Err(LowerHostError::InvalidArgument(
                    "invalid utf-8 in host http url".to_string(),
                )),));
            }
        };
        let normalized = match normalize_http_url(&url_borrowed) {
            Ok(n) => n,
            Err(reason) => return Ok((Err(LowerHostError::InvalidArgument(reason.to_string())),)),
        };
        if !store
            .data()
            .capabilities
            .is_http_url_allowed(&normalized.normalized_url)
        {
            return Ok((Err(LowerHostError::PermissionDenied(
                "target http host or port is not granted".to_string(),
            )),));
        }

        let method_borrowed = match req.method.to_str(&store) {
            Ok(s) => s,
            Err(_) => {
                return Ok((Err(LowerHostError::InvalidArgument(
                    "invalid utf-8 in host http method".to_string(),
                )),));
            }
        };
        let trimmed_method = method_borrowed.trim();
        if trimmed_method.len() > 32 {
            return Ok((Err(LowerHostError::InvalidArgument(
                "invalid http method".to_string(),
            )),));
        }
        let method = match http::Method::from_bytes(trimmed_method.as_bytes()) {
            Ok(m) => m,
            Err(_) => {
                return Ok((Err(LowerHostError::InvalidArgument(
                    "invalid http method".to_string(),
                )),));
            }
        };
        if method == http::Method::CONNECT || method == http::Method::TRACE {
            return Ok((Err(LowerHostError::PermissionDenied(
                "http method is not allowed".to_string(),
            )),));
        }
        (normalized, method)
    };

    // 3. 零堆分配两阶段检查并提取请求头（先算总字节再拷贝）。
    let base_alloc = normalized.normalized_url.len().saturating_add(body_len);
    let (raw_headers, _raw_hdr_bytes) = match read_checked_wit_headers(
        store.as_context_mut(),
        &req.headers,
        max_headers,
        max_header_bytes,
        base_alloc,
    ) {
        Ok(res) => res,
        Err(WitHeaderReadError::TooManyHeaders { .. }) => {
            return Ok((Err(LowerHostError::QuotaExceeded(
                "host http header count exceeded".to_string(),
            )),));
        }
        Err(WitHeaderReadError::HeaderBytesExceeded { .. }) => {
            return Ok((Err(LowerHostError::QuotaExceeded(
                "host http header bytes exceeded".to_string(),
            )),));
        }
        Err(WitHeaderReadError::HostAllocExceeded) => {
            return Ok((Err(LowerHostError::QuotaExceeded(
                "host quota exceeded: host_alloc_bytes".to_string(),
            )),));
        }
        Err(WitHeaderReadError::InvalidEncoding) => {
            return Ok((Err(LowerHostError::InvalidArgument(
                "invalid utf-8 in host http headers".to_string(),
            )),));
        }
    };

    let sanitized_headers =
        match sanitize_host_http_headers(&raw_headers, max_headers, max_header_bytes) {
            Ok(h) => h,
            Err(msg) => return Ok((Err(LowerHostError::InvalidArgument(msg.to_string())),)),
        };

    let req_alloc = normalized
        .normalized_url
        .len()
        .saturating_add(body_len)
        .saturating_add(
            sanitized_headers
                .iter()
                .map(|(k, v)| k.len().saturating_add(v.len()))
                .fold(0usize, usize::saturating_add),
        );

    if store.data().cancel.is_cancelled() {
        store.data_mut().cancelled_in_host = true;
        return Ok((Err(LowerHostError::Cancelled),));
    }
    if Instant::now() >= store.data().deadline {
        store.data_mut().timed_out_in_host = true;
        return Ok((Err(LowerHostError::Timeout),));
    }

    // 4. 在发起任何 DNS 解析之前即扣除句柄、I/O 次数与分配预算，防止无限触发宿主 DNS 查询。
    if !store.data().budget.can_charge_io_call() {
        return Ok((Err(LowerHostError::QuotaExceeded(
            "host quota exceeded: host_io_calls".to_string(),
        )),));
    }
    if !store.data().budget.can_charge_alloc(req_alloc) {
        return Ok((Err(LowerHostError::QuotaExceeded(
            "host quota exceeded: host_alloc_bytes".to_string(),
        )),));
    }
    let body_bytes = Bytes::copy_from_slice(req.body.as_le_slice(&store));

    let state = store.data_mut();
    let _handle = match state.budget.acquire_handle() {
        Ok(h) => h,
        Err(err) => return Ok((Err(map_budget_error(err)),)),
    };
    if let Err(err) = state.budget.try_charge_io_call() {
        return Ok((Err(map_budget_error(err)),));
    }
    if let Err(err) = state.budget.try_charge_alloc(req_alloc) {
        return Ok((Err(map_budget_error(err)),));
    }

    let io_deadline = state.effective_io_deadline();

    // 5. 字面 IP 直接按策略校验，域名经异步 DNS 解析并逐一核验全部返回 IP，杜绝 SSRF 与 DNS Rebinding。
    let resolved_addrs = if let Ok(literal_ip) = normalized.host.parse::<IpAddr>() {
        vec![SocketAddr::new(literal_ip, normalized.port)]
    } else {
        let resolver = Arc::clone(&state.dns_resolver);
        tokio::select! {
            biased;
            () = state.cancel.cancelled() => {
                state.cancelled_in_host = true;
                return Ok((Err(LowerHostError::Cancelled),));
            }
            () = tokio::time::sleep_until(io_deadline) => {
                if Instant::now() >= state.deadline {
                    state.timed_out_in_host = true;
                }
                return Ok((Err(LowerHostError::Timeout),));
            }
            res = resolver.resolve(&normalized.host, normalized.port) => match res {
                Ok(addrs) => addrs,
                Err(err) => return Ok((Err(map_host_io_error(err)),)),
            },
        }
    };

    if let Err(reason) = validate_resolved_addrs(&resolved_addrs, state.capabilities.http_policy) {
        return Ok((Err(LowerHostError::PermissionDenied(reason.to_string())),));
    }

    let max_response_bytes = state
        .limits
        .max_response_body_bytes
        .min(state.budget.remaining_host_alloc_bytes());
    let target = ValidatedHttpTarget {
        normalized_url: normalized.normalized_url.clone(),
        scheme: normalized.scheme,
        host: normalized.host,
        port: normalized.port,
        resolved_addrs,
        follow_redirects: state.capabilities.http_policy.allow_redirects,
    };
    let host_req = HostHttpRequest {
        method: method.as_str().to_string(),
        url: normalized.normalized_url,
        target,
        headers: sanitized_headers,
        body: body_bytes,
        max_response_bytes,
    };

    let host_io = Arc::clone(&state.host_io);
    let resp = tokio::select! {
        biased;
        () = state.cancel.cancelled() => {
            state.cancelled_in_host = true;
            return Ok((Err(LowerHostError::Cancelled),));
        }
        () = tokio::time::sleep_until(io_deadline) => {
            if Instant::now() >= state.deadline {
                state.timed_out_in_host = true;
            }
            return Ok((Err(LowerHostError::Timeout),));
        }
        res = host_io.http_call(host_req) => match res {
            Ok(resp) => resp,
            Err(err) => return Ok((Err(map_host_io_error(err)),)),
        },
    };

    if !(200..=599).contains(&resp.status) {
        return Ok((Err(LowerHostError::UpstreamFailed(
            "upstream returned invalid http status code".to_string(),
        )),));
    }
    if resp.body.len() > max_response_bytes {
        return Ok((Err(LowerHostError::QuotaExceeded(
            "host http response body exceeds limit".to_string(),
        )),));
    }
    if resp.headers.len() > state.limits.max_headers {
        return Ok((Err(LowerHostError::QuotaExceeded(
            "host http response header count exceeds limit".to_string(),
        )),));
    }
    let resp_header_bytes: usize = resp
        .headers
        .iter()
        .map(|(k, v)| k.len().saturating_add(v.len()))
        .fold(0usize, usize::saturating_add);
    if resp_header_bytes > state.limits.max_header_bytes {
        return Ok((Err(LowerHostError::QuotaExceeded(
            "host http response header bytes exceed limit".to_string(),
        )),));
    }

    let resp_alloc = resp.body.len().saturating_add(resp_header_bytes);
    if let Err(err) = state.budget.try_charge_alloc(resp_alloc) {
        return Ok((Err(map_budget_error(err)),));
    }

    Ok((Ok(LowerHostHttpResponse {
        status: resp.status,
        headers: resp
            .headers
            .into_iter()
            .map(|(name, value)| LowerHeader { name, value })
            .collect(),
        body: resp.body.to_vec(),
    }),))
}

/// `host-api.now-unix-ms` 异步宿主实现（未授权 `allow_clock` 时固定返回 `0`）。
pub(crate) async fn host_now_unix_ms_impl(
    store: StoreContextMut<'_, InvocationState>,
) -> WasmtimeResult<(u64,)> {
    if !store.data().capabilities.allow_clock {
        return Ok((0,));
    }
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    Ok((now_ms,))
}
