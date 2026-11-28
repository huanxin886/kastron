//! 宿主 I/O 边界拦截器（`BoundaryEnforcingHostIoProvider`）。
//!
//! 对齐 M7 裁决语义与 M6 执行语义（闭合 Critical #2 + High #7）：
//! - `kv_get` 严格按 `/` 路径段边界匹配（`kv_key_matches_boundary_prefix`），阻断获准 `tenant/a`
//!   越权读取相邻命名空间 `tenant/ab`；
//! - `http_call` 强制禁止 `follow_redirects == true`，并按 `(scheme, host, port)` 二次复核
//!   `is_http_target_allowed_by_plan`。

use std::sync::Arc;

use bytes::Bytes;
use kastron_plugin_wasm::{
    HostHttpRequest, HostHttpResponse, HostIoError, HostIoFuture, HostIoProvider,
    PluginCapabilities,
};

use crate::ceiling::{is_http_target_allowed_by_plan, kv_key_matches_boundary_prefix};

/// 包装底层 `HostIoProvider` 并按已批准部署计划强制执行 KV 段边界与出站 HTTP 目标策略。
pub struct BoundaryEnforcingHostIoProvider {
    inner: Arc<dyn HostIoProvider>,
    allowed_kv_prefixes: Vec<String>,
    allow_host_http: bool,
    allowed_http_hosts: Vec<String>,
}

impl BoundaryEnforcingHostIoProvider {
    pub fn new(inner: Arc<dyn HostIoProvider>, capabilities: &PluginCapabilities) -> Self {
        Self {
            inner,
            allowed_kv_prefixes: capabilities.allowed_kv_prefixes.clone(),
            allow_host_http: capabilities.allow_host_http,
            allowed_http_hosts: capabilities.allowed_http_hosts.clone(),
        }
    }
}

impl HostIoProvider for BoundaryEnforcingHostIoProvider {
    fn kv_get<'a>(
        &'a self,
        key: &'a str,
        max_value_bytes: usize,
    ) -> HostIoFuture<'a, Option<Bytes>> {
        let allowed = self
            .allowed_kv_prefixes
            .iter()
            .any(|prefix| kv_key_matches_boundary_prefix(key, prefix));
        if !allowed {
            return Box::pin(async {
                Err(HostIoError::PermissionDenied(
                    "kv key is outside approved boundary prefix".to_string(),
                ))
            });
        }
        self.inner.kv_get(key, max_value_bytes)
    }

    fn http_call(&self, req: HostHttpRequest) -> HostIoFuture<'_, HostHttpResponse> {
        if !self.allow_host_http {
            return Box::pin(async {
                Err(HostIoError::PermissionDenied(
                    "outbound host http is disabled by deployment plan".to_string(),
                ))
            });
        }
        if req.target.follow_redirects {
            return Box::pin(async {
                Err(HostIoError::PermissionDenied(
                    "outbound http redirects are forbidden by deployment policy".to_string(),
                ))
            });
        }
        let target_allowed = is_http_target_allowed_by_plan(
            &req.target.scheme,
            &req.target.host,
            req.target.port,
            &self.allowed_http_hosts,
        );
        if !target_allowed {
            return Box::pin(async {
                Err(HostIoError::PermissionDenied(
                    "outbound http scheme/host/port is outside approved deployment plan"
                        .to_string(),
                ))
            });
        }
        self.inner.http_call(req)
    }
}
