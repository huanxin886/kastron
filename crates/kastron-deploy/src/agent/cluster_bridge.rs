//! 受控集群桥接（`DeployWorkerHandler`）。
//!
//! 严守 M7 C3 边界：不修改 `crates/kastron-cluster` 任何控制帧或线协议代码，
//! 直接复用既有 `WorkerHandler` 业务数据流，将可选的受控部署管理路径路由到 `DeployAgent::apply_deploy_cancellable`，
//! 其余业务路径按最长段边界前缀匹配路由到 `DeployAgent::invoke_module_with_deadline`。
//!
//! 安全加固（Medium #5）：
//! - 分流前严格拒绝畸形/歧义路径（`..`、`.`、`//`、`\\`、控制字符、百分比编码穿越 `%2e`/`%2f`/`%5c`/`%00`）；
//! - 保留完整管理前缀命名空间，管理端点及其任意子路径绝不跌落至任何宽业务前缀；
//! - 将 `WorkerRequestContext::cancelled()` 透传至部署入口与业务执行；
//! - 所有对外错误响应仅输出稳定错误码与通用脱敏文案，绝不回显本地路径或内部诊断细节。

use std::sync::Arc;

use bytes::Bytes;
use kastron_cluster::{
    WorkerHandler, WorkerHandlerFuture, WorkerRequestContext, WorkerTunnelRequest,
    WorkerTunnelResponse,
};
use kastron_plugin_wasm::{CancellationToken, WasmInvokeInput};

use crate::agent::controller::DeployAgent;
use crate::agent::types::DeployRequest;
use crate::error::{DeployError, DeployResult};
use crate::trust::DeploymentScope;

/// 默认受控部署管理端点路径。
pub const DEFAULT_DEPLOY_ENDPOINT_PATH: &str = "/__kastron_deploy/apply";

/// `DeployWorkerHandler` 路由与传输配额配置。
#[derive(Clone, Debug)]
pub struct DeployWorkerHandlerConfig {
    /// 可选的受控部署管理端点路径（`None` 表示禁用经隧道触发部署，仅处理业务流量）。
    pub deploy_endpoint_path: Option<String>,
    /// 业务路径前缀到 `DeploymentScope` 的映射表（按前缀长度降序执行边界安全匹配）。
    pub routes: Vec<(String, DeploymentScope)>,
    /// 部署管理端点允许接收的最大 JSON 载荷字节数（防超大请求体放大内存）。
    pub max_deploy_body_bytes: usize,
}

impl DeployWorkerHandlerConfig {
    pub fn new() -> Self {
        Self {
            deploy_endpoint_path: Some(DEFAULT_DEPLOY_ENDPOINT_PATH.to_string()),
            routes: Vec::new(),
            max_deploy_body_bytes: 16 * 1024 * 1024,
        }
    }

    pub fn with_deploy_endpoint(mut self, path: Option<String>) -> Self {
        self.deploy_endpoint_path = path;
        self
    }

    pub fn with_route(mut self, prefix: impl Into<String>, scope: DeploymentScope) -> Self {
        self.routes.push((prefix.into(), scope));
        self
    }

    pub fn with_max_deploy_body_bytes(mut self, max_bytes: usize) -> Self {
        self.max_deploy_body_bytes = max_bytes;
        self
    }

    pub fn validate(&self) -> DeployResult<()> {
        if let Some(path) = &self.deploy_endpoint_path {
            validate_safe_request_path(path).map_err(|reason| {
                DeployError::InvalidConfig(format!("invalid deploy_endpoint_path: {reason}"))
            })?;
            if path == "/" {
                return Err(DeployError::InvalidConfig(
                    "deploy_endpoint_path cannot be `/`".to_string(),
                ));
            }
        }
        if self.max_deploy_body_bytes < 1024 {
            return Err(DeployError::InvalidConfig(
                "max_deploy_body_bytes must be >= 1024".to_string(),
            ));
        }
        for (prefix, scope) in &self.routes {
            validate_safe_request_path(prefix).map_err(|reason| {
                DeployError::InvalidConfig(format!("invalid route prefix `{prefix}`: {reason}"))
            })?;
            scope.validate()?;
        }
        Ok(())
    }
}

impl Default for DeployWorkerHandlerConfig {
    fn default() -> Self {
        Self::new()
    }
}

/// 将 `kastron-cluster` 的 `WorkerHandler` 桥接到本地 `DeployAgent` 与代际隔离 `WasmRuntime`。
pub struct DeployWorkerHandler {
    agent: Arc<DeployAgent>,
    deploy_endpoint_path: Option<String>,
    routes: Vec<(String, DeploymentScope)>,
    max_deploy_body_bytes: usize,
}

impl DeployWorkerHandler {
    pub fn new(agent: Arc<DeployAgent>, config: DeployWorkerHandlerConfig) -> DeployResult<Self> {
        config.validate()?;
        let mut routes = config.routes;
        // 最长前缀优先，相同长度按字典序稳定排列。
        routes.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
        Ok(Self {
            agent,
            deploy_endpoint_path: config.deploy_endpoint_path,
            routes,
            max_deploy_body_bytes: config.max_deploy_body_bytes,
        })
    }

    fn match_business_scope(&self, path: &str) -> Option<&DeploymentScope> {
        for (prefix, scope) in &self.routes {
            if path_matches_prefix(path, prefix) {
                return Some(scope);
            }
        }
        None
    }

    async fn handle_deploy_request(
        &self,
        mut ctx: WorkerRequestContext,
        req: WorkerTunnelRequest,
    ) -> WorkerTunnelResponse {
        if !req.method.eq_ignore_ascii_case("POST") {
            return json_error(405, "method_not_allowed", "deploy endpoint requires POST");
        }
        if req.body.len() > self.max_deploy_body_bytes {
            return json_error(413, "payload_too_large", "deploy request payload too large");
        }
        let deploy_req: DeployRequest = match serde_json::from_slice(&req.body) {
            Ok(parsed) => parsed,
            Err(_) => {
                return json_error(400, "invalid_deploy_payload", "malformed deploy request");
            }
        };

        let cancel_token = CancellationToken::new();
        let apply_fut = self
            .agent
            .apply_deploy_cancellable(deploy_req, Some(cancel_token.signal()));
        tokio::pin!(apply_fut);

        let result = loop {
            tokio::select! {
                biased;
                res = &mut apply_fut => break res,
                _reason = ctx.cancelled(), if !cancel_token.is_cancelled() => {
                    // 通知编译/探活中止，但继续等待 `apply_fut` 结束以确保临界区或回滚落盘干净收敛。
                    cancel_token.cancel();
                }
            }
        };

        match result {
            Ok(receipt) => match serde_json::to_vec(&receipt) {
                Ok(body) => WorkerTunnelResponse::ok(Bytes::from(body))
                    .with_header("content-type", "application/json"),
                Err(_) => json_error(
                    500,
                    "receipt_serialization_failed",
                    "failed to encode deploy receipt",
                ),
            },
            Err(err) => deploy_error_response(&err),
        }
    }

    async fn handle_business_request(
        &self,
        scope: &DeploymentScope,
        mut ctx: WorkerRequestContext,
        req: WorkerTunnelRequest,
    ) -> WorkerTunnelResponse {
        if !self.agent.is_scope_active(scope) {
            return json_error(
                503,
                "module_unavailable",
                "deployment module is unavailable",
            );
        }

        let cancel_token = CancellationToken::new();
        let mut input = WasmInvokeInput::new(req.method, req.path)
            .with_headers(req.headers)
            .with_body(req.body)
            .with_cancellation(cancel_token.signal());
        if let Some(query) = req.query {
            input = input.with_query(query);
        }
        if let Some(caller) = req.caller {
            input = input.with_caller(caller.subject, caller.scheme);
        }
        let remaining = ctx.remaining_timeout();
        if !remaining.is_zero() {
            input = input.with_timeout(remaining);
        }

        let deadline = ctx.deadline();
        let invoke_fut = self
            .agent
            .invoke_module_with_deadline(scope, input, deadline);
        tokio::pin!(invoke_fut);

        let result = tokio::select! {
            biased;
            res = &mut invoke_fut => res,
            _reason = ctx.cancelled() => {
                cancel_token.cancel();
                return json_error(499, "request_cancelled", "upstream tunnel request cancelled");
            }
        };

        match result {
            Ok(output) => {
                let mut resp =
                    WorkerTunnelResponse::with_status(output.status.as_u16(), output.body);
                for (name, value) in &output.headers {
                    if let Ok(val_str) = value.to_str() {
                        resp.headers
                            .push((name.as_str().to_string(), val_str.to_string()));
                    }
                }
                resp
            }
            Err(_) => {
                if !self.agent.is_scope_active(scope) {
                    return json_error(
                        503,
                        "module_unavailable",
                        "deployment module is unavailable",
                    );
                }
                json_error(502, "wasm_invocation_failed", "module execution failed")
            }
        }
    }
}

impl WorkerHandler for DeployWorkerHandler {
    fn handle(
        &self,
        ctx: WorkerRequestContext,
        req: WorkerTunnelRequest,
    ) -> WorkerHandlerFuture<'_> {
        Box::pin(async move {
            // 分流前硬拦截畸形与歧义路径，绝不允许穿透至管理端点或业务路由。
            if validate_safe_request_path(&req.path).is_err() {
                return json_error(400, "invalid_request_path", "ambiguous or invalid path");
            }

            // 保留完整管理命名空间：管理路径及其子路径永不落入宽业务前缀（如 `/`）。
            if let Some(endpoint) = &self.deploy_endpoint_path {
                if req.path == *endpoint {
                    return self.handle_deploy_request(ctx, req).await;
                }
                if path_matches_prefix(&req.path, endpoint) {
                    return json_error(
                        404,
                        "admin_route_not_found",
                        "unknown deploy management endpoint",
                    );
                }
            }

            if let Some(scope) = self.match_business_scope(&req.path).cloned() {
                return self.handle_business_request(&scope, ctx, req).await;
            }
            json_error(404, "route_not_found", "no deployment route matches path")
        })
    }
}

/// 严格校验入站或配置路径，拦截路径穿越、重复斜杠、反斜杠、控制字符及百分比编码穿越序列。
pub(crate) fn validate_safe_request_path(path: &str) -> Result<(), &'static str> {
    if path.is_empty() || !path.starts_with('/') {
        return Err("path must start with `/`");
    }
    if path.contains("//")
        || path.contains('\\')
        || path.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("path contains ambiguous separator or control character");
    }
    for segment in path.split('/').skip(1) {
        if segment == "." || segment == ".." {
            return Err("path contains dot segment");
        }
    }
    let lower = path.to_ascii_lowercase();
    if lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
        || lower.contains("%00")
    {
        return Err("path contains forbidden percent-encoded traversal sequence");
    }
    Ok(())
}

fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    if prefix == "/" {
        return path.starts_with('/');
    }
    if prefix.ends_with('/') {
        return path.starts_with(prefix);
    }
    match path.strip_prefix(prefix) {
        Some("") => true,
        Some(rest) => rest.starts_with('/'),
        None => false,
    }
}

/// 将内部 `DeployError` 映射为稳定脱敏 HTTP 状态码与通用文案，绝不泄漏本地文件路径或堆栈细节。
fn deploy_error_response(err: &DeployError) -> WorkerTunnelResponse {
    let (status, code, message) = match err {
        DeployError::SignatureVerificationFailed(_)
        | DeployError::MetadataExpired { .. }
        | DeployError::MetadataNotYetValid { .. }
        | DeployError::MetadataTtlExceeded { .. } => {
            (403, "deploy_unauthorized", "deployment verification failed")
        }
        DeployError::CapabilityCeilingExceeded(_) => (
            403,
            "deploy_capability_denied",
            "deployment exceeds local capability ceiling",
        ),
        DeployError::SequenceReplay { .. } => (
            409,
            "deploy_sequence_replay",
            "deployment sequence replay rejected",
        ),
        DeployError::SequenceEquivocation { .. } => (
            409,
            "deploy_sequence_equivocation",
            "deployment sequence equivocation rejected",
        ),
        DeployError::TransactionInProgress { .. } | DeployError::ArtifactConflict(_) => (
            409,
            "deploy_conflict",
            "deployment state or artifact conflict",
        ),
        DeployError::ProbeFailed(_) => (
            422,
            "deploy_probe_failed",
            "candidate activation probe failed",
        ),
        DeployError::ArtifactTooLarge { .. } | DeployError::StagingQuotaExceeded { .. } => (
            413,
            "deploy_payload_too_large",
            "artifact or staging quota exceeded",
        ),
        DeployError::ArtifactNotFound(_) => (
            404,
            "artifact_not_found",
            "requested deployment artifact not found",
        ),
        DeployError::InvalidEnvelope(_)
        | DeployError::InvalidWasmComponent(_)
        | DeployError::ArtifactDigestMismatch { .. }
        | DeployError::ArtifactSizeMismatch { .. }
        | DeployError::ScopeMismatch { .. }
        | DeployError::InvalidKeyFormat(_) => (
            400,
            "deploy_bad_request",
            "invalid deployment envelope or artifact",
        ),
        DeployError::ScopeQuarantined { .. } => {
            (423, "scope_quarantined", "deployment scope is quarantined")
        }
        DeployError::InvalidConfig(_)
        | DeployError::CanonicalSerialization(_)
        | DeployError::InvalidTrustRoot(_)
        | DeployError::NoTransactionInProgress { .. }
        | DeployError::JournalCorrupted(_)
        | DeployError::StoreLocked(_)
        | DeployError::Runtime(_)
        | DeployError::Io { .. } => (
            500,
            "deploy_internal_error",
            "internal deployment processing error",
        ),
    };
    json_error(status, code, message)
}

fn json_error(status: u16, code: &str, message: &str) -> WorkerTunnelResponse {
    let payload = serde_json::json!({
        "error": code,
        "message": message,
    });
    WorkerTunnelResponse::with_status(status, Bytes::from(payload.to_string()))
        .with_header("content-type", "application/json")
}
