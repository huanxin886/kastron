mod validation;

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use http::{Method, StatusCode};
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::auth::AccessPolicy;
use crate::core::types::RouteId;
use crate::http::body::DEFAULT_MAX_BODY_BYTES;
use crate::schema::{KastronSchema, KastronValidate};

pub use validation::extract_route_param_names;
#[cfg(feature = "openapi")]
pub(crate) use validation::extract_route_params_detailed;
pub(crate) use validation::{
    classify_matchit_error, join_group_path, method_to_filter, validate_config,
    validate_group_prefix, validate_route_template_syntax,
};

pub const DEFAULT_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_BODY_READ_TIMEOUT: Duration = Duration::from_secs(15);
pub const DEFAULT_HANDLER_HEADER_TIMEOUT: Duration = Duration::from_secs(30);
pub const DEFAULT_STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
pub const DEFAULT_MAX_CONCURRENCY: usize = 1024;
pub const DEFAULT_MAX_CONNECTIONS: usize = 4096;
pub const DEFAULT_MAX_WAIT_QUEUE: usize = 1024;

/// 超时配置上界（365 天），确保在所有平台上加到 `std::time::Instant` / `tokio::time::Instant` 绝不溢出。
pub const MAX_TIMEOUT_DURATION: Duration = Duration::from_secs(365 * 24 * 60 * 60);

/// `matchit 0.8.4` 在第 26 个普通路径参数处会触发 `panic!("Too many route parameters.")`，预检硬上限锁定为 25。
pub const MAX_ROUTE_PARAMS: usize = 25;

/// 应用级运行与防护配置。
#[derive(Clone, Debug)]
pub struct KastronConfig {
    pub max_body_bytes: usize,
    pub header_read_timeout: Duration,
    pub body_read_timeout: Duration,
    pub handler_header_timeout: Duration,
    pub stream_idle_timeout: Duration,
    pub max_concurrency: usize,
    pub max_connections: usize,
    pub max_wait_queue: usize,
}

impl Default for KastronConfig {
    fn default() -> Self {
        Self {
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            header_read_timeout: DEFAULT_HEADER_READ_TIMEOUT,
            body_read_timeout: DEFAULT_BODY_READ_TIMEOUT,
            handler_header_timeout: DEFAULT_HANDLER_HEADER_TIMEOUT,
            stream_idle_timeout: DEFAULT_STREAM_IDLE_TIMEOUT,
            max_concurrency: DEFAULT_MAX_CONCURRENCY,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            max_wait_queue: DEFAULT_MAX_WAIT_QUEUE,
        }
    }
}

/// 统一计算路由或 fallback 的生效请求体硬上限：覆盖配置只能收紧，绝不能突破全局上限。
#[inline]
pub(crate) fn effective_body_limit(global_limit: usize, route_override: Option<usize>) -> usize {
    global_limit.min(route_override.unwrap_or(global_limit))
}

pub(crate) type ExampleContractCheck =
    Arc<dyn Fn(&Value) -> Result<(), String> + Send + Sync + 'static>;

/// 路由请求体或响应体的纯静态 JSON Schema 与显式示例元数据。
#[derive(Clone)]
pub struct PayloadSchemaMetadata {
    pub schema_name: Option<Arc<str>>,
    pub content_type: Arc<str>,
    pub schema: Value,
    pub example: Option<Value>,
    pub(crate) contract_check: Option<ExampleContractCheck>,
}

impl fmt::Debug for PayloadSchemaMetadata {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PayloadSchemaMetadata")
            .field("schema_name", &self.schema_name)
            .field("content_type", &self.content_type)
            .field("schema", &self.schema)
            .field("example", &self.example)
            .field("has_contract_check", &self.contract_check.is_some())
            .finish()
    }
}

impl PartialEq for PayloadSchemaMetadata {
    fn eq(&self, other: &Self) -> bool {
        self.schema_name == other.schema_name
            && self.content_type == other.content_type
            && self.schema == other.schema
            && self.example == other.example
    }
}

impl Eq for PayloadSchemaMetadata {}

/// 按状态码与媒体类型索引的响应体 Schema 元数据。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResponseSchemaMetadata {
    pub status: StatusCode,
    pub payload: PayloadSchemaMetadata,
}

/// 声明式单条路由规格。
#[derive(Clone, Debug)]
pub struct RouteSpec {
    pub id: RouteId,
    pub method: Method,
    pub path: String,
    pub access: AccessPolicy,
    pub max_body_bytes: Option<usize>,
    pub summary: Option<String>,
    pub description: Option<String>,
    pub tags: Vec<String>,
    pub operation_id: Option<String>,
    pub deprecated: bool,
    pub request_schema: Option<PayloadSchemaMetadata>,
    pub response_schemas: Vec<ResponseSchemaMetadata>,
}

impl RouteSpec {
    pub fn new(
        id: impl Into<RouteId>,
        method: Method,
        path: impl Into<String>,
        access: AccessPolicy,
    ) -> Self {
        Self {
            id: id.into(),
            method,
            path: path.into(),
            access,
            max_body_bytes: None,
            summary: None,
            description: None,
            tags: Vec::new(),
            operation_id: None,
            deprecated: false,
            request_schema: None,
            response_schemas: Vec::new(),
        }
    }

    pub fn get(id: impl Into<RouteId>, path: impl Into<String>, access: AccessPolicy) -> Self {
        Self::new(id, Method::GET, path, access)
    }
    pub fn post(id: impl Into<RouteId>, path: impl Into<String>, access: AccessPolicy) -> Self {
        Self::new(id, Method::POST, path, access)
    }
    pub fn put(id: impl Into<RouteId>, path: impl Into<String>, access: AccessPolicy) -> Self {
        Self::new(id, Method::PUT, path, access)
    }
    pub fn patch(id: impl Into<RouteId>, path: impl Into<String>, access: AccessPolicy) -> Self {
        Self::new(id, Method::PATCH, path, access)
    }
    pub fn delete(id: impl Into<RouteId>, path: impl Into<String>, access: AccessPolicy) -> Self {
        Self::new(id, Method::DELETE, path, access)
    }
    pub fn head(id: impl Into<RouteId>, path: impl Into<String>, access: AccessPolicy) -> Self {
        Self::new(id, Method::HEAD, path, access)
    }
    pub fn options(id: impl Into<RouteId>, path: impl Into<String>, access: AccessPolicy) -> Self {
        Self::new(id, Method::OPTIONS, path, access)
    }

    /// 收紧该路由的请求体上限（运行时最终与全局 `max_body_bytes` 取最小值）。
    pub fn max_body_bytes(mut self, bytes: usize) -> Self {
        self.max_body_bytes = Some(bytes);
        self
    }

    pub fn summary(mut self, summary: impl Into<String>) -> Self {
        self.summary = Some(summary.into());
        self
    }

    pub fn description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    pub fn tag(mut self, tag: impl Into<String>) -> Self {
        let tag = tag.into();
        if !self.tags.contains(&tag) {
            self.tags.push(tag);
        }
        self
    }

    pub fn tags<I, S>(mut self, tags: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        for tag in tags {
            self = self.tag(tag);
        }
        self
    }

    pub fn operation_id(mut self, operation_id: impl Into<String>) -> Self {
        self.operation_id = Some(operation_id.into());
        self
    }

    pub fn deprecated(mut self, deprecated: bool) -> Self {
        self.deprecated = deprecated;
        self
    }

    pub fn request_schema<T: KastronSchema>(mut self) -> Self {
        self.request_schema = Some(PayloadSchemaMetadata {
            schema_name: Some(Arc::from(T::schema_name())),
            content_type: Arc::from("application/json"),
            schema: T::root_json_schema(),
            example: T::example(),
            contract_check: None,
        });
        self
    }

    /// 注册请求体 Schema 并同时绑定纯内存反序列化 + [`KastronValidate`] 离线示例校验钩子。
    pub fn request_schema_validated<T>(mut self) -> Self
    where
        T: KastronSchema + DeserializeOwned + KastronValidate + 'static,
    {
        let check: ExampleContractCheck = Arc::new(|example_val: &Value| {
            let parsed: T = serde_json::from_value(example_val.clone()).map_err(|err| {
                format!(
                    "failed to deserialize example into {}: {err}",
                    T::schema_name()
                )
            })?;
            let mut errs = crate::schema::ValidationErrors::new();
            parsed.validate_with("", &mut errs);
            errs.into_result().map_err(|errs| {
                format!(
                    "example failed KastronValidate for {}: {errs}",
                    T::schema_name()
                )
            })
        });
        self.request_schema = Some(PayloadSchemaMetadata {
            schema_name: Some(Arc::from(T::schema_name())),
            content_type: Arc::from("application/json"),
            schema: T::root_json_schema(),
            example: T::example(),
            contract_check: Some(check),
        });
        self
    }

    pub fn request_schema_raw(mut self, schema: Value, example: Option<Value>) -> Self {
        self.request_schema = Some(PayloadSchemaMetadata {
            schema_name: None,
            content_type: Arc::from("application/json"),
            schema,
            example,
            contract_check: None,
        });
        self
    }

    pub fn response_schema<T: KastronSchema>(mut self, status: StatusCode) -> Self {
        self.upsert_response_schema(
            status,
            PayloadSchemaMetadata {
                schema_name: Some(Arc::from(T::schema_name())),
                content_type: Arc::from("application/json"),
                schema: T::root_json_schema(),
                example: T::example(),
                contract_check: None,
            },
        );
        self
    }

    pub fn response_schema_raw(
        mut self,
        status: StatusCode,
        content_type: impl Into<String>,
        schema: Value,
        example: Option<Value>,
    ) -> Self {
        let content_type: Arc<str> = Arc::from(content_type.into());
        self.upsert_response_schema(
            status,
            PayloadSchemaMetadata {
                schema_name: None,
                content_type,
                schema,
                example,
                contract_check: None,
            },
        );
        self
    }

    fn upsert_response_schema(&mut self, status: StatusCode, payload: PayloadSchemaMetadata) {
        if let Some(existing) = self
            .response_schemas
            .iter_mut()
            .find(|r| r.status == status && r.payload.content_type == payload.content_type)
        {
            existing.payload = payload;
        } else {
            self.response_schemas
                .push(ResponseSchemaMetadata { status, payload });
        }
    }
}

/// 自定义 `fallback` 规格，强制声明 `RouteId` 与 `AccessPolicy`，防止未匹配流量绕过授权契约。
#[derive(Clone, Debug)]
pub struct FallbackSpec {
    pub id: RouteId,
    pub access: AccessPolicy,
    pub max_body_bytes: Option<usize>,
}

impl FallbackSpec {
    pub fn new(id: impl Into<RouteId>, access: AccessPolicy) -> Self {
        Self {
            id: id.into(),
            access,
            max_body_bytes: None,
        }
    }

    pub fn max_body_bytes(mut self, bytes: usize) -> Self {
        self.max_body_bytes = Some(bytes);
        self
    }
}

/// 构建完成后可供单测断言与 M1 OpenAPI 3.1 元数据提取的只读路由表条目。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteMetadata {
    pub id: RouteId,
    pub method: Method,
    pub path: String,
    pub access: AccessPolicy,
    pub effective_max_body_bytes: usize,
    pub implicit_head: bool,
    pub summary: Option<String>,
    pub description: Option<String>,
    pub tags: Vec<String>,
    pub operation_id: Option<String>,
    pub deprecated: bool,
    pub request_schema: Option<PayloadSchemaMetadata>,
    pub response_schemas: Vec<ResponseSchemaMetadata>,
}

/// 两阶段构建预检错误，彻底替代 `axum::Router` 与 `Semaphore` / `Hyper` 构建期及运行期 `panic!`。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BuildError {
    EmptyRouteId,
    DuplicateRouteId {
        route_id: String,
    },
    DuplicateAuthVerifier {
        scheme: String,
    },
    InvalidGroupPrefix {
        prefix: String,
        reason: String,
    },
    InvalidRoutePath {
        route_id: String,
        path: String,
        reason: String,
    },
    UnsupportedHttpMethod {
        route_id: String,
        method: String,
    },
    DuplicateMethodRoute {
        path: String,
        method: Method,
        existing_route_id: String,
        conflicting_route_id: String,
    },
    ConflictingRoutePath {
        route_id: String,
        path: String,
        reason: String,
    },
    MissingAuthVerifier {
        route_id: String,
        scheme: String,
    },
    DuplicateFallback {
        existing_route_id: String,
        conflicting_route_id: String,
    },
    InvalidConfig {
        field: &'static str,
        reason: String,
    },
}

impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyRouteId => f.write_str("route id must not be empty"),
            Self::DuplicateRouteId { route_id } => write!(f, "duplicate route id '{route_id}'"),
            Self::DuplicateAuthVerifier { scheme } => {
                write!(
                    f,
                    "duplicate auth verifier registration for scheme '{scheme}'"
                )
            }
            Self::InvalidGroupPrefix { prefix, reason } => {
                write!(f, "invalid route group prefix '{prefix}': {reason}")
            }
            Self::InvalidRoutePath {
                route_id,
                path,
                reason,
            } => {
                write!(f, "invalid path '{path}' on route '{route_id}': {reason}")
            }
            Self::UnsupportedHttpMethod { route_id, method } => {
                write!(
                    f,
                    "unsupported HTTP method '{method}' on route '{route_id}'"
                )
            }
            Self::DuplicateMethodRoute {
                path,
                method,
                existing_route_id,
                conflicting_route_id,
            } => write!(
                f,
                "duplicate {method} handler for path '{path}' between '{existing_route_id}' and '{conflicting_route_id}'"
            ),
            Self::ConflictingRoutePath {
                route_id,
                path,
                reason,
            } => {
                write!(
                    f,
                    "conflicting route path '{path}' on route '{route_id}': {reason}"
                )
            }
            Self::MissingAuthVerifier { route_id, scheme } => write!(
                f,
                "route '{route_id}' requires unregistered auth verifier scheme '{scheme}'"
            ),
            Self::DuplicateFallback {
                existing_route_id,
                conflicting_route_id,
            } => write!(
                f,
                "duplicate custom fallback between '{existing_route_id}' and '{conflicting_route_id}'"
            ),
            Self::InvalidConfig { field, reason } => {
                write!(f, "invalid configuration '{field}': {reason}")
            }
        }
    }
}

impl std::error::Error for BuildError {}
