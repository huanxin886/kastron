//! Kastron: Security-first modular HTTP API framework built on Axum and Hyper.
//!
//! Kastron enforces deterministic Edge URI and `Host` validation, two-phase panic-free route
//! building, method-inner default-deny authorization, unified request body hard limits across all
//! extractors and [`RawRequest`] dual outlets, bounded admission and stream idle reclamation,
//! scoped panic payload redaction, and two-phase extension-driven error rendering.

#[cfg(feature = "reload")]
pub mod audit;
pub mod auth;
pub mod core;
pub mod http;
#[cfg(feature = "logging")]
pub mod logging;
#[cfg(feature = "reload")]
pub mod module;
#[cfg(feature = "openapi")]
pub mod openapi;
#[cfg(feature = "reload")]
pub mod reload;
pub mod schema;

// 向后兼容旧平铺模块路径，确保外部调用方与过程宏展开无需更改路径即可无缝编译。
#[cfg(feature = "auth")]
pub use crate::auth::api_key;
pub use crate::core::{error, router, spec, types};
pub use crate::http::{body, edge, extract, server};

#[cfg(test)]
mod tests;

pub use ::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
pub use serde_json;

#[cfg(all(feature = "macros", feature = "reload"))]
pub use kastron_macros::module;
#[cfg(feature = "macros")]
pub use kastron_macros::{delete, get, head, options, patch, post, put, schema};

#[cfg(feature = "reload")]
pub use crate::audit::{
    AuditError, AuditEvent, AuditEventDraft, AuditEventReader, AuditFuture, AuditLogEntry,
    AuditOperation, AuditOutcome, AuditRecoveryReport, AuditSequencer, AuditSink,
    CorruptedLineInfo, DEFAULT_MAX_CORRUPTED_RECORDS, DEFAULT_MAX_EVENT_BYTES,
    DEFAULT_MAX_RECOVERY_LINE_BYTES, InMemoryAuditSink, JsonlFileAuditSink, PendingAuditRecord,
    QuarantineReason, QuarantineState, RevokeAuditError, UncertainCommit, audited_revoke_with,
};
#[cfg(all(feature = "reload", feature = "auth"))]
pub use crate::audit::{audited_revoke_api_key, audited_revoke_api_key_with_ledger};
#[cfg(feature = "auth")]
pub use crate::auth::api_key::{
    ApiKeyHeaderSource, ApiKeyLookupFuture, ApiKeyMutateFuture, ApiKeyRecord, ApiKeyRevoker,
    ApiKeyStore, ApiKeyStoreError, ApiKeyVerifier, InMemoryApiKeyStore, X_API_KEY_HEADER,
};
pub use crate::auth::{
    AccessPolicy, AuthError, AuthFuture, AuthVerifier, RevocationLedger, StaticTokenVerifier,
    VerifiedCaller,
};
pub use crate::core::error::{
    DefaultJsonErrorRenderer, ErrorRenderContext, ErrorRenderer, ErrorRendererLayer, KastronError,
    KastronErrorMeta, KastronResult, REQUEST_ID_HEADER, RenderedError,
    install_sanitized_panic_hook,
};
pub use crate::core::router::{
    BuildError, DEFAULT_BODY_READ_TIMEOUT, DEFAULT_HANDLER_HEADER_TIMEOUT,
    DEFAULT_HEADER_READ_TIMEOUT, DEFAULT_MAX_CONCURRENCY, DEFAULT_MAX_CONNECTIONS,
    DEFAULT_MAX_WAIT_QUEUE, DEFAULT_STREAM_IDLE_TIMEOUT, FallbackSpec, KastronApp,
    KastronAppBuilder, KastronConfig, MAX_ROUTE_PARAMS, MAX_TIMEOUT_DURATION,
    PayloadSchemaMetadata, ResponseSchemaMetadata, RouteEntry, RouteGroup, RouteMetadata,
    RouteSpec,
};
pub use crate::core::types::{
    ClientPeerAddr, RawRequestTarget, RequestId, RequestOutcomeStats, RouteId,
};
pub use crate::http::body::{
    DEFAULT_MAX_BODY_BYTES, KastronResponseBody, LimitedBodyStream, RawRequest, RequestBodyError,
    RequestBodyTimeoutBody, RequestBodyTimeoutLayer, ResponseBodyError, ResponseLease,
    StreamCancelGuard,
};
pub use crate::http::edge::{KastronService, sanitize_request_headers, validate_request_target};
pub use crate::http::extract::{
    ApiOk, FromRef, KastronPath, KastronQuery, MatchedPath, OriginalUri, State, ValidJson,
    ValidatedJson,
};
#[cfg(feature = "reload")]
pub use crate::http::server::serve_reloadable;
pub use crate::http::server::{KastronServer, serve};
#[cfg(feature = "logging")]
pub use crate::logging::{
    ACCESS_LOG_TARGET, DEFAULT_LOG_QUEUE_CAPACITY, LevelFilter, LogError, LogFormat,
    LogLevelHandle, LoggingConfig, NonBlockingWriter, NonBlockingWriterGuard, RequestLogPhase,
    WHITELISTED_LOG_FIELDS, build_non_blocking_subscriber_with_writer,
    build_subscriber_with_writer, try_init_logging,
};
#[cfg(feature = "reload")]
pub use crate::module::{
    CancellationSignal, InitializedModules, KastronModule, ModuleContext, ModuleDescriptor,
    ModuleError, ModuleFuture, ModuleShutdownError, ModuleShutdownReport, ServiceContainer,
    ServiceKey, TaskShutdownReport, TaskSupervisor, resolve_module_order,
};
#[cfg(feature = "openapi")]
pub use crate::openapi::{
    DocsUiMode, ExampleValidationSummary, OpenApiConfig, OpenApiInfo, OpenApiServer,
    SchemaExampleError, generate_openapi, mount_openapi_routes, try_generate_openapi,
    validate_openapi_document, validate_schema_examples,
};
#[cfg(feature = "reload")]
pub use crate::reload::{
    DEFAULT_FORCE_CANCEL_GRACE, DEFAULT_MODULE_SHUTDOWN_TIMEOUT, DEFAULT_SNAPSHOT_DRAIN_TIMEOUT,
    DrainOutcome, DrainReport, ProbeFuture, PublishHandle, ReloadConfig, ReloadError,
    ReloadableKastronService, RuntimeSnapshot, SnapshotCandidate, SnapshotDrainSignal,
    SnapshotLease, SnapshotLeaseTracker, SnapshotProbe, SnapshotPublisher, SnapshotVersion,
};
pub use crate::schema::{
    DEFAULT_MAX_SCHEMA_DEPTH, DEFAULT_MAX_VALIDATION_BYTES, DEFAULT_MAX_VALIDATION_ITEMS,
    DEFAULT_MAX_VALIDATION_VIOLATIONS, FieldViolation, KastronSchema, KastronValidate,
    SchemaContext, SchemaRegistry, ValidationBudget, ValidationErrors, escape_json_pointer_token,
    i128_to_json_number, join_json_pointer, make_nullable_schema, try_insert_i128_bound,
    try_insert_u128_bound, u128_to_json_number, validate_char_len, validate_collection_len,
    validate_finite_f32, validate_finite_f64, validate_range,
};
