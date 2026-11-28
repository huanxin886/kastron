#![forbid(unsafe_code)]

//! Kastron M5 `Hx-Api` 业务试点核心库。
//!
//! 本 crate 将单机 SQLite WAL 窄存储、双因子 API Key + 原子防重放 TOTP 鉴权、
//! 2C2G 容量预算配置、首批业务试点路由、2C2G 持续压测演练引擎与 Hx-Api 兼容脱敏错误渲染器
//! 独立封装在 workspace 子 crate 中，确保 `kastron` 主框架保持零数据库依赖与最小内核契约。

pub mod auth;
pub mod bench;
pub mod config;
pub mod error;
pub mod routes;
pub mod storage;

pub use crate::auth::{
    DEFAULT_HX_AUTH_SCHEME, HxApiKeyTotpVerifier, HxAuthPolicy, MAX_TOTP_WINDOW_STEPS, TOTP_DIGITS,
    TOTP_PERIOD_SECS, UnixClockFn, X_API_KEY_HEADER, X_TOTP_TOKEN_HEADER, compute_totp_for_step,
    compute_totp_token, sha256_bytes, verify_totp_matching_steps, verify_totp_window,
};
pub use crate::bench::{
    ClockMode, DEFAULT_SOAK_CONCURRENCY, DEFAULT_SOAK_LOGIN_BAN_THRESHOLD,
    DEFAULT_SOAK_REQUEST_TIMEOUT, DEFAULT_SOAK_SESSION_CREATE_RATE_LIMIT,
    DEFAULT_SOAK_TOTAL_REQUESTS, DEFAULT_SOAK_YIYAN_RATE_LIMIT, LatencySummary, SoakReport,
    SoakSloThresholds, SoakWorkloadConfig, SoakWorkloadMix, run_2c2g_soak_drill,
};
pub use crate::config::{
    DEFAULT_BUSY_TIMEOUT, DEFAULT_DRAIN_GRACE_PERIOD, DEFAULT_LOGIN_FAILURE_BAN_DURATION,
    DEFAULT_LOGIN_FAILURE_BAN_THRESHOLD, DEFAULT_LOGIN_FAILURE_WINDOW, DEFAULT_MAX_BODY_BYTES,
    DEFAULT_MAX_CONCURRENCY, DEFAULT_MAX_CONNECTIONS, DEFAULT_MAX_WAIT_QUEUE,
    DEFAULT_MAX_WAL_BYTES_SOFT, DEFAULT_MAX_WRITE_QUEUE, DEFAULT_METRICS_FLUSH_INTERVAL,
    DEFAULT_PEAK_RSS_TARGET_BYTES, DEFAULT_READ_POOL_SIZE, DEFAULT_TOTP_WINDOW_STEPS,
    DEFAULT_USAGE_TOUCH_DEBOUNCE, DEFAULT_WAL_AUTOCHECKPOINT_PAGES, DEFAULT_WORKER_THREADS,
    DEFAULT_WRITE_WAIT_BUDGET, HARD_MAX_BODY_BYTES, PilotConfig, Profile2C2G, RuntimeProfile,
    WalStorageConfig,
};
pub use crate::error::{HxErrorRenderer, PilotError, PilotResult, StorageErrorKind};
pub use crate::routes::schemas::{CreateSessionRequest, EchoRequest};
pub use crate::routes::yiyan::{YiyanCatalog, YiyanQuote};
pub use crate::routes::{
    DEFAULT_RELEASE_TAG, DEFAULT_SESSION_COOKIE_NAME, DEFAULT_SESSION_CREATE_RATE_LIMIT,
    DEFAULT_SESSION_CREATE_RATE_WINDOW_SECS, DEFAULT_SESSION_TTL_SECS, DEFAULT_YIYAN_RATE_LIMIT,
    DEFAULT_YIYAN_RATE_WINDOW_SECS, EchoCallerInfo, EchoData, EchoResponse, EndpointDetailResponse,
    EndpointInfoView, EndpointListData, EndpointListResponse, OPENAPI_SCHEME_API_KEY,
    OPENAPI_SCHEME_BEARER_API_KEY, OPENAPI_SCHEME_SESSION_COOKIE, OPENAPI_SCHEME_SESSION_HEADER,
    OPENAPI_SCHEME_TOTP_TOKEN, PATH_ECHO, PATH_HEALTH_WAL, PATH_INFO_DETAIL, PATH_INFO_LIST,
    PATH_SESSION_CREATE, PATH_SESSION_REVOKE, PATH_SESSION_VALIDATE, PATH_YIYAN,
    PILOT_METRIC_PATHS, PILOT_SESSION_HEADER, PilotRouteConfig, PilotRuntimeModule, PilotState,
    SessionCreateData, SessionCreateResponse, SessionRevokeData, SessionRevokeResponse,
    SessionValidateData, SessionValidateResponse, WalHealthEnvelope, WalHealthResponse, YiyanData,
    YiyanQuery, YiyanResponse, build_pilot_app, build_pilot_builder, build_pilot_candidate,
    default_pilot_catalog_items, generate_pilot_openapi_document, handlers, openapi,
    pilot_openapi_config, pilot_openapi_info, schemas, yiyan,
};
pub use crate::storage::{
    ApiKeySeed, AuthCredentialStore, AuthVerificationOutcome, AuthVerificationRequest,
    CheckpointMode, CheckpointResult, CreatedSession, EndpointCatalogItem, EndpointCatalogStore,
    EndpointMetrics, LoginFailureStatus, MetricsFlushReport, MetricsStore, PilotFuture,
    RateLimitDecision, RateLimitStore, SessionRecord, SessionStore, ShutdownReport,
    SqliteWalStorage, StoredApiKey, WalHealthSnapshot, hash_session_token,
};
