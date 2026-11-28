//! `kastron-deploy` 统一错误模型。
//!
//! 所有校验、验签、上限裁决、暂存与提交日志均采取 fail-closed 语义，
//! 错误信息仅携带可定位故障的上下文，绝不回显私钥或原始签名载荷以外的敏感凭据。

use thiserror::Error;

/// `kastron-deploy` 统一返回类型。
pub type DeployResult<T> = Result<T, DeployError>;

/// 签名远程发布与生命周期管理错误。
#[derive(Debug, Error)]
pub enum DeployError {
    #[error("invalid deploy configuration: {0}")]
    InvalidConfig(String),

    #[error("canonical json serialization failed: {0}")]
    CanonicalSerialization(String),

    #[error("invalid local trust root: {0}")]
    InvalidTrustRoot(String),

    #[error("invalid key or signature format: {0}")]
    InvalidKeyFormat(String),

    #[error("invalid signed envelope or metadata: {0}")]
    InvalidEnvelope(String),

    #[error("signature verification failed: {0}")]
    SignatureVerificationFailed(String),

    #[error("{kind} metadata expired at {expires_at} (now={now})")]
    MetadataExpired {
        kind: &'static str,
        expires_at: u64,
        now: u64,
    },

    #[error(
        "{kind} metadata issued_at {issued_at} is in the future relative to now={now} (max_clock_skew={max_clock_skew_secs}s)"
    )]
    MetadataNotYetValid {
        kind: &'static str,
        issued_at: u64,
        now: u64,
        max_clock_skew_secs: u64,
    },

    #[error("{kind} metadata ttl {ttl_secs}s exceeds max allowed {max_ttl_secs}s")]
    MetadataTtlExceeded {
        kind: &'static str,
        ttl_secs: u64,
        max_ttl_secs: u64,
    },

    #[error("artifact sha256 mismatch: expected {expected}, actual {actual}")]
    ArtifactDigestMismatch { expected: String, actual: String },

    #[error("artifact size mismatch: expected {expected} bytes, actual {actual} bytes")]
    ArtifactSizeMismatch { expected: u64, actual: u64 },

    #[error("immutable artifact conflict: {0}")]
    ArtifactConflict(String),

    #[error("capability or resource ceiling exceeded: {0}")]
    CapabilityCeilingExceeded(String),

    #[error("artifact size {actual} bytes exceeds ceiling {max} bytes")]
    ArtifactTooLarge { actual: u64, max: u64 },

    #[error(
        "staging quota exceeded: requested {requested} bytes, used {used} bytes, max {max} bytes"
    )]
    StagingQuotaExceeded { requested: u64, used: u64, max: u64 },

    #[error("invalid raw wasm component: {0}")]
    InvalidWasmComponent(String),

    #[error("artifact not found in local store: {0}")]
    ArtifactNotFound(String),

    #[error("deployment scope mismatch: expected {expected}, actual {actual}")]
    ScopeMismatch { expected: String, actual: String },

    #[error("deployment scope {scope} is quarantined: {reason}")]
    ScopeQuarantined { scope: String, reason: String },

    #[error(
        "deployment sequence replay rejected for scope {scope}: deploy_seq={deploy_seq}, last_committed_seq={last_committed_seq}"
    )]
    SequenceReplay {
        scope: String,
        deploy_seq: u64,
        last_committed_seq: u64,
    },

    #[error(
        "deployment sequence equivocation detected for scope {scope} at deploy_seq={deploy_seq}: existing={existing_digest}, incoming={incoming_digest}"
    )]
    SequenceEquivocation {
        scope: String,
        deploy_seq: u64,
        existing_digest: String,
        incoming_digest: String,
    },

    #[error(
        "deployment transaction already in progress for scope {scope} (deploy_seq={deploy_seq})"
    )]
    TransactionInProgress { scope: String, deploy_seq: u64 },

    #[error("no deployment transaction in progress for scope {scope}")]
    NoTransactionInProgress { scope: String },

    #[error("local state store already locked by another writer: {0}")]
    StoreLocked(String),

    #[error("deployment journal corrupted: {0}")]
    JournalCorrupted(String),

    #[error("activation probe failed: {0}")]
    ProbeFailed(String),

    #[error("wasm runtime operation failed: {0}")]
    Runtime(String),

    #[error("i/o error during {operation} on `{path}`: {source}")]
    Io {
        operation: &'static str,
        path: String,
        #[source]
        source: std::io::Error,
    },
}

impl DeployError {
    pub(crate) fn io(
        operation: &'static str,
        path: impl Into<String>,
        source: std::io::Error,
    ) -> Self {
        Self::Io {
            operation,
            path: path.into(),
            source,
        }
    }
}
