use rusqlite::Connection;

use crate::error::{PilotError, PilotResult, StorageErrorKind};

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS api_keys (
    key_id TEXT PRIMARY KEY NOT NULL,
    secret_sha256 BLOB NOT NULL,
    subject TEXT NOT NULL,
    scopes_json TEXT NOT NULL,
    totp_secret BLOB,
    require_totp INTEGER NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    disabled INTEGER NOT NULL DEFAULT 0,
    version INTEGER NOT NULL DEFAULT 1,
    expires_at INTEGER,
    last_used_at INTEGER,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS api_key_endpoints (
    key_id TEXT NOT NULL,
    endpoint_path TEXT NOT NULL,
    PRIMARY KEY (key_id, endpoint_path),
    FOREIGN KEY (key_id) REFERENCES api_keys(key_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS totp_replay_nonces (
    key_id TEXT NOT NULL,
    time_step INTEGER NOT NULL,
    token_hash BLOB NOT NULL,
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (key_id, time_step, token_hash)
);

CREATE INDEX IF NOT EXISTS idx_totp_replay_expires
    ON totp_replay_nonces(expires_at);

CREATE TABLE IF NOT EXISTS endpoint_catalog (
    path TEXT PRIMARY KEY NOT NULL,
    method TEXT NOT NULL,
    name TEXT NOT NULL,
    category TEXT NOT NULL,
    description TEXT NOT NULL,
    is_public INTEGER NOT NULL,
    enabled INTEGER NOT NULL,
    rate_limit_per_min INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS rate_limit_buckets (
    scope_key TEXT NOT NULL,
    window_start INTEGER NOT NULL,
    window_secs INTEGER NOT NULL,
    count INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (scope_key, window_start)
);

CREATE INDEX IF NOT EXISTS idx_rate_limit_updated
    ON rate_limit_buckets(updated_at);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash BLOB PRIMARY KEY NOT NULL,
    user_id TEXT NOT NULL,
    payload TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_sessions_expires
    ON sessions(expires_at);

CREATE TABLE IF NOT EXISTS login_failures (
    ip TEXT PRIMARY KEY NOT NULL,
    failures INTEGER NOT NULL,
    window_started_at INTEGER NOT NULL,
    banned_until INTEGER,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS endpoint_metrics (
    path TEXT PRIMARY KEY NOT NULL,
    total_hits INTEGER NOT NULL,
    ok_hits INTEGER NOT NULL,
    error_hits INTEGER NOT NULL,
    last_flushed_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS metrics_committed_batches (
    batch_id INTEGER PRIMARY KEY NOT NULL,
    committed_at INTEGER NOT NULL
);
"#;

pub(crate) fn initialize_schema(conn: &Connection) -> PilotResult<()> {
    conn.execute_batch(SCHEMA_SQL)
        .map_err(|_| PilotError::storage_internal(StorageErrorKind::SchemaFailed))?;

    // 兼容已有未含 `version` 列的旧表结构平滑演进。
    let has_version_col = conn
        .prepare("PRAGMA table_info(api_keys)")
        .and_then(|mut stmt| {
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let name: String = row.get(1)?;
                if name == "version" {
                    return Ok(true);
                }
            }
            Ok(false)
        })
        .map_err(|_| PilotError::storage_internal(StorageErrorKind::SchemaFailed))?;

    if !has_version_col {
        conn.execute(
            "ALTER TABLE api_keys ADD COLUMN version INTEGER NOT NULL DEFAULT 1",
            [],
        )
        .map_err(|_| PilotError::storage_internal(StorageErrorKind::SchemaFailed))?;
    }

    Ok(())
}
