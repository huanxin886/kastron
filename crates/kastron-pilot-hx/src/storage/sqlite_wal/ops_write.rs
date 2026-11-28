use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{
    Connection, ErrorCode, OptionalExtension, Transaction, TransactionBehavior, params,
};

use crate::auth::sha256_bytes;
use crate::error::{PilotError, PilotResult, StorageErrorKind};
use crate::storage::models::{
    ApiKeySeed, CreatedSession, EndpointCatalogItem, LoginFailureStatus, MetricsFlushReport,
    RateLimitDecision, SessionRecord,
};
use crate::storage::sqlite_wal::metrics_buffer::MetricsBatch;
use crate::storage::sqlite_wal::writer::WriteDeadlineGuard;

const MAX_RETAINED_METRIC_BATCH_ROWS: i64 = 4096;

pub(crate) fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(crate) fn to_i64_saturating(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

/// 将 SQLite 锁争用 (`SQLITE_BUSY` / `SQLITE_LOCKED`) 映射为可重试超时而非 500 内部错误。
pub(crate) fn map_write_sqlite_err(err: rusqlite::Error, guard: &WriteDeadlineGuard) -> PilotError {
    if let rusqlite::Error::SqliteFailure(ffi_err, _) = err {
        if matches!(
            ffi_err.code,
            ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked
        ) {
            return PilotError::write_wait_timeout(guard.retry_after_secs());
        }
    }
    PilotError::storage_internal(StorageErrorKind::WriteFailed)
}

/// 使用操作系统 CSPRNG (`getrandom`) 生成 32 字节不可预测会话令牌并十六进制编码；
/// 若 OS 熵源异常则拒绝签发，严禁退化为弱伪随机。
fn generate_session_token_raw() -> PilotResult<String> {
    let mut raw = [0u8; 32];
    getrandom::getrandom(&mut raw)
        .map_err(|_| PilotError::storage_unavailable(StorageErrorKind::EntropyUnavailable, 1))?;
    let mut hex = String::with_capacity(64);
    for byte in raw {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    Ok(hex)
}

pub(crate) fn write_upsert_api_key(
    conn: &mut Connection,
    seed: &ApiKeySeed,
    guard: &WriteDeadlineGuard,
) -> PilotResult<()> {
    let now = to_i64_saturating(now_unix_secs());
    let scopes_json = serde_json::to_string(&seed.scopes)
        .map_err(|_| PilotError::storage_internal(StorageErrorKind::WriteFailed))?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| map_write_sqlite_err(e, guard))?;

    tx.execute(
        "INSERT INTO api_keys \
         (key_id, secret_sha256, subject, scopes_json, totp_secret, require_totp, revoked, disabled, version, expires_at, updated_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 1, ?9, ?10) \
         ON CONFLICT(key_id) DO UPDATE SET \
             secret_sha256 = excluded.secret_sha256, \
             subject = excluded.subject, \
             scopes_json = excluded.scopes_json, \
             totp_secret = excluded.totp_secret, \
             require_totp = excluded.require_totp, \
             revoked = excluded.revoked, \
             disabled = excluded.disabled, \
             version = api_keys.version + 1, \
             expires_at = excluded.expires_at, \
             updated_at = excluded.updated_at",
        params![
            seed.key_id,
            seed.secret_sha256.as_slice(),
            seed.subject,
            scopes_json,
            seed.totp_secret.as_deref(),
            i64::from(seed.require_totp),
            i64::from(seed.revoked),
            i64::from(seed.disabled),
            seed.expires_at_unix.map(to_i64_saturating),
            now,
        ],
    )
    .map_err(|e| map_write_sqlite_err(e, guard))?;

    tx.execute(
        "DELETE FROM api_key_endpoints WHERE key_id = ?1",
        params![seed.key_id],
    )
    .map_err(|e| map_write_sqlite_err(e, guard))?;

    {
        let mut stmt = tx
            .prepare_cached(
                "INSERT OR IGNORE INTO api_key_endpoints (key_id, endpoint_path) VALUES (?1, ?2)",
            )
            .map_err(|e| map_write_sqlite_err(e, guard))?;
        for path in &seed.allowed_endpoints {
            stmt.execute(params![seed.key_id, path])
                .map_err(|e| map_write_sqlite_err(e, guard))?;
        }
    }

    guard.check_before_commit()?;
    tx.commit().map_err(|e| map_write_sqlite_err(e, guard))?;
    Ok(())
}

pub(crate) fn write_set_allowed_endpoints(
    conn: &mut Connection,
    key_id: &str,
    paths: &[String],
    guard: &WriteDeadlineGuard,
) -> PilotResult<()> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| map_write_sqlite_err(e, guard))?;
    tx.execute(
        "DELETE FROM api_key_endpoints WHERE key_id = ?1",
        params![key_id],
    )
    .map_err(|e| map_write_sqlite_err(e, guard))?;
    {
        let mut stmt = tx
            .prepare_cached(
                "INSERT OR IGNORE INTO api_key_endpoints (key_id, endpoint_path) VALUES (?1, ?2)",
            )
            .map_err(|e| map_write_sqlite_err(e, guard))?;
        for path in paths {
            stmt.execute(params![key_id, path])
                .map_err(|e| map_write_sqlite_err(e, guard))?;
        }
    }
    guard.check_before_commit()?;
    tx.commit().map_err(|e| map_write_sqlite_err(e, guard))?;
    Ok(())
}

pub(crate) fn write_consume_totp_once(
    conn: &mut Connection,
    key_id: &str,
    time_step: u64,
    token_hash: [u8; 32],
    expires_at_unix: u64,
    guard: &WriteDeadlineGuard,
) -> PilotResult<bool> {
    let cleanup_cutoff =
        to_i64_saturating(now_unix_secs().min(expires_at_unix.saturating_sub(300)));
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| map_write_sqlite_err(e, guard))?;
    let changed = tx
        .execute(
            "INSERT OR IGNORE INTO totp_replay_nonces (key_id, time_step, token_hash, expires_at) \
             VALUES (?1, ?2, ?3, ?4)",
            params![
                key_id,
                to_i64_saturating(time_step),
                token_hash.as_slice(),
                to_i64_saturating(expires_at_unix),
            ],
        )
        .map_err(|e| map_write_sqlite_err(e, guard))?;

    tx.execute(
        "DELETE FROM totp_replay_nonces \
         WHERE rowid IN ( \
             SELECT rowid FROM totp_replay_nonces \
             WHERE expires_at <= ?1 \
               AND NOT (key_id = ?2 AND time_step = ?3 AND token_hash = ?4) \
             LIMIT 64 \
         )",
        params![
            cleanup_cutoff,
            key_id,
            to_i64_saturating(time_step),
            token_hash.as_slice(),
        ],
    )
    .map_err(|e| map_write_sqlite_err(e, guard))?;

    guard.check_before_commit()?;
    tx.commit().map_err(|e| map_write_sqlite_err(e, guard))?;
    Ok(changed == 1)
}

pub(crate) fn write_touch_key_usage(
    conn: &mut Connection,
    key_id: &str,
    now_secs: u64,
    guard: &WriteDeadlineGuard,
) -> PilotResult<()> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| map_write_sqlite_err(e, guard))?;
    tx.execute(
        "UPDATE api_keys SET last_used_at = ?2 WHERE key_id = ?1",
        params![key_id, to_i64_saturating(now_secs)],
    )
    .map_err(|e| map_write_sqlite_err(e, guard))?;
    guard.check_before_commit()?;
    tx.commit().map_err(|e| map_write_sqlite_err(e, guard))?;
    Ok(())
}

pub(crate) fn write_revoke_api_key(
    conn: &mut Connection,
    key_id: &str,
    guard: &WriteDeadlineGuard,
) -> PilotResult<bool> {
    let now = to_i64_saturating(now_unix_secs());
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| map_write_sqlite_err(e, guard))?;
    let changed = tx
        .execute(
            "UPDATE api_keys SET revoked = 1, version = version + 1, updated_at = ?2 \
             WHERE key_id = ?1 AND revoked = 0",
            params![key_id, now],
        )
        .map_err(|e| map_write_sqlite_err(e, guard))?;
    guard.check_before_commit()?;
    tx.commit().map_err(|e| map_write_sqlite_err(e, guard))?;
    Ok(changed > 0)
}

pub(crate) fn write_sync_endpoints(
    conn: &mut Connection,
    items: &[EndpointCatalogItem],
    guard: &WriteDeadlineGuard,
) -> PilotResult<usize> {
    let now = to_i64_saturating(now_unix_secs());
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| map_write_sqlite_err(e, guard))?;
    {
        let mut stmt = tx
            .prepare_cached(
                "INSERT INTO endpoint_catalog \
                 (path, method, name, category, description, is_public, enabled, rate_limit_per_min, updated_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) \
                 ON CONFLICT(path) DO UPDATE SET \
                     method = excluded.method, \
                     name = excluded.name, \
                     category = excluded.category, \
                     description = excluded.description, \
                     is_public = excluded.is_public, \
                     enabled = excluded.enabled, \
                     rate_limit_per_min = excluded.rate_limit_per_min, \
                     updated_at = excluded.updated_at",
            )
            .map_err(|e| map_write_sqlite_err(e, guard))?;

        for item in items {
            stmt.execute(params![
                item.path,
                item.method,
                item.name,
                item.category,
                item.description,
                i64::from(item.is_public),
                i64::from(item.enabled),
                i64::from(item.rate_limit_per_min),
                now,
            ])
            .map_err(|e| map_write_sqlite_err(e, guard))?;
        }
    }
    guard.check_before_commit()?;
    tx.commit().map_err(|e| map_write_sqlite_err(e, guard))?;
    Ok(items.len())
}

pub(crate) fn write_check_and_consume_rate_limit(
    conn: &mut Connection,
    scope_key: &str,
    limit: u64,
    window_secs: u64,
    now_secs: u64,
    guard: &WriteDeadlineGuard,
) -> PilotResult<RateLimitDecision> {
    if scope_key.is_empty() || limit == 0 || window_secs == 0 {
        return Err(PilotError::bad_request(
            "rate limit scope_key, limit, and window_secs must be non-zero",
        ));
    }
    let window_start = now_secs - (now_secs % window_secs);
    let window_end = window_start.saturating_add(window_secs);
    let limit_i64 = to_i64_saturating(limit);
    let now_i64 = to_i64_saturating(now_secs);

    // 显式 IMMEDIATE 事务内完成 UPSERT RETURNING 与过期桶惰性清理，commit 成功后才返回配额判定。
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| map_write_sqlite_err(e, guard))?;

    let count_i64: i64 = tx
        .query_row(
            "INSERT INTO rate_limit_buckets (scope_key, window_start, window_secs, count, updated_at) \
             VALUES (?1, ?2, ?3, 1, ?4) \
             ON CONFLICT(scope_key, window_start) DO UPDATE SET \
                 count = CASE WHEN count <= ?5 THEN count + 1 ELSE count END, \
                 updated_at = excluded.updated_at \
             RETURNING count",
            params![
                scope_key,
                to_i64_saturating(window_start),
                to_i64_saturating(window_secs),
                now_i64,
                limit_i64,
            ],
            |r| r.get(0),
        )
        .map_err(|e| map_write_sqlite_err(e, guard))?;

    tx.execute(
        "DELETE FROM rate_limit_buckets \
         WHERE rowid IN ( \
             SELECT rowid FROM rate_limit_buckets \
             WHERE window_start + window_secs <= ?1 LIMIT 64 \
         )",
        params![now_i64],
    )
    .map_err(|e| map_write_sqlite_err(e, guard))?;

    guard.check_before_commit()?;
    tx.commit().map_err(|e| map_write_sqlite_err(e, guard))?;

    let current_count = u64::try_from(count_i64.max(0)).unwrap_or(u64::MAX);
    if current_count <= limit {
        Ok(RateLimitDecision {
            allowed: true,
            limit,
            current_count,
            remaining: limit.saturating_sub(current_count),
            retry_after_secs: 0,
        })
    } else {
        Ok(RateLimitDecision {
            allowed: false,
            limit,
            current_count: limit,
            remaining: 0,
            retry_after_secs: window_end.saturating_sub(now_secs).max(1),
        })
    }
}

pub(crate) fn write_create_session(
    conn: &mut Connection,
    user_id: &str,
    payload: &str,
    ttl_secs: u64,
    guard: &WriteDeadlineGuard,
) -> PilotResult<CreatedSession> {
    if user_id.is_empty() || ttl_secs == 0 {
        return Err(PilotError::bad_request(
            "session user_id and ttl_secs must be non-empty",
        ));
    }
    let now = now_unix_secs();
    let now_i64 = to_i64_saturating(now);
    let expires_at = now.saturating_add(ttl_secs);
    let raw_token = generate_session_token_raw()?;
    let token_hash = sha256_bytes(raw_token.as_bytes());

    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| map_write_sqlite_err(e, guard))?;

    tx.execute(
        "INSERT INTO sessions (token_hash, user_id, payload, created_at, expires_at, last_seen_at, revoked) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?4, 0)",
        params![
            token_hash.as_slice(),
            user_id,
            payload,
            now_i64,
            to_i64_saturating(expires_at),
        ],
    )
    .map_err(|e| map_write_sqlite_err(e, guard))?;

    // 惰性回收已过期或已吊销的历史会话行，防止长期运行后 sessions 表无界膨胀。
    tx.execute(
        "DELETE FROM sessions \
         WHERE rowid IN ( \
             SELECT rowid FROM sessions \
             WHERE revoked = 1 OR expires_at <= ?1 LIMIT 64 \
         )",
        params![now_i64],
    )
    .map_err(|e| map_write_sqlite_err(e, guard))?;

    guard.check_before_commit()?;
    tx.commit().map_err(|e| map_write_sqlite_err(e, guard))?;

    Ok(CreatedSession {
        raw_token,
        token_hash,
        user_id: user_id.to_owned(),
        expires_at_unix: expires_at,
    })
}

pub(crate) fn write_validate_and_touch_session(
    conn: &mut Connection,
    token_hash: [u8; 32],
    guard: &WriteDeadlineGuard,
) -> PilotResult<Option<SessionRecord>> {
    let now = now_unix_secs();
    let now_i64 = to_i64_saturating(now);
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| map_write_sqlite_err(e, guard))?;

    let row = tx
        .query_row(
            "SELECT user_id, payload, created_at, expires_at, revoked \
             FROM sessions WHERE token_hash = ?1",
            params![token_hash.as_slice()],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?,
                ))
            },
        )
        .optional()
        .map_err(|e| map_write_sqlite_err(e, guard))?;

    let Some((user_id, payload, created_at, expires_at, revoked)) = row else {
        return Ok(None);
    };

    if revoked != 0 || expires_at <= now_i64 {
        return Ok(None);
    }

    tx.execute(
        "UPDATE sessions SET last_seen_at = ?2 WHERE token_hash = ?1",
        params![token_hash.as_slice(), now_i64],
    )
    .map_err(|e| map_write_sqlite_err(e, guard))?;

    guard.check_before_commit()?;
    tx.commit().map_err(|e| map_write_sqlite_err(e, guard))?;

    Ok(Some(SessionRecord {
        user_id,
        payload,
        created_at_unix: u64::try_from(created_at.max(0)).unwrap_or(0),
        expires_at_unix: u64::try_from(expires_at.max(0)).unwrap_or(0),
        last_seen_at_unix: now,
    }))
}

pub(crate) fn write_revoke_session(
    conn: &mut Connection,
    token_hash: [u8; 32],
    guard: &WriteDeadlineGuard,
) -> PilotResult<bool> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| map_write_sqlite_err(e, guard))?;
    let changed = tx
        .execute(
            "UPDATE sessions SET revoked = 1 WHERE token_hash = ?1 AND revoked = 0",
            params![token_hash.as_slice()],
        )
        .map_err(|e| map_write_sqlite_err(e, guard))?;
    guard.check_before_commit()?;
    tx.commit().map_err(|e| map_write_sqlite_err(e, guard))?;
    Ok(changed > 0)
}

pub(crate) fn record_login_failure_in_tx(
    tx: &Transaction<'_>,
    ip: &str,
    now: u64,
    window_secs: u64,
    ban_threshold: u32,
    ban_duration_secs: u64,
    guard: &WriteDeadlineGuard,
) -> PilotResult<LoginFailureStatus> {
    let now_i64 = to_i64_saturating(now);
    let existing: Option<(i64, i64, Option<i64>)> = tx
        .query_row(
            "SELECT failures, window_started_at, banned_until FROM login_failures WHERE ip = ?1",
            params![ip],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(|e| map_write_sqlite_err(e, guard))?;

    let (next_failures, next_window_start, next_banned_until) = match existing {
        Some((failures, window_started_at, banned_until)) => {
            let currently_banned = banned_until.is_some_and(|until| until > now_i64);
            let window_expired = now
                .saturating_sub(u64::try_from(window_started_at.max(0)).unwrap_or(0))
                >= window_secs;

            if currently_banned {
                let next_count = u32::try_from(failures.max(0))
                    .unwrap_or(u32::MAX)
                    .saturating_add(1);
                (next_count, window_started_at, banned_until)
            } else if window_expired {
                let next_count = 1u32;
                let ban_until = if next_count >= ban_threshold {
                    Some(to_i64_saturating(now.saturating_add(ban_duration_secs)))
                } else {
                    None
                };
                (next_count, now_i64, ban_until)
            } else {
                let next_count = u32::try_from(failures.max(0))
                    .unwrap_or(u32::MAX)
                    .saturating_add(1);
                let ban_until = if next_count >= ban_threshold {
                    Some(to_i64_saturating(now.saturating_add(ban_duration_secs)))
                } else {
                    None
                };
                (next_count, window_started_at, ban_until)
            }
        }
        None => {
            let next_count = 1u32;
            let ban_until = if next_count >= ban_threshold {
                Some(to_i64_saturating(now.saturating_add(ban_duration_secs)))
            } else {
                None
            };
            (next_count, now_i64, ban_until)
        }
    };

    tx.execute(
        "INSERT INTO login_failures (ip, failures, window_started_at, banned_until, updated_at) \
         VALUES (?1, ?2, ?3, ?4, ?5) \
         ON CONFLICT(ip) DO UPDATE SET \
             failures = excluded.failures, \
             window_started_at = excluded.window_started_at, \
             banned_until = excluded.banned_until, \
             updated_at = excluded.updated_at",
        params![
            ip,
            i64::from(next_failures),
            next_window_start,
            next_banned_until,
            now_i64,
        ],
    )
    .map_err(|e| map_write_sqlite_err(e, guard))?;

    let banned_until_unix = next_banned_until
        .filter(|&until| until > now_i64)
        .and_then(|v| u64::try_from(v).ok());
    Ok(LoginFailureStatus {
        failures: next_failures,
        banned: banned_until_unix.is_some(),
        banned_until_unix,
    })
}

pub(crate) fn write_record_login_failure(
    conn: &mut Connection,
    ip: &str,
    window_secs: u64,
    ban_threshold: u32,
    ban_duration_secs: u64,
    guard: &WriteDeadlineGuard,
) -> PilotResult<LoginFailureStatus> {
    if ip.is_empty() {
        return Err(PilotError::bad_request("ip must not be empty"));
    }
    let now = now_unix_secs();
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| map_write_sqlite_err(e, guard))?;
    let status = record_login_failure_in_tx(
        &tx,
        ip,
        now,
        window_secs,
        ban_threshold,
        ban_duration_secs,
        guard,
    )?;
    guard.check_before_commit()?;
    tx.commit().map_err(|e| map_write_sqlite_err(e, guard))?;
    Ok(status)
}

/// 按 `batch_id` 严格幂等提交指标批次：若同一 `batch_id` 已被提交过则跳过累加，
/// 杜绝重试或超时恢复时产生任何重复计数。
pub(crate) fn write_flush_metrics_batch(
    conn: &mut Connection,
    batch: &MetricsBatch,
    guard: &WriteDeadlineGuard,
) -> PilotResult<MetricsFlushReport> {
    if batch.deltas.is_empty() {
        return Ok(MetricsFlushReport {
            paths_flushed: 0,
            hits_flushed: 0,
        });
    }
    let now = to_i64_saturating(now_unix_secs());
    let batch_id_i64 = to_i64_saturating(batch.batch_id);
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| map_write_sqlite_err(e, guard))?;

    let inserted = tx
        .execute(
            "INSERT OR IGNORE INTO metrics_committed_batches (batch_id, committed_at) \
             VALUES (?1, ?2)",
            params![batch_id_i64, now],
        )
        .map_err(|e| map_write_sqlite_err(e, guard))?;

    let mut hits_flushed: u64 = 0;
    if inserted == 1 {
        let mut stmt = tx
            .prepare_cached(
                "INSERT INTO endpoint_metrics (path, total_hits, ok_hits, error_hits, last_flushed_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5) \
                 ON CONFLICT(path) DO UPDATE SET \
                     total_hits = total_hits + excluded.total_hits, \
                     ok_hits = ok_hits + excluded.ok_hits, \
                     error_hits = error_hits + excluded.error_hits, \
                     last_flushed_at = excluded.last_flushed_at",
            )
            .map_err(|e| map_write_sqlite_err(e, guard))?;

        for delta in &batch.deltas {
            let total = delta.total_hits();
            hits_flushed = hits_flushed.saturating_add(total);
            stmt.execute(params![
                delta.path,
                to_i64_saturating(total),
                to_i64_saturating(delta.ok_hits),
                to_i64_saturating(delta.error_hits),
                now,
            ])
            .map_err(|e| map_write_sqlite_err(e, guard))?;
        }

        // 保留最近 4096 条已提交批次键，防止批次去重表无限增长。
        tx.execute(
            "DELETE FROM metrics_committed_batches \
             WHERE batch_id NOT IN ( \
                 SELECT batch_id FROM metrics_committed_batches \
                 ORDER BY batch_id DESC LIMIT ?1 \
             )",
            params![MAX_RETAINED_METRIC_BATCH_ROWS],
        )
        .map_err(|e| map_write_sqlite_err(e, guard))?;
    }

    guard.check_before_commit()?;
    tx.commit().map_err(|e| map_write_sqlite_err(e, guard))?;

    Ok(MetricsFlushReport {
        paths_flushed: if inserted == 1 { batch.deltas.len() } else { 0 },
        hits_flushed,
    })
}
