use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use subtle::ConstantTimeEq;

use crate::auth::{
    MAX_TOTP_WINDOW_STEPS, TOTP_PERIOD_SECS, sha256_bytes, verify_totp_matching_steps,
};
use crate::error::{PilotError, PilotResult, StorageErrorKind};
use crate::storage::models::{AuthVerificationOutcome, AuthVerificationRequest, StoredApiKey};
use crate::storage::sqlite_wal::ops_write::{
    map_write_sqlite_err, now_unix_secs, record_login_failure_in_tx, to_i64_saturating,
};
use crate::storage::sqlite_wal::writer::WriteDeadlineGuard;

/// 未知 `key_id` 时参与定长比较的伪摘要，消除账号存在性时序侧信道。
const DUMMY_SECRET_SHA256: [u8; 32] = [0x5A; 32];

#[derive(Clone, Copy)]
pub(crate) struct LoginFailurePolicy {
    pub(crate) window_secs: u64,
    pub(crate) ban_threshold: u32,
    pub(crate) ban_duration_secs: u64,
}

fn check_ip_ban_in_tx(
    tx: &Transaction<'_>,
    ip: &str,
    now_secs: u64,
    guard: &WriteDeadlineGuard,
) -> PilotResult<Option<u64>> {
    let banned_until: Option<Option<i64>> = tx
        .query_row(
            "SELECT banned_until FROM login_failures WHERE ip = ?1",
            params![ip],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| map_write_sqlite_err(e, guard))?;
    let now_i64 = to_i64_saturating(now_secs);
    match banned_until.flatten() {
        Some(until) if until > now_i64 => {
            let remaining = u64::try_from(until.saturating_sub(now_i64))
                .unwrap_or(1)
                .max(1);
            Ok(Some(remaining))
        }
        _ => Ok(None),
    }
}

fn lookup_api_key_in_tx(
    tx: &Transaction<'_>,
    key_id: &str,
    guard: &WriteDeadlineGuard,
) -> PilotResult<Option<StoredApiKey>> {
    let row = tx
        .query_row(
            "SELECT key_id, secret_sha256, subject, scopes_json, totp_secret, require_totp, \
                    revoked, disabled, version, expires_at, last_used_at \
             FROM api_keys WHERE key_id = ?1",
            params![key_id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, Option<Vec<u8>>>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, i64>(6)?,
                    r.get::<_, i64>(7)?,
                    r.get::<_, i64>(8)?,
                    r.get::<_, Option<i64>>(9)?,
                    r.get::<_, Option<i64>>(10)?,
                ))
            },
        )
        .optional()
        .map_err(|e| map_write_sqlite_err(e, guard))?;

    let Some((
        key_id,
        secret_blob,
        subject,
        scopes_json,
        totp_secret,
        require_totp,
        revoked,
        disabled,
        version,
        expires_at,
        last_used_at,
    )) = row
    else {
        return Ok(None);
    };

    if secret_blob.len() != 32 {
        return Err(PilotError::storage_internal(StorageErrorKind::ReadFailed));
    }
    let mut secret_sha256 = [0u8; 32];
    secret_sha256.copy_from_slice(&secret_blob);
    let scopes: Vec<String> = serde_json::from_str(&scopes_json).unwrap_or_default();

    Ok(Some(StoredApiKey {
        key_id,
        secret_sha256,
        subject,
        scopes,
        totp_secret,
        require_totp: require_totp != 0,
        revoked: revoked != 0,
        disabled: disabled != 0,
        version: u64::try_from(version.max(1)).unwrap_or(1),
        expires_at_unix: expires_at.and_then(|v| u64::try_from(v).ok()),
        last_used_at_unix: last_used_at.and_then(|v| u64::try_from(v).ok()),
    }))
}

fn is_endpoint_allowed_in_tx(
    tx: &Transaction<'_>,
    key_id: &str,
    path: &str,
    guard: &WriteDeadlineGuard,
) -> PilotResult<bool> {
    let found: Option<i64> = tx
        .query_row(
            "SELECT 1 FROM api_key_endpoints \
             WHERE key_id = ?1 \
               AND ( \
                   endpoint_path = ?2 \
                   OR endpoint_path = '*' \
                   OR ( \
                       endpoint_path LIKE '%/*' \
                       AND substr(?2, 1, length(endpoint_path) - 1) = substr(endpoint_path, 1, length(endpoint_path) - 1) \
                   ) \
               ) \
             LIMIT 1",
            params![key_id, path],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| map_write_sqlite_err(e, guard))?;
    Ok(found.is_some())
}

fn fail_and_record_ip(
    tx: Transaction<'_>,
    client_ip: Option<&str>,
    now_secs: u64,
    policy: LoginFailurePolicy,
    reason: &'static str,
    guard: &WriteDeadlineGuard,
) -> PilotResult<AuthVerificationOutcome> {
    if let Some(ip) = client_ip {
        if !ip.is_empty() {
            let _ = record_login_failure_in_tx(
                &tx,
                ip,
                now_secs,
                policy.window_secs,
                policy.ban_threshold,
                policy.ban_duration_secs,
                guard,
            )?;
            guard.check_before_commit()?;
            tx.commit().map_err(|e| map_write_sqlite_err(e, guard))?;
        }
    }
    Ok(AuthVerificationOutcome::Unauthenticated { reason })
}

/// 单一 SQLite `IMMEDIATE` 写事务原子提交点：
/// 1. 核验来源 IP 封禁状态；
/// 2. 恒定时间校验 API Key 摘要、吊销/禁用态、过期时间与版本号；
/// 3. **先核对端点白名单**：未授权直接返回 `Forbidden`，绝不消耗有效 TOTP；
/// 4. 校验 TOTP 并对窗口内所有匹配步长原子写入 `totp_replay_nonces`（覆盖重叠窗口同码），
///    同时有界清理已过期记录；
/// 5. 鉴权失败时在同一事务内累加来源 IP 失败计数并在达到阈值后自动封禁。
pub(crate) fn write_verify_and_consume_auth(
    conn: &mut Connection,
    req: &AuthVerificationRequest,
    policy: LoginFailurePolicy,
    guard: &WriteDeadlineGuard,
) -> PilotResult<AuthVerificationOutcome> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| map_write_sqlite_err(e, guard))?;

    let ban_clock_secs = now_unix_secs().max(req.now_unix);

    // 1. 来源 IP 封禁预检。
    if let Some(ip) = req.client_ip.as_deref() {
        if !ip.is_empty() {
            if let Some(retry_after_secs) = check_ip_ban_in_tx(&tx, ip, ban_clock_secs, guard)? {
                return Ok(AuthVerificationOutcome::IpBanned { retry_after_secs });
            }
        }
    }

    // 2. 凭据解析缺失或格式错误时同样记录 IP 失败次数防探测。
    let Some((key_id, provided_hash)) = req.credentials.as_ref() else {
        return fail_and_record_ip(
            tx,
            req.client_ip.as_deref(),
            ban_clock_secs,
            policy,
            "invalid or missing api key",
            guard,
        );
    };

    // 3. 在同一写事务内读取 API Key 记录与版本号，杜绝并发吊销 TOCTOU。
    let record = match lookup_api_key_in_tx(&tx, key_id, guard)? {
        Some(rec) => rec,
        None => {
            let _ = provided_hash.ct_eq(&DUMMY_SECRET_SHA256);
            return fail_and_record_ip(
                tx,
                req.client_ip.as_deref(),
                ban_clock_secs,
                policy,
                "invalid api key",
                guard,
            );
        }
    };

    if !bool::from(provided_hash.ct_eq(&record.secret_sha256)) {
        return fail_and_record_ip(
            tx,
            req.client_ip.as_deref(),
            ban_clock_secs,
            policy,
            "invalid api key",
            guard,
        );
    }

    if record.revoked || record.disabled {
        return fail_and_record_ip(
            tx,
            req.client_ip.as_deref(),
            ban_clock_secs,
            policy,
            "api key is inactive",
            guard,
        );
    }

    if let Some(expires_at) = record.expires_at_unix {
        if req.now_unix >= expires_at {
            return fail_and_record_ip(
                tx,
                req.client_ip.as_deref(),
                ban_clock_secs,
                policy,
                "api key expired",
                guard,
            );
        }
    }

    // 4. 先校验端点白名单：拒绝未授权路径时绝不消耗有效 TOTP。
    if req.enforce_endpoint_whitelist
        && !is_endpoint_allowed_in_tx(&tx, &record.key_id, &req.request_path, guard)?
    {
        return Ok(AuthVerificationOutcome::Forbidden {
            reason: "endpoint not permitted for this api key",
        });
    }

    // 5. 校验并原子消费全部匹配步长的 TOTP。
    let totp_required = req.require_totp || record.require_totp;
    if totp_required {
        let Some(raw_totp) = req.totp_token.as_deref() else {
            return fail_and_record_ip(
                tx,
                req.client_ip.as_deref(),
                ban_clock_secs,
                policy,
                "missing or invalid totp token",
                guard,
            );
        };
        let Some(totp_secret) = record.totp_secret.as_deref() else {
            return fail_and_record_ip(
                tx,
                req.client_ip.as_deref(),
                ban_clock_secs,
                policy,
                "totp not configured for api key",
                guard,
            );
        };

        let window_steps = req.totp_window_steps.min(MAX_TOTP_WINDOW_STEPS);
        let matched_steps =
            verify_totp_matching_steps(totp_secret, raw_totp, req.now_unix, window_steps);
        if matched_steps.is_empty() {
            return fail_and_record_ip(
                tx,
                req.client_ip.as_deref(),
                ban_clock_secs,
                policy,
                "invalid totp token",
                guard,
            );
        }

        let token_hash = sha256_bytes(raw_totp.as_bytes());
        // 先检查是否任一匹配步长已被消费，防止重叠窗口同码通过另一相邻步长重放。
        for &step in &matched_steps {
            let exists: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM totp_replay_nonces \
                     WHERE key_id = ?1 AND time_step = ?2 AND token_hash = ?3 LIMIT 1",
                    params![
                        record.key_id,
                        to_i64_saturating(step),
                        token_hash.as_slice()
                    ],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| map_write_sqlite_err(e, guard))?;
            if exists.is_some() {
                return fail_and_record_ip(
                    tx,
                    req.client_ip.as_deref(),
                    ban_clock_secs,
                    policy,
                    "totp token already used",
                    guard,
                );
            }
        }

        let mut min_expires_at = u64::MAX;
        for &step in &matched_steps {
            let expires_at_unix = step
                .saturating_add(window_steps)
                .saturating_add(2)
                .saturating_mul(TOTP_PERIOD_SECS);
            min_expires_at = min_expires_at.min(expires_at_unix);
            let changed = tx
                .execute(
                    "INSERT OR IGNORE INTO totp_replay_nonces (key_id, time_step, token_hash, expires_at) \
                     VALUES (?1, ?2, ?3, ?4)",
                    params![
                        record.key_id,
                        to_i64_saturating(step),
                        token_hash.as_slice(),
                        to_i64_saturating(expires_at_unix),
                    ],
                )
                .map_err(|e| map_write_sqlite_err(e, guard))?;
            if changed != 1 {
                return fail_and_record_ip(
                    tx,
                    req.client_ip.as_deref(),
                    ban_clock_secs,
                    policy,
                    "totp token already used",
                    guard,
                );
            }
        }

        // 有界惰性清理过期防重放记录，且清理水位严禁越过当前窗口。
        let cleanup_cutoff =
            to_i64_saturating(now_unix_secs().min(min_expires_at.saturating_sub(300)));
        tx.execute(
            "DELETE FROM totp_replay_nonces \
             WHERE rowid IN ( \
                 SELECT rowid FROM totp_replay_nonces \
                 WHERE expires_at <= ?1 LIMIT 64 \
             )",
            params![cleanup_cutoff],
        )
        .map_err(|e| map_write_sqlite_err(e, guard))?;

        guard.check_before_commit()?;
        tx.commit().map_err(|e| map_write_sqlite_err(e, guard))?;
    }

    Ok(AuthVerificationOutcome::Allowed {
        caller_key: record,
        totp_verified: totp_required,
    })
}
