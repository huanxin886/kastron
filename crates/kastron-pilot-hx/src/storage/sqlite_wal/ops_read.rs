use rusqlite::{Connection, OptionalExtension, params};

use crate::error::{PilotError, PilotResult, StorageErrorKind};
use crate::storage::models::{EndpointCatalogItem, EndpointMetrics, StoredApiKey};
use crate::storage::sqlite_wal::reader::map_read_sqlite_err;

fn to_i64_saturating(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

pub(crate) fn read_lookup_api_key(
    conn: &Connection,
    key_id: &str,
) -> PilotResult<Option<StoredApiKey>> {
    let mut stmt = conn
        .prepare_cached(
            "SELECT key_id, secret_sha256, subject, scopes_json, totp_secret, require_totp, \
                    revoked, disabled, version, expires_at, last_used_at \
             FROM api_keys WHERE key_id = ?1",
        )
        .map_err(map_read_sqlite_err)?;

    let row = stmt
        .query_row(params![key_id], |r| {
            let key_id: String = r.get(0)?;
            let secret_blob: Vec<u8> = r.get(1)?;
            let subject: String = r.get(2)?;
            let scopes_json: String = r.get(3)?;
            let totp_secret: Option<Vec<u8>> = r.get(4)?;
            let require_totp: i64 = r.get(5)?;
            let revoked: i64 = r.get(6)?;
            let disabled: i64 = r.get(7)?;
            let version: i64 = r.get(8)?;
            let expires_at: Option<i64> = r.get(9)?;
            let last_used_at: Option<i64> = r.get(10)?;
            Ok((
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
            ))
        })
        .optional()
        .map_err(map_read_sqlite_err)?;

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

pub(crate) fn read_is_endpoint_allowed(
    conn: &Connection,
    key_id: &str,
    path: &str,
) -> PilotResult<bool> {
    let mut stmt = conn
        .prepare_cached(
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
        )
        .map_err(map_read_sqlite_err)?;
    let found: Option<i64> = stmt
        .query_row(params![key_id, path], |r| r.get(0))
        .optional()
        .map_err(map_read_sqlite_err)?;
    Ok(found.is_some())
}

pub(crate) fn read_list_public_endpoints(
    conn: &Connection,
) -> PilotResult<Vec<EndpointCatalogItem>> {
    let mut stmt = conn
        .prepare_cached(
            "SELECT path, method, name, category, description, is_public, enabled, rate_limit_per_min \
             FROM endpoint_catalog \
             WHERE is_public = 1 AND enabled = 1 \
             ORDER BY category ASC, path ASC",
        )
        .map_err(map_read_sqlite_err)?;

    let rows = stmt
        .query_map([], |r| {
            Ok(EndpointCatalogItem {
                path: r.get(0)?,
                method: r.get(1)?,
                name: r.get(2)?,
                category: r.get(3)?,
                description: r.get(4)?,
                is_public: r.get::<_, i64>(5)? != 0,
                enabled: r.get::<_, i64>(6)? != 0,
                rate_limit_per_min: u32::try_from(r.get::<_, i64>(7)?.max(0)).unwrap_or(0),
            })
        })
        .map_err(map_read_sqlite_err)?;

    let mut out = Vec::new();
    for item in rows {
        out.push(item.map_err(map_read_sqlite_err)?);
    }
    Ok(out)
}

pub(crate) fn read_get_endpoint_detail(
    conn: &Connection,
    path: &str,
) -> PilotResult<Option<EndpointCatalogItem>> {
    let mut stmt = conn
        .prepare_cached(
            "SELECT path, method, name, category, description, is_public, enabled, rate_limit_per_min \
             FROM endpoint_catalog WHERE path = ?1",
        )
        .map_err(map_read_sqlite_err)?;

    stmt.query_row(params![path], |r| {
        Ok(EndpointCatalogItem {
            path: r.get(0)?,
            method: r.get(1)?,
            name: r.get(2)?,
            category: r.get(3)?,
            description: r.get(4)?,
            is_public: r.get::<_, i64>(5)? != 0,
            enabled: r.get::<_, i64>(6)? != 0,
            rate_limit_per_min: u32::try_from(r.get::<_, i64>(7)?.max(0)).unwrap_or(0),
        })
    })
    .optional()
    .map_err(map_read_sqlite_err)
}

pub(crate) fn read_is_ip_banned(conn: &Connection, ip: &str, now_secs: u64) -> PilotResult<bool> {
    let mut stmt = conn
        .prepare_cached("SELECT banned_until FROM login_failures WHERE ip = ?1")
        .map_err(map_read_sqlite_err)?;
    let banned_until: Option<Option<i64>> = stmt
        .query_row(params![ip], |r| r.get(0))
        .optional()
        .map_err(map_read_sqlite_err)?;
    match banned_until.flatten() {
        Some(until) => Ok(until > to_i64_saturating(now_secs)),
        None => Ok(false),
    }
}

pub(crate) fn read_endpoint_metrics(
    conn: &Connection,
    path: &str,
) -> PilotResult<Option<EndpointMetrics>> {
    let mut stmt = conn
        .prepare_cached(
            "SELECT path, total_hits, ok_hits, error_hits, last_flushed_at \
             FROM endpoint_metrics WHERE path = ?1",
        )
        .map_err(map_read_sqlite_err)?;
    stmt.query_row(params![path], |r| {
        let total = u64::try_from(r.get::<_, i64>(1)?.max(0)).unwrap_or(0);
        let ok = u64::try_from(r.get::<_, i64>(2)?.max(0)).unwrap_or(0);
        let err = u64::try_from(r.get::<_, i64>(3)?.max(0)).unwrap_or(0);
        let last_flushed = u64::try_from(r.get::<_, i64>(4)?.max(0)).ok();
        Ok(EndpointMetrics {
            path: r.get(0)?,
            total_hits: total,
            ok_hits: ok,
            error_hits: err,
            last_flushed_at_unix: last_flushed,
        })
    })
    .optional()
    .map_err(map_read_sqlite_err)
}
