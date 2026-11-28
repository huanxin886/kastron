use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// TOTP 时间步长（30 秒，遵循 RFC 6238 默认周期）。
pub const TOTP_PERIOD_SECS: u64 = 30;
/// `Hx-Api` 兼容的 8 位十进制动态口令位数。
pub const TOTP_DIGITS: u32 = 8;
/// 允许的最大时钟偏斜步数上限，严禁配置无限窗口放大重放面。
pub const MAX_TOTP_WINDOW_STEPS: u64 = 5;

const TOTP_MODULO: u32 = 100_000_000;

/// 注入或默认使用的 UTC Unix 秒级时钟。
pub type UnixClockFn = Arc<dyn Fn() -> u64 + Send + Sync + 'static>;

/// 默认系统时钟全局单调高水位，防止宿主机系统时间回拨导致过期凭据或旧步长复活。
static SYSTEM_CLOCK_HIGH_WATER: AtomicU64 = AtomicU64::new(0);

type HmacSha256 = Hmac<Sha256>;

/// 计算字节切片的 SHA-256 摘要。
pub fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(input);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// 返回具备单调高水位保护的默认 UTC Unix 秒级时钟。
pub fn default_unix_clock() -> UnixClockFn {
    Arc::new(|| {
        let sample = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut observed = SYSTEM_CLOCK_HIGH_WATER.load(Ordering::Relaxed);
        loop {
            if sample <= observed {
                return observed;
            }
            match SYSTEM_CLOCK_HIGH_WATER.compare_exchange_weak(
                observed,
                sample,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return sample,
                Err(actual) => observed = actual,
            }
        }
    })
}

/// 基于 `HMAC-SHA256(secret, floor(unix_secs / 30))` 动态截断计算 8 位十进制 TOTP。
///
/// 算法出处：RFC 4226 §5.3 动态截断 + RFC 6238 §4.2 SHA-256 扩展。
pub fn compute_totp_token(secret: &[u8], unix_secs: u64) -> String {
    compute_totp_for_step(secret, unix_secs / TOTP_PERIOD_SECS)
}

/// 基于给定 `time_step` 计算 8 位十进制 TOTP（供窗口校验与确定性单测复用）。
pub fn compute_totp_for_step(secret: &[u8], time_step: u64) -> String {
    let mut mac =
        HmacSha256::new_from_slice(secret).expect("HMAC-SHA256 accepts secret keys of any length");
    mac.update(&time_step.to_be_bytes());
    let digest = mac.finalize().into_bytes();

    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    let binary = u32::from_be_bytes([
        digest[offset] & 0x7f,
        digest[offset + 1],
        digest[offset + 2],
        digest[offset + 3],
    ]);
    let code = binary % TOTP_MODULO;
    format!("{code:08}")
}

/// 在 `±window_steps` 范围内以恒定时间比对 8 位 TOTP，返回窗口内**所有**命中的 `time_step`。
///
/// 全量遍历完整窗口且收集全部匹配步长：
/// 1. 避免前置步长提前返回泄露时钟偏斜方向；
/// 2. 当重叠窗口内多个步长碰巧生成同一 8 位码时，允许调用方原子消费全部匹配步长，防止跨步重放。
pub fn verify_totp_matching_steps(
    secret: &[u8],
    provided: &str,
    unix_secs: u64,
    window_steps: u64,
) -> Vec<u64> {
    if secret.is_empty()
        || provided.len() != TOTP_DIGITS as usize
        || !provided.bytes().all(|b| b.is_ascii_digit())
    {
        return Vec::new();
    }

    let clamped_window = window_steps.min(MAX_TOTP_WINDOW_STEPS);
    let current_step = unix_secs / TOTP_PERIOD_SECS;
    let start_step = current_step.saturating_sub(clamped_window);
    let end_step = current_step.saturating_add(clamped_window);
    let provided_bytes = provided.as_bytes();

    let mut matched = Vec::new();
    for step in start_step..=end_step {
        let expected = compute_totp_for_step(secret, step);
        if bool::from(expected.as_bytes().ct_eq(provided_bytes)) {
            matched.push(step);
        }
    }
    matched
}

/// 在 `±window_steps` 范围内以恒定时间比对 8 位 TOTP，成功时返回首个命中的 `time_step`。
pub fn verify_totp_window(
    secret: &[u8],
    provided: &str,
    unix_secs: u64,
    window_steps: u64,
) -> Option<u64> {
    verify_totp_matching_steps(secret, provided, unix_secs, window_steps)
        .into_iter()
        .next()
}
