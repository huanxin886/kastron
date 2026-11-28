use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::config::validate_plugin_id;
use crate::error::{IpcError, IpcResult};
use crate::platform::random_bytes;

/// 作用域会话令牌允许的操作权限。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TokenOperation {
    Handshake,
    Invoke,
    Ping,
    Shutdown,
}

/// 绑定插件受众、操作作用域与单调时钟有效期的 256-bit 一次性会话令牌。
///
/// - 密钥通过操作系统 CSPRNG（Windows `BCryptGenRandom`）生成，由 `Zeroizing<[u8; 32]>` 托管析构清零；
/// - 有效期完全基于单调时钟 [`Instant`]，不受系统墙钟回拨影响；
/// - 令牌核验使用 `subtle::ConstantTimeEq` 防时序侧信道；
/// - 支持通过 [`Self::consume_for_handshake`] / [`Self::consume_at`] 跨副本共享原子一次性消费，杜绝重放；
/// - `Debug`/`Display` 恒输出 `<redacted>`。
#[derive(Clone)]
pub struct ScopedSessionToken {
    secret: Zeroizing<[u8; 32]>,
    audience: String,
    allowed_ops: BTreeSet<TokenOperation>,
    issued_at: Instant,
    expires_at: Instant,
    consumed: Arc<AtomicBool>,
}

impl ScopedSessionToken {
    /// 签发一个新的短时效作用域会话令牌。
    pub fn issue(
        audience: impl Into<String>,
        allowed_ops: impl IntoIterator<Item = TokenOperation>,
        ttl: Duration,
    ) -> IpcResult<Self> {
        let audience = audience.into();
        validate_plugin_id(&audience)?;
        if ttl.is_zero() {
            return Err(IpcError::InvalidConfig(
                "session token ttl must be non-zero".to_string(),
            ));
        }
        let ops: BTreeSet<TokenOperation> = allowed_ops.into_iter().collect();
        if ops.is_empty() {
            return Err(IpcError::InvalidConfig(
                "session token allowed_ops must not be empty".to_string(),
            ));
        }
        let mut secret = Zeroizing::new([0u8; 32]);
        random_bytes(&mut *secret)?;
        let now = Instant::now();
        let expires_at = now
            .checked_add(ttl)
            .ok_or_else(|| IpcError::InvalidConfig("session token ttl overflow".to_string()))?;
        Ok(Self {
            secret,
            audience,
            allowed_ops: ops,
            issued_at: now,
            expires_at,
            consumed: Arc::new(AtomicBool::new(false)),
        })
    }

    /// 签发用于握手及正常会话操作（`Handshake`/`Invoke`/`Ping`/`Shutdown`）的默认插件令牌。
    pub fn issue_for_handshake(audience: impl Into<String>, ttl: Duration) -> IpcResult<Self> {
        Self::issue(
            audience,
            [
                TokenOperation::Handshake,
                TokenOperation::Invoke,
                TokenOperation::Ping,
                TokenOperation::Shutdown,
            ],
            ttl,
        )
    }

    pub fn audience(&self) -> &str {
        &self.audience
    }

    pub fn allowed_ops(&self) -> &BTreeSet<TokenOperation> {
        &self.allowed_ops
    }

    pub fn allows_operation(&self, op: TokenOperation) -> bool {
        self.allowed_ops.contains(&op)
    }

    pub fn issued_at(&self) -> Instant {
        self.issued_at
    }

    pub fn expires_at(&self) -> Instant {
        self.expires_at
    }

    pub fn is_expired(&self) -> bool {
        Instant::now() >= self.expires_at
    }

    pub fn is_consumed(&self) -> bool {
        self.consumed.load(Ordering::Acquire)
    }

    /// 编码为自动清零的 64 字符小写十六进制传输串。
    pub fn to_wire_token_zeroizing(&self) -> Zeroizing<String> {
        Zeroizing::new(encode_hex_lower(&*self.secret))
    }

    /// 编码为 64 字符小写十六进制传输串，供装入 `SidecarBootstrap`（其 `Drop` 自动清零）。
    pub fn to_wire_token(&self) -> String {
        encode_hex_lower(&*self.secret)
    }

    /// 按当前单调时钟校验出示的令牌、受众与操作权限（不消费令牌）。
    pub fn verify(
        &self,
        presented_wire_token: &str,
        expected_audience: &str,
        required_op: TokenOperation,
    ) -> IpcResult<()> {
        self.verify_at(
            presented_wire_token,
            expected_audience,
            required_op,
            Instant::now(),
        )
    }

    /// 校验并原子消费握手令牌：同一枚令牌仅允许一次握手成功，重放立即返回 [`IpcError::TokenReplayed`]。
    pub fn consume_for_handshake(
        &self,
        presented_wire_token: &str,
        expected_audience: &str,
    ) -> IpcResult<()> {
        self.consume_at(
            presented_wire_token,
            expected_audience,
            TokenOperation::Handshake,
            Instant::now(),
        )
    }

    /// 按显式单调时钟校验并原子消费令牌。
    pub fn consume_at(
        &self,
        presented_wire_token: &str,
        expected_audience: &str,
        required_op: TokenOperation,
        now: Instant,
    ) -> IpcResult<()> {
        self.verify_at(presented_wire_token, expected_audience, required_op, now)?;
        if self
            .consumed
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(IpcError::TokenReplayed);
        }
        Ok(())
    }

    /// 按显式传入的单调时钟时刻校验令牌，便于确定性边界测试。
    pub fn verify_at(
        &self,
        presented_wire_token: &str,
        expected_audience: &str,
        required_op: TokenOperation,
        now: Instant,
    ) -> IpcResult<()> {
        if self.is_consumed() {
            return Err(IpcError::TokenReplayed);
        }
        if now >= self.expires_at {
            return Err(IpcError::TokenExpired);
        }
        if expected_audience != self.audience {
            return Err(IpcError::TokenAudienceMismatch);
        }
        if !self.allowed_ops.contains(&required_op) {
            return Err(IpcError::TokenScopeDenied);
        }
        let decoded = decode_hex_32(presented_wire_token).ok_or(IpcError::TokenInvalid)?;
        if !constant_time_eq(&*self.secret, &*decoded) {
            return Err(IpcError::TokenInvalid);
        }
        Ok(())
    }
}

impl fmt::Debug for ScopedSessionToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScopedSessionToken")
            .field("audience", &self.audience)
            .field("allowed_ops", &self.allowed_ops)
            .field("consumed", &self.is_consumed())
            .field("secret", &"<redacted>")
            .finish()
    }
}

impl fmt::Display for ScopedSessionToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ScopedSessionToken(audience={}, consumed={}, token=<redacted>)",
            self.audience,
            self.is_consumed()
        )
    }
}

/// 基于经审计 `subtle::ConstantTimeEq` 的常量时间字节切片比较，防止通过逐字节早退泄露密钥前缀信息。
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    bool::from(a.ct_eq(b))
}

pub(crate) fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex_32(hex: &str) -> Option<Zeroizing<[u8; 32]>> {
    let raw = hex.as_bytes();
    if raw.len() != 64 {
        return None;
    }
    let mut out = Zeroizing::new([0u8; 32]);
    for (i, chunk) in raw.chunks_exact(2).enumerate() {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issues_verifies_consumes_once_and_redacts_scoped_token() {
        let token =
            ScopedSessionToken::issue("echo", [TokenOperation::Handshake], Duration::from_secs(30))
                .expect("issue token");
        let wire = token.to_wire_token_zeroizing();
        assert_eq!(wire.len(), 64);

        // Debug 与 Display 严禁包含明文令牌
        let dbg_str = format!("{token:?}");
        let disp_str = format!("{token}");
        assert!(dbg_str.contains("<redacted>"));
        assert!(disp_str.contains("<redacted>"));
        assert!(!dbg_str.contains(wire.as_str()));
        assert!(!disp_str.contains(wire.as_str()));

        // 正确核验通过
        assert!(
            token
                .verify(&wire, "echo", TokenOperation::Handshake)
                .is_ok()
        );

        // 受众不匹配拒绝
        assert!(matches!(
            token.verify(&wire, "other-plugin", TokenOperation::Handshake),
            Err(IpcError::TokenAudienceMismatch)
        ));

        // 作用域越权拒绝
        assert!(matches!(
            token.verify(&wire, "echo", TokenOperation::Shutdown),
            Err(IpcError::TokenScopeDenied)
        ));

        // 篡改单比特拒绝
        let mut tampered = wire.to_string();
        let replacement = if tampered.starts_with('0') { "1" } else { "0" };
        tampered.replace_range(0..1, replacement);
        assert!(matches!(
            token.verify(&tampered, "echo", TokenOperation::Handshake),
            Err(IpcError::TokenInvalid)
        ));

        // 单调时钟过期拒绝
        let after_expiry = token.expires_at() + Duration::from_millis(1);
        assert!(matches!(
            token.verify_at(&wire, "echo", TokenOperation::Handshake, after_expiry),
            Err(IpcError::TokenExpired)
        ));

        // 原子一次性消费：首次成功，克隆副本与原令牌均不可重放
        let cloned = token.clone();
        assert!(token.consume_for_handshake(&wire, "echo").is_ok());
        assert!(token.is_consumed());
        assert!(cloned.is_consumed());
        assert!(matches!(
            cloned.consume_for_handshake(&wire, "echo"),
            Err(IpcError::TokenReplayed)
        ));
    }

    #[test]
    fn generates_distinct_random_tokens() {
        let t1 = ScopedSessionToken::issue_for_handshake("p1", Duration::from_secs(10)).unwrap();
        let t2 = ScopedSessionToken::issue_for_handshake("p1", Duration::from_secs(10)).unwrap();
        assert_ne!(t1.to_wire_token(), t2.to_wire_token());
        assert!(t1.allows_operation(TokenOperation::Handshake));
        assert!(t1.allows_operation(TokenOperation::Invoke));
        assert!(constant_time_eq(b"hello", b"hello"));
        assert!(!constant_time_eq(b"hello", b"hellp"));
        assert!(!constant_time_eq(b"hello", b"hell"));
    }
}
