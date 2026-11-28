//! TUF 风格本地独立信任根、强绑定 `KeyId`、角色分离、密钥吊销与 `m-of-n` 严格验签。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::{DeployError, DeployResult};
use crate::trust::canonical::{hex_decode_lower_fixed, hex_encode_lower, sha256_bytes};

/// 单份签名信封允许携带的最大签名条目数，防止超大签名列表消耗验签 CPU。
pub const MAX_SIGNATURES_PER_ENVELOPE: usize = 32;

/// 默认时钟偏移容忍上限（60 秒）。
pub const DEFAULT_MAX_CLOCK_SKEW_SECS: u64 = 60;
/// 默认制品清单最长有效期（90 天）。
pub const DEFAULT_MAX_ARTIFACT_TTL_SECS: u64 = 90 * 24 * 3600;
/// 默认部署授权最长有效期（24 小时）。
pub const DEFAULT_MAX_AUTH_TTL_SECS: u64 = 24 * 3600;

/// 强绑定到 Ed25519 公钥字节的 `KeyId`：`SHA-256(verifying_key.to_bytes())` 的 64 位小写 hex。
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyId(String);

impl KeyId {
    /// 从 Ed25519 公钥派生确定性 `KeyId`。
    pub fn from_verifying_key(verifying_key: &VerifyingKey) -> Self {
        Self(hex_encode_lower(&sha256_bytes(verifying_key.as_bytes())))
    }

    /// 解析并校验 64 字符小写十六进制 `KeyId`。
    pub fn parse(hex: impl Into<String>) -> DeployResult<Self> {
        let s = hex.into();
        hex_decode_lower_fixed::<32>(&s)
            .map_err(|reason| DeployError::InvalidKeyFormat(format!("invalid key_id: {reason}")))?;
        Ok(Self(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for KeyId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl Serialize for KeyId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for KeyId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(raw).map_err(serde::de::Error::custom)
    }
}

/// 签名信封中的单条 Ed25519 签名记录。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvelopeSignature {
    pub key_id: KeyId,
    /// 128 字符小写十六进制编码的 64 字节 Ed25519 签名。
    pub signature_hex: String,
}

impl EnvelopeSignature {
    /// 构造签名记录。
    pub fn new(key_id: KeyId, signature: &Signature) -> Self {
        Self {
            key_id,
            signature_hex: hex_encode_lower(&signature.to_bytes()),
        }
    }

    /// 严格解码 64 字节 Ed25519 签名。
    pub fn decode_signature(&self) -> DeployResult<Signature> {
        let bytes = hex_decode_lower_fixed::<64>(&self.signature_hex).map_err(|reason| {
            DeployError::InvalidKeyFormat(format!(
                "invalid signature_hex for key {}: {reason}",
                self.key_id
            ))
        })?;
        Ok(Signature::from_bytes(&bytes))
    }
}

/// Ed25519 有限域素数 `p = 2^255 - 19` 的 32 字节小端编码。
const ED25519_FIELD_PRIME_LE: [u8; 32] = [
    0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
];

/// 按 RFC 8032 校验压缩 Ed25519 公钥的 `y` 坐标为严格规范编码（清除符号位后 `y < 2^255 - 19`）。
pub fn is_canonical_ed25519_encoding(raw: &[u8; 32]) -> bool {
    let mut y = *raw;
    y[31] &= 0x7f;
    for idx in (0..32).rev() {
        if y[idx] < ED25519_FIELD_PRIME_LE[idx] {
            return true;
        }
        if y[idx] > ED25519_FIELD_PRIME_LE[idx] {
            return false;
        }
    }
    false
}

/// 校验 Ed25519 公钥满足 RFC 8032 规范编码（`y < 2^255 - 19`）且非弱键（小阶点）。
pub fn validate_verifying_key_strong(vk: &VerifyingKey) -> DeployResult<()> {
    if !is_canonical_ed25519_encoding(vk.as_bytes()) {
        return Err(DeployError::InvalidKeyFormat(
            "non-canonical ed25519 verifying key encoding (y >= 2^255 - 19) is forbidden"
                .to_string(),
        ));
    }
    if vk.is_weak() {
        return Err(DeployError::InvalidKeyFormat(
            "weak (small-order) ed25519 verifying key is forbidden".to_string(),
        ));
    }
    Ok(())
}

/// 从 64 字符小写十六进制解码规范且非弱的 Ed25519 公钥。
pub fn parse_verifying_key_hex(hex: &str) -> DeployResult<VerifyingKey> {
    let bytes = hex_decode_lower_fixed::<32>(hex)
        .map_err(|reason| DeployError::InvalidKeyFormat(format!("invalid public key: {reason}")))?;
    if !is_canonical_ed25519_encoding(&bytes) {
        return Err(DeployError::InvalidKeyFormat(
            "non-canonical ed25519 verifying key encoding (y >= 2^255 - 19) is forbidden"
                .to_string(),
        ));
    }
    let vk = VerifyingKey::from_bytes(&bytes).map_err(|err| {
        DeployError::InvalidKeyFormat(format!("invalid ed25519 public key: {err}"))
    })?;
    validate_verifying_key_strong(&vk)?;
    Ok(vk)
}

/// 单个信任角色的 `m-of-n` 公钥集合。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoleKeySet {
    pub threshold: usize,
    pub keys: BTreeMap<KeyId, VerifyingKey>,
}

impl RoleKeySet {
    /// 以给定的阈值和公钥列表构造角色密钥集合。
    ///
    /// 强制校验：`1 <= threshold <= MAX_SIGNATURES_PER_ENVELOPE`、`threshold <= keys.len()`、
    /// 拒绝重复公钥与弱公钥（`vk.is_weak()`）。
    pub fn new(
        threshold: usize,
        verifying_keys: impl IntoIterator<Item = VerifyingKey>,
    ) -> DeployResult<Self> {
        let mut keys = BTreeMap::new();
        for vk in verifying_keys {
            validate_verifying_key_strong(&vk)?;
            let key_id = KeyId::from_verifying_key(&vk);
            if keys.insert(key_id.clone(), vk).is_some() {
                return Err(DeployError::InvalidTrustRoot(format!(
                    "duplicate verifying key in role key set: {key_id}"
                )));
            }
        }
        let set = Self { threshold, keys };
        set.validate("role")?;
        Ok(set)
    }

    /// 从 64 字符小写十六进制公钥列表构造角色密钥集合。
    pub fn from_hex_keys<I, S>(threshold: usize, hex_keys: I) -> DeployResult<Self>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut parsed = Vec::new();
        for hex in hex_keys {
            parsed.push(parse_verifying_key_hex(hex.as_ref())?);
        }
        Self::new(threshold, parsed)
    }

    /// 校验角色密钥集合的结构不变量（阈值范围、非弱公钥与 `KeyId == SHA-256(vk)` 绑定）。
    pub fn validate(&self, role_name: &str) -> DeployResult<()> {
        if self.keys.is_empty() {
            return Err(DeployError::InvalidTrustRoot(format!(
                "{role_name} key set must not be empty"
            )));
        }
        if self.threshold == 0 || self.threshold > self.keys.len() {
            return Err(DeployError::InvalidTrustRoot(format!(
                "{role_name} threshold ({}) must be within 1..={}",
                self.threshold,
                self.keys.len()
            )));
        }
        if self.threshold > MAX_SIGNATURES_PER_ENVELOPE {
            return Err(DeployError::InvalidTrustRoot(format!(
                "{role_name} threshold ({}) exceeds MAX_SIGNATURES_PER_ENVELOPE ({MAX_SIGNATURES_PER_ENVELOPE})",
                self.threshold
            )));
        }
        for (key_id, vk) in &self.keys {
            validate_verifying_key_strong(vk)?;
            let expected = KeyId::from_verifying_key(vk);
            if *key_id != expected {
                return Err(DeployError::InvalidTrustRoot(format!(
                    "{role_name} key_id {key_id} does not match SHA-256 of verifying key ({expected})"
                )));
            }
        }
        Ok(())
    }

    /// 返回排除已吊销密钥后的有效公钥数量。
    pub fn active_key_count(&self, revoked_keys: &BTreeSet<KeyId>) -> usize {
        self.keys
            .keys()
            .filter(|id| !revoked_keys.contains(*id))
            .count()
    }
}

/// 信任根时钟偏移与元数据有效期策略。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustClockPolicy {
    /// 允许的最大时钟超前偏移（秒）：要求 `issued_at <= now + max_clock_skew_secs`。
    pub max_clock_skew_secs: u64,
    /// 制品清单允许的最长有效期跨度（秒）：要求 `expires_at - issued_at <= max_artifact_ttl_secs`。
    pub max_artifact_ttl_secs: u64,
    /// 部署授权允许的最长有效期跨度（秒）：要求 `expires_at - issued_at <= max_auth_ttl_secs`。
    pub max_auth_ttl_secs: u64,
}

impl Default for TrustClockPolicy {
    fn default() -> Self {
        Self {
            max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
            max_artifact_ttl_secs: DEFAULT_MAX_ARTIFACT_TTL_SECS,
            max_auth_ttl_secs: DEFAULT_MAX_AUTH_TTL_SECS,
        }
    }
}

impl TrustClockPolicy {
    pub fn validate(&self) -> DeployResult<()> {
        if self.max_artifact_ttl_secs == 0 {
            return Err(DeployError::InvalidTrustRoot(
                "max_artifact_ttl_secs must be >= 1".to_string(),
            ));
        }
        if self.max_auth_ttl_secs == 0 {
            return Err(DeployError::InvalidTrustRoot(
                "max_auth_ttl_secs must be >= 1".to_string(),
            ));
        }
        Ok(())
    }
}

/// Worker 本地预置的独立发布信任根，与远端控制面通道及发布输入完全隔离。
///
/// 维护单调递增的 `trust_epoch`：每次吊销或轮换均递增代际，供控制器在切流提交前
/// 串行检测探活/编译期间是否发生信任变更。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalTrustRoot {
    pub artifact_publishers: RoleKeySet,
    pub deployment_authorizers: RoleKeySet,
    pub revoked_keys: BTreeSet<KeyId>,
    pub clock_policy: TrustClockPolicy,
    trust_epoch: u64,
}

impl LocalTrustRoot {
    /// 创建并立即校验本地独立信任根（初始 `trust_epoch = 1`）。
    pub fn new(
        artifact_publishers: RoleKeySet,
        deployment_authorizers: RoleKeySet,
    ) -> DeployResult<Self> {
        let root = Self {
            artifact_publishers,
            deployment_authorizers,
            revoked_keys: BTreeSet::new(),
            clock_policy: TrustClockPolicy::default(),
            trust_epoch: 1,
        };
        root.validate()?;
        Ok(root)
    }

    /// 返回当前信任根单调代际号。
    pub fn trust_epoch(&self) -> u64 {
        self.trust_epoch
    }

    /// 配置时钟与有效期策略并重新校验。
    pub fn with_clock_policy(mut self, clock_policy: TrustClockPolicy) -> DeployResult<Self> {
        self.clock_policy = clock_policy;
        self.validate()?;
        Ok(self)
    }

    /// 预置本地已吊销密钥集合。
    pub fn with_revoked_keys(mut self, revoked_keys: impl IntoIterator<Item = KeyId>) -> Self {
        self.revoked_keys.extend(revoked_keys);
        self
    }

    /// 立即吊销指定 `KeyId` 并递增 `trust_epoch`。
    pub fn revoke_key(&mut self, key_id: KeyId) {
        if self.revoked_keys.insert(key_id) {
            self.trust_epoch = self.trust_epoch.saturating_add(1);
        }
    }

    /// 判断 `KeyId` 是否已被本地吊销。
    pub fn is_revoked(&self, key_id: &KeyId) -> bool {
        self.revoked_keys.contains(key_id)
    }

    /// 轮换制品发布者公钥：校验非弱键、角色分离、`revoke_old` 归属当前角色且不等于新键，原子生效并递增 `trust_epoch`。
    pub fn rotate_artifact_publisher(
        &mut self,
        revoke_old: Option<&KeyId>,
        new_key: VerifyingKey,
    ) -> DeployResult<KeyId> {
        validate_verifying_key_strong(&new_key)?;
        let new_id = KeyId::from_verifying_key(&new_key);
        if self.deployment_authorizers.keys.contains_key(&new_id) {
            return Err(DeployError::InvalidTrustRoot(format!(
                "role separation violated: key {new_id} already belongs to deployment_authorizers"
            )));
        }
        if self.revoked_keys.contains(&new_id) {
            return Err(DeployError::InvalidTrustRoot(format!(
                "cannot add revoked key {new_id} as artifact_publisher"
            )));
        }
        if let Some(old_id) = revoke_old {
            if *old_id == new_id {
                return Err(DeployError::InvalidTrustRoot(
                    "revoke_old must not equal the newly rotated key".to_string(),
                ));
            }
            if !self.artifact_publishers.keys.contains_key(old_id) {
                return Err(DeployError::InvalidTrustRoot(format!(
                    "revoke_old key {old_id} does not belong to artifact_publishers"
                )));
            }
        }
        if let Some(old_id) = revoke_old {
            self.revoked_keys.insert(old_id.clone());
        }
        self.artifact_publishers
            .keys
            .insert(new_id.clone(), new_key);
        self.trust_epoch = self.trust_epoch.saturating_add(1);
        self.validate()?;
        Ok(new_id)
    }

    /// 轮换部署授权者公钥：校验非弱键、角色分离、`revoke_old` 归属当前角色且不等于新键，原子生效并递增 `trust_epoch`。
    pub fn rotate_deployment_authorizer(
        &mut self,
        revoke_old: Option<&KeyId>,
        new_key: VerifyingKey,
    ) -> DeployResult<KeyId> {
        validate_verifying_key_strong(&new_key)?;
        let new_id = KeyId::from_verifying_key(&new_key);
        if self.artifact_publishers.keys.contains_key(&new_id) {
            return Err(DeployError::InvalidTrustRoot(format!(
                "role separation violated: key {new_id} already belongs to artifact_publishers"
            )));
        }
        if self.revoked_keys.contains(&new_id) {
            return Err(DeployError::InvalidTrustRoot(format!(
                "cannot add revoked key {new_id} as deployment_authorizer"
            )));
        }
        if let Some(old_id) = revoke_old {
            if *old_id == new_id {
                return Err(DeployError::InvalidTrustRoot(
                    "revoke_old must not equal the newly rotated key".to_string(),
                ));
            }
            if !self.deployment_authorizers.keys.contains_key(old_id) {
                return Err(DeployError::InvalidTrustRoot(format!(
                    "revoke_old key {old_id} does not belong to deployment_authorizers"
                )));
            }
        }
        if let Some(old_id) = revoke_old {
            self.revoked_keys.insert(old_id.clone());
        }
        self.deployment_authorizers
            .keys
            .insert(new_id.clone(), new_key);
        self.trust_epoch = self.trust_epoch.saturating_add(1);
        self.validate()?;
        Ok(new_id)
    }

    /// 检查两个角色剔除吊销密钥后是否仍均满足阈值。
    pub fn has_quorum(&self) -> bool {
        self.artifact_publishers
            .active_key_count(&self.revoked_keys)
            >= self.artifact_publishers.threshold
            && self
                .deployment_authorizers
                .active_key_count(&self.revoked_keys)
                >= self.deployment_authorizers.threshold
    }

    /// 校验本地信任根全部安全不变量（含强制角色分离、非弱公钥与阈值上限）。
    pub fn validate(&self) -> DeployResult<()> {
        self.artifact_publishers.validate("artifact_publishers")?;
        self.deployment_authorizers
            .validate("deployment_authorizers")?;
        self.clock_policy.validate()?;

        for key_id in self.artifact_publishers.keys.keys() {
            if self.deployment_authorizers.keys.contains_key(key_id) {
                return Err(DeployError::InvalidTrustRoot(format!(
                    "role separation violated: key {key_id} appears in both artifact_publishers and deployment_authorizers"
                )));
            }
        }
        Ok(())
    }
}

/// 校验信封的 `m-of-n` 阈值签名（`verify_strict` + 按 `KeyId` 去重 + 吊销排除）。
pub fn verify_threshold_signatures(
    role_name: &str,
    role_keys: &RoleKeySet,
    revoked_keys: &BTreeSet<KeyId>,
    payload: &[u8],
    signatures: &[EnvelopeSignature],
) -> DeployResult<Vec<KeyId>> {
    if signatures.is_empty() {
        return Err(DeployError::SignatureVerificationFailed(format!(
            "{role_name} envelope contains no signatures (required threshold={})",
            role_keys.threshold
        )));
    }
    if signatures.len() > MAX_SIGNATURES_PER_ENVELOPE {
        return Err(DeployError::SignatureVerificationFailed(format!(
            "{role_name} envelope carries {} signatures, exceeding limit {}",
            signatures.len(),
            MAX_SIGNATURES_PER_ENVELOPE
        )));
    }

    let mut seen_key_ids = BTreeSet::new();
    let mut verified_signers = Vec::new();
    let mut revoked_hits = 0usize;
    let mut unknown_hits = 0usize;

    for sig_entry in signatures {
        if !seen_key_ids.insert(sig_entry.key_id.clone()) {
            return Err(DeployError::SignatureVerificationFailed(format!(
                "duplicate signer key_id {} in {role_name} envelope",
                sig_entry.key_id
            )));
        }
        let signature = sig_entry.decode_signature()?;
        if revoked_keys.contains(&sig_entry.key_id) {
            revoked_hits += 1;
            continue;
        }
        let Some(verifying_key) = role_keys.keys.get(&sig_entry.key_id) else {
            unknown_hits += 1;
            continue;
        };
        verifying_key
            .verify_strict(payload, &signature)
            .map_err(|_| {
                DeployError::SignatureVerificationFailed(format!(
                    "strict ed25519 verification failed for {role_name} key {}",
                    sig_entry.key_id
                ))
            })?;
        verified_signers.push(sig_entry.key_id.clone());
    }

    if verified_signers.len() < role_keys.threshold {
        return Err(DeployError::SignatureVerificationFailed(format!(
            "{role_name} threshold not met: valid={}, required={}, revoked_skipped={}, unknown_skipped={}",
            verified_signers.len(),
            role_keys.threshold,
            revoked_hits,
            unknown_hits
        )));
    }

    Ok(verified_signers)
}

/// 校验元数据时间窗：`issued_at <= now + skew`、`now < expires_at`、`0 < expires_at - issued_at <= max_ttl`。
pub fn validate_time_window(
    kind: &'static str,
    issued_at: u64,
    expires_at: u64,
    now_unix_secs: u64,
    max_clock_skew_secs: u64,
    max_ttl_secs: u64,
) -> DeployResult<()> {
    if expires_at <= issued_at {
        return Err(DeployError::InvalidEnvelope(format!(
            "{kind} expires_at ({expires_at}) must be greater than issued_at ({issued_at})"
        )));
    }
    let ttl_secs = expires_at - issued_at;
    if ttl_secs > max_ttl_secs {
        return Err(DeployError::MetadataTtlExceeded {
            kind,
            ttl_secs,
            max_ttl_secs,
        });
    }
    let max_allowed_issued = now_unix_secs.saturating_add(max_clock_skew_secs);
    if issued_at > max_allowed_issued {
        return Err(DeployError::MetadataNotYetValid {
            kind,
            issued_at,
            now: now_unix_secs,
            max_clock_skew_secs,
        });
    }
    if now_unix_secs >= expires_at {
        return Err(DeployError::MetadataExpired {
            kind,
            expires_at,
            now: now_unix_secs,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    fn sk(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    #[test]
    fn rejects_unreachable_threshold_weak_key_and_cross_role_revoke_old() {
        // 1. 超过 MAX_SIGNATURES_PER_ENVELOPE (32) 的阈值必须拒绝。
        let keys_33: Vec<VerifyingKey> = (1u8..=33).map(|s| sk(s).verifying_key()).collect();
        assert!(matches!(
            RoleKeySet::new(33, keys_33),
            Err(DeployError::InvalidTrustRoot(_))
        ));

        // 2. 弱公钥（Ed25519 单位元压缩点 0x01, 0x00..0x00）必须被拒绝。
        let mut weak_bytes = [0u8; 32];
        weak_bytes[0] = 1;
        let weak_vk = VerifyingKey::from_bytes(&weak_bytes).unwrap();
        assert!(weak_vk.is_weak());
        assert!(matches!(
            RoleKeySet::new(1, [weak_vk]),
            Err(DeployError::InvalidKeyFormat(_))
        ));

        // 3. 轮换校验：revoke_old 必须属于当前角色且不可等于新密钥；成功变更递增 trust_epoch。
        let (p1, p2, a1) = (sk(40), sk(41), sk(42));
        let mut root = LocalTrustRoot::new(
            RoleKeySet::new(1, [p1.verifying_key()]).unwrap(),
            RoleKeySet::new(1, [a1.verifying_key()]).unwrap(),
        )
        .unwrap();
        assert_eq!(root.trust_epoch(), 1);
        let a1_id = KeyId::from_verifying_key(&a1.verifying_key());
        let p2_id = KeyId::from_verifying_key(&p2.verifying_key());
        assert!(matches!(
            root.rotate_artifact_publisher(Some(&a1_id), p2.verifying_key()),
            Err(DeployError::InvalidTrustRoot(_))
        ));
        assert!(matches!(
            root.rotate_artifact_publisher(Some(&p2_id), p2.verifying_key()),
            Err(DeployError::InvalidTrustRoot(_))
        ));
        assert_eq!(root.trust_epoch(), 1);

        let p1_id = KeyId::from_verifying_key(&p1.verifying_key());
        root.rotate_artifact_publisher(Some(&p1_id), p2.verifying_key())
            .unwrap();
        assert_eq!(root.trust_epoch(), 2);
        root.revoke_key(p2_id);
        assert_eq!(root.trust_epoch(), 3);
    }

    #[test]
    fn rejects_non_canonical_ed25519_public_keys_with_y_ge_p() {
        // y = p, y = p + 1, y = 2^255 - 1（无论符号位为 0 还是 1）均必须拒绝。
        let y_eq_p = ED25519_FIELD_PRIME_LE;
        let mut y_eq_p_plus_1 = ED25519_FIELD_PRIME_LE;
        y_eq_p_plus_1[0] = 0xee;
        let y_max_no_sign = [
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ];
        let y_max_with_sign = [0xffu8; 32];

        for bad in [y_eq_p, y_eq_p_plus_1, y_max_no_sign, y_max_with_sign] {
            assert!(!is_canonical_ed25519_encoding(&bad));
            let hex = hex_encode_lower(&bad);
            assert!(matches!(
                parse_verifying_key_hex(&hex),
                Err(DeployError::InvalidKeyFormat(_))
            ));
        }

        // 在 y in [p, 2^255 - 1] 区间寻找一个 VerifyingKey::from_bytes 可解压的非规范点，
        // 确认 validate_verifying_key_strong 与 RoleKeySet::new 同样 fail-closed 拒绝。
        let mut found_non_canonical_curve_point = false;
        for low in 0xed..=0xffu8 {
            let mut candidate = ED25519_FIELD_PRIME_LE;
            candidate[0] = low;
            if let Ok(vk) = VerifyingKey::from_bytes(&candidate) {
                found_non_canonical_curve_point = true;
                assert!(matches!(
                    validate_verifying_key_strong(&vk),
                    Err(DeployError::InvalidKeyFormat(_))
                ));
                assert!(matches!(
                    RoleKeySet::new(1, [vk]),
                    Err(DeployError::InvalidKeyFormat(_))
                ));
            }
        }
        assert!(
            found_non_canonical_curve_point,
            "expected at least one non-canonical y >= p byte pattern accepted by curve decompression"
        );
    }
}
