use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// 严格无歧义的人性化时长配置类型。
///
/// 反序列化支持：
/// - 带明确单位的组合字符串（如 `"250ms"`、`"10s"`、`"15m"`、`"1h"`、`"1h30m"`、`"1d12h"`）；
/// - 非负整数（严格解释为毫秒，避免与秒混淆）。
///
/// 显式拒绝负值、空串、缺少单位的纯数字字符串、重复单位、未知单位与算术溢出。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HumanDuration(pub Duration);

impl HumanDuration {
    pub const fn from_duration(duration: Duration) -> Self {
        Self(duration)
    }

    pub const fn from_millis(millis: u64) -> Self {
        Self(Duration::from_millis(millis))
    }

    pub const fn from_secs(secs: u64) -> Self {
        Self(Duration::from_secs(secs))
    }

    pub const fn as_duration(self) -> Duration {
        self.0
    }

    pub const fn is_zero(self) -> bool {
        self.0.is_zero()
    }

    pub fn parse_str(input: &str) -> Result<Self, String> {
        let s = input.trim();
        if s.is_empty() {
            return Err("duration string must not be empty".to_string());
        }
        if s.starts_with('-') || s.starts_with('+') {
            return Err("duration must not have a leading sign".to_string());
        }

        let bytes = s.as_bytes();
        let mut idx = 0usize;
        let mut total = Duration::ZERO;
        let mut seen_unit_mask: u8 = 0;

        while idx < bytes.len() {
            let num_start = idx;
            while idx < bytes.len() && bytes[idx].is_ascii_digit() {
                idx += 1;
            }
            if idx == num_start {
                return Err("expected digits in duration string".to_string());
            }
            let num_str = &s[num_start..idx];
            let amount = num_str
                .parse::<u64>()
                .map_err(|_| "duration numeric component overflow".to_string())?;

            let unit_start = idx;
            while idx < bytes.len() && !bytes[idx].is_ascii_digit() {
                idx += 1;
            }
            if idx == unit_start {
                return Err(
                    "missing duration unit (use explicit suffix like ns, us, ms, s, m, h, d)"
                        .to_string(),
                );
            }
            let unit = &s[unit_start..idx];
            let (part, bit) = match unit {
                "d" => {
                    let secs = amount
                        .checked_mul(86_400)
                        .ok_or_else(|| "duration overflow".to_string())?;
                    (Duration::from_secs(secs), 1u8 << 0)
                }
                "h" => {
                    let secs = amount
                        .checked_mul(3_600)
                        .ok_or_else(|| "duration overflow".to_string())?;
                    (Duration::from_secs(secs), 1u8 << 1)
                }
                "m" => {
                    let secs = amount
                        .checked_mul(60)
                        .ok_or_else(|| "duration overflow".to_string())?;
                    (Duration::from_secs(secs), 1u8 << 2)
                }
                "s" => (Duration::from_secs(amount), 1u8 << 3),
                "ms" => (Duration::from_millis(amount), 1u8 << 4),
                "us" | "µs" => (Duration::from_micros(amount), 1u8 << 5),
                "ns" => (Duration::from_nanos(amount), 1u8 << 6),
                _ => {
                    return Err(
                        "unknown duration unit (supported: ns, us, ms, s, m, h, d)".to_string()
                    );
                }
            };

            if seen_unit_mask & bit != 0 {
                return Err("duplicate duration unit".to_string());
            }
            seen_unit_mask |= bit;

            total = total
                .checked_add(part)
                .ok_or_else(|| "total duration overflow".to_string())?;
        }

        Ok(Self(total))
    }
}

impl From<Duration> for HumanDuration {
    fn from(value: Duration) -> Self {
        Self(value)
    }
}

impl From<HumanDuration> for Duration {
    fn from(value: HumanDuration) -> Self {
        value.0
    }
}

impl FromStr for HumanDuration {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_str(s)
    }
}

impl fmt::Display for HumanDuration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.is_zero() {
            return f.write_str("0ms");
        }
        let mut secs = self.0.as_secs();
        let mut nanos = self.0.subsec_nanos();
        let mut written = false;

        let days = secs / 86_400;
        secs %= 86_400;
        if days > 0 {
            write!(f, "{days}d")?;
            written = true;
        }
        let hours = secs / 3_600;
        secs %= 3_600;
        if hours > 0 {
            write!(f, "{hours}h")?;
            written = true;
        }
        let mins = secs / 60;
        secs %= 60;
        if mins > 0 {
            write!(f, "{mins}m")?;
            written = true;
        }
        if secs > 0 {
            write!(f, "{secs}s")?;
            written = true;
        }
        let ms = nanos / 1_000_000;
        nanos %= 1_000_000;
        if ms > 0 {
            write!(f, "{ms}ms")?;
            written = true;
        }
        let us = nanos / 1_000;
        nanos %= 1_000;
        if us > 0 {
            write!(f, "{us}us")?;
            written = true;
        }
        if nanos > 0 || !written {
            write!(f, "{nanos}ns")?;
        }
        Ok(())
    }
}

impl Serialize for HumanDuration {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for HumanDuration {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct DurationVisitor;

        impl Visitor<'_> for DurationVisitor {
            type Value = HumanDuration;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a duration string (e.g. \"250ms\", \"10s\", \"1h30m\") or non-negative integer milliseconds")
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(HumanDuration(Duration::from_millis(v)))
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                if v < 0 {
                    return Err(E::custom("duration cannot be negative"));
                }
                Ok(HumanDuration(Duration::from_millis(v as u64)))
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                HumanDuration::parse_str(v).map_err(E::custom)
            }
        }

        deserializer.deserialize_any(DurationVisitor)
    }
}

/// 严格无歧义的人性化字节大小配置类型。
///
/// 反序列化支持：
/// - 非负整数（字节数）；
/// - 带明确单位的字符串：二进制 IEC 单位（`KiB`/`MiB`/`GiB`/`TiB`，1024 进制）与
///   十进制 SI 单位（`B`/`KB`/`MB`/`GB`/`TB`，1000 进制），严格区分二者并拒绝负值、小数、未知单位与溢出。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HumanBytes(pub u64);

impl HumanBytes {
    pub const fn from_bytes(bytes: u64) -> Self {
        Self(bytes)
    }

    pub const fn as_u64(self) -> u64 {
        self.0
    }

    pub fn as_usize(self, field: &str) -> Result<usize, String> {
        usize::try_from(self.0)
            .map_err(|_| format!("{field} ({} bytes) exceeds platform usize::MAX", self.0))
    }

    pub fn parse_str(input: &str) -> Result<Self, String> {
        let s = input.trim();
        if s.is_empty() {
            return Err("byte size string must not be empty".to_string());
        }
        if s.starts_with('-') || s.starts_with('+') {
            return Err("byte size must not have a leading sign".to_string());
        }

        let digit_end = s
            .bytes()
            .position(|b| !b.is_ascii_digit())
            .unwrap_or(s.len());
        if digit_end == 0 {
            return Err("expected leading digits in byte size".to_string());
        }

        let amount = s[..digit_end]
            .parse::<u64>()
            .map_err(|_| "byte size integer overflow".to_string())?;
        let suffix = s[digit_end..].trim();

        let multiplier: u64 = match suffix.to_ascii_lowercase().as_str() {
            "" | "b" => 1,
            "kb" => 1_000,
            "mb" => 1_000_000,
            "gb" => 1_000_000_000,
            "tb" => 1_000_000_000_000,
            "kib" => 1024,
            "mib" => 1024 * 1024,
            "gib" => 1024 * 1024 * 1024,
            "tib" => 1024 * 1024 * 1024 * 1024,
            _ => {
                return Err(
                    "unknown byte unit (supported: B, KB, MB, GB, TB, KiB, MiB, GiB, TiB)"
                        .to_string(),
                );
            }
        };

        let bytes = amount
            .checked_mul(multiplier)
            .ok_or_else(|| "byte size overflow".to_string())?;
        Ok(Self(bytes))
    }
}

impl From<u64> for HumanBytes {
    fn from(value: u64) -> Self {
        Self(value)
    }
}

impl From<HumanBytes> for u64 {
    fn from(value: HumanBytes) -> Self {
        value.0
    }
}

impl FromStr for HumanBytes {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_str(s)
    }
}

impl fmt::Display for HumanBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const TIB: u64 = 1024 * 1024 * 1024 * 1024;
        const GIB: u64 = 1024 * 1024 * 1024;
        const MIB: u64 = 1024 * 1024;
        const KIB: u64 = 1024;

        let v = self.0;
        if v == 0 {
            return f.write_str("0B");
        }
        if v % TIB == 0 {
            write!(f, "{}TiB", v / TIB)
        } else if v % GIB == 0 {
            write!(f, "{}GiB", v / GIB)
        } else if v % MIB == 0 {
            write!(f, "{}MiB", v / MIB)
        } else if v % KIB == 0 {
            write!(f, "{}KiB", v / KIB)
        } else {
            write!(f, "{v}B")
        }
    }
}

impl Serialize for HumanBytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for HumanBytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct BytesVisitor;

        impl Visitor<'_> for BytesVisitor {
            type Value = HumanBytes;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a byte size string (e.g. \"256KiB\", \"16MiB\", \"10MB\") or non-negative integer bytes")
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(HumanBytes(v))
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                if v < 0 {
                    return Err(E::custom("byte size cannot be negative"));
                }
                Ok(HumanBytes(v as u64))
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                HumanBytes::parse_str(v).map_err(E::custom)
            }
        }

        deserializer.deserialize_any(BytesVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_formats_human_durations() {
        assert_eq!(
            HumanDuration::parse_str("250ms").unwrap().as_duration(),
            Duration::from_millis(250)
        );
        assert_eq!(
            HumanDuration::parse_str("10s").unwrap().as_duration(),
            Duration::from_secs(10)
        );
        assert_eq!(
            HumanDuration::parse_str("15m").unwrap().as_duration(),
            Duration::from_secs(900)
        );
        assert_eq!(
            HumanDuration::parse_str("1h30m").unwrap().as_duration(),
            Duration::from_secs(5400)
        );
        assert_eq!(
            HumanDuration::parse_str("1h30m").unwrap().to_string(),
            "1h30m"
        );

        let from_int: HumanDuration = serde_json::from_str("500").unwrap();
        assert_eq!(from_int.as_duration(), Duration::from_millis(500));

        for bad in ["", "-5s", "10", "10x", "10s5s", "99999999999999999999d"] {
            assert!(HumanDuration::parse_str(bad).is_err(), "{bad} must fail");
        }
        assert!(serde_json::from_str::<HumanDuration>("-10").is_err());
    }

    #[test]
    fn parses_and_formats_human_bytes() {
        assert_eq!(
            HumanBytes::parse_str("256KiB").unwrap().as_u64(),
            256 * 1024
        );
        assert_eq!(
            HumanBytes::parse_str("16MiB").unwrap().as_u64(),
            16 * 1024 * 1024
        );
        assert_eq!(
            HumanBytes::parse_str("1GiB").unwrap().as_u64(),
            1024 * 1024 * 1024
        );
        assert_eq!(HumanBytes::parse_str("4KB").unwrap().as_u64(), 4_000);
        assert_eq!(HumanBytes::parse_str("10MB").unwrap().as_u64(), 10_000_000);
        assert_eq!(HumanBytes::parse_str("1024B").unwrap().as_u64(), 1024);
        assert_eq!(HumanBytes::parse_str("1024").unwrap().as_u64(), 1024);
        assert_eq!(
            HumanBytes::from_bytes(16 * 1024 * 1024).to_string(),
            "16MiB"
        );

        let from_int: HumanBytes = serde_json::from_str("4096").unwrap();
        assert_eq!(from_int.as_u64(), 4096);

        for bad in ["", "-1MiB", "1.5MiB", "16Mi", "16XB", "999999999999999TiB"] {
            assert!(HumanBytes::parse_str(bad).is_err(), "{bad} must fail");
        }
        assert!(serde_json::from_str::<HumanBytes>("-1").is_err());
    }
}
