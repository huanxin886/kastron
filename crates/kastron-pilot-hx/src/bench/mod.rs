mod http_client;
mod runner;
mod totp_pool;

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::config::Profile2C2G;
use crate::error::{PilotError, PilotResult};
use crate::storage::{CheckpointResult, WalHealthSnapshot};

pub use runner::run_2c2g_soak_drill;

pub const DEFAULT_SOAK_CONCURRENCY: usize = 16;
pub const DEFAULT_SOAK_TOTAL_REQUESTS: u64 = 400;
pub const DEFAULT_SOAK_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
pub const DEFAULT_SOAK_YIYAN_RATE_LIMIT: u64 = 1_000_000;
pub const DEFAULT_SOAK_SESSION_CREATE_RATE_LIMIT: u64 = 1_000_000;
pub const DEFAULT_SOAK_LOGIN_BAN_THRESHOLD: u32 = 100_000;

/// 压测时钟基准模式。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClockMode {
    /// 真实系统 UTC 时钟模式（不做虚拟步进，用于真实线上节律与低/中频受保护混合流量基准）。
    RealClock,
    /// 代际步进虚拟时钟高频写压力模式（固定 64 键池，用于 64 并发 / 128 等待槽写压力边界演练）。
    VirtualClockWriteStress,
}

/// 2C2G 混合压测流量权重配比。
///
/// 默认冻结配比：只读 `/yiyan`+`/info/*` 60%、受保护双因子 `/example/echo` 20%、
/// 会话 `/session/create+validate+revoke` 15%、异常/拒流探测 5%。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoakWorkloadMix {
    pub read_weight: u32,
    pub echo_weight: u32,
    pub session_weight: u32,
    pub fault_weight: u32,
}

impl Default for SoakWorkloadMix {
    fn default() -> Self {
        Self {
            read_weight: 60,
            echo_weight: 20,
            session_weight: 15,
            fault_weight: 5,
        }
    }
}

impl SoakWorkloadMix {
    pub fn total_weight(self) -> u32 {
        self.read_weight
            .saturating_add(self.echo_weight)
            .saturating_add(self.session_weight)
            .saturating_add(self.fault_weight)
    }

    pub fn validate(self) -> PilotResult<()> {
        if self.total_weight() == 0 {
            return Err(PilotError::invalid_config(
                "soak workload mix total weight must be greater than 0",
            ));
        }
        Ok(())
    }
}

/// 2C2G 持续压测与热发布演练配置。
#[derive(Clone, Debug)]
pub struct SoakWorkloadConfig {
    pub clock_mode: ClockMode,
    pub concurrency: usize,
    pub total_requests: Option<u64>,
    pub duration: Option<Duration>,
    pub mix: SoakWorkloadMix,
    pub trigger_hot_reload: bool,
    pub trigger_wal_checkpoint: bool,
    pub profile: Profile2C2G,
    pub db_path: Option<PathBuf>,
    pub request_timeout: Duration,
    pub yiyan_rate_limit_per_window: u64,
    pub session_create_rate_limit_per_window: u64,
    pub login_failure_ban_threshold: u32,
    pub secure_cookie: bool,
    pub wal_write_wait_budget: Option<Duration>,
    pub wal_busy_timeout: Option<Duration>,
}

impl Default for SoakWorkloadConfig {
    fn default() -> Self {
        Self::profile_2c2g()
    }
}

impl SoakWorkloadConfig {
    /// 冻结的 2C2G 标准虚拟时钟压测演练配置（16 并发 Keep-Alive、60/20/15/5 混合权重）。
    pub fn profile_2c2g() -> Self {
        Self {
            clock_mode: ClockMode::VirtualClockWriteStress,
            concurrency: DEFAULT_SOAK_CONCURRENCY,
            total_requests: Some(DEFAULT_SOAK_TOTAL_REQUESTS),
            duration: None,
            mix: SoakWorkloadMix::default(),
            trigger_hot_reload: true,
            trigger_wal_checkpoint: true,
            profile: Profile2C2G::frozen(),
            db_path: None,
            request_timeout: DEFAULT_SOAK_REQUEST_TIMEOUT,
            yiyan_rate_limit_per_window: DEFAULT_SOAK_YIYAN_RATE_LIMIT,
            session_create_rate_limit_per_window: DEFAULT_SOAK_SESSION_CREATE_RATE_LIMIT,
            login_failure_ban_threshold: DEFAULT_SOAK_LOGIN_BAN_THRESHOLD,
            secure_cookie: true,
            wal_write_wait_budget: None,
            wal_busy_timeout: None,
        }
    }

    /// 真实系统时钟 2C2G 混合基准配置（全程使用真实 UTC 时钟，不步进虚拟时钟）。
    pub fn real_clock_2c2g() -> Self {
        Self::profile_2c2g().with_clock_mode(ClockMode::RealClock)
    }

    /// 虚拟时钟 64 并发高频写压力边界配置（覆盖 2C2G `max_concurrency = 64` 边界）。
    pub fn virtual_clock_write_stress_64c() -> Self {
        Self::profile_2c2g()
            .with_clock_mode(ClockMode::VirtualClockWriteStress)
            .with_concurrency(64)
            .with_total_requests(Some(2000))
    }

    /// 适用于单元测试与 CI 快速回归的轻量压测配置。
    pub fn quick_smoke() -> Self {
        Self {
            clock_mode: ClockMode::VirtualClockWriteStress,
            concurrency: 8,
            total_requests: Some(160),
            duration: None,
            mix: SoakWorkloadMix::default(),
            trigger_hot_reload: true,
            trigger_wal_checkpoint: true,
            profile: Profile2C2G::frozen(),
            db_path: None,
            request_timeout: DEFAULT_SOAK_REQUEST_TIMEOUT,
            yiyan_rate_limit_per_window: DEFAULT_SOAK_YIYAN_RATE_LIMIT,
            session_create_rate_limit_per_window: DEFAULT_SOAK_SESSION_CREATE_RATE_LIMIT,
            login_failure_ban_threshold: DEFAULT_SOAK_LOGIN_BAN_THRESHOLD,
            secure_cookie: true,
            wal_write_wait_budget: None,
            wal_busy_timeout: None,
        }
    }

    pub fn with_clock_mode(mut self, mode: ClockMode) -> Self {
        self.clock_mode = mode;
        self
    }

    pub fn with_concurrency(mut self, concurrency: usize) -> Self {
        self.concurrency = concurrency;
        self
    }

    pub fn with_total_requests(mut self, total_requests: Option<u64>) -> Self {
        self.total_requests = total_requests;
        self
    }

    pub fn with_duration(mut self, duration: Option<Duration>) -> Self {
        self.duration = duration;
        self
    }

    pub fn with_mix(mut self, mix: SoakWorkloadMix) -> Self {
        self.mix = mix;
        self
    }

    pub fn with_trigger_hot_reload(mut self, enabled: bool) -> Self {
        self.trigger_hot_reload = enabled;
        self
    }

    pub fn with_trigger_wal_checkpoint(mut self, enabled: bool) -> Self {
        self.trigger_wal_checkpoint = enabled;
        self
    }

    pub fn with_profile(mut self, profile: Profile2C2G) -> Self {
        self.profile = profile;
        self
    }

    pub fn with_db_path(mut self, db_path: impl Into<PathBuf>) -> Self {
        self.db_path = Some(db_path.into());
        self
    }

    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    pub fn with_yiyan_rate_limit_per_window(mut self, limit: u64) -> Self {
        self.yiyan_rate_limit_per_window = limit;
        self
    }

    pub fn with_session_create_rate_limit_per_window(mut self, limit: u64) -> Self {
        self.session_create_rate_limit_per_window = limit;
        self
    }

    pub fn with_login_failure_ban_threshold(mut self, threshold: u32) -> Self {
        self.login_failure_ban_threshold = threshold;
        self
    }

    pub fn with_secure_cookie(mut self, secure: bool) -> Self {
        self.secure_cookie = secure;
        self
    }

    /// 可选覆盖演练存储的 WAL 单次写等待预算（`None` 时保持生产默认 `DEFAULT_WRITE_WAIT_BUDGET`）。
    pub fn with_wal_write_wait_budget(mut self, budget: Duration) -> Self {
        self.wal_write_wait_budget = Some(budget);
        self
    }

    /// 可选覆盖演练存储的 SQLite `busy_timeout`（`None` 时保持生产默认 `DEFAULT_BUSY_TIMEOUT`）。
    pub fn with_wal_busy_timeout(mut self, timeout: Duration) -> Self {
        self.wal_busy_timeout = Some(timeout);
        self
    }

    pub fn validate(&self) -> PilotResult<()> {
        self.profile.validate()?;
        self.mix.validate()?;
        if self.concurrency == 0 || self.concurrency > self.profile.max_connections {
            return Err(PilotError::invalid_config(
                "soak concurrency must be within 1..=profile.max_connections",
            ));
        }
        if self.total_requests.is_none() && self.duration.is_none() {
            return Err(PilotError::invalid_config(
                "either total_requests or duration must be specified",
            ));
        }
        if let Some(0) = self.total_requests {
            return Err(PilotError::invalid_config(
                "total_requests must be greater than 0 when set",
            ));
        }
        if let Some(dur) = self.duration {
            if dur.is_zero() {
                return Err(PilotError::invalid_config(
                    "duration must be greater than 0 when set",
                ));
            }
        }
        if self.request_timeout.is_zero() {
            return Err(PilotError::invalid_config(
                "request_timeout must be greater than 0",
            ));
        }
        if self.yiyan_rate_limit_per_window == 0 {
            return Err(PilotError::invalid_config(
                "yiyan_rate_limit_per_window must be greater than 0",
            ));
        }
        if self.session_create_rate_limit_per_window == 0 {
            return Err(PilotError::invalid_config(
                "session_create_rate_limit_per_window must be greater than 0",
            ));
        }
        if self.login_failure_ban_threshold == 0 {
            return Err(PilotError::invalid_config(
                "login_failure_ban_threshold must be greater than 0",
            ));
        }
        if let Some(budget) = self.wal_write_wait_budget {
            if budget < Duration::from_millis(1)
                || budget > Duration::from_secs(30)
                || budget.subsec_nanos() % 1_000_000 != 0
            {
                return Err(PilotError::invalid_config(
                    "wal_write_wait_budget must be a whole-millisecond duration within 1ms..=30s",
                ));
            }
        }
        if let Some(timeout) = self.wal_busy_timeout {
            if timeout < Duration::from_millis(1)
                || timeout > Duration::from_secs(30)
                || timeout.subsec_nanos() % 1_000_000 != 0
            {
                return Err(PilotError::invalid_config(
                    "wal_busy_timeout must be a whole-millisecond duration within 1ms..=30s",
                ));
            }
        }
        Ok(())
    }
}

/// 压测延迟分位数摘要（毫秒）。
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct LatencySummary {
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub max_ms: f64,
    pub mean_ms: f64,
}

/// 2C2G 压测硬门禁 SLO 阈值，用于 [`SoakReport::verify_slo`] 判定退出码与回归验收。
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct SoakSloThresholds {
    pub min_success_rate: f64,
    pub max_unexpected_responses: u64,
    pub max_transport_errors: u64,
    pub min_rps: f64,
    pub max_p95_ms: f64,
    pub max_p99_ms: f64,
    pub max_wal_peak_bytes: u64,
    pub max_wal_after_shutdown_bytes: u64,
    pub max_reload_drain_ms: f64,
    pub require_clean_reload: bool,
    pub require_checkpoint_executed: bool,
    pub require_metrics_consistent: bool,
    pub max_write_wait_timeouts: u64,
    pub max_write_overloads: u64,
}

impl Default for SoakSloThresholds {
    fn default() -> Self {
        Self::frozen_2c2g()
    }
}

impl SoakSloThresholds {
    /// 冻结的 2C2G `--release` 生产演练硬门禁 SLO。
    pub fn frozen_2c2g() -> Self {
        Self {
            min_success_rate: 0.999,
            max_unexpected_responses: 0,
            max_transport_errors: 0,
            min_rps: 1000.0,
            max_p95_ms: 25.0,
            max_p99_ms: 80.0,
            max_wal_peak_bytes: 16 * 1024 * 1024,
            max_wal_after_shutdown_bytes: 1024 * 1024,
            max_reload_drain_ms: 1000.0,
            require_clean_reload: true,
            require_checkpoint_executed: true,
            require_metrics_consistent: true,
            max_write_wait_timeouts: 0,
            max_write_overloads: 0,
        }
    }

    /// 适用于 debug 模式单元测试与 CI 快速回归的宽松吞吐/延迟门禁（仍零容忍异常状态码与丢数）。
    pub fn smoke() -> Self {
        Self {
            min_success_rate: 1.0,
            max_unexpected_responses: 0,
            max_transport_errors: 0,
            min_rps: 50.0,
            max_p95_ms: 500.0,
            max_p99_ms: 1500.0,
            max_wal_peak_bytes: 16 * 1024 * 1024,
            max_wal_after_shutdown_bytes: 1024 * 1024,
            max_reload_drain_ms: 3000.0,
            require_clean_reload: true,
            require_checkpoint_executed: true,
            require_metrics_consistent: true,
            max_write_wait_timeouts: 0,
            max_write_overloads: 0,
        }
    }
}

/// 2C2G 持续压测与热发布演练报告。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SoakReport {
    pub clock_mode: ClockMode,
    pub total_requests: u64,
    pub normal_requests: u64,
    pub succeeded_requests: u64,
    pub expected_fault_responses: u64,
    pub unexpected_responses: u64,
    pub transport_errors: u64,
    pub initial_disconnects: u64,
    pub reconnects: u64,
    pub status_counts: BTreeMap<u16, u64>,
    pub elapsed_ms: f64,
    pub rps: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub max_ms: f64,
    pub latency: LatencySummary,
    pub reload_executed: bool,
    pub reload_drain_ms: Option<f64>,
    pub reload_drain_clean: Option<bool>,
    pub checkpoint_result: Option<CheckpointResult>,
    pub wal_before: WalHealthSnapshot,
    pub wal_after: WalHealthSnapshot,
    pub metrics_recorded: u64,
    pub metrics_persisted: u64,
    pub metrics_persisted_on_disk: u64,
    pub metrics_consistent: bool,
}

impl SoakReport {
    /// 依据冻结 SLO 阈值校验压测报告，全部满足返回 `Ok(())`，否则返回全部违约原因列表。
    pub fn verify_slo(&self, slo: &SoakSloThresholds) -> Result<(), Vec<String>> {
        let mut violations = Vec::new();

        if self.total_requests == 0 {
            violations.push("total_requests is 0".to_owned());
        }
        let success_rate = if self.normal_requests == 0 {
            1.0
        } else {
            self.succeeded_requests as f64 / self.normal_requests as f64
        };
        if success_rate < slo.min_success_rate {
            violations.push(format!(
                "normal traffic success rate {:.4} < min_success_rate {:.4} ({}/{})",
                success_rate, slo.min_success_rate, self.succeeded_requests, self.normal_requests
            ));
        }
        if self.unexpected_responses > slo.max_unexpected_responses {
            violations.push(format!(
                "unexpected_responses {} > max_unexpected_responses {}",
                self.unexpected_responses, slo.max_unexpected_responses
            ));
        }
        if self.transport_errors > slo.max_transport_errors {
            violations.push(format!(
                "transport_errors {} > max_transport_errors {}",
                self.transport_errors, slo.max_transport_errors
            ));
        }
        if self.rps < slo.min_rps {
            violations.push(format!("rps {:.2} < min_rps {:.2}", self.rps, slo.min_rps));
        }
        if self.p95_ms > slo.max_p95_ms {
            violations.push(format!(
                "p95_ms {:.3} > max_p95_ms {:.3}",
                self.p95_ms, slo.max_p95_ms
            ));
        }
        if self.p99_ms > slo.max_p99_ms {
            violations.push(format!(
                "p99_ms {:.3} > max_p99_ms {:.3}",
                self.p99_ms, slo.max_p99_ms
            ));
        }
        if self.wal_after.peak_wal_bytes > slo.max_wal_peak_bytes {
            violations.push(format!(
                "peak_wal_bytes {} > max_wal_peak_bytes {}",
                self.wal_after.peak_wal_bytes, slo.max_wal_peak_bytes
            ));
        }
        if self.wal_after.wal_bytes > slo.max_wal_after_shutdown_bytes {
            violations.push(format!(
                "wal_bytes after shutdown {} > max_wal_after_shutdown_bytes {}",
                self.wal_after.wal_bytes, slo.max_wal_after_shutdown_bytes
            ));
        }
        if self.wal_after.write_wait_timeouts > slo.max_write_wait_timeouts {
            violations.push(format!(
                "write_wait_timeouts {} > max_write_wait_timeouts {}",
                self.wal_after.write_wait_timeouts, slo.max_write_wait_timeouts
            ));
        }
        if self.wal_after.write_overloads > slo.max_write_overloads {
            violations.push(format!(
                "write_overloads {} > max_write_overloads {}",
                self.wal_after.write_overloads, slo.max_write_overloads
            ));
        }
        if slo.require_clean_reload {
            if !self.reload_executed {
                violations.push("hot reload was required but not executed".to_owned());
            } else {
                if self.reload_drain_clean != Some(true) {
                    violations.push(format!(
                        "hot reload drain was not clean: {:?}",
                        self.reload_drain_clean
                    ));
                }
                if let Some(drain_ms) = self.reload_drain_ms {
                    if drain_ms > slo.max_reload_drain_ms {
                        violations.push(format!(
                            "reload_drain_ms {:.3} > max_reload_drain_ms {:.3}",
                            drain_ms, slo.max_reload_drain_ms
                        ));
                    }
                }
            }
        }
        if slo.require_checkpoint_executed && self.checkpoint_result.is_none() {
            violations.push("WAL checkpoint was required but not executed".to_owned());
        }
        if slo.require_metrics_consistent
            && (!self.metrics_consistent
                || self.metrics_recorded != self.metrics_persisted_on_disk
                || self.wal_after.pending_metric_hits != 0)
        {
            violations.push(format!(
                "metrics mismatch: recorded={}, persisted_on_disk={}, pending={}",
                self.metrics_recorded,
                self.metrics_persisted_on_disk,
                self.wal_after.pending_metric_hits
            ));
        }

        if violations.is_empty() {
            Ok(())
        } else {
            Err(violations)
        }
    }
}
