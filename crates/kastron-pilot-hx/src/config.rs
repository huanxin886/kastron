use std::path::PathBuf;
use std::time::Duration;

use kastron::{KastronConfig, MAX_TIMEOUT_DURATION};
use tokio::sync::Semaphore;

use crate::auth::MAX_TOTP_WINDOW_STEPS;
use crate::error::{PilotError, PilotResult};

pub const DEFAULT_WORKER_THREADS: usize = 2;
pub const DEFAULT_MAX_CONNECTIONS: usize = 256;
pub const DEFAULT_MAX_CONCURRENCY: usize = 64;
pub const DEFAULT_MAX_WAIT_QUEUE: usize = 128;
pub const DEFAULT_MAX_BODY_BYTES: usize = 256 * 1024;
pub const DEFAULT_DRAIN_GRACE_PERIOD: Duration = Duration::from_secs(5);
pub const DEFAULT_PEAK_RSS_TARGET_BYTES: usize = 128 * 1024 * 1024;

/// 通用运行规格允许的单请求体字节硬上限（128 MiB），防止误配置触发无界内存放大。
pub const HARD_MAX_BODY_BYTES: usize = 128 * 1024 * 1024;

pub const DEFAULT_READ_POOL_SIZE: usize = 4;
pub const DEFAULT_BUSY_TIMEOUT: Duration = Duration::from_millis(250);
pub const DEFAULT_WRITE_WAIT_BUDGET: Duration = Duration::from_millis(150);
pub const DEFAULT_MAX_WRITE_QUEUE: usize = 128;
pub const DEFAULT_WAL_AUTOCHECKPOINT_PAGES: u32 = 1000;
pub const DEFAULT_MAX_WAL_BYTES_SOFT: u64 = 16 * 1024 * 1024;
pub const DEFAULT_METRICS_FLUSH_INTERVAL: Duration = Duration::from_millis(500);
pub const DEFAULT_TOTP_WINDOW_STEPS: u64 = 1;
pub const DEFAULT_USAGE_TOUCH_DEBOUNCE: Duration = Duration::from_secs(30);
pub const DEFAULT_LOGIN_FAILURE_WINDOW: Duration = Duration::from_secs(15 * 60);
pub const DEFAULT_LOGIN_FAILURE_BAN_THRESHOLD: u32 = 5;
pub const DEFAULT_LOGIN_FAILURE_BAN_DURATION: Duration = Duration::from_secs(15 * 60);

/// 通用单机运行容量与超时预算配置。
///
/// 所有字段均可自由定制，同时提供 `preset_2c2g()`、`preset_4c8g()`、`preset_8c16g()`
/// 与 `custom()` 快捷预设；`frozen()` 与 [`Profile2C2G`] 别名保留向后兼容。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeProfile {
    pub worker_threads: usize,
    pub max_connections: usize,
    pub max_concurrency: usize,
    pub max_wait_queue: usize,
    pub max_body_bytes: usize,
    pub drain_grace_period: Duration,
    pub peak_rss_target_bytes: usize,
    pub header_read_timeout: Duration,
    pub body_read_timeout: Duration,
    pub handler_header_timeout: Duration,
    pub stream_idle_timeout: Duration,
}

/// 向后兼容 M5 2C2G 命名别名；新代码请直接使用 [`RuntimeProfile`]。
pub type Profile2C2G = RuntimeProfile;

impl RuntimeProfile {
    /// 返回与 M5 2C2G 容量基线严格一致的冻结配置（等同 [`Self::preset_2c2g`]）。
    pub fn frozen() -> Self {
        Self::preset_2c2g()
    }

    /// 2C2G 轻量单机预设（2 workers / 256 conns / 64 conc / 128 queue / 256 KiB body / 128 MiB RSS）。
    pub fn preset_2c2g() -> Self {
        Self {
            worker_threads: DEFAULT_WORKER_THREADS,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            max_concurrency: DEFAULT_MAX_CONCURRENCY,
            max_wait_queue: DEFAULT_MAX_WAIT_QUEUE,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            drain_grace_period: DEFAULT_DRAIN_GRACE_PERIOD,
            peak_rss_target_bytes: DEFAULT_PEAK_RSS_TARGET_BYTES,
            header_read_timeout: Duration::from_secs(10),
            body_read_timeout: Duration::from_secs(15),
            handler_header_timeout: Duration::from_secs(15),
            stream_idle_timeout: Duration::from_secs(30),
        }
    }

    /// 4C8G 常规单机预设（4 workers / 1024 conns / 256 conc / 512 queue / 2 MiB body / 512 MiB RSS）。
    pub fn preset_4c8g() -> Self {
        Self {
            worker_threads: 4,
            max_connections: 1024,
            max_concurrency: 256,
            max_wait_queue: 512,
            max_body_bytes: 2 * 1024 * 1024,
            drain_grace_period: Duration::from_secs(10),
            peak_rss_target_bytes: 512 * 1024 * 1024,
            header_read_timeout: Duration::from_secs(10),
            body_read_timeout: Duration::from_secs(30),
            handler_header_timeout: Duration::from_secs(30),
            stream_idle_timeout: Duration::from_secs(60),
        }
    }

    /// 8C16G 高配单机预设（8 workers / 4096 conns / 512 conc / 1024 queue / 2 MiB body / 2 GiB RSS）。
    ///
    /// 并发满体积请求体上限控制在 `512 × 2 MiB = 1 GiB`，为 2 GiB 峰值 RSS 目标留出充足余量；
    /// 如需更大单请求体，可在 `custom` 规格下自由配置至 `HARD_MAX_BODY_BYTES`（128 MiB）。
    pub fn preset_8c16g() -> Self {
        Self {
            worker_threads: 8,
            max_connections: 4096,
            max_concurrency: 512,
            max_wait_queue: 1024,
            max_body_bytes: 2 * 1024 * 1024,
            drain_grace_period: Duration::from_secs(15),
            peak_rss_target_bytes: 2 * 1024 * 1024 * 1024,
            header_read_timeout: Duration::from_secs(10),
            body_read_timeout: Duration::from_secs(60),
            handler_header_timeout: Duration::from_secs(60),
            stream_idle_timeout: Duration::from_secs(120),
        }
    }

    /// 对齐 [`KastronConfig::default`] 的自由定制起点，便于在此基础上链式覆盖任意参数。
    pub fn custom() -> Self {
        let core = KastronConfig::default();
        Self {
            worker_threads: 4,
            max_connections: core.max_connections,
            max_concurrency: core.max_concurrency,
            max_wait_queue: core.max_wait_queue,
            max_body_bytes: core.max_body_bytes,
            drain_grace_period: Duration::from_secs(10),
            peak_rss_target_bytes: 512 * 1024 * 1024,
            header_read_timeout: core.header_read_timeout,
            body_read_timeout: core.body_read_timeout,
            handler_header_timeout: core.handler_header_timeout,
            stream_idle_timeout: core.stream_idle_timeout,
        }
    }

    pub fn with_worker_threads(mut self, worker_threads: usize) -> Self {
        self.worker_threads = worker_threads;
        self
    }

    pub fn with_max_connections(mut self, max_connections: usize) -> Self {
        self.max_connections = max_connections;
        self
    }

    pub fn with_max_concurrency(mut self, max_concurrency: usize) -> Self {
        self.max_concurrency = max_concurrency;
        self
    }

    pub fn with_max_wait_queue(mut self, max_wait_queue: usize) -> Self {
        self.max_wait_queue = max_wait_queue;
        self
    }

    pub fn with_max_body_bytes(mut self, max_body_bytes: usize) -> Self {
        self.max_body_bytes = max_body_bytes;
        self
    }

    pub fn with_drain_grace_period(mut self, drain_grace_period: Duration) -> Self {
        self.drain_grace_period = drain_grace_period;
        self
    }

    pub fn with_peak_rss_target_bytes(mut self, peak_rss_target_bytes: usize) -> Self {
        self.peak_rss_target_bytes = peak_rss_target_bytes;
        self
    }

    pub fn with_header_read_timeout(mut self, timeout: Duration) -> Self {
        self.header_read_timeout = timeout;
        self
    }

    pub fn with_body_read_timeout(mut self, timeout: Duration) -> Self {
        self.body_read_timeout = timeout;
        self
    }

    pub fn with_handler_header_timeout(mut self, timeout: Duration) -> Self {
        self.handler_header_timeout = timeout;
        self
    }

    pub fn with_stream_idle_timeout(mut self, timeout: Duration) -> Self {
        self.stream_idle_timeout = timeout;
        self
    }

    pub fn validate(&self) -> PilotResult<()> {
        if self.worker_threads == 0 {
            return Err(PilotError::invalid_config(
                "worker_threads must be greater than 0",
            ));
        }
        if self.max_connections == 0 || self.max_connections > Semaphore::MAX_PERMITS {
            return Err(PilotError::invalid_config(format!(
                "max_connections must be within 1..={}",
                Semaphore::MAX_PERMITS
            )));
        }
        if self.max_concurrency == 0 || self.max_concurrency > self.max_connections {
            return Err(PilotError::invalid_config(
                "max_concurrency must be within 1..=max_connections",
            ));
        }
        if self.max_wait_queue > Semaphore::MAX_PERMITS
            || self
                .max_concurrency
                .checked_add(self.max_wait_queue)
                .is_none()
        {
            return Err(PilotError::invalid_config(format!(
                "max_wait_queue must be within 0..={} and not overflow max_concurrency + max_wait_queue",
                Semaphore::MAX_PERMITS
            )));
        }
        if self.max_body_bytes == 0 || self.max_body_bytes > HARD_MAX_BODY_BYTES {
            return Err(PilotError::invalid_config(format!(
                "max_body_bytes must be within 1..={HARD_MAX_BODY_BYTES} (128 MiB)"
            )));
        }
        validate_timeout_bound("drain_grace_period", self.drain_grace_period)?;
        if self.peak_rss_target_bytes < 16 * 1024 * 1024 {
            return Err(PilotError::invalid_config(
                "peak_rss_target_bytes must be at least 16 MiB",
            ));
        }
        validate_timeout_bound("header_read_timeout", self.header_read_timeout)?;
        validate_timeout_bound("body_read_timeout", self.body_read_timeout)?;
        validate_timeout_bound("handler_header_timeout", self.handler_header_timeout)?;
        validate_timeout_bound("stream_idle_timeout", self.stream_idle_timeout)?;
        Ok(())
    }

    /// 转换为 `KastronAppBuilder` 可直接挂载的 [`KastronConfig`]。
    pub fn to_kastron_config(&self) -> KastronConfig {
        KastronConfig {
            max_body_bytes: self.max_body_bytes,
            header_read_timeout: self.header_read_timeout,
            body_read_timeout: self.body_read_timeout,
            handler_header_timeout: self.handler_header_timeout,
            stream_idle_timeout: self.stream_idle_timeout,
            max_concurrency: self.max_concurrency,
            max_connections: self.max_connections,
            max_wait_queue: self.max_wait_queue,
        }
    }
}

fn validate_timeout_bound(field: &str, value: Duration) -> PilotResult<()> {
    if value.is_zero() {
        return Err(PilotError::invalid_config(format!(
            "{field} must be greater than 0"
        )));
    }
    if value > MAX_TIMEOUT_DURATION
        || std::time::Instant::now().checked_add(value).is_none()
        || tokio::time::Instant::now().checked_add(value).is_none()
    {
        return Err(PilotError::invalid_config(format!(
            "{field} exceeds maximum representable timeout ({}s)",
            MAX_TIMEOUT_DURATION.as_secs()
        )));
    }
    Ok(())
}

impl Default for RuntimeProfile {
    fn default() -> Self {
        Self::frozen()
    }
}

/// 单机 SQLite WAL 窄存储运行配置。
///
/// 通过有界写队列 + 单次写等待预算 (`write_wait_budget`) + 软 WAL 体积阈值 + 热路径指标定时批刷，
/// 防止高并发写争用演变为长尾雪崩与 WAL 文件失控膨胀。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalStorageConfig {
    pub db_path: PathBuf,
    pub read_pool_size: usize,
    pub busy_timeout: Duration,
    pub write_wait_budget: Duration,
    pub max_write_queue: usize,
    pub wal_autocheckpoint_pages: u32,
    pub max_wal_bytes_soft: u64,
    pub metrics_flush_interval: Duration,
    pub totp_window_steps: u64,
    pub usage_touch_debounce: Duration,
    pub login_failure_window: Duration,
    pub login_failure_ban_threshold: u32,
    pub login_failure_ban_duration: Duration,
}

impl WalStorageConfig {
    pub fn new(db_path: impl Into<PathBuf>) -> Self {
        Self {
            db_path: db_path.into(),
            read_pool_size: DEFAULT_READ_POOL_SIZE,
            busy_timeout: DEFAULT_BUSY_TIMEOUT,
            write_wait_budget: DEFAULT_WRITE_WAIT_BUDGET,
            max_write_queue: DEFAULT_MAX_WRITE_QUEUE,
            wal_autocheckpoint_pages: DEFAULT_WAL_AUTOCHECKPOINT_PAGES,
            max_wal_bytes_soft: DEFAULT_MAX_WAL_BYTES_SOFT,
            metrics_flush_interval: DEFAULT_METRICS_FLUSH_INTERVAL,
            totp_window_steps: DEFAULT_TOTP_WINDOW_STEPS,
            usage_touch_debounce: DEFAULT_USAGE_TOUCH_DEBOUNCE,
            login_failure_window: DEFAULT_LOGIN_FAILURE_WINDOW,
            login_failure_ban_threshold: DEFAULT_LOGIN_FAILURE_BAN_THRESHOLD,
            login_failure_ban_duration: DEFAULT_LOGIN_FAILURE_BAN_DURATION,
        }
    }

    pub fn with_read_pool_size(mut self, size: usize) -> Self {
        self.read_pool_size = size;
        self
    }

    pub fn with_busy_timeout(mut self, timeout: Duration) -> Self {
        self.busy_timeout = timeout;
        self
    }

    pub fn with_write_wait_budget(mut self, budget: Duration) -> Self {
        self.write_wait_budget = budget;
        self
    }

    pub fn with_max_write_queue(mut self, capacity: usize) -> Self {
        self.max_write_queue = capacity;
        self
    }

    pub fn with_wal_autocheckpoint_pages(mut self, pages: u32) -> Self {
        self.wal_autocheckpoint_pages = pages;
        self
    }

    pub fn with_max_wal_bytes_soft(mut self, bytes: u64) -> Self {
        self.max_wal_bytes_soft = bytes;
        self
    }

    pub fn with_metrics_flush_interval(mut self, interval: Duration) -> Self {
        self.metrics_flush_interval = interval;
        self
    }

    pub fn with_totp_window_steps(mut self, steps: u64) -> Self {
        self.totp_window_steps = steps;
        self
    }

    pub fn with_usage_touch_debounce(mut self, debounce: Duration) -> Self {
        self.usage_touch_debounce = debounce;
        self
    }

    pub fn with_login_failure_policy(
        mut self,
        window: Duration,
        threshold: u32,
        ban_duration: Duration,
    ) -> Self {
        self.login_failure_window = window;
        self.login_failure_ban_threshold = threshold;
        self.login_failure_ban_duration = ban_duration;
        self
    }

    pub fn validate(&self) -> PilotResult<()> {
        let path_str = self.db_path.to_string_lossy();
        if self.db_path.as_os_str().is_empty() || path_str.trim().is_empty() {
            return Err(PilotError::invalid_config("db_path must not be empty"));
        }
        // 拒绝纯 `:memory:` 路径，因为独立只读连接池无法共享单连接私有内存库。
        if path_str == ":memory:" {
            return Err(PilotError::invalid_config(
                "WAL mode with separate read pool requires a filesystem path, not :memory:",
            ));
        }
        if self.read_pool_size == 0 || self.read_pool_size > 64 {
            return Err(PilotError::invalid_config(
                "read_pool_size must be within 1..=64",
            ));
        }
        if self.busy_timeout < Duration::from_millis(1)
            || self.busy_timeout > Duration::from_secs(30)
            || self.busy_timeout.subsec_nanos() % 1_000_000 != 0
        {
            return Err(PilotError::invalid_config(
                "busy_timeout must be a whole-millisecond duration within 1ms..=30s",
            ));
        }
        if self.write_wait_budget < Duration::from_millis(1)
            || self.write_wait_budget > Duration::from_secs(30)
            || self.write_wait_budget.subsec_nanos() % 1_000_000 != 0
        {
            return Err(PilotError::invalid_config(
                "write_wait_budget must be a whole-millisecond duration within 1ms..=30s",
            ));
        }
        if self.max_write_queue == 0 || self.max_write_queue > 4096 {
            return Err(PilotError::invalid_config(
                "max_write_queue must be within 1..=4096",
            ));
        }
        if self.wal_autocheckpoint_pages == 0 {
            return Err(PilotError::invalid_config(
                "wal_autocheckpoint_pages must be greater than 0",
            ));
        }
        if self.max_wal_bytes_soft < 64 * 1024 {
            return Err(PilotError::invalid_config(
                "max_wal_bytes_soft must be at least 64 KiB",
            ));
        }
        if self.metrics_flush_interval < Duration::from_millis(1)
            || self.metrics_flush_interval > MAX_TIMEOUT_DURATION
            || self.metrics_flush_interval.subsec_nanos() % 1_000_000 != 0
        {
            return Err(PilotError::invalid_config(
                "metrics_flush_interval must be a whole-millisecond duration >= 1ms",
            ));
        }
        if self.totp_window_steps > MAX_TOTP_WINDOW_STEPS {
            return Err(PilotError::invalid_config(format!(
                "totp_window_steps must be <= {MAX_TOTP_WINDOW_STEPS}"
            )));
        }
        if self.usage_touch_debounce < Duration::from_secs(1)
            || self.usage_touch_debounce > MAX_TIMEOUT_DURATION
            || self.usage_touch_debounce.subsec_nanos() != 0
        {
            return Err(PilotError::invalid_config(
                "usage_touch_debounce must be a whole-second duration >= 1s",
            ));
        }
        if self.login_failure_window < Duration::from_secs(1)
            || self.login_failure_window > MAX_TIMEOUT_DURATION
            || self.login_failure_window.subsec_nanos() != 0
            || self.login_failure_ban_threshold == 0
            || self.login_failure_ban_duration < Duration::from_secs(1)
            || self.login_failure_ban_duration > MAX_TIMEOUT_DURATION
            || self.login_failure_ban_duration.subsec_nanos() != 0
        {
            return Err(PilotError::invalid_config(
                "login failure policy durations must be whole-second durations >= 1s and threshold >= 1",
            ));
        }
        Ok(())
    }
}

/// 试点服务聚合配置。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PilotConfig {
    pub profile: RuntimeProfile,
    pub storage: WalStorageConfig,
}

impl PilotConfig {
    pub fn new(db_path: impl Into<PathBuf>) -> Self {
        Self {
            profile: RuntimeProfile::frozen(),
            storage: WalStorageConfig::new(db_path),
        }
    }

    pub fn with_profile(mut self, profile: RuntimeProfile) -> Self {
        self.profile = profile;
        self
    }

    pub fn with_storage(mut self, storage: WalStorageConfig) -> Self {
        self.storage = storage;
        self
    }

    pub fn validate(&self) -> PilotResult<()> {
        self.profile.validate()?;
        self.storage.validate()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frozen_profile_matches_2c2g_budget() {
        let profile = Profile2C2G::frozen();
        assert_eq!(profile, RuntimeProfile::preset_2c2g());
        assert_eq!(profile.worker_threads, 2);
        assert_eq!(profile.max_connections, 256);
        assert_eq!(profile.max_concurrency, 64);
        assert_eq!(profile.max_wait_queue, 128);
        assert_eq!(profile.max_body_bytes, 256 * 1024);
        assert_eq!(profile.drain_grace_period, Duration::from_secs(5));
        assert_eq!(profile.peak_rss_target_bytes, 128 * 1024 * 1024);
        assert!(profile.validate().is_ok());

        let kastron_cfg = profile.to_kastron_config();
        assert_eq!(kastron_cfg.max_connections, 256);
        assert_eq!(kastron_cfg.max_concurrency, 64);
        assert_eq!(kastron_cfg.max_wait_queue, 128);
        assert_eq!(kastron_cfg.max_body_bytes, 256 * 1024);
    }

    #[test]
    fn runtime_profile_presets_and_free_body_bounds_validate() {
        let p4 = RuntimeProfile::preset_4c8g();
        assert_eq!(p4.worker_threads, 4);
        assert_eq!(p4.max_connections, 1024);
        assert_eq!(p4.max_concurrency, 256);
        assert_eq!(p4.max_wait_queue, 512);
        assert_eq!(p4.max_body_bytes, 2 * 1024 * 1024);
        assert_eq!(p4.peak_rss_target_bytes, 512 * 1024 * 1024);
        assert!(p4.validate().is_ok());

        let p8 = RuntimeProfile::preset_8c16g();
        assert_eq!(p8.worker_threads, 8);
        assert_eq!(p8.max_connections, 4096);
        assert_eq!(p8.max_concurrency, 512);
        assert_eq!(p8.max_wait_queue, 1024);
        assert_eq!(p8.max_body_bytes, 2 * 1024 * 1024);
        assert_eq!(p8.peak_rss_target_bytes, 2 * 1024 * 1024 * 1024);
        assert!(p8.validate().is_ok());

        // 对齐核心立即拒绝语义：允许 max_wait_queue = 0
        let zero_queue = RuntimeProfile::custom().with_max_wait_queue(0);
        assert!(zero_queue.validate().is_ok());

        // 解除 4 MiB 人为硬上限：支持自由配置至 HARD_MAX_BODY_BYTES (128 MiB)
        let large_body = RuntimeProfile::custom()
            .with_worker_threads(16)
            .with_max_body_bytes(HARD_MAX_BODY_BYTES);
        assert!(large_body.validate().is_ok());

        let over_limit = RuntimeProfile::custom().with_max_body_bytes(HARD_MAX_BODY_BYTES + 1);
        assert!(over_limit.validate().is_err());

        let over_timeout = RuntimeProfile::custom()
            .with_body_read_timeout(MAX_TIMEOUT_DURATION + Duration::from_secs(1));
        assert!(over_timeout.validate().is_err());
    }

    #[test]
    fn wal_config_rejects_unbounded_totp_memory_db_and_sub_precision_durations() {
        let cfg = WalStorageConfig::new(":memory:");
        assert!(cfg.validate().is_err());

        let cfg = WalStorageConfig::new("pilot.db").with_totp_window_steps(10);
        assert!(cfg.validate().is_err());

        assert!(
            WalStorageConfig::new("pilot.db")
                .with_busy_timeout(Duration::from_micros(500))
                .validate()
                .is_err()
        );
        assert!(
            WalStorageConfig::new("pilot.db")
                .with_login_failure_policy(Duration::from_millis(1500), 5, Duration::from_secs(60),)
                .validate()
                .is_err()
        );
        assert!(
            WalStorageConfig::new("pilot.db")
                .with_usage_touch_debounce(Duration::from_millis(500))
                .validate()
                .is_err()
        );

        let ok_cfg = WalStorageConfig::new("pilot.db");
        assert!(ok_cfg.validate().is_ok());
    }
}
