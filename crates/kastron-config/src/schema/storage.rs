use std::path::PathBuf;

use kastron_pilot_hx::{
    DEFAULT_BUSY_TIMEOUT, DEFAULT_LOGIN_FAILURE_BAN_DURATION, DEFAULT_LOGIN_FAILURE_BAN_THRESHOLD,
    DEFAULT_LOGIN_FAILURE_WINDOW, DEFAULT_MAX_WAL_BYTES_SOFT, DEFAULT_MAX_WRITE_QUEUE,
    DEFAULT_METRICS_FLUSH_INTERVAL, DEFAULT_READ_POOL_SIZE, DEFAULT_TOTP_WINDOW_STEPS,
    DEFAULT_USAGE_TOUCH_DEBOUNCE, DEFAULT_WAL_AUTOCHECKPOINT_PAGES, DEFAULT_WRITE_WAIT_BUDGET,
    PilotConfig, RuntimeProfile, WalStorageConfig,
};
use serde::{Deserialize, Serialize};

use crate::duration::{HumanBytes, HumanDuration};
use crate::error::{ConfigError, ConfigResult};

pub const DEFAULT_SQLITE_DB_PATH: &str = "data/kastron.db";

/// `[storage]` 顶层存储容器，当前包含 `[storage.sqlite_wal]` 子段。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StorageSectionConfig {
    pub sqlite_wal: SqliteWalSectionConfig,
}

impl StorageSectionConfig {
    pub fn validate(&self) -> ConfigResult<()> {
        self.sqlite_wal.validate()
    }
}

/// `[storage.sqlite_wal]` 单机 SQLite WAL 窄存储配置。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SqliteWalSectionConfig {
    pub enabled: bool,
    pub db_path: PathBuf,
    pub read_pool_size: usize,
    pub busy_timeout: HumanDuration,
    pub write_wait_budget: HumanDuration,
    pub max_write_queue: usize,
    pub wal_autocheckpoint_pages: u32,
    pub max_wal_bytes_soft: HumanBytes,
    pub metrics_flush_interval: HumanDuration,
    pub totp_window_steps: u64,
    pub usage_touch_debounce: HumanDuration,
    pub login_failure_window: HumanDuration,
    pub login_failure_ban_threshold: u32,
    pub login_failure_ban_duration: HumanDuration,
}

impl Default for SqliteWalSectionConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            db_path: PathBuf::from(DEFAULT_SQLITE_DB_PATH),
            read_pool_size: DEFAULT_READ_POOL_SIZE,
            busy_timeout: HumanDuration::from_duration(DEFAULT_BUSY_TIMEOUT),
            write_wait_budget: HumanDuration::from_duration(DEFAULT_WRITE_WAIT_BUDGET),
            max_write_queue: DEFAULT_MAX_WRITE_QUEUE,
            wal_autocheckpoint_pages: DEFAULT_WAL_AUTOCHECKPOINT_PAGES,
            max_wal_bytes_soft: HumanBytes::from_bytes(DEFAULT_MAX_WAL_BYTES_SOFT),
            metrics_flush_interval: HumanDuration::from_duration(DEFAULT_METRICS_FLUSH_INTERVAL),
            totp_window_steps: DEFAULT_TOTP_WINDOW_STEPS,
            usage_touch_debounce: HumanDuration::from_duration(DEFAULT_USAGE_TOUCH_DEBOUNCE),
            login_failure_window: HumanDuration::from_duration(DEFAULT_LOGIN_FAILURE_WINDOW),
            login_failure_ban_threshold: DEFAULT_LOGIN_FAILURE_BAN_THRESHOLD,
            login_failure_ban_duration: HumanDuration::from_duration(
                DEFAULT_LOGIN_FAILURE_BAN_DURATION,
            ),
        }
    }
}

impl SqliteWalSectionConfig {
    pub fn to_wal_storage_config(&self) -> ConfigResult<WalStorageConfig> {
        let cfg = WalStorageConfig {
            db_path: self.db_path.clone(),
            read_pool_size: self.read_pool_size,
            busy_timeout: self.busy_timeout.as_duration(),
            write_wait_budget: self.write_wait_budget.as_duration(),
            max_write_queue: self.max_write_queue,
            wal_autocheckpoint_pages: self.wal_autocheckpoint_pages,
            max_wal_bytes_soft: self.max_wal_bytes_soft.as_u64(),
            metrics_flush_interval: self.metrics_flush_interval.as_duration(),
            totp_window_steps: self.totp_window_steps,
            usage_touch_debounce: self.usage_touch_debounce.as_duration(),
            login_failure_window: self.login_failure_window.as_duration(),
            login_failure_ban_threshold: self.login_failure_ban_threshold,
            login_failure_ban_duration: self.login_failure_ban_duration.as_duration(),
        };
        cfg.validate()
            .map_err(|err| ConfigError::conversion("storage.sqlite_wal", err.to_string()))?;
        Ok(cfg)
    }

    pub fn to_pilot_config(&self, profile: RuntimeProfile) -> ConfigResult<PilotConfig> {
        let storage = self.to_wal_storage_config()?;
        let pilot = PilotConfig { profile, storage };
        pilot
            .validate()
            .map_err(|err| ConfigError::conversion("storage.sqlite_wal", err.to_string()))?;
        Ok(pilot)
    }

    pub fn validate(&self) -> ConfigResult<()> {
        if !self.enabled {
            return Ok(());
        }
        let _ = self.to_wal_storage_config()?;
        Ok(())
    }
}
