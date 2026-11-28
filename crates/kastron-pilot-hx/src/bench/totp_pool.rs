use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use tokio::sync::{RwLock, RwLockReadGuard};

use crate::auth::{TOTP_PERIOD_SECS, UnixClockFn, compute_totp_for_step};
use crate::bench::ClockMode;
use crate::error::PilotResult;
use crate::routes::{PATH_ECHO, PATH_HEALTH_WAL};
use crate::storage::{ApiKeySeed, SqliteWalStorage};

const VIRTUAL_POOL_KEYS: usize = 64;
const REAL_CLOCK_INITIAL_KEYS: usize = 256;
const TOTP_STEPS_PER_EPOCH: u64 = 3;

struct PoolKey {
    key_id: String,
    secret: String,
    totp_secret: Vec<u8>,
}

struct EpochCursor {
    center_step: u64,
    next_slot: AtomicU64,
}

pub(crate) struct ProtectedEchoLease<'a> {
    _guard: Option<RwLockReadGuard<'a, EpochCursor>>,
    pub api_key_header: String,
    pub totp: String,
}

pub(crate) struct RestrictedProbeLease<'a> {
    _guard: Option<RwLockReadGuard<'a, EpochCursor>>,
    pub api_key_header: String,
    pub totp: String,
}

/// 压测双因子凭据池：显式区分真实时钟模式与虚拟时钟高频写压力模式。
///
/// - `ClockMode::RealClock`：全程使用真实系统 UTC 时钟，不做任何时钟推进；预置 256 个独立 Key，
///   单个 30s 窗口耗尽时通过真实 `upsert_api_key` 扩展新 Key；
/// - `ClockMode::VirtualClockWriteStress`：预置 64 个固定 Key，通过 `RwLock` 协调代际步进虚拟时钟，
///   专门面向 64 并发 / 128 等待队列高频写压力基准；
/// - 越权 `/health/wal` 探针使用仅授权 `PATH_ECHO` 的受限 Key，结合服务端 403 不消耗 TOTP 的保证，
///   在两种时钟模式下均严格稳定命中 `403`。
pub(crate) struct SoakTotpPool {
    mode: ClockMode,
    storage: Arc<SqliteWalStorage>,
    keys: Vec<PoolKey>,
    clock_secs: Arc<AtomicU64>,
    epoch: RwLock<EpochCursor>,
    real_slot_seq: AtomicU64,
    dynamic_key_seq: AtomicU64,
    last_consumed: Mutex<Option<(String, String)>>,
    restricted_header: String,
    restricted_totp_secret: Vec<u8>,
}

impl SoakTotpPool {
    pub async fn init(
        storage: Arc<SqliteWalStorage>,
        mode: ClockMode,
    ) -> PilotResult<(Arc<Self>, UnixClockFn)> {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(1_800_000_000);
        let base_step = (now_secs / TOTP_PERIOD_SECS).max(10_000);
        let clock_secs = Arc::new(AtomicU64::new(base_step * TOTP_PERIOD_SECS));

        let clock_fn: UnixClockFn = match mode {
            ClockMode::RealClock => Arc::new(|| {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(1_800_000_000)
            }),
            ClockMode::VirtualClockWriteStress => {
                let clock_ref = Arc::clone(&clock_secs);
                Arc::new(move || clock_ref.load(Ordering::Acquire))
            }
        };

        let key_count = match mode {
            ClockMode::RealClock => REAL_CLOCK_INITIAL_KEYS,
            ClockMode::VirtualClockWriteStress => VIRTUAL_POOL_KEYS,
        };
        let mut keys = Vec::with_capacity(key_count);
        for i in 0..key_count {
            let key_id = format!("soak_key_{i:04}");
            let secret = format!("synthetic_soak_secret_{i:04}_pilot");
            let totp_secret = format!("synthetic_totp_seed_{i:04}_kastron").into_bytes();
            let seed = ApiKeySeed::from_secret(&key_id, &secret)
                .with_subject(format!("soak-worker-{i:04}"))
                .with_scopes(["echo:write", "ops:health"])
                .with_totp_secret(totp_secret.clone())
                .with_require_totp(true)
                .with_allowed_endpoints([PATH_ECHO.to_owned(), PATH_HEALTH_WAL.to_owned()]);
            storage.upsert_api_key(&seed).await?;
            keys.push(PoolKey {
                key_id,
                secret,
                totp_secret,
            });
        }

        // 受限 Key 仅授权 `/api/v1/example/echo`，用于探针访问 `/health/wal` 精确命中 403。
        let restricted_id = "soak_restricted";
        let restricted_secret = "synthetic_restricted_secret_pilot";
        let restricted_totp_secret = b"synthetic_restricted_totp_seed".to_vec();
        let restricted_seed = ApiKeySeed::from_secret(restricted_id, restricted_secret)
            .with_subject("soak-restricted-client")
            .with_scopes(["echo:write"])
            .with_totp_secret(restricted_totp_secret.clone())
            .with_require_totp(true)
            .with_allowed_endpoints([PATH_ECHO.to_owned()]);
        storage.upsert_api_key(&restricted_seed).await?;

        let pool = Arc::new(Self {
            mode,
            storage,
            keys,
            clock_secs,
            epoch: RwLock::new(EpochCursor {
                center_step: base_step,
                next_slot: AtomicU64::new(0),
            }),
            real_slot_seq: AtomicU64::new(0),
            dynamic_key_seq: AtomicU64::new(0),
            last_consumed: Mutex::new(None),
            restricted_header: format!("{restricted_id}.{restricted_secret}"),
            restricted_totp_secret,
        });
        Ok((pool, clock_fn))
    }

    /// 签发一组唯一 `(api_key, totp)` 租约。
    pub async fn acquire_echo_lease(&self) -> PilotResult<ProtectedEchoLease<'_>> {
        match self.mode {
            ClockMode::RealClock => self.acquire_real_clock_lease().await,
            ClockMode::VirtualClockWriteStress => Ok(self.acquire_virtual_clock_lease().await),
        }
    }

    async fn acquire_real_clock_lease(&self) -> PilotResult<ProtectedEchoLease<'_>> {
        // 真实时钟模式下每把预置 Key 仅消费当前自然步长 `now_step`，避免跨 30s 边界时 `now_step - 1` 滑出窗口。
        let now_step = current_real_step();
        let capacity = self.keys.len() as u64;
        let slot = self.real_slot_seq.fetch_add(1, Ordering::AcqRel);
        if slot < capacity {
            let key = &self.keys[slot as usize];
            let api_key_header = format!("{}.{}", key.key_id, key.secret);
            let totp = compute_totp_for_step(&key.totp_secret, now_step);
            return Ok(ProtectedEchoLease {
                _guard: None,
                api_key_header,
                totp,
            });
        }

        // 真实时钟模式下当前 30s 窗口预置 Key 全耗尽时，签发全新独立 Key，绝不伪造时钟。
        let dyn_idx = self.dynamic_key_seq.fetch_add(1, Ordering::AcqRel);
        let key_id = format!("soak_real_dyn_{dyn_idx:06}");
        let secret = format!("synthetic_real_dyn_secret_{dyn_idx:06}");
        let totp_secret = format!("synthetic_real_dyn_totp_{dyn_idx:06}").into_bytes();
        let seed = ApiKeySeed::from_secret(&key_id, &secret)
            .with_subject(format!("soak-real-{dyn_idx:06}"))
            .with_scopes(["echo:write"])
            .with_totp_secret(totp_secret.clone())
            .with_require_totp(true)
            .with_allowed_endpoints([PATH_ECHO.to_owned()]);
        self.storage.upsert_api_key(&seed).await?;

        let api_key_header = format!("{key_id}.{secret}");
        let totp = compute_totp_for_step(&totp_secret, current_real_step());
        Ok(ProtectedEchoLease {
            _guard: None,
            api_key_header,
            totp,
        })
    }

    async fn acquire_virtual_clock_lease(&self) -> ProtectedEchoLease<'_> {
        let capacity = (self.keys.len() as u64) * TOTP_STEPS_PER_EPOCH;
        loop {
            let guard = self.epoch.read().await;
            let slot = guard.next_slot.fetch_add(1, Ordering::AcqRel);
            if slot < capacity {
                let key_idx = (slot % (self.keys.len() as u64)) as usize;
                let step_offset = slot / (self.keys.len() as u64);
                let target_step = guard.center_step.saturating_sub(1) + step_offset;
                let key = &self.keys[key_idx];
                let api_key_header = format!("{}.{}", key.key_id, key.secret);
                let totp = compute_totp_for_step(&key.totp_secret, target_step);
                return ProtectedEchoLease {
                    _guard: Some(guard),
                    api_key_header,
                    totp,
                };
            }
            drop(guard);

            let mut write_guard = self.epoch.write().await;
            if write_guard.next_slot.load(Ordering::Acquire) >= capacity {
                write_guard.center_step =
                    write_guard.center_step.saturating_add(TOTP_STEPS_PER_EPOCH);
                self.clock_secs.store(
                    write_guard.center_step.saturating_mul(TOTP_PERIOD_SECS),
                    Ordering::Release,
                );
                write_guard.next_slot.store(0, Ordering::Release);
            }
        }
    }

    /// 签发受限 Key 越权探针凭据（在虚拟时钟模式下同样持读锁防止时钟跨步导致误返 401）。
    pub async fn acquire_restricted_probe_lease(&self) -> RestrictedProbeLease<'_> {
        match self.mode {
            ClockMode::RealClock => {
                let totp = compute_totp_for_step(&self.restricted_totp_secret, current_real_step());
                RestrictedProbeLease {
                    _guard: None,
                    api_key_header: self.restricted_header.clone(),
                    totp,
                }
            }
            ClockMode::VirtualClockWriteStress => {
                let guard = self.epoch.read().await;
                let totp = compute_totp_for_step(&self.restricted_totp_secret, guard.center_step);
                RestrictedProbeLease {
                    _guard: Some(guard),
                    api_key_header: self.restricted_header.clone(),
                    totp,
                }
            }
        }
    }

    /// 仅在服务端已确认消费并返回成功后记录重放样本，避免并发探针抢先消费未发出的合法 TOTP。
    pub fn record_consumed_sample(&self, api_key_header: &str, totp: &str) {
        if let Ok(mut last) = self.last_consumed.lock() {
            *last = Some((api_key_header.to_owned(), totp.to_owned()));
        }
    }

    pub fn replay_sample(&self) -> Option<(String, String)> {
        self.last_consumed
            .lock()
            .ok()
            .and_then(|guard| guard.clone())
    }
}

fn current_real_step() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() / TOTP_PERIOD_SECS)
        .unwrap_or(60_000_000)
}
