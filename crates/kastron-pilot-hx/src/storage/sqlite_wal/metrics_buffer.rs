use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

/// 限制内存中未刷盘指标桶的最大不同路径基数，避免恶意随机 404 路径导致内存无界增长。
const MAX_TRACKED_METRIC_PATHS: usize = 2048;
const OVERFLOW_BUCKET_PATH: &str = "__overflow__";

/// 单分类原子计数器：每次命中仅递增 `ok` 或 `error` 之一，`total` 严格由 `ok + error` 导出，
/// 彻底消除并发 `swap` 时多计数器跨边界导致的重复计数或不一致。
struct MetricCounters {
    ok: AtomicU64,
    error: AtomicU64,
}

impl MetricCounters {
    fn new() -> Self {
        Self {
            ok: AtomicU64::new(0),
            error: AtomicU64::new(0),
        }
    }

    fn record(&self, ok: bool) {
        if ok {
            self.ok.fetch_add(1, Ordering::Relaxed);
        } else {
            self.error.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn snapshot(&self) -> (u64, u64) {
        (
            self.ok.load(Ordering::Acquire),
            self.error.load(Ordering::Acquire),
        )
    }

    fn drain(&self) -> (u64, u64) {
        let ok = self.ok.swap(0, Ordering::AcqRel);
        let error = self.error.swap(0, Ordering::AcqRel);
        (ok, error)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MetricDelta {
    pub(crate) path: String,
    pub(crate) ok_hits: u64,
    pub(crate) error_hits: u64,
}

impl MetricDelta {
    #[inline]
    pub(crate) fn total_hits(&self) -> u64 {
        self.ok_hits.saturating_add(self.error_hits)
    }
}

/// 带单调唯一 `batch_id` 的幂等指标刷盘批次。
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MetricsBatch {
    pub(crate) batch_id: u64,
    pub(crate) deltas: Vec<MetricDelta>,
}

impl MetricsBatch {
    pub(crate) fn total_hits(&self) -> u64 {
        self.deltas
            .iter()
            .fold(0u64, |acc, d| acc.saturating_add(d.total_hits()))
    }
}

/// 热路径纯内存指标聚合器 + 唯一串行批次槽。
///
/// - 常见请求仅持 `RwLock` 读锁单次原子自增，绝不触发同步数据库写入；
/// - 仅由单写者线程调用 [`Self::prepare_next_batch`] 与 [`Self::confirm_batch_committed`]，
///   在刷盘失败时保留同一 `batch_id` 供下次幂等重试；
/// - 在批次提交前，`in_flight` 计数持续计入 [`Self::pending_for_path`] 与 [`Self::pending_total_hits`]，
///   确保查询视图与停机断言永不丢数、永不重计。
pub(crate) struct MetricsBuffer {
    entries: RwLock<HashMap<Arc<str>, Arc<MetricCounters>>>,
    in_flight: Mutex<Option<MetricsBatch>>,
    next_batch_seq: AtomicU64,
}

impl MetricsBuffer {
    pub(crate) fn new() -> Self {
        // 以启动毫秒时间戳高位初始化批次序列，避免跨进程重启后与已提交 batch_id 碰撞。
        let boot_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(1);
        let initial_id = (boot_ms & 0x0000_0fff_ffff_ffff).wrapping_shl(16).max(1);
        Self {
            entries: RwLock::new(HashMap::new()),
            in_flight: Mutex::new(None),
            next_batch_seq: AtomicU64::new(initial_id),
        }
    }

    pub(crate) fn record_hit(&self, path: &str, ok: bool) {
        if let Ok(guard) = self.entries.read() {
            if let Some(counter) = guard.get(path) {
                counter.record(ok);
                return;
            }
        }

        let mut guard = match self.entries.write() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(counter) = guard.get(path) {
            counter.record(ok);
            return;
        }

        let target_key: Arc<str> = if guard.len() >= MAX_TRACKED_METRIC_PATHS {
            Arc::from(OVERFLOW_BUCKET_PATH)
        } else {
            Arc::from(path)
        };
        let counter = guard
            .entry(target_key)
            .or_insert_with(|| Arc::new(MetricCounters::new()));
        counter.record(ok);
    }

    pub(crate) fn pending_total_hits(&self) -> u64 {
        let live_sum = {
            let guard = match self.entries.read() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            guard.values().fold(0u64, |acc, c| {
                let (ok, err) = c.snapshot();
                acc.saturating_add(ok).saturating_add(err)
            })
        };
        let in_flight_sum = match self.in_flight.lock() {
            Ok(g) => g.as_ref().map(MetricsBatch::total_hits).unwrap_or(0),
            Err(poisoned) => poisoned
                .into_inner()
                .as_ref()
                .map(MetricsBatch::total_hits)
                .unwrap_or(0),
        };
        live_sum.saturating_add(in_flight_sum)
    }

    /// 返回指定路径当前未提交至数据库的总量 `(total, ok, error)`（含进行中批次）。
    pub(crate) fn pending_for_path(&self, path: &str) -> (u64, u64, u64) {
        let (mut ok, mut err) = {
            let guard = match self.entries.read() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            guard.get(path).map(|c| c.snapshot()).unwrap_or((0, 0))
        };
        let in_flight_guard = match self.in_flight.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(batch) = in_flight_guard.as_ref() {
            for delta in &batch.deltas {
                if delta.path == path {
                    ok = ok.saturating_add(delta.ok_hits);
                    err = err.saturating_add(delta.error_hits);
                }
            }
        }
        (ok.saturating_add(err), ok, err)
    }

    /// 仅由单写者串行调用：若存在未确认的在途批次则返回原批次以同一 `batch_id` 幂等重试；
    /// 否则从内存原子取出最新增量封装为新批次并暂存至 `in_flight`。
    pub(crate) fn prepare_next_batch(&self) -> Option<MetricsBatch> {
        let mut in_flight_guard = match self.in_flight.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(existing) = in_flight_guard.as_ref() {
            return Some(existing.clone());
        }

        let snapshot: Vec<(Arc<str>, Arc<MetricCounters>)> = {
            let guard = match self.entries.read() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            guard
                .iter()
                .map(|(k, v)| (Arc::clone(k), Arc::clone(v)))
                .collect()
        };

        let mut deltas = Vec::new();
        for (path, counter) in snapshot {
            let (ok, error) = counter.drain();
            if ok > 0 || error > 0 {
                deltas.push(MetricDelta {
                    path: path.to_string(),
                    ok_hits: ok,
                    error_hits: error,
                });
            }
        }

        if deltas.is_empty() {
            return None;
        }

        let batch_id = self.next_batch_seq.fetch_add(1, Ordering::AcqRel);
        let batch = MetricsBatch { batch_id, deltas };
        *in_flight_guard = Some(batch.clone());
        Some(batch)
    }

    /// 仅在数据库事务已物理提交（或已确认幂等提交过）后调用，清空对应的在途批次。
    pub(crate) fn confirm_batch_committed(&self, batch_id: u64) {
        let mut in_flight_guard = match self.in_flight.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(existing) = in_flight_guard.as_ref() {
            if existing.batch_id == batch_id {
                *in_flight_guard = None;
            }
        }
    }
}
