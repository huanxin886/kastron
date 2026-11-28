use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::config::WasmResourceLimits;
use crate::error::{WasmError, WasmResult};

/// Guest 侧 `ResourceLimiter` 拦截触限原因。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResourceLimitViolation {
    Memory { limit_bytes: usize },
    Table { limit_elements: usize },
}

/// 单次调用的 Wasmtime [`wasmtime::ResourceLimiter`] 实现。
///
/// 关键安全不变量：
/// - 线性内存或表增长超出预算时**不提交增量**，记录精确触限原因并返回 `Err(...)`，
///   强制 Wasmtime 立即以可分类错误终止 Guest（绝不被 Guest 静默吞掉或误归因）；
/// - 放行增长但 Wasmtime 底层（OS/池/模块最大值）最终失败时，在 `memory_grow_failed` /
///   `table_grow_failed` 中精确回滚未兑现的增量计数。
#[derive(Debug)]
pub struct InvocationLimiter {
    max_memory_bytes: usize,
    max_table_elements: usize,
    max_instances: usize,
    max_tables: usize,
    max_memories: usize,
    total_memory_bytes: usize,
    last_memory_delta: usize,
    total_table_elements: usize,
    last_table_delta: usize,
    violation: Option<ResourceLimitViolation>,
}

impl InvocationLimiter {
    pub fn from_limits(limits: &WasmResourceLimits) -> Self {
        Self {
            max_memory_bytes: limits.max_memory_bytes,
            max_table_elements: limits.max_table_elements,
            max_instances: limits.max_instances,
            max_tables: limits.max_tables,
            max_memories: limits.max_memories,
            total_memory_bytes: 0,
            last_memory_delta: 0,
            total_table_elements: 0,
            last_table_delta: 0,
            violation: None,
        }
    }

    pub fn violation(&self) -> Option<ResourceLimitViolation> {
        self.violation
    }

    pub fn memory_limit_exceeded(&self) -> bool {
        matches!(self.violation, Some(ResourceLimitViolation::Memory { .. }))
    }

    pub fn table_limit_exceeded(&self) -> bool {
        matches!(self.violation, Some(ResourceLimitViolation::Table { .. }))
    }

    pub fn total_memory_bytes(&self) -> usize {
        self.total_memory_bytes
    }

    pub fn total_table_elements(&self) -> usize {
        self.total_table_elements
    }

    pub fn max_instances(&self) -> usize {
        self.max_instances
    }

    pub fn max_tables(&self) -> usize {
        self.max_tables
    }

    pub fn max_memories(&self) -> usize {
        self.max_memories
    }
}

impl wasmtime::ResourceLimiter for InvocationLimiter {
    fn memory_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        self.last_memory_delta = 0;
        let delta = desired.saturating_sub(current);
        let projected_total = self.total_memory_bytes.saturating_add(delta);
        if desired > self.max_memory_bytes || projected_total > self.max_memory_bytes {
            if self.violation.is_none() {
                self.violation = Some(ResourceLimitViolation::Memory {
                    limit_bytes: self.max_memory_bytes,
                });
            }
            return Err(wasmtime::Error::msg("wasm memory resource limit exceeded"));
        }
        if let Some(max) = maximum {
            if desired > max {
                return Ok(false);
            }
        }
        self.total_memory_bytes = projected_total;
        self.last_memory_delta = delta;
        Ok(true)
    }

    fn memory_grow_failed(&mut self, _error: wasmtime::Error) -> wasmtime::Result<()> {
        self.total_memory_bytes = self
            .total_memory_bytes
            .saturating_sub(self.last_memory_delta);
        self.last_memory_delta = 0;
        Ok(())
    }

    fn table_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        self.last_table_delta = 0;
        let delta = desired.saturating_sub(current);
        let projected_total = self.total_table_elements.saturating_add(delta);
        if desired > self.max_table_elements || projected_total > self.max_table_elements {
            if self.violation.is_none() {
                self.violation = Some(ResourceLimitViolation::Table {
                    limit_elements: self.max_table_elements,
                });
            }
            return Err(wasmtime::Error::msg("wasm table resource limit exceeded"));
        }
        if let Some(max) = maximum {
            if desired > max {
                return Ok(false);
            }
        }
        self.total_table_elements = projected_total;
        self.last_table_delta = delta;
        Ok(true)
    }

    fn table_grow_failed(&mut self, _error: wasmtime::Error) -> wasmtime::Result<()> {
        self.total_table_elements = self
            .total_table_elements
            .saturating_sub(self.last_table_delta);
        self.last_table_delta = 0;
        Ok(())
    }

    fn instances(&self) -> usize {
        self.max_instances
    }

    fn tables(&self) -> usize {
        self.max_tables
    }

    fn memories(&self) -> usize {
        self.max_memories
    }
}

/// 宿主侧句柄 RAII 守卫，释放时自动归还并发句柄计数。
#[derive(Debug)]
pub struct HostHandleGuard {
    active_handles: Arc<AtomicUsize>,
}

impl Drop for HostHandleGuard {
    fn drop(&mut self) {
        self.active_handles.fetch_sub(1, Ordering::AcqRel);
    }
}

/// 宿主侧资源预算追踪器（每调用独立实例，覆盖宿主分配、句柄数、I/O 次数与日志配额）。
#[derive(Debug)]
pub struct HostBudgetTracker {
    max_host_alloc_bytes: usize,
    used_host_alloc_bytes: usize,
    max_host_handles: usize,
    active_handles: Arc<AtomicUsize>,
    max_host_io_calls: usize,
    used_host_io_calls: usize,
    max_log_entries: usize,
    used_log_entries: usize,
    max_log_bytes: usize,
    used_log_bytes: usize,
}

impl HostBudgetTracker {
    pub fn from_limits(limits: &WasmResourceLimits) -> Self {
        Self {
            max_host_alloc_bytes: limits.max_host_alloc_bytes,
            used_host_alloc_bytes: 0,
            max_host_handles: limits.max_host_handles,
            active_handles: Arc::new(AtomicUsize::new(0)),
            max_host_io_calls: limits.max_host_io_calls,
            used_host_io_calls: 0,
            max_log_entries: limits.max_log_entries,
            used_log_entries: 0,
            max_log_bytes: limits.max_log_bytes,
            used_log_bytes: 0,
        }
    }

    /// 返回当前调用剩余的宿主分配字节预算。
    pub fn remaining_host_alloc_bytes(&self) -> usize {
        self.max_host_alloc_bytes
            .saturating_sub(self.used_host_alloc_bytes)
    }

    /// 预检是否可扣除指定宿主分配字节数（不修改内部计数）。
    pub fn can_charge_alloc(&self, bytes: usize) -> bool {
        self.used_host_alloc_bytes
            .checked_add(bytes)
            .is_some_and(|next| next <= self.max_host_alloc_bytes)
    }

    /// 预检是否可扣除一次宿主外部 I/O 调用配额（不修改内部计数）。
    pub fn can_charge_io_call(&self) -> bool {
        self.used_host_io_calls < self.max_host_io_calls
    }

    /// 预检是否可扣除一条日志及其字节数配额（不修改内部计数）。
    pub fn can_charge_log(&self, message_bytes: usize) -> bool {
        self.used_log_entries < self.max_log_entries
            && self
                .used_log_bytes
                .checked_add(message_bytes)
                .is_some_and(|next| next <= self.max_log_bytes)
    }

    /// 扣除宿主侧累计分配字节预算；超限时回滚并返回 `HostQuotaExceeded`。
    pub fn try_charge_alloc(&mut self, bytes: usize) -> WasmResult<()> {
        let Some(next) = self.used_host_alloc_bytes.checked_add(bytes) else {
            return Err(WasmError::HostQuotaExceeded {
                resource: "host_alloc_bytes",
            });
        };
        if next > self.max_host_alloc_bytes {
            return Err(WasmError::HostQuotaExceeded {
                resource: "host_alloc_bytes",
            });
        }
        self.used_host_alloc_bytes = next;
        Ok(())
    }

    /// 申请一个受 RAII 保护的宿主资源句柄。
    pub fn acquire_handle(&self) -> WasmResult<HostHandleGuard> {
        let mut current = self.active_handles.load(Ordering::Acquire);
        loop {
            if current >= self.max_host_handles {
                return Err(WasmError::HostQuotaExceeded {
                    resource: "host_handles",
                });
            }
            match self.active_handles.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Ok(HostHandleGuard {
                        active_handles: Arc::clone(&self.active_handles),
                    });
                }
                Err(observed) => current = observed,
            }
        }
    }

    /// 扣除一次宿主外部 I/O 调用配额（`kv_get` / `http_call`）。
    pub fn try_charge_io_call(&mut self) -> WasmResult<()> {
        if self.used_host_io_calls >= self.max_host_io_calls {
            return Err(WasmError::HostQuotaExceeded {
                resource: "host_io_calls",
            });
        }
        self.used_host_io_calls += 1;
        Ok(())
    }

    /// 扣除一条日志及其字节数配额。
    pub fn try_charge_log(&mut self, message_bytes: usize) -> WasmResult<()> {
        if self.used_log_entries >= self.max_log_entries {
            return Err(WasmError::HostQuotaExceeded {
                resource: "log_entries",
            });
        }
        let Some(next_bytes) = self.used_log_bytes.checked_add(message_bytes) else {
            return Err(WasmError::HostQuotaExceeded {
                resource: "log_bytes",
            });
        };
        if next_bytes > self.max_log_bytes {
            return Err(WasmError::HostQuotaExceeded {
                resource: "log_bytes",
            });
        }
        self.used_log_entries += 1;
        self.used_log_bytes = next_bytes;
        Ok(())
    }

    pub fn used_host_alloc_bytes(&self) -> usize {
        self.used_host_alloc_bytes
    }

    pub fn active_handles(&self) -> usize {
        self.active_handles.load(Ordering::Acquire)
    }

    pub fn used_host_io_calls(&self) -> usize {
        self.used_host_io_calls
    }

    pub fn used_log_entries(&self) -> usize {
        self.used_log_entries
    }

    pub fn used_log_bytes(&self) -> usize {
        self.used_log_bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wasmtime::ResourceLimiter as _;

    #[test]
    fn host_budget_tracks_alloc_handles_io_and_logs() {
        let limits = WasmResourceLimits {
            max_host_alloc_bytes: 2048,
            max_host_handles: 2,
            max_host_io_calls: 1,
            max_log_entries: 2,
            max_log_bytes: 16,
            ..WasmResourceLimits::default()
        };

        let mut tracker = HostBudgetTracker::from_limits(&limits);
        assert_eq!(tracker.remaining_host_alloc_bytes(), 2048);
        assert!(tracker.try_charge_alloc(1024).is_ok());
        assert_eq!(tracker.remaining_host_alloc_bytes(), 1024);
        assert!(!tracker.can_charge_alloc(1025));
        assert!(tracker.try_charge_alloc(1025).is_err());
        assert_eq!(tracker.used_host_alloc_bytes(), 1024);

        let h1 = tracker.acquire_handle().expect("first handle");
        let h2 = tracker.acquire_handle().expect("second handle");
        assert!(tracker.acquire_handle().is_err());
        assert_eq!(tracker.active_handles(), 2);
        drop(h1);
        assert_eq!(tracker.active_handles(), 1);
        let h3 = tracker.acquire_handle().expect("handle released");
        drop((h2, h3));
        assert_eq!(tracker.active_handles(), 0);

        assert!(tracker.try_charge_io_call().is_ok());
        assert!(tracker.try_charge_io_call().is_err());

        assert!(tracker.try_charge_log(10).is_ok());
        assert!(tracker.try_charge_log(7).is_err());
        assert!(tracker.try_charge_log(6).is_ok());
        assert!(tracker.try_charge_log(0).is_err());
    }

    #[test]
    fn resource_limiter_rolls_back_failed_growth_and_errors_on_budget_exceeded() {
        let limits = WasmResourceLimits {
            max_memory_bytes: 256 * 1024,
            max_table_elements: 128,
            ..WasmResourceLimits::default()
        };
        let mut limiter = InvocationLimiter::from_limits(&limits);

        assert!(limiter.memory_growing(0, 64 * 1024, None).expect("initial"));
        assert_eq!(limiter.total_memory_bytes(), 64 * 1024);

        // 模拟允许增长但底层 OS/pool 失败：调用 memory_grow_failed 必须精准回滚增量
        assert!(
            limiter
                .memory_growing(64 * 1024, 192 * 1024, None)
                .expect("permitted")
        );
        assert_eq!(limiter.total_memory_bytes(), 192 * 1024);
        limiter
            .memory_grow_failed(wasmtime::Error::msg("os oom"))
            .expect("rollback");
        assert_eq!(limiter.total_memory_bytes(), 64 * 1024);

        // 超出上限必须直接返 Err 且不提交增量
        assert!(limiter.memory_growing(64 * 1024, 512 * 1024, None).is_err());
        assert_eq!(limiter.total_memory_bytes(), 64 * 1024);
        assert!(limiter.memory_limit_exceeded());

        // 表增长回滚与越界同理
        let mut t_limiter = InvocationLimiter::from_limits(&limits);
        assert!(t_limiter.table_growing(0, 64, None).expect("table ok"));
        assert_eq!(t_limiter.total_table_elements(), 64);
        t_limiter
            .table_grow_failed(wasmtime::Error::msg("table fail"))
            .expect("rollback");
        assert_eq!(t_limiter.total_table_elements(), 0);
        assert!(t_limiter.table_growing(0, 256, None).is_err());
        assert!(t_limiter.table_limit_exceeded());
    }
}
