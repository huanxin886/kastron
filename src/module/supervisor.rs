use std::collections::{HashMap, HashSet};
use std::fmt;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;

use crate::core::error::run_in_sanitized_panic_scope;
use crate::module::ModuleError;
pub use crate::module::supervisor_signal::CancellationSignal;
use crate::module::supervisor_signal::{
    SanitizedSupervisedFuture, TASK_STATE_ABORTED, TASK_STATE_COMPLETED, TASK_STATE_PANICKED,
    TASK_STATE_RUNNING, TaskExitGuard,
};

const MAX_RECORDED_PANICKED_NAMES: usize = 64;
const ABORT_RECLAIM_MIN_WINDOW: Duration = Duration::from_millis(80);
const ABORT_RECLAIM_MAX_WINDOW: Duration = Duration::from_millis(250);

/// [`TaskSupervisor::shutdown`] 的任务回收统计报告。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TaskShutdownReport {
    /// 停机回收阶段自然正常完成的任务数。
    pub completed_cleanly: usize,
    /// 停机前运行期已正常完成并经内部清理剪枝的历史任务数（保留终态不丢失）。
    pub pruned_completed: usize,
    /// 超时后经批量 `abort()` 成功回收的任务数。
    pub forced_aborted: usize,
    /// 总 panic 任务数（含运行期剪枝前已捕获的 panic 任务，绝不被 `retain` 清除）。
    pub panicked: usize,
    pub aborted_tasks: Vec<String>,
    pub panicked_tasks: Vec<String>,
    /// 超出有界回收窗口仍未退出的阻塞/不让出任务名（例如未响应协作信号的 `spawn_blocking`）。
    pub stuck_tasks: Vec<String>,
}

impl TaskShutdownReport {
    pub(crate) fn merge(&mut self, other: TaskShutdownReport) {
        self.completed_cleanly = self
            .completed_cleanly
            .saturating_add(other.completed_cleanly);
        self.pruned_completed = self.pruned_completed.saturating_add(other.pruned_completed);
        self.forced_aborted = self.forced_aborted.saturating_add(other.forced_aborted);
        self.panicked = self.panicked.saturating_add(other.panicked);
        self.aborted_tasks.extend(other.aborted_tasks);
        for name in other.panicked_tasks {
            if self.panicked_tasks.len() < MAX_RECORDED_PANICKED_NAMES {
                self.panicked_tasks.push(name);
            }
        }
        self.stuck_tasks.extend(other.stuck_tasks);
    }
}

struct SupervisedTask {
    name: String,
    owner_module: Option<Arc<str>>,
    handle: JoinHandle<()>,
    state: Arc<AtomicU8>,
}

struct TaskSupervisorInner {
    cancel_tx: watch::Sender<bool>,
    closed: AtomicBool,
    tasks: Mutex<Vec<SupervisedTask>>,
    module_cancels: Mutex<HashMap<Arc<str>, watch::Sender<bool>>>,
    closed_modules: Mutex<HashSet<Arc<str>>>,
    pruned_completed: AtomicUsize,
    pruned_panicked: AtomicUsize,
    pruned_panicked_tasks: Mutex<Vec<String>>,
    accumulated_module_reports: Mutex<TaskShutdownReport>,
    done_notify: Arc<Notify>,
    shutdown_rx: Mutex<Option<watch::Receiver<Option<TaskShutdownReport>>>>,
}

impl TaskSupervisorInner {
    fn module_cancel_sender(&self, module: &Arc<str>) -> watch::Sender<bool> {
        let mut guard = self
            .module_cancels
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard
            .entry(Arc::clone(module))
            .or_insert_with(|| {
                let is_closed = self
                    .closed_modules
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .contains(module);
                let (tx, _rx) = watch::channel(is_closed);
                tx
            })
            .clone()
    }

    fn is_module_closed(&self, module: &str) -> bool {
        self.closed_modules
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .contains(module)
    }

    fn prune_finished_locked(&self, tasks: &mut Vec<SupervisedTask>) {
        let mut remaining = Vec::with_capacity(tasks.len());
        for task in tasks.drain(..) {
            if task.handle.is_finished() {
                match task.state.load(Ordering::Acquire) {
                    TASK_STATE_PANICKED => {
                        self.pruned_panicked.fetch_add(1, Ordering::AcqRel);
                        let mut names = self
                            .pruned_panicked_tasks
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        if names.len() < MAX_RECORDED_PANICKED_NAMES {
                            names.push(task.name);
                        }
                    }
                    TASK_STATE_COMPLETED => {
                        self.pruned_completed.fetch_add(1, Ordering::AcqRel);
                    }
                    _ => {
                        // 若句柄已结束但未落入 COMPLETED（如外部意外展开），计入 panic 防止静默丢失。
                        self.pruned_panicked.fetch_add(1, Ordering::AcqRel);
                        let mut names = self
                            .pruned_panicked_tasks
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        if names.len() < MAX_RECORDED_PANICKED_NAMES {
                            names.push(task.name);
                        }
                    }
                }
            } else {
                remaining.push(task);
            }
        }
        *tasks = remaining;
    }

    fn take_pruned_stats(&self) -> TaskShutdownReport {
        let pruned_completed = self.pruned_completed.swap(0, Ordering::AcqRel);
        let panicked = self.pruned_panicked.swap(0, Ordering::AcqRel);
        let panicked_tasks = {
            let mut guard = self
                .pruned_panicked_tasks
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            std::mem::take(&mut *guard)
        };
        let mut report = {
            let mut guard = self
                .accumulated_module_reports
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            std::mem::take(&mut *guard)
        };
        report.pruned_completed = report.pruned_completed.saturating_add(pruned_completed);
        report.panicked = report.panicked.saturating_add(panicked);
        for name in panicked_tasks {
            if report.panicked_tasks.len() < MAX_RECORDED_PANICKED_NAMES {
                report.panicked_tasks.push(name);
            }
        }
        report
    }
}

/// 受管后台任务协调器：统一登记任务 `JoinHandle` 与取消通知，杜绝脱离监管的孤儿任务。
///
/// # 停机与阻塞任务协作边界
/// - `shutdown()` 由独立后台驱动任务持有句柄并共享最终报告，调用方取消 future 绝不会丢弃任务或留下孤儿；
/// - 到期后先对全部未退出任务**批量**发出 `abort()`，再在有界回收窗口内并发回收；若某任务在阻塞 I/O
///   或长时间不让出的计算中拒绝退出，将在 `TaskShutdownReport::stuck_tasks` 中显式上报而不卡死整体停机；
/// - Tokio `spawn_blocking` 无法在操作系统线程层面强制抢占，阻塞工作请通过 [`Self::spawn_blocking_with_signal`]
///   登记并在安全检查点轮询 `signal.is_cancelled()` 协作退出；需要硬终止隔离时应使用独立进程边界。
#[derive(Clone)]
pub struct TaskSupervisor {
    inner: Arc<TaskSupervisorInner>,
    owner_module: Option<Arc<str>>,
}

impl fmt::Debug for TaskSupervisor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TaskSupervisor")
            .field("closed", &self.is_cancelled())
            .field("active_tasks", &self.active_task_count())
            .finish()
    }
}

impl Default for TaskSupervisor {
    fn default() -> Self {
        Self::new()
    }
}

impl TaskSupervisor {
    pub fn new() -> Self {
        let (cancel_tx, _rx) = watch::channel(false);
        Self {
            inner: Arc::new(TaskSupervisorInner {
                cancel_tx,
                closed: AtomicBool::new(false),
                tasks: Mutex::new(Vec::new()),
                module_cancels: Mutex::new(HashMap::new()),
                closed_modules: Mutex::new(HashSet::new()),
                pruned_completed: AtomicUsize::new(0),
                pruned_panicked: AtomicUsize::new(0),
                pruned_panicked_tasks: Mutex::new(Vec::new()),
                accumulated_module_reports: Mutex::new(TaskShutdownReport::default()),
                done_notify: Arc::new(Notify::new()),
                shutdown_rx: Mutex::new(None),
            }),
            owner_module: None,
        }
    }

    /// 构造绑定特定模块归属的子视图，使逆拓扑序停机能够先回收消费方任务再关闭服务提供方。
    pub(crate) fn scoped_for_module(&self, module: &'static str) -> Self {
        let owner: Arc<str> = Arc::from(module);
        let _ = self.inner.module_cancel_sender(&owner);
        Self {
            inner: Arc::clone(&self.inner),
            owner_module: Some(owner),
        }
    }

    pub fn signal(&self) -> CancellationSignal {
        let module_rx = self
            .owner_module
            .as_ref()
            .map(|m| self.inner.module_cancel_sender(m).subscribe());
        CancellationSignal {
            global_rx: self.inner.cancel_tx.subscribe(),
            module_rx,
        }
    }

    pub fn is_cancelled(&self) -> bool {
        if self.inner.closed.load(Ordering::Acquire) || *self.inner.cancel_tx.borrow() {
            return true;
        }
        self.owner_module
            .as_deref()
            .is_some_and(|m| self.inner.is_module_closed(m))
    }

    /// 登记并启动一个受监管的异步后台任务（任务执行与析构均处于脱敏 panic 边界内）。
    pub fn spawn<F>(&self, name: impl Into<String>, fut: F) -> Result<(), ModuleError>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        if self.is_cancelled() {
            let _ = run_in_sanitized_panic_scope(move || drop(fut));
            return Err(ModuleError::SupervisorClosed);
        }
        let name = name.into();
        self.register_async_future(name, fut)
    }

    /// 登记并启动一个自带 [`CancellationSignal`] 的受监管异步后台任务。
    ///
    /// 工厂 `f(signal)` 严格在任务表同步锁**外部**执行，杜绝工厂重入调用监督器方法引发死锁；
    /// 工厂返回后持锁二次复查准入，防止与并发 `shutdown()` 竞态产生孤儿任务。
    pub fn spawn_with_signal<F, Fut>(
        &self,
        name: impl Into<String>,
        f: F,
    ) -> Result<(), ModuleError>
    where
        F: FnOnce(CancellationSignal) -> Fut,
        Fut: Future<Output = ()> + Send + 'static,
    {
        if self.is_cancelled() {
            return Err(ModuleError::SupervisorClosed);
        }
        let name = name.into();
        let signal = self.signal();
        let fut = match run_in_sanitized_panic_scope(move || f(signal)) {
            Ok(fut) => fut,
            Err(()) => return Err(ModuleError::TaskFactoryPanicked { task: name }),
        };
        self.register_async_future(name, fut)
    }

    /// 登记并启动一个协作式阻塞后台任务（通过 `tokio::task::spawn_blocking` 运行）。
    ///
    /// 任务应定期检查 `signal.is_cancelled()` 主动退出；停机超时后若阻塞线程仍未返回，
    /// 监督器会将其记入 `TaskShutdownReport::stuck_tasks` 而不阻塞整体停机收敛。
    pub fn spawn_blocking_with_signal<F>(
        &self,
        name: impl Into<String>,
        f: F,
    ) -> Result<(), ModuleError>
    where
        F: FnOnce(CancellationSignal) + Send + 'static,
    {
        if self.is_cancelled() {
            return Err(ModuleError::SupervisorClosed);
        }
        let name = name.into();
        let signal = self.signal();
        let state = Arc::new(AtomicU8::new(TASK_STATE_RUNNING));
        let done_notify = Arc::clone(&self.inner.done_notify);

        let mut guard = self
            .inner
            .tasks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if self.is_cancelled() {
            return Err(ModuleError::SupervisorClosed);
        }
        self.inner.prune_finished_locked(&mut guard);

        let state_clone = Arc::clone(&state);
        let notify_clone = Arc::clone(&done_notify);
        let handle = tokio::task::spawn_blocking(move || {
            let _exit_guard = TaskExitGuard {
                state: Arc::clone(&state_clone),
                done_notify: notify_clone,
            };
            let terminal = match run_in_sanitized_panic_scope(move || f(signal)) {
                Ok(()) => TASK_STATE_COMPLETED,
                Err(()) => TASK_STATE_PANICKED,
            };
            let _ = state_clone.compare_exchange(
                TASK_STATE_RUNNING,
                terminal,
                Ordering::AcqRel,
                Ordering::Acquire,
            );
        });
        guard.push(SupervisedTask {
            name,
            owner_module: self.owner_module.clone(),
            handle,
            state,
        });
        Ok(())
    }

    fn register_async_future<F>(&self, name: String, fut: F) -> Result<(), ModuleError>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let mut guard = self
            .inner
            .tasks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if self.is_cancelled() {
            drop(guard);
            let _ = run_in_sanitized_panic_scope(move || drop(fut));
            return Err(ModuleError::SupervisorClosed);
        }
        self.inner.prune_finished_locked(&mut guard);

        let state = Arc::new(AtomicU8::new(TASK_STATE_RUNNING));
        let wrapped = SanitizedSupervisedFuture {
            inner: Some(fut),
            state: Arc::clone(&state),
            done_notify: Arc::clone(&self.inner.done_notify),
        };
        let handle = tokio::spawn(wrapped);
        guard.push(SupervisedTask {
            name,
            owner_module: self.owner_module.clone(),
            handle,
            state,
        });
        Ok(())
    }

    pub fn active_task_count(&self) -> usize {
        let guard = self
            .inner
            .tasks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.iter().filter(|t| !t.handle.is_finished()).count()
    }

    /// 发出协作取消信号并关闭新任务准入（使用 `send_replace(true)` 确保零接收者时取消态不丢失）。
    pub fn cancel(&self) {
        self.inner.closed.store(true, Ordering::Release);
        self.inner.cancel_tx.send_replace(true);
    }

    /// 取消并有界回收指定模块登记的后台任务，用于模块初始化失败回滚与逆拓扑序停机。
    pub(crate) async fn shutdown_module_tasks(
        &self,
        module: &str,
        timeout: Duration,
    ) -> TaskShutdownReport {
        let module_arc: Arc<str> = Arc::from(module);
        {
            let mut closed = self
                .inner
                .closed_modules
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            closed.insert(Arc::clone(&module_arc));
        }
        let sender = self.inner.module_cancel_sender(&module_arc);
        sender.send_replace(true);

        let module_tasks = {
            let mut guard = self
                .inner
                .tasks
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let mut owned = Vec::new();
            let mut others = Vec::with_capacity(guard.len());
            for task in guard.drain(..) {
                if task.owner_module.as_deref() == Some(module) {
                    owned.push(task);
                } else {
                    others.push(task);
                }
            }
            *guard = others;
            owned
        };

        if module_tasks.is_empty() {
            return TaskShutdownReport::default();
        }

        // 在独立后台任务中完成回收，确保即使外层调用方被取消也不会丢失任务句柄。
        let inner = Arc::clone(&self.inner);
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let report = reclaim_task_batch(&inner.done_notify, module_tasks, timeout).await;
            {
                let mut acc = inner
                    .accumulated_module_reports
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                acc.merge(report.clone());
            }
            let _ = tx.send(report);
        });

        rx.await.unwrap_or_default()
    }

    /// 仅回收未归属受保护提供方模块的残余任务（用于存在 `stuck_tasks` 依赖者时保全底层服务可用性）。
    pub(crate) async fn shutdown_except_protected(
        &self,
        protected_modules: &HashSet<&'static str>,
        timeout: Duration,
    ) -> TaskShutdownReport {
        if protected_modules.is_empty() {
            return self.shutdown(timeout).await;
        }

        let remaining_tasks = {
            let mut guard = self
                .inner
                .tasks
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let mut to_reclaim = Vec::new();
            let mut kept = Vec::new();
            for task in guard.drain(..) {
                let is_protected = task
                    .owner_module
                    .as_deref()
                    .is_some_and(|m| protected_modules.contains(m));
                if is_protected {
                    kept.push(task);
                } else {
                    to_reclaim.push(task);
                }
            }
            *guard = kept;
            to_reclaim
        };

        let mut report =
            reclaim_task_batch(&self.inner.done_notify, remaining_tasks, timeout).await;
        let historical = self.inner.take_pruned_stats();
        report.merge(historical);
        report
    }

    /// 取消安全地停机并回收全部受管任务；并发或重试调用共享同一后台停机事务与真实终态报告。
    pub async fn shutdown(&self, timeout: Duration) -> TaskShutdownReport {
        self.cancel();

        let mut rx = {
            let mut slot = self
                .inner
                .shutdown_rx
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(existing) = slot.as_ref() {
                existing.clone()
            } else {
                let (tx, rx) = watch::channel(None);
                *slot = Some(rx.clone());
                let inner = Arc::clone(&self.inner);
                tokio::spawn(async move {
                    let tasks = {
                        let mut guard = inner
                            .tasks
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        std::mem::take(&mut *guard)
                    };
                    let mut report = reclaim_task_batch(&inner.done_notify, tasks, timeout).await;
                    let historical = inner.take_pruned_stats();
                    report.merge(historical);
                    let _ = tx.send(Some(report));
                });
                rx
            }
        };

        loop {
            if let Some(report) = rx.borrow().clone() {
                return report;
            }
            if rx.changed().await.is_err() {
                return rx.borrow().clone().unwrap_or_default();
            }
        }
    }
}

/// 等待所有任务进入终态且 `JoinHandle::is_finished()` 置位，消除通知先于 Tokio 句柄收尾的竞态。
async fn wait_all_finished(done_notify: &Notify, tasks: &[SupervisedTask]) {
    loop {
        let notified = done_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if tasks.iter().all(|t| {
            t.handle.is_finished() || t.state.load(Ordering::Acquire) != TASK_STATE_RUNNING
        }) {
            break;
        }
        notified.await;
    }

    // 业务体均已写入终态原子字，仅剩 Tokio runtime 写回 JoinHandle 完成标记，小步让出即可立即收敛。
    let mut yields = 0u8;
    while !tasks.iter().all(|t| t.handle.is_finished()) {
        if yields < 8 {
            yields += 1;
            tokio::task::yield_now().await;
        } else {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }
}

async fn reclaim_task_batch(
    done_notify: &Notify,
    tasks: Vec<SupervisedTask>,
    timeout: Duration,
) -> TaskShutdownReport {
    if tasks.is_empty() {
        return TaskShutdownReport::default();
    }

    let mut report = TaskShutdownReport::default();
    let _ = tokio::time::timeout(timeout, wait_all_finished(done_notify, &tasks)).await;

    let mut pending = Vec::new();
    for task in tasks {
        if task.handle.is_finished() {
            classify_finished_task(task, &mut report).await;
        } else {
            pending.push(task);
        }
    }

    if pending.is_empty() {
        return report;
    }

    // 到期后先对所有未结束任务批量发出 `abort()`，防止首个阻塞任务挡住后续任务的取消信号。
    for task in &pending {
        task.handle.abort();
    }

    let reclaim_window = timeout.clamp(ABORT_RECLAIM_MIN_WINDOW, ABORT_RECLAIM_MAX_WINDOW);
    let _ = tokio::time::timeout(reclaim_window, wait_all_finished(done_notify, &pending)).await;

    for task in pending {
        if task.handle.is_finished() {
            classify_finished_task(task, &mut report).await;
        } else {
            report.stuck_tasks.push(task.name);
        }
    }

    report
}

async fn classify_finished_task(task: SupervisedTask, report: &mut TaskShutdownReport) {
    let SupervisedTask {
        name,
        owner_module: _,
        handle,
        state,
    } = task;
    let recorded_state = state.load(Ordering::Acquire);
    match handle.await {
        Ok(()) => match recorded_state {
            TASK_STATE_PANICKED => {
                report.panicked += 1;
                if report.panicked_tasks.len() < MAX_RECORDED_PANICKED_NAMES {
                    report.panicked_tasks.push(name);
                }
            }
            TASK_STATE_ABORTED => {
                report.forced_aborted += 1;
                report.aborted_tasks.push(name);
            }
            _ => {
                report.completed_cleanly += 1;
            }
        },
        Err(join_err) if join_err.is_panic() => {
            report.panicked += 1;
            if report.panicked_tasks.len() < MAX_RECORDED_PANICKED_NAMES {
                report.panicked_tasks.push(name);
            }
        }
        Err(_) => {
            report.forced_aborted += 1;
            report.aborted_tasks.push(name);
        }
    }
}
