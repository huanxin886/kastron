use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::task::{Context, Poll};

use pin_project_lite::pin_project;
use tokio::sync::{Notify, watch};

use crate::core::error::run_in_sanitized_panic_scope;

pub(crate) const TASK_STATE_RUNNING: u8 = 0;
pub(crate) const TASK_STATE_COMPLETED: u8 = 1;
pub(crate) const TASK_STATE_PANICKED: u8 = 2;
pub(crate) const TASK_STATE_ABORTED: u8 = 3;

/// 供受管后台任务协作感知停机/排空（或所属模块逆序停机）的取消信号。
#[derive(Clone, Debug)]
pub struct CancellationSignal {
    pub(crate) global_rx: watch::Receiver<bool>,
    pub(crate) module_rx: Option<watch::Receiver<bool>>,
}

impl CancellationSignal {
    pub fn is_cancelled(&self) -> bool {
        *self.global_rx.borrow() || self.module_rx.as_ref().is_some_and(|rx| *rx.borrow())
    }

    /// 异步等待直到全局或所属模块取消信号触发（若已触发则立即返回）。
    pub async fn cancelled(&mut self) {
        if self.is_cancelled() {
            return;
        }
        match self.module_rx.as_mut() {
            None => {
                while self.global_rx.changed().await.is_ok() {
                    if *self.global_rx.borrow() {
                        return;
                    }
                }
            }
            Some(mod_rx) => loop {
                tokio::select! {
                    res = self.global_rx.changed() => {
                        if res.is_err() || *self.global_rx.borrow() {
                            return;
                        }
                    }
                    res = mod_rx.changed() => {
                        if res.is_err() || *mod_rx.borrow() {
                            return;
                        }
                    }
                }
            },
        }
    }
}

pub(crate) struct TaskExitGuard {
    pub(crate) state: Arc<AtomicU8>,
    pub(crate) done_notify: Arc<Notify>,
}

impl Drop for TaskExitGuard {
    fn drop(&mut self) {
        let _ = self.state.compare_exchange(
            TASK_STATE_RUNNING,
            TASK_STATE_ABORTED,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
        self.done_notify.notify_waiters();
    }
}

pin_project! {
    /// 将受管后台任务的 `poll` 与 `Drop` 均包入脱敏 panic 边界，杜绝泄漏原始 panic hook。
    pub(crate) struct SanitizedSupervisedFuture<F> {
        #[pin]
        pub(crate) inner: Option<F>,
        pub(crate) state: Arc<AtomicU8>,
        pub(crate) done_notify: Arc<Notify>,
    }

    impl<F> PinnedDrop for SanitizedSupervisedFuture<F> {
        fn drop(mut this: Pin<&mut Self>) {
            let _ = run_in_sanitized_panic_scope(|| {
                this.as_mut().project().inner.set(None);
            });
            let _ = this.state.compare_exchange(
                TASK_STATE_RUNNING,
                TASK_STATE_ABORTED,
                Ordering::AcqRel,
                Ordering::Acquire,
            );
            this.done_notify.notify_waiters();
        }
    }
}

impl<F> Future for SanitizedSupervisedFuture<F>
where
    F: Future<Output = ()>,
{
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let Some(inner_pin) = self.as_mut().project().inner.as_pin_mut() else {
            return Poll::Ready(());
        };
        match run_in_sanitized_panic_scope(|| inner_pin.poll(cx)) {
            Ok(Poll::Ready(())) => {
                let drop_ok = run_in_sanitized_panic_scope(|| {
                    self.as_mut().project().inner.set(None);
                })
                .is_ok();
                let terminal = if drop_ok {
                    TASK_STATE_COMPLETED
                } else {
                    TASK_STATE_PANICKED
                };
                let _ = self.state.compare_exchange(
                    TASK_STATE_RUNNING,
                    terminal,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                );
                self.done_notify.notify_waiters();
                Poll::Ready(())
            }
            Ok(Poll::Pending) => Poll::Pending,
            Err(()) => {
                let _ = run_in_sanitized_panic_scope(|| {
                    self.as_mut().project().inner.set(None);
                });
                let _ = self.state.compare_exchange(
                    TASK_STATE_RUNNING,
                    TASK_STATE_PANICKED,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                );
                self.done_notify.notify_waiters();
                Poll::Ready(())
            }
        }
    }
}
