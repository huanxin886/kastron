use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle, Thread};
use std::time::Duration;

use wasmtime::Engine;

use crate::error::{WasmError, WasmResult};

/// 轻量后台 Epoch 驱动器，按固定节拍递增 `Engine` Epoch 计数器。
///
/// 使用独立 OS 线程而非 Tokio 任务，确保即使 Tokio worker 被密集任务占满时，
/// 仍能准时触发 Guest 协作让出与超时中断。
/// 停机时可先调用非阻塞 [`EpochTicker::signal_stop`]（直到最后一个活跃 `Store` 退出后触发），
/// 再在 [`EpochTicker::stop_and_join`] 或 [`Drop`] 中安全回收线程句柄。
pub(crate) struct EpochTicker {
    stop: Arc<AtomicBool>,
    thread: Thread,
    handle: Option<JoinHandle<()>>,
}

impl EpochTicker {
    pub(crate) fn spawn(engine: Engine, tick_interval: Duration) -> WasmResult<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);

        let handle = thread::Builder::new()
            .name("kastron-wasm-epoch".to_string())
            .spawn(move || {
                while !stop_flag.load(Ordering::Acquire) {
                    thread::park_timeout(tick_interval);
                    if stop_flag.load(Ordering::Acquire) {
                        break;
                    }
                    engine.increment_epoch();
                }
            })
            .map_err(|err| WasmError::EngineError {
                reason: format!("failed to spawn epoch ticker thread: {err}"),
            })?;

        let thread = handle.thread().clone();
        Ok(Self {
            stop,
            thread,
            handle: Some(handle),
        })
    }

    /// 非阻塞通知后台 Epoch 线程退出（幂等，可在异步任务或 `Drop` 守卫中安全调用）。
    pub(crate) fn signal_stop(&self) {
        self.stop.store(true, Ordering::Release);
        self.thread.unpark();
    }

    /// 通知并阻塞等待后台 Epoch 线程退出，回收 OS 线程句柄。
    pub(crate) fn stop_and_join(&mut self) {
        self.signal_stop();
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for EpochTicker {
    fn drop(&mut self) {
        self.stop_and_join();
    }
}
