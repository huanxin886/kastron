use std::sync::Arc;

use http::HeaderValue;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, TryAcquireError};

use crate::core::error::KastronError;

/// 请求并发准入许可守卫：同时持有全局硬上限许可与可选的更严格单版本局部许可。
pub(crate) struct AdmissionPermit {
    _global: OwnedSemaphorePermit,
    _local: Option<OwnedSemaphorePermit>,
}

impl AdmissionPermit {
    pub(crate) fn from_global(permit: OwnedSemaphorePermit) -> Self {
        Self {
            _global: permit,
            _local: None,
        }
    }
}

/// 跨热发布版本共享的全局请求并发与等待队列准入控制器。
///
/// 连续热发布多代快照时，所有代次共享同一全局硬上限 `global_semaphore` 与 `global_wait_queue`，
/// 杜绝旧代在途请求与新代满额许可叠加突破全局预算；单个快照若配置了更低的并发/等待限额，
/// 则在共享硬上限内通过独立局部信号量进一步收紧（严格按 `local -> global` 顺序加锁防死锁）。
pub(crate) struct AdmissionController {
    global_semaphore: Arc<Semaphore>,
    global_wait_queue: Arc<Semaphore>,
    #[cfg(feature = "reload")]
    global_max_concurrency: usize,
    #[cfg(feature = "reload")]
    global_max_wait_queue: usize,
    local_semaphore: Option<Arc<Semaphore>>,
    local_wait_queue: Option<Arc<Semaphore>>,
    effective_max_concurrency: usize,
    effective_max_wait_queue: usize,
}

impl AdmissionController {
    pub(crate) fn new(max_concurrency: usize, max_wait_queue: usize) -> Self {
        Self {
            global_semaphore: Arc::new(Semaphore::new(max_concurrency)),
            global_wait_queue: Arc::new(Semaphore::new(max_wait_queue)),
            #[cfg(feature = "reload")]
            global_max_concurrency: max_concurrency,
            #[cfg(feature = "reload")]
            global_max_wait_queue: max_wait_queue,
            local_semaphore: None,
            local_wait_queue: None,
            effective_max_concurrency: max_concurrency,
            effective_max_wait_queue: max_wait_queue,
        }
    }

    /// 基于同一共享全局硬上限，为某个快照派生受全局约束的准入控制器视图。
    #[cfg(feature = "reload")]
    pub(crate) fn derive_for_snapshot(
        &self,
        snapshot_max_concurrency: usize,
        snapshot_max_wait_queue: usize,
    ) -> Self {
        let local_semaphore = if snapshot_max_concurrency < self.global_max_concurrency {
            Some(Arc::new(Semaphore::new(snapshot_max_concurrency)))
        } else {
            None
        };
        let local_wait_queue = if snapshot_max_wait_queue < self.global_max_wait_queue {
            Some(Arc::new(Semaphore::new(snapshot_max_wait_queue)))
        } else {
            None
        };
        Self {
            global_semaphore: Arc::clone(&self.global_semaphore),
            global_wait_queue: Arc::clone(&self.global_wait_queue),
            global_max_concurrency: self.global_max_concurrency,
            global_max_wait_queue: self.global_max_wait_queue,
            local_semaphore,
            local_wait_queue,
            effective_max_concurrency: snapshot_max_concurrency.min(self.global_max_concurrency),
            effective_max_wait_queue: snapshot_max_wait_queue.min(self.global_max_wait_queue),
        }
    }

    pub(crate) fn available_permits(&self) -> usize {
        let global = self.global_semaphore.available_permits();
        match &self.local_semaphore {
            Some(local) => global.min(local.available_permits()),
            None => global,
        }
    }

    #[cfg(feature = "reload")]
    pub(crate) fn available_global_permits(&self) -> usize {
        self.global_semaphore.available_permits()
    }

    pub(crate) fn effective_max_concurrency(&self) -> usize {
        self.effective_max_concurrency
    }

    pub(crate) async fn acquire(&self) -> Result<AdmissionPermit, KastronError> {
        // 1. 快速无等待路径：同时尝试获取局部（如有）与全局许可，任一不足则释放局部许可转入等待队列。
        let fast_local = match &self.local_semaphore {
            Some(local) => match local.clone().try_acquire_owned() {
                Ok(p) => Some(p),
                Err(TryAcquireError::Closed) => {
                    return Err(KastronError::service_unavailable("server is shutting down"));
                }
                Err(TryAcquireError::NoPermits) => None,
            },
            None => None,
        };

        let local_satisfied = self.local_semaphore.is_none() || fast_local.is_some();
        if local_satisfied {
            match self.global_semaphore.clone().try_acquire_owned() {
                Ok(global) => {
                    return Ok(AdmissionPermit {
                        _global: global,
                        _local: fast_local,
                    });
                }
                Err(TryAcquireError::Closed) => {
                    return Err(KastronError::service_unavailable("server is shutting down"));
                }
                Err(TryAcquireError::NoPermits) => {
                    drop(fast_local);
                }
            }
        }

        // 2. 等待路径：先校验并占用共享全局等待槽位（及更严格局部等待槽位），满载立即返回 503。
        if self.effective_max_wait_queue == 0 {
            return Err(KastronError::service_unavailable(
                "concurrency limit reached and wait queue is disabled",
            )
            .with_retry_after(HeaderValue::from_static("1")));
        }

        let Ok(_global_wait_slot) = self.global_wait_queue.try_acquire() else {
            return Err(
                KastronError::service_unavailable("admission wait queue is full")
                    .with_retry_after(HeaderValue::from_static("1")),
            );
        };
        let _local_wait_slot = match &self.local_wait_queue {
            Some(lq) => match lq.try_acquire() {
                Ok(slot) => Some(slot),
                Err(_) => {
                    return Err(
                        KastronError::service_unavailable("admission wait queue is full")
                            .with_retry_after(HeaderValue::from_static("1")),
                    );
                }
            },
            None => None,
        };

        // 严格按 `local -> global` 顺序获取许可：局部限额阻塞时绝不占住全局许可拖垮其他版本。
        let local_permit =
            match &self.local_semaphore {
                Some(local) => {
                    Some(local.clone().acquire_owned().await.map_err(|_| {
                        KastronError::service_unavailable("server is shutting down")
                    })?)
                }
                None => None,
            };
        let global_permit = self
            .global_semaphore
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| KastronError::service_unavailable("server is shutting down"))?;

        Ok(AdmissionPermit {
            _global: global_permit,
            _local: local_permit,
        })
    }
}
