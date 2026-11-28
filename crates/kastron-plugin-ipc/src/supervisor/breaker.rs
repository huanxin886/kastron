use std::collections::VecDeque;
use std::time::{Duration, Instant};

use crate::config::SupervisorConfig;

/// 熔断器三态机（基于单调时钟 [`Instant`]，不受系统墙钟回拨影响）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BreakerState {
    /// 正常闭合态：允许启动与请求；在滑动窗口内累计失败达到阈值后跳开。
    Closed,
    /// 熔断打开态：在 `open_until` 之前拒绝请求与重拉，防止崩溃风暴消耗系统资源。
    Open { open_until: Instant },
    /// 半开探活态：冷却期满后仅允许单次探活；成功则归零复原，失败则立刻重回打开态。
    HalfOpen,
}

impl BreakerState {
    pub fn is_closed(self) -> bool {
        matches!(self, Self::Closed)
    }

    pub fn is_open(self) -> bool {
        matches!(self, Self::Open { .. })
    }

    pub fn is_half_open(self) -> bool {
        matches!(self, Self::HalfOpen)
    }
}

/// 滑动时间窗口熔断器 + 饱和指数退避器。
///
/// 统一驱动侧车重启退避与调用方快速失败，避免不可恢复故障触发进程创建风暴；
/// 区分“握手就绪”与“达到最小稳定健康期”，防止“握手成功随即崩溃”循环绕过滑动窗口熔断。
#[derive(Clone, Debug)]
pub struct CircuitBreaker {
    window: Duration,
    failure_threshold: u32,
    cooldown: Duration,
    backoff_initial: Duration,
    backoff_max: Duration,
    backoff_multiplier: u32,
    min_healthy_duration: Duration,
    state: BreakerState,
    failures: VecDeque<Instant>,
    consecutive_failures: u32,
    half_open_probe_in_flight: bool,
}

impl CircuitBreaker {
    pub fn new(config: &SupervisorConfig) -> Self {
        // 默认要求侧车至少稳定存活满一个心跳周期才重置历史失败窗口，防止握手后秒崩绕过熔断。
        let min_healthy_duration = config
            .heartbeat_interval
            .min(config.circuit_window)
            .max(Duration::from_millis(1));
        Self {
            window: config.circuit_window,
            failure_threshold: config.circuit_failure_threshold,
            cooldown: config.circuit_cooldown,
            backoff_initial: config.restart_backoff_initial,
            backoff_max: config.restart_backoff_max,
            backoff_multiplier: config.restart_backoff_multiplier.max(1),
            min_healthy_duration,
            state: BreakerState::Closed,
            failures: VecDeque::new(),
            consecutive_failures: 0,
            half_open_probe_in_flight: false,
        }
    }

    pub fn with_min_healthy_duration(mut self, duration: Duration) -> Self {
        self.min_healthy_duration = duration;
        self
    }

    pub fn min_healthy_duration(&self) -> Duration {
        self.min_healthy_duration
    }

    /// 返回当前已记录状态（不做时间推进）。
    pub fn state(&self) -> BreakerState {
        self.state
    }

    /// 按指定单调时钟刷新状态（若冷却期已过则自动从 `Open` 推进至 `HalfOpen`）。
    pub fn state_at(&mut self, now: Instant) -> BreakerState {
        self.advance_if_cooled(now);
        self.state
    }

    /// 当前连续失败次数（用于指数退避幂次）。
    pub fn consecutive_failures(&self) -> u32 {
        self.consecutive_failures
    }

    /// 清理过期记录并返回当前滑动窗口内的失败次数。
    pub fn failure_count_in_window(&mut self, now: Instant) -> usize {
        self.prune_expired(now);
        self.failures.len()
    }

    /// 若当前处于有效熔断打开期，返回精确剩余 `retry_after`；否则返回 `None`。
    pub fn retry_after(&self) -> Option<Duration> {
        self.retry_after_at(Instant::now())
    }

    pub fn retry_after_at(&self, now: Instant) -> Option<Duration> {
        match self.state {
            BreakerState::Open { open_until } if now < open_until => Some(
                open_until
                    .saturating_duration_since(now)
                    .max(Duration::from_millis(1)),
            ),
            _ => None,
        }
    }

    /// 检查外部业务调用是否被熔断器放行；若熔断打开返回精确剩余等待时长。
    pub fn check_request_allowed(&mut self) -> Result<(), Duration> {
        self.check_request_allowed_at(Instant::now())
    }

    pub fn check_request_allowed_at(&mut self, now: Instant) -> Result<(), Duration> {
        self.advance_if_cooled(now);
        match self.state {
            BreakerState::Open { open_until } => Err(open_until
                .saturating_duration_since(now)
                .max(Duration::from_millis(1))),
            BreakerState::Closed | BreakerState::HalfOpen => Ok(()),
        }
    }

    /// 看门狗申请启动或探活侧车。
    ///
    /// 在 `HalfOpen` 状态下严格只放行单次探活，避免并发重复拉起破坏熔断语义。
    pub fn try_begin_launch(&mut self) -> Result<(), Duration> {
        self.try_begin_launch_at(Instant::now())
    }

    pub fn try_begin_launch_at(&mut self, now: Instant) -> Result<(), Duration> {
        self.advance_if_cooled(now);
        match self.state {
            BreakerState::Closed => Ok(()),
            BreakerState::Open { open_until } => Err(open_until
                .saturating_duration_since(now)
                .max(Duration::from_millis(1))),
            BreakerState::HalfOpen => {
                if self.half_open_probe_in_flight {
                    Err(self.cooldown)
                } else {
                    self.half_open_probe_in_flight = true;
                    Ok(())
                }
            }
        }
    }

    /// 侧车刚刚完成握手进入活跃态，但尚未证明持续健康。
    ///
    /// 保留当前滑动窗口内的失败记录与退避计数（也不提前退出 `HalfOpen` 探活观察期），
    /// 仅待持续健康存活满 [`Self::min_healthy_duration`] 后由 [`Self::record_success`] 正式清零。
    pub fn record_handshake_ready(&mut self) {
        // 刻意不清空 `failures` 与 `consecutive_failures`；`HalfOpen` 亦保持到稳定健康确认后再闭合。
    }

    /// 侧车达到最小稳定健康期后重置失败窗口与退避计数，正式回到 `Closed`。
    pub fn record_success(&mut self) {
        self.failures.clear();
        self.consecutive_failures = 0;
        self.half_open_probe_in_flight = false;
        self.state = BreakerState::Closed;
    }

    /// 记录一次侧车启动、握手、心跳或连接异常失败，返回下次重试前应等待的退避/冷却时长。
    pub fn record_failure(&mut self) -> Duration {
        self.record_failure_at(Instant::now())
    }

    pub fn record_failure_at(&mut self, now: Instant) -> Duration {
        self.advance_if_cooled(now);
        self.prune_expired(now);
        self.failures.push_back(now);
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);

        // `HalfOpen` 探活（含握手后未满健康观察期即崩溃）失败必须立刻重开熔断。
        if matches!(self.state, BreakerState::HalfOpen) {
            self.half_open_probe_in_flight = false;
            self.open_circuit(now);
            return self.cooldown;
        }

        if self.failures.len() as u32 >= self.failure_threshold {
            self.open_circuit(now);
            return self.cooldown;
        }

        self.compute_backoff(self.consecutive_failures)
    }

    /// 按当前连续失败次数计算带硬上限的饱和指数退避时长（绝不溢出）。
    pub fn next_backoff(&self) -> Duration {
        self.compute_backoff(self.consecutive_failures.max(1))
    }

    fn compute_backoff(&self, attempt: u32) -> Duration {
        if attempt <= 1 || self.backoff_multiplier <= 1 {
            return self.backoff_initial.min(self.backoff_max);
        }
        let mut current = self.backoff_initial.min(self.backoff_max);
        // 逐步饱和相乘并在每一步钳制到 `backoff_max`，防止高幂次触发 `u128`/`Duration` 溢出。
        for _ in 1..attempt {
            if current >= self.backoff_max {
                return self.backoff_max;
            }
            current = current
                .saturating_mul(self.backoff_multiplier)
                .min(self.backoff_max);
        }
        current
    }

    fn open_circuit(&mut self, now: Instant) {
        let open_until = now.checked_add(self.cooldown).unwrap_or(now);
        self.state = BreakerState::Open { open_until };
    }

    fn advance_if_cooled(&mut self, now: Instant) {
        if let BreakerState::Open { open_until } = self.state {
            if now >= open_until {
                self.state = BreakerState::HalfOpen;
                self.half_open_probe_in_flight = false;
            }
        }
    }

    fn prune_expired(&mut self, now: Instant) {
        // 单调时钟起点靠近零时 `checked_sub` 可能为 `None`，此时窗口内尚无过期元素。
        let Some(cutoff) = now.checked_sub(self.window) else {
            return;
        };
        while let Some(&front) = self.failures.front() {
            if front < cutoff {
                self.failures.pop_front();
            } else {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_config() -> SupervisorConfig {
        SupervisorConfig {
            heartbeat_interval: Duration::from_millis(100),
            heartbeat_timeout: Duration::from_millis(300),
            restart_backoff_initial: Duration::from_millis(100),
            restart_backoff_max: Duration::from_millis(1000),
            restart_backoff_multiplier: 2,
            circuit_window: Duration::from_secs(10),
            circuit_failure_threshold: 3,
            circuit_cooldown: Duration::from_secs(5),
            shutdown_grace: Duration::from_secs(1),
            session_token_ttl: Duration::from_secs(30),
        }
    }

    #[test]
    fn transitions_closed_open_half_open_and_resets_on_success() {
        let mut breaker = CircuitBreaker::new(&test_config());
        let t0 = Instant::now();

        assert_eq!(breaker.state(), BreakerState::Closed);
        assert_eq!(breaker.record_failure_at(t0), Duration::from_millis(100));
        assert_eq!(breaker.state(), BreakerState::Closed);

        let t1 = t0 + Duration::from_secs(1);
        assert_eq!(breaker.record_failure_at(t1), Duration::from_millis(200));
        assert_eq!(breaker.state(), BreakerState::Closed);

        // 第 3 次失败触发熔断打开。
        let t2 = t0 + Duration::from_secs(2);
        assert_eq!(breaker.record_failure_at(t2), Duration::from_secs(5));
        assert!(breaker.state().is_open());

        let t_mid = t2 + Duration::from_secs(2);
        let remaining = breaker
            .check_request_allowed_at(t_mid)
            .expect_err("circuit must stay open before cooldown");
        assert_eq!(remaining, Duration::from_secs(3));
        assert!(breaker.try_begin_launch_at(t_mid).is_err());

        // 冷却期满进入 HalfOpen，仅放行单次探活。
        let t_cooled = t2 + Duration::from_secs(5);
        assert_eq!(breaker.state_at(t_cooled), BreakerState::HalfOpen);
        assert!(breaker.try_begin_launch_at(t_cooled).is_ok());
        assert!(breaker.try_begin_launch_at(t_cooled).is_err());

        // 刚完成握手不提前清空失败计数；达到健康观察期后调用 record_success 才归零。
        breaker.record_handshake_ready();
        assert_eq!(breaker.state(), BreakerState::HalfOpen);

        breaker.record_success();
        assert_eq!(breaker.state(), BreakerState::Closed);
        assert_eq!(breaker.consecutive_failures(), 0);
        assert_eq!(breaker.next_backoff(), Duration::from_millis(100));
    }

    #[test]
    fn crash_immediately_after_handshake_still_trips_sliding_window_breaker() {
        let mut breaker = CircuitBreaker::new(&test_config());
        let t0 = Instant::now();

        for i in 0..3u64 {
            let now = t0 + Duration::from_millis(i * 50);
            assert!(breaker.try_begin_launch_at(now).is_ok());
            // 模拟每次都握手成功但在未满健康观察期前立即崩溃。
            breaker.record_handshake_ready();
            breaker.record_failure_at(now + Duration::from_millis(10));
        }

        assert!(breaker.state().is_open());
        assert_eq!(breaker.consecutive_failures(), 3);
    }

    #[test]
    fn reopens_immediately_on_half_open_probe_failure() {
        let mut breaker = CircuitBreaker::new(&test_config());
        let t0 = Instant::now();
        breaker.record_failure_at(t0);
        breaker.record_failure_at(t0 + Duration::from_millis(10));
        breaker.record_failure_at(t0 + Duration::from_millis(20));
        assert!(breaker.state().is_open());

        let t_probe = t0 + Duration::from_secs(6);
        assert!(breaker.try_begin_launch_at(t_probe).is_ok());
        assert_eq!(breaker.state(), BreakerState::HalfOpen);

        breaker.record_handshake_ready();
        let wait = breaker.record_failure_at(t_probe + Duration::from_millis(50));
        assert_eq!(wait, Duration::from_secs(5));
        assert!(breaker.state().is_open());
    }

    #[test]
    fn evicts_failures_outside_sliding_window_and_caps_backoff_without_overflow() {
        let mut cfg = test_config();
        cfg.circuit_failure_threshold = 200;
        cfg.restart_backoff_multiplier = 10;
        cfg.restart_backoff_max = Duration::from_secs(3);
        let mut breaker = CircuitBreaker::new(&cfg);

        let t0 = Instant::now();
        let d1 = breaker.record_failure_at(t0);
        let d2 = breaker.record_failure_at(t0 + Duration::from_secs(1));
        assert_eq!(d1, Duration::from_millis(100));
        assert_eq!(d2, Duration::from_secs(1));

        // 连续 80 次失败不应溢出，始终钳制在 backoff_max。
        let mut now = t0 + Duration::from_secs(2);
        for _ in 0..80 {
            let d = breaker.record_failure_at(now);
            assert!(d <= Duration::from_secs(3));
            now += Duration::from_millis(10);
        }
        assert_eq!(breaker.next_backoff(), Duration::from_secs(3));

        // 超过滑动窗口后旧记录应被淘汰。
        let far_future = now + Duration::from_secs(30);
        assert_eq!(breaker.failure_count_in_window(far_future), 0);
    }
}
