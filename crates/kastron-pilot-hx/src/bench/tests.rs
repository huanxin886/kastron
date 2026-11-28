use std::time::Duration;

use crate::bench::{
    ClockMode, SoakSloThresholds, SoakWorkloadConfig, SoakWorkloadMix, run_2c2g_soak_drill,
};

#[test]
fn soak_config_rejects_invalid_bounds() {
    assert!(
        SoakWorkloadConfig::quick_smoke()
            .with_concurrency(0)
            .validate()
            .is_err()
    );
    assert!(
        SoakWorkloadConfig::quick_smoke()
            .with_total_requests(None)
            .with_duration(None)
            .validate()
            .is_err()
    );
    assert!(
        SoakWorkloadConfig::quick_smoke()
            .with_mix(SoakWorkloadMix {
                read_weight: 0,
                echo_weight: 0,
                session_weight: 0,
                fault_weight: 0,
            })
            .validate()
            .is_err()
    );
    assert!(
        SoakWorkloadConfig::quick_smoke()
            .with_total_requests(None)
            .with_duration(Some(Duration::ZERO))
            .validate()
            .is_err()
    );
    assert!(
        SoakWorkloadConfig::quick_smoke()
            .with_wal_write_wait_budget(Duration::ZERO)
            .validate()
            .is_err()
    );
    assert!(
        SoakWorkloadConfig::quick_smoke()
            .with_wal_busy_timeout(Duration::ZERO)
            .validate()
            .is_err()
    );
}

#[tokio::test]
async fn soak_2c2g_drill_runs_end_to_end_with_hot_reload_and_zero_metric_loss() {
    // 仅在 debug 单元测试中放宽 WAL 写等待预算，避免 CI 共享云盘单次 fsync 抖动误触发 150ms 生产默认阈值。
    let cfg = SoakWorkloadConfig::quick_smoke()
        .with_clock_mode(ClockMode::VirtualClockWriteStress)
        .with_concurrency(8)
        .with_total_requests(Some(160))
        .with_trigger_hot_reload(true)
        .with_trigger_wal_checkpoint(true)
        .with_wal_write_wait_budget(Duration::from_secs(2))
        .with_wal_busy_timeout(Duration::from_secs(2));

    let report = run_2c2g_soak_drill(cfg)
        .await
        .expect("2c2g soak drill must succeed");

    assert_eq!(report.clock_mode, ClockMode::VirtualClockWriteStress);
    assert_eq!(report.total_requests, 160);
    assert_eq!(
        report.unexpected_responses, 0,
        "all ops must hit exact expected status"
    );
    assert_eq!(report.transport_errors, 0, "no transport errors expected");
    assert!(report.status_counts.contains_key(&200));
    assert!(report.status_counts.contains_key(&201));
    assert!(
        report.status_counts.contains_key(&403),
        "restricted /health/wal probe must accurately hit 403 without TOTP replay drift"
    );
    assert!(report.status_counts.contains_key(&404));
    assert!(report.status_counts.contains_key(&422));
    assert_eq!(report.metrics_recorded, report.metrics_persisted_on_disk);
    assert!(report.metrics_consistent);
    assert!(report.wal_after.is_shutdown);
    assert_eq!(report.wal_after.pending_metric_hits, 0);

    report
        .verify_slo(&SoakSloThresholds::smoke())
        .expect("smoke SLO must pass");

    // 校验严格 SLO 违约时能精确返回违约项（绝不静默放行）。
    let impossible_slo = SoakSloThresholds {
        min_rps: 999_999_999.0,
        ..SoakSloThresholds::smoke()
    };
    let violations = report
        .verify_slo(&impossible_slo)
        .expect_err("impossible RPS SLO must fail");
    assert!(!violations.is_empty());
}

#[tokio::test]
async fn soak_real_clock_mode_passes_without_virtual_clock_stepping() {
    // 真实时钟模式预置 256 组初始密钥；在 debug 共享云盘上放宽测试写等待预算，避免单次 fsync 抖动误报超时。
    let cfg = SoakWorkloadConfig::real_clock_2c2g()
        .with_concurrency(4)
        .with_total_requests(Some(80))
        .with_trigger_hot_reload(true)
        .with_trigger_wal_checkpoint(true)
        .with_wal_write_wait_budget(Duration::from_secs(2))
        .with_wal_busy_timeout(Duration::from_secs(2));

    let report = run_2c2g_soak_drill(cfg)
        .await
        .expect("real clock soak drill must succeed");

    assert_eq!(report.clock_mode, ClockMode::RealClock);
    assert_eq!(report.total_requests, 80);
    assert_eq!(report.unexpected_responses, 0);
    assert_eq!(report.transport_errors, 0);
    assert_eq!(report.metrics_recorded, report.metrics_persisted_on_disk);
    report
        .verify_slo(&SoakSloThresholds::smoke())
        .expect("real clock smoke SLO must pass");
}
