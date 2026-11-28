//! Kastron M2 `yamux` 出站反连、真实超窗背压、同预算对照与双向活性探路程序。
//!
//! 实测验证项（全部基于真实回环 TCP，零 mock）：
//! 1. **真实超窗背压（场景 A）**：单流发送 `2 MiB`（8× 256 KiB 初始窗口），在接收端人为暂停消费期间
//!    真实观测发送端 `poll_write` 窗口耗尽阻塞与保持期零漏穿，恢复消费后完整交付；
//! 2. **同预算三组对照 & 指标解耦（场景 B1/B2/B3）**：统一总出站并发预算为 `32`，在 `8 × 1 MiB`
//!    超窗慢读流 + `28 × 128 KiB` 常规流（共 `11.50 MiB`）背压下，严格解耦计量：
//!    ① 拒流次数、② 纯心跳 RTT 分位数（不含重试退避）、③ 纯业务耗时（不含心跳采样尾部）；
//! 3. **持续双向背压活性与 #227 风险实测（场景 D）**：双向多流并发、全双工流并发读写与极端盲写截止回收；
//! 4. **断线指数退避重连恢复（场景 C）**：全阶段硬截止与零孤儿任务退出。

mod driver;
mod protocol;
mod scenarios;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Semaphore;

use driver::SPLIT_SEND_SIZE;
use protocol::{
    BACKPRESSURE_HOLD_DURATION, BACKPRESSURE_PAYLOAD_BYTES, BIDIR_DUPLEX_BYTES,
    BIDIR_DUPLEX_STREAMS, BIDIR_STREAM_BYTES, BIDIR_STREAMS_PER_SIDE, BULK_STREAM_BYTES,
    BULK_STREAMS, CTRL_MAX_CONN_WINDOW, CTRL_MAX_STREAMS, DATA_MAX_CONN_WINDOW, DATA_MAX_STREAMS,
    ReverseSession, SLOW_STREAM_BYTES, SLOW_STREAMS, SPLIT_CTRL_BUDGET, SPLIT_DATA_BUDGET,
    TOTAL_OUTBOUND_BUDGET,
};
use scenarios::{
    benchmark_decoupled, probe_bidirectional_backpressure_liveness, probe_reconnect_recovery,
    probe_true_window_backpressure,
};

#[tokio::main]
async fn main() -> std::process::ExitCode {
    match run_probe().await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("yamux_probe failed: {err}");
            std::process::ExitCode::FAILURE
        }
    }
}

async fn run_probe() -> Result<(), String> {
    let any_loopback: SocketAddr = "127.0.0.1:0".parse().expect("valid loopback addr");

    // 场景 A：真实超窗背压（2 MiB >> 256 KiB 初始窗口）。
    let bp = probe_true_window_backpressure().await?;
    if bp.received_bytes != BACKPRESSURE_PAYLOAD_BYTES || !bp.checksum_matched {
        return Err(format!(
            "backpressure integrity failure: received={}/{} checksum_ok={}",
            bp.received_bytes, BACKPRESSURE_PAYLOAD_BYTES, bp.checksum_matched
        ));
    }
    // 断言停滞在 Yamux 256 KiB 初始流窗口边界附近（远小于 2 MiB，且排除 0 字节或普通短暂 Pending 误判）。
    const INIT_WIN_LOW: usize = 192 * 1024;
    const INIT_WIN_HIGH: usize = 512 * 1024;
    if !(INIT_WIN_LOW..=INIT_WIN_HIGH).contains(&bp.bytes_at_stall_start) {
        return Err(format!(
            "expected window stall near 256 KiB initial stream window ({INIT_WIN_LOW}..={INIT_WIN_HIGH}), got bytes_at_stall_start={}",
            bp.bytes_at_stall_start
        ));
    }
    if bp.write_metrics.bytes_before_first_stall.is_none() {
        return Err(
            "expected instrumented poll_write to observe sustained stall beyond threshold"
                .to_owned(),
        );
    }
    if bp.bytes_leaked_during_hold != 0 {
        return Err(format!(
            "unexpected bytes sent while receiver paused and window exhausted: {}",
            bp.bytes_leaked_during_hold
        ));
    }
    if bp.write_metrics.stall_events == 0
        || bp.write_metrics.max_single_stall < BACKPRESSURE_HOLD_DURATION / 2
    {
        return Err(format!(
            "expected observable poll_write window block: events={}, max_stall={:?}",
            bp.write_metrics.stall_events, bp.write_metrics.max_single_stall
        ));
    }

    // 场景 B1：双连接分离（同总预算 = 32：ctrl=4 + data=28），无论成功或失败均保证关闭会话。
    let sep_session = ReverseSession::establish(
        any_loopback,
        any_loopback,
        SPLIT_CTRL_BUDGET,
        SPLIT_DATA_BUDGET,
    )
    .await?;
    let b1_res = benchmark_decoupled(&sep_session.master_ctrl, &sep_session.master_data).await;
    let sep_dropped = sep_session.worker_data.dropped_inbound_count()
        + sep_session.worker_ctrl.dropped_inbound_count();
    let sep_reaped = sep_session
        .worker_stats
        .reaped_during_run
        .load(std::sync::atomic::Ordering::Acquire);
    let sep_handled = sep_session
        .worker_stats
        .total_handled
        .load(std::sync::atomic::Ordering::Acquire);
    let b1_aborts = sep_session.close().await;
    let b1 = b1_res?;

    // 场景 B2：单连接共用 · 共享信号量（同总预算 = 32），错误路径亦必定调用 close()。
    let shared_session =
        ReverseSession::establish(any_loopback, any_loopback, 1, TOTAL_OUTBOUND_BUDGET).await?;
    let b2_res =
        benchmark_decoupled(&shared_session.master_data, &shared_session.master_data).await;
    let b2_aborts = shared_session.close().await;
    let b2 = b2_res?;

    // 场景 B3：单连接共用 · 拆分信号量（同总预算 = 32：ctrl=4 + data=28），错误路径亦必定调用 close()。
    let split_single_session =
        ReverseSession::establish(any_loopback, any_loopback, 1, TOTAL_OUTBOUND_BUDGET).await?;
    let single_ctrl_view = split_single_session
        .master_data
        .with_budget(Arc::new(Semaphore::new(SPLIT_CTRL_BUDGET)));
    let single_data_view = split_single_session
        .master_data
        .with_budget(Arc::new(Semaphore::new(SPLIT_DATA_BUDGET)));
    let b3_res = benchmark_decoupled(&single_ctrl_view, &single_data_view).await;
    let b3_aborts = split_single_session.close().await;
    let b3 = b3_res?;

    // 场景 D：持续双向背压活性与 yamux 0.14.1 #227 边界探测。
    let bidir = probe_bidirectional_backpressure_liveness().await?;

    // 场景 C：断线指数退避重连恢复。
    let (reconnect_attempts, reconnect_elapsed) = probe_reconnect_recovery().await?;

    let expected_bytes = SLOW_STREAMS * SLOW_STREAM_BYTES + BULK_STREAMS * BULK_STREAM_BYTES;
    for (label, report) in [
        ("B1-separated", &b1),
        ("B2-shared-budget", &b2),
        ("B3-shared-tcp", &b3),
    ] {
        if report.data_bytes != expected_bytes {
            return Err(format!(
                "{label} byte mismatch: expected={expected_bytes}, got={}",
                report.data_bytes
            ));
        }
    }
    if b1.hb_rejects != 0 {
        return Err(format!(
            "separated control channel must never suffer data-plane rejections (got {})",
            b1.hb_rejects
        ));
    }
    if b1.data_rejects == 0 {
        return Err("expected bounded data budget (28) to reject burst beyond limit".to_owned());
    }
    if sep_dropped != 0 {
        return Err(format!("unexpected dropped inbound streams: {sep_dropped}"));
    }
    if sep_reaped == 0 {
        return Err("expected worker JoinSet to reap completed tasks during active run".to_owned());
    }
    if b1_aborts + b2_aborts + b3_aborts != 0 {
        return Err(format!(
            "expected clean shutdown without forced aborts: b1={b1_aborts} b2={b2_aborts} b3={b3_aborts}"
        ));
    }
    let expected_d1_bytes = BIDIR_STREAMS_PER_SIDE * BIDIR_STREAM_BYTES * 2;
    let expected_d2_bytes = BIDIR_DUPLEX_STREAMS * BIDIR_DUPLEX_BYTES * 2;
    if !bidir.concurrent_streams_ok || bidir.concurrent_total_bytes != expected_d1_bytes {
        return Err(format!(
            "bidirectional concurrent streams failed: ok={} bytes={}/{}",
            bidir.concurrent_streams_ok, bidir.concurrent_total_bytes, expected_d1_bytes
        ));
    }
    if !bidir.duplex_streams_ok || bidir.duplex_total_bytes != expected_d2_bytes {
        return Err(format!(
            "bidirectional duplex streams failed: ok={} bytes={}/{}",
            bidir.duplex_streams_ok, bidir.duplex_total_bytes, expected_d2_bytes
        ));
    }
    if !bidir.blind_write_stalled_as_expected || !bidir.blind_write_stalled_in_write_phase {
        return Err(format!(
            "expected blind bidirectional write to stall in WRITE phase (not read-ack): stalled={}, in_write_phase={}, master_written={}, worker_written={}",
            bidir.blind_write_stalled_as_expected,
            bidir.blind_write_stalled_in_write_phase,
            bidir.blind_write_master_written,
            bidir.blind_write_worker_written
        ));
    }
    if reconnect_attempts != 3 || reconnect_elapsed > Duration::from_secs(3) {
        return Err(format!(
            "unexpected reconnect recovery: attempts={reconnect_attempts}, elapsed={reconnect_elapsed:?}"
        ));
    }

    println!("=== Kastron M2 Yamux Outbound Reverse-Connect Probe (Hardened) ===");
    println!(
        "Config: total_outbound_budget={TOTAL_OUTBOUND_BUDGET} (split ctrl={SPLIT_CTRL_BUDGET} + data={SPLIT_DATA_BUDGET}) | ctrl_win={}MiB ({CTRL_MAX_STREAMS} streams) | data_win={}MiB ({DATA_MAX_STREAMS} streams) | split_send={}KiB",
        CTRL_MAX_CONN_WINDOW / (1024 * 1024),
        DATA_MAX_CONN_WINDOW / (1024 * 1024),
        SPLIT_SEND_SIZE / 1024
    );
    println!(
        "[A: True Over-Window Backpressure] payload={:.2} MiB (8x 256KiB init win) | stalled_at={} KiB | leaked_during_{}ms_hold={} B | stall_events={} | max_write_stall={:.1}ms | total_stall={:.1}ms | recovered={:.2} MiB (checksum_ok={}) in {:.3}s",
        bp.payload_bytes as f64 / (1024.0 * 1024.0),
        bp.bytes_at_stall_start / 1024,
        BACKPRESSURE_HOLD_DURATION.as_millis(),
        bp.bytes_leaked_during_hold,
        bp.write_metrics.stall_events,
        bp.write_metrics.max_single_stall.as_secs_f64() * 1000.0,
        bp.write_metrics.total_stall.as_secs_f64() * 1000.0,
        bp.received_bytes as f64 / (1024.0 * 1024.0),
        bp.checksum_matched,
        bp.total_elapsed.as_secs_f64()
    );

    print_benchmark_line("[B1: Dual-TCP Split (4+28=32)] ", &b1);
    println!(
        "    -> worker_joinset_reaped_live={sep_reaped}/{sep_handled} | dropped_inbound={sep_dropped} | forced_aborts={b1_aborts}"
    );
    print_benchmark_line("[B2: Single-TCP Shared (32)]   ", &b2);
    print_benchmark_line("[B3: Single-TCP Split (4+28)]  ", &b3);

    println!(
        "[D1: Bidir Concurrent Streams] ok={} | delivered={:.2} MiB in {:.3}s ({:.2} MiB/s) | live_hb_p99={}us",
        bidir.concurrent_streams_ok,
        bidir.concurrent_total_bytes as f64 / (1024.0 * 1024.0),
        bidir.concurrent_elapsed.as_secs_f64(),
        mib_per_sec(bidir.concurrent_total_bytes, bidir.concurrent_elapsed),
        bidir.concurrent_hb_p99_us
    );
    println!(
        "[D2: Bidir Full-Duplex Streams] ok={} | exchanged={:.2} MiB in {:.3}s ({:.2} MiB/s)",
        bidir.duplex_streams_ok,
        bidir.duplex_total_bytes as f64 / (1024.0 * 1024.0),
        bidir.duplex_elapsed.as_secs_f64(),
        mib_per_sec(bidir.duplex_total_bytes, bidir.duplex_elapsed)
    );
    println!(
        "[D3: Bidir Blind-Write #227 Boundary] stalled_in_write_phase={} (master={}KiB, worker={}KiB, timeout={}ms) | clean_teardown_forced_aborts={}",
        bidir.blind_write_stalled_in_write_phase,
        bidir.blind_write_master_written / 1024,
        bidir.blind_write_worker_written / 1024,
        bidir.blind_write_timeout.as_millis(),
        bidir.blind_write_forced_aborts
    );
    println!(
        "[C: Reconnect Backoff] recovered on attempt={} in {:.1}ms (base=50ms, factor=2x, cap=500ms, deterministic jitter)",
        reconnect_attempts,
        reconnect_elapsed.as_secs_f64() * 1000.0
    );

    Ok(())
}

fn mib_per_sec(bytes: usize, elapsed: Duration) -> f64 {
    (bytes as f64 / (1024.0 * 1024.0)) / elapsed.as_secs_f64().max(1e-6)
}

fn print_benchmark_line(tag: &str, report: &scenarios::BenchmarkReport) {
    println!(
        "{tag} PureHB(n={}): min={}us p50={}us p95={}us p99={}us max={}us | Rejects(hb={}, data={}, hb_retry_wait={}ms) | PureData: {:.2} MiB in {:.3}s ({:.2} MiB/s)",
        report.pure_hb_rtt.samples,
        report.pure_hb_rtt.min_us,
        report.pure_hb_rtt.p50_us,
        report.pure_hb_rtt.p95_us,
        report.pure_hb_rtt.p99_us,
        report.pure_hb_rtt.max_us,
        report.hb_rejects,
        report.data_rejects,
        report.hb_retry_wait_total.as_millis(),
        report.data_bytes as f64 / (1024.0 * 1024.0),
        report.pure_data_elapsed.as_secs_f64(),
        mib_per_sec(report.data_bytes, report.pure_data_elapsed)
    );
}
