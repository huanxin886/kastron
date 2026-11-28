#![forbid(unsafe_code)]

//! Kastron M5 `kastron-pilot-hx` 2C2G 单机实测持续压测与热发布演练二进制。
//!
//! 本程序显式通过 `tokio::runtime::Builder::new_multi_thread().worker_threads(2)` 约束 2C 线程，
//! 支持分别执行：
//! - `real-clock`：真实系统 UTC 时钟 16 并发 2C2G 混合基准（不步进虚拟时钟）；
//! - `virtual-64c`：代际步进虚拟时钟 64 并发高频写压力基准（覆盖 `max_concurrency = 64` 边界）；
//! - `both`（默认）：串联实跑上述两项基准，均强制通过 `SoakReport::verify_slo` 硬门禁校验退出码。

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use kastron_pilot_hx::{
    ClockMode, Profile2C2G, SoakReport, SoakSloThresholds, SoakWorkloadConfig, run_2c2g_soak_drill,
};
use serde::Serialize;

const DEFAULT_SINGLE_DURATION_SECS: u64 = 10;
const DEFAULT_BOTH_DURATION_SECS: u64 = 8;

#[derive(Clone, Copy, PartialEq, Eq)]
enum RunMode {
    RealClock,
    Virtual64c,
    Both,
}

struct CliOptions {
    mode: RunMode,
    duration_secs: Option<u64>,
    total_requests: Option<u64>,
    concurrency: Option<usize>,
    trigger_hot_reload: bool,
    trigger_wal_checkpoint: bool,
    json_output: bool,
}

impl Default for CliOptions {
    fn default() -> Self {
        Self {
            mode: RunMode::Both,
            duration_secs: None,
            total_requests: None,
            concurrency: None,
            trigger_hot_reload: true,
            trigger_wal_checkpoint: true,
            json_output: false,
        }
    }
}

fn parse_cli_args() -> Result<CliOptions, String> {
    let mut opts = CliOptions::default();
    let mut args = std::env::args().skip(1);

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--mode" => {
                let raw = args
                    .next()
                    .ok_or_else(|| "--mode requires real-clock | virtual-64c | both".to_owned())?;
                opts.mode = match raw.as_str() {
                    "real-clock" => RunMode::RealClock,
                    "virtual-64c" => RunMode::Virtual64c,
                    "both" => RunMode::Both,
                    other => {
                        return Err(format!(
                            "invalid --mode '{other}', expected real-clock | virtual-64c | both"
                        ));
                    }
                };
            }
            "--duration-secs" => {
                let raw = args
                    .next()
                    .ok_or_else(|| "--duration-secs requires a value".to_owned())?;
                let secs: u64 = raw
                    .parse()
                    .map_err(|_| format!("invalid --duration-secs: {raw}"))?;
                opts.duration_secs = Some(secs);
                opts.total_requests = None;
            }
            "--total-requests" => {
                let raw = args
                    .next()
                    .ok_or_else(|| "--total-requests requires a value".to_owned())?;
                let count: u64 = raw
                    .parse()
                    .map_err(|_| format!("invalid --total-requests: {raw}"))?;
                opts.total_requests = Some(count);
                opts.duration_secs = None;
            }
            "--concurrency" => {
                let raw = args
                    .next()
                    .ok_or_else(|| "--concurrency requires a value".to_owned())?;
                opts.concurrency = Some(
                    raw.parse()
                        .map_err(|_| format!("invalid --concurrency: {raw}"))?,
                );
            }
            "--no-reload" => opts.trigger_hot_reload = false,
            "--no-checkpoint" => opts.trigger_wal_checkpoint = false,
            "--json" => opts.json_output = true,
            "--help" | "-h" => {
                return Err("usage: hx_2c2g_soak [--mode real-clock|virtual-64c|both] \
                     [--duration-secs N | --total-requests N] [--concurrency C] \
                     [--no-reload] [--no-checkpoint] [--json]"
                    .to_owned());
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }

    Ok(opts)
}

struct TempSoakDir {
    dir: PathBuf,
    db_path: PathBuf,
    wal_path: PathBuf,
}

impl TempSoakDir {
    fn create(label: &str) -> std::io::Result<Self> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "kastron_hx_2c2g_{label}_{}_{}",
            std::process::id(),
            nanos
        ));
        std::fs::create_dir_all(&dir)?;
        let db_path = dir.join("pilot_2c2g_soak.sqlite");
        let mut wal_os = OsString::from(db_path.as_os_str());
        wal_os.push("-wal");
        let wal_path = PathBuf::from(wal_os);
        Ok(Self {
            dir,
            db_path,
            wal_path,
        })
    }
}

impl Drop for TempSoakDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// 在 Tokio 2 worker 线程之外用轻量 OS 线程每 25ms 采样真实 `-wal` 文件峰值体积。
fn spawn_wal_peak_sampler(
    wal_path: PathBuf,
    stop: Arc<AtomicBool>,
    peak_bytes: Arc<AtomicU64>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        while !stop.load(Ordering::Acquire) {
            if let Ok(meta) = std::fs::metadata(&wal_path) {
                peak_bytes.fetch_max(meta.len(), Ordering::AcqRel);
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        if let Ok(meta) = std::fs::metadata(&wal_path) {
            peak_bytes.fetch_max(meta.len(), Ordering::AcqRel);
        }
    })
}

fn file_len_or_zero(path: &Path) -> u64 {
    std::fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

#[derive(Serialize)]
struct SoakDrillOutput {
    scenario: String,
    worker_threads: usize,
    concurrency: usize,
    sampled_peak_wal_bytes: u64,
    post_shutdown_wal_bytes: u64,
    slo_passed: bool,
    slo_violations: Vec<String>,
    report: SoakReport,
}

fn build_slo_thresholds(opts: &CliOptions) -> SoakSloThresholds {
    let mut slo = SoakSloThresholds::frozen_2c2g();
    slo.require_clean_reload = opts.trigger_hot_reload;
    slo.require_checkpoint_executed = opts.trigger_wal_checkpoint;
    slo
}

fn print_human_report(profile: &Profile2C2G, out: &SoakDrillOutput) {
    let r = &out.report;
    println!(
        "=== Kastron M5 Hx-Api 2C2G Soak Drill [{}] ===",
        out.scenario
    );
    println!(
        "Profile 2C2G : worker_threads={}, max_conns={}, max_conc={}, max_queue={}, max_body={} KiB, rss_target={} MiB",
        profile.worker_threads,
        profile.max_connections,
        profile.max_concurrency,
        profile.max_wait_queue,
        profile.max_body_bytes / 1024,
        profile.peak_rss_target_bytes / (1024 * 1024)
    );
    println!(
        "Workload     : clock_mode={:?}, concurrency={}, elapsed={:.1} ms, total_reqs={}, normal={}, ok={}, expected_faults={}, unexpected={}, transport_errs={}, init_disc={}, reconnects={}",
        r.clock_mode,
        out.concurrency,
        r.elapsed_ms,
        r.total_requests,
        r.normal_requests,
        r.succeeded_requests,
        r.expected_fault_responses,
        r.unexpected_responses,
        r.transport_errors,
        r.initial_disconnects,
        r.reconnects
    );
    println!(
        "Throughput   : {:.1} req/s | Latency (ms): p50={:.3}, p95={:.3}, p99={:.3}, max={:.3}, mean={:.3}",
        r.rps, r.p50_ms, r.p95_ms, r.p99_ms, r.max_ms, r.latency.mean_ms
    );
    println!("Status Codes : {:?}", r.status_counts);
    println!(
        "Hot Reload   : executed={}, drain_ms={:?}, drain_clean={:?}",
        r.reload_executed, r.reload_drain_ms, r.reload_drain_clean
    );
    println!(
        "SQLite WAL   : before={} B, peak={} B (sampled={} B), after_shutdown={} B (disk={} B), checkpoints={}, failures={}, uncheckpointed={}, wait_timeouts={}, overloads={}",
        r.wal_before.wal_bytes,
        r.wal_after.peak_wal_bytes,
        out.sampled_peak_wal_bytes,
        r.wal_after.wal_bytes,
        out.post_shutdown_wal_bytes,
        r.wal_after.checkpoint_runs,
        r.wal_after.checkpoint_failures,
        r.wal_after.uncheckpointed_frames,
        r.wal_after.write_wait_timeouts,
        r.wal_after.write_overloads
    );
    if let Some(cp) = r.checkpoint_result {
        println!(
            "Checkpoint   : busy={}, log_frames={}, checkpointed_frames={}",
            cp.busy, cp.log_frames, cp.checkpointed_frames
        );
    }
    println!(
        "Metrics Sync : recorded={}, persisted_mem={}, persisted_on_disk={}, consistent={}",
        r.metrics_recorded, r.metrics_persisted, r.metrics_persisted_on_disk, r.metrics_consistent
    );
    println!(
        "SLO Gate     : passed={}, violations={:?}",
        out.slo_passed, out.slo_violations
    );
}

fn execute_scenario(
    runtime: &tokio::runtime::Runtime,
    profile: &Profile2C2G,
    opts: &CliOptions,
    scenario: &str,
    clock_mode: ClockMode,
    default_concurrency: usize,
) -> Result<SoakDrillOutput, String> {
    let temp = TempSoakDir::create(scenario)
        .map_err(|err| format!("failed to create soak temp directory ({scenario}): {err}"))?;

    let concurrency = opts.concurrency.unwrap_or(default_concurrency);
    let default_secs = match opts.mode {
        RunMode::Both => DEFAULT_BOTH_DURATION_SECS,
        RunMode::RealClock | RunMode::Virtual64c => DEFAULT_SINGLE_DURATION_SECS,
    };

    let base_cfg = match clock_mode {
        ClockMode::RealClock => SoakWorkloadConfig::real_clock_2c2g(),
        ClockMode::VirtualClockWriteStress => SoakWorkloadConfig::virtual_clock_write_stress_64c(),
    };
    let mut cfg = base_cfg
        .with_profile(profile.clone())
        .with_concurrency(concurrency)
        .with_trigger_hot_reload(opts.trigger_hot_reload)
        .with_trigger_wal_checkpoint(opts.trigger_wal_checkpoint)
        .with_db_path(&temp.db_path)
        .with_yiyan_rate_limit_per_window(10_000_000)
        .with_session_create_rate_limit_per_window(10_000_000)
        .with_login_failure_ban_threshold(1_000_000);

    if let Some(total) = opts.total_requests {
        cfg = cfg.with_total_requests(Some(total)).with_duration(None);
    } else {
        let secs = opts.duration_secs.unwrap_or(default_secs);
        cfg = cfg
            .with_total_requests(None)
            .with_duration(Some(Duration::from_secs(secs)));
    }

    let stop_sampler = Arc::new(AtomicBool::new(false));
    let sampled_peak = Arc::new(AtomicU64::new(0));
    let sampler = spawn_wal_peak_sampler(
        temp.wal_path.clone(),
        Arc::clone(&stop_sampler),
        Arc::clone(&sampled_peak),
    );

    let report = runtime
        .block_on(run_2c2g_soak_drill(cfg))
        .map_err(|err| format!("soak drill ({scenario}) failed: {err}"));

    stop_sampler.store(true, Ordering::Release);
    let _ = sampler.join();
    let report = report?;
    let post_shutdown_wal_bytes = file_len_or_zero(&temp.wal_path);

    let thresholds = build_slo_thresholds(opts);
    let (slo_passed, slo_violations) = match report.verify_slo(&thresholds) {
        Ok(()) => (true, Vec::new()),
        Err(violations) => (false, violations),
    };

    Ok(SoakDrillOutput {
        scenario: scenario.to_owned(),
        worker_threads: profile.worker_threads,
        concurrency,
        sampled_peak_wal_bytes: sampled_peak.load(Ordering::Acquire),
        post_shutdown_wal_bytes,
        slo_passed,
        slo_violations,
        report,
    })
}

fn main() -> ExitCode {
    let opts = match parse_cli_args() {
        Ok(opts) => opts,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::FAILURE;
        }
    };

    let profile = Profile2C2G::frozen();
    // 显式构建 2 worker 线程运行时以真实约束 2C 调度预算。
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(profile.worker_threads)
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("failed to build 2C tokio runtime: {err}");
            return ExitCode::FAILURE;
        }
    };

    let scenarios: Vec<(&str, ClockMode, usize)> = match opts.mode {
        RunMode::RealClock => vec![("real_clock_16c", ClockMode::RealClock, 16)],
        RunMode::Virtual64c => vec![(
            "virtual_clock_write_stress_64c",
            ClockMode::VirtualClockWriteStress,
            64,
        )],
        RunMode::Both => vec![
            ("real_clock_16c", ClockMode::RealClock, 16),
            (
                "virtual_clock_write_stress_64c",
                ClockMode::VirtualClockWriteStress,
                64,
            ),
        ],
    };

    let mut outputs = Vec::with_capacity(scenarios.len());
    for (name, clock_mode, default_conc) in scenarios {
        match execute_scenario(&runtime, &profile, &opts, name, clock_mode, default_conc) {
            Ok(out) => outputs.push(out),
            Err(err) => {
                eprintln!("{err}");
                return ExitCode::FAILURE;
            }
        }
    }

    if opts.json_output {
        match serde_json::to_string_pretty(&outputs) {
            Ok(text) => println!("{text}"),
            Err(err) => {
                eprintln!("failed to serialize soak outputs: {err}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        for out in &outputs {
            print_human_report(&profile, out);
        }
    }

    let all_passed = outputs.iter().all(|out| out.slo_passed);
    if all_passed {
        ExitCode::SUCCESS
    } else {
        for out in &outputs {
            if !out.slo_passed {
                eprintln!(
                    "SLO gate FAILED for [{}]: {:?}",
                    out.scenario, out.slo_violations
                );
            }
        }
        ExitCode::FAILURE
    }
}
