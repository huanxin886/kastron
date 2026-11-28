//! `yamux_probe` 四大实测场景：
//! - 场景 A：真实超窗背压（发送端超 256 KiB 初始窗口阻塞与恢复验证）；
//! - 场景 B：同预算对照压测（指标严格解耦：拒流、纯心跳 RTT、纯业务耗时）；
//! - 场景 D：持续双向背压活性压测与 `yamux 0.14.1` #227 读停滞边界实测；
//! - 场景 C：全阶段带截止时间、零孤儿任务泄漏的断线退避重连验证。

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, oneshot};
use yamux::Mode;

use crate::driver::{
    MuxHandle, WriteBackpressureMetrics, build_yamux_config, join_or_abort, spawn_yamux_driver,
    stream_close, stream_flush, stream_read_exact, stream_write_all, stream_write_all_instrumented,
};
use crate::protocol::{
    BACKPRESSURE_HOLD_DURATION, BACKPRESSURE_PAYLOAD_BYTES, BACKPRESSURE_STALL_THRESHOLD,
    BIDIR_BLIND_WRITE_BYTES, BIDIR_DUPLEX_BYTES, BIDIR_DUPLEX_STREAMS, BIDIR_STREAM_BYTES,
    BIDIR_STREAMS_PER_SIDE, BULK_STREAM_BYTES, BULK_STREAMS, CLOSE_GRACE, CONNECT_TIMEOUT,
    CTRL_MAX_CONN_WINDOW, CTRL_MAX_STREAMS, DATA_MAX_CONN_WINDOW, DATA_MAX_STREAMS,
    HEARTBEAT_INTERVAL, HEARTBEAT_SAMPLES, HandlerStats, LatencySummary, OP_DUPLEX_ECHO,
    OP_PUSH_SINK, OPEN_TIMEOUT, SLOW_READ_PAUSE, SLOW_READ_STEP, SLOW_STREAM_BYTES, SLOW_STREAMS,
    STREAM_IO_TIMEOUT, drive_duplex_stream, push_stream_bytes, run_download_with_backoff,
    send_heartbeat, spawn_inbound_handler, summarize_latencies,
};

/// 场景 A：真实超窗背压观测结果。
pub struct TrueBackpressureReport {
    pub payload_bytes: usize,
    pub bytes_at_stall_start: usize,
    pub bytes_leaked_during_hold: usize,
    pub write_metrics: WriteBackpressureMetrics,
    pub received_bytes: usize,
    pub checksum_matched: bool,
    pub total_elapsed: Duration,
}

/// 场景 A：发送 `2 MiB`（远超 `256 KiB` 初始流窗口），在接收端人为暂停消费期间
/// 真实观测发送端 `poll_write` 因窗口额度耗尽进入阻塞等待，随后恢复消费并验证完整恢复。
pub async fn probe_true_window_backpressure() -> Result<TrueBackpressureReport, String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("bind backpressure listener: {e}"))?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;

    let (accepted, connected) = tokio::time::timeout(CONNECT_TIMEOUT, async {
        tokio::join!(listener.accept(), TcpStream::connect(addr))
    })
    .await
    .map_err(|_| "backpressure connect timeout".to_owned())?;
    let (master_tcp, _) = accepted.map_err(|e| format!("accept: {e}"))?;
    let worker_tcp = connected.map_err(|e| format!("connect: {e}"))?;

    let (master_mux, _m_in, m_driver) = spawn_yamux_driver(
        master_tcp,
        build_yamux_config(16, 4 * 1024 * 1024),
        Mode::Server,
        16,
    );
    let (worker_mux, w_in, w_driver) = spawn_yamux_driver(
        worker_tcp,
        build_yamux_config(16, 4 * 1024 * 1024),
        Mode::Client,
        16,
    );

    let resume_gate = Arc::new(Notify::new());
    let w_handler = spawn_inbound_handler(
        w_in,
        Some(Arc::clone(&resume_gate)),
        None,
        HandlerStats::default(),
    );

    let started = Instant::now();
    let written_counter = Arc::new(AtomicUsize::new(0));
    let stall_signal = Arc::new(Notify::new());
    let fill_byte: u8 = 0x3C;
    let expected_checksum = (BACKPRESSURE_PAYLOAD_BYTES as u64).wrapping_mul(u64::from(fill_byte));

    let sender_mux = master_mux.clone();
    let sender_written = Arc::clone(&written_counter);
    let sender_stall = Arc::clone(&stall_signal);
    let mut sender_task = tokio::spawn(async move {
        let mut permitted = sender_mux
            .try_open_stream(OPEN_TIMEOUT)
            .await
            .map_err(|e| e.to_string())?;
        let mut req = [0u8; 9];
        req[0] = OP_PUSH_SINK;
        req[1..9].copy_from_slice(&(BACKPRESSURE_PAYLOAD_BYTES as u64).to_be_bytes());
        stream_write_all(&mut permitted.stream, &req)
            .await
            .map_err(|e| format!("write push header: {e}"))?;
        stream_flush(&mut permitted.stream)
            .await
            .map_err(|e| format!("flush push header: {e}"))?;

        let chunk = vec![fill_byte; 16 * 1024];
        let write_metrics = tokio::time::timeout(
            STREAM_IO_TIMEOUT,
            stream_write_all_instrumented(
                &mut permitted.stream,
                BACKPRESSURE_PAYLOAD_BYTES,
                &chunk,
                BACKPRESSURE_STALL_THRESHOLD,
                &sender_written,
                Some(&sender_stall),
            ),
        )
        .await
        .map_err(|_| "backpressure sender timed out".to_owned())?
        .map_err(|e| format!("instrumented write: {e}"))?;

        stream_flush(&mut permitted.stream)
            .await
            .map_err(|e| format!("flush push body: {e}"))?;
        let mut ack = [0u8; 16];
        tokio::time::timeout(
            STREAM_IO_TIMEOUT,
            stream_read_exact(&mut permitted.stream, &mut ack),
        )
        .await
        .map_err(|_| "backpressure ack timeout".to_owned())?
        .map_err(|e| format!("read push ack: {e}"))?;
        let _ = stream_close(&mut permitted.stream).await;

        let recv_bytes = u64::from_be_bytes(ack[..8].try_into().expect("8 bytes")) as usize;
        let recv_checksum = u64::from_be_bytes(ack[8..16].try_into().expect("8 bytes"));
        Ok::<(WriteBackpressureMetrics, usize, u64), String>((
            write_metrics,
            recv_bytes,
            recv_checksum,
        ))
    });

    // 等待发送端真实进入首次窗口阻塞（poll_write 返回 Pending），再静待保持期验证无字节漏穿。
    let stall_observed = tokio::time::timeout(Duration::from_secs(3), stall_signal.notified())
        .await
        .is_ok();
    tokio::time::sleep(Duration::from_millis(30)).await;
    let bytes_at_stall_start = written_counter.load(Ordering::Acquire);
    tokio::time::sleep(BACKPRESSURE_HOLD_DURATION).await;
    let bytes_at_hold_end = written_counter.load(Ordering::Acquire);
    let bytes_leaked_during_hold = bytes_at_hold_end.saturating_sub(bytes_at_stall_start);

    // 放行接收端恢复消费，验证发送端立刻恢复并完成全部 2 MiB。
    resume_gate.notify_one();

    let sender_res = match tokio::time::timeout(STREAM_IO_TIMEOUT, &mut sender_task).await {
        Ok(Ok(inner)) => inner,
        Ok(Err(e)) => Err(format!("sender panic: {e}")),
        Err(_) => {
            sender_task.abort();
            let _ = sender_task.await;
            Err("sender join timeout after resume".to_owned())
        }
    };

    master_mux.shutdown();
    worker_mux.shutdown();
    let _ = join_or_abort(m_driver, CLOSE_GRACE).await;
    let _ = join_or_abort(w_driver, CLOSE_GRACE).await;
    let _ = join_or_abort(w_handler, CLOSE_GRACE).await;

    let (write_metrics, received_bytes, recv_checksum) = sender_res?;
    if !stall_observed {
        return Err("expected sender poll_write to block on initial 256 KiB window".to_owned());
    }

    Ok(TrueBackpressureReport {
        payload_bytes: BACKPRESSURE_PAYLOAD_BYTES,
        bytes_at_stall_start,
        bytes_leaked_during_hold,
        write_metrics,
        received_bytes,
        checksum_matched: recv_checksum == expected_checksum,
        total_elapsed: started.elapsed(),
    })
}

/// 场景 B：指标完全解耦的并发背压对照报告。
pub struct BenchmarkReport {
    pub pure_hb_rtt: LatencySummary,
    pub hb_rejects: usize,
    pub hb_retry_wait_total: Duration,
    pub data_bytes: usize,
    pub pure_data_elapsed: Duration,
    pub data_rejects: usize,
}

/// 并发施加 8 条 1 MiB 慢读流 + 28 条 128 KiB 常规流，同时采集心跳。
/// 严格解耦：① 拒流/限流次数；② 纯心跳 RTT（不含重试等待）；③ 纯业务耗时（不含心跳尾部）。
pub async fn benchmark_decoupled(
    heartbeat_mux: &MuxHandle,
    data_mux: &MuxHandle,
) -> Result<BenchmarkReport, String> {
    let data_mux = data_mux.clone();
    let hb_mux = heartbeat_mux.clone();

    let data_fut = async move {
        let data_started = Instant::now();
        let total_bytes = Arc::new(AtomicUsize::new(0));
        let rejected_data_opens = Arc::new(AtomicUsize::new(0));
        let mut data_tasks = tokio::task::JoinSet::new();

        for _ in 0..SLOW_STREAMS {
            let mux = data_mux.clone();
            let bytes = Arc::clone(&total_bytes);
            let rejected = Arc::clone(&rejected_data_opens);
            data_tasks.spawn(async move {
                let n = run_download_with_backoff(
                    &mux,
                    SLOW_STREAM_BYTES,
                    Some((SLOW_READ_STEP, SLOW_READ_PAUSE)),
                    &rejected,
                )
                .await?;
                bytes.fetch_add(n, Ordering::AcqRel);
                Ok::<(), String>(())
            });
        }

        for _ in 0..BULK_STREAMS {
            let mux = data_mux.clone();
            let bytes = Arc::clone(&total_bytes);
            let rejected = Arc::clone(&rejected_data_opens);
            data_tasks.spawn(async move {
                let n = run_download_with_backoff(&mux, BULK_STREAM_BYTES, None, &rejected).await?;
                bytes.fetch_add(n, Ordering::AcqRel);
                Ok::<(), String>(())
            });
        }

        while let Some(res) = data_tasks.join_next().await {
            res.map_err(|e| format!("data task join: {e}"))??;
        }
        let pure_data_elapsed = data_started.elapsed();
        Ok::<(usize, Duration, usize), String>((
            total_bytes.load(Ordering::Acquire),
            pure_data_elapsed,
            rejected_data_opens.load(Ordering::Acquire),
        ))
    };

    let hb_fut = async move {
        let mut pure_rtts = Vec::with_capacity(HEARTBEAT_SAMPLES);
        let mut hb_rejects = 0usize;
        let mut hb_retry_wait_total = Duration::ZERO;
        let overall_deadline = Instant::now() + STREAM_IO_TIMEOUT;

        for seq in 1..=(HEARTBEAT_SAMPLES as u64) {
            loop {
                match send_heartbeat(&hb_mux, seq).await {
                    Ok(pure_rtt) => {
                        pure_rtts.push(pure_rtt);
                        break;
                    }
                    Err(err) if err.is_rate_limited() => {
                        hb_rejects += 1;
                        if Instant::now() >= overall_deadline {
                            return Err("heartbeat loop exceeded overall deadline".to_owned());
                        }
                        let wait = Duration::from_millis(2);
                        hb_retry_wait_total += wait;
                        tokio::time::sleep(wait).await;
                    }
                    Err(err) => return Err(format!("heartbeat seq={seq} failed: {err}")),
                }
            }
            tokio::time::sleep(HEARTBEAT_INTERVAL).await;
        }
        Ok::<(LatencySummary, usize, Duration), String>((
            summarize_latencies(pure_rtts),
            hb_rejects,
            hb_retry_wait_total,
        ))
    };

    let (data_res, hb_res) = tokio::join!(data_fut, hb_fut);
    let (data_bytes, pure_data_elapsed, data_rejects) = data_res?;
    let (pure_hb_rtt, hb_rejects, hb_retry_wait_total) = hb_res?;

    Ok(BenchmarkReport {
        pure_hb_rtt,
        hb_rejects,
        hb_retry_wait_total,
        data_bytes,
        pure_data_elapsed,
        data_rejects,
    })
}

/// 场景 D：持续双向背压活性与 `yamux 0.14.1` 上游 #227 风险实测报告。
pub struct BidirectionalLivenessReport {
    pub concurrent_streams_ok: bool,
    pub concurrent_total_bytes: usize,
    pub concurrent_elapsed: Duration,
    pub concurrent_hb_p99_us: u128,
    pub duplex_streams_ok: bool,
    pub duplex_total_bytes: usize,
    pub duplex_elapsed: Duration,
    pub blind_write_stalled_as_expected: bool,
    /// 显式确认双端停滞发生在写阶段（`written < total`），而非写完后停滞在读 ACK 阶段。
    pub blind_write_stalled_in_write_phase: bool,
    pub blind_write_master_written: usize,
    pub blind_write_worker_written: usize,
    pub blind_write_timeout: Duration,
    pub blind_write_forced_aborts: usize,
}

/// 场景 D：验证 `yamux 0.14.1` 在三种双向压力下的真实活性边界：
/// - D1：双端同时向对端发起多条慢读推流（双向并发流 + 心跳探测）；
/// - D2：单条流全双工同时收发（同循环并发 `poll_read`/`poll_write` + 慢读背压）；
/// - D3：极端边界探针（双端在同连接上不读只灌超窗大块数据，验证超时截止与无泄漏强制回收）。
pub async fn probe_bidirectional_backpressure_liveness()
-> Result<BidirectionalLivenessReport, String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("bind bidir listener: {e}"))?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let (accepted, connected) = tokio::time::timeout(CONNECT_TIMEOUT, async {
        tokio::join!(listener.accept(), TcpStream::connect(addr))
    })
    .await
    .map_err(|_| "bidir connect timeout".to_owned())?;
    let (master_tcp, _) = accepted.map_err(|e| format!("accept: {e}"))?;
    let worker_tcp = connected.map_err(|e| format!("connect: {e}"))?;

    let (master_mux, m_in, m_driver) = spawn_yamux_driver(
        master_tcp,
        build_yamux_config(DATA_MAX_STREAMS, DATA_MAX_CONN_WINDOW),
        Mode::Server,
        DATA_MAX_STREAMS,
    );
    let (worker_mux, w_in, w_driver) = spawn_yamux_driver(
        worker_tcp,
        build_yamux_config(DATA_MAX_STREAMS, DATA_MAX_CONN_WINDOW),
        Mode::Client,
        DATA_MAX_STREAMS,
    );

    let slow_sink_pause = Some((16 * 1024, Duration::from_millis(1)));
    let m_handler = spawn_inbound_handler(m_in, None, slow_sink_pause, HandlerStats::default());
    let w_handler = spawn_inbound_handler(w_in, None, slow_sink_pause, HandlerStats::default());

    let d1_started = Instant::now();
    let d1_res = tokio::time::timeout(STREAM_IO_TIMEOUT, async {
        let mut set = tokio::task::JoinSet::new();
        for mux in [&master_mux, &worker_mux] {
            for _ in 0..BIDIR_STREAMS_PER_SIDE {
                let m = mux.clone();
                set.spawn(async move { push_stream_bytes(&m, BIDIR_STREAM_BYTES).await });
            }
        }
        let hb_mux = master_mux.clone();
        let hb_task = tokio::spawn(async move {
            let mut rtts = Vec::new();
            for seq in 1..=20u64 {
                if let Ok(rtt) = send_heartbeat(&hb_mux, seq).await {
                    rtts.push(rtt);
                }
                tokio::time::sleep(Duration::from_millis(8)).await;
            }
            summarize_latencies(rtts)
        });

        let mut total = 0usize;
        while let Some(res) = set.join_next().await {
            total += res.map_err(|e| format!("bidir d1 join: {e}"))??;
        }
        let hb_summary = hb_task
            .await
            .map_err(|e| format!("bidir d1 hb join: {e}"))?;
        Ok::<(usize, u128), String>((total, hb_summary.p99_us))
    })
    .await;
    let d1_elapsed = d1_started.elapsed();
    let (concurrent_streams_ok, concurrent_total_bytes, concurrent_hb_p99_us) = match d1_res {
        Ok(Ok((bytes, p99))) => (true, bytes, p99),
        _ => (false, 0, 0),
    };

    let d2_started = Instant::now();
    let d2_res = tokio::time::timeout(STREAM_IO_TIMEOUT, async {
        let mut set = tokio::task::JoinSet::new();
        for _ in 0..BIDIR_DUPLEX_STREAMS {
            let m = master_mux.clone();
            set.spawn(async move {
                let mut permitted = m
                    .try_open_stream(OPEN_TIMEOUT)
                    .await
                    .map_err(|e| e.to_string())?;
                let mut req = [0u8; 9];
                req[0] = OP_DUPLEX_ECHO;
                req[1..9].copy_from_slice(&(BIDIR_DUPLEX_BYTES as u64).to_be_bytes());
                stream_write_all(&mut permitted.stream, &req)
                    .await
                    .map_err(|e| format!("write duplex hdr: {e}"))?;
                stream_flush(&mut permitted.stream)
                    .await
                    .map_err(|e| format!("flush duplex hdr: {e}"))?;
                let (sent, recv) = drive_duplex_stream(
                    &mut permitted.stream,
                    BIDIR_DUPLEX_BYTES,
                    BIDIR_DUPLEX_BYTES,
                    0x5A,
                    slow_sink_pause,
                )
                .await
                .map_err(|e| format!("duplex stream io: {e}"))?;
                Ok::<usize, String>(sent + recv)
            });
        }
        let mut total = 0usize;
        while let Some(res) = set.join_next().await {
            total += res.map_err(|e| format!("bidir d2 join: {e}"))??;
        }
        Ok::<usize, String>(total)
    })
    .await;
    let d2_elapsed = d2_started.elapsed();
    let (duplex_streams_ok, duplex_total_bytes) = match d2_res {
        Ok(Ok(bytes)) => (true, bytes),
        _ => (false, 0),
    };

    master_mux.shutdown();
    worker_mux.shutdown();
    let _ = join_or_abort(m_driver, CLOSE_GRACE).await;
    let _ = join_or_abort(w_driver, CLOSE_GRACE).await;
    let _ = join_or_abort(m_handler, CLOSE_GRACE).await;
    let _ = join_or_abort(w_handler, CLOSE_GRACE).await;

    let blind_timeout = Duration::from_millis(600);
    let blind = probe_blind_bidirectional_stall(blind_timeout).await?;

    Ok(BidirectionalLivenessReport {
        concurrent_streams_ok,
        concurrent_total_bytes,
        concurrent_elapsed: d1_elapsed,
        concurrent_hb_p99_us,
        duplex_streams_ok,
        duplex_total_bytes,
        duplex_elapsed: d2_elapsed,
        blind_write_stalled_as_expected: blind.stalled,
        blind_write_stalled_in_write_phase: blind.stalled_in_write_phase,
        blind_write_master_written: blind.master_written,
        blind_write_worker_written: blind.worker_written,
        blind_write_timeout: blind_timeout,
        blind_write_forced_aborts: blind.forced_aborts,
    })
}

const PHASE_OPENING: u8 = 0;
const PHASE_WRITING: u8 = 1;
const PHASE_READING_ACK: u8 = 2;
const PHASE_DONE: u8 = 3;

struct BlindStallResult {
    stalled: bool,
    stalled_in_write_phase: bool,
    master_written: usize,
    worker_written: usize,
    forced_aborts: usize,
}

async fn push_stream_tracked(
    mux: &MuxHandle,
    total_bytes: usize,
    phase: &AtomicU8,
    written: &AtomicUsize,
) -> Result<usize, String> {
    phase.store(PHASE_OPENING, Ordering::Release);
    let mut permitted = mux
        .try_open_stream(OPEN_TIMEOUT)
        .await
        .map_err(|e| e.to_string())?;
    phase.store(PHASE_WRITING, Ordering::Release);
    let mut req = [0u8; 9];
    req[0] = OP_PUSH_SINK;
    req[1..9].copy_from_slice(&(total_bytes as u64).to_be_bytes());
    stream_write_all(&mut permitted.stream, &req)
        .await
        .map_err(|e| format!("write push hdr: {e}"))?;
    let block = vec![0x7Eu8; 16 * 1024];
    let mut remaining = total_bytes;
    while remaining > 0 {
        let n = remaining.min(block.len());
        stream_write_all(&mut permitted.stream, &block[..n])
            .await
            .map_err(|e| format!("write push payload: {e}"))?;
        remaining -= n;
        written.fetch_add(n, Ordering::AcqRel);
    }
    stream_flush(&mut permitted.stream)
        .await
        .map_err(|e| format!("flush push payload: {e}"))?;
    phase.store(PHASE_READING_ACK, Ordering::Release);
    let mut ack = [0u8; 16];
    stream_read_exact(&mut permitted.stream, &mut ack)
        .await
        .map_err(|e| format!("read push ack: {e}"))?;
    phase.store(PHASE_DONE, Ordering::Release);
    let _ = stream_close(&mut permitted.stream).await;
    Ok(u64::from_be_bytes(ack[..8].try_into().expect("8 bytes")) as usize)
}

/// D3 极端边界探针：双端暂停消费并同时盲写 2 MiB，显式区分写停滞与读停滞并验证截止回收路径无泄漏。
async fn probe_blind_bidirectional_stall(deadline: Duration) -> Result<BlindStallResult, String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("bind blind listener: {e}"))?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let (accepted, connected) = tokio::time::timeout(CONNECT_TIMEOUT, async {
        tokio::join!(listener.accept(), TcpStream::connect(addr))
    })
    .await
    .map_err(|_| "blind connect timeout".to_owned())?;
    let (master_tcp, _) = accepted.map_err(|e| format!("accept: {e}"))?;
    let worker_tcp = connected.map_err(|e| format!("connect: {e}"))?;

    let (master_mux, m_in, m_driver) = spawn_yamux_driver(
        master_tcp,
        build_yamux_config(4, 1024 * 1024),
        Mode::Server,
        4,
    );
    let (worker_mux, w_in, w_driver) = spawn_yamux_driver(
        worker_tcp,
        build_yamux_config(4, 1024 * 1024),
        Mode::Client,
        4,
    );

    // 两侧入站流均卡在永不放行的暂停门控上，真实制造「双端不读、同时盲写」的背压死锁前置条件。
    let never_resume = Arc::new(Notify::new());
    let m_handler = spawn_inbound_handler(
        m_in,
        Some(Arc::clone(&never_resume)),
        None,
        HandlerStats::default(),
    );
    let w_handler = spawn_inbound_handler(
        w_in,
        Some(Arc::clone(&never_resume)),
        None,
        HandlerStats::default(),
    );

    let m_phase = AtomicU8::new(PHASE_OPENING);
    let w_phase = AtomicU8::new(PHASE_OPENING);
    let m_written = AtomicUsize::new(0);
    let w_written = AtomicUsize::new(0);

    let push_res = tokio::time::timeout(deadline, async {
        tokio::join!(
            push_stream_tracked(&master_mux, BIDIR_BLIND_WRITE_BYTES, &m_phase, &m_written),
            push_stream_tracked(&worker_mux, BIDIR_BLIND_WRITE_BYTES, &w_phase, &w_written),
        )
    })
    .await;
    let stalled = push_res.is_err();
    let master_written = m_written.load(Ordering::Acquire);
    let worker_written = w_written.load(Ordering::Acquire);
    let stalled_in_write_phase = stalled
        && m_phase.load(Ordering::Acquire) == PHASE_WRITING
        && w_phase.load(Ordering::Acquire) == PHASE_WRITING
        && master_written < BIDIR_BLIND_WRITE_BYTES
        && worker_written < BIDIR_BLIND_WRITE_BYTES;

    // 立即触发停机并放行门控，验证连接与全部任务在硬截止内彻底回收。
    master_mux.shutdown();
    worker_mux.shutdown();
    never_resume.notify_waiters();

    let mut forced_aborts = 0usize;
    for task in [m_driver, w_driver, m_handler, w_handler] {
        if !join_or_abort(task, CLOSE_GRACE).await {
            forced_aborts += 1;
        }
    }
    Ok(BlindStallResult {
        stalled,
        stalled_in_write_phase,
        master_written,
        worker_written,
        forced_aborts,
    })
}

/// 场景 C：模拟 Master 拒绝前 2 次建连，Worker 指数退避 + 确定性抖动重连并恢复首次心跳；
/// 全阶段配置硬截止，任一失败分支均完整关闭并 join 全部任务，杜绝孤儿任务泄漏。
pub async fn probe_reconnect_recovery() -> Result<(usize, Duration), String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("bind reconnect listener: {e}"))?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let recovered = Arc::new(AtomicBool::new(false));
    let recovered_master = Arc::clone(&recovered);
    let (cancel_master_tx, mut cancel_master_rx) = oneshot::channel::<()>();

    let mut master_task = tokio::spawn(async move {
        let run = async {
            for _ in 1..=2usize {
                let (stream, _) = tokio::time::timeout(CONNECT_TIMEOUT, listener.accept())
                    .await
                    .map_err(|_| "master reject accept timeout".to_owned())?
                    .map_err(|e| e.to_string())?;
                drop(stream);
            }
            let (tcp, _) = tokio::time::timeout(CONNECT_TIMEOUT, listener.accept())
                .await
                .map_err(|_| "master final accept timeout".to_owned())?
                .map_err(|e| e.to_string())?;
            let (handle, _in_rx, driver) = spawn_yamux_driver(
                tcp,
                build_yamux_config(CTRL_MAX_STREAMS, CTRL_MAX_CONN_WINDOW),
                Mode::Server,
                CTRL_MAX_STREAMS,
            );
            let rtt = send_heartbeat(&handle, 777)
                .await
                .map_err(|e| e.to_string());
            if rtt.is_ok() {
                recovered_master.store(true, Ordering::Release);
            }
            handle.shutdown();
            let _ = join_or_abort(driver, CLOSE_GRACE).await;
            rtt
        };

        tokio::select! {
            res = run => res,
            _ = &mut cancel_master_rx => Err("master reconnect task cancelled".to_owned()),
        }
    });

    let started = Instant::now();
    let overall_deadline = started + Duration::from_secs(6);
    let base_ms: u64 = 50;
    let cap_ms: u64 = 500;
    let mut attempts = 0usize;
    let mut probe_err: Option<String> = None;

    loop {
        if Instant::now() >= overall_deadline {
            probe_err = Some("reconnect probe exceeded overall deadline".to_owned());
            break;
        }
        attempts += 1;
        if let Ok(Ok(tcp)) = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
            let (w_handle, w_in, w_driver) = spawn_yamux_driver(
                tcp,
                build_yamux_config(CTRL_MAX_STREAMS, CTRL_MAX_CONN_WINDOW),
                Mode::Client,
                CTRL_MAX_STREAMS,
            );
            let worker_handler = spawn_inbound_handler(w_in, None, None, HandlerStats::default());
            let _ = join_or_abort(w_driver, Duration::from_secs(3)).await;
            w_handle.shutdown();
            let _ = join_or_abort(worker_handler, CLOSE_GRACE).await;

            if recovered.load(Ordering::Acquire) {
                break;
            }
        }

        if attempts >= 8 {
            probe_err = Some("reconnect probe exceeded max attempts".to_owned());
            break;
        }

        let exp = base_ms
            .saturating_mul(1u64 << (attempts.saturating_sub(1).min(4)))
            .min(cap_ms);
        let jitter = (exp * ((attempts as u64 * 7) % 15)) / 100;
        tokio::time::sleep(Duration::from_millis(exp + jitter)).await;
    }

    if let Some(err) = probe_err {
        let _ = cancel_master_tx.send(());
        if tokio::time::timeout(CLOSE_GRACE, &mut master_task)
            .await
            .is_err()
        {
            master_task.abort();
            let _ = master_task.await;
        }
        return Err(err);
    }

    let _first_rtt = match tokio::time::timeout(CLOSE_GRACE, &mut master_task).await {
        Ok(Ok(inner)) => inner?,
        Ok(Err(e)) => return Err(format!("master reconnect join: {e}")),
        Err(_) => {
            master_task.abort();
            let _ = master_task.await;
            return Err("master reconnect join timeout".to_owned());
        }
    };
    Ok((attempts, started.elapsed()))
}
