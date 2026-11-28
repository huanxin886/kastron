//! `yamux_probe` 公共协议常量、入站子流处理器、全双工流驱动与反向会话封装。

use std::future::poll_fn;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::Poll;
use std::time::{Duration, Instant};

use futures_io::{AsyncRead as FuturesRead, AsyncWrite as FuturesWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinHandle;
use yamux::{Mode, Stream as YamuxStream};

use crate::driver::{
    MuxHandle, OpenError, build_yamux_config, join_or_abort, spawn_yamux_driver, stream_close,
    stream_flush, stream_read_exact, stream_write_all,
};

pub const CTRL_MAX_STREAMS: usize = 16;
pub const CTRL_MAX_CONN_WINDOW: usize = 4 * 1024 * 1024;
pub const DATA_MAX_STREAMS: usize = 64;
pub const DATA_MAX_CONN_WINDOW: usize = 16 * 1024 * 1024;

// 同预算对照硬约束：三组场景的总出站开流并发许可均为 32。
pub const TOTAL_OUTBOUND_BUDGET: usize = 32;
pub const SPLIT_CTRL_BUDGET: usize = 4;
pub const SPLIT_DATA_BUDGET: usize = 28;

// 真实超窗背压参数：单流 2 MiB = 8 × 256 KiB 默认初始流窗口。
pub const BACKPRESSURE_PAYLOAD_BYTES: usize = 2 * 1024 * 1024;
pub const BACKPRESSURE_HOLD_DURATION: Duration = Duration::from_millis(160);
pub const BACKPRESSURE_STALL_THRESHOLD: Duration = Duration::from_millis(10);

// 对比压测参数：慢流每条 1 MiB（4 × 256 KiB 初始窗口），确保真实经历多轮 WindowUpdate。
pub const HEARTBEAT_SAMPLES: usize = 80;
pub const HEARTBEAT_INTERVAL: Duration = Duration::from_millis(3);
pub const SLOW_STREAMS: usize = 8;
pub const SLOW_STREAM_BYTES: usize = 1024 * 1024;
pub const SLOW_READ_STEP: usize = 16 * 1024;
pub const SLOW_READ_PAUSE: Duration = Duration::from_millis(2);
pub const BULK_STREAMS: usize = 28;
pub const BULK_STREAM_BYTES: usize = 128 * 1024;

// 双向背压压测参数。
pub const BIDIR_STREAMS_PER_SIDE: usize = 6;
pub const BIDIR_STREAM_BYTES: usize = 512 * 1024;
pub const BIDIR_DUPLEX_STREAMS: usize = 4;
pub const BIDIR_DUPLEX_BYTES: usize = 512 * 1024;
pub const BIDIR_BLIND_WRITE_BYTES: usize = 2 * 1024 * 1024;

// 全阶段硬截止时间，避免任意挂起演变为永久僵死。
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
pub const OPEN_TIMEOUT: Duration = Duration::from_secs(2);
pub const HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(2);
pub const STREAM_IO_TIMEOUT: Duration = Duration::from_secs(15);
pub const CLOSE_GRACE: Duration = Duration::from_secs(2);

pub const OP_PING: u8 = 0x01;
pub const OP_BULK_DOWNLOAD: u8 = 0x02;
pub const OP_PUSH_SINK: u8 = 0x03;
pub const OP_DUPLEX_ECHO: u8 = 0x04;

/// 入站子流处理器统计（验证运行期间 `JoinSet` 及时回收而非断链才释放）。
#[derive(Clone, Default)]
pub struct HandlerStats {
    pub reaped_during_run: Arc<AtomicUsize>,
    pub total_handled: Arc<AtomicUsize>,
}

/// 启动入站子流处理器：在主循环中实时 `try_join_next` 与 `select!` 回收已完成子任务，
/// 收尾阶段施加硬截止并 `shutdown().await`，杜绝内存堆积与孤儿任务。
pub fn spawn_inbound_handler(
    mut inbound_rx: mpsc::Receiver<YamuxStream>,
    sink_pause: Option<Arc<Notify>>,
    sink_read_pause: Option<(usize, Duration)>,
    stats: HandlerStats,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut workers = tokio::task::JoinSet::new();
        loop {
            while workers.try_join_next().is_some() {
                stats.reaped_during_run.fetch_add(1, Ordering::AcqRel);
            }
            tokio::select! {
                maybe_stream = inbound_rx.recv() => {
                    let Some(stream) = maybe_stream else { break; };
                    stats.total_handled.fetch_add(1, Ordering::AcqRel);
                    let pause_gate = sink_pause.clone();
                    workers.spawn(async move {
                        let _ = tokio::time::timeout(
                            STREAM_IO_TIMEOUT,
                            handle_inbound_stream(stream, pause_gate, sink_read_pause),
                        )
                        .await;
                    });
                }
                Some(_) = workers.join_next(), if !workers.is_empty() => {
                    stats.reaped_during_run.fetch_add(1, Ordering::AcqRel);
                }
            }
        }
        if tokio::time::timeout(CLOSE_GRACE, async {
            while workers.join_next().await.is_some() {}
        })
        .await
        .is_err()
        {
            workers.shutdown().await;
        }
    })
}

async fn handle_inbound_stream(
    mut stream: YamuxStream,
    sink_pause: Option<Arc<Notify>>,
    sink_read_pause: Option<(usize, Duration)>,
) {
    let mut hdr = [0u8; 9];
    if stream_read_exact(&mut stream, &mut hdr).await.is_err() {
        return;
    }
    match hdr[0] {
        OP_PING => {
            if stream_write_all(&mut stream, &hdr[1..9]).await.is_ok() {
                let _ = stream_flush(&mut stream).await;
                let _ = stream_close(&mut stream).await;
            }
        }
        OP_BULK_DOWNLOAD => {
            let total_bytes =
                u64::from_be_bytes(hdr[1..9].try_into().expect("8-byte length")) as usize;
            let block = vec![0x5Au8; 16 * 1024];
            let mut remaining = total_bytes;
            while remaining > 0 {
                let to_send = remaining.min(block.len());
                if stream_write_all(&mut stream, &block[..to_send])
                    .await
                    .is_err()
                {
                    return;
                }
                remaining -= to_send;
            }
            let _ = stream_flush(&mut stream).await;
            let _ = stream_close(&mut stream).await;
        }
        OP_PUSH_SINK => {
            let total_bytes =
                u64::from_be_bytes(hdr[1..9].try_into().expect("8-byte length")) as usize;
            if let Some(gate) = sink_pause {
                gate.notified().await;
            }
            let step = sink_read_pause.map_or(16 * 1024, |(sz, _)| sz);
            let mut buf = vec![0u8; step];
            let mut received = 0usize;
            let mut checksum: u64 = 0;
            while received < total_bytes {
                let want = (total_bytes - received).min(buf.len());
                let Ok(n) =
                    poll_fn(|cx| Pin::new(&mut stream).poll_read(cx, &mut buf[..want])).await
                else {
                    return;
                };
                if n == 0 {
                    return;
                }
                for &b in &buf[..n] {
                    checksum = checksum.wrapping_add(u64::from(b));
                }
                received += n;
                if let Some((_, pause)) = sink_read_pause {
                    tokio::time::sleep(pause).await;
                }
            }
            let mut ack = [0u8; 16];
            ack[..8].copy_from_slice(&(received as u64).to_be_bytes());
            ack[8..16].copy_from_slice(&checksum.to_be_bytes());
            if stream_write_all(&mut stream, &ack).await.is_ok() {
                let _ = stream_flush(&mut stream).await;
                let _ = stream_close(&mut stream).await;
            }
        }
        OP_DUPLEX_ECHO => {
            let total_bytes =
                u64::from_be_bytes(hdr[1..9].try_into().expect("8-byte length")) as usize;
            let _ =
                drive_duplex_stream(&mut stream, total_bytes, total_bytes, 0xA5, sink_read_pause)
                    .await;
        }
        _ => {
            let _ = stream_close(&mut stream).await;
        }
    }
}

/// 在单条流上同一事件循环并发推进写与读，模拟真实全双工代理避免读写相互饿死。
pub async fn drive_duplex_stream(
    stream: &mut YamuxStream,
    send_total: usize,
    recv_total: usize,
    fill_byte: u8,
    recv_pause: Option<(usize, Duration)>,
) -> io::Result<(usize, usize)> {
    let chunk = vec![fill_byte; 16 * 1024];
    let step = recv_pause.map_or(16 * 1024, |(sz, _)| sz);
    let mut rbuf = vec![0u8; step];
    let mut sent = 0usize;
    let mut received = 0usize;
    let mut write_closed = false;
    let mut pause_budget = 0usize;

    while !write_closed || received < recv_total {
        let mut need_sleep = None;
        poll_fn(|cx| {
            let mut made_progress = false;

            if !write_closed {
                if sent < send_total {
                    let want = (send_total - sent).min(chunk.len());
                    match Pin::new(&mut *stream).poll_write(cx, &chunk[..want]) {
                        Poll::Ready(Ok(0)) => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::WriteZero,
                                "duplex write returned zero",
                            )));
                        }
                        Poll::Ready(Ok(n)) => {
                            sent += n;
                            made_progress = true;
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => {}
                    }
                } else {
                    match Pin::new(&mut *stream).poll_close(cx) {
                        Poll::Ready(Ok(())) => {
                            write_closed = true;
                            made_progress = true;
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => {}
                    }
                }
            }

            if received < recv_total {
                let want = (recv_total - received).min(rbuf.len());
                match Pin::new(&mut *stream).poll_read(cx, &mut rbuf[..want]) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            format!("duplex premature EOF: {received}/{recv_total}"),
                        )));
                    }
                    Poll::Ready(Ok(n)) => {
                        received += n;
                        pause_budget += n;
                        made_progress = true;
                        if let Some((pause_step, dur)) = recv_pause {
                            if pause_budget >= pause_step {
                                pause_budget = 0;
                                need_sleep = Some(dur);
                                return Poll::Ready(Ok(()));
                            }
                        }
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => {}
                }
            }

            if made_progress {
                Poll::Ready(Ok(()))
            } else {
                Poll::Pending
            }
        })
        .await?;

        if let Some(dur) = need_sleep {
            tokio::time::sleep(dur).await;
        }
    }

    Ok((sent, received))
}

/// 纯单次心跳 RTT（绝不包含外部限流重试退避时长），并强制绑定超时截止。
pub async fn send_heartbeat(mux: &MuxHandle, seq: u64) -> Result<Duration, OpenError> {
    let started = Instant::now();
    let mut permitted = mux.try_open_stream(OPEN_TIMEOUT).await?;
    let io_res = tokio::time::timeout(HEARTBEAT_TIMEOUT, async {
        let mut req = [0u8; 9];
        req[0] = OP_PING;
        req[1..9].copy_from_slice(&seq.to_be_bytes());
        stream_write_all(&mut permitted.stream, &req)
            .await
            .map_err(|e| format!("write ping: {e}"))?;
        stream_flush(&mut permitted.stream)
            .await
            .map_err(|e| format!("flush ping: {e}"))?;
        let mut ack = [0u8; 8];
        stream_read_exact(&mut permitted.stream, &mut ack)
            .await
            .map_err(|e| format!("read pong: {e}"))?;
        let echoed = u64::from_be_bytes(ack);
        if echoed != seq {
            return Err(format!("ping seq mismatch: expected {seq}, got {echoed}"));
        }
        let _ = stream_close(&mut permitted.stream).await;
        Ok::<(), String>(())
    })
    .await;

    match io_res {
        Ok(Ok(())) => Ok(started.elapsed()),
        Ok(Err(msg)) => Err(OpenError::Closed(msg)),
        Err(_) => Err(OpenError::Timeout),
    }
}

async fn run_download_stream(
    mux: &MuxHandle,
    total_bytes: usize,
    slow_step: Option<(usize, Duration)>,
) -> Result<usize, OpenError> {
    let mut permitted = mux.try_open_stream(OPEN_TIMEOUT).await?;
    let io_res = tokio::time::timeout(STREAM_IO_TIMEOUT, async {
        let mut req = [0u8; 9];
        req[0] = OP_BULK_DOWNLOAD;
        req[1..9].copy_from_slice(&(total_bytes as u64).to_be_bytes());
        stream_write_all(&mut permitted.stream, &req)
            .await
            .map_err(|e| format!("write download req: {e}"))?;
        stream_flush(&mut permitted.stream)
            .await
            .map_err(|e| format!("flush download req: {e}"))?;

        let mut received = 0usize;
        let step_size = slow_step.map_or(16 * 1024, |(sz, _)| sz);
        let mut buf = vec![0u8; step_size];
        while received < total_bytes {
            let want = (total_bytes - received).min(buf.len());
            let n = poll_fn(|cx| Pin::new(&mut permitted.stream).poll_read(cx, &mut buf[..want]))
                .await
                .map_err(|e| format!("read download chunk: {e}"))?;
            if n == 0 {
                return Err(format!(
                    "premature EOF on download stream: got {received}/{total_bytes}"
                ));
            }
            received += n;
            if let Some((_, pause)) = slow_step {
                tokio::time::sleep(pause).await;
            }
        }
        let _ = stream_close(&mut permitted.stream).await;
        Ok::<usize, String>(received)
    })
    .await;

    match io_res {
        Ok(Ok(n)) => Ok(n),
        Ok(Err(msg)) => Err(OpenError::Closed(msg)),
        Err(_) => Err(OpenError::Timeout),
    }
}

pub async fn run_download_with_backoff(
    mux: &MuxHandle,
    total_bytes: usize,
    slow_step: Option<(usize, Duration)>,
    rejected_counter: &AtomicUsize,
) -> Result<usize, String> {
    let deadline = Instant::now() + STREAM_IO_TIMEOUT;
    loop {
        match run_download_stream(mux, total_bytes, slow_step).await {
            Ok(n) => return Ok(n),
            Err(err) if err.is_rate_limited() => {
                rejected_counter.fetch_add(1, Ordering::AcqRel);
                if Instant::now() >= deadline {
                    return Err(
                        "download stream exhausted retry deadline under contention".to_owned()
                    );
                }
                tokio::time::sleep(Duration::from_millis(3)).await;
            }
            Err(err) => return Err(err.to_string()),
        }
    }
}

pub async fn push_stream_bytes(mux: &MuxHandle, total_bytes: usize) -> Result<usize, String> {
    let mut permitted = mux
        .try_open_stream(OPEN_TIMEOUT)
        .await
        .map_err(|e| e.to_string())?;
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
    }
    stream_flush(&mut permitted.stream)
        .await
        .map_err(|e| format!("flush push payload: {e}"))?;
    let mut ack = [0u8; 16];
    stream_read_exact(&mut permitted.stream, &mut ack)
        .await
        .map_err(|e| format!("read push ack: {e}"))?;
    let _ = stream_close(&mut permitted.stream).await;
    Ok(u64::from_be_bytes(ack[..8].try_into().expect("8 bytes")) as usize)
}

pub struct LatencySummary {
    pub samples: usize,
    pub min_us: u128,
    pub p50_us: u128,
    pub p95_us: u128,
    pub p99_us: u128,
    pub max_us: u128,
}

pub fn summarize_latencies(mut samples: Vec<Duration>) -> LatencySummary {
    samples.sort_unstable();
    let n = samples.len();
    let pct = |p: usize| -> u128 {
        if n == 0 {
            return 0;
        }
        let idx = ((n - 1) * p) / 100;
        samples[idx].as_micros()
    };
    LatencySummary {
        samples: n,
        min_us: samples.first().map_or(0, Duration::as_micros),
        p50_us: pct(50),
        p95_us: pct(95),
        p99_us: pct(99),
        max_us: samples.last().map_or(0, Duration::as_micros),
    }
}

pub struct ReverseSession {
    pub master_ctrl: MuxHandle,
    pub master_data: MuxHandle,
    pub worker_ctrl: MuxHandle,
    pub worker_data: MuxHandle,
    pub worker_stats: HandlerStats,
    tasks: Vec<JoinHandle<()>>,
}

impl ReverseSession {
    /// 建立带明确预算和截止时间的控制面/业务面双 TCP 反向会话。
    pub async fn establish(
        ctrl_addr: SocketAddr,
        data_addr: SocketAddr,
        ctrl_budget: usize,
        data_budget: usize,
    ) -> Result<Self, String> {
        let ctrl_listener = TcpListener::bind(ctrl_addr)
            .await
            .map_err(|e| format!("bind ctrl listener: {e}"))?;
        let data_listener = TcpListener::bind(data_addr)
            .await
            .map_err(|e| format!("bind data listener: {e}"))?;
        let bound_ctrl = ctrl_listener.local_addr().map_err(|e| e.to_string())?;
        let bound_data = data_listener.local_addr().map_err(|e| e.to_string())?;

        let (accepted, connected) = tokio::time::timeout(CONNECT_TIMEOUT, async {
            let accept_fut = async {
                let (mc, _) = ctrl_listener.accept().await?;
                let (md, _) = data_listener.accept().await?;
                Ok::<_, io::Error>((mc, md))
            };
            let connect_fut = async {
                let wc = TcpStream::connect(bound_ctrl).await?;
                let wd = TcpStream::connect(bound_data).await?;
                Ok::<_, io::Error>((wc, wd))
            };
            tokio::join!(accept_fut, connect_fut)
        })
        .await
        .map_err(|_| "timed out establishing reverse session".to_owned())?;

        let (master_ctrl_tcp, master_data_tcp) = accepted.map_err(|e| format!("accept: {e}"))?;
        let (worker_ctrl_tcp, worker_data_tcp) = connected.map_err(|e| format!("connect: {e}"))?;

        let (master_ctrl, _mc_in, t1) = spawn_yamux_driver(
            master_ctrl_tcp,
            build_yamux_config(CTRL_MAX_STREAMS, CTRL_MAX_CONN_WINDOW),
            Mode::Server,
            ctrl_budget,
        );
        let (master_data, _md_in, t2) = spawn_yamux_driver(
            master_data_tcp,
            build_yamux_config(DATA_MAX_STREAMS, DATA_MAX_CONN_WINDOW),
            Mode::Server,
            data_budget,
        );
        let (worker_ctrl, wc_in, t3) = spawn_yamux_driver(
            worker_ctrl_tcp,
            build_yamux_config(CTRL_MAX_STREAMS, CTRL_MAX_CONN_WINDOW),
            Mode::Client,
            CTRL_MAX_STREAMS,
        );
        let (worker_data, wd_in, t4) = spawn_yamux_driver(
            worker_data_tcp,
            build_yamux_config(DATA_MAX_STREAMS, DATA_MAX_CONN_WINDOW),
            Mode::Client,
            DATA_MAX_STREAMS,
        );

        let worker_stats = HandlerStats::default();
        let h_ctrl = spawn_inbound_handler(wc_in, None, None, worker_stats.clone());
        let h_data = spawn_inbound_handler(wd_in, None, None, worker_stats.clone());

        Ok(Self {
            master_ctrl,
            master_data,
            worker_ctrl,
            worker_data,
            worker_stats,
            tasks: vec![t1, t2, t3, t4, h_ctrl, h_data],
        })
    }

    /// 优雅关闭并限时回收全部任务，超时则显式 `abort` 并等待退出（零孤儿泄漏）。
    pub async fn close(self) -> usize {
        self.master_ctrl.shutdown();
        self.master_data.shutdown();
        self.worker_ctrl.shutdown();
        self.worker_data.shutdown();
        let mut forced_aborts = 0usize;
        for task in self.tasks {
            if !join_or_abort(task, CLOSE_GRACE).await {
                forced_aborts += 1;
            }
        }
        forced_aborts
    }
}
