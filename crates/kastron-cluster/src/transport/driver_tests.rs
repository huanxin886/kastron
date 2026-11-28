use std::io;
use std::time::Duration;

use bytes::Bytes;
use tokio::io::AsyncWriteExt;
use yamux::Mode;

use crate::config::{ClusterProtocolLimits, YAMUX_MIN_STREAM_WINDOW, YamuxChannelConfig};
use crate::error::ClusterError;
use crate::identity::ChannelKind;
use crate::protocol::{
    ControlFrame, DataFrame, encode_control_checked, encode_data_checked, read_control_frame,
    read_data_frame, write_encoded_frame,
};
use crate::transport::YamuxDriver;

#[tokio::test]
async fn exchanges_control_and_data_frames_over_non_blocking_yamux_drivers() {
    let limits = ClusterProtocolLimits::default();
    let ctrl_cfg = YamuxChannelConfig::control_default();
    let data_cfg = YamuxChannelConfig::data_default();

    let (c1, c2) = tokio::io::duplex(256 * 1024);
    let master_ctrl =
        YamuxDriver::spawn(c1, Mode::Server, ChannelKind::Control, &ctrl_cfg).unwrap();
    let mut worker_ctrl =
        YamuxDriver::spawn(c2, Mode::Client, ChannelKind::Control, &ctrl_cfg).unwrap();

    let mut out_ctrl = master_ctrl
        .open_stream(Duration::from_secs(2))
        .await
        .unwrap();
    let hb = ControlFrame::Heartbeat {
        session_id: "sess-ctrl-1".into(),
        nonce: 99,
        observed_inflight: 3,
        cpu_milli: Some(120),
    };
    write_encoded_frame(
        &mut out_ctrl,
        &encode_control_checked(&hb, &limits).unwrap(),
    )
    .await
    .unwrap();

    let mut in_ctrl = tokio::time::timeout(Duration::from_secs(2), worker_ctrl.accept_stream())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read_control_frame(&mut in_ctrl, &limits).await.unwrap(), hb);

    let ack = ControlFrame::HeartbeatAck {
        session_id: "sess-ctrl-1".into(),
        nonce: 99,
    };
    write_encoded_frame(
        &mut in_ctrl,
        &encode_control_checked(&ack, &limits).unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(
        read_control_frame(&mut out_ctrl, &limits).await.unwrap(),
        ack
    );
    drop(out_ctrl);
    drop(in_ctrl);

    assert_eq!(master_ctrl.stats().outbound_opened, 1);
    assert_eq!(master_ctrl.stats().active_outbound, 0);
    assert!(master_ctrl.close().await);
    assert!(worker_ctrl.close().await);

    let (d1, d2) = tokio::io::duplex(512 * 1024);
    let master_data = YamuxDriver::spawn(d1, Mode::Server, ChannelKind::Data, &data_cfg).unwrap();
    let mut worker_data =
        YamuxDriver::spawn(d2, Mode::Client, ChannelKind::Data, &data_cfg).unwrap();

    let mut out_data = master_data
        .open_stream(Duration::from_secs(2))
        .await
        .unwrap();
    let req = DataFrame::TunnelRequest {
        request_id: 7,
        method: "GET".into(),
        path: "/health".into(),
        query: None,
        headers: vec![("accept".into(), "application/json".into())],
        body: Bytes::from_static(b"hello"),
        caller: None,
        deadline_ms: 2000,
        idempotent: true,
    };
    write_encoded_frame(&mut out_data, &encode_data_checked(&req, &limits).unwrap())
        .await
        .unwrap();
    let mut in_data = tokio::time::timeout(Duration::from_secs(2), worker_data.accept_stream())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read_data_frame(&mut in_data, &limits).await.unwrap(), req);

    let resp = DataFrame::TunnelResponse {
        request_id: 7,
        status: 200,
        headers: vec![("content-type".into(), "application/json".into())],
        body: Bytes::from_static(br#"{"ok":true}"#),
    };
    write_encoded_frame(&mut in_data, &encode_data_checked(&resp, &limits).unwrap())
        .await
        .unwrap();
    let _ = in_data.shutdown().await;
    assert_eq!(read_data_frame(&mut out_data, &limits).await.unwrap(), resp);

    assert!(master_data.close().await);
    assert!(worker_data.close().await);
}

#[tokio::test]
async fn enforces_total_stream_cap_without_killing_connection_and_blocks_aborted_io() {
    let small_cfg = YamuxChannelConfig {
        max_num_streams: 2,
        max_connection_receive_window: 2 * YAMUX_MIN_STREAM_WINDOW,
        split_send_size: 16 * 1024,
        open_queue_capacity: 8,
        inbound_queue_capacity: 4,
        open_timeout: Duration::from_secs(1),
        close_grace: Duration::from_secs(2),
    };
    let (a, b) = tokio::io::duplex(256 * 1024);
    let client = YamuxDriver::spawn(a, Mode::Client, ChannelKind::Data, &small_cfg).unwrap();
    let mut server = YamuxDriver::spawn(b, Mode::Server, ChannelKind::Data, &small_cfg).unwrap();

    // 客户端先开 2 条流占满服务端入站总流数（max_num_streams = 2）
    let mut s1 = client.open_stream(Duration::from_secs(1)).await.unwrap();
    let mut s2 = client.open_stream(Duration::from_secs(1)).await.unwrap();
    s1.write_all(b"1").await.unwrap();
    s2.write_all(b"2").await.unwrap();
    s1.flush().await.unwrap();
    s2.flush().await.unwrap();

    let in1 = tokio::time::timeout(Duration::from_secs(1), server.accept_stream())
        .await
        .unwrap()
        .unwrap();
    let in2 = tokio::time::timeout(Duration::from_secs(1), server.accept_stream())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(server.stats().active_inbound, 2);

    // 服务端在已有 2 条入站流时再开出站流必须返回 Overloaded 且绝不撕毁整条连接！
    assert!(matches!(
        server.open_stream(Duration::from_millis(500)).await,
        Err(ClusterError::Overloaded { .. })
    ));
    assert!(!server.handle().is_closed());

    // 释放一条入站流后服务端立即恢复开流能力
    drop(in1);
    drop(s1);
    let mut rev = server.open_stream(Duration::from_secs(1)).await.unwrap();
    rev.write_all(b"ok").await.unwrap();
    rev.flush().await.unwrap();

    // 触发同步强中止：在途流写路径立刻返回 ConnectionAborted 且新 open_stream 立刻返回 ConnectionClosed
    server.abort_immediately();
    assert!(server.handle().is_aborted());
    let err = rev.write_all(b"blocked").await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
    assert!(matches!(
        server.open_stream(Duration::from_millis(200)).await,
        Err(ClusterError::ConnectionClosed)
    ));

    drop(in2);
    drop(s2);
    drop(rev);
    assert!(client.close().await);
    assert!(server.close().await);
}

#[tokio::test]
async fn drops_overflow_inbound_streams_without_stalling_driver() {
    let small_cfg = YamuxChannelConfig {
        max_num_streams: 4,
        max_connection_receive_window: 4 * YAMUX_MIN_STREAM_WINDOW,
        split_send_size: 16 * 1024,
        open_queue_capacity: 8,
        inbound_queue_capacity: 1,
        open_timeout: Duration::from_secs(1),
        close_grace: Duration::from_secs(2),
    };
    let (a, b) = tokio::io::duplex(256 * 1024);
    let client = YamuxDriver::spawn(a, Mode::Client, ChannelKind::Data, &small_cfg).unwrap();
    let server = YamuxDriver::spawn(b, Mode::Server, ChannelKind::Data, &small_cfg).unwrap();

    let mut opened = Vec::new();
    for _ in 0..4 {
        let mut s = client.open_stream(Duration::from_secs(1)).await.unwrap();
        s.write_all(b"x").await.unwrap();
        s.flush().await.unwrap();
        opened.push(s);
    }
    assert!(matches!(
        client.open_stream(Duration::from_millis(200)).await,
        Err(ClusterError::Overloaded { .. })
    ));

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while server.stats().inbound_dropped < 3 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(server.stats().inbound_accepted, 1);
    assert!(server.stats().inbound_dropped >= 3);
    assert_eq!(server.stats().active_inbound, 1);

    // 入站队满仍可反向非阻塞开流
    assert!(server.open_stream(Duration::from_secs(1)).await.is_ok());

    drop(opened);
    assert!(client.close().await);
    assert!(server.close().await);
}

#[tokio::test]
async fn wakes_idle_driver_immediately_after_single_outbound_open() {
    let cfg = YamuxChannelConfig::control_default();
    let (a, b) = tokio::io::duplex(256 * 1024);
    let client = YamuxDriver::spawn(a, Mode::Client, ChannelKind::Control, &cfg).unwrap();
    let mut server = YamuxDriver::spawn(b, Mode::Server, ChannelKind::Control, &cfg).unwrap();

    // 先等待驱动彻底进入空闲 Poll::Pending，复现空闲连接单次开流是否漏唤醒
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut out = client.open_stream(Duration::from_secs(1)).await.unwrap();
    out.write_all(b"ping").await.unwrap();
    out.flush().await.unwrap();

    let mut inbound = tokio::time::timeout(Duration::from_secs(1), server.accept_stream())
        .await
        .expect("idle driver must pump newly opened outbound stream without stalling")
        .expect("server must receive inbound stream");
    let mut buf = [0u8; 4];
    tokio::io::AsyncReadExt::read_exact(&mut inbound, &mut buf)
        .await
        .unwrap();
    assert_eq!(&buf, b"ping");

    drop(out);
    drop(inbound);
    assert!(client.close().await);
    assert!(server.close().await);
}

#[tokio::test]
async fn concurrent_outbound_burst_with_active_inbound_returns_overloaded_without_killing_conn() {
    // 复现 High #A：max_num_streams = 4 且已有 2 条活跃入站流时，单轮并发发起 4 次 open_stream，
    // OutboundSlotGuard 必须在 driver 同步点精准计数，放行 2 条、拒绝 2 条 Overloaded 且绝不撕毁整条连接。
    let cfg = YamuxChannelConfig {
        max_num_streams: 4,
        max_connection_receive_window: 4 * YAMUX_MIN_STREAM_WINDOW,
        split_send_size: 16 * 1024,
        open_queue_capacity: 16,
        inbound_queue_capacity: 8,
        open_timeout: Duration::from_secs(1),
        close_grace: Duration::from_secs(2),
    };
    let (a, b) = tokio::io::duplex(512 * 1024);
    let mut client = YamuxDriver::spawn(a, Mode::Client, ChannelKind::Data, &cfg).unwrap();
    let mut server = YamuxDriver::spawn(b, Mode::Server, ChannelKind::Data, &cfg).unwrap();

    // 先由客户端建立 2 条活跃流占满服务端 2 个入站槽位
    let mut c1 = client.open_stream(Duration::from_secs(1)).await.unwrap();
    let mut c2 = client.open_stream(Duration::from_secs(1)).await.unwrap();
    c1.write_all(b"a").await.unwrap();
    c2.write_all(b"b").await.unwrap();
    c1.flush().await.unwrap();
    c2.flush().await.unwrap();

    let s_in1 = tokio::time::timeout(Duration::from_secs(1), server.accept_stream())
        .await
        .unwrap()
        .unwrap();
    let s_in2 = tokio::time::timeout(Duration::from_secs(1), server.accept_stream())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(server.stats().active_inbound, 2);

    // 同轮并发向 server 发起 4 次 open_stream（仅剩 2 个槽位）
    let h = server.handle();
    let (r1, r2, r3, r4) = tokio::join!(
        h.open_stream(Duration::from_secs(1)),
        h.open_stream(Duration::from_secs(1)),
        h.open_stream(Duration::from_secs(1)),
        h.open_stream(Duration::from_secs(1)),
    );

    let mut ok_streams = Vec::new();
    let mut overloaded = 0usize;
    for res in [r1, r2, r3, r4] {
        match res {
            Ok(stream) => ok_streams.push(stream),
            Err(ClusterError::Overloaded { .. }) => overloaded += 1,
            Err(other) => panic!("unexpected error instead of Overloaded: {other:?}"),
        }
    }
    assert_eq!(ok_streams.len(), 2, "exactly 2 outbound slots should open");
    assert_eq!(overloaded, 2, "excess 2 opens must return Overloaded");
    assert!(!server.handle().is_closed(), "connection must stay alive");
    assert!(
        !client.handle().is_closed(),
        "peer connection must stay alive"
    );

    // 确认刚成功打开的 2 条出站流与整条连接仍然完全可读写
    for s in &mut ok_streams {
        s.write_all(b"ok").await.unwrap();
        s.flush().await.unwrap();
    }
    for _ in 0..2 {
        let mut peer_in = tokio::time::timeout(Duration::from_secs(1), client.accept_stream())
            .await
            .unwrap()
            .unwrap();
        let mut buf = [0u8; 2];
        tokio::io::AsyncReadExt::read_exact(&mut peer_in, &mut buf)
            .await
            .unwrap();
        assert_eq!(&buf, b"ok");
    }

    drop(ok_streams);
    drop(s_in1);
    drop(s_in2);
    drop(c1);
    drop(c2);
    assert!(client.close().await);
    assert!(server.close().await);
}
