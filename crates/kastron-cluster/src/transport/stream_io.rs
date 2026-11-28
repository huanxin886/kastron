use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};

use crate::config::ClusterProtocolLimits;
use crate::error::{ClusterError, ClusterResult};
use crate::protocol::{
    ControlFrame, DataFrame, encode_control_checked, encode_data_checked, read_control_frame,
    read_data_frame, write_encoded_frame,
};

/// 带硬截止时间的控制帧写入 helper。
pub async fn write_control_frame_timeout<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &ControlFrame,
    limits: &ClusterProtocolLimits,
    timeout: Duration,
) -> ClusterResult<()> {
    let encoded = encode_control_checked(frame, limits)?;
    tokio::time::timeout(timeout, write_encoded_frame(writer, &encoded))
        .await
        .map_err(|_| ClusterError::Timeout {
            operation: "write_control_frame",
            timeout,
        })?
}

/// 带硬截止时间的控制帧读取 helper。
pub async fn read_control_frame_timeout<R: AsyncRead + Unpin>(
    reader: &mut R,
    limits: &ClusterProtocolLimits,
    timeout: Duration,
) -> ClusterResult<ControlFrame> {
    tokio::time::timeout(timeout, read_control_frame(reader, limits))
        .await
        .map_err(|_| ClusterError::Timeout {
            operation: "read_control_frame",
            timeout,
        })?
}

/// 带硬截止时间的业务隧道帧写入 helper。
pub async fn write_data_frame_timeout<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &DataFrame,
    limits: &ClusterProtocolLimits,
    timeout: Duration,
) -> ClusterResult<()> {
    let encoded = encode_data_checked(frame, limits)?;
    tokio::time::timeout(timeout, write_encoded_frame(writer, &encoded))
        .await
        .map_err(|_| ClusterError::Timeout {
            operation: "write_data_frame",
            timeout,
        })?
}

/// 带硬截止时间的业务隧道帧读取 helper。
pub async fn read_data_frame_timeout<R: AsyncRead + Unpin>(
    reader: &mut R,
    limits: &ClusterProtocolLimits,
    timeout: Duration,
) -> ClusterResult<DataFrame> {
    tokio::time::timeout(timeout, read_data_frame(reader, limits))
        .await
        .map_err(|_| ClusterError::Timeout {
            operation: "read_data_frame",
            timeout,
        })?
}
