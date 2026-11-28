pub mod codec;
#[cfg(test)]
mod codec_tests;
pub mod frames;
pub mod headers;
pub mod matrix;

pub use codec::{
    FrameHeader, decode_frame_header, encode_control_checked, encode_data_checked,
    encode_data_checked_with_policy, read_control_frame, read_data_frame,
    read_data_frame_with_policy, write_encoded_frame,
};
pub use frames::{
    CLUSTER_MAGIC, CLUSTER_PROTOCOL_VERSION, CloseReason, ControlFrame, DataFrame,
    FRAME_HEADER_LEN, FrameType, RouteBinding, TunnelCaller, TunnelCancelReason,
};
pub use headers::{
    FORBIDDEN_HEADER_PREFIX, FORBIDDEN_RESPONSE_HEADERS, HOP_BY_HOP_HEADERS, RequestHeaderPolicy,
    ResponseHeaderPolicy, SENSITIVE_REQUEST_HEADERS, TunnelHeaderPolicies,
    extract_connection_tokens_raw, is_forbidden_response_header, is_forbidden_tunnel_header,
    is_hop_by_hop_header, is_sensitive_request_header, sanitize_http_header_map,
    sanitize_request_header_map, sanitize_request_headers, sanitize_request_headers_from_raw,
    sanitize_response_header_map, sanitize_response_headers, sanitize_response_headers_from_raw,
    sanitize_tunnel_headers, sanitize_tunnel_headers_from_raw, validate_headers_budget,
};
pub use matrix::{
    CapabilityPolicy, ProtocolCapability, SupportMatrix, check_raw_request_bytes_supported,
    check_raw_request_supported, check_raw_response_bytes_supported, check_request_supported,
    check_response_supported,
};
