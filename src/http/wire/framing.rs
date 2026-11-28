use bytes::Bytes;
use http::StatusCode;

pub(crate) enum BodyFraming {
    Fixed(u64),
    Chunked,
}

pub(crate) enum HeadInspectOutcome {
    Complete {
        head_len: usize,
        raw_target: Bytes,
        body_framing: BodyFraming,
    },
    RejectRequest {
        status: StatusCode,
        reason: &'static str,
    },
    Partial,
    Malformed,
}

pub(crate) fn classify_buffered_head(buf: &[u8]) -> HeadInspectOutcome {
    let mut headers = [httparse::EMPTY_HEADER; 128];
    let mut req = httparse::Request::new(&mut headers);
    match req.parse(buf) {
        Ok(httparse::Status::Complete(head_len)) => {
            if req.method.is_none() {
                return HeadInspectOutcome::Malformed;
            };
            let Some(raw_path) = req.path else {
                return HeadInspectOutcome::Malformed;
            };
            let version = req.version.unwrap_or(1);
            let raw_target = Bytes::copy_from_slice(raw_path.as_bytes());

            let mut has_te = false;
            let mut te_is_chunked = false;
            let mut saw_any_cl = false;
            let mut cl_invalid = false;
            let mut content_len: Option<u64> = None;

            // 先对所有方法（含 `CONNECT`）统一执行完整分帧头检查，杜绝 `CONNECT + TE + CL` 提前跳过 400 策略。
            for hdr in req.headers.iter() {
                if hdr.name.eq_ignore_ascii_case("transfer-encoding") {
                    if version == 0 {
                        return HeadInspectOutcome::Malformed;
                    }
                    has_te = true;
                    te_is_chunked = last_transfer_coding_is_chunked(hdr.value);
                } else if hdr.name.eq_ignore_ascii_case("content-length") {
                    saw_any_cl = true;
                    match parse_decimal_u64_trimmed(hdr.value) {
                        Some(parsed) => {
                            if let Some(prev) = content_len {
                                if prev != parsed {
                                    cl_invalid = true;
                                }
                            } else {
                                content_len = Some(parsed);
                            }
                        }
                        None => {
                            cl_invalid = true;
                        }
                    }
                }
            }

            if has_te && saw_any_cl {
                return HeadInspectOutcome::RejectRequest {
                    status: StatusCode::BAD_REQUEST,
                    reason: "conflicting transfer-encoding and content-length headers",
                };
            }
            if cl_invalid {
                return HeadInspectOutcome::Malformed;
            }

            let body_framing = if has_te {
                if te_is_chunked {
                    BodyFraming::Chunked
                } else {
                    return HeadInspectOutcome::Malformed;
                }
            } else if let Some(len) = content_len {
                BodyFraming::Fixed(len)
            } else {
                BodyFraming::Fixed(0)
            };

            HeadInspectOutcome::Complete {
                head_len,
                raw_target,
                body_framing,
            }
        }
        Ok(httparse::Status::Partial) => HeadInspectOutcome::Partial,
        Err(_) => HeadInspectOutcome::Malformed,
    }
}

fn last_transfer_coding_is_chunked(val: &[u8]) -> bool {
    val.split(|&b| b == b',')
        .next_back()
        .is_some_and(|s| s.trim_ascii().eq_ignore_ascii_case(b"chunked"))
}

fn parse_decimal_u64_trimmed(val: &[u8]) -> Option<u64> {
    let trimmed = val.trim_ascii();
    if trimmed.is_empty() || !trimmed.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    std::str::from_utf8(trimmed).ok()?.parse::<u64>().ok()
}

pub(crate) fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

pub(crate) fn parse_chunk_size_line(line: &[u8]) -> Option<u64> {
    let hex_part = match line.iter().position(|&b| b == b';') {
        Some(idx) => line[..idx].trim_ascii(),
        None => line.trim_ascii(),
    };
    if hex_part.is_empty() || !hex_part.iter().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(std::str::from_utf8(hex_part).ok()?, 16).ok()
}
