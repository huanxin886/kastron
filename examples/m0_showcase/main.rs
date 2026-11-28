//! Kastron M0 双路径真实示例：
//! 1. 受保护 JSON 接口 `POST /api/v1/echo`（Bearer 鉴权 + `ValidJson` + 字段校验 + `VerifiedCaller` + `ApiOk`）；
//! 2. 公开 Webhook 接口 `POST /webhooks/events`（`RawRequest::into_limited_bytes` + `raw_target()` 恒定时间 HMAC-SHA256 验签后解析 JSON）。
//!
//! 默认运行自检演示模式（在本地随机端口启动 `KastronServer` 并通过真实 TCP 请求演练全部成功与拒绝路径）；
//! 传入 `--serve [addr]` 可作为常驻服务运行。

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::ExitCode;
use std::sync::Arc;

use hmac::{Hmac, Mac};
use http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

use kastron::{
    AccessPolicy, ApiOk, FromRef, KastronApp, KastronError, KastronResult, KastronServer,
    RawRequest, RouteGroup, RouteSpec, State, StaticTokenVerifier, ValidJson, VerifiedCaller,
};

type HmacSha256 = Hmac<Sha256>;

const WEBHOOK_MAX_BYTES: usize = 64 * 1024;
// 公开演示凭据仅允许绑定回环地址时兜底使用；非回环监听必须通过环境变量显式注入。
const DEMO_BEARER_TOKEN: &str = "demo-token-2026";
const DEMO_WEBHOOK_SECRET: &str = "whsec_demo_signing_key_9f8e7d";
const ENV_BEARER_TOKEN: &str = "KASTRON_DEMO_TOKEN";
const ENV_WEBHOOK_SECRET: &str = "KASTRON_WEBHOOK_SECRET";

#[derive(Clone)]
struct ShowcaseState {
    webhook_secret: Arc<str>,
}

impl FromRef<ShowcaseState> for Arc<str> {
    fn from_ref(input: &ShowcaseState) -> Self {
        Arc::clone(&input.webhook_secret)
    }
}

#[derive(Debug, Deserialize)]
struct EchoRequest {
    message: String,
    repeat: u8,
}

#[derive(Debug, Serialize)]
struct EchoResponse {
    echoed: String,
    count: u8,
    caller: String,
}

#[derive(Debug, Deserialize)]
struct WebhookEvent {
    event_id: String,
    kind: String,
    payload: Value,
}

#[derive(Debug, Serialize)]
struct WebhookAck {
    accepted: bool,
    event_id: String,
    kind: String,
    payload: Value,
    target: String,
    payload_bytes: usize,
}

async fn echo_handler(
    caller: VerifiedCaller,
    ValidJson(req): ValidJson<EchoRequest>,
) -> KastronResult<ApiOk<EchoResponse>> {
    let char_len = req.message.chars().count();
    if !(1..=200).contains(&char_len) {
        return Err(KastronError::unprocessable_entity(
            "message must contain between 1 and 200 characters",
        ));
    }
    if !(1..=5).contains(&req.repeat) {
        return Err(KastronError::unprocessable_entity(
            "repeat must be between 1 and 5",
        ));
    }

    let echoed = (0..req.repeat)
        .map(|_| req.message.as_str())
        .collect::<Vec<_>>()
        .join(" ");

    Ok(ApiOk::new(EchoResponse {
        echoed,
        count: req.repeat,
        caller: caller.subject().to_owned(),
    }))
}

async fn webhook_handler(
    State(secret): State<Arc<str>>,
    raw: RawRequest,
) -> KastronResult<ApiOk<WebhookAck>> {
    // 验签必须使用 Edge 层留存的原始请求目标（含未重排 query）与未解析的原始请求体字节。
    let raw_target = raw
        .raw_target()
        .cloned()
        .ok_or_else(|| KastronError::bad_request("missing raw request target"))?;

    let sig_header = raw
        .headers()
        .get("x-signature")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
        .ok_or_else(|| KastronError::unauthorized("missing x-signature header"))?;

    let provided_sig = decode_signature_hex(&sig_header)
        .ok_or_else(|| KastronError::unauthorized("malformed x-signature header"))?;

    let body = raw.into_limited_bytes(WEBHOOK_MAX_BYTES).await?;

    verify_webhook_hmac(
        secret.as_bytes(),
        raw_target.as_bytes(),
        &body,
        &provided_sig,
    )?;

    // 仅在恒定时间 HMAC-SHA256 验签通过后才允许反序列化不可信 JSON 负载。
    let event: WebhookEvent = serde_json::from_slice(&body)
        .map_err(|_| KastronError::bad_request("malformed webhook JSON payload"))?;

    Ok(ApiOk::new(WebhookAck {
        accepted: true,
        event_id: event.event_id,
        kind: event.kind,
        payload: event.payload,
        target: raw_target.as_str().to_owned(),
        payload_bytes: body.len(),
    }))
}

fn verify_webhook_hmac(
    secret: &[u8],
    raw_target: &[u8],
    body: &[u8],
    provided_sig: &[u8],
) -> KastronResult<()> {
    let mut mac = HmacSha256::new_from_slice(secret)
        .map_err(|_| KastronError::internal("invalid HMAC key configuration"))?;
    mac.update(raw_target);
    // 使用 '\n' 分隔目标与请求体：Edge 层禁止请求目标出现控制字符，可杜绝前缀拼接歧义。
    mac.update(b"\n");
    mac.update(body);
    mac.verify_slice(provided_sig)
        .map_err(|_| KastronError::unauthorized("invalid webhook signature"))
}

fn sign_webhook_hex(secret: &[u8], raw_target: &[u8], body: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts arbitrary key length");
    mac.update(raw_target);
    mac.update(b"\n");
    mac.update(body);
    let tag = mac.finalize().into_bytes();
    encode_hex(&tag)
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_signature_hex(raw: &str) -> Option<[u8; 32]> {
    let trimmed = raw.trim();
    let hex_str = trimmed.strip_prefix("sha256=").unwrap_or(trimmed);
    if hex_str.len() != 64 || !hex_str.is_ascii() {
        return None;
    }
    let bytes = hex_str.as_bytes();
    let mut out = [0u8; 32];
    for (idx, chunk) in bytes.chunks_exact(2).enumerate() {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out[idx] = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn build_showcase_app(webhook_secret: &str, bearer_token: &str) -> KastronApp {
    let verifier = StaticTokenVerifier::bearer("bearer").with_caller(
        bearer_token,
        VerifiedCaller::new("showcase-client", "bearer").with_scopes(["echo:write"]),
    );

    let api_v1 = RouteGroup::new("/api/v1").route(
        RouteSpec::post("api.v1.echo", "/echo", AccessPolicy::protected("bearer")),
        echo_handler,
    );

    let state = ShowcaseState {
        webhook_secret: Arc::from(webhook_secret),
    };

    KastronApp::builder_with_state::<ShowcaseState>()
        .auth_verifier("bearer", verifier)
        .group(api_v1)
        .route(
            RouteSpec::post(
                "webhooks.events",
                "/webhooks/events",
                AccessPolicy::public(),
            )
            .max_body_bytes(WEBHOOK_MAX_BYTES),
            webhook_handler,
        )
        .build_with_state(state)
        .expect("showcase app configuration must be valid")
}

async fn send_raw_post(
    addr: SocketAddr,
    target: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> (StatusCode, String) {
    let mut stream = TcpStream::connect(addr)
        .await
        .expect("connect to showcase server");
    let mut req = format!(
        "POST {target} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");

    stream
        .write_all(req.as_bytes())
        .await
        .expect("write HTTP headers");
    stream.write_all(body).await.expect("write HTTP body");
    stream.flush().await.expect("flush request");

    let mut raw_resp = Vec::new();
    stream
        .read_to_end(&mut raw_resp)
        .await
        .expect("read HTTP response");

    let text = String::from_utf8_lossy(&raw_resp);
    let (head, resp_body) = text
        .split_once("\r\n\r\n")
        .expect("valid HTTP/1.1 response delimiter");
    let status_code = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .expect("HTTP status code");

    (
        StatusCode::from_u16(status_code).expect("valid status code"),
        resp_body.to_owned(),
    )
}

async fn run_self_demo() {
    let app = build_showcase_app(DEMO_WEBHOOK_SECRET, DEMO_BEARER_TOKEN);
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    let addr = listener.local_addr().expect("read local addr");
    assert!(
        addr.ip().is_loopback(),
        "demo credentials must only bind loopback"
    );

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server_task = tokio::spawn(async move {
        KastronServer::new(listener, app)
            .run_with_graceful_shutdown(async move {
                let _ = shutdown_rx.await;
            })
            .await
    });

    // 1. 受保护 JSON 接口：无凭据 401 -> 合法凭据 + 非法 repeat -> 422 -> 正常回显 200
    let (s_unauth, b_unauth) =
        send_raw_post(addr, "/api/v1/echo", &[], br#"{"message":"hi","repeat":2}"#).await;
    assert_eq!(s_unauth, StatusCode::UNAUTHORIZED);

    let auth_val = format!("Bearer {DEMO_BEARER_TOKEN}");
    let (s_bad_repeat, b_bad_repeat) = send_raw_post(
        addr,
        "/api/v1/echo",
        &[("Authorization", &auth_val)],
        br#"{"message":"hi","repeat":9}"#,
    )
    .await;
    assert_eq!(s_bad_repeat, StatusCode::UNPROCESSABLE_ENTITY);

    let (s_ok, b_ok) = send_raw_post(
        addr,
        "/api/v1/echo",
        &[("Authorization", &auth_val)],
        br#"{"message":"kastron","repeat":3}"#,
    )
    .await;
    assert_eq!(s_ok, StatusCode::OK);
    let echo_json: Value = serde_json::from_str(&b_ok).expect("valid echo json");
    assert_eq!(echo_json["echoed"], "kastron kastron kastron");
    assert_eq!(echo_json["count"], 3);
    assert_eq!(echo_json["caller"], "showcase-client");

    // 2. 公开 Webhook：缺签名 401 -> 篡改字节 401 -> 正确 HMAC-SHA256 验签 200
    let target = "/webhooks/events?source=git&v=1";
    let payload = br#"{"event_id":"evt_01","kind":"push","payload":{"ref":"main"}}"#;
    let sig = sign_webhook_hex(DEMO_WEBHOOK_SECRET.as_bytes(), target.as_bytes(), payload);

    let (w_missing, _) = send_raw_post(addr, target, &[], b"not-even-json").await;
    assert_eq!(w_missing, StatusCode::UNAUTHORIZED);

    let tampered = br#"{"event_id":"evt_01","kind":"push","payload":{"ref": "main"}}"#;
    let (w_tampered, _) = send_raw_post(addr, target, &[("x-signature", &sig)], tampered).await;
    assert_eq!(w_tampered, StatusCode::UNAUTHORIZED);

    let (w_ok, w_body) = send_raw_post(addr, target, &[("x-signature", &sig)], payload).await;
    assert_eq!(w_ok, StatusCode::OK);
    let hook_json: Value = serde_json::from_str(&w_body).expect("valid webhook json");
    assert_eq!(hook_json["accepted"], true);
    assert_eq!(hook_json["target"], target);

    println!("m0_showcase self-demo passed:");
    println!("  echo unauth={s_unauth} body={b_unauth}");
    println!("  echo invalid_repeat={s_bad_repeat} body={b_bad_repeat}");
    println!("  echo ok={s_ok} body={b_ok}");
    println!("  webhook missing_sig={w_missing}, tampered={w_tampered}, ok={w_ok} body={w_body}");

    let _ = shutdown_tx.send(());
    let server_res = server_task.await.expect("server join");
    assert!(server_res.is_ok());
}

async fn resolve_serve_addr(raw: &str) -> Result<SocketAddr, String> {
    if let Ok(addr) = raw.parse::<SocketAddr>() {
        return Ok(addr);
    }
    if let Some((host, port_str)) = raw.rsplit_once(':') {
        if host.eq_ignore_ascii_case("localhost") {
            let port: u16 = port_str
                .parse()
                .map_err(|_| format!("invalid port in listen address '{raw}'"))?;
            if let Ok(mut addrs) = tokio::net::lookup_host(("localhost", port)).await {
                if let Some(loopback) = addrs.find(|a| a.ip().is_loopback()) {
                    return Ok(loopback);
                }
            }
            return Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
        }
    }
    Err(format!(
        "invalid listen address '{raw}': expected <ip>:<port> or localhost:<port>"
    ))
}

fn read_non_empty_env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

fn resolve_serve_credentials(addr: SocketAddr) -> Result<(String, String), String> {
    let env_token = read_non_empty_env(ENV_BEARER_TOKEN);
    let env_secret = read_non_empty_env(ENV_WEBHOOK_SECRET);

    if addr.ip().is_loopback() {
        let token = env_token.unwrap_or_else(|| DEMO_BEARER_TOKEN.to_owned());
        let secret = env_secret.unwrap_or_else(|| DEMO_WEBHOOK_SECRET.to_owned());
        return Ok((token, secret));
    }

    let token = env_token.ok_or_else(|| {
        format!(
            "refusing to serve non-loopback address {addr} with public demo credentials; set {ENV_BEARER_TOKEN}"
        )
    })?;
    let secret = env_secret.ok_or_else(|| {
        format!(
            "refusing to serve non-loopback address {addr} with public demo credentials; set {ENV_WEBHOOK_SECRET}"
        )
    })?;

    if token == DEMO_BEARER_TOKEN || secret == DEMO_WEBHOOK_SECRET {
        return Err(format!(
            "refusing to serve non-loopback address {addr} using built-in public demo credentials"
        ));
    }

    Ok((token, secret))
}

#[tokio::main]
async fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    if matches!(args.next().as_deref(), Some("--serve")) {
        let addr_str = args.next().unwrap_or_else(|| "127.0.0.1:3000".to_owned());
        let addr = match resolve_serve_addr(&addr_str).await {
            Ok(a) => a,
            Err(err) => {
                eprintln!("m0_showcase error: {err}");
                return ExitCode::FAILURE;
            }
        };
        let (bearer_token, webhook_secret) = match resolve_serve_credentials(addr) {
            Ok(pair) => pair,
            Err(err) => {
                eprintln!("m0_showcase error: {err}");
                return ExitCode::FAILURE;
            }
        };

        let app = build_showcase_app(&webhook_secret, &bearer_token);
        let server = match KastronServer::bind(addr, app).await {
            Ok(srv) => srv,
            Err(err) => {
                eprintln!("m0_showcase bind error on {addr}: {err}");
                return ExitCode::FAILURE;
            }
        };
        let bound = server.local_addr().expect("read bound addr");
        if !bound.ip().is_loopback()
            && (bearer_token == DEMO_BEARER_TOKEN || webhook_secret == DEMO_WEBHOOK_SECRET)
        {
            eprintln!(
                "m0_showcase error: bound non-loopback address {bound} with demo credentials"
            );
            return ExitCode::FAILURE;
        }
        println!("Kastron showcase listening on http://{bound}");
        if let Err(err) = server
            .run_with_graceful_shutdown(async {
                let _ = tokio::signal::ctrl_c().await;
            })
            .await
        {
            eprintln!("m0_showcase server error: {err}");
            return ExitCode::FAILURE;
        }
    } else {
        run_self_demo().await;
    }
    ExitCode::SUCCESS
}
