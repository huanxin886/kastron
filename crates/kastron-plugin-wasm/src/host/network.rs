use std::collections::BTreeMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;

use crate::config::OutboundHttpPolicy;
use crate::host::provider::HostIoError;

/// 异步 DNS 解析器返回 Future 类型。
pub type DnsResolveFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Vec<SocketAddr>, HostIoError>> + Send + 'a>>;

/// 经 URL 规范化、主机白名单、DNS 解析及 IP 网段策略校验后的出站 HTTP 目标。
///
/// 实际网络 Provider 必须直接连接 `resolved_addrs` 中的已校验地址并严格遵循 `follow_redirects`，
/// 以防止 DNS Rebinding 与开放重定向绕过宿主安全边界。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedHttpTarget {
    pub normalized_url: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub resolved_addrs: Vec<SocketAddr>,
    pub follow_redirects: bool,
}

/// 可注入的异步 DNS 解析器，用于宿主出站 HTTP 目标解析与 IP 策略审计。
pub trait DnsResolver: Send + Sync + 'static {
    fn resolve<'a>(&'a self, host: &'a str, port: u16) -> DnsResolveFuture<'a>;
}

/// 基于 `tokio::net::lookup_host` 的默认系统异步 DNS 解析器。
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemDnsResolver;

impl DnsResolver for SystemDnsResolver {
    fn resolve<'a>(&'a self, host: &'a str, port: u16) -> DnsResolveFuture<'a> {
        let host = host.to_string();
        Box::pin(async move {
            let iter = tokio::net::lookup_host((host.as_str(), port))
                .await
                .map_err(|err| {
                    HostIoError::UpstreamFailed(format!("dns resolution failed: {err}"))
                })?;
            Ok(iter.collect())
        })
    }
}

/// 静态映射表异步 DNS 解析器（适用于确定性安全测试与隔离环境）。
#[derive(Clone, Debug, Default)]
pub struct StaticDnsResolver {
    records: BTreeMap<String, Vec<IpAddr>>,
}

impl StaticDnsResolver {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_record(mut self, host: impl Into<String>, ips: Vec<IpAddr>) -> Self {
        self.records.insert(host.into().to_ascii_lowercase(), ips);
        self
    }

    pub fn insert(&mut self, host: impl Into<String>, ips: Vec<IpAddr>) {
        self.records.insert(host.into().to_ascii_lowercase(), ips);
    }
}

impl DnsResolver for StaticDnsResolver {
    fn resolve<'a>(&'a self, host: &'a str, port: u16) -> DnsResolveFuture<'a> {
        let addrs = self
            .records
            .get(&host.to_ascii_lowercase())
            .map(|ips| ips.iter().map(|&ip| SocketAddr::new(ip, port)).collect());
        Box::pin(async move {
            addrs.ok_or_else(|| HostIoError::UpstreamFailed("dns record not found".to_string()))
        })
    }
}

/// 规范化后的 URL 解析结果（尚未执行 DNS 解析）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NormalizedHttpUrl {
    pub(crate) normalized_url: String,
    pub(crate) scheme: String,
    pub(crate) host: String,
    pub(crate) port: u16,
}

/// 校验并规范化出站 HTTP URL（仅允许 `http`/`https`，严禁 userinfo 与畸形 authority）。
pub(crate) fn normalize_http_url(raw_url: &str) -> Result<NormalizedHttpUrl, &'static str> {
    if raw_url.is_empty() || raw_url.len() > 2048 || raw_url.chars().any(char::is_control) {
        return Err("invalid host http url");
    }
    let uri = raw_url
        .parse::<http::Uri>()
        .map_err(|_| "malformed host http url")?;
    let scheme = uri
        .scheme_str()
        .ok_or("missing url scheme")?
        .to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err("only http and https schemes are allowed");
    }
    let authority = uri.authority().ok_or("missing url authority")?;
    if authority.as_str().contains('@') {
        return Err("userinfo in host http url is forbidden");
    }
    let raw_host = authority.host();
    if raw_host.is_empty() {
        return Err("empty url host");
    }
    let host = raw_host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if host.is_empty() || host.contains(char::is_whitespace) {
        return Err("invalid url host");
    }
    let default_port = if scheme == "https" { 443u16 } else { 80u16 };
    let port = authority.port_u16().unwrap_or(default_port);

    let formatted_host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.clone()
    };
    let path_and_query = uri.path_and_query().map_or("/", |pq| pq.as_str());
    let normalized_url = if port == default_port {
        format!("{scheme}://{formatted_host}{path_and_query}")
    } else {
        format!("{scheme}://{formatted_host}:{port}{path_and_query}")
    };

    Ok(NormalizedHttpUrl {
        normalized_url,
        scheme,
        host,
        port,
    })
}

/// 判断目标 IP 是否属于默认禁止的非公网/保留地址。
///
/// 覆盖：回环、RFC1918 私有网段、链路本地（含云元数据 `169.254.169.254`）、CGNAT (`100.64.0.0/10`)、
/// IPv6 ULA (`fc00::/7`)、未指定 (`0.0.0.0/8`, `::`)、多播、保留网段及 IPv4-mapped/compatible IPv6。
pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_ipv4(v4),
        IpAddr::V6(v6) => is_forbidden_ipv6(v6),
    }
}

fn is_forbidden_ipv4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    let is_cgnat = o[0] == 100 && (o[1] & 0b1100_0000) == 64;
    let is_benchmark = o[0] == 198 && (o[1] & 0b1111_1110) == 18;
    let is_ietf_reserved = o[0] == 192 && o[1] == 0 && o[2] == 0;
    let is_doc = (o[0] == 192 && o[1] == 0 && o[2] == 2)
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113);
    o[0] == 0
        || v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_multicast()
        || v4.is_unspecified()
        || is_cgnat
        || is_benchmark
        || is_ietf_reserved
        || is_doc
        || o[0] >= 240
}

fn is_forbidden_ipv6(v6: Ipv6Addr) -> bool {
    let segs = v6.segments();
    // 禁止全部 IPv4-mapped (`::ffff:0:0/96`) 与 IPv4-compatible (`::/96`) 防止双栈策略绕过。
    if v6.to_ipv4_mapped().is_some()
        || (segs[0] == 0 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 && segs[4] == 0)
    {
        return true;
    }
    let is_ula = (segs[0] & 0xfe00) == 0xfc00;
    let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
    let is_site_local = (segs[0] & 0xffc0) == 0xfec0;
    let is_doc = segs[0] == 0x2001 && segs[1] == 0x0db8;
    // RFC 6890 转换与保留网段：NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`)、6to4 (`2002::/16`)、
    // IETF 协议分配含 Teredo/Benchmarking (`2001::/23`) 与 Discard-Only (`100::/64`)。
    let is_nat64_well_known = segs[0] == 0x0064
        && segs[1] == 0xff9b
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0
        && segs[5] == 0;
    let is_nat64_local = segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001;
    let is_6to4 = segs[0] == 0x2002;
    let is_ietf_2001_23 = segs[0] == 0x2001 && (segs[1] & 0xfe00) == 0;
    let is_discard_only = segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0;

    v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_multicast()
        || is_ula
        || is_link_local
        || is_site_local
        || is_doc
        || is_nat64_well_known
        || is_nat64_local
        || is_6to4
        || is_ietf_2001_23
        || is_discard_only
}

/// 校验全部已解析连接地址均满足出站网络策略。
pub(crate) fn validate_resolved_addrs(
    addrs: &[SocketAddr],
    policy: OutboundHttpPolicy,
) -> Result<(), &'static str> {
    if addrs.is_empty() {
        return Err("target host resolved to no addresses");
    }
    if !policy.allow_private_ips {
        for addr in addrs {
            if is_forbidden_ip(addr.ip()) {
                return Err("resolved target ip address is forbidden by outbound policy");
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn forbids_private_loopback_cgnat_link_local_ula_and_v4_mapped_ips() {
        let forbidden = [
            "0.0.0.0",
            "0.1.2.3",
            "10.0.0.1",
            "100.64.0.1",
            "100.127.255.254",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "192.168.1.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:93.184.216.34",
            "64:ff9b::127.0.0.1",
            "64:ff9b:1::1",
            "2002:7f00:0001::1",
            "2001::1",
            "2001:2::1",
            "2001:1ff::1",
            "100::1",
        ];
        for raw in forbidden {
            let ip = IpAddr::from_str(raw).expect("valid ip");
            assert!(is_forbidden_ip(ip), "expected {raw} to be forbidden");
        }

        let allowed = [
            "93.184.216.34",
            "1.1.1.1",
            "8.8.8.8",
            "2606:2800:220:1::248",
        ];
        for raw in allowed {
            let ip = IpAddr::from_str(raw).expect("valid ip");
            assert!(!is_forbidden_ip(ip), "expected {raw} to be allowed");
        }
    }
}
