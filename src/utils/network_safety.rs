use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use http::StatusCode;
use reqwest::header::{HeaderName, HeaderValue, CONTENT_LENGTH, CONTENT_TYPE, LOCATION};
use url::{Host, Url};

use crate::error::{AppError, AppResult};

pub const DEFAULT_TIMEOUT_MS: u64 = 15_000;
pub const DEFAULT_MAX_BYTES: usize = 2 * 1024 * 1024; // 2MB
pub const DEFAULT_MAX_REDIRECTS: usize = 5;

pub const BLOCKED_HOSTNAMES: &[&str] = &[
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "metadata",
    "metadata.google.internal",
    "metadata.goog",
    "instance-data",
];

pub const BLOCKED_HOSTNAME_SUFFIXES: &[&str] =
    &[".localhost", ".local", ".internal", ".home.arpa"];

/// Pluggable async DNS resolver abstraction so SSRF and DNS-rebinding paths can be tested offline.
#[async_trait]
pub trait DnsResolver: Send + Sync {
    async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, String>;
}

/// Default production DNS resolver backed by `tokio::net::lookup_host`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemDnsResolver;

#[async_trait]
impl DnsResolver for SystemDnsResolver {
    async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, String> {
        let addrs = tokio::net::lookup_host((host, 80))
            .await
            .map_err(|e| e.to_string())?;
        let mut ips = Vec::new();
        for addr in addrs {
            let ip = addr.ip();
            if !ips.contains(&ip) {
                ips.push(ip);
            }
        }
        Ok(ips)
    }
}

/// Validated public URL together with its DNS-resolved `IpAddr` and `SocketAddr` lists
/// for DNS-rebinding pinning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedPublicUrl {
    pub url: String,
    pub host: String,
    pub port: u16,
    pub ips: Vec<IpAddr>,
    pub socket_addrs: Vec<SocketAddr>,
}

/// Configuration options for [`safe_fetch_bytes`] and [`safe_fetch_text`].
#[derive(Clone)]
pub struct SafeFetchOptions {
    pub timeout_ms: u64,
    pub max_bytes: usize,
    pub max_redirects: usize,
    pub headers: Vec<(String, String)>,
    pub resolver: Option<Arc<dyn DnsResolver>>,
}

impl fmt::Debug for SafeFetchOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SafeFetchOptions")
            .field("timeout_ms", &self.timeout_ms)
            .field("max_bytes", &self.max_bytes)
            .field("max_redirects", &self.max_redirects)
            .field("headers", &self.headers)
            .field(
                "resolver",
                &self.resolver.as_ref().map(|_| "<DnsResolver>"),
            )
            .finish()
    }
}

impl Default for SafeFetchOptions {
    fn default() -> Self {
        Self {
            timeout_ms: DEFAULT_TIMEOUT_MS,
            max_bytes: DEFAULT_MAX_BYTES,
            max_redirects: DEFAULT_MAX_REDIRECTS,
            headers: Vec::new(),
            resolver: None,
        }
    }
}

/// Result returned by [`safe_fetch_bytes`] and [`safe_fetch_bytes_with_client`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafeFetchResponse {
    pub bytes: Vec<u8>,
    pub content_type: String,
    pub final_url: String,
    pub status: u16,
}

/// Single-hop HTTP transport abstraction enabling deterministic offline testing of redirect,
/// size-cap, and timeout SSRF defenses.
#[async_trait]
pub trait RawHttpClient: Send + Sync {
    async fn get_once(
        &self,
        url: &str,
        resolved_ips: &[IpAddr],
        headers: &[(String, String)],
        timeout_ms: u64,
        max_bytes: usize,
    ) -> AppResult<RawHttpResponse>;
}

/// Single-hop raw HTTP response returned by [`RawHttpClient::get_once`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawHttpResponse {
    pub status: u16,
    pub location: Option<String>,
    pub content_type: String,
    pub bytes: Vec<u8>,
}

/// Production [`RawHttpClient`] built on `reqwest` with automatic redirects disabled,
/// proxies disabled, DNS pinning via `ClientBuilder::resolve_to_addrs`, and streaming byte caps.
#[derive(Debug, Default, Clone, Copy)]
pub struct ReqwestRawHttpClient;

#[async_trait]
impl RawHttpClient for ReqwestRawHttpClient {
    async fn get_once(
        &self,
        url: &str,
        resolved_ips: &[IpAddr],
        headers: &[(String, String)],
        timeout_ms: u64,
        max_bytes: usize,
    ) -> AppResult<RawHttpResponse> {
        let parsed = Url::parse(url).map_err(|_| {
            AppError::BadRequest(
                "URL không hợp lệ (chỉ chấp nhận http:// hoặc https://)".to_string(),
            )
        })?;
        if parsed.scheme() != "http" && parsed.scheme() != "https" {
            return Err(AppError::BadRequest(
                "URL không hợp lệ (chỉ chấp nhận http:// hoặc https://)".to_string(),
            ));
        }

        let port = parsed.port_or_known_default().unwrap_or(80);
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .timeout(Duration::from_millis(timeout_ms));

        match parsed.host() {
            Some(Host::Ipv4(v4)) => {
                if is_private_or_reserved_ip_addr(IpAddr::V4(v4)) {
                    return Err(AppError::BadRequest(
                        "URL không được phép trỏ tới địa chỉ IP nội bộ hoặc loopback".to_string(),
                    ));
                }
            }
            Some(Host::Ipv6(v6)) => {
                if is_private_or_reserved_ip_addr(IpAddr::V6(v6)) {
                    return Err(AppError::BadRequest(
                        "URL không được phép trỏ tới địa chỉ IP nội bộ hoặc loopback".to_string(),
                    ));
                }
            }
            Some(Host::Domain(domain)) => {
                if is_blocked_hostname(domain) {
                    return Err(AppError::BadRequest(
                        "URL không được phép trỏ tới địa chỉ nội bộ (localhost/local)".to_string(),
                    ));
                }
                if resolved_ips.is_empty() {
                    return Err(AppError::BadRequest(format!(
                        "Không tìm thấy địa chỉ IP cho tên miền {domain}"
                    )));
                }
                if resolved_ips
                    .iter()
                    .any(|&ip| is_private_or_reserved_ip_addr(ip))
                {
                    return Err(AppError::BadRequest(format!(
                        "URL đích ({domain}) phân giải tới địa chỉ nội bộ/riêng tư bị chặn"
                    )));
                }
                let socket_addrs: Vec<SocketAddr> = resolved_ips
                    .iter()
                    .map(|&ip| SocketAddr::new(ip, port))
                    .collect();
                builder = builder.resolve_to_addrs(domain, &socket_addrs);
            }
            None => {
                return Err(AppError::BadRequest(
                    "URL không hợp lệ (chỉ chấp nhận http:// hoặc https://)".to_string(),
                ));
            }
        }

        let client = builder
            .build()
            .map_err(|e| AppError::Internal(format!("Không thể khởi tạo HTTP client: {e}")))?;

        let mut req_builder = client.get(url);
        for (name, value) in headers {
            let header_name = HeaderName::from_bytes(name.as_bytes()).map_err(|e| {
                AppError::BadRequest(format!("Tên HTTP header không hợp lệ ({name}): {e}"))
            })?;
            let header_value = HeaderValue::from_str(value).map_err(|e| {
                AppError::BadRequest(format!("Giá trị HTTP header không hợp lệ ({name}): {e}"))
            })?;
            req_builder = req_builder.header(header_name, header_value);
        }

        let mut res = req_builder.send().await.map_err(|e| {
            if e.is_timeout() {
                AppError::BadRequest(format!(
                    "Hết thời gian chờ kết nối HTTP (timeout sau {timeout_ms}ms): {e}"
                ))
            } else {
                AppError::BadRequest(format!("Lỗi kết nối HTTP: {e}"))
            }
        })?;

        let status = res.status().as_u16();
        let location = res
            .headers()
            .get(LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        let content_type = res
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();

        // Do not read bodies on redirect or non-2xx responses.
        if !(200..300).contains(&status) {
            return Ok(RawHttpResponse {
                status,
                location,
                content_type,
                bytes: Vec::new(),
            });
        }

        // Fast-fail if declared Content-Length already exceeds max_bytes.
        if res
            .content_length()
            .is_some_and(|declared_len| declared_len > max_bytes as u64)
        {
            return Err(max_bytes_exceeded_error(max_bytes));
        }
        let header_exceeds = res
            .headers()
            .get(CONTENT_LENGTH)
            .and_then(|h| h.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
            .is_some_and(|declared| declared > max_bytes as u64);
        if header_exceeds {
            return Err(max_bytes_exceeded_error(max_bytes));
        }

        // Stream chunks and abort immediately if total bytes exceed max_bytes.
        let mut buf = Vec::new();
        while let Some(chunk) = res.chunk().await.map_err(|e| {
            if e.is_timeout() {
                AppError::BadRequest(format!(
                    "Hết thời gian chờ đọc dữ liệu HTTP (timeout sau {timeout_ms}ms): {e}"
                ))
            } else {
                AppError::BadRequest(format!("Lỗi đọc dữ liệu HTTP: {e}"))
            }
        })? {
            if buf.len().saturating_add(chunk.len()) > max_bytes {
                return Err(max_bytes_exceeded_error(max_bytes));
            }
            buf.extend_from_slice(&chunk);
        }

        Ok(RawHttpResponse {
            status,
            location,
            content_type,
            bytes: buf,
        })
    }
}

/// Strip unsafe URL schemes; allow ONLY `http://` and `https://` URLs (FB-H1).
/// Rejects any ASCII control character (`<= 0x1F` or `0x7F`) BEFORE trimming.
/// Returns normalized URL string or `""` if invalid/disallowed.
pub fn sanitize_http_url(raw_url: &str) -> String {
    if raw_url.bytes().any(|b| b <= 0x1F || b == 0x7F) {
        return String::new();
    }
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let Ok(parsed) = Url::parse(trimmed) else {
        return String::new();
    };
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return String::new();
    }
    match parsed.host_str() {
        Some(host) if !host.is_empty() => parsed.as_str().to_string(),
        _ => String::new(),
    }
}

/// Checks whether a hostname targets a local, internal, or cloud-metadata host (FB-H4).
pub fn is_blocked_hostname(hostname: &str) -> bool {
    let trimmed = hostname.trim();
    if trimmed.is_empty() {
        return true;
    }
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    let normalized = unbracketed.trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty() {
        return true;
    }
    if BLOCKED_HOSTNAMES.contains(&normalized.as_str()) {
        return true;
    }
    BLOCKED_HOSTNAME_SUFFIXES
        .iter()
        .any(|suffix| normalized.ends_with(suffix))
}

fn ipv4_from_u16_pair(hi: u16, lo: u16) -> Ipv4Addr {
    Ipv4Addr::new(
        (hi >> 8) as u8,
        (hi & 0xff) as u8,
        (lo >> 8) as u8,
        (lo & 0xff) as u8,
    )
}

fn is_private_ipv4(v4: Ipv4Addr) -> bool {
    let [a, b, c, _] = v4.octets();
    if a == 0 {
        return true; // 0.0.0.0/8
    }
    if a == 10 {
        return true; // 10.0.0.0/8
    }
    if a == 100 && (64..=127).contains(&b) {
        return true; // 100.64.0.0/10 CGNAT
    }
    if a == 127 {
        return true; // 127.0.0.0/8 loopback
    }
    if a == 169 && b == 254 {
        return true; // 169.254.0.0/16 link-local / cloud metadata
    }
    if a == 172 && (16..=31).contains(&b) {
        return true; // 172.16.0.0/12
    }
    if a == 192 && b == 0 && c == 0 {
        return true; // 192.0.0.0/24
    }
    if a == 192 && b == 0 && c == 2 {
        return true; // 192.0.2.0/24 TEST-NET-1
    }
    if a == 192 && b == 168 {
        return true; // 192.168.0.0/16
    }
    if a == 198 && (b == 18 || b == 19) {
        return true; // 198.18.0.0/15 benchmarking
    }
    if a == 198 && b == 51 && c == 100 {
        return true; // 198.51.100.0/24 TEST-NET-2
    }
    if a == 203 && b == 0 && c == 113 {
        return true; // 203.0.113.0/24 TEST-NET-3
    }
    if a >= 224 {
        return true; // 224.0.0.0/4 multicast & 240.0.0.0/4 reserved
    }
    false
}

fn is_private_ipv6(v6: Ipv6Addr) -> bool {
    let g = v6.segments();

    let all_zero_prefix =
        g[0] == 0 && g[1] == 0 && g[2] == 0 && g[3] == 0 && g[4] == 0 && g[5] == 0;

    // :: (unspecified) and ::1 (loopback)
    if all_zero_prefix && g[6] == 0 && (g[7] == 0 || g[7] == 1) {
        return true;
    }

    // IPv4-mapped ::ffff:0:0/96
    if g[0] == 0
        && g[1] == 0
        && g[2] == 0
        && g[3] == 0
        && g[4] == 0
        && g[5] == 0xffff
    {
        return is_private_ipv4(ipv4_from_u16_pair(g[6], g[7]));
    }

    // IPv4-translated ::ffff:0:0:0/96 (RFC 2765)
    if g[0] == 0
        && g[1] == 0
        && g[2] == 0
        && g[3] == 0
        && g[4] == 0xffff
        && g[5] == 0
    {
        return is_private_ipv4(ipv4_from_u16_pair(g[6], g[7]));
    }

    // IPv4-compatible ::/96 or well-known NAT64 64:ff9b::/96
    if (all_zero_prefix && (g[6] != 0 || g[7] > 1))
        || (g[0] == 0x0064
            && g[1] == 0xff9b
            && g[2] == 0
            && g[3] == 0
            && g[4] == 0
            && g[5] == 0)
    {
        return is_private_ipv4(ipv4_from_u16_pair(g[6], g[7]));
    }

    // Local-use NAT64 64:ff9b:1::/48 (RFC 8215)
    if g[0] == 0x0064 && g[1] == 0xff9b && g[2] == 0x0001 {
        return true;
    }

    // 6to4 2002::/16 embedding a private/reserved IPv4
    if g[0] == 0x2002 && is_private_ipv4(ipv4_from_u16_pair(g[1], g[2])) {
        return true;
    }

    // fc00::/7 Unique local address (ULA)
    if (g[0] & 0xfe00) == 0xfc00 {
        return true;
    }
    // fe80::/10 Link-local
    if (g[0] & 0xffc0) == 0xfe80 {
        return true;
    }
    // fec0::/10 Site-local (deprecated)
    if (g[0] & 0xffc0) == 0xfec0 {
        return true;
    }
    // ff00::/8 Multicast
    if (g[0] & 0xff00) == 0xff00 {
        return true;
    }
    // 100::/64 Discard-Only
    if g[0] == 0x0100 && g[1] == 0 && g[2] == 0 && g[3] == 0 {
        return true;
    }
    // 2001:db8::/32 Documentation
    if g[0] == 0x2001 && g[1] == 0x0db8 {
        return true;
    }

    false
}

/// Typed `IpAddr` counterpart of [`is_private_or_reserved_ip`].
pub fn is_private_or_reserved_ip_addr(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_ipv4(v4),
        IpAddr::V6(v6) => is_private_ipv6(v6),
    }
}

/// Returns `true` if `raw_ip` is private, loopback, link-local, CGNAT, ULA, multicast,
/// reserved, or unparseable (fail-closed) (FB-H4).
pub fn is_private_or_reserved_ip(raw_ip: &str) -> bool {
    let trimmed = raw_ip.trim();
    if trimmed.is_empty() {
        return true;
    }
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);

    // Strip IPv6 zone identifier (e.g. `fe80::1%eth0`); IPv4 must not carry `%`.
    let candidate = if unbracketed.contains(':') {
        unbracketed.split('%').next().unwrap_or(unbracketed)
    } else {
        unbracketed
    };

    match candidate.parse::<IpAddr>() {
        Ok(ip) => is_private_or_reserved_ip_addr(ip),
        Err(_) => true,
    }
}

/// Synchronous URL validation for HTTP/HTTPS public destinations (blocks non-HTTP(S) schemes,
/// blocked local/internal/metadata hostnames, and private/loopback/reserved IP literals).
pub fn validate_public_http_url_sync(raw_url: &str) -> AppResult<String> {
    let safe_href = sanitize_http_url(raw_url);
    if safe_href.is_empty() {
        return Err(AppError::BadRequest(
            "URL không hợp lệ (chỉ chấp nhận http:// hoặc https://)".to_string(),
        ));
    }

    let parsed = Url::parse(&safe_href).map_err(|_| {
        AppError::BadRequest(
            "URL không hợp lệ (chỉ chấp nhận http:// hoặc https://)".to_string(),
        )
    })?;

    match parsed.host() {
        Some(Host::Ipv4(v4)) => {
            if is_private_or_reserved_ip_addr(IpAddr::V4(v4)) {
                return Err(AppError::BadRequest(
                    "URL không được phép trỏ tới địa chỉ IP nội bộ hoặc loopback".to_string(),
                ));
            }
        }
        Some(Host::Ipv6(v6)) => {
            if is_private_or_reserved_ip_addr(IpAddr::V6(v6)) {
                return Err(AppError::BadRequest(
                    "URL không được phép trỏ tới địa chỉ IP nội bộ hoặc loopback".to_string(),
                ));
            }
        }
        Some(Host::Domain(domain)) => {
            if is_blocked_hostname(domain) {
                return Err(AppError::BadRequest(
                    "URL không được phép trỏ tới địa chỉ nội bộ (localhost/local)".to_string(),
                ));
            }
            if domain
                .parse::<IpAddr>()
                .is_ok_and(is_private_or_reserved_ip_addr)
            {
                return Err(AppError::BadRequest(
                    "URL không được phép trỏ tới địa chỉ IP nội bộ hoặc loopback".to_string(),
                ));
            }
        }
        None => {
            return Err(AppError::BadRequest(
                "URL không hợp lệ (chỉ chấp nhận http:// hoặc https://)".to_string(),
            ));
        }
    }

    Ok(safe_href)
}

/// Asynchronous SSRF validation: checks URL syntax, hostname rules, AND resolves DNS to ensure
/// EVERY returned IP is public. Returns `(canonical_url, resolved_ips)` for DNS-rebinding pinning.
pub async fn assert_public_http_url(
    raw_url: &str,
    resolver: Option<&dyn DnsResolver>,
) -> AppResult<(String, Vec<IpAddr>)> {
    let href = validate_public_http_url_sync(raw_url)?;
    let parsed = Url::parse(&href).map_err(|_| {
        AppError::BadRequest(
            "URL không hợp lệ (chỉ chấp nhận http:// hoặc https://)".to_string(),
        )
    })?;

    match parsed.host() {
        Some(Host::Ipv4(v4)) => Ok((href, vec![IpAddr::V4(v4)])),
        Some(Host::Ipv6(v6)) => Ok((href, vec![IpAddr::V6(v6)])),
        Some(Host::Domain(host)) => {
            let ips = match resolver {
                Some(r) => r.resolve(host).await,
                None => SystemDnsResolver.resolve(host).await,
            }
            .map_err(|err| {
                AppError::BadRequest(format!("Không thể phân giải tên miền đích ({host}): {err}"))
            })?;

            if ips.is_empty() {
                return Err(AppError::BadRequest(format!(
                    "Không tìm thấy địa chỉ IP cho tên miền {host}"
                )));
            }

            for &ip in &ips {
                if is_private_or_reserved_ip_addr(ip) {
                    return Err(AppError::BadRequest(format!(
                        "URL đích ({host}) phân giải tới địa chỉ nội bộ/riêng tư bị chặn"
                    )));
                }
            }

            Ok((href, ips))
        }
        None => Err(AppError::BadRequest(
            "URL không hợp lệ (chỉ chấp nhận http:// hoặc https://)".to_string(),
        )),
    }
}

/// Structured counterpart of [`assert_public_http_url`] returning pinned [`SocketAddr`] targets
/// ready for `reqwest::ClientBuilder::resolve_to_addrs`.
pub async fn validate_safe_public_url(
    raw_url: &str,
    resolver: Option<&dyn DnsResolver>,
) -> AppResult<ValidatedPublicUrl> {
    let (url, ips) = assert_public_http_url(raw_url, resolver).await?;
    let parsed = Url::parse(&url).map_err(|_| {
        AppError::BadRequest(
            "URL không hợp lệ (chỉ chấp nhận http:// hoặc https://)".to_string(),
        )
    })?;
    let host = parsed.host_str().unwrap_or_default().to_string();
    let port = parsed.port_or_known_default().unwrap_or(80);
    let socket_addrs = ips.iter().map(|&ip| SocketAddr::new(ip, port)).collect();
    Ok(ValidatedPublicUrl {
        url,
        host,
        port,
        ips,
        socket_addrs,
    })
}

fn max_bytes_exceeded_error(max_bytes: usize) -> AppError {
    let mb = ((max_bytes as f64) / (1024.0 * 1024.0)).round() as u64;
    AppError::BadRequest(format!("Dung lượng phản hồi vượt quá giới hạn {mb}MB"))
}

/// Fetch a remote HTTP/HTTPS resource with SSRF validation and DNS-rebinding pinning on EVERY
/// redirect hop (max <= 5), explicit overall timeout, and strict maximum response byte limit.
pub async fn safe_fetch_bytes(
    raw_url: &str,
    options: SafeFetchOptions,
) -> AppResult<SafeFetchResponse> {
    let client = ReqwestRawHttpClient;
    safe_fetch_bytes_with_client(raw_url, options, &client).await
}

/// Offline-testable variant of [`safe_fetch_bytes`] accepting an injectable [`RawHttpClient`].
pub async fn safe_fetch_bytes_with_client(
    raw_url: &str,
    options: SafeFetchOptions,
    client: &dyn RawHttpClient,
) -> AppResult<SafeFetchResponse> {
    // Immediate synchronous validation so bad schemes / private literals fail cleanly before timer.
    validate_public_http_url_sync(raw_url)?;

    let SafeFetchOptions {
        timeout_ms,
        max_bytes,
        max_redirects,
        headers: mut current_headers,
        resolver,
    } = options;
    let max_redirects = max_redirects.min(DEFAULT_MAX_REDIRECTS);
    let resolver_ref: Option<&dyn DnsResolver> = resolver.as_deref();
    let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);

    let fetch_future = async {
        let (mut current_url, mut current_ips) =
            assert_public_http_url(raw_url, resolver_ref).await?;

        for hop in 0..=max_redirects {
            let remaining_ms = deadline
                .saturating_duration_since(tokio::time::Instant::now())
                .as_millis()
                .min(u64::MAX as u128) as u64;
            if remaining_ms == 0 {
                return Err(AppError::BadRequest(format!(
                    "Hết thời gian chờ tải dữ liệu HTTP (timeout sau {timeout_ms}ms)"
                )));
            }

            let res = client
                .get_once(
                    &current_url,
                    &current_ips,
                    &current_headers,
                    remaining_ms,
                    max_bytes,
                )
                .await?;

            if (300..400).contains(&res.status) {
                let location = res
                    .location
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        AppError::BadRequest(format!(
                            "HTTP {} redirect thiếu header Location",
                            res.status
                        ))
                    })?;

                if hop == max_redirects {
                    return Err(AppError::BadRequest(
                        "Quá nhiều chuyển hướng HTTP (redirect)".to_string(),
                    ));
                }

                if location.bytes().any(|b| b <= 0x1F || b == 0x7F) {
                    return Err(AppError::BadRequest(
                        "URL chuyển hướng (Location) không hợp lệ".to_string(),
                    ));
                }

                let base_url = Url::parse(&current_url).map_err(|_| {
                    AppError::BadRequest(
                        "URL không hợp lệ (chỉ chấp nhận http:// hoặc https://)".to_string(),
                    )
                })?;
                let next_url = base_url.join(location).map_err(|_| {
                    AppError::BadRequest("URL chuyển hướng (Location) không hợp lệ".to_string())
                })?;

                if next_url.origin() != base_url.origin() {
                    current_headers.retain(|(k, _)| {
                        !matches!(
                            k.trim().to_ascii_lowercase().as_str(),
                            "authorization" | "cookie" | "proxy-authorization"
                        )
                    });
                }

                let (validated_next, next_ips) =
                    assert_public_http_url(next_url.as_str(), resolver_ref).await?;
                current_url = validated_next;
                current_ips = next_ips;
                continue;
            }

            if !(200..300).contains(&res.status) {
                let reason = StatusCode::from_u16(res.status)
                    .ok()
                    .and_then(|code| code.canonical_reason())
                    .unwrap_or("");
                return Err(AppError::HttpUpstream {
                    status: res.status,
                    message: reason.to_string(),
                });
            }

            if res.bytes.len() > max_bytes {
                return Err(max_bytes_exceeded_error(max_bytes));
            }

            return Ok(SafeFetchResponse {
                bytes: res.bytes,
                content_type: res.content_type,
                final_url: current_url,
                status: res.status,
            });
        }

        Err(AppError::BadRequest(
            "Quá nhiều chuyển hướng HTTP (redirect)".to_string(),
        ))
    };

    match tokio::time::timeout(Duration::from_millis(timeout_ms), fetch_future).await {
        Ok(result) => result,
        Err(_) => Err(AppError::BadRequest(format!(
            "Hết thời gian chờ tải dữ liệu HTTP (timeout sau {timeout_ms}ms)"
        ))),
    }
}

/// Fetches a validated public HTTP(S) resource and decodes the body as UTF-8 text.
/// Uses lossy UTF-8 conversion so malformed remote bytes never panic.
pub async fn safe_fetch_text(raw_url: &str, options: SafeFetchOptions) -> AppResult<String> {
    let response = safe_fetch_bytes(raw_url, options).await?;
    Ok(String::from_utf8_lossy(&response.bytes).into_owned())
}

/// Offline-testable counterpart of [`safe_fetch_text`] using an injectable [`RawHttpClient`].
pub async fn safe_fetch_text_with_client(
    raw_url: &str,
    options: SafeFetchOptions,
    client: &dyn RawHttpClient,
) -> AppResult<String> {
    let response = safe_fetch_bytes_with_client(raw_url, options, client).await?;
    Ok(String::from_utf8_lossy(&response.bytes).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    struct StaticDnsResolver {
        records: HashMap<String, Result<Vec<IpAddr>, String>>,
        calls: AtomicUsize,
    }

    impl StaticDnsResolver {
        fn new(entries: Vec<(&str, Result<Vec<IpAddr>, &str>)>) -> Self {
            let records = entries
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.map_err(|e| e.to_string())))
                .collect();
            Self {
                records,
                calls: AtomicUsize::new(0),
            }
        }

        fn call_count(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl DnsResolver for StaticDnsResolver {
        async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, String> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.records
                .get(host)
                .cloned()
                .unwrap_or_else(|| Err(format!("NXDOMAIN: {host}")))
        }
    }

    struct RecordedCall {
        url: String,
        resolved_ips: Vec<IpAddr>,
        headers: Vec<(String, String)>,
    }

    struct MockHttpClient {
        responses: Mutex<Vec<AppResult<RawHttpResponse>>>,
        delay_ms: u64,
        calls: Mutex<Vec<RecordedCall>>,
    }

    impl MockHttpClient {
        fn new(responses: Vec<AppResult<RawHttpResponse>>) -> Self {
            Self {
                responses: Mutex::new(responses),
                delay_ms: 0,
                calls: Mutex::new(Vec::new()),
            }
        }

        fn with_delay(delay_ms: u64, responses: Vec<AppResult<RawHttpResponse>>) -> Self {
            Self {
                responses: Mutex::new(responses),
                delay_ms,
                calls: Mutex::new(Vec::new()),
            }
        }

        fn recorded_calls(&self) -> Vec<RecordedCall> {
            self.calls
                .lock()
                .expect("lock calls")
                .iter()
                .map(|c| RecordedCall {
                    url: c.url.clone(),
                    resolved_ips: c.resolved_ips.clone(),
                    headers: c.headers.clone(),
                })
                .collect()
        }
    }

    #[async_trait]
    impl RawHttpClient for MockHttpClient {
        async fn get_once(
            &self,
            url: &str,
            resolved_ips: &[IpAddr],
            headers: &[(String, String)],
            _timeout_ms: u64,
            _max_bytes: usize,
        ) -> AppResult<RawHttpResponse> {
            self.calls.lock().expect("lock calls").push(RecordedCall {
                url: url.to_string(),
                resolved_ips: resolved_ips.to_vec(),
                headers: headers.to_vec(),
            });
            if self.delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(self.delay_ms)).await;
            }
            let mut guard = self.responses.lock().expect("lock responses");
            if guard.is_empty() {
                return Err(AppError::Internal("No mock response queued".to_string()));
            }
            guard.remove(0)
        }
    }

    fn public_ip() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))
    }

    #[test]
    fn sanitize_http_url_blocks_xss_schemes_control_chars_and_relative_urls() {
        // XSS & dangerous schemes
        assert_eq!(sanitize_http_url("javascript:alert(1)"), "");
        assert_eq!(sanitize_http_url("  JavaScript:alert(document.cookie)  "), "");
        assert_eq!(
            sanitize_http_url("data:text/html,<script>alert(1)</script>"),
            ""
        );
        assert_eq!(sanitize_http_url("vbscript:msgbox(1)"), "");
        assert_eq!(sanitize_http_url("file:///C:/Windows/win.ini"), "");
        assert_eq!(sanitize_http_url("ftp://example.com/archive.zip"), "");
        assert_eq!(sanitize_http_url("gopher://127.0.0.1:6379/_INFO"), "");

        // Control chars MUST be rejected BEFORE trimming
        assert_eq!(sanitize_http_url("\x00https://example.com/"), "");
        assert_eq!(sanitize_http_url("\nhttps://example.com/"), "");
        assert_eq!(sanitize_http_url("\thttps://example.com/"), "");
        assert_eq!(sanitize_http_url("https://example.com/\r\nX-Inject: 1"), "");
        assert_eq!(sanitize_http_url("java\tscript:alert(1)"), "");
        assert_eq!(sanitize_http_url("https://example.com/\x7f"), "");

        // Relative, protocol-relative, empty, and hostless URLs
        assert_eq!(sanitize_http_url(""), "");
        assert_eq!(sanitize_http_url("   "), "");
        assert_eq!(sanitize_http_url("//evil.example.com/path"), "");
        assert_eq!(sanitize_http_url("/relative/path"), "");
        assert_eq!(sanitize_http_url("example.com/path"), "");
        assert_eq!(sanitize_http_url("http://"), "");

        // Valid HTTP/HTTPS URLs (including surrounding spaces & UTF-8 paths)
        assert_eq!(
            sanitize_http_url("https://www.facebook.com/quocanhld/posts/1"),
            "https://www.facebook.com/quocanhld/posts/1"
        );
        assert_eq!(
            sanitize_http_url("  http://example.com/feed.xml  "),
            "http://example.com/feed.xml"
        );
        assert!(sanitize_http_url("https://example.com/bài-viết").starts_with("https://example.com/"));
    }

    #[test]
    fn is_private_or_reserved_ip_covers_all_ipv4_ranges() {
        let blocked = [
            "0.0.0.0",
            "0.255.255.255",
            "10.0.0.0",
            "10.0.0.5",
            "10.255.255.255",
            "100.64.0.0",
            "100.100.100.100",
            "100.127.255.255",
            "127.0.0.1",
            "127.255.255.254",
            "169.254.0.1",
            "169.254.169.254",
            "172.16.0.0",
            "172.16.5.1",
            "172.31.255.255",
            "192.0.0.1",
            "192.0.2.1",
            "192.168.0.1",
            "192.168.1.1",
            "192.168.255.255",
            "198.18.0.1",
            "198.19.255.254",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "239.255.255.255",
            "240.0.0.1",
            "255.255.255.255",
        ];
        for ip in blocked {
            assert!(
                is_private_or_reserved_ip(ip),
                "expected IPv4 {ip} to be blocked"
            );
        }

        let public = [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "100.63.255.255",
            "100.128.0.0",
            "172.15.255.255",
            "172.32.0.0",
            "198.17.255.255",
            "198.20.0.1",
            "157.240.22.35",
        ];
        for ip in public {
            assert!(
                !is_private_or_reserved_ip(ip),
                "expected IPv4 {ip} to be public"
            );
        }
    }

    #[test]
    fn is_private_or_reserved_ip_covers_all_ipv6_ranges_and_fails_closed() {
        let blocked = [
            "::",
            "::1",
            "[::1]",
            "::ffff:127.0.0.1",
            "[::ffff:127.0.0.1]",
            "::ffff:7f00:1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.1",
            "::ffff:192.168.1.1",
            "::ffff:0:127.0.0.1",
            "::127.0.0.1",
            "::169.254.169.254",
            "64:ff9b::127.0.0.1",
            "64:ff9b::169.254.169.254",
            "64:ff9b:1::1",
            "2002:7f00:0001::1",
            "2002:a9fe:a9fe::1",
            "fc00::1",
            "fd12:3456:789a::1",
            "fe80::1",
            "fe80::1%eth0",
            "[fe80::1%eth0]",
            "fec0::1",
            "ff00::1",
            "ff02::1",
            "100::1",
            "2001:db8::1",
            // Unparseable inputs MUST fail closed -> true
            "",
            "   ",
            "not-an-ip",
            "999.999.999.999",
            "127.1",
            "93.184.216.34%eth0",
            "[::1",
        ];
        for ip in blocked {
            assert!(
                is_private_or_reserved_ip(ip),
                "expected IPv6/invalid {ip:?} to be blocked"
            );
        }

        let public = [
            "2606:2800:220:1:248:1893:25c8:1946",
            "2001:4860:4860::8888",
            "::ffff:93.184.216.34",
            "::93.184.216.34",
            "64:ff9b::93.184.216.34",
            "2002:5db8:d822::1",
        ];
        for ip in public {
            assert!(
                !is_private_or_reserved_ip(ip),
                "expected IPv6 {ip} to be public"
            );
        }
    }

    #[test]
    fn blocked_hostnames_and_sync_url_validation() {
        for host in [
            "localhost",
            "LOCALHOST",
            "localhost.",
            "sub.localhost",
            "sub.localhost.",
            "localhost.localdomain",
            "ip6-localhost",
            "ip6-loopback",
            "metadata",
            "metadata.google.internal",
            "metadata.google.internal.",
            "metadata.goog",
            "instance-data",
            "printer.local",
            "printer.local.",
            "service.internal",
            "router.home.arpa",
            "",
            ".",
        ] {
            assert!(is_blocked_hostname(host), "expected {host:?} to be blocked");
        }

        for host in [
            "example.com",
            "www.facebook.com",
            "mylocalhost.com",
            "local.example.com",
            "internal.example.com",
        ] {
            assert!(!is_blocked_hostname(host), "expected {host:?} to be allowed");
        }

        let blocked_urls = [
            "http://127.0.0.1:3456/api/state",
            "http://localhost/admin",
            "http://localhost./admin",
            "http://foo.local/feed.xml",
            "http://api.internal/secret",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::1]:8080/",
            "http://[::ffff:127.0.0.1]/",
            "http://[::ffff:169.254.169.254]/",
            "http://[fe80::1]/",
            "http://[fc00::1]/",
            "http://2130706433/",
            "http://0x7f000001/",
            "http://127.1/",
            "http://public.example.com@127.0.0.1/",
            "http://public.example.com@169.254.169.254/latest/meta-data/",
            "javascript:alert(1)",
            "data:text/html,hi",
            "file:///etc/passwd",
        ];
        for url in blocked_urls {
            assert!(
                validate_public_http_url_sync(url).is_err(),
                "expected URL {url} to be rejected"
            );
        }

        assert_eq!(
            validate_public_http_url_sync("https://rss.example.com/feed.xml")
                .expect("valid public domain"),
            "https://rss.example.com/feed.xml"
        );
        assert_eq!(
            validate_public_http_url_sync("http://93.184.216.34/feed.xml")
                .expect("valid public IPv4"),
            "http://93.184.216.34/feed.xml"
        );
        assert_eq!(
            validate_public_http_url_sync("https://[2606:2800:220:1:248:1893:25c8:1946]/")
                .expect("valid public IPv6"),
            "https://[2606:2800:220:1:248:1893:25c8:1946]/"
        );
    }

    #[tokio::test]
    async fn assert_public_http_url_blocks_private_dns_and_pins_public_addrs() {
        let resolver = StaticDnsResolver::new(vec![
            (
                "rebind.example.com",
                Ok(vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))]),
            ),
            (
                "mixed.example.com",
                Ok(vec![
                    public_ip(),
                    IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
                ]),
            ),
            ("empty.example.com", Ok(vec![])),
            ("public.example.com", Ok(vec![public_ip()])),
        ]);

        let rebind_err = assert_public_http_url("https://rebind.example.com/feed.xml", Some(&resolver))
            .await
            .expect_err("private DNS result must fail");
        assert!(rebind_err.to_string().contains("nội bộ"));

        let mixed_err = assert_public_http_url("https://mixed.example.com/feed.xml", Some(&resolver))
            .await
            .expect_err("mixed public+private DNS result must fail");
        assert!(mixed_err.to_string().contains("nội bộ"));

        assert!(
            assert_public_http_url("https://empty.example.com/feed.xml", Some(&resolver))
                .await
                .is_err()
        );
        assert!(
            assert_public_http_url("https://nx.example.com/feed.xml", Some(&resolver))
                .await
                .is_err()
        );

        let validated =
            validate_safe_public_url("https://public.example.com/feed.xml", Some(&resolver))
                .await
                .expect("public DNS must succeed");
        assert_eq!(validated.url, "https://public.example.com/feed.xml");
        assert_eq!(validated.host, "public.example.com");
        assert_eq!(validated.port, 443);
        assert_eq!(validated.ips, vec![public_ip()]);
        assert_eq!(validated.socket_addrs, vec![SocketAddr::new(public_ip(), 443)]);

        // Public IP literal skips DNS resolver completely.
        let calls_before = resolver.call_count();
        let literal = validate_safe_public_url("http://93.184.216.34:8080/x", Some(&resolver))
            .await
            .expect("public IP literal");
        assert_eq!(resolver.call_count(), calls_before);
        assert_eq!(literal.socket_addrs, vec![SocketAddr::new(public_ip(), 8080)]);
    }

    #[tokio::test]
    async fn safe_fetch_blocks_redirect_to_loopback_metadata_and_dns_rebind() {
        let resolver = Arc::new(StaticDnsResolver::new(vec![
            ("public.example.com", Ok(vec![public_ip()])),
            (
                "rebind.example.com",
                Ok(vec!["::ffff:127.0.0.1".parse::<IpAddr>().expect("valid ipv6")]),
            ),
        ]));

        // 1. Redirect to AWS metadata IP blocked BEFORE making 2nd request
        let client_meta = MockHttpClient::new(vec![Ok(RawHttpResponse {
            status: 302,
            location: Some("http://169.254.169.254/latest/meta-data/".to_string()),
            content_type: String::new(),
            bytes: Vec::new(),
        })]);
        let err = safe_fetch_bytes_with_client(
            "https://public.example.com/rss",
            SafeFetchOptions {
                resolver: Some(resolver.clone()),
                ..Default::default()
            },
            &client_meta,
        )
        .await
        .expect_err("redirect to metadata IP must be rejected");
        assert!(err.to_string().contains("nội bộ") || err.to_string().contains("loopback"));
        assert_eq!(client_meta.recorded_calls().len(), 1);

        // 2. Redirect to file:// scheme blocked
        let client_scheme = MockHttpClient::new(vec![Ok(RawHttpResponse {
            status: 301,
            location: Some("file:///etc/passwd".to_string()),
            content_type: String::new(),
            bytes: Vec::new(),
        })]);
        assert!(safe_fetch_bytes_with_client(
            "https://public.example.com/rss",
            SafeFetchOptions {
                resolver: Some(resolver.clone()),
                ..Default::default()
            },
            &client_scheme,
        )
        .await
        .is_err());
        assert_eq!(client_scheme.recorded_calls().len(), 1);

        // 3. Redirect to domain resolving to ::ffff:127.0.0.1 blocked
        let client_rebind = MockHttpClient::new(vec![Ok(RawHttpResponse {
            status: 302,
            location: Some("https://rebind.example.com/step2".to_string()),
            content_type: String::new(),
            bytes: Vec::new(),
        })]);
        let rebind_err = safe_fetch_bytes_with_client(
            "https://public.example.com/rss",
            SafeFetchOptions {
                resolver: Some(resolver.clone()),
                ..Default::default()
            },
            &client_rebind,
        )
        .await
        .expect_err("redirect to rebind host must be rejected");
        assert!(rebind_err.to_string().contains("nội bộ"));
        assert_eq!(client_rebind.recorded_calls().len(), 1);

        // 4. Redirect missing Location header rejected
        let client_no_loc = MockHttpClient::new(vec![Ok(RawHttpResponse {
            status: 302,
            location: None,
            content_type: String::new(),
            bytes: Vec::new(),
        })]);
        let loc_err = safe_fetch_bytes_with_client(
            "https://public.example.com/rss",
            SafeFetchOptions {
                resolver: Some(resolver),
                ..Default::default()
            },
            &client_no_loc,
        )
        .await
        .expect_err("redirect without Location must fail");
        assert!(loc_err.to_string().contains("Location"));
    }

    #[tokio::test]
    async fn safe_fetch_follows_valid_redirects_strips_cross_origin_auth_and_caps_at_5() {
        let ip1 = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
        let ip2 = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 35));
        let resolver = Arc::new(StaticDnsResolver::new(vec![
            ("origin-a.example.com", Ok(vec![ip1])),
            ("origin-b.example.com", Ok(vec![ip2])),
        ]));

        // Relative + cross-origin redirect strips Authorization/Cookie on hop 2
        let client = MockHttpClient::new(vec![
            Ok(RawHttpResponse {
                status: 302,
                location: Some("/step2".to_string()),
                content_type: String::new(),
                bytes: Vec::new(),
            }),
            Ok(RawHttpResponse {
                status: 302,
                location: Some("https://origin-b.example.com/final.xml".to_string()),
                content_type: String::new(),
                bytes: Vec::new(),
            }),
            Ok(RawHttpResponse {
                status: 200,
                location: None,
                content_type: "application/xml".to_string(),
                bytes: b"<rss>ok</rss>".to_vec(),
            }),
        ]);

        let resp = safe_fetch_bytes_with_client(
            "https://origin-a.example.com/start",
            SafeFetchOptions {
                headers: vec![
                    ("User-Agent".to_string(), "fb-notifier/1.0".to_string()),
                    ("Authorization".to_string(), "Bearer secret".to_string()),
                    ("Cookie".to_string(), "sid=123".to_string()),
                ],
                resolver: Some(resolver.clone()),
                ..Default::default()
            },
            &client,
        )
        .await
        .expect("valid 2-hop redirect succeeds");
        assert_eq!(resp.final_url, "https://origin-b.example.com/final.xml");
        assert_eq!(resp.status, 200);
        assert_eq!(resp.bytes, b"<rss>ok</rss>");

        let calls = client.recorded_calls();
        assert_eq!(calls.len(), 3);
        assert_eq!(calls[0].resolved_ips, vec![ip1]);
        assert_eq!(calls[1].url, "https://origin-a.example.com/step2");
        assert_eq!(calls[1].headers.len(), 3);
        assert_eq!(calls[2].url, "https://origin-b.example.com/final.xml");
        assert_eq!(calls[2].resolved_ips, vec![ip2]);
        assert_eq!(
            calls[2].headers,
            vec![("User-Agent".to_string(), "fb-notifier/1.0".to_string())]
        );

        // Exactly 5 redirects succeeds; 6th redirect fails (even if caller sets max_redirects: 10)
        let five_hops = MockHttpClient::new(vec![
            Ok(RawHttpResponse { status: 302, location: Some("/1".to_string()), content_type: String::new(), bytes: Vec::new() }),
            Ok(RawHttpResponse { status: 302, location: Some("/2".to_string()), content_type: String::new(), bytes: Vec::new() }),
            Ok(RawHttpResponse { status: 302, location: Some("/3".to_string()), content_type: String::new(), bytes: Vec::new() }),
            Ok(RawHttpResponse { status: 302, location: Some("/4".to_string()), content_type: String::new(), bytes: Vec::new() }),
            Ok(RawHttpResponse { status: 302, location: Some("/5".to_string()), content_type: String::new(), bytes: Vec::new() }),
            Ok(RawHttpResponse { status: 200, location: None, content_type: "text/plain".to_string(), bytes: b"done".to_vec() }),
        ]);
        let ok5 = safe_fetch_bytes_with_client(
            "https://origin-a.example.com/0",
            SafeFetchOptions {
                resolver: Some(resolver.clone()),
                ..Default::default()
            },
            &five_hops,
        )
        .await
        .expect("5 redirects allowed");
        assert_eq!(ok5.final_url, "https://origin-a.example.com/5");

        let six_hops = MockHttpClient::new(vec![
            Ok(RawHttpResponse { status: 302, location: Some("/1".to_string()), content_type: String::new(), bytes: Vec::new() }),
            Ok(RawHttpResponse { status: 302, location: Some("/2".to_string()), content_type: String::new(), bytes: Vec::new() }),
            Ok(RawHttpResponse { status: 302, location: Some("/3".to_string()), content_type: String::new(), bytes: Vec::new() }),
            Ok(RawHttpResponse { status: 302, location: Some("/4".to_string()), content_type: String::new(), bytes: Vec::new() }),
            Ok(RawHttpResponse { status: 302, location: Some("/5".to_string()), content_type: String::new(), bytes: Vec::new() }),
            Ok(RawHttpResponse { status: 302, location: Some("/6".to_string()), content_type: String::new(), bytes: Vec::new() }),
        ]);
        let too_many = safe_fetch_bytes_with_client(
            "https://origin-a.example.com/0",
            SafeFetchOptions {
                max_redirects: 10, // capped at DEFAULT_MAX_REDIRECTS (5)
                resolver: Some(resolver.clone()),
                ..Default::default()
            },
            &six_hops,
        )
        .await
        .expect_err("6th redirect must be rejected");
        assert!(too_many.to_string().contains("Quá nhiều chuyển hướng"));

        // max_redirects = 0 rejects even a single redirect
        let one_hop = MockHttpClient::new(vec![Ok(RawHttpResponse {
            status: 302,
            location: Some("/1".to_string()),
            content_type: String::new(),
            bytes: Vec::new(),
        })]);
        let zero_err = safe_fetch_bytes_with_client(
            "https://origin-a.example.com/0",
            SafeFetchOptions {
                max_redirects: 0,
                resolver: Some(resolver),
                ..Default::default()
            },
            &one_hop,
        )
        .await
        .expect_err("redirect must be rejected when max_redirects == 0");
        assert!(zero_err.to_string().contains("Quá nhiều chuyển hướng"));
    }

    #[tokio::test]
    async fn reqwest_client_fails_closed_before_network_on_private_or_unpinned_targets() {
        let client = ReqwestRawHttpClient;

        assert!(client
            .get_once("http://127.0.0.1:3456/api/state", &[], &[], 1000, 1024)
            .await
            .is_err());
        assert!(client
            .get_once("http://[::1]:8080/", &[], &[], 1000, 1024)
            .await
            .is_err());
        assert!(client
            .get_once("http://localhost/admin", &[], &[], 1000, 1024)
            .await
            .is_err());
        assert!(client
            .get_once("file:///etc/passwd", &[], &[], 1000, 1024)
            .await
            .is_err());
        assert!(client
            .get_once("https://public.example.com/feed.xml", &[], &[], 1000, 1024)
            .await
            .is_err());
        assert!(client
            .get_once(
                "https://public.example.com/feed.xml",
                &[IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))],
                &[],
                1000,
                1024,
            )
            .await
            .is_err());
    }

    #[tokio::test]
    async fn safe_fetch_enforces_max_bytes_timeout_http_status_and_text_decoding() {
        let resolver = Arc::new(StaticDnsResolver::new(vec![(
            "public.example.com",
            Ok(vec![public_ip()]),
        )]));

        // Over max_bytes fails
        let huge_client = MockHttpClient::new(vec![Ok(RawHttpResponse {
            status: 200,
            location: None,
            content_type: "application/xml".to_string(),
            bytes: vec![b'x'; 1025],
        })]);
        let size_err = safe_fetch_bytes_with_client(
            "https://public.example.com/huge.xml",
            SafeFetchOptions {
                max_bytes: 1024,
                resolver: Some(resolver.clone()),
                ..Default::default()
            },
            &huge_client,
        )
        .await
        .expect_err("response > max_bytes must fail");
        assert!(size_err.to_string().contains("vượt quá giới hạn"));

        // Exact max_bytes succeeds
        let exact_client = MockHttpClient::new(vec![Ok(RawHttpResponse {
            status: 200,
            location: None,
            content_type: "text/plain".to_string(),
            bytes: vec![b'a'; 1024],
        })]);
        let ok = safe_fetch_bytes_with_client(
            "https://public.example.com/exact.txt",
            SafeFetchOptions {
                max_bytes: 1024,
                resolver: Some(resolver.clone()),
                ..Default::default()
            },
            &exact_client,
        )
        .await
        .expect("response == max_bytes must succeed");
        assert_eq!(ok.bytes.len(), 1024);

        // Timeout enforced across fetch
        let slow_client = MockHttpClient::with_delay(
            500,
            vec![Ok(RawHttpResponse {
                status: 200,
                location: None,
                content_type: "text/plain".to_string(),
                bytes: b"slow".to_vec(),
            })],
        );
        let timeout_err = safe_fetch_bytes_with_client(
            "https://public.example.com/slow",
            SafeFetchOptions {
                timeout_ms: 40,
                resolver: Some(resolver.clone()),
                ..Default::default()
            },
            &slow_client,
        )
        .await
        .expect_err("slow fetch must time out");
        assert!(timeout_err.to_string().contains("timeout"));

        // Non-2xx returns AppError::HttpUpstream
        let err_client = MockHttpClient::new(vec![Ok(RawHttpResponse {
            status: 404,
            location: None,
            content_type: "text/plain".to_string(),
            bytes: Vec::new(),
        })]);
        let http_err = safe_fetch_bytes_with_client(
            "https://public.example.com/missing",
            SafeFetchOptions {
                resolver: Some(resolver.clone()),
                ..Default::default()
            },
            &err_client,
        )
        .await
        .expect_err("404 must return HttpUpstream");
        assert!(matches!(http_err, AppError::HttpUpstream { status: 404, .. }));

        // safe_fetch_text_with_client handles Vietnamese UTF-8 and malformed bytes safely
        let utf8_client = MockHttpClient::new(vec![Ok(RawHttpResponse {
            status: 200,
            location: None,
            content_type: "text/plain; charset=utf-8".to_string(),
            bytes: "Xin chào Việt Nam 🔥".as_bytes().to_vec(),
        })]);
        let text = safe_fetch_text_with_client(
            "https://public.example.com/vn.txt",
            SafeFetchOptions {
                resolver: Some(resolver.clone()),
                ..Default::default()
            },
            &utf8_client,
        )
        .await
        .expect("valid UTF-8 text fetch");
        assert_eq!(text, "Xin chào Việt Nam 🔥");

        let bad_utf8_client = MockHttpClient::new(vec![Ok(RawHttpResponse {
            status: 200,
            location: None,
            content_type: "text/plain".to_string(),
            bytes: vec![b'O', b'K', 0xff, 0xfe],
        })]);
        let lossy = safe_fetch_text_with_client(
            "https://public.example.com/lossy.txt",
            SafeFetchOptions {
                resolver: Some(resolver),
                ..Default::default()
            },
            &bad_utf8_client,
        )
        .await
        .expect("lossy UTF-8 text fetch");
        assert!(lossy.starts_with("OK"));
    }
}
