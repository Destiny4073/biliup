//! 防 SSRF / 防 DNS 重绑定的公网 HTTP(S) 校验、解析与请求辅助。
//!
//! 供 `live_image`、`room_metadata`、`services/streamers`、`vod/manager`、`api/clip_publish`
//! 共用，确保所有公网抓取入口遵循同一套公网 IP 判定、DNS 固定解析与逐跳重定向校验规则。
//! 进程配置了 HTTP(S) 代理环境变量时，`send_public_get` 走代理由代理解析目标域名，
//! 本地只保留 URL 字面量校验与逐跳重定向校验。

use axum::http::{HeaderValue, header};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

pub(crate) const BROWSER_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36";

fn first_proxy_env(keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|key| {
        std::env::var(key)
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
    })
}

fn normalize_http_proxy(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    let candidate = if raw.contains("://") {
        raw.to_string()
    } else {
        format!("http://{raw}")
    };
    let parsed = url::Url::parse(&candidate).ok()?;
    (matches!(parsed.scheme(), "http" | "https") && parsed.has_host()).then_some(candidate)
}

fn no_proxy_matches(host: &str, port: u16, raw: &str) -> bool {
    for entry in raw.split(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        if entry == "*" {
            return true;
        }
        let entry = entry
            .strip_prefix("*.")
            .or_else(|| entry.strip_prefix('.'))
            .unwrap_or(entry)
            .trim_end_matches('/');
        let (entry_host, entry_port) = if let Some(rest) = entry.strip_prefix('[') {
            match rest.split_once(']') {
                Some((host, tail)) => (
                    host,
                    tail.strip_prefix(':').and_then(|p| p.parse::<u16>().ok()),
                ),
                None => (entry, None),
            }
        } else if let Some((host, p)) = entry.rsplit_once(':')
            && !host.contains(':')
            && let Ok(parsed) = p.parse::<u16>()
        {
            (host, Some(parsed))
        } else {
            (entry, None)
        };
        if entry_port.is_some_and(|entry_port| entry_port != port) {
            continue;
        }
        let entry_host = entry_host
            .trim_matches(['[', ']'])
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if entry_host.is_empty() {
            continue;
        }
        if host == entry_host || host.ends_with(&format!(".{entry_host}")) {
            return true;
        }
    }
    false
}

/// 按常见环境变量约定（HTTPS_PROXY / HTTP_PROXY / ALL_PROXY 及 NO_PROXY）选择 URL 对应的代理。
/// 仅接受 HTTP(S) 代理；其它 scheme 或未配置时返回 None，继续走原有的直连公网校验路径。
pub(crate) fn env_proxy_for_url(raw: &str) -> Option<String> {
    let url = url::Url::parse(raw).ok()?;
    let host = url
        .host_str()?
        .trim_matches(['[', ']'])
        .to_ascii_lowercase();
    let port = url.port_or_known_default()?;
    if let Some(no_proxy) = first_proxy_env(&["NO_PROXY", "no_proxy"])
        && no_proxy_matches(&host, port, &no_proxy)
    {
        return None;
    }
    let keys: &[&str] = match url.scheme() {
        "https" => &["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"],
        "http" => &["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"],
        _ => return None,
    };
    keys.iter()
        .filter_map(|key| first_proxy_env(&[key]))
        .find_map(|raw| normalize_http_proxy(&raw))
}

/// 判定 IP 是否属于可直连的公网单播地址（拒绝环回、私网、链路本地 169.254.0.0/16、CGNAT、未指定、多播及保留网段）。
pub(crate) fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let [a, b, c, _] = v.octets();
            !(v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || v.is_unspecified()
                || v.is_broadcast()
                || v.is_documentation()
                || v.is_multicast()
                || a == 0
                || a >= 240
                || (a == 100 && (64..128).contains(&b))
                || (a == 192 && b == 0 && c == 0)
                || (a == 198 && (18..20).contains(&b)))
        }
        IpAddr::V6(v) => {
            if let Some(v4) = v.to_ipv4_mapped() {
                return is_public_ip(IpAddr::V4(v4));
            }
            let s = v.segments();
            (s[0] & 0xe000) == 0x2000
                && s[0] != 0x2002
                && !(s[0] == 0x2001 && (s[1] == 0 || s[1] == 0x0db8))
        }
    }
}

pub(crate) fn is_disallowed_hostname(host: &str) -> bool {
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    lower.is_empty()
        || lower == "localhost"
        || lower.ends_with(".localhost")
        || lower == "local"
        || lower.ends_with(".local")
        || lower == "invalid"
        || lower.ends_with(".invalid")
        || lower == "internal"
        || lower.ends_with(".internal")
}

/// 校验 HTTP(S) URL 语法及字面量主机地址（拒绝非 http/https、内嵌凭据、本机域名与私网/保留 IP 字面量）。
pub(crate) fn validate_public_http_url(raw: &str) -> Result<url::Url, String> {
    let url = url::Url::parse(raw).map_err(|_| "请求地址格式无效".to_string())?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err("仅支持 http 或 https 协议地址".to_string());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("请求地址不允许包含用户凭据".to_string());
    }
    if url.port_or_known_default().is_none() {
        return Err("请求地址端口无效".to_string());
    }
    match url.host() {
        None => return Err("请求地址缺少主机名".to_string()),
        Some(url::Host::Ipv4(v4)) => {
            if !is_public_ip(IpAddr::V4(v4)) {
                return Err("地址不能指向本机、内网或保留网络".to_string());
            }
        }
        Some(url::Host::Ipv6(v6)) => {
            if !is_public_ip(IpAddr::V6(v6)) {
                return Err("地址不能指向本机、内网或保留网络".to_string());
            }
        }
        Some(url::Host::Domain(domain)) => {
            if let Ok(ip) = domain.parse::<IpAddr>()
                && !is_public_ip(ip)
            {
                return Err("地址不能指向本机、内网或保留网络".to_string());
            }
            if is_disallowed_hostname(domain) {
                return Err("地址不能指向本机、内网或保留网络".to_string());
            }
        }
    }
    Ok(url)
}

#[cfg(test)]
type TestEndpointMap = std::collections::HashMap<(String, u16), SocketAddr>;
#[cfg(test)]
type TestDnsMap = std::collections::HashMap<(String, u16), Vec<IpAddr>>;
#[cfg(test)]
type TestHostDnsMap = std::collections::HashMap<String, Vec<IpAddr>>;

#[cfg(test)]
static TEST_PUBLIC_ENDPOINTS: std::sync::LazyLock<std::sync::Mutex<TestEndpointMap>> =
    std::sync::LazyLock::new(Default::default);
#[cfg(test)]
static TEST_DNS_RECORDS: std::sync::LazyLock<std::sync::Mutex<TestDnsMap>> =
    std::sync::LazyLock::new(Default::default);
#[cfg(test)]
static TEST_HOST_DNS_RECORDS: std::sync::LazyLock<std::sync::Mutex<TestHostDnsMap>> =
    std::sync::LazyLock::new(Default::default);
#[cfg(test)]
static NEXT_TEST_HOST_ID: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(1);

#[cfg(test)]
pub(crate) fn register_test_public_origin(addr: SocketAddr) -> String {
    let id = NEXT_TEST_HOST_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let host = format!("public-mock-{id}.example");
    TEST_PUBLIC_ENDPOINTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert((host.clone(), addr.port()), addr);
    format!("http://{host}:{}", addr.port())
}

#[cfg(test)]
pub(crate) fn register_test_dns_records(host: &str, port: u16, ips: Vec<IpAddr>) {
    TEST_DNS_RECORDS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert((host.trim_end_matches('.').to_ascii_lowercase(), port), ips);
}

#[cfg(test)]
pub(crate) fn register_test_host_dns_records(host: &str, ips: Vec<IpAddr>) {
    TEST_HOST_DNS_RECORDS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(host.trim_end_matches('.').to_ascii_lowercase(), ips);
}

pub(crate) async fn resolve_public_addrs(
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<Vec<SocketAddr>, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        if !is_public_ip(ip) {
            return Err("地址不能指向本机、内网或保留网络".to_string());
        }
        return Ok(vec![SocketAddr::new(ip, port)]);
    }

    if is_disallowed_hostname(host) {
        return Err("地址不能指向本机、内网或保留网络".to_string());
    }

    #[cfg(test)]
    {
        let normalized = host.trim_end_matches('.').to_ascii_lowercase();
        let key = (normalized.clone(), port);
        if let Some(&addr) = TEST_PUBLIC_ENDPOINTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&key)
        {
            return Ok(vec![addr]);
        }
        let override_ips = TEST_DNS_RECORDS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&key)
            .cloned()
            .or_else(|| {
                TEST_HOST_DNS_RECORDS
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .get(&normalized)
                    .cloned()
            });
        if let Some(ips) = override_ips {
            if ips.is_empty() || ips.iter().any(|&ip| !is_public_ip(ip)) {
                return Err("地址解析结果包含本机、内网或保留网络 IP".to_string());
            }
            return Ok(ips
                .into_iter()
                .map(|ip| SocketAddr::new(ip, port))
                .collect());
        }
    }

    let resolved: Vec<SocketAddr> =
        tokio::time::timeout(timeout, tokio::net::lookup_host((host, port)))
            .await
            .map_err(|_| "DNS 解析超时".to_string())?
            .map_err(|_| "无法解析上游主机地址".to_string())?
            .collect();

    if resolved.is_empty() || resolved.iter().any(|addr| !is_public_ip(addr.ip())) {
        return Err("地址解析结果包含本机、内网或保留网络 IP".to_string());
    }

    Ok(resolved)
}

/// 供 `reqwest::ClientBuilder::dns_resolver` 使用的公网 DNS 解析器。
pub(crate) struct PublicDnsResolver {
    timeout: Duration,
}

impl PublicDnsResolver {
    pub(crate) const fn new(timeout: Duration) -> Self {
        Self { timeout }
    }
}

impl Resolve for PublicDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_owned();
        let timeout = self.timeout;
        Box::pin(async move {
            let addrs = resolve_public_addrs(&host, 0, timeout)
                .await
                .map_err(std::io::Error::other)?;
            let iter: Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HttpsDowngrade {
    /// 降级为 HTTP 时清除 Referer 继续请求。
    StripReferer,
    /// 拒绝 HTTPS → HTTP 降级重定向。
    Reject,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct PublicGetOptions<'a> {
    pub referer: &'a str,
    pub user_agent: &'a str,
    pub max_redirects: usize,
    pub timeout: Duration,
    pub total_deadline: Option<tokio::time::Instant>,
    pub downgrade: HttpsDowngrade,
    /// HTTP(S) 代理地址；配置后由代理解析并连接目标，跳过本地 DNS 固定与私网解析校验。
    pub proxy: Option<&'a str>,
}

/// 发送防 DNS 重绑定与防内网重定向的公网 HTTP(S) GET 请求（逐跳校验并固定解析结果）。
pub(crate) async fn send_public_get_with<F, Fut>(
    raw: &str,
    opts: PublicGetOptions<'_>,
    mut resolve: F,
) -> Result<reqwest::Response, String>
where
    F: FnMut(String, u16) -> Fut,
    Fut: Future<Output = Result<Vec<SocketAddr>, String>>,
{
    let mut current = validate_public_http_url(raw)?;
    let mut current_referer = HeaderValue::from_str(opts.referer).ok();
    let proxy = opts.proxy.map(str::trim).filter(|proxy| !proxy.is_empty());

    for hop in 0..=opts.max_redirects {
        let host = current
            .host_str()
            .ok_or_else(|| "请求地址无效".to_string())?
            .trim_matches(['[', ']'])
            .to_owned();
        let port = current
            .port_or_known_default()
            .ok_or_else(|| "请求地址端口无效".to_string())?;

        // 走代理时目标域名由代理解析，本地只保留 URL 字面量校验，不再做 DNS 固定解析。
        let addresses = if proxy.is_some() {
            Vec::new()
        } else {
            let addresses = match opts.total_deadline {
                Some(deadline) => tokio::time::timeout_at(deadline, resolve(host.clone(), port))
                    .await
                    .map_err(|_| "DNS 解析超时".to_string())??,
                None => resolve(host.clone(), port).await?,
            };
            if addresses.is_empty() {
                return Err("无法解析上游主机地址".to_string());
            }
            addresses
        };

        let step_timeout = match opts.total_deadline {
            Some(deadline) => {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    return Err("请求上游超时".to_string());
                }
                remaining
            }
            None => opts.timeout,
        };

        let mut builder = biliup::http_client_builder()
            .user_agent(opts.user_agent)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(step_timeout)
            .timeout(step_timeout);
        if let Some(proxy_url) = proxy {
            let proxy = reqwest::Proxy::all(proxy_url)
                .map_err(|e| format!("代理地址无效: {}", e.without_url()))?;
            builder = builder.proxy(proxy);
        } else {
            builder = builder.no_proxy();
            if host.parse::<IpAddr>().is_err() {
                builder = builder.resolve_to_addrs(&host, &addresses);
            }
        }
        let client = builder
            .build()
            .map_err(|e| format!("初始化 HTTP 客户端失败: {e}"))?;

        let mut request = client.get(current.clone());
        if let Some(ref value) = current_referer {
            request = request.header(header::REFERER, value.clone());
        }

        let send_result = match opts.total_deadline {
            Some(deadline) => tokio::time::timeout_at(deadline, request.send()).await,
            None => tokio::time::timeout(opts.timeout, request.send()).await,
        };
        let response = send_result
            .map_err(|_| "请求上游超时".to_string())?
            .map_err(|e| e.without_url().to_string())?;

        if response.status().is_redirection() {
            if hop >= opts.max_redirects {
                return Err("上游重定向次数过多".to_string());
            }
            let location = response
                .headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| "上游重定向缺少有效 Location".to_string())?;
            let next_url = current
                .join(location)
                .map_err(|_| "上游重定向地址无效".to_string())?;
            let validated = validate_public_http_url(next_url.as_str())?;
            if current.scheme() == "https" && validated.scheme() == "http" {
                match opts.downgrade {
                    HttpsDowngrade::StripReferer => current_referer = None,
                    HttpsDowngrade::Reject => {
                        return Err("重定向不允许降级为 HTTP".to_string());
                    }
                }
            }
            current = validated;
            continue;
        }

        return Ok(response);
    }

    Err("上游重定向次数过多".to_string())
}

/// 使用默认公网 DNS 解析器发送防 SSRF 的公网 HTTP(S) GET 请求（最多 5 跳重定向）。
pub(crate) async fn send_public_get(
    raw: &str,
    referer: &str,
    timeout: Duration,
) -> Result<reqwest::Response, String> {
    send_public_get_with_proxy(raw, referer, timeout, None).await
}

/// 与 [`send_public_get`] 相同，但允许调用方为特定请求显式指定 HTTP(S) 代理。
pub(crate) async fn send_public_get_with_proxy(
    raw: &str,
    referer: &str,
    timeout: Duration,
    proxy_override: Option<&str>,
) -> Result<reqwest::Response, String> {
    let proxy = proxy_override
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .and_then(normalize_http_proxy)
        .or_else(|| env_proxy_for_url(raw));
    send_public_get_with(
        raw,
        PublicGetOptions {
            referer,
            user_agent: BROWSER_USER_AGENT,
            max_redirects: 5,
            timeout,
            total_deadline: None,
            downgrade: HttpsDowngrade::StripReferer,
            proxy: proxy.as_deref(),
        },
        move |host, port| async move { resolve_public_addrs(&host, port, timeout).await },
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_url_normalization_accepts_http_only() {
        assert_eq!(
            normalize_http_proxy("127.0.0.1:7890").as_deref(),
            Some("http://127.0.0.1:7890")
        );
        assert_eq!(
            normalize_http_proxy("http://proxy.example:3128").as_deref(),
            Some("http://proxy.example:3128")
        );
        assert_eq!(normalize_http_proxy("socks5://127.0.0.1:1080"), None);
        assert_eq!(normalize_http_proxy("  "), None);
    }

    #[test]
    fn no_proxy_matching_handles_suffixes_ports_and_wildcards() {
        assert!(no_proxy_matches("p3.douyinpic.com", 443, ".douyinpic.com"));
        assert!(no_proxy_matches("douyinpic.com", 443, "douyinpic.com"));
        assert!(no_proxy_matches("p3.douyinpic.com", 443, "*.douyinpic.com"));
        assert!(no_proxy_matches("any.example", 443, "*"));
        assert!(!no_proxy_matches("p3.douyinpic.com", 443, "example.com"));
        assert!(!no_proxy_matches("p3.douyinpic.com", 443, "douyinpic.com:8080"));
        assert!(no_proxy_matches("p3.douyinpic.com", 443, "douyinpic.com:443"));
    }

    #[tokio::test]
    async fn proxied_public_get_sends_absolute_url_to_proxy_without_local_dns() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let n = socket.read(&mut buf).await.unwrap();
            let request = String::from_utf8_lossy(&buf[..n]).to_string();
            socket
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: image/jpeg\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                )
                .await
                .unwrap();
            let _ = socket.shutdown().await;
            request
        });

        let proxy = format!("http://{addr}");
        let response = send_public_get_with(
            "http://img.example.com/cover.jpg",
            PublicGetOptions {
                referer: "https://live.douyin.com/1",
                user_agent: BROWSER_USER_AGENT,
                max_redirects: 1,
                timeout: Duration::from_secs(5),
                total_deadline: None,
                downgrade: HttpsDowngrade::Reject,
                proxy: Some(&proxy),
            },
            |_, _| async { Err("proxy mode must not resolve the target locally".to_string()) },
        )
        .await
        .unwrap();
        assert_eq!(response.status(), 200);
        let request = server.await.unwrap();
        assert!(
            request.starts_with("GET http://img.example.com/cover.jpg HTTP/1.1"),
            "{request}"
        );
    }
}
