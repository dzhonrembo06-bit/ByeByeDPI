//! Pure-Rust HTTP site checker used by the strategy test service.

use reqwest::{redirect::Policy, Client, Proxy};
use serde::{Deserialize, Serialize};
use std::{
    net::IpAddr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::{
    sync::{mpsc, Semaphore},
    task::JoinSet,
    time::{sleep, timeout, Instant},
};

const UNKNOWN_LENGTH_LIMIT: u64 = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SiteCheckResult {
    pub site: String,
    pub success_count: u32,
    pub total_count: u32,
    pub response_time_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteCheckConfig {
    pub proxy_host: String,
    pub proxy_port: u16,
    pub requests_count: u32,
    pub request_timeout_seconds: u64,
    pub concurrent_requests: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SiteCheckError {
    InvalidProxyAddress,
    InvalidConfiguration(String),
    ClientBuild(String),
}

impl std::fmt::Display for SiteCheckError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidProxyAddress => write!(f, "invalid SOCKS5 proxy address"),
            Self::InvalidConfiguration(error) => {
                write!(f, "invalid site-check configuration: {error}")
            }
            Self::ClientBuild(error) => write!(f, "failed to create Rust HTTP client: {error}"),
        }
    }
}

impl std::error::Error for SiteCheckError {}

pub fn socks5_proxy_url(host: &str, port: u16) -> Result<String, SiteCheckError> {
    if port == 0 || host.trim().is_empty() {
        return Err(SiteCheckError::InvalidProxyAddress);
    }
    let raw = host.trim().trim_start_matches('[').trim_end_matches(']');
    let formatted = match raw.parse::<IpAddr>() {
        Ok(IpAddr::V6(_)) => format!("[{raw}]"),
        Ok(IpAddr::V4(_)) => raw.to_owned(),
        Err(_) => {
            if raw.contains(':') || raw.contains('/') || raw.contains('@') {
                return Err(SiteCheckError::InvalidProxyAddress);
            }
            raw.to_owned()
        }
    };
    Ok(format!("socks5h://{formatted}:{port}"))
}

pub fn normalize_site_url(site: &str) -> Option<String> {
    let site = site.trim();
    if site.is_empty() {
        None
    } else if site.starts_with("https://") || site.starts_with("http://") {
        Some(site.to_owned())
    } else {
        Some(format!("https://{site}"))
    }
}

pub fn median(values: &[u64]) -> Option<u64> {
    if values.is_empty() {
        return None;
    }
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let middle = sorted.len() / 2;
    if sorted.len() % 2 == 1 {
        Some(sorted[middle])
    } else {
        Some((sorted[middle - 1] + sorted[middle]) / 2)
    }
}

/// Checks each site concurrently, emitting one result when a site's attempts finish.
pub async fn check_sites(
    config: SiteCheckConfig,
    sites: Vec<String>,
    stop: Arc<AtomicBool>,
    progress: mpsc::UnboundedSender<SiteCheckResult>,
) -> Result<(), SiteCheckError> {
    if config.requests_count == 0 {
        return Err(SiteCheckError::InvalidConfiguration(
            "requests_count must be >= 1".into(),
        ));
    }
    if config.request_timeout_seconds == 0 {
        return Err(SiteCheckError::InvalidConfiguration(
            "request_timeout_seconds must be >= 1".into(),
        ));
    }
    if config.concurrent_requests == 0 {
        return Err(SiteCheckError::InvalidConfiguration(
            "concurrent_requests must be >= 1".into(),
        ));
    }

    let proxy_url = socks5_proxy_url(&config.proxy_host, config.proxy_port)?;
    let proxy =
        Proxy::all(&proxy_url).map_err(|error| SiteCheckError::ClientBuild(error.to_string()))?;
    let client = Client::builder()
        .proxy(proxy)
        .redirect(Policy::limited(10))
        .connect_timeout(Duration::from_secs(config.request_timeout_seconds))
        .build()
        .map_err(|error| SiteCheckError::ClientBuild(error.to_string()))?;

    let semaphore = Arc::new(Semaphore::new(config.concurrent_requests));
    let mut tasks = JoinSet::new();
    for site in sites {
        let permit = Arc::clone(&semaphore);
        let client = client.clone();
        let config = config.clone();
        let stop = Arc::clone(&stop);
        tasks.spawn(async move {
            let _permit = match permit.acquire_owned().await {
                Ok(permit) => permit,
                Err(_) => {
                    return SiteCheckResult {
                        site,
                        success_count: 0,
                        total_count: config.requests_count,
                        response_time_ms: None,
                    };
                }
            };
            check_one_site(client, site, config, stop).await
        });
    }

    while let Some(joined) = tasks.join_next().await {
        if stop.load(Ordering::Acquire) {
            tasks.abort_all();
            break;
        }
        let result = joined.map_err(|error| {
            SiteCheckError::ClientBuild(format!("site-check task failed: {error}"))
        })?;
        let _ = progress.send(result);
    }
    Ok(())
}

async fn check_one_site(
    client: Client,
    site: String,
    config: SiteCheckConfig,
    stop: Arc<AtomicBool>,
) -> SiteCheckResult {
    let Some(url) = normalize_site_url(&site) else {
        return SiteCheckResult {
            site,
            success_count: 0,
            total_count: config.requests_count,
            response_time_ms: None,
        };
    };

    let mut successes = 0u32;
    let mut response_times = Vec::new();
    let request_timeout = Duration::from_secs(config.request_timeout_seconds);

    for _attempt in 0..config.requests_count {
        if stop.load(Ordering::Acquire) {
            break;
        }
        let start = Instant::now();
        let request = client
            .get(&url)
            .header(reqwest::header::CONNECTION, "close")
            .send();

        let response = tokio::select! {
            _ = wait_until_stopped(Arc::clone(&stop)) => break,
            result = timeout(request_timeout, request) => match result {
                Ok(Ok(response)) => response,
                Ok(Err(_)) | Err(_) => continue,
            }
        };

        let declared_length = response.content_length().unwrap_or(0);
        let limit = if declared_length > 0 {
            declared_length
        } else {
            UNKNOWN_LENGTH_LIMIT
        };
        let body_read = tokio::select! {
            _ = wait_until_stopped(Arc::clone(&stop)) => break,
            result = timeout(request_timeout, read_body(response, limit)) => match result {
                Ok(Ok(length)) => length,
                Ok(Err(_)) | Err(_) => 0,
            }
        };

        if declared_length == 0 || body_read >= declared_length {
            successes += 1;
            response_times.push(start.elapsed().as_millis() as u64);
        }
    }

    SiteCheckResult {
        site,
        success_count: successes,
        total_count: config.requests_count,
        response_time_ms: median(&response_times),
    }
}

async fn read_body(mut response: reqwest::Response, limit: u64) -> Result<u64, reqwest::Error> {
    let mut total = 0u64;
    while total < limit {
        let Some(chunk) = response.chunk().await? else {
            break;
        };
        total = total.saturating_add(chunk.len() as u64);
    }
    Ok(total)
}

async fn wait_until_stopped(stop: Arc<AtomicBool>) {
    while !stop.load(Ordering::Acquire) {
        sleep(Duration::from_millis(15)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constructs_socks5h_proxy_urls() {
        assert_eq!(
            socks5_proxy_url("127.0.0.1", 1080).unwrap(),
            "socks5h://127.0.0.1:1080"
        );
        assert_eq!(
            socks5_proxy_url("::1", 1080).unwrap(),
            "socks5h://[::1]:1080"
        );
        assert_eq!(
            socks5_proxy_url("proxy.example.org", 2080).unwrap(),
            "socks5h://proxy.example.org:2080"
        );
        assert!(socks5_proxy_url("127.0.0.1", 0).is_err());
    }

    #[test]
    fn normalizes_urls_like_the_android_checker() {
        assert_eq!(
            normalize_site_url("example.org").as_deref(),
            Some("https://example.org")
        );
        assert_eq!(
            normalize_site_url("http://example.org").as_deref(),
            Some("http://example.org")
        );
        assert_eq!(normalize_site_url(" ").as_deref(), None);
    }

    #[test]
    fn calculates_even_and_odd_medians() {
        assert_eq!(median(&[]), None);
        assert_eq!(median(&[9, 1, 5]), Some(5));
        assert_eq!(median(&[8, 2, 4, 6]), Some(5));
    }
}
