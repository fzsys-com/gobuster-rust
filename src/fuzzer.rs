//! HTTP directory fuzzer: send requests and detect anomalies.

use reqwest::Client;
use rand::Rng;
use serde::Serialize;
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

#[derive(Debug, Clone, Serialize)]
pub struct FuzzResult {
    pub url: String,
    pub status: u16,
    pub length: usize,
    pub word: String,
}

#[derive(Clone)]
pub struct Fuzzer {
    client: Client,
    base_url: String,
    status_codes: Vec<u16>,
    exclude_codes: HashSet<u16>,
    exclude_sizes: HashSet<usize>,
    timeout: Duration,
    random_agent: bool,
    headers: Vec<(String, String)>,
}

const USER_AGENTS: &[&str] = &[
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36",
    "Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/117.0",
    "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 16_6 like Mac OS X) AppleWebKit/605.1.15",
];

impl Fuzzer {
    pub fn new(
        base_url: &str,
        timeout: u64,
        status_codes: Vec<u16>,
        exclude_codes: Vec<u16>,
        exclude_sizes: Option<&str>,
        user_agent: Option<&str>,
        headers: Option<&Vec<String>>,
        random_agent: bool,
    ) -> anyhow::Result<Self> {
        let mut builder = Client::builder()
            .danger_accept_invalid_certs(true)
            .timeout(Duration::from_secs(timeout));

        if let Some(ua) = user_agent {
            builder = builder.user_agent(ua);
        } else if random_agent {
            let mut rng = rand::thread_rng();
            let ua = USER_AGENTS[rng.gen_range(0..USER_AGENTS.len())];
            builder = builder.user_agent(ua);
        } else {
            builder = builder.user_agent("gobuster-rust/0.1");
        }

        // Headers are handled per-request in fuzz()

        let client = builder.build()?;

        let mut header_list = Vec::new();
        if let Some(headers) = headers {
            for h in headers {
                if let Some((key, value)) = h.split_once(':') {
                    header_list.push((key.trim().to_string(), value.trim().to_string()));
                }
            }
        }

        let exclude_codes: HashSet<u16> = exclude_codes.into_iter().collect();

        let exclude_sizes = exclude_sizes
            .map(|s| {
                s.split(',')
                    .filter_map(|v| v.trim().parse::<usize>().ok())
                    .collect()
            })
            .unwrap_or_default();

        Ok(Self {
            client,
            base_url: base_url.trim_end_matches('/').to_string(),
            status_codes,
            exclude_codes,
            exclude_sizes,
            timeout: Duration::from_secs(timeout),
            random_agent,
            headers: header_list,
        })
    }

    pub async fn fuzz(&self, url: &str, word: &str) -> Option<FuzzResult> {
        let mut req = self.client.get(url);
        for (k, v) in &self.headers {
            req = req.header(k, v);
        }
        let response = match req.send().await {
            Ok(r) => r,
            Err(_) => return None,
        };

        let status = response.status().as_u16();

        // Skip if in exclude codes
        if self.exclude_codes.contains(&status) {
            return None;
        }

        // Skip if status not in wanted codes
        if !self.status_codes.is_empty() && !self.status_codes.contains(&status) {
            return None;
        }

        let length = response
            .headers()
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(0);

        // Skip if size matches excluded
        if self.exclude_sizes.contains(&length) {
            return None;
        }

        // Special handling for 403 (bypass)
        if status == 403 {
            return None;
        }

        Some(FuzzResult {
            url: url.to_string(),
            status,
            length,
            word: word.to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fuzzer_creation() {
        let fuzzer = Fuzzer::new(
            "http://example.com",
            10,
            vec![200, 301],
            vec![],
            None,
            None,
            None,
            false,
        )
        .unwrap();
        assert_eq!(fuzzer.base_url, "http://example.com");
    }
}
