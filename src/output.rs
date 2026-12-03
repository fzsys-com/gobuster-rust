//! Output formatting for fuzz results.

use crate::fuzzer::FuzzResult;
use serde::Serialize;

#[derive(Serialize)]
pub struct OutputResult {
    pub url: String,
    pub status: u16,
    pub length: usize,
}

pub fn format_plain(r: &FuzzResult) -> String {
    format!("{}  {:>4}  {:>8}", r.url, r.status, r.length)
}

pub fn format_json(r: &FuzzResult) -> String {
    let out = OutputResult {
        url: r.url.clone(),
        status: r.status,
        length: r.length,
    };
    serde_json::to_string(&out).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_result() -> FuzzResult {
        FuzzResult {
            url: "http://example.com/admin".to_string(),
            status: 200,
            length: 1234,
            word: "admin".to_string(),
        }
    }

    #[test]
    fn test_format_plain() {
        let s = format_plain(&test_result());
        assert!(s.contains("http://example.com/admin"));
        assert!(s.contains("200"));
        assert!(s.contains("1234"));
    }

    #[test]
    fn test_format_json() {
        let s = format_json(&test_result());
        assert!(s.contains("\"url\""));
        assert!(s.contains("admin"));
    }
}
