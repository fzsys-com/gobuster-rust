use clap::{Parser, Subcommand};
use std::fs;

#[derive(Debug, Clone, Parser)]
#[command(
    name = "gobuster-rust",
    version,
    about = "HTTP directory/filename, DNS and virtual host fuzzer in Rust"
)]
pub struct CliArgs {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Clone, Subcommand)]
pub enum Command {
    /// Fuzz directories/files on a web server
    Dir(DirArgs),
    /// Fuzz DNS subdomains
    Dns(DnsArgs),
    /// Fuzz virtual hosts
    Vhost(VhostArgs),
}

#[derive(Debug, Clone, Parser)]
pub struct DirArgs {
    /// Target URL
    #[arg(long, short = 'u')]
    pub url: String,

    /// Wordlist file (one entry per line)
    #[arg(long, short = 'w')]
    pub wordlist: String,

    /// Directory depth (1-based)
    #[arg(long, default_value_t = 1)]
    pub depth: usize,

    /// HTTP methods to try
    #[arg(long, value_delimiter = ',')]
    pub methods: Vec<String>,

    /// Extensions to try (one entry per line or comma-separated)
    #[arg(long, short = 'x')]
    pub extensions: Option<String>,

    /// Status codes to report
    #[arg(long, value_delimiter = ',')]
    pub status_codes: Vec<u16>,

    /// Exclude status codes
    #[arg(long, value_delimiter = ',')]
    pub exclude_codes: Vec<u16>,

    /// Content length filter (only show different sizes)
    #[arg(long)]
    pub exclude_sizes: Option<String>,

    /// Concurrency
    #[arg(long, short = 't', default_value_t = 10)]
    pub threads: usize,

    /// Rate limit (requests per second, 0 = unlimited)
    #[arg(long, default_value_t = 0)]
    pub rate: u32,

    /// Timeout in seconds
    #[arg(long, default_value_t = 10)]
    pub timeout: u64,

    /// Custom User-Agent
    #[arg(long, short = 'a')]
    pub user_agent: Option<String>,

    /// Additional headers
    #[arg(long, value_delimiter = '\n')]
    pub headers: Option<Vec<String>>,

    /// Bypass 403 responses
    #[arg(long)]
    pub bypass403: bool,

    /// JSON output
    #[arg(long)]
    pub json: bool,

    /// Output file
    #[arg(long, short = 'o')]
    pub output: Option<String>,

    /// Verbose
    #[arg(long, short = 'v')]
    pub verbose: bool,

    /// Randomize User-Agent
    #[arg(long)]
    pub random_agent: bool,
}

impl DirArgs {
    pub fn load_wordlist(&self) -> anyhow::Result<Vec<String>> {
        let contents = fs::read_to_string(&self.wordlist)?;
        let words: Vec<String> = contents
            .lines()
            .map(|l| l.trim())
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(|l| l.to_string())
            .collect();
        Ok(words)
    }

    pub fn build_targets(&self) -> Vec<String> {
        let base = self.url.trim_end_matches('/').to_string();
        let words = self.load_wordlist().unwrap_or_default();
        let extensions = self
            .extensions
            .as_ref()
            .map(|e| {
                e.lines()
                    .chain(e.split(',').filter(|s| !s.lines().next().is_some()))
                    .map(|l| l.trim())
                    .filter(|l| !l.is_empty())
                    .map(|l| l.to_string())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();

        let mut targets = Vec::new();

        if extensions.is_empty() {
            for word in words {
                if word.starts_with('/') || word.starts_with('.') {
                    targets.push(format!("{}{}", base, word));
                } else {
                    targets.push(format!("{}/{}", base, word));
                }
            }
        } else {
            for word in &words {
                for ext in &extensions {
                    let suffix = if ext.starts_with('.') {
                        ext.clone()
                    } else {
                        format!(".{}", ext)
                    };
                    if word.starts_with('/') || word.starts_with('.') {
                        targets.push(format!("{}{}{}", base, word, suffix));
                    } else {
                        targets.push(format!("{}/{}{}", base, word, suffix));
                    }
                }
            }
        }

        targets
    }
}

#[derive(Debug, Clone, Parser)]
pub struct DnsArgs {
    /// Domain to enumerate
    #[arg(long, short = 'd')]
    pub domain: String,

    /// Wordlist file
    #[arg(long, short = 'w')]
    pub wordlist: String,

    /// Concurrency
    #[arg(long, short = 't', default_value_t = 10)]
    pub threads: usize,

    /// JSON output
    #[arg(long)]
    pub json: bool,

    /// Output file
    #[arg(long, short = 'o')]
    pub output: Option<String>,
}

#[derive(Debug, Clone, Parser)]
pub struct VhostArgs {
    /// Target host
    #[arg(long, short = 'u')]
    pub url: String,

    /// Wordlist file
    #[arg(long, short = 'w')]
    pub wordlist: String,

    /// Concurrency
    #[arg(long, short = 't', default_value_t = 10)]
    pub threads: usize,

    /// JSON output
    #[arg(long)]
    pub json: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cli_parse() {
        let args = CliArgs::parse_from([
            "gobuster-rust", "dir",
            "-u", "http://example.com",
            "-w", "/tmp/words.txt",
            "-t", "5",
        ]);
        match args.command {
            Command::Dir(d) => {
                assert_eq!(d.url, "http://example.com");
                assert_eq!(d.threads, 5);
            }
            _ => panic!("Expected Dir command"),
        }
    }
}
