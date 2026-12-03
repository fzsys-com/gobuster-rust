# gobuster-rust

HTTP directory/filename, DNS and virtual host fuzzer written in Rust — inspired by [gobuster](https://github.com/OJ/gobuster).

## Features

- **HTTP Directory Fuzzing**: Find hidden directories/files
- **DNS Subdomain Fuzzing**: Enumerate subdomains
- **Extensions**: Try multiple file extensions
- **Status Code Filters**: Only report specific HTTP codes
- **Size Filters**: Exclude specific content lengths
- **Concurrency**: Parallel requests with configurable thread count
- **Rate Limiting**: Control requests per second
- **Random User-Agent**: Rotate between common browser UAs
- **JSON Output**: Structured output for pipelines
- **Output File**: Save results to file

## Installation

```bash
cargo install gobuster-rust
```

## Usage

```bash
# Basic directory fuzzing
gobuster-rust dir -u http://example.com -w /usr/share/wordlists/dirb/common.txt

# With extensions
gobuster-rust dir -u http://example.com -w words.txt -x php,html,js

# Specific status codes
gobuster-rust dir -u http://example.com -w words.txt --status-codes 200,301,302

# Higher concurrency
gobuster-rust dir -u http://example.com -w words.txt -t 50

# Rate limit
gobuster-rust dir -u http://example.com -w words.txt --rate 100

# JSON output
gobuster-rust dir -u http://example.com -w words.txt --json

# Save to file
gobuster-rust dir -u http://example.com -w words.txt -o results.txt

# Random User-Agent
gobuster-rust dir -u http://example.com -w words.txt --random-agent

# DNS subdomain enumeration
gobuster-rust dns -d example.com -w subdomains.txt

# Verbose
gobuster-rust dir -u http://example.com -w words.txt -v
```

## Output

### Plain
```
http://example.com/admin  200       1234
http://example.com/backup  301        0
http://example.com/test.php  403       0
```

### JSON
```json
{"url":"http://example.com/admin","status":200,"length":1234}
```

## CLI Reference

### dir
| Flag | Description | Default |
|------|-------------|---------|
| `-u, --url` | Target URL | required |
| `-w, --wordlist` | Wordlist file | required |
| `-d, --depth` | Directory depth | 1 |
| `-x, --extensions` | File extensions | - |
| `--status-codes` | Status codes to report | 200 |
| `--exclude-codes` | Exclude status codes | - |
| `--exclude-sizes` | Exclude content sizes | - |
| `-t, --threads` | Concurrency | 10 |
| `--rate` | Rate limit (rps) | 0 (unlimited) |
| `--timeout` | Timeout (s) | 10 |
| `-a, --user-agent` | Custom User-Agent | gobuster-rust |
| `--headers` | Additional headers | - |
| `--bypass403` | Bypass 403 | false |
| `--json` | JSON output | false |
| `-o, --output` | Output file | stdout |
| `-v, --verbose` | Verbose | false |
| `--random-agent` | Randomize UA | false |

### dns
| Flag | Description | Default |
|------|-------------|---------|
| `-d, --domain` | Domain to enumerate | required |
| `-w, --wordlist` | Wordlist file | required |
| `-t, --threads` | Concurrency | 10 |
| `--json` | JSON output | false |

## Architecture

```
gobuster-rust/
├── src/
│   ├── main.rs        # CLI entry point
│   ├── lib.rs         # Library exports
│   ├── cli.rs         # CLI arguments (clap)
│   ├── fuzzer.rs      # HTTP/DNS fuzzing engine
│   ├── output.rs      # Output formatting
│   └── progress.rs    # Progress tracking
├── .github/workflows/ # CI
├── Cargo.toml
└── README.md
```

## Testing

```bash
cargo test
```

## License

MIT
