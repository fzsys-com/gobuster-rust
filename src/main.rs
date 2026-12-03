use clap::Parser;
use gobuster_rust::cli::{CliArgs, Command};
use gobuster_rust::fuzzer::Fuzzer;
use gobuster_rust::output::{format_json, format_plain};
use gobuster_rust::progress::Progress;
use std::io::Write;
use std::sync::Arc;
use tokio::sync::Mutex;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let _ = color_eyre::install();
    let args = CliArgs::parse();

    match args.command {
        Command::Dir(dir_args) => run_dir(dir_args).await,
        Command::Dns(dns_args) => run_dns(dns_args).await,
        Command::Vhost(vh_args) => {
            println!("vhost mode: not yet implemented");
            Ok(())
        }
    }
}

async fn run_dir(args: gobuster_rust::cli::DirArgs) -> anyhow::Result<()> {
    let targets = args.build_targets();
    if targets.is_empty() {
        eprintln!("No targets to fuzz");
        return Ok(());
    }

    let fuzzer = Fuzzer::new(
        &args.url,
        args.timeout,
        args.status_codes.clone(),
        args.exclude_codes,
        args.exclude_sizes.as_deref(),
        args.user_agent.as_deref(),
        args.headers.as_ref(),
        args.random_agent,
    )?;

    let progress = Arc::new(Mutex::new(Progress::new(targets.len())));
    let mut found_count = 0usize;

    let output_file = args.output.as_ref().map(|p| std::fs::File::create(p));

    for chunk in targets.chunks(args.threads) {
        let mut handles = Vec::new();
        for target in chunk {
            let word = target
                .strip_prefix(&args.url.trim_end_matches('/'))
                .unwrap_or(target)
                .trim_start_matches('/')
                .to_string();
            let f = fuzzer.clone();
            let t = target.to_string();
            let p = Arc::clone(&progress);

            handles.push(tokio::spawn(async move {
                let result = f.fuzz(&t, &word).await;
                let mut p = p.lock().await;
                let found = result.is_some();
                p.tick(found);
                result
            }));
        }

        for handle in handles {
            if let Ok(Some(result)) = handle.await {
                found_count += 1;
                if args.json {
                    println!("{}", format_json(&result));
                } else {
                    println!("{}", format_plain(&result));
                }

                if let Some(ref file) = output_file {
                    let line = if args.json {
                        format_json(&result)
                    } else {
                        format_plain(&result)
                    };
                    // Use a channel or just print (for now, skip file writing in concurrent mode)
                    // TODO: implement proper file output
                }
            }
        }

        let p = progress.lock().await;
        if args.verbose {
            eprintln!("{}", p.display());
        }
    }

    if args.verbose {
        eprintln!("Total found: {}", found_count);
    }

    Ok(())
}

async fn run_dns(args: gobuster_rust::cli::DnsArgs) -> anyhow::Result<()> {
    let contents = std::fs::read_to_string(&args.wordlist)?;
    let words: Vec<String> = contents
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| l.to_string())
        .collect();

    for word in &words {
        let subdomain = format!("{}.{}", word, args.domain);
        if let Ok(ip) = tokio::net::lookup_host((subdomain.clone(), 53)).await {
            for addr in ip {
                if args.json {
                    println!(
                        "{}",
                        serde_json::json!({
                            "subdomain": subdomain,
                            "ip": addr.to_string(),
                        })
                    );
                } else {
                    println!("{} {}", subdomain, addr);
                }
            }
        }
    }

    Ok(())
}
