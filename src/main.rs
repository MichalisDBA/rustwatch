//! CLI entry point for rustwatch.

use rustwatch::config::Config;
use rustwatch::logger::Logger;
use rustwatch::scanner;
use rustwatch::watcher::Watcher;
use rustwatch::webhook::AlertSender;
use std::path::Path;

// Parsed command-line options.
struct Args {
    config: Option<String>,
    check_config: bool,
    list_scanners: bool,
    version: bool,
}

// Program entry point; prints errors and exits non-zero on failure.
fn main() {
    // Run and report a single concise error line.
    if let Err(err) = run() {
        eprintln!("rustwatch: {err}");
        std::process::exit(1);
    }
}

// Parse arguments, validate config, and start the watcher.
fn run() -> Result<(), String> {
    // Read CLI arguments.
    let args = parse_args()?;

    // Print binary name and version.
    if args.version {
        println!("{} {}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    // List available scanners without needing a config file.
    if args.list_scanners {
        for name in scanner::list_scanners() {
            println!("{name}");
        }
        return Ok(());
    }

    // Load config from the required --config path.
    let config_path = args
        .config
        .ok_or_else(|| "missing --config <path> (try --help)".to_string())?;
    let config = Config::from_path(Path::new(&config_path))?;

    // --check-config exits after successful validation.
    if args.check_config {
        println!("config ok");
        return Ok(());
    }

    // Open the JSONL log and start the optional webhook worker.
    let logger = Logger::new(&config.log_file)?;
    let alerts = AlertSender::with_format(
        config.active_webhook_url(),
        config.webhook_headers.clone(),
        config.webhook_format_kind(),
    )?;
    let mut watcher = Watcher::new(config, logger, alerts)?;

    // Run until killed or stopped by a signal/error.
    watcher.run()
}

// Parse minimal CLI flags without a dependency.
fn parse_args() -> Result<Args, String> {
    // Start with defaults and consume arguments in order.
    let mut parsed = Args {
        config: None,
        check_config: false,
        list_scanners: false,
        version: false,
    };
    let mut args = std::env::args().skip(1);

    // Walk each argument and reject unknown options.
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--config" => {
                // Require the path value immediately after --config.
                let value = args
                    .next()
                    .ok_or_else(|| "--config requires a path".to_string())?;
                parsed.config = Some(value);
            }
            "--check-config" => parsed.check_config = true,
            "--list-scanners" => parsed.list_scanners = true,
            "--version" | "-V" => parsed.version = true,
            "--help" | "-h" => {
                // Print usage and exit successfully.
                print_help();
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }

    Ok(parsed)
}

// Print short CLI usage text.
fn print_help() {
    println!(
        "rustwatch — generic file watcher\n\nUSAGE:\n  rustwatch --config <path> [--check-config]\n  rustwatch --list-scanners\n  rustwatch --version\n\nOPTIONS:\n  --config <path>    Path to JSON configuration\n  --check-config     Validate configuration and exit\n  --list-scanners    Print built-in scanner names and exit\n  --version, -V      Print binary name and version\n  --help, -h         Show this help"
    );
}
