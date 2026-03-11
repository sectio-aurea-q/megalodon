// ============================================================================
// MEGALODON - Automated Cryptographic Risk Platform
// Copyright (c) 2026 sectio-aurea-q | MEGALODON Research Program
// ============================================================================
// "The ocean's apex predator of cryptographic weakness."
// ============================================================================

mod cli;
mod core;
mod modules;
mod report;

use clap::{Parser, Subcommand};
use colored::*;

#[derive(Parser)]
#[command(
    name = "megalodon",
    version = "0.1.0",
    author = "sectio-aurea-q",
    about = "🦈 MEGALODON - Automated Cryptographic Risk Platform",
    long_about = "MEGALODON scans, analyzes, and reports cryptographic vulnerabilities\nacross your entire infrastructure. Memory secrets, timing leaks,\nweak algorithms, exposed keys — nothing escapes the deep."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,

    /// Output format (text, json, html)
    #[arg(short, long, default_value = "text", global = true)]
    format: String,

    /// Verbose output
    #[arg(short, long, global = true)]
    verbose: bool,

    /// Output file path
    #[arg(short = 'O', long, global = true)]
    output: Option<String>,
}

#[derive(Subcommand)]
enum Commands {
    /// 🔍 Scan processes for exposed secrets in memory
    Scan {
        /// Target process name or PID (default: all)
        #[arg(short, long)]
        target: Option<String>,

        /// Include system processes
        #[arg(long)]
        system: bool,

        /// Deep scan mode (slower, more thorough)
        #[arg(long)]
        deep: bool,
    },

    /// ⏱️  Analyze cryptographic implementations for timing leaks
    Timing {
        /// Target binary or library path
        #[arg(short, long)]
        target: String,

        /// Number of measurement iterations
        #[arg(short, long, default_value = "10000")]
        iterations: u64,

        /// Statistical confidence threshold
        #[arg(long, default_value = "0.05")]
        alpha: f64,
    },

    /// 🔐 Audit cryptographic configurations and algorithms
    Audit {
        /// Target directory to scan
        #[arg(short, long, default_value = ".")]
        target: String,

        /// Scan for weak/deprecated algorithms
        #[arg(long)]
        weak: bool,

        /// Check quantum vulnerability
        #[arg(long)]
        quantum: bool,

        /// Scan certificate files
        #[arg(long)]
        certs: bool,
    },

    /// 🌐 Scan TLS endpoints for vulnerabilities
    Tls {
        /// Target host(s), comma-separated
        #[arg(short, long)]
        target: String,

        /// Port (default: 443)
        #[arg(short, long, default_value = "443")]
        port: u16,

        /// Check certificate chain
        #[arg(long)]
        chain: bool,
    },

    /// 🔑 Analyze and test key strength
    Keys {
        /// Path to key file or directory
        #[arg(short, long)]
        target: String,

        /// Attempt factorization of RSA keys
        #[arg(long)]
        factor: bool,

        /// Check against known weak keys
        #[arg(long)]
        known_weak: bool,
    },

    /// 📊 Generate comprehensive risk report
    Report {
        /// Scan results directory or JSON file
        #[arg(short, long)]
        input: String,

        /// Report format (html, pdf, json, markdown)
        #[arg(short, long, default_value = "html")]
        format: String,

        /// Company/organization name
        #[arg(long)]
        org: Option<String>,
    },

    /// 🧬 Lattice reduction analysis (LLL/BKZ)
    Lattice {
        /// Input lattice basis file
        #[arg(short, long)]
        target: String,

        /// Algorithm (lll, bkz)
        #[arg(short, long, default_value = "lll")]
        algorithm: String,

        /// BKZ block size
        #[arg(long, default_value = "20")]
        block_size: u32,
    },

    /// 🏥 Full infrastructure health check
    Health {
        /// Target network range or config file
        #[arg(short, long)]
        target: String,

        /// Enable continuous monitoring
        #[arg(long)]
        monitor: bool,

        /// Monitoring interval in seconds
        #[arg(long, default_value = "3600")]
        interval: u64,
    },

    /// 🔓 RSA factorization attack (Fermat, Pollard-Rho, p-1)
    Factor {
        /// Target: number, hex (0x...), or key file
        #[arg(short, long)]
        target: String,

        /// Method: auto, trial, fermat, rho, pm1, all
        #[arg(short, long, default_value = "auto")]
        method: String,
    },

    /// 🔄 Continuous security monitoring (24/7)
    Monitor {
        /// Target directory to watch
        #[arg(short, long)]
        target: String,

        /// Scan interval in seconds
        #[arg(short, long, default_value = "60")]
        interval: u64,
    },
}

fn print_banner() {
    let banner = r#"
    ╔══════════════════════════════════════════════════════════════╗
    ║                                                              ║
    ║   ███╗   ███╗███████╗ ██████╗  █████╗ ██╗      ██████╗      ║
    ║   ████╗ ████║██╔════╝██╔════╝ ██╔══██╗██║     ██╔═══██╗     ║
    ║   ██╔████╔██║█████╗  ██║  ███╗███████║██║     ██║   ██║     ║
    ║   ██║╚██╔╝██║██╔══╝  ██║   ██║██╔══██║██║     ██║   ██║     ║
    ║   ██║ ╚═╝ ██║███████╗╚██████╔╝██║  ██║███████╗╚██████╔╝     ║
    ║   ╚═╝     ╚═╝╚══════╝ ╚═════╝ ╚═╝  ╚═╝╚══════╝ ╚═════╝     ║
    ║                                                              ║
    ║          🦈 Automated Cryptographic Risk Platform            ║
    ║               v0.1.0 | sectio-aurea-q                       ║
    ║                                                              ║
    ╚══════════════════════════════════════════════════════════════╝
"#;
    println!("{}", banner.cyan());
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    print_banner();

    let result = match cli.command {
        Commands::Scan { target, system, deep } => {
            modules::memory::run_scan(target, system, deep, &cli.format, cli.verbose).await
        }
        Commands::Timing { target, iterations, alpha } => {
            modules::timing::run_analysis(&target, iterations, alpha, &cli.format, cli.verbose).await
        }
        Commands::Audit { target, weak, quantum, certs } => {
            modules::audit::run_audit(&target, weak, quantum, certs, &cli.format, cli.verbose).await
        }
        Commands::Tls { target, port, chain } => {
            modules::tls::run_tls_scan(&target, port, chain, &cli.format, cli.verbose).await
        }
        Commands::Keys { target, factor, known_weak } => {
            modules::keys::run_key_analysis(&target, factor, known_weak, &cli.format, cli.verbose).await
        }
        Commands::Report { input, format, org } => {
            report::generate_report(&input, &format, org.as_deref()).await
        }
        Commands::Lattice { target, algorithm, block_size } => {
            modules::lattice::run_lattice_reduction(&target, &algorithm, block_size, &cli.format, cli.verbose).await
        }
        Commands::Health { target, monitor, interval } => {
            modules::health::run_health_check(&target, monitor, interval, &cli.format, cli.verbose).await
        }
        Commands::Factor { target, method } => {
            modules::factor::run_factorization(&target, &method, &cli.format, cli.verbose).await
        }
        Commands::Monitor { target, interval } => {
            modules::monitor::run_monitor(&target, interval, &cli.format, cli.verbose).await
        }
    };

    match result {
        Ok(findings) => {
            println!("\n{}", "═".repeat(60).cyan());
            println!("{}", format!("  Scan complete: {} findings", findings).bold());
            println!("{}", "═".repeat(60).cyan());

            if let Some(output_path) = cli.output {
                println!("  Results saved to: {}", output_path.green());
            }
        }
        Err(e) => {
            eprintln!("{} {}", "ERROR:".red().bold(), e);
            std::process::exit(1);
        }
    }
}
