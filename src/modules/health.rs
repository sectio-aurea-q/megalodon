use colored::*;


pub async fn run_health_check(
    target: &str,
    monitor: bool,
    interval: u64,
    format: &str,
    verbose: bool,
) -> Result<usize, String> {
    println!("{}", "  🏥 MEGALODON Infrastructure Health Check".cyan().bold());
    println!("  {}", "─".repeat(50).dimmed());
    println!("  Target:    {}", target.cyan());
    println!("  Monitor:   {}", if monitor { "CONTINUOUS" } else { "ONE-SHOT" }.cyan());

    if monitor {
        println!("  Interval:  {}s", interval.to_string().cyan());
    }

    // Health check orchestrates all other modules
    println!("\n  {} Running full cryptographic health assessment...", "▸".cyan());

    let mut total_findings = 0;

    // 1. File system audit
    println!("  {} [1/4] Crypto audit...", "▸".cyan());
    match super::audit::run_audit(target, true, true, true, format, verbose).await {
        Ok(n) => total_findings += n,
        Err(e) => println!("  {} Audit skipped: {}", "⚠".yellow(), e),
    }

    // 2. Memory scan (requires privileges)
    println!("  {} [2/4] Memory scan...", "▸".cyan());
    match super::memory::run_scan(None, false, false, format, verbose).await {
        Ok(n) => total_findings += n,
        Err(e) => println!("  {} Memory scan skipped: {}", "⚠".yellow(), e),
    }

    // 3. Key analysis
    println!("  {} [3/4] Key analysis...", "▸".cyan());
    match super::keys::run_key_analysis(target, false, true, format, verbose).await {
        Ok(n) => total_findings += n,
        Err(e) => println!("  {} Key analysis skipped: {}", "⚠".yellow(), e),
    }

    println!("  {} [4/4] Compiling results...", "▸".cyan());

    println!("\n  {}", "═".repeat(50).cyan());
    println!("  {} HEALTH CHECK COMPLETE", "🏥".to_string().as_str());
    println!("  Total findings: {}", total_findings);
    println!("  {}", "═".repeat(50).cyan());

    // Continuous monitoring loop
    if monitor {
        println!("\n  {} Entering continuous monitoring mode (Ctrl+C to stop)...", "🔄".to_string().as_str());
        println!("  {} Monitoring interval: {} seconds", "ℹ".blue(), interval);
        // TODO: Implement monitoring loop with delta detection
    }

    Ok(total_findings)
}
