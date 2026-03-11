use colored::*;
use crate::core::types::*;
use crate::core::crypto_patterns::PatternMatcher;
use std::collections::HashMap;

// ============================================================================
// MEGALODON Continuous Monitoring Module
// ============================================================================
// 24/7 cryptographic security monitoring:
//   - File system watcher for new/modified crypto material
//   - Process memory delta scanning
//   - TLS endpoint health checks
//   - Alert on severity changes
//   - State persistence between scans
// ============================================================================

#[derive(Debug, Clone)]
struct MonitorState {
    previous_findings: HashMap<String, Finding>,
    scan_count: u64,
    total_new: u64,
    total_resolved: u64,
    started_at: chrono::DateTime<chrono::Utc>,
}

impl MonitorState {
    fn new() -> Self {
        Self {
            previous_findings: HashMap::new(),
            scan_count: 0,
            total_new: 0,
            total_resolved: 0,
            started_at: chrono::Utc::now(),
        }
    }
}

pub async fn run_monitor(
    target: &str,
    interval: u64,
    _format: &str,
    verbose: bool,
) -> Result<usize, String> {
    println!("{}", "  🔄 MEGALODON Continuous Monitor".cyan().bold());
    println!("  {}", "─".repeat(50).dimmed());
    println!("  Target:   {}", target.cyan());
    println!("  Interval: {}s", interval.to_string().cyan());
    println!("  Mode:     {}", "CONTINUOUS (Ctrl+C to stop)".cyan());

    let mut state = MonitorState::new();
    let matcher = PatternMatcher::new();

    println!("\n  {} Starting continuous monitoring...\n", "▸".cyan());

    loop {
        state.scan_count += 1;
        let scan_start = std::time::Instant::now();
        let now = chrono::Utc::now();

        println!("  {}", "─".repeat(50).dimmed());
        println!("  {} Scan #{} at {}",
            "🔍".to_string().as_str(),
            state.scan_count,
            now.format("%H:%M:%S UTC")
        );

        // Run file scan
        let mut current_findings: HashMap<String, Finding> = HashMap::new();

        // 1. Scan filesystem for crypto material
        let file_findings = scan_directory(target, &matcher, verbose);
        for finding in &file_findings {
            let key = format!("{}:{}", finding.target, finding.title);
            current_findings.insert(key, finding.clone());
        }

        // 2. Check TLS endpoints if target looks like hosts
        if target.contains('.') && !std::path::Path::new(target).exists() {
            match crate::modules::tls::run_tls_scan(target, 443, false, "text", verbose).await {
                Ok(_) => {}
                Err(e) if verbose => println!("    {} TLS check: {}", "⚠".yellow(), e),
                _ => {}
            }
        }

        // Delta analysis
        let (new_findings, resolved_findings) = compute_delta(&state.previous_findings, &current_findings);

        let scan_elapsed = scan_start.elapsed();

        // Print status
        println!("    Findings: {} total | {} new | {} resolved | {:.2?}",
            current_findings.len(),
            new_findings.len(),
            resolved_findings.len(),
            scan_elapsed
        );

        // Alert on new findings
        if !new_findings.is_empty() {
            state.total_new += new_findings.len() as u64;
            println!("\n    {} NEW FINDINGS:", "🚨".to_string().as_str());
            for finding in &new_findings {
                println!("    {} {} - {}",
                    finding.severity.color_str(),
                    finding.title.bold(),
                    finding.target.dimmed()
                );
                if finding.severity == Severity::Critical {
                    println!("      {} CRITICAL ALERT — Immediate action required!", "‼".to_string().as_str());
                }
            }
        }

        // Alert on resolved findings
        if !resolved_findings.is_empty() {
            state.total_resolved += resolved_findings.len() as u64;
            println!("\n    {} RESOLVED:", "✅".to_string().as_str());
            for finding in &resolved_findings {
                println!("    {} {} - {}",
                    "FIXED".green().bold(),
                    finding.title,
                    finding.target.dimmed()
                );
            }
        }

        // Summary line
        let uptime = chrono::Utc::now() - state.started_at;
        println!("\n    📊 Monitor uptime: {}h {}m | Scans: {} | New: {} | Resolved: {}",
            uptime.num_hours(),
            uptime.num_minutes() % 60,
            state.scan_count,
            state.total_new,
            state.total_resolved
        );

        // Save state for delta
        state.previous_findings = current_findings;

        // Save latest scan to JSON
        if state.scan_count % 10 == 0 {
            save_monitor_snapshot(&state);
        }

        // Wait for next interval
        println!("\n  {} Next scan in {}s...", "⏳".to_string().as_str(), interval);
        tokio::time::sleep(tokio::time::Duration::from_secs(interval)).await;
    }
}

// ============================================================================
// Delta computation - what's new, what's resolved
// ============================================================================

fn compute_delta(
    previous: &HashMap<String, Finding>,
    current: &HashMap<String, Finding>,
) -> (Vec<Finding>, Vec<Finding>) {
    let mut new_findings = Vec::new();
    let mut resolved_findings = Vec::new();

    // New: in current but not in previous
    for (key, finding) in current {
        if !previous.contains_key(key) {
            new_findings.push(finding.clone());
        }
    }

    // Resolved: in previous but not in current
    for (key, finding) in previous {
        if !current.contains_key(key) {
            resolved_findings.push(finding.clone());
        }
    }

    // Sort by severity (critical first)
    new_findings.sort_by(|a, b| b.severity.cmp(&a.severity));
    resolved_findings.sort_by(|a, b| b.severity.cmp(&a.severity));

    (new_findings, resolved_findings)
}

// ============================================================================
// Directory scanner (reused from audit module pattern)
// ============================================================================

fn scan_directory(path: &str, matcher: &PatternMatcher, verbose: bool) -> Vec<Finding> {
    let target_path = std::path::Path::new(path);
    if !target_path.exists() || !target_path.is_dir() {
        return Vec::new();
    }

    let mut findings = Vec::new();
    scan_dir_recursive(target_path, matcher, &mut findings, 0, 10, verbose);
    findings
}

fn scan_dir_recursive(
    path: &std::path::Path,
    matcher: &PatternMatcher,
    findings: &mut Vec<Finding>,
    depth: usize,
    max_depth: usize,
    verbose: bool,
) {
    if depth > max_depth { return; }

    let entries = match std::fs::read_dir(path) {
        Ok(e) => e,
        Err(_) => return,
    };

    for entry in entries.flatten() {
        let entry_path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();

        // Skip hidden, node_modules, target, .git
        if name.starts_with('.') || name == "node_modules" || name == "target" || name == "__pycache__" {
            continue;
        }

        if entry_path.is_dir() {
            scan_dir_recursive(&entry_path, matcher, findings, depth + 1, max_depth, verbose);
        } else if entry_path.is_file() {
            let metadata = match std::fs::metadata(&entry_path) {
                Ok(m) => m,
                Err(_) => continue,
            };

            // Skip large files
            if metadata.len() > 10 * 1024 * 1024 { continue; }

            if let Ok(content) = std::fs::read(&entry_path) {
                let target_str = entry_path.to_string_lossy().to_string();

                // Skip MEGALODON own pattern files
                if crate::core::crypto_patterns::PatternMatcher::should_exclude(&target_str) {
                    continue;
                }

                let matches = matcher.scan_bytes(&content);

                for m in matches {
                    let mut finding = Finding::new(
                        Module::CryptoAudit,
                        m.severity.clone(),
                        &m.pattern_name,
                        &m.description,
                        &target_str,
                        "Review and remediate.",
                    ).with_evidence(format!("Match: {} at offset {}", m.matched_text, m.offset));

                    if m.quantum_relevant {
                        finding = finding.with_quantum_flag();
                    }

                    findings.push(finding);
                }
            }
        }
    }
}

// ============================================================================
// State persistence
// ============================================================================

fn save_monitor_snapshot(state: &MonitorState) {
    let snapshot = format!(
        "{{\"scan_count\":{},\"total_new\":{},\"total_resolved\":{},\"active_findings\":{},\"timestamp\":\"{}\"}}",
        state.scan_count,
        state.total_new,
        state.total_resolved,
        state.previous_findings.len(),
        chrono::Utc::now().to_rfc3339()
    );

    let _ = std::fs::write("megalodon-monitor-state.json", snapshot);
}
