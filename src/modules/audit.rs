use std::path::{Path, PathBuf};
use std::fs;
use colored::*;
use indicatif::{ProgressBar, ProgressStyle};

use crate::core::types::*;
use crate::core::crypto_patterns::PatternMatcher;

// ============================================================================
// MEGALODON Crypto Audit Module
// ============================================================================
// Scans files and directories for:
//   - Exposed private keys, tokens, credentials
//   - Weak/deprecated cryptographic algorithms
//   - Quantum-vulnerable implementations
//   - Hardcoded secrets in source code
// ============================================================================

const SCANNABLE_EXTENSIONS: &[&str] = &[
    "rs", "py", "js", "ts", "go", "c", "cpp", "h", "java", "rb", "php",
    "sh", "bash", "zsh", "yml", "yaml", "toml", "json", "xml", "ini",
    "cfg", "conf", "config", "env", "pem", "key", "crt", "cer", "pub",
    "p12", "pfx", "jks", "sql", "txt", "md", "log", "dockerfile",
];

const MAX_FILE_SIZE: u64 = 50 * 1024 * 1024; // 50MB

pub async fn run_audit(
    target: &str,
    weak: bool,
    quantum: bool,
    certs: bool,
    format: &str,
    verbose: bool,
) -> Result<usize, String> {
    println!("{}", "  🔐 MEGALODON Crypto Audit Module".cyan().bold());
    println!("  {}", "─".repeat(50).dimmed());

    let target_path = Path::new(target);
    if !target_path.exists() {
        return Err(format!("Target path does not exist: {}", target));
    }

    // Collect scannable files
    println!("  {} Collecting files...", "▸".cyan());
    let files = collect_files(target_path, verbose);
    println!("  {} Found {} scannable files", "✓".green(), files.len());

    if files.is_empty() {
        println!("  {} No scannable files found.", "⚠".yellow());
        return Ok(0);
    }

    // Initialize scanner
    let matcher = PatternMatcher::new();
    let mut scan_result = ScanResult::new(Module::CryptoAudit, target);

    // Progress bar
    let pb = ProgressBar::new(files.len() as u64);
    pb.set_style(
        ProgressStyle::default_bar()
            .template("  {spinner:.cyan} Scanning [{bar:40.cyan/dim}] {pos}/{len} {msg}")
            .unwrap()
            .progress_chars("█▓▒░")
    );

    // Scan each file
    for file_path in &files {
        let filename = file_path.file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        pb.set_message(filename.clone());

        match scan_file(file_path, &matcher, weak, quantum, certs, verbose) {
            Ok(findings) => {
                for finding in findings {
                    scan_result.add_finding(finding);
                }
            }
            Err(e) if verbose => {
                eprintln!("  {} Failed to scan {}: {}", "⚠".yellow(), filename, e);
            }
            _ => {}
        }

        pb.inc(1);
    }

    pb.finish_with_message("Complete");
    scan_result.complete();

    // Print results
    println!("\n  {}", "═".repeat(50).cyan());
    println!("  {} AUDIT RESULTS", "📊".to_string().as_str());
    println!("  {}", "═".repeat(50).cyan());

    if scan_result.findings.is_empty() {
        println!("  {} No cryptographic issues found.", "✅".to_string().as_str());
    } else {
        // Group by severity
        let critical: Vec<_> = scan_result.findings.iter()
            .filter(|f| f.severity == Severity::Critical).collect();
        let high: Vec<_> = scan_result.findings.iter()
            .filter(|f| f.severity == Severity::High).collect();
        let medium: Vec<_> = scan_result.findings.iter()
            .filter(|f| f.severity == Severity::Medium).collect();
        let low: Vec<_> = scan_result.findings.iter()
            .filter(|f| f.severity == Severity::Low).collect();
        let info: Vec<_> = scan_result.findings.iter()
            .filter(|f| f.severity == Severity::Info).collect();

        println!("  {} CRITICAL: {}", "●".red().bold(), critical.len());
        println!("  {} HIGH:     {}", "●".red(), high.len());
        println!("  {} MEDIUM:   {}", "●".yellow(), medium.len());
        println!("  {} LOW:      {}", "●".green(), low.len());
        println!("  {} INFO:     {}", "●".blue(), info.len());

        let quantum_count = scan_result.findings.iter()
            .filter(|f| f.quantum_relevant).count();
        if quantum_count > 0 {
            println!("\n  {} {} findings are quantum-vulnerable", "⚛".to_string().as_str(), quantum_count);
        }

        println!("\n  {}", "─".repeat(50).dimmed());
        println!("  Risk Score: {:.1}/10.0 [{}]",
            scan_result.risk_score,
            scan_result.risk_rating().bold()
        );

        // Detail output
        println!("\n  {}", "FINDINGS DETAIL:".bold());
        println!("  {}", "─".repeat(50).dimmed());

        for finding in &scan_result.findings {
            println!("  {} [{}] {}",
                finding.severity.color_str(),
                finding.id.dimmed(),
                finding.title.bold()
            );
            println!("    Target: {}", finding.target.dimmed());
            println!("    {}", finding.description);
            if let Some(evidence) = &finding.evidence {
                println!("    Evidence: {}", evidence.yellow());
            }
            if finding.quantum_relevant {
                println!("    {}", "⚛ QUANTUM VULNERABLE".red());
            }
            println!("    → {}", finding.recommendation.green());
            println!();
        }
    }

    // Output JSON if requested
    if format == "json" {
        let json = serde_json::to_string_pretty(&scan_result)
            .map_err(|e| format!("JSON serialization error: {}", e))?;
        println!("{}", json);
    }

    let count = scan_result.findings.len();
    Ok(count)
}

// ============================================================================
// File scanning logic
// ============================================================================

fn scan_file(
    path: &Path,
    matcher: &PatternMatcher,
    _weak: bool,
    _quantum: bool,
    _certs: bool,
    _verbose: bool,
) -> Result<Vec<Finding>, String> {
    // Skip files that are part of MEGALODON's own pattern definitions
    let path_str = path.to_string_lossy();
    if PatternMatcher::should_exclude(&path_str) {
        return Ok(Vec::new());
    }

    let metadata = fs::metadata(path).map_err(|e| e.to_string())?;

    if metadata.len() > MAX_FILE_SIZE {
        return Ok(Vec::new());
    }

    let content = fs::read(path).map_err(|e| e.to_string())?;
    let matches = matcher.scan_bytes(&content);

    let target_str = path.to_string_lossy().to_string();
    let mut findings = Vec::new();

    for m in matches {
        let mut finding = Finding::new(
            Module::CryptoAudit,
            m.severity,
            &m.pattern_name,
            &m.description,
            &target_str,
            recommendation_for(&m.pattern_name),
        )
        .with_evidence(format!("Match: {} at offset {}", m.matched_text, m.offset));

        if m.quantum_relevant {
            finding = finding.with_quantum_flag();
        }

        findings.push(finding);
    }

    Ok(findings)
}

// ============================================================================
// File collection
// ============================================================================

fn collect_files(path: &Path, verbose: bool) -> Vec<PathBuf> {
    let mut files = Vec::new();

    if path.is_file() {
        if is_scannable(path) {
            files.push(path.to_path_buf());
        }
        return files;
    }

    let walker = walkdir(path, 10);
    for entry in walker {
        if is_scannable(&entry) {
            if verbose {
                eprintln!("  + {}", entry.display());
            }
            files.push(entry);
        }
    }

    files
}

fn walkdir(path: &Path, max_depth: usize) -> Vec<PathBuf> {
    let mut result = Vec::new();
    walkdir_recursive(path, max_depth, 0, &mut result);
    result
}

fn walkdir_recursive(path: &Path, max_depth: usize, current_depth: usize, result: &mut Vec<PathBuf>) {
    if current_depth > max_depth {
        return;
    }

    let entries = match fs::read_dir(path) {
        Ok(e) => e,
        Err(_) => return,
    };

    for entry in entries.flatten() {
        let entry_path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();

        // Skip hidden dirs, node_modules, .git, target
        if name.starts_with('.') || name == "node_modules" || name == "target" || name == "__pycache__" {
            continue;
        }

        if entry_path.is_dir() {
            walkdir_recursive(&entry_path, max_depth, current_depth + 1, result);
        } else if entry_path.is_file() {
            result.push(entry_path);
        }
    }
}

fn is_scannable(path: &Path) -> bool {
    // Always scan files without extension (Dockerfile, Makefile, etc.)
    let ext = match path.extension() {
        Some(e) => e.to_string_lossy().to_lowercase(),
        None => {
            // Check if it's a known extensionless file
            let name = path.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
            return matches!(name.as_str(), "dockerfile" | "makefile" | "gemfile" | "rakefile" | ".env");
        }
    };

    SCANNABLE_EXTENSIONS.contains(&ext.as_str())
}

// ============================================================================
// Recommendation mapping
// ============================================================================

fn recommendation_for(pattern_name: &str) -> String {
    match pattern_name {
        "RSA Private Key" | "EC Private Key" | "Generic Private Key" | "OpenSSH Private Key" =>
            "Remove plaintext key. Use vault/keychain for storage. Begin post-quantum migration plan.".to_string(),
        "AWS Access Key" | "AWS Secret Key" =>
            "Rotate immediately. Use IAM roles or AWS Secrets Manager instead of hardcoded keys.".to_string(),
        "GitHub Token" =>
            "Revoke token immediately. Use fine-grained tokens with minimal scope.".to_string(),
        "Bearer Token" | "JWT Token" =>
            "Verify token validity. Implement short expiry and rotation.".to_string(),
        "SQLCipher PRAGMA Key" =>
            "Remove hardcoded key. Derive from user credentials or secure key store.".to_string(),
        "MD5 Usage" =>
            "Replace MD5 with SHA-256 or SHA-3. MD5 is cryptographically broken.".to_string(),
        "SHA-1 Usage" =>
            "Migrate to SHA-256 or SHA-3. SHA-1 has demonstrated collision attacks.".to_string(),
        "DES/3DES Usage" =>
            "Replace with AES-256-GCM. DES/3DES are deprecated.".to_string(),
        "RC4 Usage" =>
            "Replace with AES-256-GCM or ChaCha20-Poly1305. RC4 is broken.".to_string(),
        "RSA-1024" =>
            "Upgrade to RSA-4096 minimum, or migrate to ML-KEM for quantum resistance.".to_string(),
        "Database Connection String" =>
            "Remove credentials from code. Use environment variables or secrets manager.".to_string(),
        "Password in Config" =>
            "Remove hardcoded passwords. Use vault or environment variables.".to_string(),
        _ =>
            "Review and remediate according to organizational security policy.".to_string(),
    }
}
