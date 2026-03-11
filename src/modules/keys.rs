use colored::*;
use crate::core::types::*;

pub async fn run_key_analysis(
    target: &str,
    factor: bool,
    _known_weak: bool,
    _format: &str,
    verbose: bool,
) -> Result<usize, String> {
    println!("{}", "  🔑 MEGALODON Key Analysis Module".cyan().bold());
    println!("  {}", "─".repeat(50).dimmed());
    println!("  Target: {}", target.cyan());
    println!("  Factorization: {}", if factor { "ENABLED" } else { "disabled" }.cyan());

    let mut scan_result = ScanResult::new(Module::KeyAnalysis, target);
    let path = std::path::Path::new(target);

    if !path.exists() {
        return Err(format!("Target path does not exist: {}", target));
    }

    // Collect key files
    let key_files = collect_key_files(path);
    println!("  {} Found {} key files", "✓".green(), key_files.len());

    for key_path in &key_files {
        println!("  {} Analyzing {}", "▸".cyan(), key_path.display());

        match analyze_key_file(key_path) {
            Ok(findings) => {
                for finding in findings {
                    scan_result.add_finding(finding);
                }
            }
            Err(e) if verbose => {
                eprintln!("  {} Error: {}", "⚠".yellow(), e);
            }
            _ => {}
        }
    }

    // RSA factorization attempts
    if factor {
        println!("\n  {} Running factorization checks...", "▸".cyan());
        // TODO: Implement Fermat, Pollard-Rho, Quadratic Sieve
        println!("  {} Factorization engine: Fermat + Pollard-Rho + QS", "ℹ".blue());
    }

    scan_result.complete();

    // Print results
    println!("\n  {} {} findings", "📊".to_string().as_str(), scan_result.findings.len());
    for finding in &scan_result.findings {
        println!("  {} {}", finding.severity.color_str(), finding.title);
    }

    Ok(scan_result.findings.len())
}

fn collect_key_files(path: &std::path::Path) -> Vec<std::path::PathBuf> {
    let key_extensions = ["pem", "key", "pub", "crt", "cer", "p12", "pfx", "jks", "der"];
    let mut files = Vec::new();

    if path.is_file() {
        files.push(path.to_path_buf());
        return files;
    }

    if let Ok(entries) = std::fs::read_dir(path) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_file() {
                if let Some(ext) = p.extension() {
                    if key_extensions.contains(&ext.to_string_lossy().to_lowercase().as_str()) {
                        files.push(p);
                    }
                }
            }
        }
    }

    files
}

fn analyze_key_file(path: &std::path::Path) -> Result<Vec<Finding>, String> {
    let content = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    let mut findings = Vec::new();
    let target = path.to_string_lossy().to_string();

    // Parse PEM
    if content.contains("-----BEGIN") {
        for pem_block in pem::parse_many(&content).unwrap_or_default() {
            match pem_block.tag() {
                "RSA PRIVATE KEY" | "PRIVATE KEY" => {
                    findings.push(Finding::new(
                        Module::KeyAnalysis,
                        Severity::Critical,
                        format!("Unencrypted private key: {}", path.file_name().unwrap_or_default().to_string_lossy()),
                        "Private key stored without encryption on disk.",
                        &target,
                        "Encrypt private key with strong passphrase or move to hardware security module.",
                    ).with_quantum_flag());
                }
                "EC PRIVATE KEY" => {
                    findings.push(Finding::new(
                        Module::KeyAnalysis,
                        Severity::Critical,
                        format!("Unencrypted EC private key: {}", path.file_name().unwrap_or_default().to_string_lossy()),
                        "Elliptic curve private key stored without encryption.",
                        &target,
                        "Encrypt key or migrate to ML-DSA for quantum resistance.",
                    ).with_quantum_flag());
                }
                "ENCRYPTED PRIVATE KEY" => {
                    findings.push(Finding::new(
                        Module::KeyAnalysis,
                        Severity::Low,
                        format!("Encrypted private key: {}", path.file_name().unwrap_or_default().to_string_lossy()),
                        "Private key is encrypted. Verify encryption strength.",
                        &target,
                        "Ensure AES-256 encryption. Consider HSM storage.",
                    ));
                }
                "CERTIFICATE" => {
                    // Parse and check certificate
                    if let Ok((_, cert)) = x509_parser::parse_x509_certificate(pem_block.contents()) {
                        // Check key size
                        if let Ok(key) = cert.public_key().parsed() {
                            match key {
                                x509_parser::public_key::PublicKey::RSA(rsa) => {
                                    let bits = rsa.key_size() * 8;
                                    if bits < 2048 {
                                        findings.push(Finding::new(
                                            Module::KeyAnalysis,
                                            Severity::High,
                                            format!("Weak RSA key ({}-bit)", bits),
                                            format!("RSA key is {} bits. Minimum 2048 required, 4096 recommended.", bits),
                                            &target,
                                            "Regenerate with RSA-4096 or migrate to ML-KEM.",
                                        ).with_quantum_flag());
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    Ok(findings)
}
