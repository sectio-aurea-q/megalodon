use colored::*;
use crate::core::types::*;
use std::process::Command;

pub async fn run_tls_scan(
    target: &str,
    port: u16,
    _chain: bool,
    _format: &str,
    verbose: bool,
) -> Result<usize, String> {
    println!("{}", "  🌐 MEGALODON TLS Scan Module".cyan().bold());
    println!("  {}", "─".repeat(50).dimmed());

    let hosts: Vec<&str> = target.split(',').map(|s| s.trim()).collect();
    let mut total_findings = 0;

    for host in &hosts {
        println!("  {} Scanning {}:{}", "▸".cyan(), host, port);

        let mut scan_result = ScanResult::new(Module::TlsScan, format!("{}:{}", host, port));

        // Use openssl s_client for TLS analysis (available on most systems)
        match analyze_with_openssl(host, port, verbose) {
            Ok(findings) => {
                for finding in findings {
                    scan_result.add_finding(finding);
                }
            }
            Err(e) => {
                println!("  {} Analysis failed: {}", "✗".red(), e);
                scan_result.add_finding(Finding::new(
                    Module::TlsScan,
                    Severity::Info,
                    format!("TLS scan failed: {}", host),
                    format!("Could not analyze TLS: {}", e),
                    format!("{}:{}", host, port),
                    "Verify host is reachable and TLS is configured.",
                ));
            }
        }

        scan_result.complete();
        total_findings += scan_result.findings.len();

        for finding in &scan_result.findings {
            println!("  {} [{}] {}",
                finding.severity.color_str(),
                finding.id.dimmed(),
                finding.title.bold()
            );
            if verbose {
                println!("    {}", finding.description);
            }
        }
    }

    Ok(total_findings)
}

fn analyze_with_openssl(host: &str, port: u16, verbose: bool) -> Result<Vec<Finding>, String> {
    let mut findings = Vec::new();
    let addr = format!("{}:{}", host, port);

    // Get certificate and connection info via openssl
    let output = Command::new("openssl")
        .args(["s_client", "-connect", &addr, "-servername", host, "-brief"])
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| format!("openssl not available: {}", e))?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let combined = format!("{}\n{}", stdout, stderr);

    if verbose {
        println!("    {}", combined.dimmed());
    }

    // Check TLS version
    if combined.contains("TLSv1.3") {
        println!("    Protocol: {}", "TLS 1.3 ✓".green());
    } else if combined.contains("TLSv1.2") {
        println!("    Protocol: {}", "TLS 1.2".yellow());
        findings.push(Finding::new(
            Module::TlsScan,
            Severity::Low,
            format!("TLS 1.2 on {}", host),
            "TLS 1.2 is acceptable but TLS 1.3 is recommended for forward secrecy.",
            &addr,
            "Upgrade to TLS 1.3.",
        ));
    } else if combined.contains("TLSv1.1") || combined.contains("TLSv1.0") || combined.contains("SSLv3") {
        findings.push(Finding::new(
            Module::TlsScan,
            Severity::Critical,
            format!("Deprecated TLS version on {}", host),
            "Server supports deprecated TLS/SSL version. Vulnerable to known attacks.",
            &addr,
            "Disable TLS 1.0, 1.1, and SSLv3. Use TLS 1.3 only.",
        ));
    }

    // Check cipher suite
    for line in combined.lines() {
        if line.contains("Cipher") || line.contains("cipher") {
            let cipher_info = line.trim();
            if verbose {
                println!("    Cipher: {}", cipher_info.cyan());
            }
            if cipher_info.contains("RC4") || cipher_info.contains("DES") || cipher_info.contains("NULL") {
                findings.push(Finding::new(
                    Module::TlsScan,
                    Severity::Critical,
                    format!("Weak cipher suite on {}", host),
                    format!("Weak cipher negotiated: {}", cipher_info),
                    &addr,
                    "Disable weak cipher suites. Use AES-GCM or ChaCha20-Poly1305.",
                ));
            }
            if cipher_info.contains("CBC") {
                findings.push(Finding::new(
                    Module::TlsScan,
                    Severity::Medium,
                    format!("CBC mode cipher on {}", host),
                    "CBC cipher suites are vulnerable to padding oracle attacks (POODLE, Lucky13).",
                    &addr,
                    "Prefer AEAD cipher suites (GCM, ChaCha20-Poly1305).",
                ));
            }
        }
    }

    // Check for RSA key exchange (no forward secrecy, quantum vulnerable)
    if combined.contains("RSA") && !combined.contains("ECDHE") && !combined.contains("DHE") {
        findings.push(Finding::new(
            Module::TlsScan,
            Severity::High,
            format!("No forward secrecy on {}", host),
            "RSA key exchange without ECDHE/DHE provides no forward secrecy.",
            &addr,
            "Enable ECDHE or DHE key exchange for forward secrecy.",
        ).with_quantum_flag());
    }

    // Also get certificate details
    let cert_output = Command::new("openssl")
        .args(["s_client", "-connect", &addr, "-servername", host])
        .stdin(std::process::Stdio::null())
        .output();

    if let Ok(cert_out) = cert_output {
        let cert_text = String::from_utf8_lossy(&cert_out.stdout);

        // Extract and check certificate with x509
        if cert_text.contains("-----BEGIN CERTIFICATE-----") {
            let cert_check = Command::new("sh")
                .args(["-c", &format!(
                    "echo '' | openssl s_client -connect {} -servername {} 2>/dev/null | openssl x509 -noout -dates -subject -issuer -text 2>/dev/null",
                    addr, host
                )])
                .output();

            if let Ok(x509_out) = cert_check {
                let x509_text = String::from_utf8_lossy(&x509_out.stdout);

                // Check key size
                if x509_text.contains("RSA Public-Key: (1024 bit)") || x509_text.contains("Public-Key: (1024 bit)") {
                    findings.push(Finding::new(
                        Module::TlsScan,
                        Severity::Critical,
                        format!("Weak RSA key (1024-bit) on {}", host),
                        "Certificate uses 1024-bit RSA key. Factorable with sufficient resources.",
                        &addr,
                        "Reissue with RSA-4096 or ECDSA P-384.",
                    ).with_quantum_flag());
                } else if x509_text.contains("RSA Public-Key: (2048 bit)") || x509_text.contains("Public-Key: (2048 bit)") {
                    findings.push(Finding::new(
                        Module::TlsScan,
                        Severity::Low,
                        format!("RSA-2048 certificate on {}", host),
                        "RSA-2048 is acceptable but RSA-4096 or ECDSA recommended. Quantum vulnerable.",
                        &addr,
                        "Consider upgrading to RSA-4096 or ECDSA. Plan post-quantum migration.",
                    ).with_quantum_flag());
                }

                // Check for SHA-1 signature
                if x509_text.contains("sha1WithRSAEncryption") || x509_text.contains("sha1") {
                    findings.push(Finding::new(
                        Module::TlsScan,
                        Severity::High,
                        format!("SHA-1 certificate on {}", host),
                        "Certificate signed with SHA-1. Collision attacks demonstrated since 2017.",
                        &addr,
                        "Reissue certificate with SHA-256 or SHA-384 signature.",
                    ));
                }

                // Check expiry
                for line in x509_text.lines() {
                    if line.contains("notAfter") {
                        println!("    Expiry: {}", line.trim().cyan());
                    }
                }
            }
        }
    }

    if findings.is_empty() {
        println!("    {} No issues detected", "✅".to_string().as_str());
    }

    Ok(findings)
}
