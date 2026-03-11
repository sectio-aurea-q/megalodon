use colored::*;
use crate::core::types::*;
use crate::core::scoring::*;

pub async fn generate_report(
    input: &str,
    format: &str,
    org: Option<&str>,
) -> Result<usize, String> {
    println!("{}", "  📊 MEGALODON Report Generator".cyan().bold());
    println!("  {}", "─".repeat(50).dimmed());
    println!("  Input:  {}", input.cyan());
    println!("  Format: {}", format.cyan());

    if let Some(org_name) = org {
        println!("  Org:    {}", org_name.cyan());
    }

    // Load scan results from JSON
    let content = std::fs::read_to_string(input)
        .map_err(|e| format!("Failed to read input: {}", e))?;

    let scan_result: ScanResult = serde_json::from_str(&content)
        .map_err(|e| format!("Failed to parse scan results: {}", e))?;

    let org_risk = RiskScorer::calculate_org_risk(&[scan_result.clone()]);

    match format {
        "html" => generate_html_report(&scan_result, &org_risk, org)?,
        "json" => generate_json_report(&scan_result, &org_risk)?,
        "markdown" => generate_markdown_report(&scan_result, &org_risk, org)?,
        _ => return Err(format!("Unsupported format: {}", format)),
    }

    Ok(scan_result.findings.len())
}

fn generate_html_report(result: &ScanResult, risk: &OrgRiskReport, org: Option<&str>) -> Result<(), String> {
    let org_name = org.unwrap_or("Organization");
    let html = format!(r#"<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>MEGALODON Security Report - {org}</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{ font-family: 'SF Mono', 'Fira Code', monospace; background: #0a0e1a; color: #e0e6ed; }}
        .header {{ background: linear-gradient(135deg, #0a1628, #0d2137); padding: 40px; border-bottom: 2px solid #00d4ff; }}
        .header h1 {{ color: #00d4ff; font-size: 2em; }}
        .header .subtitle {{ color: #667788; margin-top: 8px; }}
        .score-card {{ display: flex; gap: 20px; padding: 30px; flex-wrap: wrap; }}
        .score {{ background: #111827; border: 1px solid #1e3a5f; border-radius: 12px; padding: 24px; flex: 1; min-width: 200px; }}
        .score .value {{ font-size: 2.5em; font-weight: bold; }}
        .score .label {{ color: #667788; margin-top: 4px; }}
        .critical {{ color: #ff4444; }}
        .high {{ color: #ff8844; }}
        .medium {{ color: #ffbb44; }}
        .low {{ color: #44bb44; }}
        .findings {{ padding: 30px; }}
        .finding {{ background: #111827; border: 1px solid #1e3a5f; border-radius: 8px; padding: 20px; margin-bottom: 12px; }}
        .finding .title {{ font-weight: bold; font-size: 1.1em; }}
        .finding .meta {{ color: #667788; margin-top: 8px; font-size: 0.9em; }}
        .badge {{ display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 0.8em; font-weight: bold; }}
        .badge-critical {{ background: #ff4444; color: white; }}
        .badge-high {{ background: #ff8844; color: white; }}
        .badge-medium {{ background: #ffbb44; color: black; }}
        .badge-low {{ background: #44bb44; color: white; }}
        .badge-info {{ background: #4488ff; color: white; }}
        .quantum {{ color: #00d4ff; }}
        .footer {{ padding: 30px; text-align: center; color: #334455; border-top: 1px solid #1e3a5f; }}
    </style>
</head>
<body>
    <div class="header">
        <h1>🦈 MEGALODON Security Report</h1>
        <div class="subtitle">{org} | Generated {date}</div>
    </div>
    <div class="score-card">
        <div class="score">
            <div class="value critical">{score:.1}</div>
            <div class="label">Risk Score (0-10)</div>
        </div>
        <div class="score">
            <div class="value">{total}</div>
            <div class="label">Total Findings</div>
        </div>
        <div class="score">
            <div class="value critical">{critical}</div>
            <div class="label">Critical</div>
        </div>
        <div class="score">
            <div class="value high">{high}</div>
            <div class="label">High</div>
        </div>
        <div class="score">
            <div class="value quantum">{quantum}</div>
            <div class="label">Quantum Vulnerable</div>
        </div>
        <div class="score">
            <div class="value">{qgrade}</div>
            <div class="label">Quantum Readiness</div>
        </div>
    </div>
    <div class="findings">
        <h2 style="color: #00d4ff; margin-bottom: 20px;">Findings</h2>
        {findings_html}
    </div>
    <div class="footer">
        MEGALODON Automated Cryptographic Risk Platform | sectio-aurea-q | v0.1.0
    </div>
</body>
</html>"#,
        org = org_name,
        date = chrono::Utc::now().format("%Y-%m-%d %H:%M UTC"),
        score = risk.overall_score,
        total = risk.total_findings,
        critical = risk.critical_findings,
        high = risk.high_findings,
        quantum = risk.quantum_vulnerable,
        qgrade = risk.quantum_readiness,
        findings_html = result.findings.iter().map(|f| {
            let badge_class = match f.severity {
                Severity::Critical => "badge-critical",
                Severity::High => "badge-high",
                Severity::Medium => "badge-medium",
                Severity::Low => "badge-low",
                Severity::Info => "badge-info",
            };
            format!(r#"<div class="finding">
                <span class="badge {badge}">{severity:?}</span>
                {quantum_badge}
                <span class="title"> {title}</span>
                <div class="meta">Target: {target}</div>
                <div style="margin-top:8px">{desc}</div>
                <div style="margin-top:8px;color:#44bb44">→ {rec}</div>
            </div>"#,
                badge = badge_class,
                severity = f.severity,
                title = f.title,
                target = f.target,
                desc = f.description,
                rec = f.recommendation,
                quantum_badge = if f.quantum_relevant { "<span class=\"quantum\">⚛ QUANTUM</span>" } else { "" },
            )
        }).collect::<Vec<_>>().join("\n")
    );

    let output_path = "megalodon-report.html";
    std::fs::write(output_path, html).map_err(|e| e.to_string())?;
    println!("  {} Report saved: {}", "✓".green(), output_path);

    Ok(())
}

fn generate_json_report(result: &ScanResult, _risk: &OrgRiskReport) -> Result<(), String> {
    let json = serde_json::to_string_pretty(result).map_err(|e| e.to_string())?;
    let output_path = "megalodon-report.json";
    std::fs::write(output_path, json).map_err(|e| e.to_string())?;
    println!("  {} Report saved: {}", "✓".green(), output_path);
    Ok(())
}

fn generate_markdown_report(result: &ScanResult, risk: &OrgRiskReport, org: Option<&str>) -> Result<(), String> {
    let org_name = org.unwrap_or("Organization");
    let mut md = format!("# 🦈 MEGALODON Security Report\n\n**{}** | {}\n\n", org_name, chrono::Utc::now().format("%Y-%m-%d"));
    md += &format!("## Risk Summary\n\n- **Risk Score:** {:.1}/10\n- **Total Findings:** {}\n- **Critical:** {}\n- **Quantum Vulnerable:** {}\n- **Quantum Readiness:** {}\n\n",
        risk.overall_score, risk.total_findings, risk.critical_findings, risk.quantum_vulnerable, risk.quantum_readiness);

    md += "## Findings\n\n";
    for f in &result.findings {
        md += &format!("### [{:?}] {}\n\n**Target:** {}\n\n{}\n\n**Recommendation:** {}\n\n---\n\n",
            f.severity, f.title, f.target, f.description, f.recommendation);
    }

    md += "\n---\n*MEGALODON Automated Cryptographic Risk Platform | sectio-aurea-q*\n";

    let output_path = "megalodon-report.md";
    std::fs::write(output_path, md).map_err(|e| e.to_string())?;
    println!("  {} Report saved: {}", "✓".green(), output_path);
    Ok(())
}
