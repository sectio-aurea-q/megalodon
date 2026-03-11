use crate::core::types::{Finding, Severity, ScanResult};

// ============================================================================
// MEGALODON Risk Scoring Engine
// ============================================================================
// Score 0-10 based on CVSS-aligned methodology
// Factors: severity distribution, quantum exposure, secret types, count
// ============================================================================

pub struct RiskScorer;

impl RiskScorer {
    /// Calculate overall risk score for an organization based on all scan results
    pub fn calculate_org_risk(results: &[ScanResult]) -> OrgRiskReport {
        let all_findings: Vec<&Finding> = results.iter()
            .flat_map(|r| r.findings.iter())
            .collect();

        let total = all_findings.len();
        let critical = all_findings.iter().filter(|f| f.severity == Severity::Critical).count();
        let high = all_findings.iter().filter(|f| f.severity == Severity::High).count();
        let medium = all_findings.iter().filter(|f| f.severity == Severity::Medium).count();
        let quantum_vuln = all_findings.iter().filter(|f| f.quantum_relevant).count();

        // Weighted score calculation
        let severity_score = if total == 0 {
            0.0
        } else {
            let weighted_sum = (critical as f64 * 10.0)
                + (high as f64 * 7.5)
                + (medium as f64 * 5.0);
            (weighted_sum / total as f64).min(10.0)
        };

        // Quantum readiness penalty
        let quantum_penalty = if total > 0 {
            (quantum_vuln as f64 / total as f64) * 2.0
        } else {
            0.0
        };

        // Volume penalty (more findings = worse)
        let volume_penalty = (total as f64 / 10.0).min(2.0);

        let final_score = (severity_score + quantum_penalty + volume_penalty).min(10.0);

        OrgRiskReport {
            overall_score: final_score,
            total_findings: total,
            critical_findings: critical,
            high_findings: high,
            medium_findings: medium,
            quantum_vulnerable: quantum_vuln,
            quantum_readiness: Self::quantum_readiness_grade(quantum_vuln, total),
            risk_rating: Self::rating_from_score(final_score).to_string(),
            top_recommendations: Self::generate_recommendations(&all_findings),
        }
    }

    fn quantum_readiness_grade(quantum_vuln: usize, total: usize) -> String {
        if total == 0 {
            return "A+ (No findings)".to_string();
        }
        let ratio = quantum_vuln as f64 / total as f64;
        match ratio {
            r if r == 0.0 => "A (Quantum-ready)".to_string(),
            r if r < 0.1 => "B (Mostly ready)".to_string(),
            r if r < 0.3 => "C (Partial exposure)".to_string(),
            r if r < 0.5 => "D (Significant exposure)".to_string(),
            _ => "F (Critical quantum risk)".to_string(),
        }
    }

    fn rating_from_score(score: f64) -> &'static str {
        match score as u32 {
            0 => "SECURE",
            1..=3 => "LOW RISK",
            4..=6 => "MODERATE RISK",
            7..=8 => "HIGH RISK",
            _ => "CRITICAL RISK",
        }
    }

    fn generate_recommendations(findings: &[&Finding]) -> Vec<String> {
        let mut recs = Vec::new();

        let has_quantum = findings.iter().any(|f| f.quantum_relevant);
        let has_memory = findings.iter().any(|f| f.module == crate::core::types::Module::MemoryScan);
        let has_weak_algo = findings.iter().any(|f| {
            f.title.contains("MD5") || f.title.contains("SHA-1") || f.title.contains("DES") || f.title.contains("RC4")
        });

        if has_quantum {
            recs.push("BEGIN POST-QUANTUM MIGRATION: Inventory all RSA/ECC keys and plan migration to ML-KEM/ML-DSA.".to_string());
        }
        if has_memory {
            recs.push("IMPLEMENT MEMORY ZEROIZATION: All cryptographic material must be zeroed after use. Use secure allocators.".to_string());
        }
        if has_weak_algo {
            recs.push("DEPRECATE WEAK ALGORITHMS: Replace MD5/SHA-1/DES/RC4 with SHA-256+/AES-256-GCM.".to_string());
        }

        if recs.is_empty() {
            recs.push("No critical recommendations. Continue regular security assessments.".to_string());
        }

        recs
    }
}

// ============================================================================
// Organization Risk Report
// ============================================================================

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct OrgRiskReport {
    pub overall_score: f64,
    pub total_findings: usize,
    pub critical_findings: usize,
    pub high_findings: usize,
    pub medium_findings: usize,
    pub quantum_vulnerable: usize,
    pub quantum_readiness: String,
    pub risk_rating: String,
    pub top_recommendations: Vec<String>,
}
