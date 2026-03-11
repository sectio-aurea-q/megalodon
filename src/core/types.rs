use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU32, Ordering};

/// Global atomic counter for unique Finding IDs
static ID_COUNTER: AtomicU32 = AtomicU32::new(1);

/// Generate unique sequential ID
fn next_id(prefix: &str) -> String {
    let count = ID_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{}-{:04}", prefix, count)
}

// ============================================================================
// Severity Levels - aligned with CVSS
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn color_str(&self) -> colored::ColoredString {
        use colored::*;
        match self {
            Severity::Info => "INFO".blue(),
            Severity::Low => "LOW".green(),
            Severity::Medium => "MEDIUM".yellow(),
            Severity::High => "HIGH".red(),
            Severity::Critical => "CRITICAL".red().bold(),
        }
    }

    pub fn score(&self) -> f64 {
        match self {
            Severity::Info => 0.0,
            Severity::Low => 2.5,
            Severity::Medium => 5.0,
            Severity::High => 7.5,
            Severity::Critical => 10.0,
        }
    }
}

// ============================================================================
// Finding - single vulnerability or issue discovered
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub module: Module,
    pub severity: Severity,
    pub title: String,
    pub description: String,
    pub target: String,
    pub evidence: Option<String>,
    pub recommendation: String,
    pub cwe: Option<String>,
    pub quantum_relevant: bool,
    pub timestamp: DateTime<Utc>,
}

impl Finding {
    pub fn new(
        module: Module,
        severity: Severity,
        title: impl Into<String>,
        description: impl Into<String>,
        target: impl Into<String>,
        recommendation: impl Into<String>,
    ) -> Self {
        Self {
            id: next_id("MEG"),
            module,
            severity,
            title: title.into(),
            description: description.into(),
            target: target.into(),
            evidence: None,
            recommendation: recommendation.into(),
            cwe: None,
            quantum_relevant: false,
            timestamp: Utc::now(),
        }
    }

    pub fn with_evidence(mut self, evidence: impl Into<String>) -> Self {
        self.evidence = Some(evidence.into());
        self
    }

    pub fn with_cwe(mut self, cwe: impl Into<String>) -> Self {
        self.cwe = Some(cwe.into());
        self
    }

    pub fn with_quantum_flag(mut self) -> Self {
        self.quantum_relevant = true;
        self
    }
}

// ============================================================================
// Module identification
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum Module {
    MemoryScan,
    TimingAnalysis,
    CryptoAudit,
    TlsScan,
    KeyAnalysis,
    LatticeReduction,
    HealthCheck,
}

impl std::fmt::Display for Module {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Module::MemoryScan => write!(f, "memory-scan"),
            Module::TimingAnalysis => write!(f, "timing-analysis"),
            Module::CryptoAudit => write!(f, "crypto-audit"),
            Module::TlsScan => write!(f, "tls-scan"),
            Module::KeyAnalysis => write!(f, "key-analysis"),
            Module::LatticeReduction => write!(f, "lattice-reduction"),
            Module::HealthCheck => write!(f, "health-check"),
        }
    }
}

// ============================================================================
// Scan Result - aggregated output from any module
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanResult {
    pub scan_id: String,
    pub module: Module,
    pub target: String,
    pub started_at: DateTime<Utc>,
    pub completed_at: Option<DateTime<Utc>>,
    pub findings: Vec<Finding>,
    pub risk_score: f64,
    pub metadata: ScanMetadata,
}

impl ScanResult {
    pub fn new(module: Module, target: impl Into<String>) -> Self {
        Self {
            scan_id: next_id("SCAN"),
            module,
            target: target.into(),
            started_at: Utc::now(),
            completed_at: None,
            findings: Vec::new(),
            risk_score: 0.0,
            metadata: ScanMetadata::default(),
        }
    }

    pub fn add_finding(&mut self, finding: Finding) {
        self.findings.push(finding);
        self.recalculate_risk();
    }

    pub fn complete(&mut self) {
        self.completed_at = Some(Utc::now());
        self.recalculate_risk();
    }

    fn recalculate_risk(&mut self) {
        if self.findings.is_empty() {
            self.risk_score = 0.0;
            return;
        }
        let max_score = self.findings.iter()
            .map(|f| f.severity.score())
            .fold(0.0_f64, f64::max);
        let avg_score: f64 = self.findings.iter()
            .map(|f| f.severity.score())
            .sum::<f64>() / self.findings.len() as f64;
        self.risk_score = (max_score * 0.6 + avg_score * 0.4).min(10.0);
    }

    pub fn risk_rating(&self) -> &str {
        match self.risk_score as u32 {
            0 => "SECURE",
            1..=3 => "LOW RISK",
            4..=6 => "MODERATE RISK",
            7..=8 => "HIGH RISK",
            _ => "CRITICAL RISK",
        }
    }
}

// ============================================================================
// Scan Metadata
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ScanMetadata {
    pub platform: String,
    pub arch: String,
    pub megalodon_version: String,
    pub scan_duration_ms: u64,
    pub items_scanned: u64,
    pub items_flagged: u64,
}
