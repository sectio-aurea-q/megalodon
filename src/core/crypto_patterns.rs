use regex::Regex;
use crate::core::types::Severity;

// ============================================================================
// Pattern Category
// ============================================================================

#[derive(Debug, Clone)]
pub struct CryptoPattern {
    pub name: &'static str,
    pub pattern: &'static str,
    pub severity: Severity,
    pub description: &'static str,
    pub quantum_relevant: bool,
}

// ============================================================================
// All known cryptographic material patterns
// Word boundaries (\b) prevent false matches inside other words
// ============================================================================

pub fn get_all_patterns() -> Vec<CryptoPattern> {
    vec![
        // === Private Keys (PEM headers are unique enough) ===
        CryptoPattern {
            name: "RSA Private Key",
            pattern: r"-----BEGIN RSA PRIVATE KEY-----",
            severity: Severity::Critical,
            description: "RSA private key found in plaintext. Vulnerable to quantum (Shor's algorithm).",
            quantum_relevant: true,
        },
        CryptoPattern {
            name: "EC Private Key",
            pattern: r"-----BEGIN EC PRIVATE KEY-----",
            severity: Severity::Critical,
            description: "Elliptic curve private key in plaintext. Vulnerable to quantum (Shor's algorithm).",
            quantum_relevant: true,
        },
        CryptoPattern {
            name: "Generic Private Key",
            pattern: r"-----BEGIN PRIVATE KEY-----",
            severity: Severity::Critical,
            description: "PKCS#8 private key found in plaintext.",
            quantum_relevant: true,
        },
        CryptoPattern {
            name: "Encrypted Private Key",
            pattern: r"-----BEGIN ENCRYPTED PRIVATE KEY-----",
            severity: Severity::Medium,
            description: "Encrypted private key found. Key is protected but presence indicates crypto material.",
            quantum_relevant: false,
        },
        CryptoPattern {
            name: "OpenSSH Private Key",
            pattern: r"-----BEGIN OPENSSH PRIVATE KEY-----",
            severity: Severity::Critical,
            description: "OpenSSH private key in plaintext.",
            quantum_relevant: true,
        },

        // === Certificates ===
        CryptoPattern {
            name: "X.509 Certificate",
            pattern: r"-----BEGIN CERTIFICATE-----",
            severity: Severity::Info,
            description: "X.509 certificate found. Check algorithm and expiry.",
            quantum_relevant: false,
        },

        // === Tokens & Credentials ===
        CryptoPattern {
            name: "AWS Access Key",
            pattern: r"\bAKIA[0-9A-Z]{16}\b",
            severity: Severity::Critical,
            description: "AWS access key ID exposed.",
            quantum_relevant: false,
        },
        CryptoPattern {
            name: "AWS Secret Key",
            pattern: r"(?i)aws_secret_access_key\s*[=:]\s*[A-Za-z0-9/+=]{40}",
            severity: Severity::Critical,
            description: "AWS secret access key exposed.",
            quantum_relevant: false,
        },
        CryptoPattern {
            name: "GitHub Token",
            pattern: r"\bgh[ps]_[A-Za-z0-9_]{36,}\b",
            severity: Severity::High,
            description: "GitHub personal access token or secret exposed.",
            quantum_relevant: false,
        },
        CryptoPattern {
            name: "Bearer Token",
            pattern: r"Bearer\s+[A-Za-z0-9\-._~+/]{20,}=*",
            severity: Severity::High,
            description: "Bearer authentication token exposed.",
            quantum_relevant: false,
        },
        CryptoPattern {
            name: "JWT Token",
            pattern: r"\beyJ[A-Za-z0-9-_]{10,}\.eyJ[A-Za-z0-9-_]{10,}\.[A-Za-z0-9-_]{10,}\b",
            severity: Severity::High,
            description: "JSON Web Token exposed. May contain sensitive claims.",
            quantum_relevant: false,
        },
        CryptoPattern {
            name: "Generic API Key",
            pattern: r#"(?i)(api[_-]?key|apikey)\s*[=:"]\s*[A-Za-z0-9]{32,}"#,
            severity: Severity::High,
            description: "API key pattern detected.",
            quantum_relevant: false,
        },

        // === Database & Encryption Keys ===
        CryptoPattern {
            name: "SQLCipher PRAGMA Key",
            pattern: r#"PRAGMA\s+key\s*=\s*["'][^"']{8,}["']"#,
            severity: Severity::Critical,
            description: "SQLCipher database encryption key exposed. Full database decryption possible.",
            quantum_relevant: false,
        },

        // === Weak/Deprecated Algorithms (in actual code, not string literals) ===
        CryptoPattern {
            name: "MD5 Usage",
            pattern: r"\b(MD5_CTX|EVP_md5|hashlib\.md5|Md5::new|md5::compute)\b",
            severity: Severity::High,
            description: "MD5 hash function usage detected. Cryptographically broken since 2004.",
            quantum_relevant: false,
        },
        CryptoPattern {
            name: "SHA-1 Usage",
            pattern: r"\b(SHA1_CTX|EVP_sha1|hashlib\.sha1|Sha1::new|sha1::compute)\b",
            severity: Severity::Medium,
            description: "SHA-1 hash function usage detected. Deprecated, collision attacks demonstrated.",
            quantum_relevant: false,
        },
        CryptoPattern {
            name: "DES/3DES Usage",
            pattern: r"\b(DES_ecb_encrypt|DES_cbc_encrypt|DES_ede3|TripleDES|DES\.new)\b",
            severity: Severity::High,
            description: "DES/3DES encryption usage detected. Deprecated and weak.",
            quantum_relevant: false,
        },
        CryptoPattern {
            name: "RC4 Usage",
            pattern: r"\b(RC4_set_key|ARC4\.new|rc4::Rc4|EVP_rc4)\b",
            severity: Severity::High,
            description: "RC4 stream cipher usage detected. Known vulnerabilities.",
            quantum_relevant: false,
        },

        // === Connection Strings & Passwords ===
        CryptoPattern {
            name: "Database Connection String",
            pattern: r"(?i)(mysql|postgres|mongodb|redis)://[^\s]+:[^\s]+@[^\s]+",
            severity: Severity::Critical,
            description: "Database connection string with credentials exposed.",
            quantum_relevant: false,
        },
        CryptoPattern {
            name: "Password in Config",
            pattern: r#"(?i)(password|passwd|pwd)\s*[=:]\s*["'][^"'\s]{8,}["']"#,
            severity: Severity::High,
            description: "Password detected in configuration or plaintext.",
            quantum_relevant: false,
        },
    ]
}

// ============================================================================
// Pattern Matcher
// ============================================================================

/// File extensions and paths that should be excluded from scanning
/// (security tool source code, test fixtures, documentation)
const EXCLUDE_PATTERNS: &[&str] = &[
    "crypto_patterns.rs",
    "scoring.rs",
    "modules/audit.rs",
    "modules/tls.rs",
    "modules/keys.rs",
    "modules/factor.rs",
    "report/mod.rs",
    "test_fixtures",
    "testdata",
    "SKILL.md",
];

pub struct PatternMatcher {
    compiled: Vec<(CryptoPattern, Regex)>,
}

impl PatternMatcher {
    pub fn new() -> Self {
        let patterns = get_all_patterns();
        let compiled = patterns
            .into_iter()
            .filter_map(|p| {
                Regex::new(p.pattern).ok().map(|r| (p, r))
            })
            .collect();
        Self { compiled }
    }

    /// Check if a file path should be excluded from scanning
    pub fn should_exclude(path: &str) -> bool {
        EXCLUDE_PATTERNS.iter().any(|p| path.contains(p))
    }

    pub fn scan_text(&self, text: &str) -> Vec<PatternMatch> {
        let mut matches = Vec::new();
        for (pattern, regex) in &self.compiled {
            for mat in regex.find_iter(text) {
                matches.push(PatternMatch {
                    pattern_name: pattern.name.to_string(),
                    severity: pattern.severity.clone(),
                    description: pattern.description.to_string(),
                    matched_text: Self::redact(mat.as_str()),
                    offset: mat.start(),
                    quantum_relevant: pattern.quantum_relevant,
                });
            }
        }
        matches
    }

    pub fn scan_bytes(&self, data: &[u8]) -> Vec<PatternMatch> {
        let text = String::from_utf8_lossy(data);
        self.scan_text(&text)
    }

    /// Redact sensitive material — show only first/last 4 chars
    fn redact(s: &str) -> String {
        if s.len() <= 12 {
            return format!("{}***", &s[..s.len().min(4)]);
        }
        let start = &s[..4];
        let end = &s[s.len() - 4..];
        format!("{}...{}", start, end)
    }
}

#[derive(Debug, Clone)]
pub struct PatternMatch {
    pub pattern_name: String,
    pub severity: Severity,
    pub description: String,
    pub matched_text: String,
    pub offset: usize,
    pub quantum_relevant: bool,
}
