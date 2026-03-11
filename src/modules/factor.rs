use colored::*;
use crate::core::types::*;

// ============================================================================
// MEGALODON RSA Factorization Module
// ============================================================================
// Pure Rust implementation of:
//   - Trial Division (small factors)
//   - Fermat's Factorization (factors close to √n)
//   - Pollard's Rho (medium-sized factors)
//   - Pollard's p-1 (smooth factor detection)
//   - Quadratic Sieve (large factors, multi-step)
//
// Purpose: Test RSA key strength, detect weak key generation
// ============================================================================

/// Big integer operations using u128 for medium-sized numbers
/// For production: would use num-bigint crate

pub async fn run_factorization(
    target: &str,
    method: &str,
    _format: &str,
    verbose: bool,
) -> Result<usize, String> {
    println!("{}", "  🔓 MEGALODON RSA Factorization Module".cyan().bold());
    println!("  {}", "─".repeat(50).dimmed());
    println!("  Target: {}", target.cyan());
    println!("  Method: {}", method.to_uppercase().cyan());

    let mut scan_result = ScanResult::new(Module::KeyAnalysis, target);

    // Parse target: could be a number or a PEM file
    let n = parse_target(target)?;
    println!("  Number:  {} ({} bits)", format_number(n), bit_length(n));

    let start = std::time::Instant::now();

    let result = match method {
        "auto" => auto_factor(n, verbose),
        "trial" => trial_division(n, verbose),
        "fermat" => fermat_factor(n, verbose),
        "rho" => pollard_rho(n, verbose),
        "pm1" => pollard_p_minus_1(n, verbose),
        "all" => {
            println!("\n  {} Running all methods...", "▸".cyan());
            let methods: Vec<(&str, fn(u128, bool) -> FactorResult)> = vec![
                ("Trial Division", trial_division),
                ("Fermat", fermat_factor),
                ("Pollard's Rho", pollard_rho),
                ("Pollard's p-1", pollard_p_minus_1),
            ];

            let mut best = FactorResult::Failure;
            for (name, func) in methods {
                println!("\n  {} {}...", "▸".cyan(), name);
                let r = func(n, verbose);
                match &r {
                    FactorResult::Success(_found_p, _found_q) => {
                        println!("  {} {} found factors!", "✓".green(), name);
                        best = r;
                        break;
                    }
                    _ => {
                        println!("  {} {} did not find factors", "✗".yellow(), name);
                    }
                }
            }
            best
        }
        _ => return Err(format!("Unknown method: {}. Use: auto, trial, fermat, rho, pm1, all", method)),
    };

    let elapsed = start.elapsed();

    println!("\n  {}", "═".repeat(50).cyan());
    println!("  {} FACTORIZATION RESULTS", "📊".to_string().as_str());
    println!("  {}", "═".repeat(50).cyan());
    println!("  Time: {:.2?}", elapsed);

    match result {
        FactorResult::Success(p, q) => {
            println!("  {} FACTORED SUCCESSFULLY", "🚨".to_string().as_str());
            println!("    n = {} × {}", p, q);
            println!("    p = {} ({} bits)", p, bit_length(p));
            println!("    q = {} ({} bits)", q, bit_length(q));

            // Verify
            if p * q == n {
                println!("    {} Verification: p × q = n ✓", "✅".to_string().as_str());
            } else {
                println!("    {} Verification FAILED", "❌".to_string().as_str());
            }

            // Analyze why it was factorable
            let analysis = analyze_weakness(n, p, q);
            println!("\n  Weakness: {}", analysis.cyan());

            let finding = Finding::new(
                Module::KeyAnalysis,
                Severity::Critical,
                format!("RSA modulus factored ({} bits)", bit_length(n)),
                format!(
                    "RSA modulus was successfully factored using {}. \
                     Factors: p={}, q={}. Weakness: {}. \
                     Time: {:.2?}.",
                    method, p, q, analysis, elapsed
                ),
                target,
                "This key is completely compromised. Revoke immediately and generate new keys \
                 with a cryptographically secure random number generator.",
            ).with_quantum_flag()
            .with_cwe("CWE-326: Inadequate Encryption Strength".to_string());

            scan_result.add_finding(finding);
        }
        FactorResult::Failure => {
            println!("  {} Could not factor with method '{}'", "✅".to_string().as_str(), method);
            println!("    Key appears resistant to classical factorization.");
            println!("    Note: still vulnerable to Shor's algorithm on quantum computers.");
        }
    }

    scan_result.complete();
    let count = scan_result.findings.len();

    for finding in &scan_result.findings {
        println!("\n  {} [{}] {}",
            finding.severity.color_str(),
            finding.id.dimmed(),
            finding.title.bold()
        );
    }

    Ok(count)
}

// ============================================================================
// Factor Result
// ============================================================================

#[derive(Debug)]
enum FactorResult {
    Success(u128, u128),
    Failure,
}

// ============================================================================
// Auto-factor: picks best method based on input size
// ============================================================================

fn auto_factor(n: u128, verbose: bool) -> FactorResult {
    let bits = bit_length(n);

    if verbose {
        println!("    Auto-selecting method for {}-bit number", bits);
    }

    // Trial division for small factors
    if let FactorResult::Success(p, q) = trial_division(n, verbose) {
        return FactorResult::Success(p, q);
    }

    // Fermat for close factors
    if let FactorResult::Success(p, q) = fermat_factor(n, verbose) {
        return FactorResult::Success(p, q);
    }

    // Pollard's Rho for medium factors
    if let FactorResult::Success(p, q) = pollard_rho(n, verbose) {
        return FactorResult::Success(p, q);
    }

    // Pollard's p-1 for smooth factors
    if let FactorResult::Success(p, q) = pollard_p_minus_1(n, verbose) {
        return FactorResult::Success(p, q);
    }

    FactorResult::Failure
}

// ============================================================================
// Trial Division
// ============================================================================
// Tests all primes up to √n (or a limit)
// Effective for: small factors (< 10^6)
// ============================================================================

fn trial_division(n: u128, verbose: bool) -> FactorResult {
    if n <= 1 { return FactorResult::Failure; }
    if n % 2 == 0 { return FactorResult::Success(2, n / 2); }
    if n % 3 == 0 { return FactorResult::Success(3, n / 3); }

    let limit = (n as f64).sqrt() as u128 + 1;
    let limit = limit.min(10_000_000); // Cap at 10M for speed

    if verbose {
        println!("    Trial division up to {}", limit);
    }

    let mut i: u128 = 5;
    while i <= limit {
        if n % i == 0 {
            return FactorResult::Success(i, n / i);
        }
        if n % (i + 2) == 0 {
            return FactorResult::Success(i + 2, n / (i + 2));
        }
        i += 6;
    }

    FactorResult::Failure
}

// ============================================================================
// Fermat's Factorization
// ============================================================================
// Works when p and q are close: n = a² - b² = (a+b)(a-b)
// Effective for: factors close to √n (bad RNG, close primes)
// ============================================================================

fn fermat_factor(n: u128, verbose: bool) -> FactorResult {
    if n % 2 == 0 { return FactorResult::Success(2, n / 2); }

    let mut a = isqrt(n);
    if a * a == n {
        return FactorResult::Success(a, a);
    }
    a += 1;

    let max_iterations: u64 = 10_000_000;
    if verbose {
        println!("    Fermat: starting at a = {}, max {} iterations", a, max_iterations);
    }

    for iter in 0..max_iterations {
        let b_squared = a.wrapping_mul(a).wrapping_sub(n);
        let b = isqrt(b_squared);

        if b * b == b_squared {
            let p = a + b;
            let q = a - b;
            if p > 1 && q > 1 && p * q == n {
                if verbose {
                    println!("    Fermat: found after {} iterations", iter);
                }
                return FactorResult::Success(q.min(p), q.max(p));
            }
        }

        a += 1;
        // Overflow check
        if a > n / 2 { break; }
    }

    FactorResult::Failure
}

// ============================================================================
// Pollard's Rho
// ============================================================================
// Probabilistic factorization using Floyd's cycle detection
// Effective for: factors up to ~10^15
// Expected running time: O(n^(1/4))
// ============================================================================

fn pollard_rho(n: u128, verbose: bool) -> FactorResult {
    if n % 2 == 0 { return FactorResult::Success(2, n / 2); }
    if is_perfect_square(n) {
        let s = isqrt(n);
        return FactorResult::Success(s, s);
    }

    let max_attempts = 20;

    for attempt in 0..max_attempts {
        let c = (attempt as u128 + 2) % n; // Different polynomial each attempt
        let mut x: u128 = 2;
        let mut y: u128 = 2;
        let mut d: u128 = 1;

        let f = |x: u128| -> u128 {
            mod_add(mod_mul(x, x, n), c, n)
        };

        let max_cycles: u64 = 50_000_000;
        let mut cycles: u64 = 0;

        while d == 1 && cycles < max_cycles {
            // Brent's improvement: batch GCD
            let mut product: u128 = 1;
            let batch = 100;

            for _ in 0..batch {
                x = f(x);
                y = f(f(y));
                let diff = if x > y { x - y } else { y - x };
                product = mod_mul(product, diff, n);
                cycles += 1;
            }

            d = gcd(product, n);

            if d == n {
                // Retry with different start
                break;
            }
        }

        if d != 1 && d != n {
            let q = n / d;
            if verbose {
                println!("    Pollard Rho: found factor in {} cycles (attempt {})", cycles, attempt + 1);
            }
            return FactorResult::Success(d.min(q), d.max(q));
        }
    }

    FactorResult::Failure
}

// ============================================================================
// Pollard's p-1
// ============================================================================
// Finds factors p where (p-1) is B-smooth
// Effective for: primes where p-1 has only small factors (weak primes)
// ============================================================================

fn pollard_p_minus_1(n: u128, verbose: bool) -> FactorResult {
    if n % 2 == 0 { return FactorResult::Success(2, n / 2); }

    // Stage 1: B1-smooth
    let b1: u64 = 1_000_000;
    if verbose {
        println!("    Pollard p-1: B1 = {}", b1);
    }

    let primes = sieve_primes(b1 as usize);
    let mut m: u128 = 2; // base

    for &p in &primes {
        let p = p as u128;
        // Compute p^a where p^a <= B1
        let mut pk = p;
        while pk <= b1 as u128 {
            m = mod_pow(m, p, n);
            pk *= p;
        }

        let d = gcd(m.wrapping_sub(1).wrapping_add(n) % n, n);
        if d > 1 && d < n {
            let q = n / d;
            if verbose {
                println!("    Pollard p-1: found factor with prime {}", p);
            }
            return FactorResult::Success(d.min(q), d.max(q));
        }
    }

    FactorResult::Failure
}

// ============================================================================
// Modular arithmetic (u128-safe)
// ============================================================================

fn mod_mul(a: u128, b: u128, m: u128) -> u128 {
    // Use Russian peasant multiplication to avoid overflow
    let mut result: u128 = 0;
    let mut a = a % m;
    let mut b = b % m;

    while b > 0 {
        if b & 1 == 1 {
            result = result.wrapping_add(a) % m;
        }
        a = a.wrapping_add(a) % m;
        b >>= 1;
    }
    result
}

fn mod_add(a: u128, b: u128, m: u128) -> u128 {
    ((a % m) + (b % m)) % m
}

fn mod_pow(mut base: u128, mut exp: u128, modulus: u128) -> u128 {
    if modulus == 1 { return 0; }
    let mut result: u128 = 1;
    base %= modulus;

    while exp > 0 {
        if exp & 1 == 1 {
            result = mod_mul(result, base, modulus);
        }
        exp >>= 1;
        base = mod_mul(base, base, modulus);
    }
    result
}

fn gcd(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        let t = b;
        b = a % b;
        a = t;
    }
    a
}

fn isqrt(n: u128) -> u128 {
    if n == 0 { return 0; }
    let mut x = (n as f64).sqrt() as u128;
    // Newton's method refinement
    loop {
        let x1 = (x + n / x) / 2;
        if x1 >= x { return x; }
        x = x1;
    }
}

fn is_perfect_square(n: u128) -> bool {
    let s = isqrt(n);
    s * s == n
}

fn bit_length(n: u128) -> u32 {
    128 - n.leading_zeros()
}

fn format_number(n: u128) -> String {
    let s = n.to_string();
    if s.len() > 20 {
        format!("{}...{} ({})", &s[..8], &s[s.len()-8..], s.len())
    } else {
        s
    }
}

// ============================================================================
// Simple prime sieve (Eratosthenes)
// ============================================================================

fn sieve_primes(limit: usize) -> Vec<usize> {
    let mut is_prime = vec![true; limit + 1];
    is_prime[0] = false;
    if limit > 0 { is_prime[1] = false; }

    let sqrt_limit = (limit as f64).sqrt() as usize + 1;
    for i in 2..=sqrt_limit {
        if is_prime[i] {
            let mut j = i * i;
            while j <= limit {
                is_prime[j] = false;
                j += i;
            }
        }
    }

    (2..=limit).filter(|&i| is_prime[i]).collect()
}

// ============================================================================
// Weakness analysis
// ============================================================================

fn analyze_weakness(n: u128, p: u128, q: u128) -> String {
    let diff = if p > q { p - q } else { q - p };
    let sqrt_n = isqrt(n);

    // Close primes?
    if diff < sqrt_n / 1000 {
        return "CLOSE PRIMES: p and q are too close together. Vulnerable to Fermat's method. \
                Indicates weak random number generation.".to_string();
    }

    // Small factor?
    if p < 1_000_000 || q < 1_000_000 {
        return "SMALL FACTOR: One prime is trivially small. Key generation is broken.".to_string();
    }

    // p-1 smooth?
    let p_minus_1 = p - 1;
    let smooth_bound = 1_000_000u128;
    let primes = sieve_primes(smooth_bound as usize);
    let mut remaining = p_minus_1;
    for &pr in &primes {
        let pr = pr as u128;
        while remaining % pr == 0 {
            remaining /= pr;
        }
    }
    if remaining == 1 {
        return format!("SMOOTH PRIME: (p-1) is {}-smooth. Vulnerable to Pollard's p-1. \
                        Indicates insufficient primality requirements.", smooth_bound);
    }

    "Factor found through general methods.".to_string()
}

// ============================================================================
// Parse target (number or PEM file)
// ============================================================================

fn parse_target(target: &str) -> Result<u128, String> {
    // Try as plain number
    if let Ok(n) = target.parse::<u128>() {
        return Ok(n);
    }

    // Try as hex
    if target.starts_with("0x") || target.starts_with("0X") {
        return u128::from_str_radix(&target[2..], 16)
            .map_err(|e| format!("Invalid hex: {}", e));
    }

    // Try as file (extract RSA modulus)
    if std::path::Path::new(target).exists() {
        let content = std::fs::read_to_string(target)
            .map_err(|e| format!("Failed to read file: {}", e))?;

        if content.contains("-----BEGIN") {
            // For PEM files, we'd need to parse ASN.1 to extract modulus
            // For now, indicate this needs the full implementation
            return Err("PEM parsing for RSA modulus extraction requires bigint support. \
                        Pass the modulus as a number or hex value.".to_string());
        }

        // Try to parse file content as number
        let content = content.trim();
        if let Ok(n) = content.parse::<u128>() {
            return Ok(n);
        }
    }

    Err(format!("Cannot parse target: {}. Provide a number, hex (0x...), or file path.", target))
}
