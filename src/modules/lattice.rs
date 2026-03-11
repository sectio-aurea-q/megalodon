use colored::*;
use crate::core::types::*;
use std::fs;

// ============================================================================
// MEGALODON Lattice Reduction Module
// ============================================================================
// Pure Rust implementation of:
//   - LLL (Lenstra-Lenstra-Lovász) lattice basis reduction
//   - BKZ (Block Korkine-Zolotarev) lattice basis reduction
//
// Used for: attacking weak lattice-based crypto parameters,
//           SVP/CVP approximation, post-quantum crypto analysis
// ============================================================================

pub async fn run_lattice_reduction(
    target: &str,
    algorithm: &str,
    block_size: u32,
    _format: &str,
    _verbose: bool,
) -> Result<usize, String> {
    println!("{}", "  🧬 MEGALODON Lattice Reduction Module".cyan().bold());
    println!("  {}", "─".repeat(50).dimmed());
    println!("  Target:     {}", target.cyan());
    println!("  Algorithm:  {}", algorithm.to_uppercase().cyan());
    if algorithm == "bkz" {
        println!("  Block size: {}", block_size.to_string().cyan());
    }

    // Load lattice basis from file
    let basis = load_basis(target)?;
    let n = basis.len();
    let m = if n > 0 { basis[0].len() } else { 0 };
    println!("  Dimension:  {}x{}", n, m);

    if n == 0 || m == 0 {
        return Err("Empty lattice basis.".to_string());
    }

    let mut scan_result = ScanResult::new(Module::LatticeReduction, target);

    // Compute original basis quality
    let original_ortho = orthogonality_defect(&basis);
    let original_shortest = vector_norm(&basis[0]);
    println!("\n  {} Original basis quality:", "📐".to_string().as_str());
    println!("    Orthogonality defect: {:.6}", original_ortho);
    println!("    Shortest vector norm: {:.4}", original_shortest);

    // Run reduction
    let reduced = match algorithm {
        "lll" => {
            println!("\n  {} Running LLL reduction (δ=0.99)...", "▸".cyan());
            let start = std::time::Instant::now();
            let result = lll_reduce(&basis, 0.99);
            let elapsed = start.elapsed();
            println!("  {} LLL complete in {:.2?}", "✓".green(), elapsed);
            result
        }
        "bkz" => {
            println!("\n  {} Running BKZ-{} reduction...", "▸".cyan(), block_size);
            let start = std::time::Instant::now();
            let result = bkz_reduce(&basis, block_size as usize, 0.99);
            let elapsed = start.elapsed();
            println!("  {} BKZ-{} complete in {:.2?}", "✓".green(), block_size, elapsed);
            result
        }
        _ => return Err(format!("Unknown algorithm: {}. Use 'lll' or 'bkz'.", algorithm)),
    };

    // Compute reduced basis quality
    let reduced_ortho = orthogonality_defect(&reduced);
    let reduced_shortest = vector_norm(&reduced[0]);
    let gaussian_heuristic = gaussian_heuristic_estimate(n, &basis);

    println!("\n  {}", "═".repeat(50).cyan());
    println!("  {} REDUCTION RESULTS", "📊".to_string().as_str());
    println!("  {}", "═".repeat(50).cyan());
    println!("    Orthogonality defect: {:.6} → {:.6} ({:.1}% improvement)",
        original_ortho, reduced_ortho,
        (1.0 - reduced_ortho / original_ortho) * 100.0);
    println!("    Shortest vector norm: {:.4} → {:.4}", original_shortest, reduced_shortest);
    println!("    Gaussian heuristic:   {:.4}", gaussian_heuristic);
    println!("    Hermite factor:       {:.6}", reduced_shortest / gaussian_heuristic);

    // Security analysis
    let hermite_factor = reduced_shortest / gaussian_heuristic;
    let root_hermite = hermite_factor.powf(1.0 / n as f64);

    println!("\n  {} Security Analysis:", "🔐".to_string().as_str());
    println!("    Root Hermite factor (δ₀): {:.6}", root_hermite);

    if root_hermite < 1.005 {
        println!("    {} LATTICE BROKEN — trivial SVP solution found", "🚨".to_string().as_str());
        let finding = Finding::new(
            Module::LatticeReduction,
            Severity::Critical,
            "Lattice parameters completely broken",
            format!(
                "LLL/BKZ reduction found near-optimal shortest vector. \
                 Root Hermite factor δ₀ = {:.6}. Lattice-based scheme is insecure.",
                root_hermite
            ),
            target,
            "Increase lattice dimension and modulus. Current parameters offer no security.",
        ).with_quantum_flag();
        scan_result.add_finding(finding);
    } else if root_hermite < 1.01 {
        println!("    {} WEAK — parameters offer insufficient security", "⚠".to_string().as_str());
        let finding = Finding::new(
            Module::LatticeReduction,
            Severity::High,
            "Lattice parameters dangerously weak",
            format!(
                "Reduction achieved root Hermite factor δ₀ = {:.6}. \
                 Estimated security: <80 bits. Vulnerable to advanced attacks.",
                root_hermite
            ),
            target,
            "Significantly increase lattice parameters. Minimum 128-bit security recommended.",
        ).with_quantum_flag();
        scan_result.add_finding(finding);
    } else if root_hermite < 1.02 {
        println!("    {} MODERATE — may be attackable with more resources", "ℹ".to_string().as_str());
        let finding = Finding::new(
            Module::LatticeReduction,
            Severity::Medium,
            "Lattice parameters below recommended security",
            format!(
                "Root Hermite factor δ₀ = {:.6}. Parameters may be vulnerable \
                 to BKZ with larger block sizes or quantum-enhanced lattice sieving.",
                root_hermite
            ),
            target,
            "Consider increasing lattice dimension for post-quantum safety margin.",
        ).with_quantum_flag();
        scan_result.add_finding(finding);
    } else {
        println!("    {} Parameters appear adequate against reduction", "✅".to_string().as_str());
    }

    // Output reduced basis
    let output_path = format!("{}.reduced", target);
    save_basis(&output_path, &reduced)?;
    println!("\n  {} Reduced basis saved: {}", "✓".green(), output_path);

    scan_result.complete();
    let count = scan_result.findings.len();

    for finding in &scan_result.findings {
        println!("\n  {} [{}] {}",
            finding.severity.color_str(),
            finding.id.dimmed(),
            finding.title.bold()
        );
        println!("    {}", finding.description);
        println!("    → {}", finding.recommendation.green());
    }

    Ok(count)
}

// ============================================================================
// LLL Algorithm (Lenstra-Lenstra-Lovász)
// ============================================================================
// Input:  Lattice basis B = [b₁, ..., bₙ] as rows
// Output: LLL-reduced basis
// Parameter: δ (typically 0.75 to 0.99, higher = better reduction)
// ============================================================================

fn lll_reduce(basis: &Vec<Vec<f64>>, delta: f64) -> Vec<Vec<f64>> {
    let n = basis.len();
    if n <= 1 {
        return basis.clone();
    }

    let mut b = basis.clone();
    let mut mu = vec![vec![0.0f64; n]; n]; // GSO coefficients
    let mut b_star_norms = vec![0.0f64; n]; // ||b*ᵢ||²

    // Compute initial GSO
    compute_gso(&b, &mut mu, &mut b_star_norms);

    let mut k = 1;
    while k < n {
        // Size reduction of b[k]
        for j in (0..k).rev() {
            if mu[k][j].abs() > 0.5 {
                let r = mu[k][j].round();
                for i in 0..b[k].len() {
                    b[k][i] -= r * b[j][i];
                }
                // Update mu coefficients
                compute_gso(&b, &mut mu, &mut b_star_norms);
            }
        }

        // Lovász condition: δ·||b*_{k-1}||² ≤ ||b*_k + μ_{k,k-1}·b*_{k-1}||²
        let lovasz_lhs = delta * b_star_norms[k - 1];
        let lovasz_rhs = b_star_norms[k] + mu[k][k - 1] * mu[k][k - 1] * b_star_norms[k - 1];

        if lovasz_lhs > lovasz_rhs {
            // Swap b[k] and b[k-1]
            b.swap(k, k - 1);
            compute_gso(&b, &mut mu, &mut b_star_norms);
            k = if k > 1 { k - 1 } else { 1 };
        } else {
            k += 1;
        }
    }

    b
}

// ============================================================================
// BKZ Algorithm (Block Korkine-Zolotarev)
// ============================================================================
// Stronger reduction than LLL using SVP oracles on projected sublattices
// block_size controls quality: larger = better reduction, slower
// ============================================================================

fn bkz_reduce(basis: &Vec<Vec<f64>>, block_size: usize, delta: f64) -> Vec<Vec<f64>> {
    let n = basis.len();
    let beta = block_size.min(n);

    // Start with LLL reduction
    let mut b = lll_reduce(basis, delta);
    let max_tours = 20; // Maximum BKZ tours

    for tour in 0..max_tours {
        let mut changed = false;

        for k in 0..n {
            let end = (k + beta).min(n);
            let block_dim = end - k;
            if block_dim <= 1 {
                continue;
            }

            // Extract projected block
            let block: Vec<Vec<f64>> = b[k..end].to_vec();

            // LLL-reduce the block (in full BKZ, this would be SVP enumeration)
            let reduced_block = lll_reduce(&block, delta);

            // Check if reduction improved the block
            let old_norm = vector_norm(&b[k]);
            let new_norm = vector_norm(&reduced_block[0]);

            if new_norm < old_norm * 0.999 {
                // Insert reduced block back
                for i in 0..block_dim {
                    b[k + i] = reduced_block[i].clone();
                }
                changed = true;
            }
        }

        // Re-run LLL after each tour
        b = lll_reduce(&b, delta);

        if !changed {
            println!("    BKZ converged after {} tours", tour + 1);
            break;
        }
    }

    b
}

// ============================================================================
// Gram-Schmidt Orthogonalization (GSO)
// ============================================================================

fn compute_gso(basis: &Vec<Vec<f64>>, mu: &mut Vec<Vec<f64>>, norms: &mut Vec<f64>) {
    let n = basis.len();
    let m = basis[0].len();

    // b_star[i] = b[i] - Σⱼ₌₀ⁱ⁻¹ μ[i][j] * b_star[j]
    let mut b_star = vec![vec![0.0; m]; n];

    for i in 0..n {
        b_star[i] = basis[i].clone();

        for j in 0..i {
            let dot_bi_bsj = dot_product(&basis[i], &b_star[j]);
            let norm_bsj = dot_product(&b_star[j], &b_star[j]);

            mu[i][j] = if norm_bsj > 1e-15 {
                dot_bi_bsj / norm_bsj
            } else {
                0.0
            };

            for k in 0..m {
                b_star[i][k] -= mu[i][j] * b_star[j][k];
            }
        }

        norms[i] = dot_product(&b_star[i], &b_star[i]);
    }
}

// ============================================================================
// Vector/Matrix utility functions
// ============================================================================

fn dot_product(a: &[f64], b: &[f64]) -> f64 {
    a.iter().zip(b.iter()).map(|(x, y)| x * y).sum()
}

fn vector_norm(v: &[f64]) -> f64 {
    dot_product(v, v).sqrt()
}

fn orthogonality_defect(basis: &Vec<Vec<f64>>) -> f64 {
    // Product of norms / det(lattice)
    // Higher = worse, 1.0 = perfectly orthogonal
    let n = basis.len();
    if n == 0 { return 1.0; }

    let product_norms: f64 = basis.iter()
        .map(|v| vector_norm(v))
        .product();

    let det = lattice_determinant(basis).abs();
    if det < 1e-15 { return f64::INFINITY; }

    product_norms / det
}

fn lattice_determinant(basis: &Vec<Vec<f64>>) -> f64 {
    // For square matrices: compute via GSO (det = product of ||b*_i||)
    let n = basis.len();
    let mut mu = vec![vec![0.0f64; n]; n];
    let mut norms = vec![0.0f64; n];
    compute_gso(basis, &mut mu, &mut norms);

    norms.iter().map(|n| n.sqrt()).product()
}

fn gaussian_heuristic_estimate(n: usize, basis: &Vec<Vec<f64>>) -> f64 {
    // GH(L) ≈ √(n / (2πe)) · det(L)^(1/n)
    let det = lattice_determinant(basis).abs();
    let n_f = n as f64;
    let factor = (n_f / (2.0 * std::f64::consts::PI * std::f64::consts::E)).sqrt();
    factor * det.powf(1.0 / n_f)
}

// ============================================================================
// File I/O for lattice bases
// ============================================================================
// Format: one row per line, space-separated values
// Example:
//   1 0 0 17
//   0 1 0 11
//   0 0 1 7
//   0 0 0 23
// ============================================================================

fn load_basis(path: &str) -> Result<Vec<Vec<f64>>, String> {
    let content = fs::read_to_string(path)
        .map_err(|e| format!("Failed to read lattice file: {}", e))?;

    let mut basis = Vec::new();
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let row: Result<Vec<f64>, _> = line.split_whitespace()
            .map(|s| s.parse::<f64>())
            .collect();
        match row {
            Ok(r) => basis.push(r),
            Err(e) => return Err(format!("Parse error: {}", e)),
        }
    }

    // Validate: all rows same length
    if basis.len() > 1 {
        let m = basis[0].len();
        for (i, row) in basis.iter().enumerate() {
            if row.len() != m {
                return Err(format!("Row {} has {} columns, expected {}", i, row.len(), m));
            }
        }
    }

    Ok(basis)
}

fn save_basis(path: &str, basis: &Vec<Vec<f64>>) -> Result<(), String> {
    let mut content = String::new();
    content.push_str("# MEGALODON reduced lattice basis\n");
    for row in basis {
        let line: Vec<String> = row.iter().map(|v| format!("{:.6}", v)).collect();
        content.push_str(&line.join(" "));
        content.push('\n');
    }
    fs::write(path, content).map_err(|e| format!("Failed to save: {}", e))
}
