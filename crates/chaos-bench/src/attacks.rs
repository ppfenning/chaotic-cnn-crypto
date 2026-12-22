//! Nine executable active cryptanalysis harnesses comparing legacy `f64` / unvalidated
//! chaos schemes and toy parameters against `CNN v2`, `ChebyshevFp`, `LattesFp`, `CnnLwe-768`,
//! `Shielded v3` (`Quad-KEM`, `Cascade AEAD`, `Dual-KDF`), `ECC`, and `RSA`.
//!
//! All attack inputs and PRNG streams are strictly deterministic (zero OS randomness,
//! zero filesystem I/O). Wall-clock measurements in `attack_scaled_bit_asymmetric_race`
//! and `attack_timing_side_channel_audit` are purely observational metrics.

use core::f64::consts::PI;
use std::collections::{HashMap, HashSet};
use std::hint::black_box;
use std::time::Instant;

use chaos_core::{
    AeadSession, CnnSponge, DEFAULT_RECIPE, FAST_RECIPE, Fp64, MapRegistry, MemHardParams,
    SpongeMixMode, cnn_kdf, cnn_kdf_memhard, open_payload, seal_payload,
};
use chaos_kem::{
    CHEB_ELEM_LEN, cheb_decaps, cheb_eval_u128, cheb_keygen_from_seed, cheb_validate_element,
    lattes_eval_u128, lattes_eval_u256, lattes_eval_u256_blinded, lattes_keygen_from_seed,
    lwe_decaps, lwe_encaps_with_seed, lwe_keygen_from_seed,
};
use chaos_shield::{
    QuadPublicKey, ShieldAeadSession, ShieldError, ShieldStreamProfile, argon2id_only_kdf,
    combine_quad_shared_secrets, quad_decaps, quad_encaps_with_seed, quad_keygen_from_seed,
    shield_kdf_split_prf,
};
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::{RngCore, SeedableRng};
use serde::{Deserialize, Serialize};

use crate::stats::{run_nist_battery, shannon_entropy};
use crate::v1_legacy::{V1Key, v1_encrypt_bytes};

/// Result of Attack 1: Bergamo et al. (2005) `arccos`-lifting attack on real-valued `f64` Chebyshev.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BergamoReport {
    pub x: f64,
    pub true_a: u64,
    pub true_b: u64,
    pub recovered_a: u64,
    pub iterations: u64,
    pub true_shared_secret: f64,
    pub recovered_shared_secret: f64,
    pub abs_error: f64,
    pub cracked: bool,
}

/// Result of Attack 2: Pohlig-Hellman quadratic-twist subgroup attack on unvalidated Chebyshev vs `ChebyshevFp`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TwistAttackReport {
    pub demo_prime: u128,
    pub smooth_modulus: u128,
    pub secret_scalar: u128,
    pub true_residue: u128,
    pub recovered_residue: u128,
    pub oracle_queries: u64,
    pub unvalidated_leaked: bool,
    pub validated_rejected: bool,
}

/// One bit-size data point from Attack 3: scaled-bit asymmetric cryptanalysis race.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ScalingPoint {
    pub bit_size: u32,
    pub chebyshev_ops: u64,
    pub chebyshev_ms: f64,
    pub chebyshev_solved: bool,
    pub lattes_ops: u64,
    pub lattes_ms: f64,
    pub lattes_solved: bool,
    pub ecc_ops: u64,
    pub ecc_ms: f64,
    pub ecc_solved: bool,
    pub rsa_ops: u64,
    pub rsa_ms: f64,
    pub rsa_solved: bool,
}

/// Result of Attack 4: Known-plaintext keystream reuse on 2023 `v1` vs `CNN v2`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct KnownPlaintextReport {
    pub message_bytes: usize,
    pub wav_header_bytes: usize,
    pub v1_recovered_bytes: usize,
    pub v1_recovered_ratio: f64,
    pub v2_bit_match_ratio: f64,
}

/// One bit-width result from Attack 5's reduced-bit brute force on `CNN v2`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BruteForcePoint {
    pub key_bits: u32,
    pub trials: usize,
    pub all_recovered: bool,
    pub mean_attempts: f64,
    pub expected_mean_attempts: f64,
}

/// Result of Attack 5: Ciphertext malleability (`v1` vs `v2`) and reduced-bit key search on `CNN v2`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MalleabilityReport {
    pub v1_malleable: bool,
    pub v2_tamper_rejected: bool,
    pub brute_force: Vec<BruteForcePoint>,
}

/// One reduced-round data point from Attack 6's differential and linear bias audit.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RoundBiasPoint {
    pub rounds: usize,
    pub diff_bit_flip_ratio: f64,
    pub max_linear_bias: f64,
}

/// One mode row from Attack 6's 3-way chaos-vs-ARX ablation study.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AblationModeSummary {
    pub mode: String,
    pub round_1_diff: f64,
    pub round_1_max_bias: f64,
    pub round_2_diff: f64,
    pub round_2_max_bias: f64,
    pub round_6_diff: f64,
    pub round_6_max_bias: f64,
    pub stream_64k_entropy: f64,
    pub nist_passes_out_of_7: usize,
}

/// Result of Attack 6: Reduced-round CNN differential/linear bias, 3-way chaos-vs-ARX ablation,
/// and multi-chunk key ratcheting audit.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DifferentialAuditReport {
    pub trials: usize,
    pub rounds: Vec<RoundBiasPoint>,
    pub full_round_diff_ratio: f64,
    pub full_round_max_linear_bias: f64,
    pub chunk_0_vs_chunk_1_corr: f64,
    pub ratcheting_independent: bool,
    pub ablation_modes: Vec<AblationModeSummary>,
}

/// Result of Attack 7: Welch's t-test timing side-channel audit on `Fp64::div_pos` and `LattesFp` blinding.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TimingAuditReport {
    pub samples_per_class: usize,
    pub sparse_mean_ns: f64,
    pub dense_mean_ns: f64,
    pub welch_t_statistic: f64,
    pub constant_time_div_pass: bool,
    pub blinding_trials: usize,
    pub distinct_blind_factors: usize,
    pub blinding_invariant: bool,
}

/// Result of Attack 8: Toy LWE short-error lattice search vs production `CnnLwe-768` Core-SVP & FO check.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LweAttackReport {
    pub toy_dim: usize,
    pub toy_q: i64,
    pub toy_eta: i64,
    pub toy_candidates_checked: u64,
    pub toy_cracked: bool,
    pub prod_dim: usize,
    pub prod_q: i64,
    pub prod_eta: i64,
    pub prod_bkz_beta: usize,
    pub prod_optimal_samples: usize,
    pub prod_classical_log2_ops: f64,
    pub prod_quantum_log2_ops: f64,
    pub fo_implicit_reject_verified: bool,
}

/// Result of Attack 9: Shielded v3 Quad-KEM 3-of-4 compromise resilience, Cascade outer
/// constant-time Poly1305 forgery gate, FastChaCha per-chunk chaotic ratchet, and Dual-KDF
/// half-collapse audit.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ShieldAuditReport {
    pub quad_min_rail_avalanche: f64,
    pub quad_max_rail_avalanche: f64,
    pub quad_low_order_x25519_rejected: bool,
    pub quad_fo_implicit_reject_verified: bool,
    pub quad_rail_resilience_verified: bool,
    pub outer_forged_reject_us: f64,
    pub full_cascade_open_us: f64,
    pub outer_rejects_before_inner_cnn: bool,
    pub outer_forgery_samples: usize,
    pub outer_sparse_mean_ns: f64,
    pub outer_dense_mean_ns: f64,
    pub outer_forgery_welch_t: f64,
    pub outer_ct_gate_pass: bool,
    pub fast_stream_chunk0_chunk1_corr: f64,
    pub fast_stream_chaos_ratchet_verified: bool,
    pub dual_kdf_argon_surviving_avalanche: f64,
    pub dual_kdf_chaos_surviving_avalanche: f64,
    pub dual_kdf_resilience_verified: bool,
}

// ============================================================================
// Attack 1: Bergamo et al. (2005) arccos-lifting on f64 Chebyshev
// ============================================================================

/// Evaluate real-valued Chebyshev polynomial `T_n(x) = cos(n * arccos(x))` in `f64`
/// (the exact Bergamo et al. 2005 formulation on `[-1, 1]`).
#[inline]
fn cheb_f64(n: u64, x: f64) -> f64 {
    ((n as f64) * x.clamp(-1.0, 1.0).acos()).cos()
}

/// Attack 1: Bergamo et al. (2005) `arccos`-lifting attack against real-valued (`f64`) Chebyshev key exchange.
///
/// Given only public `(x, y_a = T_a(x), y_b = T_b(x))` on `[-1, 1]`, recovers an equivalent
/// integer degree `a'` via `a' = (±arccos(y_a) + 2*pi*k) / arccos(x)` and reconstructs `T_a'(y_b)`.
pub fn attack_bergamo_f64_chebyshev(x: f64, a: u64, b: u64) -> BergamoReport {
    let x_clamped = x.clamp(-1.0, 1.0);
    let y_a = cheb_f64(a, x_clamped);
    let y_b = cheb_f64(b, x_clamped);
    let true_shared_secret = cheb_f64(a, y_b);

    let theta = x_clamped.acos();
    let phi = y_a.clamp(-1.0, 1.0).acos();

    if theta.abs() < 1e-15 {
        return BergamoReport {
            x: x_clamped,
            true_a: a,
            true_b: b,
            recovered_a: 0,
            iterations: 0,
            true_shared_secret,
            recovered_shared_secret: 0.0,
            abs_error: true_shared_secret.abs(),
            cracked: false,
        };
    }

    let max_k: u64 = 2_000_000;
    let mut recovered_a: u64 = 0;
    let mut iterations: u64 = 0;
    let mut found = false;

    // FP bend: sequential Bergamo period search over k = 0..max_k.
    for k in 0..max_k {
        iterations = k + 1;
        let two_pi_k = 2.0 * PI * (k as f64);
        let candidates = [
            (two_pi_k + phi) / theta,
            if k > 0 {
                (two_pi_k - phi) / theta
            } else {
                -1.0
            },
        ];

        for cand in candidates {
            if cand < 1.0 || !cand.is_finite() {
                continue;
            }
            let n = cand.round() as u64;
            if (cand - (n as f64)).abs() < 1e-6 && (cheb_f64(n, x_clamped) - y_a).abs() < 1e-9 {
                recovered_a = n;
                found = true;
                break;
            }
        }
        if found {
            break;
        }
    }

    let recovered_shared_secret = if found {
        cheb_f64(recovered_a, y_b)
    } else {
        0.0
    };
    let abs_error = (true_shared_secret - recovered_shared_secret).abs();
    let cracked = found && abs_error < 1e-9;

    BergamoReport {
        x: x_clamped,
        true_a: a,
        true_b: b,
        recovered_a,
        iterations,
        true_shared_secret,
        recovered_shared_secret,
        abs_error,
        cracked,
    }
}

// ============================================================================
// Attack 2: Pohlig-Hellman Quadratic Twist Attack on Unvalidated Chebyshev
// ============================================================================

/// Attack 2: Demonstrate small-subgroup leakage on the quadratic twist (`ord | p + 1`)
/// of an unvalidated Chebyshev oracle, and verify `ChebyshevFp` rejects twist inputs.
pub fn attack_chebyshev_quadratic_twist() -> TwistAttackReport {
    // Prime powers dividing M = 16 * 3 * 5 * 7 * 11 = 18_480.
    const PRIME_POWERS: &[(u128, u128)] = &[(16, 2), (3, 3), (5, 5), (7, 7), (11, 11)];
    const SMOOTH_M: u128 = 16 * 3 * 5 * 7 * 11;

    // Find a deterministic 40-bit safe prime p = 2q + 1 with SMOOTH_M | (p + 1).
    let (p, q) = find_safe_prime_with_smooth_twist(1u64 << 39, SMOOTH_M as u64);

    // Find a twist element y_twist ((y^2 - 1)^q == p - 1) whose projection to order M has exact order M.
    let y_smooth = find_twist_element_of_order(p, q, SMOOTH_M, PRIME_POWERS);

    // Realistic secret scalar in [2, q - 2].
    let secret: u128 = 0x001A_2B3C_4D5E_u128 % (q - 4) + 2;
    let true_residue = secret % SMOOTH_M;

    let mut oracle_queries: u64 = 0;
    let mut residues = [0u128; 5];

    // FP bend: Pohlig-Hellman small-subgroup oracle extraction per smooth prime-power factor.
    for (idx, &(pe, _prime)) in PRIME_POWERS.iter().enumerate() {
        let y_i = cheb_eval_u128(SMOOTH_M / pe, y_smooth, p);
        let z_i = cheb_eval_u128(secret, y_i, p);
        oracle_queries += 1;

        let mut found_r = 0u128;
        for r in 0..=(pe / 2) {
            if cheb_eval_u128(r, y_i, p) == z_i {
                found_r = r;
                break;
            }
        }
        residues[idx] = found_r;
    }

    // One additional oracle query on y_smooth resolves the relative ± signs across prime powers.
    let z_full = cheb_eval_u128(secret, y_smooth, p);
    oracle_queries += 1;

    let mut recovered_residue: u128 = 0;
    let mut matched_full = false;

    // FP bend: enumerate 2^5 sign combinations for CRT reconstruction.
    for sign_mask in 0u32..(1u32 << PRIME_POWERS.len()) {
        let mut pairs = [(0u128, 1u128); 5];
        for (i, &(pe, _)) in PRIME_POWERS.iter().enumerate() {
            let r = residues[i];
            let signed_r = if ((sign_mask >> i) & 1) == 1 && r != 0 {
                pe - r
            } else {
                r
            };
            pairs[i] = (signed_r, pe);
        }
        if let Some(cand) = crt_combine(&pairs)
            && cheb_eval_u128(cand, y_smooth, p) == z_full
        {
            recovered_residue = cand;
            matched_full = true;
            break;
        }
    }

    let neg_true = (SMOOTH_M - true_residue) % SMOOTH_M;
    let unvalidated_leaked =
        matched_full && (recovered_residue == true_residue || recovered_residue == neg_true);

    // Verify that production 3072-bit ChebyshevFp rejects a quadratic-twist element.
    let validated_rejected = verify_chebyshev_fp_rejects_twist();

    TwistAttackReport {
        demo_prime: p,
        smooth_modulus: SMOOTH_M,
        secret_scalar: secret,
        true_residue,
        recovered_residue,
        oracle_queries,
        unvalidated_leaked,
        validated_rejected,
    }
}

fn verify_chebyshev_fp_rejects_twist() -> bool {
    let (pk, sk) = cheb_keygen_from_seed(&[0x77; 32]);
    // Search small canonical elements y >= 2 for the first twist element ((y^2 - 1)^q != 1).
    for y in 2u8..=64u8 {
        let mut elem = [0u8; CHEB_ELEM_LEN];
        elem[CHEB_ELEM_LEN - 1] = y;
        if cheb_validate_element(&elem).is_err() {
            return cheb_decaps(&sk, &pk, &elem).is_err();
        }
    }
    false
}

fn find_safe_prime_with_smooth_twist(start_q: u64, smooth_m: u64) -> (u128, u128) {
    let mut q = start_q | 1;
    // FP bend: deterministic search for first safe prime p = 2q + 1 with smooth_m | (p + 1).
    loop {
        let p = q.saturating_mul(2).saturating_add(1);
        if (p.wrapping_add(1)).is_multiple_of(smooth_m) && is_prime_u64(q) && is_prime_u64(p) {
            return (u128::from(p), u128::from(q));
        }
        q = q.saturating_add(2);
    }
}

fn find_twist_element_of_order(
    p: u128,
    q: u128,
    smooth_m: u128,
    prime_powers: &[(u128, u128)],
) -> u128 {
    let cofactor = (p + 1) / smooth_m;
    // FP bend: deterministic scan for first quadratic-twist element projecting to exact order smooth_m.
    for y in 2u128..p {
        let disc = (mod_mul(y, y, p) + p - 1) % p;
        if disc == 0 || mod_pow(disc, q, p) != p - 1 {
            continue;
        }
        let y_smooth = cheb_eval_u128(cofactor, y, p);
        if y_smooth == 1 || y_smooth == p - 1 {
            continue;
        }
        let has_full_order = prime_powers
            .iter()
            .all(|&(_pe, prime)| cheb_eval_u128(smooth_m / prime, y_smooth, p) != 1);
        if has_full_order {
            return y_smooth;
        }
    }
    2
}

fn crt_combine(pairs: &[(u128, u128)]) -> Option<u128> {
    let mut acc_r: u128 = 0;
    let mut acc_m: u128 = 1;

    // FP bend: sequential Chinese Remainder Theorem fold over pairwise-coprime moduli.
    for &(r_i, m_i) in pairs {
        let inv = mod_inv(acc_m % m_i, m_i)?;
        let diff = (r_i + m_i - (acc_r % m_i)) % m_i;
        let k = mod_mul(diff, inv, m_i);
        acc_r += acc_m * k;
        acc_m *= m_i;
    }

    Some(acc_r % acc_m)
}

// ============================================================================
// Attack 3: Scaled-Bit Asymmetric Cryptanalysis Race
// ============================================================================

/// Attack 3: Solve scaled-bit instances of `Chebyshev`, `Lattes`, short-Weierstrass `ECC`,
/// and `RSA` at every requested bit length, recording exact operation counts and wall times.
pub fn attack_scaled_bit_asymmetric_race(bit_sizes: &[u32]) -> Vec<ScalingPoint> {
    bit_sizes.iter().map(|&bits| run_scaling_point(bits)).collect()
}

fn run_scaling_point(bit_size: u32) -> ScalingPoint {
    let bits = bit_size.clamp(12, 52);
    let (p, q) = find_safe_prime_of_bits(bits);

    let (chebyshev_ops, chebyshev_ms, chebyshev_solved) = solve_scaled_chebyshev(p, q);
    let (lattes_ops, lattes_ms, lattes_solved) = solve_scaled_lattes(p);
    let (ecc_ops, ecc_ms, ecc_solved) = solve_scaled_ecc(p);
    let (rsa_ops, rsa_ms, rsa_solved) = solve_scaled_rsa(bits);

    ScalingPoint {
        bit_size: bits,
        chebyshev_ops,
        chebyshev_ms,
        chebyshev_solved,
        lattes_ops,
        lattes_ms,
        lattes_solved,
        ecc_ops,
        ecc_ms,
        ecc_solved,
        rsa_ops,
        rsa_ms,
        rsa_solved,
    }
}

fn find_safe_prime_of_bits(bits: u32) -> (u128, u128) {
    let start_q = (1u64 << (bits - 2)) + (1u64 << (bits - 4)) + 1;
    let mut q = start_q | 1;
    // FP bend: deterministic scan for first safe prime p = 2q + 1 of exact bit length `bits`.
    loop {
        let p = (q << 1) | 1;
        if is_prime_u64(q) && is_prime_u64(p) {
            return (u128::from(p), u128::from(q));
        }
        q += 2;
    }
}

fn solve_scaled_chebyshev(p: u128, q: u128) -> (u64, f64, bool) {
    // Pick a non-twist generator g whose lifted alpha = g + sqrt(g^2 - 1) has exact prime order q.
    let (g, alpha) = find_cheb_generator(p, q);
    let secret = ((q * 7) / 10).max(2);
    let target_y = cheb_eval_u128(secret, g, p);

    let start = Instant::now();
    let mut ops: u64 = 0;

    let disc = (mod_mul(target_y, target_y, p) + p - 1) % p;
    let Some(sqrt_disc) = mod_sqrt_3mod4(disc, p) else {
        return (ops, start.elapsed().as_secs_f64() * 1000.0, false);
    };
    let beta = (target_y + sqrt_disc) % p;

    let m = isqrt_ceil(q);
    let mut table = HashMap::with_capacity(m as usize + 1);
    let mut cur = 1u128;

    // FP bend: BSGS baby-step table construction in F_p^*.
    for j in 0..m {
        table.entry(cur).or_insert(j);
        cur = mod_mul(cur, alpha, p);
        ops += 1;
    }

    let Some(alpha_inv) = mod_inv(alpha, p) else {
        return (ops, start.elapsed().as_secs_f64() * 1000.0, false);
    };
    let giant_factor = mod_pow(alpha_inv, m, p);
    let mut gamma = beta;
    let mut solved = false;

    // FP bend: BSGS giant-step search in F_p^*.
    for i in 0..=m {
        if let Some(&j) = table.get(&gamma) {
            let cand = i * m + j;
            let alt = q.saturating_sub(cand % q);
            if cheb_eval_u128(cand, g, p) == target_y || cheb_eval_u128(alt, g, p) == target_y {
                solved = true;
                break;
            }
        }
        gamma = mod_mul(gamma, giant_factor, p);
        ops += 1;
    }

    let ms = start.elapsed().as_secs_f64() * 1000.0;
    (ops, ms, solved)
}

fn find_cheb_generator(p: u128, q: u128) -> (u128, u128) {
    // FP bend: deterministic scan for first non-twist element of exact prime order q.
    for candidate in 2u128..p {
        let disc = (mod_mul(candidate, candidate, p) + p - 1) % p;
        let Some(s) = mod_sqrt_3mod4(disc, p) else {
            continue;
        };
        let alpha = (candidate + s) % p;
        if alpha <= 1 || alpha == p - 1 {
            continue;
        }
        if mod_pow(alpha, q, p) == 1 {
            return (candidate, alpha);
        }
        let g2 = cheb_eval_u128(2, candidate, p);
        let alpha2 = mod_mul(alpha, alpha, p);
        if alpha2 > 1 && mod_pow(alpha2, q, p) == 1 {
            return (g2, alpha2);
        }
    }
    (2, 2)
}

/// Affine point on a curve over `F_p`, with `None` representing the point at infinity.
type CurvePoint = Option<(u128, u128)>;

fn solve_scaled_lattes(p: u128) -> (u64, f64, bool) {
    let secret = ((p * 7) / 20).max(3);
    solve_scaled_lattes_with_secret(p, secret)
}

fn solve_scaled_lattes_with_secret(p: u128, secret: u128) -> (u64, f64, bool) {
    let a24 = (15_343u128 % (p - 3)).max(2);
    let a_coeff = (4 * a24 + p - 2) % p;

    let (g, target_x, y_q) = find_lattes_instance(p, a24, a_coeff, secret);

    let start = Instant::now();
    let mut ops: u64 = 0;

    let hasse_bound = p + 1 + 2 * isqrt_ceil(p);
    let m = isqrt_ceil(hasse_bound);
    let mut table: HashMap<u128, u128> = HashMap::with_capacity(m as usize + 1);
    let mut cur: CurvePoint = None;

    // FP bend: BSGS baby-step loop on the Montgomery curve underlying Lattès.
    for j in 0..m {
        if let Some((x, _)) = cur {
            table.entry(x).or_insert(j);
        }
        cur = mont_add(cur, Some(g), a_coeff, p);
        ops += 1;
    }

    let step = mont_neg(mont_mul(m, Some(g), a_coeff, p), p);
    let mut gamma: CurvePoint = Some((target_x, y_q));
    let mut solved = false;

    // FP bend: BSGS giant-step loop on the Montgomery curve underlying Lattès.
    for i in 0..=m {
        match gamma {
            None => {
                let cand = i * m;
                if cand > 0 && lattes_eval_u128(cand, g.0, p, a24) == Some(target_x) {
                    solved = true;
                    break;
                }
            }
            Some((gx, _)) => {
                if let Some(&j) = table.get(&gx) {
                    let c1 = i * m + j;
                    let c2 = (i * m).abs_diff(j);
                    if lattes_eval_u128(c1, g.0, p, a24) == Some(target_x)
                        || lattes_eval_u128(c2, g.0, p, a24) == Some(target_x)
                    {
                        solved = true;
                        break;
                    }
                }
            }
        }
        gamma = mont_add(gamma, step, a_coeff, p);
        ops += 1;
    }

    let ms = start.elapsed().as_secs_f64() * 1000.0;
    (ops, ms, solved)
}

fn find_lattes_instance(p: u128, a24: u128, a_coeff: u128, secret: u128) -> ((u128, u128), u128, u128) {
    // FP bend: deterministic scan for a valid Montgomery base point and non-infinity target.
    for x1 in 2u128..p {
        let x2 = mod_mul(x1, x1, p);
        let rhs = (mod_mul(x2, x1, p) + mod_mul(a_coeff, x2, p) + x1) % p;
        let Some(y1) = mod_sqrt_3mod4(rhs, p) else {
            continue;
        };
        if y1 == 0 {
            continue;
        }
        let Some(target_x) = lattes_eval_u128(secret, x1, p, a24) else {
            continue;
        };
        let tx2 = mod_mul(target_x, target_x, p);
        let trhs = (mod_mul(tx2, target_x, p) + mod_mul(a_coeff, tx2, p) + target_x) % p;
        let Some(y_q) = mod_sqrt_3mod4(trhs, p) else {
            continue;
        };
        if y_q != 0 {
            return ((x1, y1), target_x, y_q);
        }
    }
    ((2, 1), 2, 1)
}

fn mont_neg(pt: CurvePoint, p: u128) -> CurvePoint {
    pt.map(|(x, y)| (x, if y == 0 { 0 } else { p - y }))
}

fn mont_add(p1: CurvePoint, p2: CurvePoint, a_coeff: u128, p: u128) -> CurvePoint {
    match (p1, p2) {
        (None, other) | (other, None) => other,
        (Some((x1, y1)), Some((x2, y2))) => {
            if x1 == x2 {
                if (y1 + y2) % p == 0 {
                    return None;
                }
                let x1_sq = mod_mul(x1, x1, p);
                let num = (mod_mul(3, x1_sq, p) + mod_mul(2, mod_mul(a_coeff, x1, p), p) + 1) % p;
                let den = mod_mul(2, y1, p);
                let inv_den = mod_inv(den, p)?;
                let lam = mod_mul(num, inv_den, p);
                let x3 = (mod_mul(lam, lam, p) + 3 * p - a_coeff - x1 - x1) % p;
                let y3 = (mod_mul(lam, (x1 + p - x3) % p, p) + p - y1) % p;
                Some((x3, y3))
            } else {
                let num = (y2 + p - y1) % p;
                let den = (x2 + p - x1) % p;
                let inv_den = mod_inv(den, p)?;
                let lam = mod_mul(num, inv_den, p);
                let x3 = (mod_mul(lam, lam, p) + 3 * p - a_coeff - x1 - x2) % p;
                let y3 = (mod_mul(lam, (x1 + p - x3) % p, p) + p - y1) % p;
                Some((x3, y3))
            }
        }
    }
}

fn mont_mul(mut k: u128, mut base: CurvePoint, a_coeff: u128, p: u128) -> CurvePoint {
    let mut acc: CurvePoint = None;
    // FP bend: double-and-add scalar multiplication on affine Montgomery curve.
    while k > 0 {
        if (k & 1) == 1 {
            acc = mont_add(acc, base, a_coeff, p);
        }
        base = mont_add(base, base, a_coeff, p);
        k >>= 1;
    }
    acc
}

fn solve_scaled_ecc(p: u128) -> (u64, f64, bool) {
    let secret = ((p * 7) / 20).max(3);
    solve_scaled_ecc_with_secret(p, secret)
}

fn solve_scaled_ecc_with_secret(p: u128, secret: u128) -> (u64, f64, bool) {
    // Short Weierstrass curve y^2 = x^3 + a*x + b (mod p) with a = p - 3 (NIST P-256 form).
    let a = p - 3;
    let g = find_sw_generator(p, a);
    let target_q = sw_mul(secret, Some(g), a, p);

    let start = Instant::now();
    let mut ops: u64 = 0;

    let hasse_bound = p + 1 + 2 * isqrt_ceil(p);
    let m = isqrt_ceil(hasse_bound);
    let mut table: HashMap<(u128, u128), u128> = HashMap::with_capacity(m as usize + 1);
    let mut cur: CurvePoint = None;

    // FP bend: BSGS baby-step loop on short-Weierstrass curve.
    for j in 0..m {
        if let Some(pt) = cur {
            table.entry(pt).or_insert(j);
        }
        cur = sw_add(cur, Some(g), a, p);
        ops += 1;
    }

    let step = mont_neg(sw_mul(m, Some(g), a, p), p);
    let mut gamma = target_q;
    let mut solved = false;

    // FP bend: BSGS giant-step loop on short-Weierstrass curve.
    for i in 0..=m {
        match gamma {
            None => {
                let cand = i * m;
                if cand > 0 && sw_mul(cand, Some(g), a, p) == target_q {
                    solved = true;
                    break;
                }
            }
            Some(pt) => {
                if let Some(&j) = table.get(&pt) {
                    let cand = i * m + j;
                    if sw_mul(cand, Some(g), a, p) == target_q {
                        solved = true;
                        break;
                    }
                }
            }
        }
        gamma = sw_add(gamma, step, a, p);
        ops += 1;
    }

    let ms = start.elapsed().as_secs_f64() * 1000.0;
    (ops, ms, solved)
}

fn find_sw_generator(p: u128, a: u128) -> (u128, u128) {
    let a3 = mod_mul(a, mod_mul(a, a, p), p);
    // FP bend: deterministic scan for non-singular short-Weierstrass curve point (x, 3).
    for x in 2u128..p {
        let y = 3u128;
        let x3 = mod_mul(x, mod_mul(x, x, p), p);
        let b = (mod_mul(y, y, p) + 2 * p - x3 - mod_mul(a, x, p)) % p;
        let disc = (mod_mul(4, a3, p) + mod_mul(27, mod_mul(b, b, p), p)) % p;
        if disc != 0 {
            return (x, y);
        }
    }
    (2, 3)
}

fn sw_add(p1: CurvePoint, p2: CurvePoint, a: u128, p: u128) -> CurvePoint {
    match (p1, p2) {
        (None, other) | (other, None) => other,
        (Some((x1, y1)), Some((x2, y2))) => {
            if x1 == x2 {
                if (y1 + y2) % p == 0 {
                    return None;
                }
                let num = (mod_mul(3, mod_mul(x1, x1, p), p) + a) % p;
                let den = mod_mul(2, y1, p);
                let inv_den = mod_inv(den, p)?;
                let lam = mod_mul(num, inv_den, p);
                let x3 = (mod_mul(lam, lam, p) + 2 * p - x1 - x1) % p;
                let y3 = (mod_mul(lam, (x1 + p - x3) % p, p) + p - y1) % p;
                Some((x3, y3))
            } else {
                let num = (y2 + p - y1) % p;
                let den = (x2 + p - x1) % p;
                let inv_den = mod_inv(den, p)?;
                let lam = mod_mul(num, inv_den, p);
                let x3 = (mod_mul(lam, lam, p) + 2 * p - x1 - x2) % p;
                let y3 = (mod_mul(lam, (x1 + p - x3) % p, p) + p - y1) % p;
                Some((x3, y3))
            }
        }
    }
}

fn sw_mul(mut k: u128, mut base: CurvePoint, a: u128, p: u128) -> CurvePoint {
    let mut acc: CurvePoint = None;
    // FP bend: double-and-add scalar multiplication on short-Weierstrass curve.
    while k > 0 {
        if (k & 1) == 1 {
            acc = sw_add(acc, base, a, p);
        }
        base = sw_add(base, base, a, p);
        k >>= 1;
    }
    acc
}

fn solve_scaled_rsa(bits: u32) -> (u64, f64, bool) {
    const INSTANCES: u64 = 5;
    let bits1 = bits / 2;
    let target_n_low = 1u128 << (bits - 1);
    let target_n_mid = target_n_low + (target_n_low >> 1);

    let start = Instant::now();
    let mut total_ops: u64 = 0;
    let mut all_solved = true;

    // FP bend: average Pollard-Brent factoring cost over 5 deterministic semiprimes of exact bit length.
    for idx in 0..INSTANCES {
        let base1 = (1u64 << (bits1 - 1)) + ((idx + 1) * (1u64 << (bits1 - 3).max(1)) / 3);
        let p1 = next_prime_u64(base1 | 1);
        let base2 = (target_n_mid / u128::from(p1)) as u64;
        let mut p2 = next_prime_u64(base2 | 1);
        if p2 == p1 {
            p2 = next_prime_u64(p2 + 2);
        }
        let n = u128::from(p1) * u128::from(p2);
        let (factor, ops) = pollard_brent(n);
        total_ops += ops;
        if factor <= 1 || factor >= n || !n.is_multiple_of(factor) {
            all_solved = false;
        }
    }

    let ms = start.elapsed().as_secs_f64() * 1000.0;
    let mean_ops = (total_ops / INSTANCES).max(1);
    (mean_ops, ms / (INSTANCES as f64), all_solved)
}

/// Pollard-Brent cycle-finding factoring algorithm returning `(non_trivial_factor, operations)`.
fn pollard_brent(n: u128) -> (u128, u64) {
    if n.is_multiple_of(2) {
        return (2, 1);
    }

    let mut ops: u64 = 0;

    // FP bend: Pollard-Brent batched GCD random walk over polynomial offsets c = 1..64.
    for c in 1u128..64 {
        let mut y = (2 + c) % n;
        let mut r = 1u64;
        let mut q = 1u128;
        let mut g = 1u128;
        let mut x = y;
        let mut ys = y;
        let m = 64u64;

        while g == 1 {
            x = y;
            for _ in 0..r {
                y = (mod_mul(y, y, n) + c) % n;
                ops += 1;
            }
            let mut k = 0u64;
            while k < r && g == 1 {
                ys = y;
                let limit = m.min(r - k);
                for _ in 0..limit {
                    y = (mod_mul(y, y, n) + c) % n;
                    let diff = x.abs_diff(y);
                    q = mod_mul(q, diff, n);
                    ops += 1;
                }
                g = gcd_u128(q, n);
                k += m;
            }
            r = r.saturating_mul(2);
        }

        if g == n {
            loop {
                ys = (mod_mul(ys, ys, n) + c) % n;
                ops += 1;
                g = gcd_u128(x.abs_diff(ys), n);
                if g > 1 {
                    break;
                }
            }
        }

        if g > 1 && g < n {
            return (g, ops);
        }
    }

    (1, ops)
}

// ============================================================================
// Attack 4: Known-Plaintext Keystream Reuse (2023 v1 vs CNN v2)
// ============================================================================

fn make_wav_header(data_len: u32) -> [u8; 44] {
    let mut hdr = [0u8; 44];
    hdr[0..4].copy_from_slice(b"RIFF");
    hdr[4..8].copy_from_slice(&(36u32.wrapping_add(data_len)).to_le_bytes());
    hdr[8..12].copy_from_slice(b"WAVE");
    hdr[12..16].copy_from_slice(b"fmt ");
    hdr[16..20].copy_from_slice(&16u32.to_le_bytes());
    hdr[20..22].copy_from_slice(&1u16.to_le_bytes()); // PCM
    hdr[22..24].copy_from_slice(&2u16.to_le_bytes()); // Stereo
    hdr[24..28].copy_from_slice(&44_100u32.to_le_bytes());
    hdr[28..32].copy_from_slice(&176_400u32.to_le_bytes());
    hdr[32..34].copy_from_slice(&4u16.to_le_bytes());
    hdr[34..36].copy_from_slice(&16u16.to_le_bytes());
    hdr[36..40].copy_from_slice(b"data");
    hdr[40..44].copy_from_slice(&data_len.to_le_bytes());
    hdr
}

/// Attack 4: Recover 100% of a second message under 2023 `v1` from a known 44-byte `.wav` header
/// + known first message, while the same attack yields ~50% random bit matches on `CNN v2`.
pub fn attack_known_plaintext_v1_vs_v2() -> KnownPlaintextReport {
    const WAV_HEADER_LEN: usize = 44;
    const MSG_LEN: usize = 512;

    let mut p1 = vec![0u8; MSG_LEN];
    p1[..WAV_HEADER_LEN].copy_from_slice(&make_wav_header((MSG_LEN - WAV_HEADER_LEN) as u32));
    for (i, slot) in p1[WAV_HEADER_LEN..].iter_mut().enumerate() {
        *slot = ((i * 31 + 17) & 0xFF) as u8;
    }

    let mut p2 = vec![0u8; MSG_LEN];
    p2[..WAV_HEADER_LEN].copy_from_slice(&make_wav_header((MSG_LEN - WAV_HEADER_LEN) as u32));
    for (i, slot) in p2[WAV_HEADER_LEN..].iter_mut().enumerate() {
        *slot = ((i * 73 + 99) & 0xFF) as u8;
    }

    // 2023 v1: identical keystream for equal-length messages under the same V1Key.
    let v1_key = V1Key::default();
    let c1 = v1_encrypt_bytes(&p1, &v1_key);
    let c2 = v1_encrypt_bytes(&p2, &v1_key);

    let v1_recovered_bytes = c1
        .iter()
        .zip(p1.iter())
        .zip(c2.iter().zip(p2.iter()))
        .filter(|&((&c1_b, &p1_b), (&c2_b, &p2_b))| {
            let ks = c1_b ^ p1_b;
            (c2_b ^ ks) == p2_b
        })
        .count();
    let v1_recovered_ratio = (v1_recovered_bytes as f64) / (MSG_LEN as f64);

    // CNN v2: fresh 192-bit nonce + duplex sponge absorption prevents keystream reuse.
    let registry = MapRegistry::default();
    let key = [0x42u8; 32];
    let nonce1 = [0x11u8; 24];
    let nonce2 = [0x22u8; 24];

    let v2_bit_match_ratio = match (
        AeadSession::new(&key, &nonce1, b"wav", &DEFAULT_RECIPE, &registry)
            .and_then(|s| s.seal_chunk(0, true, &p1)),
        AeadSession::new(&key, &nonce2, b"wav", &DEFAULT_RECIPE, &registry)
            .and_then(|s| s.seal_chunk(0, true, &p2)),
    ) {
        (Ok((_, ch1)), Ok((_, ch2))) => {
            let matching_bits: u64 = ch1
                .ciphertext
                .iter()
                .zip(p1.iter())
                .zip(ch2.ciphertext.iter().zip(p2.iter()))
                .map(|((&c1_b, &p1_b), (&c2_b, &p2_b))| {
                    let guessed_p2 = c2_b ^ (c1_b ^ p1_b);
                    u64::from((!(guessed_p2 ^ p2_b)).count_ones())
                })
                .sum();
            (matching_bits as f64) / ((MSG_LEN * 8) as f64)
        }
        _ => 0.0,
    };

    KnownPlaintextReport {
        message_bytes: MSG_LEN,
        wav_header_bytes: WAV_HEADER_LEN,
        v1_recovered_bytes,
        v1_recovered_ratio,
        v2_bit_match_ratio,
    }
}

// ============================================================================
// Attack 5: Ciphertext Malleability & Reduced-Bit Key Brute Force
// ============================================================================

/// Attack 5: Prove `v1` suffers silent chosen-plaintext XOR malleability, prove `CNN v2`
/// rejects 1-bit ciphertext tampering, and verify reduced-bit key search on `CNN v2`
/// requires `~2^(b-1)` mean work.
pub fn attack_malleability_and_reduced_bruteforce(key_bits: &[u32]) -> MalleabilityReport {
    let plain = b"TRANSFER 0010 USD TO ALICE      ";
    let forged = b"TRANSFER 9999 USD TO MALLORY    ";

    // Part A: v1 malleability vs v2 AEAD tamper rejection.
    let v1_key = V1Key::default();
    let v1_ct = v1_encrypt_bytes(plain, &v1_key);
    let v1_tampered: Vec<u8> = v1_ct
        .iter()
        .zip(plain.iter())
        .zip(forged.iter())
        .map(|((&c, &p), &f)| c ^ p ^ f)
        .collect();
    let v1_malleable = v1_encrypt_bytes(&v1_tampered, &v1_key) == forged;

    let registry = MapRegistry::default();
    let key = [0x9Au8; 32];
    let nonce = [0x3Cu8; 24];
    let v2_tamper_rejected =
        match seal_payload(&key, &nonce, b"tx", &DEFAULT_RECIPE, &registry, plain) {
            Ok(mut framed) => {
                if let Some(byte) = framed.get_mut(6) {
                    *byte ^= 0x01;
                }
                open_payload(&key, &nonce, b"tx", &DEFAULT_RECIPE, &registry, &framed).is_err()
            }
            Err(_) => false,
        };

    // Part B: Reduced-bit key brute force on CNN v2.
    let brute_force = key_bits
        .iter()
        .map(|&bits| run_reduced_bruteforce(bits, &registry))
        .collect();

    MalleabilityReport {
        v1_malleable,
        v2_tamper_rejected,
        brute_force,
    }
}

fn run_reduced_bruteforce(bits: u32, registry: &MapRegistry) -> BruteForcePoint {
    if bits == 0 || bits > 20 {
        return BruteForcePoint {
            key_bits: bits,
            trials: 0,
            all_recovered: false,
            mean_attempts: 0.0,
            expected_mean_attempts: 0.0,
        };
    }

    let trials: usize = if bits <= 10 {
        16
    } else if bits <= 12 {
        8
    } else {
        4
    };

    let space = 1u64 << bits;
    let mask = space - 1;
    let expected_mean_attempts = (1u64 << (bits - 1)) as f64;
    let nonce = [0xA5u8; 24];
    let plain = b"known-block-16b!";

    let mut seed = [0xB5u8; 32];
    seed[0] = bits as u8;
    let mut rng = ChaCha20Rng::from_seed(seed);

    let mut total_attempts: u64 = 0;
    let mut all_recovered = true;

    // FP bend: deterministic brute-force trial loop over reduced-entropy CNN v2 keys.
    for _ in 0..trials {
        let target_val = rng.next_u64() & mask;
        let target_key = reduced_key_from_u64(target_val);

        let Ok(session) = AeadSession::new(&target_key, &nonce, b"bf", &FAST_RECIPE, registry)
        else {
            all_recovered = false;
            continue;
        };
        let Ok((_, chunk)) = session.seal_chunk(0, true, plain) else {
            all_recovered = false;
            continue;
        };

        let mut recovered = false;
        for cand in 0..space {
            let cand_key = reduced_key_from_u64(cand);
            if let Ok(cand_sess) =
                AeadSession::new(&cand_key, &nonce, b"bf", &FAST_RECIPE, registry)
                && let Ok((_, pt)) = cand_sess.open_chunk(0, &chunk)
                && pt == plain
            {
                total_attempts += cand + 1;
                recovered = true;
                break;
            }
        }
        if !recovered {
            all_recovered = false;
        }
    }

    BruteForcePoint {
        key_bits: bits,
        trials,
        all_recovered,
        mean_attempts: (total_attempts as f64) / (trials as f64),
        expected_mean_attempts,
    }
}

fn reduced_key_from_u64(val: u64) -> [u8; 32] {
    let mut key = [0u8; 32];
    key[..8].copy_from_slice(&val.to_le_bytes());
    key
}

// ============================================================================
// Attack 6: Reduced-Round CNN Differential/Linear Bias, Chaos-vs-ARX Ablation,
//           & Key Ratcheting Audit (calling `chaos_core::CnnSponge` directly)
// ============================================================================

fn eval_round_bias_for_mode(
    base_state: &[u64; 8],
    registry: &MapRegistry,
    masks: &[(u128, u128)],
    n_trials: usize,
    rounds: usize,
    mode: SpongeMixMode,
) -> RoundBiasPoint {
    let mut rng = ChaCha20Rng::from_seed([0x62u8; 32]);
    let mut flipped_bits_total: u64 = 0;
    let mut linear_matches = vec![0u64; masks.len()];

    for t in 0..n_trials {
        let in_lo = rng.next_u64();
        let in_hi = rng.next_u64();
        let flip_bit = t % 128;
        let (in_lo2, in_hi2) = if flip_bit < 64 {
            (in_lo ^ (1u64 << flip_bit), in_hi)
        } else {
            (in_lo, in_hi ^ (1u64 << (flip_bit - 64)))
        };

        let (out_lo, out_hi) = CnnSponge::eval_reduced_round_rate(
            base_state,
            &DEFAULT_RECIPE,
            registry,
            in_lo,
            in_hi,
            rounds,
            mode,
        )
        .expect("DEFAULT_RECIPE must succeed in default MapRegistry");
        let (out_lo2, out_hi2) = CnnSponge::eval_reduced_round_rate(
            base_state,
            &DEFAULT_RECIPE,
            registry,
            in_lo2,
            in_hi2,
            rounds,
            mode,
        )
        .expect("DEFAULT_RECIPE must succeed in default MapRegistry");

        flipped_bits_total +=
            u64::from((out_lo ^ out_lo2).count_ones() + (out_hi ^ out_hi2).count_ones());

        let in_128 = u128::from(in_lo) | (u128::from(in_hi) << 64);
        let out_128 = u128::from(out_lo) | (u128::from(out_hi) << 64);
        for (cnt, &(m_in, m_out)) in linear_matches.iter_mut().zip(masks.iter()) {
            let p_in = (in_128 & m_in).count_ones() & 1;
            let p_out = (out_128 & m_out).count_ones() & 1;
            if p_in == p_out {
                *cnt += 1;
            }
        }
    }

    let diff_bit_flip_ratio = (flipped_bits_total as f64) / ((n_trials as f64) * 128.0);
    let max_linear_bias = linear_matches
        .iter()
        .map(|&cnt| ((cnt as f64) / (n_trials as f64) - 0.5).abs())
        .fold(0.0f64, f64::max);

    RoundBiasPoint {
        rounds,
        diff_bit_flip_ratio,
        max_linear_bias,
    }
}

fn pearson_corr_bytes(a: &[u8], b: &[u8]) -> f64 {
    let n = a.len().min(b.len());
    if n < 2 {
        return 0.0;
    }
    let nf = n as f64;
    let mean_a = a.iter().take(n).map(|&x| f64::from(x)).sum::<f64>() / nf;
    let mean_b = b.iter().take(n).map(|&x| f64::from(x)).sum::<f64>() / nf;

    let (cov, var_a, var_b) = a.iter().zip(b.iter()).take(n).fold(
        (0.0f64, 0.0f64, 0.0f64),
        |(cov, va, vb), (&xa, &xb)| {
            let da = f64::from(xa) - mean_a;
            let db = f64::from(xb) - mean_b;
            (cov + da * db, va + da * da, vb + db * db)
        },
    );
    let denom = (var_a * var_b).sqrt();
    if denom <= 1e-12 {
        0.0
    } else {
        cov / denom
    }
}

/// Attack 6: Measure reduced-round (`0, 1, 2, 4, 6` rounds) chosen-input differential
/// bit-flip ratio and max linear parity bias on the CNN permutation, and verify
/// multi-chunk forward-secure key ratcheting subkey independence.
pub fn attack_cnn_differential_and_linear_bias(trials: usize) -> DifferentialAuditReport {
    let n_trials = trials.max(64);
    let registry = MapRegistry::default();
    let base_state: [u64; 8] = [
        0x243F_6A88_85A3_08D3,
        0x1319_8A2E_0370_7344,
        0xA409_3822_299F_31D0,
        0x082E_FA98_EC4E_6C89,
        0x4528_21E6_38D0_1377,
        0xBE54_66CF_34E9_0C6C,
        0xC0AC_29B7_C97C_50DD,
        0x3F84_D5B5_B547_0917,
    ];

    // 32 linear mask pairs: first 16 are single-bit identity masks (exposing 0-round linearity),
    // next 16 are deterministic multi-bit masks.
    let mut mask_rng = ChaCha20Rng::from_seed([0x61u8; 32]);
    let masks: Vec<(u128, u128)> = (0..32usize)
        .map(|i| {
            if i < 16 {
                let bit = 1u128 << (i * 8);
                (bit, bit)
            } else {
                let m_in = (u128::from(mask_rng.next_u64()) << 64) | u128::from(mask_rng.next_u64());
                let m_out =
                    (u128::from(mask_rng.next_u64()) << 64) | u128::from(mask_rng.next_u64());
                (m_in | 1, m_out | 1)
            }
        })
        .collect();

    let round_counts = [0usize, 1, 2, 4, 6];
    let round_points: Vec<RoundBiasPoint> = round_counts
        .iter()
        .map(|&r| {
            eval_round_bias_for_mode(
                &base_state,
                &registry,
                &masks,
                n_trials,
                r,
                SpongeMixMode::CoupledChaosAndArx,
            )
        })
        .collect();

    let (full_round_diff_ratio, full_round_max_linear_bias) = round_points
        .last()
        .map_or((0.0, 0.5), |pt| (pt.diff_bit_flip_ratio, pt.max_linear_bias));

    // 3-way Chaos-vs-ARX ablation study directly on `CnnSponge`.
    let ablation_trials = n_trials.min(256);
    let ablation_key = [0x65u8; 32];
    let ablation_nonce = [0x66u8; 24];
    let ablation_modes: Vec<AblationModeSummary> = [
        ("Coupled-Chaos+ARX", SpongeMixMode::CoupledChaosAndArx),
        ("Chaos-Neurons-Only", SpongeMixMode::ChaosNeuronsOnly),
        ("ARX-Only", SpongeMixMode::ArxOnly),
    ]
    .into_iter()
    .map(|(label, mode)| {
        let r1 = eval_round_bias_for_mode(&base_state, &registry, &masks, ablation_trials, 1, mode);
        let r2 = eval_round_bias_for_mode(&base_state, &registry, &masks, ablation_trials, 2, mode);
        let r6 = eval_round_bias_for_mode(&base_state, &registry, &masks, ablation_trials, 6, mode);
        let stream = CnnSponge::squeeze_ablation_stream(
            &ablation_key,
            &ablation_nonce,
            &DEFAULT_RECIPE,
            &registry,
            mode,
            65_536,
        )
        .expect("ablation stream must succeed");
        let entropy = shannon_entropy(&stream);
        let nist = run_nist_battery(&stream);
        let nist_passes = [
            nist.monobit_p,
            nist.block_freq_p,
            nist.runs_p,
            nist.longest_run_p,
            nist.cusum_p,
            nist.approx_entropy_p,
            nist.dft_spectral_p,
        ]
        .into_iter()
        .filter(|&p| p >= 0.01)
        .count();

        AblationModeSummary {
            mode: label.to_string(),
            round_1_diff: r1.diff_bit_flip_ratio,
            round_1_max_bias: r1.max_linear_bias,
            round_2_diff: r2.diff_bit_flip_ratio,
            round_2_max_bias: r2.max_linear_bias,
            round_6_diff: r6.diff_bit_flip_ratio,
            round_6_max_bias: r6.max_linear_bias,
            stream_64k_entropy: entropy,
            nist_passes_out_of_7: nist_passes,
        }
    })
    .collect();

    // Multi-chunk ratcheting independence check on identical all-zero chunks.
    let key = [0x63u8; 32];
    let nonce = [0x64u8; 24];
    let zeros = vec![0u8; 8192];
    let (chunk_0_vs_chunk_1_corr, ratcheting_independent) =
        match AeadSession::new(&key, &nonce, b"ratchet-audit", &DEFAULT_RECIPE, &registry)
            .and_then(|s0| s0.seal_chunk(0, false, &zeros))
            .and_then(|(s1, ch0)| s1.seal_chunk(1, true, &zeros).map(|(_, ch1)| (ch0, ch1)))
        {
            Ok((ch0, ch1)) => {
                let corr = pearson_corr_bytes(&ch0.ciphertext, &ch1.ciphertext);
                let independent = corr.abs() < 0.05 && ch0.ciphertext != ch1.ciphertext;
                (corr, independent)
            }
            Err(_) => (1.0, false),
        };

    DifferentialAuditReport {
        trials: n_trials,
        rounds: round_points,
        full_round_diff_ratio,
        full_round_max_linear_bias,
        chunk_0_vs_chunk_1_corr,
        ratcheting_independent,
        ablation_modes,
    }
}

// ============================================================================
// Attack 7: Timing Side-Channel Audit (Welch's t-Test) & LattesFp Blinding
// ============================================================================

/// Pure Welch's two-sample t-test returning `(mean_a, mean_b, t_statistic)`.
fn welch_t_test(a: &[f64], b: &[f64]) -> (f64, f64, f64) {
    if a.len() < 2 || b.len() < 2 {
        return (0.0, 0.0, 0.0);
    }
    let na = a.len() as f64;
    let nb = b.len() as f64;
    let mean_a = a.iter().sum::<f64>() / na;
    let mean_b = b.iter().sum::<f64>() / nb;
    let var_a = a.iter().map(|&x| (x - mean_a).powi(2)).sum::<f64>() / (na - 1.0);
    let var_b = b.iter().map(|&x| (x - mean_b).powi(2)).sum::<f64>() / (nb - 1.0);
    let se = (var_a / na + var_b / nb).sqrt();
    let t = if se <= 1e-12 {
        0.0
    } else {
        (mean_a - mean_b) / se
    };
    (mean_a, mean_b, t)
}

/// Trim the top 5% OS-preemption outliers from a timing sample vector (dudect-style).
fn trim_top_outliers(samples: &[f64]) -> Vec<f64> {
    let mut sorted = samples.to_vec();
    sorted.sort_by(|x, y| x.total_cmp(y));
    let keep = ((sorted.len() * 95) / 100).max(2).min(sorted.len());
    sorted.truncate(keep);
    sorted
}

/// Shared non-inlined evaluation kernel for Attack 7 (`dudect` methodology).
///
/// Routing both operand classes through a single `#[inline(never)]` function prevents LLVM
/// from emitting separate inlined copies of `Fp64::div_pos` at different 32-byte x86 DSB
/// (µop-cache) alignments.
#[inline(never)]
fn eval_div_pos_batch(pairs: &[(Fp64, Fp64)]) -> i64 {
    let mut acc = 0_i64;
    for &(a, b) in pairs {
        acc ^= black_box(a).div_pos(black_box(b)).raw();
    }
    black_box(acc)
}

/// Attack 7: Run Welch's two-sample t-test on the division-free `Fp64::div_pos` implementation
/// comparing sparse powers-of-two against dense random bit-patterns, and verify `LattesFp`
/// projective blinding invariance across 16 distinct `blind_seed`s.
pub fn attack_timing_side_channel_audit(samples: usize) -> TimingAuditReport {
    const BATCH: usize = 64;
    const BLINDING_TRIALS: usize = 16;

    let n = samples.max(32);
    let mut rng = ChaCha20Rng::from_seed([0x71u8; 32]);

    // Pre-generate deterministic sparse (signed powers-of-two) and dense (high Hamming weight)
    // operands spanning positive/negative numerators, saturation bounds, and denominator bit-widths 1..=63.
    let sparse_pairs: Vec<(Fp64, Fp64)> = (0..BATCH)
        .map(|i| {
            let num_shift = (i * 13 + 5) % 63;
            let den_shift = (i * 19 + 3) % 63;
            let mag = 1_i64 << num_shift;
            let signed_num = if (i & 1) == 0 { mag } else { -mag };
            (Fp64::from_raw(signed_num), Fp64::from_raw(1_i64 << den_shift))
        })
        .collect();
    let dense_pairs: Vec<(Fp64, Fp64)> = (0..BATCH)
        .map(|i| {
            let den_bits = 1 + ((i * 19 + 3) % 63);
            let mask = u64::MAX >> (64 - den_bits);
            let top = 1_u64 << (den_bits - 1);
            let raw_a =
                ((rng.next_u64() | 0x5555_5555_5555_5555).rotate_left((i % 63) as u32)) as i64;
            let raw_b = (((rng.next_u64() | 0x3333_3333_3333_3333) & mask) | top) as i64;
            (Fp64::from_raw(raw_a), Fp64::from_raw(raw_b))
        })
        .collect();

    // Warmup to stabilize CPU frequency scaling (P-state / turbo ramp).
    for _ in 0..512 {
        let _ = eval_div_pos_batch(black_box(&sparse_pairs));
        let _ = eval_div_pos_batch(black_box(&dense_pairs));
    }

    let mut sparse_ns = Vec::with_capacity(n);
    let mut dense_ns = Vec::with_capacity(n);

    // FP bend: interleaved alternating measurement loop canceling drift and order bias,
    // calling one shared `#[inline(never)]` batch kernel so both classes share identical
    // instruction layout and µop-cache alignment.
    for i in 0..n {
        if (i & 1) == 0 {
            let t0 = Instant::now();
            let _ = eval_div_pos_batch(black_box(&sparse_pairs));
            sparse_ns.push(t0.elapsed().as_nanos() as f64 / (BATCH as f64));

            let t1 = Instant::now();
            let _ = eval_div_pos_batch(black_box(&dense_pairs));
            dense_ns.push(t1.elapsed().as_nanos() as f64 / (BATCH as f64));
        } else {
            let t1 = Instant::now();
            let _ = eval_div_pos_batch(black_box(&dense_pairs));
            dense_ns.push(t1.elapsed().as_nanos() as f64 / (BATCH as f64));

            let t0 = Instant::now();
            let _ = eval_div_pos_batch(black_box(&sparse_pairs));
            sparse_ns.push(t0.elapsed().as_nanos() as f64 / (BATCH as f64));
        }
    }

    let sparse_trimmed = trim_top_outliers(&sparse_ns);
    let dense_trimmed = trim_top_outliers(&dense_ns);
    let (sparse_mean_ns, dense_mean_ns, welch_t_statistic) =
        welch_t_test(&sparse_trimmed, &dense_trimmed);
    let constant_time_div_pass = welch_t_statistic.abs() < 4.5;

    // Verify LattesFp projective blinding across 16 distinct blind seeds.
    let (peer_pk, _) = lattes_keygen_from_seed(&[0x73u8; 32]);
    let mut scalar_bytes = cnn_kdf(b"LATTES-AUDIT-SCALAR", &[&[0x72u8; 32]]);
    scalar_bytes[0] = (scalar_bytes[0] & 0x7F) | 0x40;
    scalar_bytes[31] &= !3;
    let baseline = lattes_eval_u256(&scalar_bytes, &peer_pk.0);

    let mut distinct_factors: HashSet<[u8; 32]> = HashSet::with_capacity(BLINDING_TRIALS);
    let mut blinding_invariant = baseline.is_ok();

    if let Ok(expected_out) = baseline {
        // FP bend: verify 16 distinct blinding seeds randomize r while preserving exact output.
        for idx in 0..BLINDING_TRIALS {
            let mut blind_seed = [0u8; 32];
            blind_seed[0] = (idx as u8).wrapping_add(1);
            blind_seed[31] = (idx as u8).wrapping_mul(37);
            let derived_r = cnn_kdf(b"LATTES-BLIND-V1", &[&blind_seed]);
            distinct_factors.insert(derived_r);

            match lattes_eval_u256_blinded(&scalar_bytes, &peer_pk.0, &blind_seed) {
                Ok(out) if out == expected_out => {}
                _ => {
                    blinding_invariant = false;
                }
            }
        }
    }

    TimingAuditReport {
        samples_per_class: n,
        sparse_mean_ns,
        dense_mean_ns,
        welch_t_statistic,
        constant_time_div_pass,
        blinding_trials: BLINDING_TRIALS,
        distinct_blind_factors: distinct_factors.len(),
        blinding_invariant,
    }
}

// ============================================================================
// Attack 8: Toy LWE Lattice / Short-Error Search vs Production CnnLwe-768
// ============================================================================

/// Programmatic Alkim et al. (USENIX Security 2016) primal-attack Core-SVP BKZ estimator
/// for Module-LWE (`dim = n * k`, `max_samples`, modulus `q`, centered binomial parameter `eta`).
///
/// Returns `(optimal_bkz_beta, optimal_samples_m, classical_log2_ops, quantum_log2_ops)`.
pub fn estimate_mlwe_core_svp(
    dim: usize,
    max_samples: usize,
    q: u32,
    eta: u32,
) -> (usize, usize, f64, f64) {
    let sigma = (f64::from(eta) / 2.0).sqrt();
    let ln_q = f64::from(q).ln();
    let mut best_beta = usize::MAX;
    let mut best_m = max_samples;

    for m in 64..=max_samples {
        let d = dim + m + 1;
        let mut lo = 50usize;
        let mut hi = d;
        while lo < hi {
            let b = lo + (hi - lo) / 2;
            let bf = b as f64;
            let ln_delta = ((PI * bf).ln() / bf + (bf / (2.0 * PI * core::f64::consts::E)).ln())
                / (2.0 * (bf - 1.0));
            let lhs = (sigma * bf.sqrt()).ln();
            let rhs = (2.0 * bf - (d as f64) - 1.0) * ln_delta + (m as f64) * ln_q / (d as f64);
            if lhs <= rhs {
                hi = b;
            } else {
                lo = b + 1;
            }
        }
        if lo < best_beta {
            best_beta = lo;
            best_m = m;
        }
    }

    let classical = (0.292 * (best_beta as f64) * 10.0).round() / 10.0;
    let quantum = (0.265 * (best_beta as f64) * 10.0).round() / 10.0;
    (best_beta, best_m, classical, quantum)
}

#[inline]
const fn centered_mod_i64(x: i64, q: i64) -> i64 {
    let r = x.rem_euclid(q);
    if r > q / 2 { r - q } else { r }
}

/// Attack 8: Crack a toy `dim = 6, q = 3329, eta = 2` LWE instance via bounded
/// short-error search while recording `CnnLwe-768` (`3 * 256 = 768`) Core-SVP
/// classical/quantum work factors and verifying FO implicit rejection.
pub fn attack_lwe_toy_vs_production() -> LweAttackReport {
    const TOY_DIM: usize = 6;
    const TOY_SAMPLES: usize = 12;
    const Q: i64 = 3329;
    const ETA: i64 = 2;

    let mut rng = ChaCha20Rng::from_seed([0x81u8; 32]);
    let sample_cbd2 = |rng: &mut ChaCha20Rng| -> i64 {
        let b = rng.next_u32();
        let a = i64::from((b & 1) + ((b >> 1) & 1));
        let c = i64::from(((b >> 2) & 1) + ((b >> 3) & 1));
        a - c
    };

    let mut true_s = [0i64; TOY_DIM];
    // FP bend: sample deterministic toy secret vector s in [-2, 2]^6.
    for slot in &mut true_s {
        *slot = sample_cbd2(&mut rng);
    }

    let mut mat_a = [[0i64; TOY_DIM]; TOY_SAMPLES];
    let mut vec_b = [0i64; TOY_SAMPLES];
    // FP bend: generate 12 noisy LWE equations b_i = (A_i . s + e_i) mod 3329.
    for i in 0..TOY_SAMPLES {
        let mut dot = 0i64;
        for j in 0..TOY_DIM {
            let a_ij = i64::from(rng.next_u32() % (Q as u32));
            mat_a[i][j] = a_ij;
            dot += a_ij * true_s[j];
        }
        let e_i = sample_cbd2(&mut rng);
        vec_b[i] = (dot + e_i).rem_euclid(Q);
    }

    // Enumerate bounded short-error secret space [-2, 2]^6 (5^6 = 15_625 candidates).
    let total_space: u64 = 5u64.pow(TOY_DIM as u32);
    let mut candidates_checked: u64 = 0;
    let mut recovered_s: Option<[i64; TOY_DIM]> = None;

    // FP bend: exhaustive bounded short-error search over [-eta, eta]^dim.
    for idx in 0..total_space {
        candidates_checked += 1;
        let mut cand = [0i64; TOY_DIM];
        let mut rem = idx;
        for slot in &mut cand {
            *slot = (rem % 5) as i64 - ETA;
            rem /= 5;
        }

        let mut fits_all = true;
        for i in 0..TOY_SAMPLES {
            let dot: i64 = mat_a[i]
                .iter()
                .zip(cand.iter())
                .map(|(&a, &s)| a * s)
                .sum();
            let err = centered_mod_i64(vec_b[i] - dot, Q);
            if err.abs() > ETA {
                fits_all = false;
                break;
            }
        }

        if fits_all {
            recovered_s = Some(cand);
            break;
        }
    }

    let toy_cracked = recovered_s == Some(true_s);

    // Verify production CnnLwe-768 Fujisaki-Okamoto IND-CCA2 implicit rejection.
    let (pk, sk) = lwe_keygen_from_seed(&[0x82u8; 32]);
    let fo_implicit_reject_verified = match lwe_encaps_with_seed(&pk, &[0x83u8; 32]) {
        Ok((capsule, ss_enc)) => {
            let valid_ok = lwe_decaps(&sk, &capsule) == Ok(ss_enc);
            let mut tampered1 = capsule;
            tampered1[0] ^= 0x01;
            let mut tampered2 = capsule;
            tampered2[17] ^= 0x80;
            match (
                lwe_decaps(&sk, &tampered1),
                lwe_decaps(&sk, &tampered1),
                lwe_decaps(&sk, &tampered2),
            ) {
                (Ok(rej1a), Ok(rej1b), Ok(rej2)) => {
                    valid_ok && rej1a != ss_enc && rej1a == rej1b && rej1a != rej2
                }
                _ => false,
            }
        }
        Err(_) => false,
    };

    let (prod_bkz_beta, prod_optimal_samples, prod_classical_log2_ops, prod_quantum_log2_ops) =
        estimate_mlwe_core_svp(768, 768, Q as u32, ETA as u32);

    LweAttackReport {
        toy_dim: TOY_DIM,
        toy_q: Q,
        toy_eta: ETA,
        toy_candidates_checked: candidates_checked,
        toy_cracked,
        prod_dim: 768,
        prod_q: Q,
        prod_eta: ETA,
        prod_bkz_beta,
        prod_optimal_samples,
        prod_classical_log2_ops,
        prod_quantum_log2_ops,
        fo_implicit_reject_verified,
    }
}

// ============================================================================
// Attack 9: Shielded v3 Resilience & Outer Constant-Time Forgery Gate Audit
// ============================================================================

#[inline]
fn hamming_bits_32(a: &[u8; 32], b: &[u8; 32]) -> u64 {
    a.iter()
        .zip(b.iter())
        .map(|(&x, &y)| u64::from((x ^ y).count_ones()))
        .sum()
}

/// Attack 9: Audit all three Shielded v3 pillars:
/// 1. Quad-KEM 3-of-4 rail compromise resilience + low-order X25519 rejection + ML-KEM/CnnLwe FO implicit rejection.
/// 2. Cascade outer constant-time `ChaCha20-Poly1305` forgery gate (rejects before inner `CNN-v2` runs) + Welch's t-test.
/// 3. Dual-KDF half-collapse independence (`Argon2id` or `cnn_kdf_memhard` collapsed to a constant).
pub fn attack_shielded_resilience_and_ct_gate(samples: usize) -> ShieldAuditReport {
    const QUAD_TRIALS: usize = 64;
    const KDF_TRIALS: usize = 32;
    const CT_BATCH: usize = 8;

    // ------------------------------------------------------------------------
    // Pillar 2: Quad-KEM 3-of-4 rail compromise + validation + FO checks
    // ------------------------------------------------------------------------
    let (pk, sk) = quad_keygen_from_seed(&[0x91u8; 64]);
    let encaps_res = quad_encaps_with_seed(&pk, &[0x92u8; 64]);

    let (capsule_bytes, quad_low_order_x25519_rejected, quad_fo_implicit_reject_verified) =
        match encaps_res {
            Ok((capsule, ss_enc)) => {
                // Low-order X25519 rejection on both public key and capsule.
                let mut bad_pk_bytes = *pk.0;
                bad_pk_bytes[..32].fill(0u8);
                let bad_pk = QuadPublicKey(Box::new(bad_pk_bytes));
                let pk_rejected = matches!(
                    quad_encaps_with_seed(&bad_pk, &[0x94u8; 64]),
                    Err(ShieldError::InvalidPublicKey)
                );

                let mut bad_cap = capsule;
                bad_cap[..32].fill(0u8);
                let cap_rejected =
                    matches!(quad_decaps(&sk, &bad_cap), Err(ShieldError::InvalidCapsule));

                // ML-KEM-768 (offset 32) and CnnLwe-768 (offset 32 + 1088 + 32 = 1152) FO implicit rejection.
                let valid_ok = quad_decaps(&sk, &capsule) == Ok(ss_enc);
                let mut tampered_mlkem = capsule;
                tampered_mlkem[32] ^= 0x01;
                let mut tampered_lwe = capsule;
                tampered_lwe[1152] ^= 0x01;
                let fo_ok = match (
                    quad_decaps(&sk, &tampered_mlkem),
                    quad_decaps(&sk, &tampered_mlkem),
                    quad_decaps(&sk, &tampered_lwe),
                    quad_decaps(&sk, &tampered_lwe),
                ) {
                    (Ok(rm1), Ok(rm2), Ok(rl1), Ok(rl2)) => {
                        valid_ok
                            && rm1 != ss_enc
                            && rm1 == rm2
                            && rl1 != ss_enc
                            && rl1 == rl2
                            && rm1 != rl1
                    }
                    _ => false,
                };

                (capsule, pk_rejected && cap_rejected, fo_ok)
            }
            Err(_) => ([0u8; chaos_shield::QUAD_CAPSULE_LEN], false, false),
        };

    let mut quad_rng = ChaCha20Rng::from_seed([0x93u8; 32]);
    let zero_ss = [0u8; 32];
    let mut rail_avalanches = [0.0f64; 4];

    // FP bend: deterministic 3-of-4 rail compromise avalanche accumulator across all 4 rails.
    for (rail_idx, slot) in rail_avalanches.iter_mut().enumerate() {
        let mut flipped_bits: u64 = 0;
        for t in 0..QUAD_TRIALS {
            let mut s1 = [0u8; 32];
            quad_rng.fill_bytes(&mut s1);
            let mut s2 = s1;
            s2[t % 32] ^= 1u8 << (t % 8);

            let (out1, out2) = match rail_idx {
                0 => (
                    combine_quad_shared_secrets(
                        &s1,
                        &zero_ss,
                        &zero_ss,
                        &zero_ss,
                        pk.0.as_slice(),
                        &capsule_bytes,
                    ),
                    combine_quad_shared_secrets(
                        &s2,
                        &zero_ss,
                        &zero_ss,
                        &zero_ss,
                        pk.0.as_slice(),
                        &capsule_bytes,
                    ),
                ),
                1 => (
                    combine_quad_shared_secrets(
                        &zero_ss,
                        &s1,
                        &zero_ss,
                        &zero_ss,
                        pk.0.as_slice(),
                        &capsule_bytes,
                    ),
                    combine_quad_shared_secrets(
                        &zero_ss,
                        &s2,
                        &zero_ss,
                        &zero_ss,
                        pk.0.as_slice(),
                        &capsule_bytes,
                    ),
                ),
                2 => (
                    combine_quad_shared_secrets(
                        &zero_ss,
                        &zero_ss,
                        &s1,
                        &zero_ss,
                        pk.0.as_slice(),
                        &capsule_bytes,
                    ),
                    combine_quad_shared_secrets(
                        &zero_ss,
                        &zero_ss,
                        &s2,
                        &zero_ss,
                        pk.0.as_slice(),
                        &capsule_bytes,
                    ),
                ),
                _ => (
                    combine_quad_shared_secrets(
                        &zero_ss,
                        &zero_ss,
                        &zero_ss,
                        &s1,
                        pk.0.as_slice(),
                        &capsule_bytes,
                    ),
                    combine_quad_shared_secrets(
                        &zero_ss,
                        &zero_ss,
                        &zero_ss,
                        &s2,
                        pk.0.as_slice(),
                        &capsule_bytes,
                    ),
                ),
            };
            flipped_bits += hamming_bits_32(&out1, &out2);
        }
        *slot = (flipped_bits as f64) / ((QUAD_TRIALS as f64) * 256.0);
    }

    let quad_min_rail_avalanche = rail_avalanches.iter().copied().fold(f64::INFINITY, f64::min);
    let quad_max_rail_avalanche = rail_avalanches
        .iter()
        .copied()
        .fold(f64::NEG_INFINITY, f64::max);
    let quad_rail_resilience_verified = (0.40..=0.60).contains(&quad_min_rail_avalanche)
        && (0.40..=0.60).contains(&quad_max_rail_avalanche)
        && quad_low_order_x25519_rejected
        && quad_fo_implicit_reject_verified;

    // ------------------------------------------------------------------------
    // Pillar 1: Cascade outer Poly1305 early-reject & constant-time Welch t-test
    // ------------------------------------------------------------------------
    let registry = MapRegistry::default();
    let aead_key = [0x95u8; 32];
    let aead_nonce = [0x96u8; 24];
    let aead_aad = b"shield-audit-ct";
    let n_samples = samples.max(32);

    let (
        outer_forged_reject_us,
        full_cascade_open_us,
        outer_rejects_before_inner_cnn,
        outer_sparse_mean_ns,
        outer_dense_mean_ns,
        outer_forgery_welch_t,
        outer_ct_gate_pass,
    ) = match ShieldAeadSession::new(
        ShieldStreamProfile::Cascade,
        &aead_key,
        &aead_nonce,
        aead_aad,
        &DEFAULT_RECIPE,
        &registry,
    ) {
        Ok(base_sess) => {
            let big_plain = vec![0x5Au8; 65_536];
            let (forged_us, valid_us, early_reject_ok) =
                match base_sess.clone().seal_chunk(0, true, &big_plain) {
                    Ok((_, valid_frame)) => {
                        let mut forged_frame = valid_frame.clone();
                        if let Some(last) = forged_frame.last_mut() {
                            *last ^= 0x01;
                        }

                        // Measure forged outer-tag rejection (Poly1305 only, no CNN-v2),
                        // pre-cloning sessions outside the timed window.
                        let forged_iters = 16usize;
                        let forged_sessions: Vec<_> =
                            (0..forged_iters).map(|_| base_sess.clone()).collect();
                        let mut all_auth_failed = true;
                        let t_forged = Instant::now();
                        for sess in forged_sessions {
                            let res = sess.open_chunk(0, true, black_box(&forged_frame));
                            if !matches!(res, Err(ShieldError::AuthFailed)) {
                                all_auth_failed = false;
                            }
                            let _ = black_box(res);
                        }
                        let forged_us =
                            t_forged.elapsed().as_secs_f64() * 1_000_000.0 / (forged_iters as f64);

                        // Measure full valid 64 KiB Cascade decrypt (Poly1305 + CNN-v2).
                        let valid_iters = 1usize;
                        let valid_sessions: Vec<_> =
                            (0..valid_iters).map(|_| base_sess.clone()).collect();
                        let mut all_valid_ok = true;
                        let t_valid = Instant::now();
                        for sess in valid_sessions {
                            let res = sess.open_chunk(0, true, black_box(&valid_frame));
                            if !matches!(res, Ok((_, ref pt)) if pt.len() == big_plain.len()) {
                                all_valid_ok = false;
                            }
                            let _ = black_box(res);
                        }
                        let valid_us =
                            t_valid.elapsed().as_secs_f64() * 1_000_000.0 / (valid_iters as f64);

                        (
                            forged_us,
                            valid_us,
                            all_auth_failed && all_valid_ok && forged_us < valid_us * 0.25,
                        )
                    }
                    Err(_) => (0.0, 0.0, false),
                };

            // Welch's t-test on sparse vs dense 1 KiB forged frames.
            let frame_len = 1_024 + chaos_shield::CASCADE_EXTRA_LEN;
            let mut sparse_forged = vec![0u8; frame_len];
            sparse_forged[frame_len - 1] = 0x01;

            let mut dense_rng = ChaCha20Rng::from_seed([0x97u8; 32]);
            let mut dense_forged = vec![0u8; frame_len];
            dense_rng.fill_bytes(&mut dense_forged);
            for b in &mut dense_forged {
                *b |= 0x55;
            }

            // Warmup to stabilize CPU frequency scaling.
            for _ in 0..32 {
                let _ = black_box(base_sess.clone().open_chunk(0, true, black_box(&sparse_forged)));
                let _ = black_box(base_sess.clone().open_chunk(0, true, black_box(&dense_forged)));
            }

            let mut sparse_ns = Vec::with_capacity(n_samples);
            let mut dense_ns = Vec::with_capacity(n_samples);

            // FP bend: interleaved alternating timing measurement loop canceling drift and order
            // bias, with session batches pre-cloned outside Instant::now() to exclude allocator
            // overhead from the constant-time Poly1305 gate check.
            for i in 0..n_samples {
                if (i & 1) == 0 {
                    let sparse_batch: [_; CT_BATCH] = core::array::from_fn(|_| base_sess.clone());
                    let t0 = Instant::now();
                    for sess in sparse_batch {
                        let _ = black_box(sess.open_chunk(0, true, black_box(&sparse_forged)));
                    }
                    sparse_ns.push(t0.elapsed().as_nanos() as f64 / (CT_BATCH as f64));

                    let dense_batch: [_; CT_BATCH] = core::array::from_fn(|_| base_sess.clone());
                    let t1 = Instant::now();
                    for sess in dense_batch {
                        let _ = black_box(sess.open_chunk(0, true, black_box(&dense_forged)));
                    }
                    dense_ns.push(t1.elapsed().as_nanos() as f64 / (CT_BATCH as f64));
                } else {
                    let dense_batch: [_; CT_BATCH] = core::array::from_fn(|_| base_sess.clone());
                    let t1 = Instant::now();
                    for sess in dense_batch {
                        let _ = black_box(sess.open_chunk(0, true, black_box(&dense_forged)));
                    }
                    dense_ns.push(t1.elapsed().as_nanos() as f64 / (CT_BATCH as f64));

                    let sparse_batch: [_; CT_BATCH] = core::array::from_fn(|_| base_sess.clone());
                    let t0 = Instant::now();
                    for sess in sparse_batch {
                        let _ = black_box(sess.open_chunk(0, true, black_box(&sparse_forged)));
                    }
                    sparse_ns.push(t0.elapsed().as_nanos() as f64 / (CT_BATCH as f64));
                }
            }

            let sparse_trimmed = trim_top_outliers(&sparse_ns);
            let dense_trimmed = trim_top_outliers(&dense_ns);
            let (s_mean, d_mean, t_stat) = welch_t_test(&sparse_trimmed, &dense_trimmed);
            let ct_pass = t_stat.abs() < 4.5;

            (forged_us, valid_us, early_reject_ok, s_mean, d_mean, t_stat, ct_pass)
        }
        Err(_) => (0.0, 0.0, false, 0.0, 0.0, f64::NAN, false),
    };

    // ------------------------------------------------------------------------
    // Pillar 3: Dual-KDF half-collapse independence test
    // ------------------------------------------------------------------------
    let kdf_params = MemHardParams {
        m_cost_kib: 64,
        t_cost: 1,
    };
    let kdf_salt = [0x98u8; 32];
    let mut kdf_rng = ChaCha20Rng::from_seed([0x99u8; 32]);
    let mut argon_flipped: u64 = 0;
    let mut chaos_flipped: u64 = 0;
    let mut all_kdf_ok = true;

    // FP bend: deterministic half-collapse passphrase avalanche loop over 32 1-bit pairs.
    for t in 0..KDF_TRIALS {
        let mut p1 = [0u8; 16];
        kdf_rng.fill_bytes(&mut p1);
        let mut p2 = p1;
        p2[t % 16] ^= 1u8 << (t % 8);

        match (
            argon2id_only_kdf(&p1, &kdf_salt, kdf_params),
            argon2id_only_kdf(&p2, &kdf_salt, kdf_params),
            cnn_kdf_memhard(&p1, &kdf_salt, kdf_params),
            cnn_kdf_memhard(&p2, &kdf_salt, kdf_params),
        ) {
            (Ok(ha1), Ok(ha2), Ok(hc1), Ok(hc2)) => {
                // Chaos collapsed to zero, Argon2id surviving.
                let a_out1 = shield_kdf_split_prf(
                    "ergodic-v3-passphrase-audit",
                    &[&*ha1, &kdf_salt],
                    &[&zero_ss, &kdf_salt],
                );
                let a_out2 = shield_kdf_split_prf(
                    "ergodic-v3-passphrase-audit",
                    &[&*ha2, &kdf_salt],
                    &[&zero_ss, &kdf_salt],
                );
                argon_flipped += hamming_bits_32(&a_out1, &a_out2);

                // Argon2id collapsed to zero, cnn_kdf_memhard surviving.
                let c_out1 = shield_kdf_split_prf(
                    "ergodic-v3-passphrase-audit",
                    &[&zero_ss, &kdf_salt],
                    &[&hc1, &kdf_salt],
                );
                let c_out2 = shield_kdf_split_prf(
                    "ergodic-v3-passphrase-audit",
                    &[&zero_ss, &kdf_salt],
                    &[&hc2, &kdf_salt],
                );
                chaos_flipped += hamming_bits_32(&c_out1, &c_out2);
            }
            _ => {
                all_kdf_ok = false;
            }
        }
    }

    let dual_kdf_argon_surviving_avalanche = (argon_flipped as f64) / ((KDF_TRIALS as f64) * 256.0);
    let dual_kdf_chaos_surviving_avalanche = (chaos_flipped as f64) / ((KDF_TRIALS as f64) * 256.0);
    let dual_kdf_resilience_verified = all_kdf_ok
        && (0.40..=0.60).contains(&dual_kdf_argon_surviving_avalanche)
        && (0.40..=0.60).contains(&dual_kdf_chaos_surviving_avalanche);

    // Pillar 2b: FastChaCha per-chunk chaotic ratchet verification
    let (fast_stream_chunk0_chunk1_corr, fast_stream_chaos_ratchet_verified) = {
        let f_key = [0x9Au8; 32];
        let f_nonce = [0x9Bu8; 24];
        let f_aad = b"fast-ratchet-verify";
        let f_zeros = vec![0u8; 65_536];
        let s_fast = ShieldAeadSession::new(
            ShieldStreamProfile::FastChaCha,
            &f_key,
            &f_nonce,
            f_aad,
            &FAST_RECIPE,
            &registry,
        );
        let s_def = ShieldAeadSession::new(
            ShieldStreamProfile::FastChaCha,
            &f_key,
            &f_nonce,
            f_aad,
            &DEFAULT_RECIPE,
            &registry,
        );
        match (s_fast, s_def) {
            (Ok(sf0), Ok(sd0)) => match (
                sf0.seal_chunk(0, false, &f_zeros),
                sd0.seal_chunk(0, false, &f_zeros),
            ) {
                (Ok((sf1, fc0)), Ok((sd1, dc0))) => match (
                    sf1.seal_chunk(1, true, &f_zeros),
                    sd1.seal_chunk(1, true, &f_zeros),
                ) {
                    (Ok((_, fc1)), Ok((_, dc1))) => {
                        let corr = pearson_corr_bytes(&fc0[..65_536], &fc1[..65_536]);
                        let ok = fc0 != dc0 && fc1 != dc1 && fc0 != fc1 && corr.abs() < 0.05;
                        (corr, ok)
                    }
                    _ => (1.0, false),
                },
                _ => (1.0, false),
            },
            _ => (1.0, false),
        }
    };

    ShieldAuditReport {
        quad_min_rail_avalanche,
        quad_max_rail_avalanche,
        quad_low_order_x25519_rejected,
        quad_fo_implicit_reject_verified,
        quad_rail_resilience_verified,
        outer_forged_reject_us,
        full_cascade_open_us,
        outer_rejects_before_inner_cnn,
        outer_forgery_samples: n_samples,
        outer_sparse_mean_ns,
        outer_dense_mean_ns,
        outer_forgery_welch_t,
        outer_ct_gate_pass,
        fast_stream_chunk0_chunk1_corr,
        fast_stream_chaos_ratchet_verified,
        dual_kdf_argon_surviving_avalanche,
        dual_kdf_chaos_surviving_avalanche,
        dual_kdf_resilience_verified,
    }
}

// ============================================================================
// Pure number-theoretic helpers (u64 / u128, zero overflow, zero panic)
// ============================================================================

#[inline]
fn mod_mul(a: u128, b: u128, m: u128) -> u128 {
    if m <= 1 {
        return 0;
    }
    let a = a % m;
    let b = b % m;
    if m <= (1u128 << 63) {
        (a * b) % m
    } else {
        let mut res = 0u128;
        let mut x = a;
        let mut y = b;
        // FP bend: overflow-safe binary modular multiplication fallback for m > 2^63.
        while y > 0 {
            if (y & 1) == 1 {
                res = (res + x) % m;
            }
            x = (x + x) % m;
            y >>= 1;
        }
        res
    }
}

fn mod_pow(mut base: u128, mut exp: u128, m: u128) -> u128 {
    if m <= 1 {
        return 0;
    }
    let mut res = 1u128;
    base %= m;
    // FP bend: binary exponentiation mod m.
    while exp > 0 {
        if (exp & 1) == 1 {
            res = mod_mul(res, base, m);
        }
        base = mod_mul(base, base, m);
        exp >>= 1;
    }
    res
}

fn mod_inv(a: u128, m: u128) -> Option<u128> {
    if m <= 1 {
        return None;
    }
    let mut t: i128 = 0;
    let mut new_t: i128 = 1;
    let mut r: i128 = m as i128;
    let mut new_r: i128 = (a % m) as i128;

    // FP bend: iterative extended Euclidean algorithm for modular inverse.
    while new_r != 0 {
        let q = r / new_r;
        let tmp_t = t - q * new_t;
        t = new_t;
        new_t = tmp_t;

        let tmp_r = r - q * new_r;
        r = new_r;
        new_r = tmp_r;
    }

    if r != 1 {
        return None;
    }
    if t < 0 {
        t += m as i128;
    }
    Some(t as u128)
}

fn mod_sqrt_3mod4(a: u128, p: u128) -> Option<u128> {
    let a = a % p;
    if a == 0 {
        return Some(0);
    }
    let r = mod_pow(a, (p + 1) / 4, p);
    if mod_mul(r, r, p) == a {
        Some(r)
    } else {
        None
    }
}

fn gcd_u128(mut a: u128, mut b: u128) -> u128 {
    // FP bend: Euclidean GCD loop.
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    a
}

fn isqrt_ceil(n: u128) -> u128 {
    if n <= 1 {
        return n;
    }
    let r = (n as f64).sqrt() as u128;
    let mut x = r.max(1);
    // FP bend: Newton-step refinement to exact integer ceiling square root.
    while x * x < n {
        x += 1;
    }
    while x > 1 && (x - 1) * (x - 1) >= n {
        x -= 1;
    }
    x
}

/// Deterministic Miller-Rabin primality test valid for all `u64`.
fn is_prime_u64(n: u64) -> bool {
    if n < 2 {
        return false;
    }
    for &small in &[2u64, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37] {
        if n == small {
            return true;
        }
        if n.is_multiple_of(small) {
            return false;
        }
    }

    let n128 = u128::from(n);
    let mut d = n - 1;
    let s = d.trailing_zeros();
    d >>= s;

    const WITNESSES: &[u64] = &[2, 325, 9_375, 28_178, 450_775, 9_780_504, 1_795_265_022];

    // FP bend: deterministic 7-witness Miller-Rabin loop.
    for &a in WITNESSES {
        if a % n == 0 {
            continue;
        }
        let mut x = mod_pow(u128::from(a % n), u128::from(d), n128);
        if x == 1 || x == n128 - 1 {
            continue;
        }
        let mut composite = true;
        for _ in 1..s {
            x = mod_mul(x, x, n128);
            if x == n128 - 1 {
                composite = false;
                break;
            }
        }
        if composite {
            return false;
        }
    }

    true
}

fn next_prime_u64(start: u64) -> u64 {
    if start <= 2 {
        return 2;
    }
    let mut cand = start | 1;
    // FP bend: sequential odd-number prime scan.
    while !is_prime_u64(cand) {
        cand = cand.saturating_add(2);
    }
    cand
}

#[cfg(test)]
mod tests {
    use super::{
        find_safe_prime_of_bits, isqrt_ceil, solve_scaled_ecc_with_secret,
        solve_scaled_lattes_with_secret,
    };

    #[test]
    fn bsgs_solves_when_secret_is_exact_multiple_of_m() {
        let (p, _) = find_safe_prime_of_bits(20);
        let hasse_bound = p + 1 + 2 * isqrt_ceil(p);
        let m = isqrt_ceil(hasse_bound);
        let secret_multiple = 3 * m;

        let (_, _, lattes_solved) = solve_scaled_lattes_with_secret(p, secret_multiple);
        assert!(
            lattes_solved,
            "Lattes BSGS must solve when secret == 3 * m (gamma hits point at infinity)"
        );

        let (_, _, ecc_solved) = solve_scaled_ecc_with_secret(p, secret_multiple);
        assert!(
            ecc_solved,
            "ECC BSGS must solve when secret == 3 * m (gamma hits point at infinity)"
        );
    }
}
