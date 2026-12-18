//! Five executable active cryptanalysis harnesses comparing legacy `f64` / unvalidated
//! chaos schemes against `CNN v2`, `ChebyshevFp`, `LattesFp`, `ECC`, and `RSA`.
//!
//! All attack inputs and PRNG streams are strictly deterministic (zero OS randomness,
//! zero filesystem I/O). Wall-clock measurements in `attack_scaled_bit_asymmetric_race`
//! are purely observational metrics and never influence control flow or verdicts.

use core::f64::consts::PI;
use std::collections::HashMap;
use std::time::Instant;

use chaos_core::{
    AeadSession, DEFAULT_RECIPE, FAST_RECIPE, MapRegistry, open_payload, seal_payload,
};
use chaos_kem::{
    CHEB_ELEM_LEN, cheb_decaps, cheb_eval_u128, cheb_keygen_from_seed, cheb_validate_element,
    lattes_eval_u128,
};
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::{RngCore, SeedableRng};
use serde::{Deserialize, Serialize};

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
