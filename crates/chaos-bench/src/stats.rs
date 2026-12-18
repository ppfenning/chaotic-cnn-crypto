//! Pure statistical randomness and NIST SP 800-22 validity battery.

use core::f64::consts::{LN_2, PI, SQRT_2};

use chaos_core::{AeadSession, DEFAULT_RECIPE, MapRegistry};
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::{RngCore, SeedableRng};
use serde::{Deserialize, Serialize};

/// P-values for the 7 implemented NIST SP 800-22 randomness tests.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NistReport {
    pub monobit_p: f64,
    pub block_freq_p: f64,
    pub runs_p: f64,
    pub longest_run_p: f64,
    pub cusum_p: f64,
    pub approx_entropy_p: f64,
    pub dft_spectral_p: f64,
}

/// Compute byte-level Shannon entropy in bits per byte (`[0.0, 8.0]`).
pub fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }

    let mut counts = [0u64; 256];
    // FP bend: fixed-size histogram accumulator over input slice.
    for &b in bytes {
        counts[b as usize] += 1;
    }

    let n = bytes.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = (c as f64) / n;
            -p * p.log2()
        })
        .sum()
}

/// Compute the Pearson chi-square uniformity p-value across all 256 byte values (`df = 255`).
pub fn chi_square_p_value(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }

    let mut counts = [0u64; 256];
    // FP bend: fixed-size histogram accumulator over input slice.
    for &b in bytes {
        counts[b as usize] += 1;
    }

    let expected = (bytes.len() as f64) / 256.0;
    let chi2: f64 = counts
        .iter()
        .map(|&c| {
            let diff = (c as f64) - expected;
            (diff * diff) / expected
        })
        .sum();

    igamc(255.0 / 2.0, chi2 / 2.0)
}

/// Compute Pearson serial autocorrelation at byte lag `lag`.
pub fn serial_autocorr(bytes: &[u8], lag: usize) -> f64 {
    if lag == 0 || bytes.len() <= lag {
        return 0.0;
    }

    let n = bytes.len() - lag;
    let n_f = n as f64;
    let mean_x: f64 = bytes[..n].iter().map(|&b| b as f64).sum::<f64>() / n_f;
    let mean_y: f64 = bytes[lag..].iter().map(|&b| b as f64).sum::<f64>() / n_f;

    let (cov, var_x, var_y) = bytes[..n]
        .iter()
        .zip(bytes[lag..].iter())
        .fold((0.0_f64, 0.0_f64, 0.0_f64), |(c, vx, vy), (&x, &y)| {
            let dx = (x as f64) - mean_x;
            let dy = (y as f64) - mean_y;
            (c + dx * dy, vx + dx * dx, vy + dy * dy)
        });

    let denom = (var_x * var_y).sqrt();
    if denom == 0.0 { 0.0 } else { cov / denom }
}

/// Compute Pearson cross-channel correlation between left and right stereo PCM16 channels.
pub fn stereo_cross_channel_corr(samples: &[[i16; 2]]) -> f64 {
    if samples.len() < 2 {
        return 0.0;
    }

    let n_f = samples.len() as f64;
    let mean_l: f64 = samples.iter().map(|&[l, _]| l as f64).sum::<f64>() / n_f;
    let mean_r: f64 = samples.iter().map(|&[_, r]| r as f64).sum::<f64>() / n_f;

    let (cov, var_l, var_r) =
        samples
            .iter()
            .fold((0.0_f64, 0.0_f64, 0.0_f64), |(c, vl, vr), &[l, r]| {
                let dl = (l as f64) - mean_l;
                let dr = (r as f64) - mean_r;
                (c + dl * dr, vl + dl * dl, vr + dr * dr)
            });

    let denom = (var_l * var_r).sqrt();
    if denom == 0.0 { 0.0 } else { cov / denom }
}

/// Measure Strict Avalanche Criterion (SAC) bit-flip ratio for `CNN v2` across `trials` deterministic trials.
///
/// Each trial flips 1 bit in the 256-bit key and measures the fraction of flipped ciphertext bits
/// across a 64-byte block.
pub fn strict_avalanche_ratio(trials: usize) -> f64 {
    if trials == 0 {
        return 0.0;
    }

    let registry = MapRegistry::default();
    let mut rng = ChaCha20Rng::from_seed([0x5A; 32]);
    let mut total_flipped: u64 = 0;
    let mut total_bits: u64 = 0;

    // FP bend: deterministic trial accumulator over seeded single-bit key flips.
    for trial in 0..trials {
        let mut key = [0u8; 32];
        let mut nonce = [0u8; 24];
        let mut plain = [0u8; 64];
        rng.fill_bytes(&mut key);
        rng.fill_bytes(&mut nonce);
        rng.fill_bytes(&mut plain);

        let mut flipped_key = key;
        let bit_pos = (trial * 7) % 256;
        flipped_key[bit_pos / 8] ^= 1u8 << (bit_pos % 8);

        let Ok(s0) = AeadSession::new(&key, &nonce, b"sac", &DEFAULT_RECIPE, &registry) else {
            continue;
        };
        let Ok((_, c0)) = s0.seal_chunk(0, true, &plain) else {
            continue;
        };
        let Ok(s1) = AeadSession::new(&flipped_key, &nonce, b"sac", &DEFAULT_RECIPE, &registry)
        else {
            continue;
        };
        let Ok((_, c1)) = s1.seal_chunk(0, true, &plain) else {
            continue;
        };

        let flipped: u64 = c0
            .ciphertext
            .iter()
            .zip(c1.ciphertext.iter())
            .map(|(&a, &b)| u64::from((a ^ b).count_ones()))
            .sum();
        total_flipped += flipped;
        total_bits += (c0.ciphertext.len() as u64) * 8;
    }

    if total_bits == 0 {
        0.0
    } else {
        (total_flipped as f64) / (total_bits as f64)
    }
}

/// Run the 7-test NIST SP 800-22 statistical randomness battery on `bytes`.
pub fn run_nist_battery(bytes: &[u8]) -> NistReport {
    // NIST SP 800-22 §2.2 recommends M >= 20, M > 0.01 * n, and N = floor(n / M) < 100.
    // Sizing in whole bytes with a 16-byte (128-bit) floor satisfies all three constraints.
    let block_bits = 16usize.max(bytes.len().div_ceil(99)) * 8;
    NistReport {
        monobit_p: nist_monobit(bytes),
        block_freq_p: nist_block_frequency(bytes, block_bits),
        runs_p: nist_runs(bytes),
        longest_run_p: nist_longest_run_of_ones(bytes),
        cusum_p: nist_cusum_forward(bytes),
        approx_entropy_p: nist_approx_entropy(bytes),
        dft_spectral_p: nist_dft_spectral(bytes),
    }
}

/// NIST SP 800-22 §2.1: Frequency (Monobit) Test.
fn nist_monobit(bytes: &[u8]) -> f64 {
    let n = bytes.len() * 8;
    if n == 0 {
        return 0.0;
    }
    let ones: u64 = bytes.iter().map(|&b| u64::from(b.count_ones())).sum();
    let s_n = 2.0 * (ones as f64) - (n as f64);
    let s_obs = s_n.abs() / (n as f64).sqrt();
    erfc(s_obs / SQRT_2).clamp(0.0, 1.0)
}

/// NIST SP 800-22 §2.2: Frequency Test within a Block (`block_bits` must be a multiple of 8).
fn nist_block_frequency(bytes: &[u8], block_bits: usize) -> f64 {
    let block_bytes = block_bits / 8;
    if block_bytes == 0 || bytes.len() < block_bytes {
        return 0.0;
    }
    let num_blocks = bytes.len() / block_bytes;
    let m = (block_bytes * 8) as f64;

    let chi2: f64 = bytes
        .chunks_exact(block_bytes)
        .take(num_blocks)
        .map(|block| {
            let ones: u64 = block.iter().map(|&b| u64::from(b.count_ones())).sum();
            let pi = (ones as f64) / m;
            let diff = pi - 0.5;
            4.0 * m * diff * diff
        })
        .sum();

    igamc((num_blocks as f64) / 2.0, chi2 / 2.0)
}

/// NIST SP 800-22 §2.3: Runs Test.
fn nist_runs(bytes: &[u8]) -> f64 {
    let n = bytes.len() * 8;
    if n < 2 {
        return 0.0;
    }
    let n_f = n as f64;
    let ones: u64 = bytes.iter().map(|&b| u64::from(b.count_ones())).sum();
    let pi = (ones as f64) / n_f;
    let tau = 2.0 / n_f.sqrt();
    if (pi - 0.5).abs() >= tau {
        return 0.0;
    }

    let mut runs: u64 = 1;
    let mut prev_bit = (bytes[0] >> 7) & 1;

    // FP bend: sequential bit-transition counter over input bytes.
    for (byte_idx, &b) in bytes.iter().enumerate() {
        let start_shift = if byte_idx == 0 { 6 } else { 7 };
        for shift in (0..=start_shift).rev() {
            let bit = (b >> shift) & 1;
            if bit != prev_bit {
                runs += 1;
                prev_bit = bit;
            }
        }
    }

    let expected = 2.0 * n_f * pi * (1.0 - pi);
    let denom = 2.0 * (2.0 * n_f).sqrt() * pi * (1.0 - pi);
    if denom == 0.0 {
        0.0
    } else {
        erfc(((runs as f64) - expected).abs() / denom).clamp(0.0, 1.0)
    }
}

/// NIST SP 800-22 §2.4: Test for the Longest Run of Ones in a Block.
fn nist_longest_run_of_ones(bytes: &[u8]) -> f64 {
    let n = bytes.len() * 8;
    if n < 128 {
        return 0.0;
    }

    let (m_bits, k, v_min, pi_table): (usize, usize, usize, &[f64]) = if n < 6_272 {
        (8, 3, 1, &[0.2148, 0.3672, 0.2305, 0.1875])
    } else if n < 750_000 {
        (128, 5, 4, &[0.1174, 0.2430, 0.2493, 0.1752, 0.1027, 0.1124])
    } else {
        (
            10_000,
            6,
            10,
            &[0.0882, 0.2092, 0.2483, 0.1933, 0.1208, 0.0675, 0.0727],
        )
    };

    let m_bytes = m_bits / 8;
    let num_blocks = bytes.len() / m_bytes;
    if num_blocks == 0 {
        return 0.0;
    }

    let mut counts = [0u64; 7];

    // FP bend: block-wise longest-run histogram accumulator.
    for block in bytes.chunks_exact(m_bytes).take(num_blocks) {
        let mut max_run: usize = 0;
        let mut cur_run: usize = 0;
        for &b in block {
            if b == 0xFF {
                cur_run += 8;
                if cur_run > max_run {
                    max_run = cur_run;
                }
            } else if b == 0x00 {
                cur_run = 0;
            } else {
                for shift in (0..8).rev() {
                    if ((b >> shift) & 1) == 1 {
                        cur_run += 1;
                        if cur_run > max_run {
                            max_run = cur_run;
                        }
                    } else {
                        cur_run = 0;
                    }
                }
            }
        }
        let bin = max_run.saturating_sub(v_min).min(k);
        counts[bin] += 1;
    }

    let n_blocks = num_blocks as f64;
    let chi2: f64 = pi_table
        .iter()
        .enumerate()
        .map(|(i, &pi_i)| {
            let expected = n_blocks * pi_i;
            let diff = (counts[i] as f64) - expected;
            (diff * diff) / expected
        })
        .sum();

    igamc((k as f64) / 2.0, chi2 / 2.0)
}

/// NIST SP 800-22 §2.13: Cumulative Sums (Forward) Test.
fn nist_cusum_forward(bytes: &[u8]) -> f64 {
    let n = bytes.len() * 8;
    if n == 0 {
        return 0.0;
    }

    let mut sum: i64 = 0;
    let mut z: i64 = 0;

    // FP bend: sequential random-walk prefix-sum extremum tracker.
    for &b in bytes {
        for shift in (0..8).rev() {
            sum += if ((b >> shift) & 1) == 1 { 1 } else { -1 };
            let abs_s = sum.abs();
            if abs_s > z {
                z = abs_s;
            }
        }
    }

    if z == 0 {
        return 1.0;
    }

    let n_f = n as f64;
    let z_f = z as f64;
    let sqrt_n = n_f.sqrt();

    let k1_start = ((-n_f / z_f + 1.0) / 4.0).floor() as i64;
    let k1_end = ((n_f / z_f - 1.0) / 4.0).floor() as i64;
    let sum1: f64 = (k1_start..=k1_end)
        .map(|k| {
            let kf = k as f64;
            normal_cdf((4.0 * kf + 1.0) * z_f / sqrt_n)
                - normal_cdf((4.0 * kf - 1.0) * z_f / sqrt_n)
        })
        .sum();

    let k2_start = ((-n_f / z_f - 3.0) / 4.0).floor() as i64;
    let k2_end = ((n_f / z_f - 1.0) / 4.0).floor() as i64;
    let sum2: f64 = (k2_start..=k2_end)
        .map(|k| {
            let kf = k as f64;
            normal_cdf((4.0 * kf + 3.0) * z_f / sqrt_n)
                - normal_cdf((4.0 * kf + 1.0) * z_f / sqrt_n)
        })
        .sum();

    (1.0 - sum1 + sum2).clamp(0.0, 1.0)
}

/// NIST SP 800-22 §2.12: Approximate Entropy Test.
fn nist_approx_entropy(bytes: &[u8]) -> f64 {
    let n = bytes.len() * 8;
    if n < 64 {
        return 0.0;
    }

    let m: usize = if n >= 65_536 { 10 } else { 2 };

    let phi_m = approx_entropy_phi(bytes, n, m);
    let phi_m1 = approx_entropy_phi(bytes, n, m + 1);
    let apen = phi_m - phi_m1;
    let chi2 = 2.0 * (n as f64) * (LN_2 - apen);
    let df_half = f64::from(1u32 << (m - 1));

    igamc(df_half, (chi2 / 2.0).max(0.0))
}

fn approx_entropy_phi(bytes: &[u8], n: usize, m: usize) -> f64 {
    let table_len = 1usize << m;
    let mask = table_len - 1;
    let mut counts = vec![0u64; table_len];

    // Prime sliding window with the first `m - 1` bits.
    let mut window: usize = 0;
    for i in 0..(m - 1) {
        let bit = ((bytes[i / 8] >> (7 - (i % 8))) & 1) as usize;
        window = ((window << 1) | bit) & mask;
    }

    // FP bend: circular sliding-window pattern histogram over `n` bit positions.
    for i in (m - 1)..(n + m - 1) {
        let pos = if i < n { i } else { i - n };
        let bit = ((bytes[pos / 8] >> (7 - (pos % 8))) & 1) as usize;
        window = ((window << 1) | bit) & mask;
        counts[window] += 1;
    }

    let n_f = n as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = (c as f64) / n_f;
            p * p.ln()
        })
        .sum()
}

/// NIST SP 800-22 §2.6: Discrete Fourier Transform (Spectral) Test.
///
/// Uses an iterative radix-2 Cooley-Tukey FFT over the largest power-of-two bit prefix up to
/// `2^18` bits (262,144 bits, 262x above NIST's `n >= 1000` minimum) for bounded memory and runtime.
fn nist_dft_spectral(bytes: &[u8]) -> f64 {
    let total_bits = bytes.len() * 8;
    if total_bits < 1024 {
        return 0.0;
    }

    let max_fft_bits = 1usize << 18;
    let n_fft = (1usize << (usize::BITS - 1 - total_bits.leading_zeros())).min(max_fft_bits);

    let mut re = Vec::with_capacity(n_fft);
    let mut im = vec![0.0_f64; n_fft];

    // FP bend: unpack bit prefix into +/-1.0 real array for in-place radix-2 FFT.
    for &b in bytes.iter().take(n_fft / 8) {
        for shift in (0..8).rev() {
            re.push(if ((b >> shift) & 1) == 1 { 1.0 } else { -1.0 });
        }
    }

    fft_in_place(&mut re, &mut im);

    let half = n_fft / 2;
    let threshold = (2.995_732_273_553_991_f64 * (n_fft as f64)).sqrt();
    let threshold_sq = threshold * threshold;

    let n1 = re[..half]
        .iter()
        .zip(im[..half].iter())
        .filter(|&(&r, &i)| r * r + i * i < threshold_sq)
        .count() as f64;

    let n0 = 0.95 * (n_fft as f64) / 2.0;
    let d = (n1 - n0) / ((n_fft as f64) * 0.95 * 0.05 / 4.0).sqrt();

    erfc(d.abs() / SQRT_2).clamp(0.0, 1.0)
}

/// In-place iterative radix-2 Cooley-Tukey FFT (`n` must be a power of 2).
fn fft_in_place(re: &mut [f64], im: &mut [f64]) {
    let n = re.len();
    let mut j: usize = 0;

    // FP bend: standard in-place bit-reversal permutation and butterfly loops.
    for i in 1..n {
        let mut bit = n >> 1;
        while (j & bit) != 0 {
            j ^= bit;
            bit >>= 1;
        }
        j ^= bit;
        if i < j {
            re.swap(i, j);
            im.swap(i, j);
        }
    }

    let mut len = 2usize;
    while len <= n {
        let half_len = len / 2;
        let angle = -2.0 * PI / (len as f64);
        let (wlen_im, wlen_re) = angle.sin_cos();

        let mut start = 0usize;
        while start < n {
            let mut w_re = 1.0_f64;
            let mut w_im = 0.0_f64;
            for k in 0..half_len {
                let u_idx = start + k;
                let v_idx = start + k + half_len;

                let v_re = re[v_idx] * w_re - im[v_idx] * w_im;
                let v_im = re[v_idx] * w_im + im[v_idx] * w_re;

                let u_re = re[u_idx];
                let u_im = im[u_idx];

                re[u_idx] = u_re + v_re;
                im[u_idx] = u_im + v_im;
                re[v_idx] = u_re - v_re;
                im[v_idx] = u_im - v_im;

                let next_w_re = w_re * wlen_re - w_im * wlen_im;
                let next_w_im = w_re * wlen_im + w_im * wlen_re;
                w_re = next_w_re;
                w_im = next_w_im;
            }
            start += len;
        }
        len <<= 1;
    }
}

/// Complementary error function `erfc(x)` via Abramowitz & Stegun 7.1.26 (`|err| < 1.5e-7`).
fn erfc(x: f64) -> f64 {
    let z = x.abs();
    let t = 1.0 / (1.0 + 0.327_591_1 * z);
    let poly = t
        * (0.254_829_592
            + t * (-0.284_496_736
                + t * (1.421_413_741 + t * (-1.453_152_027 + t * 1.061_405_429))));
    let ans = poly * (-z * z).exp();
    if x >= 0.0 { ans } else { 2.0 - ans }
}

#[inline]
fn normal_cdf(x: f64) -> f64 {
    0.5 * erfc(-x / SQRT_2)
}

/// Lanczos approximation to `ln(Gamma(z))` for `z > 0`.
fn ln_gamma(z: f64) -> f64 {
    const COEFFS: [f64; 9] = [
        0.999_999_999_999_809_9,
        676.520_368_121_885_1,
        -1_259.139_216_722_402_8,
        771.323_428_777_653_1,
        -176.615_029_162_140_6,
        12.507_343_278_686_905,
        -0.138_571_095_265_720_12,
        9.984_369_578_019_572e-6,
        1.505_632_735_149_311_6e-7,
    ];
    let z_minus_1 = z - 1.0;
    let x: f64 = COEFFS[0]
        + COEFFS[1..]
            .iter()
            .enumerate()
            .map(|(i, &c)| c / (z_minus_1 + (i as f64) + 1.0))
            .sum::<f64>();
    let t = z_minus_1 + 7.5;
    0.5 * (2.0 * PI).ln() + (z_minus_1 + 0.5) * t.ln() - t + x.ln()
}

/// Regularized upper incomplete gamma function `Q(a, x) = igamc(a, x)`.
fn igamc(a: f64, x: f64) -> f64 {
    if a <= 0.0 {
        return 0.0;
    }
    if x <= 0.0 {
        return 1.0;
    }

    let gln = ln_gamma(a);
    let max_iter = 500usize.max((20.0 * a.sqrt()) as usize);
    let eps = 1e-14_f64;
    let fpmin = 1e-300_f64;

    if x < a + 1.0 {
        // Series representation for P(a, x), then Q = 1 - P.
        let mut ap = a;
        let mut term = 1.0 / a;
        let mut sum = term;

        // FP bend: iterative power-series convergence loop.
        for _ in 0..max_iter {
            ap += 1.0;
            term *= x / ap;
            sum += term;
            if term.abs() < sum.abs() * eps {
                break;
            }
        }
        let p = sum * (-x + a * x.ln() - gln).exp();
        (1.0 - p).clamp(0.0, 1.0)
    } else {
        // Lentz's continued fraction for Q(a, x).
        let mut b = x + 1.0 - a;
        let mut c = 1.0 / fpmin;
        let mut d = 1.0 / b;
        let mut h = d;

        // FP bend: iterative Lentz continued-fraction convergence loop.
        for i in 1..=max_iter {
            let i_f = i as f64;
            let an = -i_f * (i_f - a);
            b += 2.0;
            d = an * d + b;
            if d.abs() < fpmin {
                d = fpmin;
            }
            c = b + an / c;
            if c.abs() < fpmin {
                c = fpmin;
            }
            d = 1.0 / d;
            let del = d * c;
            h *= del;
            if (del - 1.0).abs() < eps {
                break;
            }
        }
        ((-x + a * x.ln() - gln).exp() * h).clamp(0.0, 1.0)
    }
}

#[cfg(test)]
mod tests {
    use super::igamc;

    #[test]
    fn igamc_converges_for_large_a_on_both_branches() {
        let a = 32_768.0_f64;
        // Series branch (x < a + 1.0) near x = a: Q(a, a) ≈ 0.5 for large a.
        let q_series = igamc(a, a);
        assert!(
            (q_series - 0.5).abs() < 0.005,
            "expected igamc({a}, {a}) ≈ 0.5, got {q_series}"
        );

        // Continued-fraction branch (x >= a + 1.0) just above a + 1.
        let q_cf = igamc(a, a + 2.0);
        assert!(
            (q_cf - 0.5).abs() < 0.01,
            "expected igamc({a}, {}) ≈ 0.5, got {q_cf}",
            a + 2.0
        );
    }
}
