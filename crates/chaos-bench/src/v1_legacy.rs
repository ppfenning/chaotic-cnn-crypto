//! Legacy 2023 Chaos v1 (`f64`) generator port for benchmarking and vulnerability comparison ONLY.
//!
//! Never imported by `chaos-core`, `chaos-kem`, or `chaos-cli`.

/// Exact 13 rows from `ppfenning/Symmetric-Encryption-via-CNN/master/test/metrics/file_times.csv`.
///
/// Tuple fields: `(filename, size_mb, encryption_time_sec, channels)`.
pub const V1_FILE_TIMES_CSV: &[(&str, f64, f64, u8)] = &[
    ("WAV_1MG.wav", 0.9999828338623047, 0.3276651620864868, 2),
    ("WAV_2MG.wav", 2.0069828033447266, 0.1257688283920288, 2),
    ("StarWars60.wav", 2.5234642028808594, 0.3201554536819458, 1),
    ("CantinaBand60.wav", 2.5234642028808594, 0.321362042427063, 1),
    ("WAV_5MG.wav", 5.044168472290039, 0.32382922172546386, 2),
    ("WAV_10MG.wav", 10.055669784545898, 0.6906593561172485, 2),
    (
        "698630_5674468-lq.wav",
        11.90192985534668,
        1.6946085453033448,
        2,
    ),
    (
        "temple_of_love-sisters_of_mercy.wav",
        20.509323120117188,
        2.9077480316162108,
        1,
    ),
    (
        "698692_7834424-lq.wav",
        97.32063102722168,
        9.70367889404297,
        2,
    ),
    (
        "698329_5863633-lq.wav",
        144.0389003753662,
        10.366541075706483,
        2,
    ),
    (
        "698288_5863633-lq.wav",
        166.24152946472168,
        11.928342390060426,
        2,
    ),
    (
        "698432_1089955-lq.wav",
        226.09870719909668,
        32.337061166763306,
        1,
    ),
    (
        "rainfall_1_hour.wav",
        302.8107433319092,
        43.63064527511597,
        1,
    ),
];

/// Parameters and initial conditions for the legacy 2023 4-map `f64` generator.
#[derive(Clone, Debug, PartialEq)]
pub struct V1Key {
    pub henon_a: f64,
    pub henon_b: f64,
    pub henon_x0: f64,
    pub henon_y0: f64,
    pub ikeda_u: f64,
    pub ikeda_x0: f64,
    pub ikeda_y0: f64,
    pub lorenz_sigma: f64,
    pub lorenz_rho: f64,
    pub lorenz_beta: f64,
    pub lorenz_x0: f64,
    pub lorenz_y0: f64,
    pub lorenz_z0: f64,
    pub logistic_r: f64,
    pub logistic_x0: f64,
}

impl Default for V1Key {
    fn default() -> Self {
        Self {
            henon_a: 1.4,
            henon_b: 0.3,
            henon_x0: 0.1,
            henon_y0: 0.1,
            ikeda_u: 0.9,
            ikeda_x0: 0.1,
            ikeda_y0: 0.1,
            lorenz_sigma: 10.0,
            lorenz_rho: 28.0,
            lorenz_beta: 8.0 / 3.0,
            lorenz_x0: 0.1,
            lorenz_y0: 0.0,
            lorenz_z0: 0.0,
            logistic_r: 3.99,
            logistic_x0: 0.37,
        }
    }
}

/// Legacy 2023 `__transform(x, bits) = floor(x * 10^(bits/2)) mod 2^bits`.
#[inline]
fn v1_transform(x: f64, bits: u32) -> u64 {
    if !x.is_finite() {
        return 0;
    }
    let scale = 10_f64.powi((bits / 2) as i32);
    let modulus = 1_i128 << bits;
    let floored = (x * scale).floor();
    if !floored.is_finite() {
        return 0;
    }
    (floored as i128).rem_euclid(modulus) as u64
}

#[inline]
fn lorenz_deriv(x: f64, y: f64, z: f64, sigma: f64, rho: f64, beta: f64) -> (f64, f64, f64) {
    (sigma * (y - x), x * (rho - z) - y, x * y - beta * z)
}

#[inline]
fn lorenz_rk4_step(
    x: f64,
    y: f64,
    z: f64,
    dt: f64,
    sigma: f64,
    rho: f64,
    beta: f64,
) -> (f64, f64, f64) {
    let (k1x, k1y, k1z) = lorenz_deriv(x, y, z, sigma, rho, beta);
    let (k2x, k2y, k2z) = lorenz_deriv(
        x + 0.5 * dt * k1x,
        y + 0.5 * dt * k1y,
        z + 0.5 * dt * k1z,
        sigma,
        rho,
        beta,
    );
    let (k3x, k3y, k3z) = lorenz_deriv(
        x + 0.5 * dt * k2x,
        y + 0.5 * dt * k2y,
        z + 0.5 * dt * k2z,
        sigma,
        rho,
        beta,
    );
    let (k4x, k4y, k4z) = lorenz_deriv(
        x + dt * k3x,
        y + dt * k3y,
        z + dt * k3z,
        sigma,
        rho,
        beta,
    );

    (
        x + (dt / 6.0) * (k1x + 2.0 * k2x + 2.0 * k3x + k4x),
        y + (dt / 6.0) * (k1y + 2.0 * k2y + 2.0 * k3y + k4y),
        z + (dt / 6.0) * (k1z + 2.0 * k2z + 2.0 * k3z + k4z),
    )
}

/// Generate `steps` keystream words of width `bits` (8 or 16) via the 2023 4-map 8-channel XOR.
fn generate_v1_keystream(steps: usize, bits: u32, key: &V1Key) -> Vec<u64> {
    if steps == 0 {
        return Vec::new();
    }

    let mut hx = key.henon_x0;
    let mut hy = key.henon_y0;
    let mut ix = key.ikeda_x0;
    let mut iy = key.ikeda_y0;
    let mut lx = key.lorenz_x0;
    let mut ly = key.lorenz_y0;
    let mut lz = key.lorenz_z0;
    let mut log_x = key.logistic_x0;

    // Lorenz RK4 spans t = [0, 40] across `steps` samples, sub-stepped to keep dt <= 0.01.
    let sample_dt = 40.0 / (steps as f64);
    let sub_steps = (sample_dt / 0.01).ceil().max(1.0) as usize;
    let sub_dt = sample_dt / (sub_steps as f64);

    let mut out = Vec::with_capacity(steps);

    // FP bend: hot-loop 4-map chaotic state evolution writing into pre-allocated keystream Vec.
    for _ in 0..steps {
        let word = v1_transform(hx, bits)
            ^ v1_transform(hy, bits)
            ^ v1_transform(ix, bits)
            ^ v1_transform(iy, bits)
            ^ v1_transform(lx, bits)
            ^ v1_transform(ly, bits)
            ^ v1_transform(lz, bits)
            ^ v1_transform(log_x, bits);
        out.push(word);

        // Hénon step
        let next_hx = 1.0 - key.henon_a * hx * hx + hy;
        let next_hy = key.henon_b * hx;
        hx = next_hx;
        hy = next_hy;

        // Ikeda step
        let t = 0.4 - 6.0 / (1.0 + ix * ix + iy * iy);
        let (sin_t, cos_t) = t.sin_cos();
        let next_ix = 1.0 + key.ikeda_u * (ix * cos_t - iy * sin_t);
        let next_iy = key.ikeda_u * (ix * sin_t + iy * cos_t);
        ix = next_ix;
        iy = next_iy;

        // Lorenz RK4 step over sample_dt
        for _ in 0..sub_steps {
            (lx, ly, lz) = lorenz_rk4_step(
                lx,
                ly,
                lz,
                sub_dt,
                key.lorenz_sigma,
                key.lorenz_rho,
                key.lorenz_beta,
            );
        }

        // Logistic step
        log_x = key.logistic_r * log_x * (1.0 - log_x);
    }

    out
}

/// Encrypt (or decrypt, as XOR is an involution) stereo PCM16 audio using the legacy 2023 v1 scheme.
///
/// Faithfully reproduces the 2023 vulnerability where both stereo channels are XORed with
/// the identical 16-bit keystream sample (`enc[i][0] ^ enc[i][1] == plain[i][0] ^ plain[i][1]`).
pub fn v1_encrypt_pcm16_stereo(samples: &[[i16; 2]], key: &V1Key) -> Vec<[i16; 2]> {
    let keystream = generate_v1_keystream(samples.len(), 16, key);
    samples
        .iter()
        .zip(keystream.iter())
        .map(|(&[left, right], &ks)| {
            let mask = (ks as u16) as i16;
            [left ^ mask, right ^ mask]
        })
        .collect()
}

/// Encrypt (or decrypt) arbitrary bytes using the legacy 2023 v1 8-bit keystream.
pub fn v1_encrypt_bytes(data: &[u8], key: &V1Key) -> Vec<u8> {
    let keystream = generate_v1_keystream(data.len(), 8, key);
    data.iter()
        .zip(keystream.iter())
        .map(|(&b, &ks)| b ^ (ks as u8))
        .collect()
}
