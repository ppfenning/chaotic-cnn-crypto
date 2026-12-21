#![forbid(unsafe_code)]

//! Export deterministic Q16.48 `Fp64` (and Q0.64 Logistic) phase-space trajectories
//! for two distinct initial keys across all six `DEFAULT_RECIPE` chaotic maps.
//!
//! Used by `paper/generate_figures.py` to render Figure 1 directly from `chaos-core`'s
//! division-free fixed-point arithmetic (zero IEEE-754 stepping).

use chaos_core::Fp64;
use serde::Serialize;

const HENON_A: Fp64 = Fp64::from_ratio(7, 5);
const HENON_B: Fp64 = Fp64::from_ratio(3, 10);
const HENON_BOUND: Fp64 = Fp64::from_ratio(2, 1);

const IKEDA_MU: Fp64 = Fp64::from_ratio(9, 10);
const IKEDA_OFFSET: Fp64 = Fp64::from_ratio(2, 5);
const IKEDA_SIX: Fp64 = Fp64::from_ratio(6, 1);
const IKEDA_BOUND: Fp64 = Fp64::from_ratio(4, 1);

const LORENZ_SIGMA: Fp64 = Fp64::from_ratio(10, 1);
const LORENZ_RHO: Fp64 = Fp64::from_ratio(28, 1);
const LORENZ_BETA: Fp64 = Fp64::from_ratio(8, 3);
const LORENZ_DT: Fp64 = Fp64::from_ratio(1, 128);
const LORENZ_HALF_DT: Fp64 = Fp64::from_ratio(1, 256);
const LORENZ_DT_DIV_6: Fp64 = Fp64::from_ratio(1, 768);
const LORENZ_DT_DIV_3: Fp64 = Fp64::from_ratio(1, 384);
const LORENZ_BOUND: Fp64 = Fp64::from_ratio(128, 1);

const TINKERBELL_A: Fp64 = Fp64::from_ratio(9, 10);
const TINKERBELL_B: Fp64 = Fp64::from_ratio(-6013, 10_000);
const TINKERBELL_C: Fp64 = Fp64::from_ratio(2, 1);
const TINKERBELL_D: Fp64 = Fp64::from_ratio(1, 2);
const TINKERBELL_BOUND: Fp64 = Fp64::from_ratio(2, 1);

const CHIRIKOV_K: Fp64 = Fp64::from_ratio(5, 1);

const FP64_SCALE: f64 = (1_u64 << Fp64::FRAC_BITS) as f64;
const Q64_SCALE: f64 = 18_446_744_073_709_551_616.0; // 2^64

#[derive(Serialize)]
struct TwoKey2D {
    key1: Vec<[f64; 2]>,
    key2: Vec<[f64; 2]>,
}

#[derive(Serialize)]
struct TwoKey3D {
    key1: Vec<[f64; 3]>,
    key2: Vec<[f64; 3]>,
}

#[derive(Serialize)]
struct AttractorExport {
    henon: TwoKey2D,
    ikeda: TwoKey2D,
    lorenz: TwoKey3D,
    tinkerbell: TwoKey2D,
    logistic: TwoKey2D,
    chirikov: TwoKey2D,
}

#[inline]
fn fp_to_f64(v: Fp64) -> f64 {
    (v.raw() as f64) / FP64_SCALE
}

#[inline]
fn q64_to_f64(v: u64) -> f64 {
    (v as f64) / Q64_SCALE
}

fn collect_trajectory<S: Copy, P>(
    init: S,
    burn_in: usize,
    steps: usize,
    step_fn: impl Fn(S) -> S,
    project: impl Fn(S) -> P,
) -> Vec<P> {
    let warmed = (0..burn_in).fold(init, |state, _| step_fn(state));
    (0..steps)
        .scan(warmed, |state, _| {
            let next = step_fn(*state);
            *state = next;
            Some(project(next))
        })
        .collect()
}

fn step_henon((x, y): (Fp64, Fp64)) -> (Fp64, Fp64) {
    let x1 = Fp64::ONE
        .sub(HENON_A.mul(x.mul(x)))
        .add(y)
        .fold_symmetric(HENON_BOUND);
    let y1 = HENON_B.mul(x).fold_symmetric(HENON_BOUND);
    (x1, y1)
}

fn step_ikeda((x, y): (Fp64, Fp64)) -> (Fp64, Fp64) {
    let denom = Fp64::ONE.add(x.mul(x)).add(y.mul(y));
    let t = IKEDA_OFFSET.sub(IKEDA_SIX.div_pos(denom));
    let (s, c) = t.sin_cos();
    let x1 = Fp64::ONE
        .add(IKEDA_MU.mul(x.mul(c).sub(y.mul(s))))
        .fold_symmetric(IKEDA_BOUND);
    let y1 = IKEDA_MU
        .mul(x.mul(s).add(y.mul(c)))
        .fold_symmetric(IKEDA_BOUND);
    (x1, y1)
}

#[inline]
const fn lorenz_deriv(x: Fp64, y: Fp64, z: Fp64) -> (Fp64, Fp64, Fp64) {
    let dx = LORENZ_SIGMA.mul(y.sub(x));
    let dy = x.mul(LORENZ_RHO.sub(z)).sub(y);
    let dz = x.mul(y).sub(LORENZ_BETA.mul(z));
    (dx, dy, dz)
}

#[inline]
const fn rk4_combine(k1: Fp64, k2: Fp64, k3: Fp64, k4: Fp64) -> Fp64 {
    k1.mul(LORENZ_DT_DIV_6)
        .add(k2.mul(LORENZ_DT_DIV_3))
        .add(k3.mul(LORENZ_DT_DIV_3))
        .add(k4.mul(LORENZ_DT_DIV_6))
}

fn step_lorenz((x, y, z): (Fp64, Fp64, Fp64)) -> (Fp64, Fp64, Fp64) {
    let (k1x, k1y, k1z) = lorenz_deriv(x, y, z);
    let (k2x, k2y, k2z) = lorenz_deriv(
        x.add(LORENZ_HALF_DT.mul(k1x)),
        y.add(LORENZ_HALF_DT.mul(k1y)),
        z.add(LORENZ_HALF_DT.mul(k1z)),
    );
    let (k3x, k3y, k3z) = lorenz_deriv(
        x.add(LORENZ_HALF_DT.mul(k2x)),
        y.add(LORENZ_HALF_DT.mul(k2y)),
        z.add(LORENZ_HALF_DT.mul(k2z)),
    );
    let (k4x, k4y, k4z) = lorenz_deriv(
        x.add(LORENZ_DT.mul(k3x)),
        y.add(LORENZ_DT.mul(k3y)),
        z.add(LORENZ_DT.mul(k3z)),
    );

    (
        x.add(rk4_combine(k1x, k2x, k3x, k4x))
            .fold_symmetric(LORENZ_BOUND),
        y.add(rk4_combine(k1y, k2y, k3y, k4y))
            .fold_symmetric(LORENZ_BOUND),
        z.add(rk4_combine(k1z, k2z, k3z, k4z))
            .fold_symmetric(LORENZ_BOUND),
    )
}

fn step_tinkerbell((x, y): (Fp64, Fp64)) -> (Fp64, Fp64) {
    let x1 = x
        .mul(x)
        .sub(y.mul(y))
        .add(TINKERBELL_A.mul(x))
        .add(TINKERBELL_B.mul(y))
        .fold_symmetric(TINKERBELL_BOUND);
    let y1 = TINKERBELL_C
        .mul(x.mul(y))
        .add(TINKERBELL_C.mul(x))
        .add(TINKERBELL_D.mul(y))
        .fold_symmetric(TINKERBELL_BOUND);
    (x1, y1)
}

fn step_logistic(x: u64, r_q2_62: u64) -> u64 {
    let x_u128 = (x | 1) as u128;
    let one_minus_x = (1_u128 << 64) - x_u128;
    let prod = (x_u128 * one_minus_x) >> 64;
    let raw_next = ((prod * (r_q2_62 as u128)) >> 62) as u64;
    raw_next | 1
}

fn collect_logistic_return(x0: u64, r_q2_62: u64, burn_in: usize, pairs: usize) -> Vec<[f64; 2]> {
    let warmed = (0..burn_in).fold(x0 | 1, |x, _| step_logistic(x, r_q2_62));
    (0..pairs)
        .scan(warmed, |x, _| {
            let cur = *x;
            let next = step_logistic(cur, r_q2_62);
            *x = next;
            Some([q64_to_f64(cur), q64_to_f64(next)])
        })
        .collect()
}

fn step_chirikov((p, theta): (Fp64, Fp64)) -> (Fp64, Fp64) {
    let (sin_theta, _) = theta.sin_cos();
    let p1 = p.add(CHIRIKOV_K.mul(sin_theta)).wrap_two_pi();
    let theta1 = theta.add(p1).wrap_two_pi();
    (p1, theta1)
}

fn build_export() -> AttractorExport {
    let henon = TwoKey2D {
        key1: collect_trajectory(
            (Fp64::from_ratio(5, 100), Fp64::from_ratio(-4, 100)),
            100,
            3_000,
            step_henon,
            |(x, y)| [fp_to_f64(x), fp_to_f64(y)],
        ),
        key2: collect_trajectory(
            (Fp64::from_ratio(-7, 100), Fp64::from_ratio(6, 100)),
            100,
            3_000,
            step_henon,
            |(x, y)| [fp_to_f64(x), fp_to_f64(y)],
        ),
    };

    let ikeda = TwoKey2D {
        key1: collect_trajectory(
            (Fp64::from_ratio(25, 100), Fp64::from_ratio(-35, 100)),
            100,
            3_000,
            step_ikeda,
            |(x, y)| [fp_to_f64(x), fp_to_f64(y)],
        ),
        key2: collect_trajectory(
            (Fp64::from_ratio(-45, 100), Fp64::from_ratio(30, 100)),
            100,
            3_000,
            step_ikeda,
            |(x, y)| [fp_to_f64(x), fp_to_f64(y)],
        ),
    };

    let lorenz = TwoKey3D {
        key1: collect_trajectory(
            (
                Fp64::from_ratio(5, 1),
                Fp64::from_ratio(-4, 1),
                Fp64::from_ratio(22, 1),
            ),
            200,
            3_500,
            step_lorenz,
            |(x, y, z)| [fp_to_f64(x), fp_to_f64(y), fp_to_f64(z)],
        ),
        key2: collect_trajectory(
            (
                Fp64::from_ratio(-6, 1),
                Fp64::from_ratio(5, 1),
                Fp64::from_ratio(25, 1),
            ),
            200,
            3_500,
            step_lorenz,
            |(x, y, z)| [fp_to_f64(x), fp_to_f64(y), fp_to_f64(z)],
        ),
    };

    let tinkerbell = TwoKey2D {
        key1: collect_trajectory(
            (Fp64::from_ratio(-72, 100), Fp64::from_ratio(-64, 100)),
            100,
            3_500,
            step_tinkerbell,
            |(x, y)| [fp_to_f64(x), fp_to_f64(y)],
        ),
        key2: collect_trajectory(
            (Fp64::from_ratio(-71, 100), Fp64::from_ratio(-63, 100)),
            100,
            3_500,
            step_tinkerbell,
            |(x, y)| [fp_to_f64(x), fp_to_f64(y)],
        ),
    };

    let r1 = ((39_992_u128 << 62) / 10_000) as u64;
    let r2 = ((39_998_u128 << 62) / 10_000) as u64;
    let x0_1 = (((23_u128 << 64) / 100) as u64) | 1;
    let x0_2 = (((71_u128 << 64) / 100) as u64) | 1;
    let logistic = TwoKey2D {
        key1: collect_logistic_return(x0_1, r1, 100, 500),
        key2: collect_logistic_return(x0_2, r2, 100, 500),
    };

    let chirikov = TwoKey2D {
        key1: collect_trajectory(
            (Fp64::from_ratio(11, 10), Fp64::from_ratio(23, 10)),
            100,
            2_500,
            step_chirikov,
            |(p, theta)| [fp_to_f64(theta), fp_to_f64(p)],
        ),
        key2: collect_trajectory(
            (Fp64::from_ratio(42, 10), Fp64::from_ratio(8, 10)),
            100,
            2_500,
            step_chirikov,
            |(p, theta)| [fp_to_f64(theta), fp_to_f64(p)],
        ),
    };

    AttractorExport {
        henon,
        ikeda,
        lorenz,
        tinkerbell,
        logistic,
        chirikov,
    }
}

fn main() {
    let export = build_export();
    let json = serde_json::to_string(&export).expect("serialize attractor export");
    println!("{json}");
}
