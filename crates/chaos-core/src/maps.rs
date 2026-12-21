use std::collections::BTreeMap;
use std::sync::Arc;

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{CoreError, Fp64};

/// Built-in chaotic map identifiers.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapKind {
    Henon = 0x01,
    Ikeda = 0x02,
    LorenzRk4 = 0x03,
    Tinkerbell = 0x04,
    Logistic = 0x05,
    Chirikov = 0x06,
}

impl MapKind {
    #[inline]
    const fn from_id(id: u8) -> Option<Self> {
        match id {
            0x01 => Some(Self::Henon),
            0x02 => Some(Self::Ikeda),
            0x03 => Some(Self::LorenzRk4),
            0x04 => Some(Self::Tinkerbell),
            0x05 => Some(Self::Logistic),
            0x06 => Some(Self::Chirikov),
            _ => None,
        }
    }

    #[inline]
    const fn dim(self) -> u8 {
        match self {
            Self::Henon => 2,
            Self::Ikeda => 2,
            Self::LorenzRk4 => 3,
            Self::Tinkerbell => 2,
            Self::Logistic => 1,
            Self::Chirikov => 2,
        }
    }
}

/// Default 6-map chaotic recipe covering all built-in attractors.
pub const DEFAULT_RECIPE: [u8; 6] = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06];

/// Fast 2-map chaotic recipe (Hénon + Chirikov).
pub const FAST_RECIPE: [u8; 2] = [0x01, 0x06];

const MAX_RECIPE_LEN: usize = 16;
const CUSTOM_ID_MIN: u8 = 0x80;

// Built-in map constants in Q16.48.
const HENON_A: Fp64 = Fp64::from_ratio(7, 5); // 1.4
const HENON_B: Fp64 = Fp64::from_ratio(3, 10); // 0.3
const HENON_BOUND: Fp64 = Fp64::from_ratio(2, 1);

const IKEDA_MU: Fp64 = Fp64::from_ratio(9, 10); // 0.9
const IKEDA_OFFSET: Fp64 = Fp64::from_ratio(2, 5); // 0.4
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

const TINKERBELL_A: Fp64 = Fp64::from_ratio(9, 10); // 0.9
const TINKERBELL_B: Fp64 = Fp64::from_ratio(-6013, 10_000); // -0.6013
const TINKERBELL_C: Fp64 = Fp64::from_ratio(2, 1); // 2.0
const TINKERBELL_D: Fp64 = Fp64::from_ratio(1, 2); // 0.5
const TINKERBELL_BOUND: Fp64 = Fp64::from_ratio(2, 1);

// Logistic parameter r in [3.999, 4.0) represented in Q2.62 (r = raw / 2^62).
const LOGISTIC_R_MIN_Q2_62: u64 = ((3999_u128 << 62) / 1000) as u64;
const LOGISTIC_R_SPAN_Q2_62: u128 = (u64::MAX as u128) - (LOGISTIC_R_MIN_Q2_62 as u128);
// Logistic initial state bounds in Q0.64: [0.1, 0.9).
const LOGISTIC_X_MIN_Q0_64: u64 = ((1_u128 << 64) / 10) as u64;
const LOGISTIC_X_SPAN_Q0_64: u128 = (8_u128 << 64) / 10;

const CHIRIKOV_K: Fp64 = Fp64::from_ratio(5, 1);

/// Fixed-capacity entropy output produced by a single pure map step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MapSample {
    pub words: [u64; 3],
    pub len: u8,
}

impl MapSample {
    /// Return the active slice of entropy words (`0..=3`).
    #[inline]
    pub fn as_slice(&self) -> &[u64] {
        let count = usize::from(self.len).min(self.words.len());
        match self.words.get(..count) {
            Some(slice) => slice,
            None => &self.words,
        }
    }
}

/// Extension trait for user-defined pure chaotic maps registered at IDs `0x80..=0xFF`.
pub trait CustomMapFn: Send + Sync {
    fn dim(&self) -> u8;
    fn init(&self, seed: [u64; 4]) -> [i64; 3];
    fn step(&self, state: &[i64; 3], perturbation: u64) -> ([i64; 3], MapSample);
}

#[derive(Clone)]
enum MapImpl {
    BuiltIn(MapKind),
    Custom { id: u8, func: Arc<dyn CustomMapFn> },
}

/// Immutable value representing the secret trajectory state of one chaotic map.
///
/// Zeroizes its internal coordinates and parameters on drop.
#[derive(Clone)]
pub struct MapState {
    kind: MapImpl,
    coords: [i64; 3],
    param: u64,
}

impl Drop for MapState {
    fn drop(&mut self) {
        self.coords.zeroize();
        self.param.zeroize();
    }
}

impl ZeroizeOnDrop for MapState {}

impl MapState {
    /// Return the wire/recipe identifier for this map.
    #[inline]
    pub fn kind_id(&self) -> u8 {
        match &self.kind {
            MapImpl::BuiltIn(kind) => *kind as u8,
            MapImpl::Custom { id, .. } => *id,
        }
    }

    /// Return the dimensionality (number of entropy words emitted per step).
    #[inline]
    pub fn dim(&self) -> u8 {
        match &self.kind {
            MapImpl::BuiltIn(kind) => kind.dim(),
            MapImpl::Custom { func, .. } => func.dim(),
        }
    }

    /// Advance this map by one pure deterministic step with bounded capacity perturbation.
    pub fn step(&self, perturbation: u64) -> (MapState, MapSample) {
        match &self.kind {
            MapImpl::BuiltIn(kind) => {
                let (next_coords, sample) =
                    step_built_in(*kind, self.coords, self.param, perturbation);
                (
                    MapState {
                        kind: self.kind.clone(),
                        coords: next_coords,
                        param: self.param,
                    },
                    sample,
                )
            }
            MapImpl::Custom { func, .. } => {
                let (next_coords, sample) = func.step(&self.coords, perturbation);
                (
                    MapState {
                        kind: self.kind.clone(),
                        coords: next_coords,
                        param: self.param,
                    },
                    sample,
                )
            }
        }
    }
}

/// Pure registry resolving built-in (`0x01..=0x06`) and custom (`0x80..=0xFF`) chaotic maps.
#[derive(Clone, Default)]
pub struct MapRegistry {
    custom: BTreeMap<u8, Arc<dyn CustomMapFn>>,
}

impl MapRegistry {
    /// Return a new registry with a custom map registered at `id` (`0x80..=0xFF`).
    pub fn with_custom(self, id: u8, map_fn: Arc<dyn CustomMapFn>) -> Result<Self, CoreError> {
        if id < CUSTOM_ID_MIN {
            return Err(CoreError::InvalidRecipe);
        }
        let custom = self
            .custom
            .into_iter()
            .chain(core::iter::once((id, map_fn)))
            .collect();
        Ok(Self { custom })
    }

    /// Validate that `recipe` contains `1..=16` registered map IDs without instantiating state.
    pub fn validate_recipe(&self, recipe: &[u8]) -> Result<(), CoreError> {
        if recipe.is_empty() || recipe.len() > MAX_RECIPE_LEN {
            return Err(CoreError::InvalidRecipe);
        }
        for &id in recipe {
            if MapKind::from_id(id).is_none()
                && (id < CUSTOM_ID_MIN || !self.custom.contains_key(&id))
            {
                return Err(CoreError::UnknownMapId(id));
            }
        }
        Ok(())
    }

    /// Instantiate a recipe of `1..=16` map IDs with index-domain-separated seeds.
    pub fn instantiate_recipe(
        &self,
        recipe: &[u8],
        seed_words: &[u64; 8],
    ) -> Result<Vec<MapState>, CoreError> {
        if recipe.is_empty() || recipe.len() > MAX_RECIPE_LEN {
            return Err(CoreError::InvalidRecipe);
        }

        recipe
            .iter()
            .enumerate()
            .map(|(index, &id)| {
                let map_seed = derive_map_seed(seed_words, index, id);
                if let Some(kind) = MapKind::from_id(id) {
                    Ok(init_built_in(kind, map_seed))
                } else if id >= CUSTOM_ID_MIN {
                    match self.custom.get(&id) {
                        Some(func) => Ok(MapState {
                            kind: MapImpl::Custom {
                                id,
                                func: Arc::clone(func),
                            },
                            coords: func.init(map_seed),
                            param: 0,
                        }),
                        None => Err(CoreError::UnknownMapId(id)),
                    }
                } else {
                    Err(CoreError::UnknownMapId(id))
                }
            })
            .collect()
    }
}

#[inline]
const fn splitmix64(x: u64) -> u64 {
    let z = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    let z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

#[inline]
const fn derive_map_seed(seed_words: &[u64; 8], index: usize, id: u8) -> [u64; 4] {
    let domain = ((index as u64) << 8) | (id as u64);
    let base = splitmix64(domain ^ 0x243F_6A88_85A3_08D3);
    let acc0 = splitmix64(seed_words[0] ^ seed_words[4].rotate_left(17) ^ base);
    let acc1 = splitmix64(seed_words[1] ^ seed_words[5].rotate_left(29) ^ acc0);
    let acc2 = splitmix64(seed_words[2] ^ seed_words[6].rotate_left(41) ^ acc1);
    let acc3 = splitmix64(seed_words[3] ^ seed_words[7].rotate_left(53) ^ acc2);
    let w0 = splitmix64(acc0 ^ acc3.rotate_left(13) ^ domain);
    let w1 = splitmix64(acc1 ^ w0.rotate_left(19));
    let w2 = splitmix64(acc2 ^ w1.rotate_left(23));
    let w3 = splitmix64(acc3 ^ w2.rotate_left(31));
    [w0, w1, w2, w3]
}

#[inline]
const fn seed_fp_range(word: u64, lo: Fp64, hi: Fp64) -> Fp64 {
    let frac = (word >> 16) as i128;
    let span = (hi.raw() as i128) - (lo.raw() as i128);
    let offset = (span * frac) >> Fp64::FRAC_BITS;
    Fp64::from_raw((lo.raw() as i128 + offset) as i64)
}

/// Bounded capacity perturbation in `[-2^-36, 2^-36)` (Q16.48 raw in `[-4096, 4095]`).
#[inline]
const fn tiny_perturbation(perturbation: u64, lane: u64) -> Fp64 {
    let nz = ((perturbation | perturbation.wrapping_neg()) >> 63) & 1;
    let mask = 0_i64.wrapping_sub(nz as i64);
    let mixed = splitmix64(perturbation ^ lane.wrapping_mul(0x9E37_79B9_7F4A_7C15));
    let signed = (((mixed >> 51) as i64) - 4096) & mask;
    Fp64::from_raw(signed)
}

fn init_built_in(kind: MapKind, seed: [u64; 4]) -> MapState {
    let (coords, param) = match kind {
        MapKind::Henon => {
            let lo = Fp64::from_ratio(-1, 10);
            let hi = Fp64::from_ratio(1, 10);
            let x = seed_fp_range(seed[0], lo, hi);
            let y = seed_fp_range(seed[1], lo, hi);
            ([x.raw(), y.raw(), 0], 0)
        }
        MapKind::Ikeda => {
            let lo = Fp64::from_ratio(-1, 1);
            let hi = Fp64::from_ratio(1, 1);
            let x = seed_fp_range(seed[0], lo, hi);
            let y = seed_fp_range(seed[1], lo, hi);
            ([x.raw(), y.raw(), 0], 0)
        }
        MapKind::LorenzRk4 => {
            // Seed on either wing away from the unstable origin fixed point.
            let x_mag = seed_fp_range(seed[0], Fp64::from_ratio(1, 1), Fp64::from_ratio(15, 1));
            let neg_mask = 0_u64.wrapping_sub(seed[3] & 1);
            let x_raw = ((x_mag.raw() as u64) ^ neg_mask).wrapping_sub(neg_mask) as i64;
            let x = Fp64::from_raw(x_raw);
            let y = seed_fp_range(seed[1], Fp64::from_ratio(-15, 1), Fp64::from_ratio(15, 1));
            let z = seed_fp_range(seed[2], Fp64::from_ratio(15, 1), Fp64::from_ratio(35, 1));
            ([x.raw(), y.raw(), z.raw()], 0)
        }
        MapKind::Tinkerbell => {
            // Seed in the basin near (-0.72, -0.64).
            let x = seed_fp_range(
                seed[0],
                Fp64::from_ratio(-74, 100),
                Fp64::from_ratio(-70, 100),
            );
            let y = seed_fp_range(
                seed[1],
                Fp64::from_ratio(-66, 100),
                Fp64::from_ratio(-62, 100),
            );
            ([x.raw(), y.raw(), 0], 0)
        }
        MapKind::Logistic => {
            let x_offset = ((seed[0] as u128) * LOGISTIC_X_SPAN_Q0_64) >> 64;
            let x = (LOGISTIC_X_MIN_Q0_64.wrapping_add(x_offset as u64)) | 1;
            let r_offset = ((seed[1] as u128) * LOGISTIC_R_SPAN_Q2_62) >> 64;
            let r = LOGISTIC_R_MIN_Q2_62.wrapping_add(r_offset as u64);
            ([x as i64, 0, 0], r)
        }
        MapKind::Chirikov => {
            let p = seed_fp_range(seed[0], Fp64::from_raw(0), Fp64::TWO_PI);
            let theta = seed_fp_range(seed[1], Fp64::from_raw(0), Fp64::TWO_PI);
            ([p.raw(), theta.raw(), 0], 0)
        }
    };

    MapState {
        kind: MapImpl::BuiltIn(kind),
        coords,
        param,
    }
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

fn step_built_in(
    kind: MapKind,
    coords: [i64; 3],
    param: u64,
    perturbation: u64,
) -> ([i64; 3], MapSample) {
    match kind {
        MapKind::Henon => {
            let x = Fp64::from_raw(coords[0]);
            let y = Fp64::from_raw(coords[1]);
            let px = tiny_perturbation(perturbation, 1);
            let py = tiny_perturbation(perturbation, 2);

            let x1 = Fp64::ONE
                .sub(HENON_A.mul(x.mul(x)))
                .add(y)
                .add(px)
                .fold_symmetric(HENON_BOUND);
            let y1 = HENON_B.mul(x).add(py).fold_symmetric(HENON_BOUND);

            let sample = MapSample {
                words: [x1.extract_entropy_word(), y1.extract_entropy_word(), 0],
                len: 2,
            };
            ([x1.raw(), y1.raw(), 0], sample)
        }
        MapKind::Ikeda => {
            let x = Fp64::from_raw(coords[0]);
            let y = Fp64::from_raw(coords[1]);
            let px = tiny_perturbation(perturbation, 1);
            let py = tiny_perturbation(perturbation, 2);

            let denom = Fp64::ONE.add(x.mul(x)).add(y.mul(y));
            let t = IKEDA_OFFSET.sub(IKEDA_SIX.div_pos(denom));
            let (s, c) = t.sin_cos();

            let x1 = Fp64::ONE
                .add(IKEDA_MU.mul(x.mul(c).sub(y.mul(s))))
                .add(px)
                .fold_symmetric(IKEDA_BOUND);
            let y1 = IKEDA_MU
                .mul(x.mul(s).add(y.mul(c)))
                .add(py)
                .fold_symmetric(IKEDA_BOUND);

            let sample = MapSample {
                words: [x1.extract_entropy_word(), y1.extract_entropy_word(), 0],
                len: 2,
            };
            ([x1.raw(), y1.raw(), 0], sample)
        }
        MapKind::LorenzRk4 => {
            let x = Fp64::from_raw(coords[0]);
            let y = Fp64::from_raw(coords[1]);
            let z = Fp64::from_raw(coords[2]);
            let px = tiny_perturbation(perturbation, 1);
            let py = tiny_perturbation(perturbation, 2);
            let pz = tiny_perturbation(perturbation, 3);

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

            let x1 = x
                .add(rk4_combine(k1x, k2x, k3x, k4x))
                .add(px)
                .fold_symmetric(LORENZ_BOUND);
            let y1 = y
                .add(rk4_combine(k1y, k2y, k3y, k4y))
                .add(py)
                .fold_symmetric(LORENZ_BOUND);
            let z1 = z
                .add(rk4_combine(k1z, k2z, k3z, k4z))
                .add(pz)
                .fold_symmetric(LORENZ_BOUND);

            let sample = MapSample {
                words: [
                    x1.extract_entropy_word(),
                    y1.extract_entropy_word(),
                    z1.extract_entropy_word(),
                ],
                len: 3,
            };
            ([x1.raw(), y1.raw(), z1.raw()], sample)
        }
        MapKind::Tinkerbell => {
            let x = Fp64::from_raw(coords[0]);
            let y = Fp64::from_raw(coords[1]);
            let px = tiny_perturbation(perturbation, 1);
            let py = tiny_perturbation(perturbation, 2);

            let x1 = x
                .mul(x)
                .sub(y.mul(y))
                .add(TINKERBELL_A.mul(x))
                .add(TINKERBELL_B.mul(y))
                .add(px)
                .fold_symmetric(TINKERBELL_BOUND);
            let y1 = TINKERBELL_C
                .mul(x.mul(y))
                .add(TINKERBELL_C.mul(x))
                .add(TINKERBELL_D.mul(y))
                .add(py)
                .fold_symmetric(TINKERBELL_BOUND);

            let sample = MapSample {
                words: [x1.extract_entropy_word(), y1.extract_entropy_word(), 0],
                len: 2,
            };
            ([x1.raw(), y1.raw(), 0], sample)
        }
        MapKind::Logistic => {
            let x = (coords[0] as u64) | 1;
            let x_u128 = x as u128;
            let one_minus_x = (1_u128 << 64) - x_u128;
            let prod = (x_u128 * one_minus_x) >> 64;
            let raw_next = ((prod * (param as u128)) >> 62) as u64;
            let nz = ((perturbation | perturbation.wrapping_neg()) >> 63) & 1;
            let nz_mask = 0_u64.wrapping_sub(nz);
            let low_pert = splitmix64(perturbation) & 0xFFFF & nz_mask;
            // Odd-LSB guard prevents dyadic trailing-zero cascades into raw 0 across 2^63 odd states.
            let next = (raw_next ^ low_pert) | 1;

            let sample = MapSample {
                words: [splitmix64(next), 0, 0],
                len: 1,
            };
            ([next as i64, 0, 0], sample)
        }
        MapKind::Chirikov => {
            let p = Fp64::from_raw(coords[0]);
            let theta = Fp64::from_raw(coords[1]);
            let pp = tiny_perturbation(perturbation, 1);
            let pt = tiny_perturbation(perturbation, 2);

            let (sin_theta, _) = theta.sin_cos();
            let p1 = p.add(CHIRIKOV_K.mul(sin_theta)).add(pp).wrap_two_pi();
            let theta1 = theta.add(p1).add(pt).wrap_two_pi();

            let sample = MapSample {
                words: [p1.extract_entropy_word(), theta1.extract_entropy_word(), 0],
                len: 2,
            };
            ([p1.raw(), theta1.raw(), 0], sample)
        }
    }
}
