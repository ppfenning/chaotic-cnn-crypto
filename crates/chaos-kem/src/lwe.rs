use chaos_core::{CnnSponge, DEFAULT_RECIPE, MapRegistry, cnn_kdf};
use subtle::{ConditionallySelectable, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::KemError;

const LWE_N: usize = 256;
const LWE_K: usize = 3;
const LWE_POLY_BYTES: usize = 384; // 256 * 12 / 8
const LWE_POLY_VEC_LEN: usize = LWE_K * LWE_POLY_BYTES; // 1152

const Q_U16: u16 = 3329;
const Q_I64: i64 = 3329;
const Q_HALF_ROUND: u16 = 1665; // ceil(3329 / 2)
const DECODE_LO: i32 = 833;
const DECODE_HI: i32 = 2496;

/// `floor(2^48 / 3329) = 84_552_411_147`.
const BARRETT_MUL: i128 = 84_552_411_147;
const BARRETT_SHIFT: u32 = 48;

/// Byte length of a `CnnLwe-768` public key (`32`-byte `rho` + `3 * 384`-byte `t`).
pub const LWE_PK_LEN: usize = 32 + LWE_POLY_VEC_LEN; // 1184

/// Byte length of a `CnnLwe-768` capsule (`3 * 384`-byte `u` + `384`-byte `v`).
pub const LWE_CAPSULE_LEN: usize = LWE_POLY_VEC_LEN + LWE_POLY_BYTES; // 1536

/// Byte length of a serialized `CnnLwe-768` secret key (`s || pk || pk_hash || z_reject`).
pub const LWE_SK_LEN: usize = LWE_POLY_VEC_LEN + LWE_PK_LEN + 32 + 32; // 2400

const LWE_KEYGEN_D_CTX: &[u8] = b"CNN-LWE-KEYGEN-D";
const LWE_KEYGEN_Z_CTX: &[u8] = b"CNN-LWE-KEYGEN-Z";
const LWE_RHO_CTX: &[u8] = b"CNN-LWE-RHO";
const LWE_SIGMA_CTX: &[u8] = b"CNN-LWE-SIGMA";
const LWE_PK_HASH_CTX: &[u8] = b"CNN-LWE-PK-HASH";
const LWE_FO_K_CTX: &[u8] = b"CNN-LWE-FO-K";
const LWE_FO_R_CTX: &[u8] = b"CNN-LWE-FO-R";
const LWE_REJECT_CTX: &[u8] = b"LWE-REJECT";

const LWE_MATRIX_DOMAIN: &[u8] = b"CNN-LWE-MATRIX-A-V1";
const LWE_CBD_DOMAIN: &[u8] = b"CNN-LWE-CBD2-V1";

type Poly = [u16; LWE_N];
type PolyVec = [Poly; LWE_K];
type PolyMat = [PolyVec; LWE_K];

/// Post-quantum `CnnLwe-768` public key (`rho || packed t`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LwePublicKey(pub [u8; LWE_PK_LEN]);

/// Post-quantum `CnnLwe-768` secret key (`s`, `pk`, `pk_hash`, `z_reject`), zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct LweSecretKey {
    s_bytes: [u8; LWE_POLY_VEC_LEN],
    pk: [u8; LWE_PK_LEN],
    pk_hash: [u8; 32],
    z_reject: [u8; 32],
}

impl LweSecretKey {
    pub(crate) fn pk_bytes(&self) -> &[u8; LWE_PK_LEN] {
        &self.pk
    }

    /// Serialize this `CnnLwe-768` secret key into its canonical 2400-byte layout
    /// (`s || pk || pk_hash || z_reject`).
    pub fn to_bytes(&self) -> [u8; LWE_SK_LEN] {
        // FP bend: localized fixed-size serialization buffer.
        let mut out = [0u8; LWE_SK_LEN];
        let mut offset = 0usize;
        out[offset..offset + LWE_POLY_VEC_LEN].copy_from_slice(&self.s_bytes);
        offset += LWE_POLY_VEC_LEN;
        out[offset..offset + LWE_PK_LEN].copy_from_slice(&self.pk);
        offset += LWE_PK_LEN;
        out[offset..offset + 32].copy_from_slice(&self.pk_hash);
        offset += 32;
        out[offset..offset + 32].copy_from_slice(&self.z_reject);
        out
    }

    /// Deserialize and validate a `CnnLwe-768` secret key from its canonical 2400-byte layout.
    pub fn from_bytes(mut bytes: [u8; LWE_SK_LEN]) -> Result<Self, KemError> {
        let mut s_bytes = [0u8; LWE_POLY_VEC_LEN];
        let mut pk = [0u8; LWE_PK_LEN];
        let mut pk_hash = [0u8; 32];
        let mut z_reject = [0u8; 32];

        let mut offset = 0usize;
        s_bytes.copy_from_slice(&bytes[offset..offset + LWE_POLY_VEC_LEN]);
        offset += LWE_POLY_VEC_LEN;
        pk.copy_from_slice(&bytes[offset..offset + LWE_PK_LEN]);
        offset += LWE_PK_LEN;
        pk_hash.copy_from_slice(&bytes[offset..offset + 32]);
        offset += 32;
        z_reject.copy_from_slice(&bytes[offset..offset + 32]);
        bytes.zeroize();

        if decode_poly_vec_12_checked(&s_bytes).is_err()
            || decode_poly_vec_12_checked(&pk[32..]).is_err()
        {
            s_bytes.zeroize();
            z_reject.zeroize();
            return Err(KemError::InvalidKeyFormat);
        }

        let expected_hash = cnn_kdf(LWE_PK_HASH_CTX, &[&pk]);
        if !bool::from(pk_hash.ct_eq(&expected_hash)) {
            s_bytes.zeroize();
            z_reject.zeroize();
            return Err(KemError::InvalidKeyFormat);
        }

        Ok(Self {
            s_bytes,
            pk,
            pk_hash,
            z_reject,
        })
    }
}

/// Constant-time Barrett reduction modulo `q = 3329` with zero `/` or `%` operators.
///
/// Exact for all signed `x` with `|x| <= 2^35`.
#[inline]
const fn ct_barrett_reduce_q(x: i64) -> u16 {
    let t = ((x as i128) * BARRETT_MUL) >> BARRETT_SHIFT;
    let r = ((x as i128) - t * (Q_I64 as i128)) as i64;
    let neg_mask = r >> 63;
    let r = r + (neg_mask & Q_I64);
    let diff = r - Q_I64;
    let borrow_mask = diff >> 63;
    (diff + (borrow_mask & Q_I64)) as u16
}

fn poly_add(a: &Poly, b: &Poly) -> Poly {
    // FP bend: localized fixed-size polynomial coefficient addition.
    let mut out = [0u16; LWE_N];
    for i in 0..LWE_N {
        out[i] = ct_barrett_reduce_q(i64::from(a[i]) + i64::from(b[i]));
    }
    out
}

fn poly_sub(a: &Poly, b: &Poly) -> Poly {
    // FP bend: localized fixed-size polynomial coefficient subtraction.
    let mut out = [0u16; LWE_N];
    for i in 0..LWE_N {
        out[i] = ct_barrett_reduce_q(i64::from(a[i]) - i64::from(b[i]));
    }
    out
}

fn poly_mul_negacyclic(a: &Poly, b: &Poly) -> Poly {
    // FP bend: localized schoolbook negacyclic accumulator over Z_3329[X]/(X^256 + 1).
    let mut acc = [0i64; LWE_N];
    for (i, &ai) in a.iter().enumerate() {
        let ai64 = i64::from(ai);
        for (j, &bj) in b.iter().enumerate() {
            let prod = ai64 * i64::from(bj);
            let sum = i + j;
            if sum < LWE_N {
                acc[sum] += prod;
            } else {
                acc[sum - LWE_N] -= prod;
            }
        }
    }
    let mut out = [0u16; LWE_N];
    for (dst, &val) in out.iter_mut().zip(acc.iter()) {
        *dst = ct_barrett_reduce_q(val);
    }
    out
}

fn poly_vec_dot(a: &PolyVec, b: &PolyVec) -> Poly {
    // FP bend: localized 3-element module inner product accumulator.
    let mut acc = [0u16; LWE_N];
    for i in 0..LWE_K {
        let prod = poly_mul_negacyclic(&a[i], &b[i]);
        acc = poly_add(&acc, &prod);
    }
    acc
}

fn encode_poly_12(poly: &Poly) -> [u8; LWE_POLY_BYTES] {
    // FP bend: localized 12-bit polynomial packing into 384 bytes.
    let mut out = [0u8; LWE_POLY_BYTES];
    for pair in 0..128 {
        let c0 = poly[pair << 1];
        let c1 = poly[(pair << 1) | 1];
        let base = pair * 3;
        out[base] = (c0 & 0xFF) as u8;
        out[base + 1] = (((c0 >> 8) & 0x0F) | ((c1 & 0x0F) << 4)) as u8;
        out[base + 2] = ((c1 >> 4) & 0xFF) as u8;
    }
    out
}

fn encode_poly_vec_12(vec: &PolyVec) -> [u8; LWE_POLY_VEC_LEN] {
    // FP bend: localized 3-polynomial packing buffer.
    let mut out = [0u8; LWE_POLY_VEC_LEN];
    for (idx, poly) in vec.iter().enumerate() {
        let encoded = encode_poly_12(poly);
        let start = idx * LWE_POLY_BYTES;
        out[start..start + LWE_POLY_BYTES].copy_from_slice(&encoded);
    }
    out
}

fn decode_poly_12_checked(bytes: &[u8]) -> Result<Poly, KemError> {
    if bytes.len() != LWE_POLY_BYTES {
        return Err(KemError::InvalidPublicElement);
    }
    // FP bend: localized 12-bit polynomial unpacking with strict `< 3329` validation.
    let mut out = [0u16; LWE_N];
    for pair in 0..128 {
        let base = pair * 3;
        let b0 = bytes[base];
        let b1 = bytes[base + 1];
        let b2 = bytes[base + 2];
        let c0 = u16::from(b0) | (u16::from(b1 & 0x0F) << 8);
        let c1 = u16::from(b1 >> 4) | (u16::from(b2) << 4);
        if c0 >= Q_U16 || c1 >= Q_U16 {
            return Err(KemError::InvalidPublicElement);
        }
        out[pair << 1] = c0;
        out[(pair << 1) | 1] = c1;
    }
    Ok(out)
}

fn decode_poly_12_reduced(bytes: &[u8]) -> Poly {
    // FP bend: localized 12-bit polynomial unpacking reduced mod q without early error leak.
    let mut out = [0u16; LWE_N];
    if bytes.len() != LWE_POLY_BYTES {
        return out;
    }
    for pair in 0..128 {
        let base = pair * 3;
        let b0 = bytes[base];
        let b1 = bytes[base + 1];
        let b2 = bytes[base + 2];
        let c0 = u16::from(b0) | (u16::from(b1 & 0x0F) << 8);
        let c1 = u16::from(b1 >> 4) | (u16::from(b2) << 4);
        out[pair << 1] = ct_barrett_reduce_q(i64::from(c0));
        out[(pair << 1) | 1] = ct_barrett_reduce_q(i64::from(c1));
    }
    out
}

fn decode_poly_vec_12_checked(bytes: &[u8]) -> Result<PolyVec, KemError> {
    if bytes.len() != LWE_POLY_VEC_LEN {
        return Err(KemError::InvalidPublicElement);
    }
    let p0 = decode_poly_12_checked(&bytes[0..LWE_POLY_BYTES])?;
    let p1 = decode_poly_12_checked(&bytes[LWE_POLY_BYTES..2 * LWE_POLY_BYTES])?;
    let p2 = decode_poly_12_checked(&bytes[2 * LWE_POLY_BYTES..3 * LWE_POLY_BYTES])?;
    Ok([p0, p1, p2])
}

fn decode_poly_vec_12_reduced(bytes: &[u8]) -> PolyVec {
    let p0 = decode_poly_12_reduced(&bytes[0..LWE_POLY_BYTES]);
    let p1 = decode_poly_12_reduced(&bytes[LWE_POLY_BYTES..2 * LWE_POLY_BYTES]);
    let p2 = decode_poly_12_reduced(&bytes[2 * LWE_POLY_BYTES..3 * LWE_POLY_BYTES]);
    [p0, p1, p2]
}

fn sample_uniform_poly(rho: &[u8; 32], row: u8, col: u8) -> Poly {
    let mut nonce = [0u8; 24];
    nonce[0] = row;
    nonce[1] = col;
    let registry = MapRegistry::default();
    let mut sponge =
        CnnSponge::init(LWE_MATRIX_DOMAIN, rho, &nonce, &DEFAULT_RECIPE, &registry)
            .expect("built-in DEFAULT_RECIPE must initialize in default MapRegistry");

    // FP bend: localized rejection-sampling loop over public seed `rho` for matrix entry A[row][col].
    let mut out = [0u16; LWE_N];
    let mut idx = 0usize;
    while idx < LWE_N {
        let (next_sponge, block) = sponge.squeeze_32();
        sponge = next_sponge;
        // Consume 30 bytes = 10 groups of 3 bytes = 20 12-bit candidates per squeeze.
        for g in 0..10 {
            let base = g * 3;
            let d1 = u16::from(block[base]) | (u16::from(block[base + 1] & 0x0F) << 8);
            let d2 = u16::from(block[base + 1] >> 4) | (u16::from(block[base + 2]) << 4);
            if d1 < Q_U16 && idx < LWE_N {
                out[idx] = d1;
                idx += 1;
            }
            if d2 < Q_U16 && idx < LWE_N {
                out[idx] = d2;
                idx += 1;
            }
        }
    }
    out
}

fn expand_matrix_a(rho: &[u8; 32]) -> PolyMat {
    [
        [
            sample_uniform_poly(rho, 0, 0),
            sample_uniform_poly(rho, 0, 1),
            sample_uniform_poly(rho, 0, 2),
        ],
        [
            sample_uniform_poly(rho, 1, 0),
            sample_uniform_poly(rho, 1, 1),
            sample_uniform_poly(rho, 1, 2),
        ],
        [
            sample_uniform_poly(rho, 2, 0),
            sample_uniform_poly(rho, 2, 1),
            sample_uniform_poly(rho, 2, 2),
        ],
    ]
}

fn sample_cbd2_poly(sigma: &[u8; 32], nonce_idx: u8) -> Poly {
    let mut nonce = [0u8; 24];
    nonce[0] = nonce_idx;
    let registry = MapRegistry::default();
    let mut sponge =
        CnnSponge::init(LWE_CBD_DOMAIN, sigma, &nonce, &DEFAULT_RECIPE, &registry)
            .expect("built-in DEFAULT_RECIPE must initialize in default MapRegistry");

    // FP bend: localized constant-time CBD_2 sampling (128 bytes = 4 squeezes for 256 coeffs).
    let mut out = [0u16; LWE_N];
    for blk_idx in 0..4 {
        let (next_sponge, raw_block) = sponge.squeeze_32();
        sponge = next_sponge;
        let block = Zeroizing::new(raw_block);
        let coeff_base = blk_idx << 6; // 64 coeffs per 32-byte block
        for (byte_idx, &byte) in block.iter().enumerate() {
            let lo = byte & 0x0F;
            let hi = byte >> 4;
            let a0 = (lo & 1) + ((lo >> 1) & 1);
            let b0 = ((lo >> 2) & 1) + ((lo >> 3) & 1);
            let a1 = (hi & 1) + ((hi >> 1) & 1);
            let b1 = ((hi >> 2) & 1) + ((hi >> 3) & 1);
            let c_idx = coeff_base + (byte_idx << 1);
            out[c_idx] = ct_barrett_reduce_q(i64::from(a0) - i64::from(b0));
            out[c_idx + 1] = ct_barrett_reduce_q(i64::from(a1) - i64::from(b1));
        }
    }
    out
}

fn encode_message_poly(msg: &[u8; 32]) -> Poly {
    // FP bend: localized constant-time message bit expansion into {0, 1665}.
    let mut out = [0u16; LWE_N];
    for (byte_idx, &byte) in msg.iter().enumerate() {
        let base = byte_idx << 3;
        for bit_idx in 0..8 {
            let bit = u16::from((byte >> bit_idx) & 1);
            let mask = 0u16.wrapping_sub(bit);
            out[base + bit_idx] = mask & Q_HALF_ROUND;
        }
    }
    out
}

fn decode_message_poly(poly: &Poly) -> [u8; 32] {
    // FP bend: localized constant-time threshold decoding of 256 coefficients into 32 bytes.
    let mut out = [0u8; 32];
    for (byte_idx, slot) in out.iter_mut().enumerate() {
        let base = byte_idx << 3;
        let mut acc = 0u8;
        for bit_idx in 0..8 {
            let w = i32::from(poly[base + bit_idx]);
            let ge_lo = !((w - DECODE_LO) >> 31);
            let le_hi = !((DECODE_HI - w) >> 31);
            let bit = ((ge_lo & le_hi) & 1) as u8;
            acc |= bit << bit_idx;
        }
        *slot = acc;
    }
    out
}

fn pke_encrypt(
    pk: &LwePublicKey,
    msg: &[u8; 32],
    coins: &[u8; 32],
) -> Result<[u8; LWE_CAPSULE_LEN], KemError> {
    let rho: &[u8; 32] = pk.0[..32]
        .try_into()
        .map_err(|_| KemError::InvalidPublicElement)?;
    let t = decode_poly_vec_12_checked(&pk.0[32..])?;
    let mat_a = expand_matrix_a(rho);

    let r = Zeroizing::new([
        sample_cbd2_poly(coins, 0),
        sample_cbd2_poly(coins, 1),
        sample_cbd2_poly(coins, 2),
    ]);
    let e1 = Zeroizing::new([
        sample_cbd2_poly(coins, 3),
        sample_cbd2_poly(coins, 4),
        sample_cbd2_poly(coins, 5),
    ]);
    let e2 = Zeroizing::new(sample_cbd2_poly(coins, 6));

    // u = A^T * r + e1
    let mut u = [[0u16; LWE_N]; LWE_K];
    // FP bend: localized 3-row matrix-transpose-vector product accumulator.
    for j in 0..LWE_K {
        let col = [mat_a[0][j], mat_a[1][j], mat_a[2][j]];
        let dot = poly_vec_dot(&col, &r);
        u[j] = poly_add(&dot, &e1[j]);
    }

    // v = t^T * r + e2 + encode(msg)
    let mu = Zeroizing::new(encode_message_poly(msg));
    let tr = Zeroizing::new(poly_vec_dot(&t, &r));
    let v = poly_add(&poly_add(&tr, &e2), &mu);

    let mut capsule = [0u8; LWE_CAPSULE_LEN];
    capsule[..LWE_POLY_VEC_LEN].copy_from_slice(&encode_poly_vec_12(&u));
    capsule[LWE_POLY_VEC_LEN..].copy_from_slice(&encode_poly_12(&v));
    Ok(capsule)
}

fn pke_decrypt(s_bytes: &[u8; LWE_POLY_VEC_LEN], capsule: &[u8; LWE_CAPSULE_LEN]) -> [u8; 32] {
    let s = Zeroizing::new(decode_poly_vec_12_reduced(s_bytes));
    let u = decode_poly_vec_12_reduced(&capsule[..LWE_POLY_VEC_LEN]);
    let v = decode_poly_12_reduced(&capsule[LWE_POLY_VEC_LEN..]);

    let su = Zeroizing::new(poly_vec_dot(&s, &u));
    let w = Zeroizing::new(poly_sub(&v, &su));
    decode_message_poly(&w)
}

/// Deterministically generate a `CnnLwe-768` keypair from a 32-byte seed.
pub fn lwe_keygen_from_seed(seed: &[u8; 32]) -> (LwePublicKey, LweSecretKey) {
    let d = Zeroizing::new(cnn_kdf(LWE_KEYGEN_D_CTX, &[seed]));
    let z_reject = cnn_kdf(LWE_KEYGEN_Z_CTX, &[seed]);
    let rho = cnn_kdf(LWE_RHO_CTX, &[&*d]);
    let sigma = Zeroizing::new(cnn_kdf(LWE_SIGMA_CTX, &[&*d]));

    let mat_a = expand_matrix_a(&rho);
    let s = Zeroizing::new([
        sample_cbd2_poly(&sigma, 0),
        sample_cbd2_poly(&sigma, 1),
        sample_cbd2_poly(&sigma, 2),
    ]);
    let e = Zeroizing::new([
        sample_cbd2_poly(&sigma, 3),
        sample_cbd2_poly(&sigma, 4),
        sample_cbd2_poly(&sigma, 5),
    ]);

    // t = A * s + e
    let t = [
        poly_add(&poly_vec_dot(&mat_a[0], &s), &e[0]),
        poly_add(&poly_vec_dot(&mat_a[1], &s), &e[1]),
        poly_add(&poly_vec_dot(&mat_a[2], &s), &e[2]),
    ];

    let mut pk = [0u8; LWE_PK_LEN];
    pk[..32].copy_from_slice(&rho);
    pk[32..].copy_from_slice(&encode_poly_vec_12(&t));

    let pk_hash = cnn_kdf(LWE_PK_HASH_CTX, &[&pk]);
    let s_bytes = encode_poly_vec_12(&s);

    (
        LwePublicKey(pk),
        LweSecretKey {
            s_bytes,
            pk,
            pk_hash,
            z_reject,
        },
    )
}

/// Encapsulate a 32-byte shared secret to `pk` using a 32-byte ephemeral seed.
///
/// Validates every unpacked 12-bit coefficient of `t` is `< 3329`, returning
/// `Err(KemError::InvalidPublicElement)` otherwise.
pub fn lwe_encaps_with_seed(
    pk: &LwePublicKey,
    eph_seed: &[u8; 32],
) -> Result<([u8; LWE_CAPSULE_LEN], [u8; 32]), KemError> {
    let msg = Zeroizing::new(*eph_seed);
    let pk_hash = cnn_kdf(LWE_PK_HASH_CTX, &[&pk.0]);
    let k_bar = Zeroizing::new(cnn_kdf(LWE_FO_K_CTX, &[&*msg, &pk_hash]));
    let coins = Zeroizing::new(cnn_kdf(LWE_FO_R_CTX, &[&*msg, &pk_hash]));

    let capsule = pke_encrypt(pk, &msg, &coins)?;
    Ok((capsule, *k_bar))
}

/// Decapsulate a 32-byte shared secret from `capsule` using `sk` with constant-time
/// Fujisaki-Okamoto IND-CCA2 re-encryption check and implicit rejection.
pub fn lwe_decaps(
    sk: &LweSecretKey,
    capsule: &[u8; LWE_CAPSULE_LEN],
) -> Result<[u8; 32], KemError> {
    let m_prime = Zeroizing::new(pke_decrypt(&sk.s_bytes, capsule));
    let k_bar_prime = Zeroizing::new(cnn_kdf(LWE_FO_K_CTX, &[&*m_prime, &sk.pk_hash]));
    let coins_prime = Zeroizing::new(cnn_kdf(LWE_FO_R_CTX, &[&*m_prime, &sk.pk_hash]));

    let ct_prime = pke_encrypt(&LwePublicKey(sk.pk), &m_prime, &coins_prime)?;
    let k_reject = Zeroizing::new(cnn_kdf(LWE_REJECT_CTX, &[&sk.z_reject, capsule]));

    let ct_matches = ct_prime.ct_eq(capsule);

    // FP bend: localized 32-byte constant-time selection between real K_bar and FO reject key.
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::conditional_select(&k_reject[i], &k_bar_prime[i], ct_matches);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::{BARRETT_MUL, BARRETT_SHIFT, Q_I64, ct_barrett_reduce_q};

    #[test]
    fn barrett_mul_and_reduction_match_exact_euclid_across_bounds() {
        let exact_mul = (1i128 << BARRETT_SHIFT).div_euclid(i128::from(Q_I64));
        assert_eq!(BARRETT_MUL, exact_mul);

        let bound = 1i64 << 35;
        let samples = [
            -bound,
            -bound + 1,
            -bound + 3328,
            -bound + 3329,
            -10_000_000_000,
            -2_835_349_504,
            -3330,
            -3329,
            -3328,
            -1,
            0,
            1,
            3328,
            3329,
            3330,
            6658,
            2_835_349_504,
            10_000_000_000,
            bound - 3329,
            bound - 1,
            bound,
        ];
        for &x in &samples {
            let expected = x.rem_euclid(Q_I64) as u16;
            assert_eq!(
                ct_barrett_reduce_q(x),
                expected,
                "Barrett reduction mismatch at x = {x}"
            );
        }

        // Dense check around multiples of q near +/- 2^35
        let q_mult = bound.div_euclid(Q_I64) * Q_I64;
        for delta in -16i64..=16i64 {
            for base in [-q_mult, -Q_I64, 0, Q_I64, q_mult] {
                let x = base + delta;
                assert_eq!(ct_barrett_reduce_q(x), x.rem_euclid(Q_I64) as u16);
            }
        }
    }
}
