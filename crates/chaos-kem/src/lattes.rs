use chaos_core::cnn_kdf;
use crypto_bigint::modular::runtime_mod::{DynResidue, DynResidueParams};
use crypto_bigint::{Encoding, Limb, U256};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::KemError;

/// Byte length of a 256-bit `LattesFp` field element (big-endian).
pub const LATTES_ELEM_LEN: usize = 32;

/// Prime modulus `p2 = 2^256 - 189`.
const P2_MODULUS: U256 =
    U256::from_be_hex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF43");

const P2_MINUS_2: U256 = P2_MODULUS.wrapping_sub(&U256::from_u64(2));
const TWO: U256 = U256::from_u64(2);

/// Montgomery curve parameter `A24 = (A + 2) / 4 = (61370 + 2) / 4 = 15343`.
const A24: U256 = U256::from_u64(15343);

/// Verified generator `g_x` of the 255-bit prime-order subgroup `n_2`.
const GENERATOR_X_BYTES: [u8; LATTES_ELEM_LEN] = [
    0xa1, 0x02, 0x82, 0x33, 0x54, 0x9e, 0xc4, 0x95, 0xda, 0x95, 0x4c, 0x20, 0x86, 0x17, 0x27,
    0x47, 0x28, 0x9d, 0x64, 0xa6, 0x9d, 0xdf, 0xba, 0x16, 0x65, 0xb1, 0x36, 0x3f, 0x76, 0x93,
    0x2f, 0xd6,
];

const LATTES_SCALAR_KDF_CTX: &[u8] = b"LATTES-256-SCALAR";
const LATTES_SS_KDF_CTX: &[u8] = b"LATTES-256-SS";
const LATTES_BLIND_KDF_CTX: &[u8] = b"LATTES-BLIND-V1";
const LATTES_AUTOBLIND_KDF_CTX: &[u8] = b"LATTES-AUTOBLIND";

type FieldElem = DynResidue<{ U256::LIMBS }>;

/// 256-bit `LattesFp` public key (big-endian affine `x`-coordinate in `F_{p2}`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LattesPublicKey(pub [u8; LATTES_ELEM_LEN]);

/// 256-bit `LattesFp` cofactor-clamped secret scalar, zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct LattesSecretKey([u8; LATTES_ELEM_LEN]);

impl LattesSecretKey {
    pub(crate) fn as_bytes(&self) -> &[u8; LATTES_ELEM_LEN] {
        &self.0
    }

    /// Return the 32-byte big-endian secret scalar bytes.
    pub fn to_bytes(&self) -> [u8; LATTES_ELEM_LEN] {
        self.0
    }

    /// Reconstruct a `LattesSecretKey` from its 32-byte big-endian scalar representation.
    pub fn from_bytes(bytes: [u8; LATTES_ELEM_LEN]) -> Self {
        Self(bytes)
    }
}

/// Evaluate the 256-bit projective `(X:Z)` Lattès rational map for the exact big-endian
/// 256-bit `scalar` at `x_in` over `F_{p2}` (`p2 = 2^256 - 189`, `A24 = 15343`) using
/// projective coordinate blinding derived from `blind_seed`.
///
/// Rejects inputs outside `[2, p2 - 2]` and points collapsing to infinity (`Z == 0`).
pub fn lattes_eval_u256_blinded(
    scalar: &[u8; LATTES_ELEM_LEN],
    x_in: &[u8; LATTES_ELEM_LEN],
    blind_seed: &[u8; 32],
) -> Result<[u8; LATTES_ELEM_LEN], KemError> {
    let x_val = U256::from_be_bytes(*x_in);
    if x_val < TWO || x_val > P2_MINUS_2 {
        return Err(KemError::InvalidPublicElement);
    }

    let scalar_val = Zeroizing::new(U256::from_be_bytes(*scalar));
    let params = DynResidueParams::new(&P2_MODULUS);
    let x1 = FieldElem::new(&x_val, params);
    let a24 = FieldElem::new(&A24, params);
    let zero = FieldElem::zero(params);
    let one = FieldElem::one(params);

    // Derive nonzero blinding factor r in [1, p2 - 1] from blind_seed.
    let blind_bytes = Zeroizing::new(cnn_kdf(LATTES_BLIND_KDF_CTX, &[blind_seed]));
    let r_raw = Zeroizing::new(U256::from_be_bytes(*blind_bytes));
    let r_candidate = FieldElem::new(&r_raw, params);
    let r_is_zero = r_candidate.retrieve().ct_eq(&U256::ZERO);
    let r = FieldElem::conditional_select(&r_candidate, &one, r_is_zero);

    let x_base = r * x1;
    let z_base = r;

    // FP bend: localized constant-structure 256-iteration projective Montgomery ladder state.
    let mut x2 = one;
    let mut z2 = zero;
    let mut x3 = x_base;
    let mut z3 = z_base;
    let mut swap = Choice::from(0u8);

    for bit_idx in (0usize..256).rev() {
        let k_t = extract_bit(&scalar_val, bit_idx);
        let do_swap = swap ^ k_t;
        FieldElem::conditional_swap(&mut x2, &mut x3, do_swap);
        FieldElem::conditional_swap(&mut z2, &mut z3, do_swap);
        swap = k_t;

        let a = x2 + z2;
        let aa = a.square();
        let b = x2 - z2;
        let bb = b.square();
        let e = aa - bb;
        let c = x3 + z3;
        let d = x3 - z3;
        let da = d * a;
        let cb = c * b;

        x3 = z_base * (da + cb).square();
        z3 = x_base * (da - cb).square();
        x2 = aa * bb;
        z2 = e * (bb + a24 * e);
    }

    FieldElem::conditional_swap(&mut x2, &mut x3, swap);
    FieldElem::conditional_swap(&mut z2, &mut z3, swap);

    if bool::from(z2.retrieve().ct_eq(&U256::ZERO)) {
        return Err(KemError::InvalidPublicElement);
    }

    let z2_inv = z2.pow(&P2_MINUS_2);
    let affine_x = (x2 * z2_inv).retrieve();
    Ok(affine_x.to_be_bytes())
}

/// Evaluate the 256-bit projective `(X:Z)` Lattès rational map for the exact big-endian
/// 256-bit `scalar` at `x_in` over `F_{p2}` (`p2 = 2^256 - 189`, `A24 = 15343`).
///
/// Routes through `lattes_eval_u256_blinded` with deterministic auto-blinding.
/// Rejects inputs outside `[2, p2 - 2]` and points collapsing to infinity (`Z == 0`).
pub fn lattes_eval_u256(
    scalar: &[u8; LATTES_ELEM_LEN],
    x_in: &[u8; LATTES_ELEM_LEN],
) -> Result<[u8; LATTES_ELEM_LEN], KemError> {
    let blind_seed = Zeroizing::new(cnn_kdf(LATTES_AUTOBLIND_KDF_CTX, &[scalar, x_in]));
    lattes_eval_u256_blinded(scalar, x_in, &blind_seed)
}

/// Evaluate the projective `(X:Z)` Lattès rational map over `F_p` for `u128` parameters.
///
/// Returns `None` if `p <= 2` or the resulting projective point lies at infinity (`Z == 0`).
pub fn lattes_eval_u128(k: u128, x1: u128, p: u128, a24: u128) -> Option<u128> {
    if p <= 2 {
        return None;
    }
    let x1_mod = x1 % p;
    let a24_mod = a24 % p;

    // FP bend: localized 128-iteration projective ladder accumulator over `F_p`.
    let mut x2 = 1u128;
    let mut z2 = 0u128;
    let mut x3 = x1_mod;
    let mut z3 = 1u128;
    let mut swap = false;

    for bit_idx in (0u32..128).rev() {
        let k_t = ((k >> bit_idx) & 1) == 1;
        if swap ^ k_t {
            core::mem::swap(&mut x2, &mut x3);
            core::mem::swap(&mut z2, &mut z3);
        }
        swap = k_t;

        let a = add_mod_u128(x2, z2, p);
        let aa = mul_mod_u128(a, a, p);
        let b = sub_mod_u128(x2, z2, p);
        let bb = mul_mod_u128(b, b, p);
        let e = sub_mod_u128(aa, bb, p);
        let c = add_mod_u128(x3, z3, p);
        let d = sub_mod_u128(x3, z3, p);
        let da = mul_mod_u128(d, a, p);
        let cb = mul_mod_u128(c, b, p);

        let sum_dacb = add_mod_u128(da, cb, p);
        let diff_dacb = sub_mod_u128(da, cb, p);
        x3 = mul_mod_u128(sum_dacb, sum_dacb, p);
        z3 = mul_mod_u128(x1_mod, mul_mod_u128(diff_dacb, diff_dacb, p), p);
        x2 = mul_mod_u128(aa, bb, p);
        let a24_e = mul_mod_u128(a24_mod, e, p);
        z2 = mul_mod_u128(e, add_mod_u128(bb, a24_e, p), p);
    }

    if swap {
        core::mem::swap(&mut x2, &mut x3);
        core::mem::swap(&mut z2, &mut z3);
    }

    if z2 == 0 {
        return None;
    }

    let z2_inv = pow_mod_u128(z2, p - 2, p);
    Some(mul_mod_u128(x2, z2_inv, p))
}

/// Deterministically derive a cofactor-clamped `LattesFp` keypair from a 32-byte seed.
pub fn lattes_keygen_from_seed(seed: &[u8; 32]) -> (LattesPublicKey, LattesSecretKey) {
    let sk = LattesSecretKey(derive_clamped_scalar(seed));
    let pk_bytes = lattes_eval_u256(&sk.0, &GENERATOR_X_BYTES)
        .expect("clamped scalar on GENERATOR_X_BYTES is always in [2, p2 - 2]");
    (LattesPublicKey(pk_bytes), sk)
}

/// Encapsulate a 32-byte shared secret to `pk` using a 32-byte ephemeral seed.
pub fn lattes_encaps_with_seed(
    pk: &LattesPublicKey,
    eph_seed: &[u8; 32],
) -> Result<([u8; LATTES_ELEM_LEN], [u8; 32]), KemError> {
    let eph_sk = LattesSecretKey(derive_clamped_scalar(eph_seed));
    let blind_ss = Zeroizing::new(cnn_kdf(LATTES_AUTOBLIND_KDF_CTX, &[&eph_sk.0, &pk.0]));
    let raw_ss = Zeroizing::new(lattes_eval_u256_blinded(&eph_sk.0, &pk.0, &blind_ss)?);
    let blind_cap = Zeroizing::new(cnn_kdf(
        LATTES_AUTOBLIND_KDF_CTX,
        &[&eph_sk.0, &GENERATOR_X_BYTES],
    ));
    let capsule = lattes_eval_u256_blinded(&eph_sk.0, &GENERATOR_X_BYTES, &blind_cap)?;
    let shared_secret = cnn_kdf(LATTES_SS_KDF_CTX, &[&pk.0, &capsule, &*raw_ss]);
    Ok((capsule, shared_secret))
}

/// Decapsulate a 32-byte shared secret from `capsule` using `(sk, pk)`.
pub fn lattes_decaps(
    sk: &LattesSecretKey,
    pk: &LattesPublicKey,
    capsule: &[u8; LATTES_ELEM_LEN],
) -> Result<[u8; 32], KemError> {
    let blind_seed = Zeroizing::new(cnn_kdf(LATTES_AUTOBLIND_KDF_CTX, &[&sk.0, capsule]));
    let raw_ss = Zeroizing::new(lattes_eval_u256_blinded(&sk.0, capsule, &blind_seed)?);
    let shared_secret = cnn_kdf(LATTES_SS_KDF_CTX, &[&pk.0, capsule, &*raw_ss]);
    Ok(shared_secret)
}

/// Derive a cofactor-clamped 256-bit big-endian secret scalar from a 32-byte seed.
fn derive_clamped_scalar(seed: &[u8; 32]) -> [u8; LATTES_ELEM_LEN] {
    // FP bend: localized byte array mutated in place for cofactor clamping before return.
    let mut scalar = cnn_kdf(LATTES_SCALAR_KDF_CTX, &[seed]);
    if let Some(first) = scalar.first_mut() {
        *first = (*first & 0x7f) | 0x40;
    }
    if let Some(last) = scalar.last_mut() {
        *last &= !3;
    }
    scalar
}

/// Extract bit `bit_idx` (`0..256`, LSB = 0) of `scalar` in constant time as a `subtle::Choice`.
fn extract_bit(scalar: &U256, bit_idx: usize) -> Choice {
    let limb_bits = Limb::BITS;
    let limb_idx = bit_idx / limb_bits;
    let bit_in_limb = bit_idx % limb_bits;
    let limb_word = scalar.as_limbs().get(limb_idx).copied().unwrap_or(Limb::ZERO).0;
    Choice::from(((limb_word >> bit_in_limb) & 1) as u8)
}

fn add_mod_u128(a: u128, b: u128, p: u128) -> u128 {
    let a = a % p;
    let b = b % p;
    let diff = p - a;
    if b >= diff { b - diff } else { a + b }
}

fn sub_mod_u128(a: u128, b: u128, p: u128) -> u128 {
    let a = a % p;
    let b = b % p;
    if a >= b { a - b } else { p - (b - a) }
}

fn mul_mod_u128(a: u128, b: u128, p: u128) -> u128 {
    let a = a % p;
    let b = b % p;
    if let (Ok(a64), Ok(b64)) = (u64::try_from(a), u64::try_from(b)) {
        return (u128::from(a64) * u128::from(b64)) % p;
    }
    // FP bend: localized scalar accumulator for overflow-free 128-bit modular multiplication.
    let mut acc = 0u128;
    let mut base = a;
    let mut rem = b;
    while rem > 0 {
        if (rem & 1) == 1 {
            acc = add_mod_u128(acc, base, p);
        }
        base = add_mod_u128(base, base, p);
        rem >>= 1;
    }
    acc
}

fn pow_mod_u128(base: u128, exp: u128, p: u128) -> u128 {
    // FP bend: localized square-and-multiply accumulator for 128-bit modular exponentiation.
    let mut acc = 1u128 % p;
    let mut cur = base % p;
    let mut rem = exp;
    while rem > 0 {
        if (rem & 1) == 1 {
            acc = mul_mod_u128(acc, cur, p);
        }
        cur = mul_mod_u128(cur, cur, p);
        rem >>= 1;
    }
    acc
}
