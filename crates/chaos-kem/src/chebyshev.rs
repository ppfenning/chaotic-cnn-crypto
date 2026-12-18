use chaos_core::cnn_kdf;
use crypto_bigint::modular::runtime_mod::{DynResidue, DynResidueParams};
use crypto_bigint::{Encoding, Limb, U3072};
use subtle::{Choice, ConditionallySelectable};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::KemError;

/// Byte length of a 3072-bit `ChebyshevFp` field element (big-endian).
pub const CHEB_ELEM_LEN: usize = 384;

/// RFC 3526 Group 15 3072-bit safe prime `p = 2q + 1`:
/// `p = 2^3072 - 2^3008 - 1 + 2^64 * (floor(2^2942 * pi) + 1690314)`.
const P_MODULUS: U3072 = U3072::from_be_hex(concat!(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1",
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD",
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245",
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED",
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D",
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F",
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D",
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B",
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9",
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510",
    "15728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64",
    "ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7",
    "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6B",
    "F12FFA06D98A0864D87602733EC86A64521F2B18177B200C",
    "BBE117577A615D6C770988C0BAD946E208E24FA074E5AB31",
    "43DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF",
));

type FieldElem = DynResidue<{ U3072::LIMBS }>;

const P_MINUS_2: U3072 = P_MODULUS.wrapping_sub(&U3072::from_u64(2));
const Q_PRIME: U3072 = P_MODULUS.shr(1);
const Q_MINUS_3: U3072 = Q_PRIME.wrapping_sub(&U3072::from_u64(3));
const TWO: U3072 = U3072::from_u64(2);
/// Verified prime-order-`q` generator `x = T_2(2) = 7` with `(7^2 - 1)^q mod p == 1`.
const GENERATOR_X: U3072 = U3072::from_u64(7);

const SCALAR_KDF_CTX: &[u8] = b"CHEB-3072-SCALAR";
const SHARED_SECRET_KDF_CTX: &[u8] = b"CHEB-3072-SS";

/// 3072-bit `ChebyshevFp` public key (big-endian element in `F_p`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChebPublicKey(pub [u8; CHEB_ELEM_LEN]);

/// 3072-bit `ChebyshevFp` secret scalar in `[2, q - 2]`, zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ChebSecretKey([u8; CHEB_ELEM_LEN]);

impl ChebSecretKey {
    pub(crate) fn as_bytes(&self) -> &[u8; CHEB_ELEM_LEN] {
        &self.0
    }

    pub(crate) fn from_bytes(bytes: [u8; CHEB_ELEM_LEN]) -> Self {
        Self(bytes)
    }
}

/// Validate that `bytes` encodes a canonical non-trivial, non-twist element of `F_p`:
/// `2 <= y <= p - 2` and Euler's criterion `(y^2 - 1)^q mod p == 1`.
pub fn cheb_validate_element(bytes: &[u8; CHEB_ELEM_LEN]) -> Result<(), KemError> {
    let y = U3072::from_be_bytes(*bytes);
    if y < TWO || y > P_MINUS_2 {
        return Err(KemError::InvalidPublicElement);
    }
    let params = DynResidueParams::new(&P_MODULUS);
    let y_mont = FieldElem::new(&y, params);
    let one = FieldElem::one(params);
    let disc = y_mont.square() - one;
    let legendre = disc.pow(&Q_PRIME);
    if legendre.retrieve() != U3072::ONE {
        return Err(KemError::InvalidPublicElement);
    }
    Ok(())
}

/// Deterministically derive a `ChebyshevFp` keypair from a 32-byte seed.
pub fn cheb_keygen_from_seed(seed: &[u8; 32]) -> (ChebPublicKey, ChebSecretKey) {
    let scalar = expand_scalar(seed);
    let pk_val = cheb_ladder_3072(&scalar, &GENERATOR_X);
    let pk_bytes = pk_val.to_be_bytes();
    let sk_bytes = scalar.to_be_bytes();
    (ChebPublicKey(pk_bytes), ChebSecretKey(sk_bytes))
}

/// Encapsulate a 32-byte shared secret to `pk` using a 32-byte ephemeral seed.
pub fn cheb_encaps_with_seed(
    pk: &ChebPublicKey,
    eph_seed: &[u8; 32],
) -> Result<([u8; CHEB_ELEM_LEN], [u8; 32]), KemError> {
    cheb_validate_element(&pk.0)?;
    let eph_scalar = expand_scalar(eph_seed);
    let capsule_bytes = cheb_ladder_3072(&eph_scalar, &GENERATOR_X).to_be_bytes();
    let pk_val = U3072::from_be_bytes(pk.0);
    // FP bend: localized mutable byte buffer so raw shared secret is explicitly zeroized before return.
    let mut raw_ss_bytes = cheb_ladder_3072(&eph_scalar, &pk_val).to_be_bytes();
    let shared_secret = cnn_kdf(SHARED_SECRET_KDF_CTX, &[&pk.0, &capsule_bytes, &raw_ss_bytes]);
    raw_ss_bytes.zeroize();
    Ok((capsule_bytes, shared_secret))
}

/// Decapsulate a 32-byte shared secret from `capsule` using `(sk, pk)`.
pub fn cheb_decaps(
    sk: &ChebSecretKey,
    pk: &ChebPublicKey,
    capsule: &[u8; CHEB_ELEM_LEN],
) -> Result<[u8; 32], KemError> {
    cheb_validate_element(capsule)?;
    let sk_val = U3072::from_be_bytes(sk.0);
    let cap_val = U3072::from_be_bytes(*capsule);
    // FP bend: localized mutable byte buffer so raw shared secret is explicitly zeroized before return.
    let mut raw_ss_bytes = cheb_ladder_3072(&sk_val, &cap_val).to_be_bytes();
    let shared_secret = cnn_kdf(SHARED_SECRET_KDF_CTX, &[&pk.0, capsule, &raw_ss_bytes]);
    raw_ss_bytes.zeroize();
    Ok(shared_secret)
}

/// Evaluate the Chebyshev polynomial `T_n(x) mod p` over `u128` without overflow.
pub fn cheb_eval_u128(n: u128, x: u128, p: u128) -> u128 {
    if p <= 1 {
        return 0;
    }
    let y = x % p;
    let one = 1u128;
    let (u, _v) = (0u32..128).rev().fold((one, y), |(u, v), bit_idx| {
        let bit = ((n >> bit_idx) & 1) == 1;
        let two_uv = mul_mod_u128(add_mod_u128(u, u, p), v, p);
        let t_2k1 = sub_mod_u128(two_uv, y, p);
        if !bit {
            let u2 = mul_mod_u128(u, u, p);
            let t_2k = sub_mod_u128(add_mod_u128(u2, u2, p), one, p);
            (t_2k, t_2k1)
        } else {
            let v2 = mul_mod_u128(v, v, p);
            let t_2k2 = sub_mod_u128(add_mod_u128(v2, v2, p), one, p);
            (t_2k1, t_2k2)
        }
    });
    u
}

/// Expand a 32-byte seed into a 3072-bit scalar in `[2, q - 2]` using deterministic `cnn_kdf` blocks.
fn expand_scalar(seed: &[u8; 32]) -> U3072 {
    // FP bend: localized 384-byte assembly buffer filled deterministically from 12 KDF blocks, then zeroized.
    let mut buf = [0u8; CHEB_ELEM_LEN];
    for (idx, chunk) in buf.as_chunks_mut::<32>().0.iter_mut().enumerate() {
        let counter = (idx as u32).to_le_bytes();
        *chunk = cnn_kdf(SCALAR_KDF_CTX, &[seed, &counter]);
    }
    // Clear top bit so raw < 2^3071 < 2 * (q - 3), enabling a single constant-time reduction.
    if let Some(first) = buf.first_mut() {
        *first &= 0x7F;
    }
    let raw = U3072::from_be_bytes(buf);
    buf.zeroize();

    let (diff, borrow) = raw.sbb(&Q_MINUS_3, Limb::ZERO);
    let is_lt = Choice::from((borrow.0 & 1) as u8);
    let reduced = U3072::conditional_select(&diff, &raw, is_lt);
    reduced.wrapping_add(&TWO)
}

/// Constant-structure 3072-iteration Montgomery Chebyshev ladder computing `T_n(y) mod p`.
fn cheb_ladder_3072(scalar: &U3072, base: &U3072) -> U3072 {
    let params = DynResidueParams::new(&P_MODULUS);
    let y = FieldElem::new(base, params);
    let one = FieldElem::one(params);

    // FP bend: localized hot-loop ladder state `(u, v) = (T_k(y), T_{k+1}(y))` over 3072 fixed iterations.
    let mut u = one;
    let mut v = y;

    for bit_idx in (0usize..3072).rev() {
        let bit = extract_bit(scalar, bit_idx);
        FieldElem::conditional_swap(&mut u, &mut v, bit);

        // u_next = 2 * u^2 - 1  (T_{2k} when bit=0, T_{2k+2} when bit=1)
        let u_sq = u.square();
        let mut u_next = (u_sq + u_sq) - one;

        // v_next = 2 * u * v - y  (T_{2k+1} in both cases)
        let uv = u * v;
        let mut v_next = (uv + uv) - y;

        FieldElem::conditional_swap(&mut u_next, &mut v_next, bit);
        u = u_next;
        v = v_next;
    }

    u.retrieve()
}

/// Extract bit `bit_idx` (`0..3072`, LSB = 0) of `scalar` in constant time as a `subtle::Choice`.
fn extract_bit(scalar: &U3072, bit_idx: usize) -> Choice {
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
