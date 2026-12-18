use chaos_core::cnn_kdf;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::chebyshev::{
    CHEB_ELEM_LEN, ChebPublicKey, ChebSecretKey, cheb_decaps, cheb_encaps_with_seed,
    cheb_keygen_from_seed,
};
use crate::error::KemError;
use crate::lattes::{
    LATTES_ELEM_LEN, LattesPublicKey, LattesSecretKey, lattes_decaps, lattes_encaps_with_seed,
    lattes_keygen_from_seed,
};

const HYBRID_KDF_CTX: &[u8] = b"HYBRID-CHAOS-V1";

/// Pure-chaos KEM mode selector.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KemMode {
    Chebyshev = 0x01,
    Lattes = 0x02,
    HybridChaos = 0x03,
}

/// Public key across all supported pure-chaos KEM modes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublicKey {
    Chebyshev(ChebPublicKey),
    Lattes(LattesPublicKey),
    Hybrid {
        cheb: ChebPublicKey,
        lattes: LattesPublicKey,
    },
}

/// Secret key across all supported pure-chaos KEM modes, zeroized on drop.
#[derive(Clone, ZeroizeOnDrop)]
pub enum SecretKey {
    Chebyshev {
        sk: ChebSecretKey,
        #[zeroize(skip)]
        pk: ChebPublicKey,
    },
    Lattes {
        sk: LattesSecretKey,
        #[zeroize(skip)]
        pk: LattesPublicKey,
    },
    Hybrid {
        cheb_sk: ChebSecretKey,
        #[zeroize(skip)]
        cheb_pk: ChebPublicKey,
        lattes_sk: LattesSecretKey,
        #[zeroize(skip)]
        lattes_pk: LattesPublicKey,
    },
}

/// Deterministically generate a `(PublicKey, SecretKey)` pair for `mode` from a 64-byte seed.
pub fn keygen_from_seed(mode: KemMode, seed: &[u8; 64]) -> (PublicKey, SecretKey) {
    let (seed_a, seed_b) = split_seed64(seed);
    match mode {
        KemMode::Chebyshev => {
            let (pk, sk) = cheb_keygen_from_seed(&seed_a);
            (PublicKey::Chebyshev(pk.clone()), SecretKey::Chebyshev { sk, pk })
        }
        KemMode::Lattes => {
            let (pk, sk) = lattes_keygen_from_seed(&seed_a);
            (PublicKey::Lattes(pk.clone()), SecretKey::Lattes { sk, pk })
        }
        KemMode::HybridChaos => {
            let (cheb_pk, cheb_sk) = cheb_keygen_from_seed(&seed_a);
            let (lattes_pk, lattes_sk) = lattes_keygen_from_seed(&seed_b);
            (
                PublicKey::Hybrid {
                    cheb: cheb_pk.clone(),
                    lattes: lattes_pk.clone(),
                },
                SecretKey::Hybrid {
                    cheb_sk,
                    cheb_pk,
                    lattes_sk,
                    lattes_pk,
                },
            )
        }
    }
}

/// Encapsulate a 32-byte shared secret to `pk` using a 64-byte ephemeral seed.
pub fn encaps_with_seed(
    pk: &PublicKey,
    eph_seed: &[u8; 64],
) -> Result<(Vec<u8>, [u8; 32]), KemError> {
    let (seed_a, seed_b) = split_seed64(eph_seed);
    match pk {
        PublicKey::Chebyshev(cheb_pk) => {
            let (ct, ss) = cheb_encaps_with_seed(cheb_pk, &seed_a)?;
            Ok((ct.to_vec(), ss))
        }
        PublicKey::Lattes(lattes_pk) => {
            let (ct, ss) = lattes_encaps_with_seed(lattes_pk, &seed_a)?;
            Ok((ct.to_vec(), ss))
        }
        PublicKey::Hybrid { cheb, lattes } => {
            let (ct_cheb, ss_cheb_raw) = cheb_encaps_with_seed(cheb, &seed_a)?;
            let ss_cheb = Zeroizing::new(ss_cheb_raw);
            let (ct_lattes, ss_lattes_raw) = lattes_encaps_with_seed(lattes, &seed_b)?;
            let ss_lattes = Zeroizing::new(ss_lattes_raw);
            let combined_ss = cnn_kdf(
                HYBRID_KDF_CTX,
                &[
                    &cheb.0,
                    &lattes.0,
                    &ct_cheb,
                    &ct_lattes,
                    &*ss_cheb,
                    &*ss_lattes,
                ],
            );

            let mut capsule = Vec::with_capacity(CHEB_ELEM_LEN + LATTES_ELEM_LEN);
            capsule.extend_from_slice(&ct_cheb);
            capsule.extend_from_slice(&ct_lattes);
            Ok((capsule, combined_ss))
        }
    }
}

/// Decapsulate a 32-byte shared secret from `capsule` using `sk`.
pub fn decaps(sk: &SecretKey, capsule: &[u8]) -> Result<[u8; 32], KemError> {
    match sk {
        SecretKey::Chebyshev { sk, pk } => {
            let cap: &[u8; CHEB_ELEM_LEN] = capsule
                .try_into()
                .map_err(|_| KemError::InvalidCapsuleLength)?;
            cheb_decaps(sk, pk, cap)
        }
        SecretKey::Lattes { sk, pk } => {
            let cap: &[u8; LATTES_ELEM_LEN] = capsule
                .try_into()
                .map_err(|_| KemError::InvalidCapsuleLength)?;
            lattes_decaps(sk, pk, cap)
        }
        SecretKey::Hybrid {
            cheb_sk,
            cheb_pk,
            lattes_sk,
            lattes_pk,
        } => {
            if capsule.len() != CHEB_ELEM_LEN + LATTES_ELEM_LEN {
                return Err(KemError::InvalidCapsuleLength);
            }
            let (cheb_slice, lattes_slice) = capsule.split_at(CHEB_ELEM_LEN);
            let ct_cheb: &[u8; CHEB_ELEM_LEN] = cheb_slice
                .try_into()
                .map_err(|_| KemError::InvalidCapsuleLength)?;
            let ct_lattes: &[u8; LATTES_ELEM_LEN] = lattes_slice
                .try_into()
                .map_err(|_| KemError::InvalidCapsuleLength)?;

            let ss_cheb = Zeroizing::new(cheb_decaps(cheb_sk, cheb_pk, ct_cheb)?);
            let ss_lattes = Zeroizing::new(lattes_decaps(lattes_sk, lattes_pk, ct_lattes)?);
            let combined_ss = cnn_kdf(
                HYBRID_KDF_CTX,
                &[
                    &cheb_pk.0,
                    &lattes_pk.0,
                    ct_cheb,
                    ct_lattes,
                    &*ss_cheb,
                    &*ss_lattes,
                ],
            );
            Ok(combined_ss)
        }
    }
}

fn split_seed64(seed: &[u8; 64]) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let (left, right) = seed.split_at(32);
    let a: [u8; 32] = left.try_into().unwrap_or([0u8; 32]);
    let b: [u8; 32] = right.try_into().unwrap_or([0u8; 32]);
    (Zeroizing::new(a), Zeroizing::new(b))
}
