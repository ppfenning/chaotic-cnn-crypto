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
use crate::lwe::{
    LWE_CAPSULE_LEN, LwePublicKey, LweSecretKey, lwe_decaps, lwe_encaps_with_seed,
    lwe_keygen_from_seed,
};

const HYBRID_KDF_CTX: &[u8] = b"HYBRID-CHAOS-V1";
const PQ_HYBRID_KDF_CTX: &[u8] = b"PQ-TRIPLE-CHAOS-V1";

const LWE_SEED_CTX: &[u8] = b"KEM-SEED-LWE-V1";
const PQ_SEED_CHEB_CTX: &[u8] = b"PQ-HYBRID-SEED-CHEB-V1";
const PQ_SEED_LATTES_CTX: &[u8] = b"PQ-HYBRID-SEED-LATTES-V1";
const PQ_SEED_LWE_CTX: &[u8] = b"PQ-HYBRID-SEED-LWE-V1";

/// Pure-chaos KEM mode selector.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KemMode {
    Chebyshev = 0x01,
    Lattes = 0x02,
    HybridChaos = 0x03,
    CnnLwe = 0x04,
    PqHybridChaos = 0x05,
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
    CnnLwe(Box<LwePublicKey>),
    PqHybrid {
        cheb: ChebPublicKey,
        lattes: LattesPublicKey,
        lwe: Box<LwePublicKey>,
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
    CnnLwe {
        sk: Box<LweSecretKey>,
    },
    PqHybrid {
        cheb_sk: ChebSecretKey,
        #[zeroize(skip)]
        cheb_pk: ChebPublicKey,
        lattes_sk: LattesSecretKey,
        #[zeroize(skip)]
        lattes_pk: LattesPublicKey,
        lwe_sk: Box<LweSecretKey>,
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
        KemMode::CnnLwe => {
            let lwe_seed = Zeroizing::new(cnn_kdf(LWE_SEED_CTX, &[seed]));
            let (pk, sk) = lwe_keygen_from_seed(&lwe_seed);
            (
                PublicKey::CnnLwe(Box::new(pk)),
                SecretKey::CnnLwe { sk: Box::new(sk) },
            )
        }
        KemMode::PqHybridChaos => {
            let (seed_cheb, seed_lattes, seed_lwe) = derive_triple_seeds(seed);
            let (cheb_pk, cheb_sk) = cheb_keygen_from_seed(&seed_cheb);
            let (lattes_pk, lattes_sk) = lattes_keygen_from_seed(&seed_lattes);
            let (lwe_pk, lwe_sk) = lwe_keygen_from_seed(&seed_lwe);
            (
                PublicKey::PqHybrid {
                    cheb: cheb_pk.clone(),
                    lattes: lattes_pk.clone(),
                    lwe: Box::new(lwe_pk),
                },
                SecretKey::PqHybrid {
                    cheb_sk,
                    cheb_pk,
                    lattes_sk,
                    lattes_pk,
                    lwe_sk: Box::new(lwe_sk),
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
        PublicKey::CnnLwe(lwe_pk) => {
            let lwe_seed = Zeroizing::new(cnn_kdf(LWE_SEED_CTX, &[eph_seed]));
            let (ct, ss) = lwe_encaps_with_seed(lwe_pk, &lwe_seed)?;
            Ok((ct.to_vec(), ss))
        }
        PublicKey::PqHybrid { cheb, lattes, lwe } => {
            let (seed_cheb, seed_lattes, seed_lwe) = derive_triple_seeds(eph_seed);
            let (ct_cheb, ss_cheb_raw) = cheb_encaps_with_seed(cheb, &seed_cheb)?;
            let ss_cheb = Zeroizing::new(ss_cheb_raw);
            let (ct_lattes, ss_lattes_raw) = lattes_encaps_with_seed(lattes, &seed_lattes)?;
            let ss_lattes = Zeroizing::new(ss_lattes_raw);
            let (ct_lwe, ss_lwe_raw) = lwe_encaps_with_seed(lwe, &seed_lwe)?;
            let ss_lwe = Zeroizing::new(ss_lwe_raw);

            let combined_ss = cnn_kdf(
                PQ_HYBRID_KDF_CTX,
                &[
                    &cheb.0,
                    &lattes.0,
                    &lwe.0,
                    &ct_cheb,
                    &ct_lattes,
                    &ct_lwe,
                    &*ss_cheb,
                    &*ss_lattes,
                    &*ss_lwe,
                ],
            );

            let mut capsule = Vec::with_capacity(CHEB_ELEM_LEN + LATTES_ELEM_LEN + LWE_CAPSULE_LEN);
            capsule.extend_from_slice(&ct_cheb);
            capsule.extend_from_slice(&ct_lattes);
            capsule.extend_from_slice(&ct_lwe);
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
        SecretKey::CnnLwe { sk } => {
            let cap: &[u8; LWE_CAPSULE_LEN] = capsule
                .try_into()
                .map_err(|_| KemError::InvalidCapsuleLength)?;
            lwe_decaps(sk, cap)
        }
        SecretKey::PqHybrid {
            cheb_sk,
            cheb_pk,
            lattes_sk,
            lattes_pk,
            lwe_sk,
        } => {
            if capsule.len() != CHEB_ELEM_LEN + LATTES_ELEM_LEN + LWE_CAPSULE_LEN {
                return Err(KemError::InvalidCapsuleLength);
            }
            let (cheb_slice, rest) = capsule.split_at(CHEB_ELEM_LEN);
            let (lattes_slice, lwe_slice) = rest.split_at(LATTES_ELEM_LEN);
            let ct_cheb: &[u8; CHEB_ELEM_LEN] = cheb_slice
                .try_into()
                .map_err(|_| KemError::InvalidCapsuleLength)?;
            let ct_lattes: &[u8; LATTES_ELEM_LEN] = lattes_slice
                .try_into()
                .map_err(|_| KemError::InvalidCapsuleLength)?;
            let ct_lwe: &[u8; LWE_CAPSULE_LEN] = lwe_slice
                .try_into()
                .map_err(|_| KemError::InvalidCapsuleLength)?;

            let ss_cheb = Zeroizing::new(cheb_decaps(cheb_sk, cheb_pk, ct_cheb)?);
            let ss_lattes = Zeroizing::new(lattes_decaps(lattes_sk, lattes_pk, ct_lattes)?);
            let ss_lwe = Zeroizing::new(lwe_decaps(lwe_sk, ct_lwe)?);

            let combined_ss = cnn_kdf(
                PQ_HYBRID_KDF_CTX,
                &[
                    &cheb_pk.0,
                    &lattes_pk.0,
                    lwe_sk.pk_bytes(),
                    ct_cheb,
                    ct_lattes,
                    ct_lwe,
                    &*ss_cheb,
                    &*ss_lattes,
                    &*ss_lwe,
                ],
            );
            Ok(combined_ss)
        }
    }
}

type Seed32 = Zeroizing<[u8; 32]>;

fn split_seed64(seed: &[u8; 64]) -> (Seed32, Seed32) {
    let (left, right) = seed.split_at(32);
    let a: [u8; 32] = left.try_into().unwrap_or([0u8; 32]);
    let b: [u8; 32] = right.try_into().unwrap_or([0u8; 32]);
    (Zeroizing::new(a), Zeroizing::new(b))
}

fn derive_triple_seeds(seed: &[u8; 64]) -> (Seed32, Seed32, Seed32) {
    let s_cheb = Zeroizing::new(cnn_kdf(PQ_SEED_CHEB_CTX, &[seed]));
    let s_lattes = Zeroizing::new(cnn_kdf(PQ_SEED_LATTES_CTX, &[seed]));
    let s_lwe = Zeroizing::new(cnn_kdf(PQ_SEED_LWE_CTX, &[seed]));
    (s_cheb, s_lattes, s_lwe)
}
