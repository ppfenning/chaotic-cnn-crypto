use chaos_core::cnn_kdf;
use chaos_kem::{
    LATTES_ELEM_LEN, LWE_CAPSULE_LEN, LWE_PK_LEN, LWE_SK_LEN, LattesPublicKey, LattesSecretKey,
    LwePublicKey, LweSecretKey, lattes_decaps, lattes_encaps_with_seed, lattes_keygen_from_seed,
    lwe_decaps, lwe_encaps_with_seed, lwe_keygen_from_seed,
};
use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::error::ShieldError;
use crate::kdf::{blake3_derive_inputs, blake3_keyed_prf, xor_32};

const X25519_LEN: usize = 32;
const MLKEM_PK_LEN: usize = ml_kem_768::EK_LEN; // 1184
const MLKEM_SK_LEN: usize = ml_kem_768::DK_LEN; // 2400
const MLKEM_CT_LEN: usize = ml_kem_768::CT_LEN; // 1088
const MLKEM_DK_EK_OFFSET: usize = 1152; // 384 * 3 (k = 3) in FIPS 203 ML-KEM-768 dk layout
const LWE_SK_PK_OFFSET: usize = 1152; // 384 * 3 (k = 3) in CnnLwe-768 sk layout

/// Byte length of a `QuadPublicKey` (`32` X25519 + `1184` ML-KEM-768 + `32` LattesFp + `1184` CnnLwe-768).
pub const QUAD_PK_LEN: usize = X25519_LEN + MLKEM_PK_LEN + LATTES_ELEM_LEN + LWE_PK_LEN; // 2432

/// Byte length of a quad-rail capsule (`32` X25519 + `1088` ML-KEM-768 + `32` LattesFp + `1536` CnnLwe-768).
pub const QUAD_CAPSULE_LEN: usize = X25519_LEN + MLKEM_CT_LEN + LATTES_ELEM_LEN + LWE_CAPSULE_LEN; // 2688

/// Byte length of a serialized `QuadSecretKey`
/// (`32` x25519_sk + `32` x25519_pk + `2400` mlkem_sk + `32` lattes_sk + `32` lattes_pk + `2400` cnnlwe_sk).
pub const QUAD_SK_LEN: usize =
    X25519_LEN + X25519_LEN + MLKEM_SK_LEN + LATTES_ELEM_LEN + LATTES_ELEM_LEN + LWE_SK_LEN; // 4928

const KEYGEN_X25519_DOMAIN: &str = "ergodic-v3-quad-keygen-x25519";
const KEYGEN_MLKEM_D_DOMAIN: &str = "ergodic-v3-quad-keygen-mlkem-d";
const KEYGEN_MLKEM_Z_DOMAIN: &str = "ergodic-v3-quad-keygen-mlkem-z";
const KEYGEN_LATTES_DOMAIN: &[u8] = b"ergodic-v3-quad-keygen-lattes";
const KEYGEN_CNNLWE_DOMAIN: &[u8] = b"ergodic-v3-quad-keygen-cnnlwe";

const ENCAPS_X25519_DOMAIN: &str = "ergodic-v3-quad-encaps-x25519";
const ENCAPS_MLKEM_DOMAIN: &str = "ergodic-v3-quad-encaps-mlkem";
const ENCAPS_LATTES_DOMAIN: &[u8] = b"ergodic-v3-quad-encaps-lattes";
const ENCAPS_CNNLWE_DOMAIN: &[u8] = b"ergodic-v3-quad-encaps-cnnlwe";

const COMBINE_X25519_PRF_DOMAIN: &[u8] = b"ergodic-v3-quad-kem-x25519-prf";
const COMBINE_MLKEM_PRF_DOMAIN: &[u8] = b"ergodic-v3-quad-kem-mlkem-prf";
const COMBINE_CHAOS_DOMAIN: &[u8] = b"ergodic-v3-quad-kem-chaos";

/// Quad-rail hybrid public key (`X25519 || ML-KEM-768 || LattesFp-256 || CnnLwe-768`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuadPublicKey(pub Box<[u8; QUAD_PK_LEN]>);

/// Quad-rail hybrid secret key, zeroized on drop.
pub struct QuadSecretKey {
    x25519_sk: X25519StaticSecret,
    x25519_pk: [u8; X25519_LEN],
    mlkem_sk: Box<Zeroizing<[u8; MLKEM_SK_LEN]>>,
    lattes_sk: LattesSecretKey,
    lattes_pk: LattesPublicKey,
    cnnlwe_sk: Box<LweSecretKey>,
}

impl ZeroizeOnDrop for QuadSecretKey {}

impl QuadSecretKey {
    /// Serialize this `QuadSecretKey` into its canonical 4928-byte layout, wrapped in `Zeroizing`.
    pub fn to_bytes(&self) -> Zeroizing<[u8; QUAD_SK_LEN]> {
        // FP bend: localized fixed-size serialization buffer wrapped in Zeroizing.
        let mut out = Zeroizing::new([0u8; QUAD_SK_LEN]);
        let x25519_sk_bytes = Zeroizing::new(self.x25519_sk.to_bytes());
        let lattes_sk_bytes = Zeroizing::new(self.lattes_sk.to_bytes());
        let lwe_sk_bytes = Zeroizing::new(self.cnnlwe_sk.to_bytes());

        let mut offset = 0usize;
        out[offset..offset + X25519_LEN].copy_from_slice(&*x25519_sk_bytes);
        offset += X25519_LEN;
        out[offset..offset + X25519_LEN].copy_from_slice(&self.x25519_pk);
        offset += X25519_LEN;
        out[offset..offset + MLKEM_SK_LEN].copy_from_slice(&**self.mlkem_sk);
        offset += MLKEM_SK_LEN;
        out[offset..offset + LATTES_ELEM_LEN].copy_from_slice(&*lattes_sk_bytes);
        offset += LATTES_ELEM_LEN;
        out[offset..offset + LATTES_ELEM_LEN].copy_from_slice(&self.lattes_pk.0);
        offset += LATTES_ELEM_LEN;
        out[offset..offset + LWE_SK_LEN].copy_from_slice(&*lwe_sk_bytes);
        out
    }

    /// Deserialize and validate a `QuadSecretKey` from its canonical 4928-byte layout.
    pub fn from_bytes(bytes: &[u8; QUAD_SK_LEN]) -> Result<Self, ShieldError> {
        let mut offset = 0usize;

        let mut x25519_sk_arr = Zeroizing::new([0u8; X25519_LEN]);
        x25519_sk_arr.copy_from_slice(&bytes[offset..offset + X25519_LEN]);
        offset += X25519_LEN;

        let mut x25519_pk = [0u8; X25519_LEN];
        x25519_pk.copy_from_slice(&bytes[offset..offset + X25519_LEN]);
        offset += X25519_LEN;

        let mut mlkem_sk = Box::new(Zeroizing::new([0u8; MLKEM_SK_LEN]));
        mlkem_sk.copy_from_slice(&bytes[offset..offset + MLKEM_SK_LEN]);
        offset += MLKEM_SK_LEN;

        let mut lattes_sk_arr = Zeroizing::new([0u8; LATTES_ELEM_LEN]);
        lattes_sk_arr.copy_from_slice(&bytes[offset..offset + LATTES_ELEM_LEN]);
        offset += LATTES_ELEM_LEN;

        let mut lattes_pk_arr = [0u8; LATTES_ELEM_LEN];
        lattes_pk_arr.copy_from_slice(&bytes[offset..offset + LATTES_ELEM_LEN]);
        offset += LATTES_ELEM_LEN;

        let mut lwe_sk_arr = Zeroizing::new([0u8; LWE_SK_LEN]);
        lwe_sk_arr.copy_from_slice(&bytes[offset..offset + LWE_SK_LEN]);

        // Validate ML-KEM-768 decapsulation key structure and embedded encapsulation key.
        let _dk = ml_kem_768::DecapsKey::try_from_bytes(**mlkem_sk)
            .map_err(|_| ShieldError::InvalidSecretKey)?;
        let mlkem_ek_slice = &mlkem_sk[MLKEM_DK_EK_OFFSET..MLKEM_DK_EK_OFFSET + MLKEM_PK_LEN];
        let mlkem_ek_arr: [u8; MLKEM_PK_LEN] = mlkem_ek_slice
            .try_into()
            .map_err(|_| ShieldError::InvalidSecretKey)?;
        let _ek = ml_kem_768::EncapsKey::try_from_bytes(mlkem_ek_arr)
            .map_err(|_| ShieldError::InvalidSecretKey)?;

        // Validate CnnLwe-768 secret key (`lwe_sk_arr` zeroizes automatically on drop).
        let cnnlwe_sk = Box::new(
            LweSecretKey::from_bytes(*lwe_sk_arr).map_err(|_| ShieldError::InvalidSecretKey)?,
        );

        let x25519_sk = X25519StaticSecret::from(*x25519_sk_arr);
        let derived_x25519_pk = X25519PublicKey::from(&x25519_sk).to_bytes();
        if derived_x25519_pk != x25519_pk {
            return Err(ShieldError::InvalidSecretKey);
        }

        let lattes_sk = LattesSecretKey::from_bytes(*lattes_sk_arr);
        let lattes_pk = LattesPublicKey(lattes_pk_arr);

        Ok(Self {
            x25519_sk,
            x25519_pk,
            mlkem_sk,
            lattes_sk,
            lattes_pk,
            cnnlwe_sk,
        })
    }

    /// Reconstruct the matching `QuadPublicKey` bound to this secret key.
    pub fn public_key(&self) -> QuadPublicKey {
        let lwe_sk_bytes = Zeroizing::new(self.cnnlwe_sk.to_bytes());
        let mut pk = Box::new([0u8; QUAD_PK_LEN]);
        let mut offset = 0usize;
        pk[offset..offset + X25519_LEN].copy_from_slice(&self.x25519_pk);
        offset += X25519_LEN;
        pk[offset..offset + MLKEM_PK_LEN]
            .copy_from_slice(&self.mlkem_sk[MLKEM_DK_EK_OFFSET..MLKEM_DK_EK_OFFSET + MLKEM_PK_LEN]);
        offset += MLKEM_PK_LEN;
        pk[offset..offset + LATTES_ELEM_LEN].copy_from_slice(&self.lattes_pk.0);
        offset += LATTES_ELEM_LEN;
        pk[offset..offset + LWE_PK_LEN]
            .copy_from_slice(&lwe_sk_bytes[LWE_SK_PK_OFFSET..LWE_SK_PK_OFFSET + LWE_PK_LEN]);
        QuadPublicKey(pk)
    }
}

/// Deterministically derive a quad-rail hybrid keypair from a 64-byte seed.
pub fn quad_keygen_from_seed(seed: &[u8; 64]) -> (QuadPublicKey, QuadSecretKey) {
    let x25519_seed = Zeroizing::new(blake3_derive_inputs(KEYGEN_X25519_DOMAIN, &[seed]));
    let mlkem_d = Zeroizing::new(blake3_derive_inputs(KEYGEN_MLKEM_D_DOMAIN, &[seed]));
    let mlkem_z = Zeroizing::new(blake3_derive_inputs(KEYGEN_MLKEM_Z_DOMAIN, &[seed]));
    let lattes_seed = Zeroizing::new(cnn_kdf(KEYGEN_LATTES_DOMAIN, &[seed]));
    let cnnlwe_seed = Zeroizing::new(cnn_kdf(KEYGEN_CNNLWE_DOMAIN, &[seed]));

    let x25519_sk = X25519StaticSecret::from(*x25519_seed);
    let x25519_pk = X25519PublicKey::from(&x25519_sk).to_bytes();

    let (mlkem_ek, mlkem_dk) = ml_kem_768::KG::keygen_from_seed(*mlkem_d, *mlkem_z);
    let mlkem_pk_bytes = mlkem_ek.into_bytes();
    let mlkem_sk_bytes = Box::new(Zeroizing::new(mlkem_dk.into_bytes()));

    let (lattes_pk, lattes_sk) = lattes_keygen_from_seed(&lattes_seed);
    let (lwe_pk, lwe_sk) = lwe_keygen_from_seed(&cnnlwe_seed);

    let mut pk_buf = Box::new([0u8; QUAD_PK_LEN]);
    let mut offset = 0usize;
    pk_buf[offset..offset + X25519_LEN].copy_from_slice(&x25519_pk);
    offset += X25519_LEN;
    pk_buf[offset..offset + MLKEM_PK_LEN].copy_from_slice(&mlkem_pk_bytes);
    offset += MLKEM_PK_LEN;
    pk_buf[offset..offset + LATTES_ELEM_LEN].copy_from_slice(&lattes_pk.0);
    offset += LATTES_ELEM_LEN;
    pk_buf[offset..offset + LWE_PK_LEN].copy_from_slice(&lwe_pk.0);

    (
        QuadPublicKey(pk_buf),
        QuadSecretKey {
            x25519_sk,
            x25519_pk,
            mlkem_sk: mlkem_sk_bytes,
            lattes_sk,
            lattes_pk,
            cnnlwe_sk: Box::new(lwe_sk),
        },
    )
}

/// Encapsulate a 32-byte shared secret to `pk` using a 64-byte ephemeral seed.
///
/// Strictly validates all 4 rails:
/// - `X25519`: checks `shared.was_contributory()` (rejects low-order points).
/// - `ML-KEM-768`: `EncapsKey::try_from_bytes` rejects any 12-bit coefficient `>= 3329`.
/// - `LattesFp-256`: rejects elements outside `[2, p2 - 2]` or collapsing to infinity.
/// - `CnnLwe-768`: rejects any 12-bit coefficient `>= 3329`.
pub fn quad_encaps_with_seed(
    pk: &QuadPublicKey,
    eph_seed: &[u8; 64],
) -> Result<([u8; QUAD_CAPSULE_LEN], [u8; 32]), ShieldError> {
    let x25519_pk_bytes: [u8; X25519_LEN] = pk.0[0..X25519_LEN]
        .try_into()
        .map_err(|_| ShieldError::InvalidPublicKey)?;
    let mlkem_pk_bytes: [u8; MLKEM_PK_LEN] = pk.0[X25519_LEN..X25519_LEN + MLKEM_PK_LEN]
        .try_into()
        .map_err(|_| ShieldError::InvalidPublicKey)?;
    let lattes_offset = X25519_LEN + MLKEM_PK_LEN;
    let lattes_pk_bytes: [u8; LATTES_ELEM_LEN] = pk.0
        [lattes_offset..lattes_offset + LATTES_ELEM_LEN]
        .try_into()
        .map_err(|_| ShieldError::InvalidPublicKey)?;
    let lwe_offset = lattes_offset + LATTES_ELEM_LEN;
    let lwe_pk_bytes: [u8; LWE_PK_LEN] = pk.0[lwe_offset..lwe_offset + LWE_PK_LEN]
        .try_into()
        .map_err(|_| ShieldError::InvalidPublicKey)?;

    let x25519_eph_seed = Zeroizing::new(blake3_derive_inputs(ENCAPS_X25519_DOMAIN, &[eph_seed]));
    let mlkem_m = Zeroizing::new(blake3_derive_inputs(ENCAPS_MLKEM_DOMAIN, &[eph_seed]));
    let lattes_eph_seed = Zeroizing::new(cnn_kdf(ENCAPS_LATTES_DOMAIN, &[eph_seed]));
    let cnnlwe_eph_seed = Zeroizing::new(cnn_kdf(ENCAPS_CNNLWE_DOMAIN, &[eph_seed]));

    // Rail 1: X25519
    let eph_x25519_sk = X25519StaticSecret::from(*x25519_eph_seed);
    let eph_x25519_pk = X25519PublicKey::from(&eph_x25519_sk).to_bytes();
    let x25519_shared = eph_x25519_sk.diffie_hellman(&X25519PublicKey::from(x25519_pk_bytes));
    if !x25519_shared.was_contributory() {
        return Err(ShieldError::InvalidPublicKey);
    }
    let ss_x25519 = Zeroizing::new(*x25519_shared.as_bytes());

    // Rail 2: ML-KEM-768
    let mlkem_ek = ml_kem_768::EncapsKey::try_from_bytes(mlkem_pk_bytes)
        .map_err(|_| ShieldError::InvalidPublicKey)?;
    let (mlkem_ssk, mlkem_ct) = mlkem_ek.encaps_from_seed(&mlkem_m);
    let ss_mlkem = Zeroizing::new(mlkem_ssk.into_bytes());
    let ct_mlkem = mlkem_ct.into_bytes();

    // Rail 3: LattesFp-256
    let (ct_lattes, ss_lattes_raw) =
        lattes_encaps_with_seed(&LattesPublicKey(lattes_pk_bytes), &lattes_eph_seed)
            .map_err(|_| ShieldError::InvalidPublicKey)?;
    let ss_lattes = Zeroizing::new(ss_lattes_raw);

    // Rail 4: CnnLwe-768
    let (ct_cnnlwe, ss_cnnlwe_raw) =
        lwe_encaps_with_seed(&LwePublicKey(lwe_pk_bytes), &cnnlwe_eph_seed)
            .map_err(|_| ShieldError::InvalidPublicKey)?;
    let ss_cnnlwe = Zeroizing::new(ss_cnnlwe_raw);

    // Pack capsule: x25519_ct || mlkem_ct || lattes_ct || cnnlwe_ct
    let mut capsule = [0u8; QUAD_CAPSULE_LEN];
    let mut offset = 0usize;
    capsule[offset..offset + X25519_LEN].copy_from_slice(&eph_x25519_pk);
    offset += X25519_LEN;
    capsule[offset..offset + MLKEM_CT_LEN].copy_from_slice(&ct_mlkem);
    offset += MLKEM_CT_LEN;
    capsule[offset..offset + LATTES_ELEM_LEN].copy_from_slice(&ct_lattes);
    offset += LATTES_ELEM_LEN;
    capsule[offset..offset + LWE_CAPSULE_LEN].copy_from_slice(&ct_cnnlwe);

    let shared_secret = combine_quad_shared_secrets(
        &ss_x25519,
        &ss_mlkem,
        &ss_lattes,
        &ss_cnnlwe,
        &*pk.0,
        &capsule,
    );
    Ok((capsule, shared_secret))
}

/// Decapsulate a 32-byte shared secret from `capsule` using `sk`.
pub fn quad_decaps(
    sk: &QuadSecretKey,
    capsule: &[u8; QUAD_CAPSULE_LEN],
) -> Result<[u8; 32], ShieldError> {
    let ct_x25519: [u8; X25519_LEN] = capsule[0..X25519_LEN]
        .try_into()
        .map_err(|_| ShieldError::InvalidCapsule)?;
    let ct_mlkem_bytes: [u8; MLKEM_CT_LEN] = capsule[X25519_LEN..X25519_LEN + MLKEM_CT_LEN]
        .try_into()
        .map_err(|_| ShieldError::InvalidCapsule)?;
    let lattes_offset = X25519_LEN + MLKEM_CT_LEN;
    let ct_lattes: [u8; LATTES_ELEM_LEN] = capsule[lattes_offset..lattes_offset + LATTES_ELEM_LEN]
        .try_into()
        .map_err(|_| ShieldError::InvalidCapsule)?;
    let lwe_offset = lattes_offset + LATTES_ELEM_LEN;
    let ct_cnnlwe: [u8; LWE_CAPSULE_LEN] = capsule[lwe_offset..lwe_offset + LWE_CAPSULE_LEN]
        .try_into()
        .map_err(|_| ShieldError::InvalidCapsule)?;

    // Rail 1: X25519
    let x25519_shared = sk.x25519_sk.diffie_hellman(&X25519PublicKey::from(ct_x25519));
    if !x25519_shared.was_contributory() {
        return Err(ShieldError::InvalidCapsule);
    }
    let ss_x25519 = Zeroizing::new(*x25519_shared.as_bytes());

    // Rail 2: ML-KEM-768 (FIPS 203 implicit rejection)
    let mlkem_dk = ml_kem_768::DecapsKey::try_from_bytes(**sk.mlkem_sk)
        .map_err(|_| ShieldError::InvalidSecretKey)?;
    let mlkem_ct = ml_kem_768::CipherText::try_from_bytes(ct_mlkem_bytes)
        .map_err(|_| ShieldError::InvalidCapsule)?;
    let ss_mlkem = Zeroizing::new(
        mlkem_dk
            .try_decaps(&mlkem_ct)
            .map_err(|_| ShieldError::InvalidCapsule)?
            .into_bytes(),
    );

    // Rail 3: LattesFp-256 (blinded projective ladder)
    let ss_lattes = Zeroizing::new(
        lattes_decaps(&sk.lattes_sk, &sk.lattes_pk, &ct_lattes)
            .map_err(|_| ShieldError::InvalidCapsule)?,
    );

    // Rail 4: CnnLwe-768 (FO implicit rejection)
    let ss_cnnlwe = Zeroizing::new(
        lwe_decaps(&sk.cnnlwe_sk, &ct_cnnlwe).map_err(|_| ShieldError::InvalidCapsule)?,
    );

    let pk = sk.public_key();
    Ok(combine_quad_shared_secrets(
        &ss_x25519,
        &ss_mlkem,
        &ss_lattes,
        &ss_cnnlwe,
        &*pk.0,
        capsule,
    ))
}

/// Key-disjoint split-PRF transcript-bound combiner for all 4 KEM rails.
///
/// Computes `BLAKE3_keyed(ss_x25519, tau) XOR BLAKE3_keyed(ss_mlkem, tau) XOR cnn_kdf((ss_lattes, ss_cnnlwe), tau)`
/// with strict two-way key disjointness between the standard keyed-BLAKE3 PRFs and `cnn_kdf`.
pub fn combine_quad_shared_secrets(
    ss_x25519: &[u8; 32],
    ss_mlkem: &[u8; 32],
    ss_lattes: &[u8; 32],
    ss_cnnlwe: &[u8; 32],
    pk_bytes: &[u8],
    capsule: &[u8],
) -> [u8; 32] {
    let x25519_prf = Zeroizing::new(blake3_keyed_prf(
        ss_x25519,
        COMBINE_X25519_PRF_DOMAIN,
        &[pk_bytes, capsule],
    ));
    let mlkem_prf = Zeroizing::new(blake3_keyed_prf(
        ss_mlkem,
        COMBINE_MLKEM_PRF_DOMAIN,
        &[pk_bytes, capsule],
    ));
    let std_half = Zeroizing::new(xor_32(&x25519_prf, &mlkem_prf));
    let chaos_half = Zeroizing::new(cnn_kdf(
        COMBINE_CHAOS_DOMAIN,
        &[ss_lattes, ss_cnnlwe, pk_bytes, capsule],
    ));
    xor_32(&std_half, &chaos_half)
}
