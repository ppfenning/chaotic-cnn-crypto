use core::fmt;

use chaos_core::{
    CoreError, MapKind, MapRegistry, MemHardParams, cnn_kdf_memhard, open_payload, seal_payload,
};
use chaos_kem::{
    CHEB_ELEM_LEN, KemError, KemMode, LATTES_ELEM_LEN, LWE_CAPSULE_LEN, PublicKey, SecretKey,
    decaps, encaps_with_seed,
};
use chaos_shield::{
    QUAD_CAPSULE_LEN, QuadPublicKey, QuadSecretKey, ShieldError, ShieldStreamProfile, quad_decaps,
    quad_encaps_with_seed, shield_kdf_passphrase, shield_open_payload, shield_seal_payload,
};
use zeroize::Zeroizing;

/// 5-byte magic prefix for the `CCNN\x01` binary wire format.
pub const WIRE_MAGIC: &[u8; 5] = b"CCNN\x01";

/// Minimum number of composed chaotic maps permitted in a CLI wire header.
pub const MIN_RECIPE_LEN: usize = 2;

/// Maximum number of composed chaotic maps permitted in a wire header.
pub const MAX_RECIPE_LEN: usize = 16;

/// Default maximum KDF memory cost (in MiB) accepted during unauthenticated header/key decryption.
pub const DEFAULT_MAX_DECRYPT_KDF_MIB: u32 = 256;

/// Default maximum KDF pass count accepted during unauthenticated header/key decryption.
pub const DEFAULT_MAX_DECRYPT_KDF_PASSES: u32 = 4;

/// Upper bounds on unauthenticated KDF cost parameters enforced before allocating any KDF arena.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfLimits {
    pub max_m_cost_kib: u32,
    pub max_t_cost: u32,
}

impl KdfLimits {
    /// Default decrypt-time DoS ceiling (`256 MiB`, `4` passes).
    pub const DEFAULT: Self = Self {
        max_m_cost_kib: DEFAULT_MAX_DECRYPT_KDF_MIB * 1024,
        max_t_cost: DEFAULT_MAX_DECRYPT_KDF_PASSES,
    };

    /// Build validated decrypt KDF limits from CLI `--max-kdf-mib` and `--max-kdf-passes`.
    pub fn from_mib_and_passes(max_mib: u32, max_passes: u32) -> Result<Self, CliError> {
        if max_mib == 0 || max_passes == 0 {
            return Err(CliError::InvalidArguments(
                "--max-kdf-mib and --max-kdf-passes must be >= 1".to_string(),
            ));
        }
        let max_m_cost_kib = max_mib
            .checked_mul(1024)
            .ok_or_else(|| CliError::InvalidArguments("--max-kdf-mib overflow".to_string()))?;
        Ok(Self {
            max_m_cost_kib,
            max_t_cost: max_passes,
        })
    }

    /// Enforce `params` against `self` before executing any KDF.
    pub fn check(self, params: MemHardParams) -> Result<(), CliError> {
        if params.m_cost_kib > self.max_m_cost_kib || params.t_cost > self.max_t_cost {
            return Err(CliError::KdfCostExceeded {
                m_cost_kib: params.m_cost_kib,
                t_cost: params.t_cost,
                max_m_cost_kib: self.max_m_cost_kib,
                max_t_cost: self.max_t_cost,
            });
        }
        Ok(())
    }
}

/// Nonce length in bytes (192-bit nonce).
pub const NONCE_LEN: usize = 24;

/// Passphrase capsule length in bytes: `[m_cost_kib: u32 LE, t_cost: u32 LE, salt: [u8; 32]]`.
pub const PASSPHRASE_CAPSULE_LEN: usize = 4 + 4 + 32;

/// Typed errors across the pure wire codec and thin CLI edge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliError {
    InvalidHeader,
    InvalidMode(u8),
    InvalidRecipe,
    InvalidMapName(String),
    ModeMismatch,
    PassphraseRequired,
    KdfCostExceeded {
        m_cost_kib: u32,
        t_cost: u32,
        max_m_cost_kib: u32,
        max_t_cost: u32,
    },
    InvalidArguments(String),
    Core(CoreError),
    Kem(KemError),
    Shield(ShieldError),
    Entropy(String),
    Io(String),
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHeader => write!(f, "invalid or truncated CCNN wire header"),
            Self::InvalidMode(b) => write!(f, "unknown CCNN wire mode byte: 0x{b:02x}"),
            Self::InvalidRecipe => write!(f, "coupled map recipe must contain between 2 and 16 maps"),
            Self::InvalidMapName(name) => write!(f, "unknown chaotic map name: '{name}'"),
            Self::ModeMismatch => write!(
                f,
                "key type does not match the ciphertext encryption mode"
            ),
            Self::PassphraseRequired => write!(
                f,
                "secret key is passphrase-encrypted; supply --passphrase-file or --passphrase-env"
            ),
            Self::KdfCostExceeded {
                m_cost_kib,
                t_cost,
                max_m_cost_kib,
                max_t_cost,
            } => write!(
                f,
                "header KDF cost ({} KiB, {} passes) exceeds decrypt limit ({} KiB, {} passes); pass --max-kdf-mib / --max-kdf-passes to override",
                m_cost_kib, t_cost, max_m_cost_kib, max_t_cost
            ),
            Self::InvalidArguments(msg) => write!(f, "invalid CLI arguments: {msg}"),
            Self::Core(err) => write!(f, "core cryptographic error: {err}"),
            Self::Kem(err) => write!(f, "KEM error: {err}"),
            Self::Shield(err) => write!(f, "shield cryptographic error: {err}"),
            Self::Entropy(msg) => write!(f, "OS entropy failure: {msg}"),
            Self::Io(msg) => write!(f, "I/O error: {msg}"),
        }
    }
}

impl std::error::Error for CliError {}

impl From<CoreError> for CliError {
    fn from(err: CoreError) -> Self {
        Self::Core(err)
    }
}

impl From<KemError> for CliError {
    fn from(err: KemError) -> Self {
        Self::Kem(err)
    }
}

impl From<ShieldError> for CliError {
    fn from(err: ShieldError) -> Self {
        Self::Shield(err)
    }
}

/// Wire format encryption mode selector.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireMode {
    Symmetric = 0x00,
    Chebyshev = 0x01,
    Lattes = 0x02,
    HybridChaos = 0x03,
    CnnLwe = 0x04,
    PqHybridChaos = 0x05,
    Passphrase = 0x06,
    ShieldedPqKem = 0x07,
    ShieldedPqKemFast = 0x08,
    ShieldedPassphrase = 0x09,
    ShieldedPassphraseFast = 0x0A,
    ShieldedSymmetric = 0x0B,
}

impl WireMode {
    /// Decode a wire mode byte.
    pub fn from_byte(byte: u8) -> Result<Self, CliError> {
        match byte {
            0x00 => Ok(Self::Symmetric),
            0x01 => Ok(Self::Chebyshev),
            0x02 => Ok(Self::Lattes),
            0x03 => Ok(Self::HybridChaos),
            0x04 => Ok(Self::CnnLwe),
            0x05 => Ok(Self::PqHybridChaos),
            0x06 => Ok(Self::Passphrase),
            0x07 => Ok(Self::ShieldedPqKem),
            0x08 => Ok(Self::ShieldedPqKemFast),
            0x09 => Ok(Self::ShieldedPassphrase),
            0x0A => Ok(Self::ShieldedPassphraseFast),
            0x0B => Ok(Self::ShieldedSymmetric),
            other => Err(CliError::InvalidMode(other)),
        }
    }

    /// Expected capsule byte length for this wire mode.
    pub const fn expected_capsule_len(self) -> usize {
        match self {
            Self::Symmetric | Self::ShieldedSymmetric => 0,
            Self::Chebyshev => CHEB_ELEM_LEN,
            Self::Lattes => LATTES_ELEM_LEN,
            Self::HybridChaos => CHEB_ELEM_LEN + LATTES_ELEM_LEN,
            Self::CnnLwe => LWE_CAPSULE_LEN,
            Self::PqHybridChaos => CHEB_ELEM_LEN + LATTES_ELEM_LEN + LWE_CAPSULE_LEN,
            Self::Passphrase | Self::ShieldedPassphrase | Self::ShieldedPassphraseFast => {
                PASSPHRASE_CAPSULE_LEN
            }
            Self::ShieldedPqKem | Self::ShieldedPqKemFast => QUAD_CAPSULE_LEN,
        }
    }

    /// Human-readable mode label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Symmetric => "symmetric",
            Self::Chebyshev => "chebyshev",
            Self::Lattes => "lattes",
            Self::HybridChaos => "hybrid-chaos",
            Self::CnnLwe => "cnn-lwe",
            Self::PqHybridChaos => "pq-hybrid-chaos",
            Self::Passphrase => "passphrase",
            Self::ShieldedPqKem => "shielded-pq-kem",
            Self::ShieldedPqKemFast => "shielded-pq-kem-fast",
            Self::ShieldedPassphrase => "shielded-passphrase",
            Self::ShieldedPassphraseFast => "shielded-passphrase-fast",
            Self::ShieldedSymmetric => "shielded-symmetric",
        }
    }

    /// Return the shielded AEAD stream profile for shielded wire modes (`0x07..=0x0B`),
    /// or `None` for pure-chaos wire modes (`0x00..=0x06`).
    pub const fn shield_profile(self) -> Option<ShieldStreamProfile> {
        match self {
            Self::Symmetric
            | Self::Chebyshev
            | Self::Lattes
            | Self::HybridChaos
            | Self::CnnLwe
            | Self::PqHybridChaos
            | Self::Passphrase => None,
            Self::ShieldedPqKem | Self::ShieldedPassphrase | Self::ShieldedSymmetric => {
                Some(ShieldStreamProfile::Cascade)
            }
            Self::ShieldedPqKemFast | Self::ShieldedPassphraseFast => {
                Some(ShieldStreamProfile::FastChaCha)
            }
        }
    }

    /// Convert an asymmetric `KemMode` into its corresponding `WireMode`.
    pub const fn from_kem_mode(mode: KemMode) -> Self {
        match mode {
            KemMode::Chebyshev => Self::Chebyshev,
            KemMode::Lattes => Self::Lattes,
            KemMode::HybridChaos => Self::HybridChaos,
            KemMode::CnnLwe => Self::CnnLwe,
            KemMode::PqHybridChaos => Self::PqHybridChaos,
        }
    }

    /// Determine the `WireMode` associated with a recipient `PublicKey`.
    pub const fn from_public_key(pk: &PublicKey) -> Self {
        match pk {
            PublicKey::Chebyshev(_) => Self::Chebyshev,
            PublicKey::Lattes(_) => Self::Lattes,
            PublicKey::Hybrid { .. } => Self::HybridChaos,
            PublicKey::CnnLwe(_) => Self::CnnLwe,
            PublicKey::PqHybrid { .. } => Self::PqHybridChaos,
        }
    }

    /// Determine the `WireMode` associated with a recipient `SecretKey`.
    pub const fn from_secret_key(sk: &SecretKey) -> Self {
        match sk {
            SecretKey::Chebyshev { .. } => Self::Chebyshev,
            SecretKey::Lattes { .. } => Self::Lattes,
            SecretKey::Hybrid { .. } => Self::HybridChaos,
            SecretKey::CnnLwe { .. } => Self::CnnLwe,
            SecretKey::PqHybrid { .. } => Self::PqHybridChaos,
        }
    }
}

/// Authenticated `CCNN\x01` binary wire header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WireHeader {
    pub mode: WireMode,
    pub recipe: Vec<u8>,
    pub capsule: Vec<u8>,
    pub nonce: [u8; NONCE_LEN],
}

impl WireHeader {
    /// Encode this header in canonical little-endian `CCNN\x01` format.
    pub fn encode(&self) -> Result<Vec<u8>, CliError> {
        if self.recipe.len() < MIN_RECIPE_LEN || self.recipe.len() > MAX_RECIPE_LEN {
            return Err(CliError::InvalidRecipe);
        }
        if self.capsule.len() != self.mode.expected_capsule_len() {
            return Err(CliError::InvalidHeader);
        }
        let recipe_len = u8::try_from(self.recipe.len()).map_err(|_| CliError::InvalidRecipe)?;
        let capsule_len = u16::try_from(self.capsule.len()).map_err(|_| CliError::InvalidHeader)?;

        let total_len = 5 + 1 + 1 + self.recipe.len() + 2 + self.capsule.len() + NONCE_LEN;
        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(WIRE_MAGIC);
        out.push(self.mode as u8);
        out.push(recipe_len);
        out.extend_from_slice(&self.recipe);
        out.extend_from_slice(&capsule_len.to_le_bytes());
        out.extend_from_slice(&self.capsule);
        out.extend_from_slice(&self.nonce);
        Ok(out)
    }

    /// Decode a `CCNN\x01` header from the prefix of `bytes`, returning `(header, bytes_consumed)`.
    pub fn decode_prefix(bytes: &[u8]) -> Result<(Self, usize), CliError> {
        let magic = bytes.get(..5).ok_or(CliError::InvalidHeader)?;
        if magic != WIRE_MAGIC {
            return Err(CliError::InvalidHeader);
        }

        let mode_byte = *bytes.get(5).ok_or(CliError::InvalidHeader)?;
        let mode = WireMode::from_byte(mode_byte)?;

        let map_count = *bytes.get(6).ok_or(CliError::InvalidHeader)? as usize;
        if !(MIN_RECIPE_LEN..=MAX_RECIPE_LEN).contains(&map_count) {
            return Err(CliError::InvalidRecipe);
        }

        let recipe_end = 7usize.checked_add(map_count).ok_or(CliError::InvalidHeader)?;
        let recipe = bytes
            .get(7..recipe_end)
            .ok_or(CliError::InvalidHeader)?
            .to_vec();

        let cap_len_end = recipe_end.checked_add(2).ok_or(CliError::InvalidHeader)?;
        let cap_len_bytes: [u8; 2] = bytes
            .get(recipe_end..cap_len_end)
            .and_then(|s| s.try_into().ok())
            .ok_or(CliError::InvalidHeader)?;
        let cap_len = u16::from_le_bytes(cap_len_bytes) as usize;
        if cap_len != mode.expected_capsule_len() {
            return Err(CliError::InvalidHeader);
        }

        let cap_end = cap_len_end
            .checked_add(cap_len)
            .ok_or(CliError::InvalidHeader)?;
        let capsule = bytes
            .get(cap_len_end..cap_end)
            .ok_or(CliError::InvalidHeader)?
            .to_vec();

        let nonce_end = cap_end
            .checked_add(NONCE_LEN)
            .ok_or(CliError::InvalidHeader)?;
        let nonce: [u8; NONCE_LEN] = bytes
            .get(cap_end..nonce_end)
            .and_then(|s| s.try_into().ok())
            .ok_or(CliError::InvalidHeader)?;

        Ok((
            Self {
                mode,
                recipe,
                capsule,
                nonce,
            },
            nonce_end,
        ))
    }
}

/// Key material supplied to encryption.
#[derive(Clone)]
pub enum EncryptKey<'a> {
    Symmetric(&'a [u8; 32]),
    Recipient(&'a PublicKey),
    Passphrase {
        passphrase: Zeroizing<Vec<u8>>,
        salt: [u8; 32],
        params: MemHardParams,
    },
    ShieldedSymmetric(&'a [u8; 32]),
    ShieldedRecipient {
        pk: &'a QuadPublicKey,
        profile: ShieldStreamProfile,
    },
    ShieldedPassphrase {
        passphrase: Zeroizing<Vec<u8>>,
        salt: [u8; 32],
        params: MemHardParams,
        profile: ShieldStreamProfile,
    },
}

/// Key material supplied to decryption.
#[derive(Clone)]
pub enum DecryptKey<'a> {
    Symmetric(&'a [u8; 32]),
    Identity(&'a SecretKey),
    ShieldedIdentity(&'a QuadSecretKey),
    Passphrase(Zeroizing<Vec<u8>>),
}

/// Convert a CLI `--kdf-mib` memory cost into validated `MemHardParams` (`t_cost = 2`).
pub fn kdf_params_from_mib(mib: u32) -> Result<MemHardParams, CliError> {
    let m_cost_kib = mib
        .checked_mul(1024)
        .ok_or(CliError::Core(CoreError::InvalidKdfParams))?;
    let params = MemHardParams {
        m_cost_kib,
        t_cost: 2,
    };
    params.validate()?;
    Ok(params)
}

/// Decode a 40-byte `WireMode::Passphrase` capsule `[m_cost_kib: u32 LE, t_cost: u32 LE, salt: [u8; 32]]`.
pub fn decode_passphrase_capsule(capsule: &[u8]) -> Result<(MemHardParams, [u8; 32]), CliError> {
    if capsule.len() != PASSPHRASE_CAPSULE_LEN {
        return Err(CliError::InvalidHeader);
    }
    let m_bytes: [u8; 4] = capsule
        .get(0..4)
        .and_then(|s| s.try_into().ok())
        .ok_or(CliError::InvalidHeader)?;
    let t_bytes: [u8; 4] = capsule
        .get(4..8)
        .and_then(|s| s.try_into().ok())
        .ok_or(CliError::InvalidHeader)?;
    let salt: [u8; 32] = capsule
        .get(8..40)
        .and_then(|s| s.try_into().ok())
        .ok_or(CliError::InvalidHeader)?;
    let params = MemHardParams {
        m_cost_kib: u32::from_le_bytes(m_bytes),
        t_cost: u32::from_le_bytes(t_bytes),
    };
    params.validate()?;
    Ok((params, salt))
}

/// Parse a comma-separated map recipe (e.g. `"henon,tinkerbell,chirikov"`) into map IDs.
pub fn parse_map_recipe(csv: &str) -> Result<Vec<u8>, CliError> {
    let trimmed = csv.trim();
    if trimmed.is_empty() {
        return Err(CliError::InvalidRecipe);
    }

    let recipe = trimmed
        .split(',')
        .map(|raw| {
            let token = raw.trim().to_ascii_lowercase();
            match token.as_str() {
                "henon" => Ok(MapKind::Henon as u8),
                "ikeda" => Ok(MapKind::Ikeda as u8),
                "lorenz" | "lorenz-rk4" | "lorenz_rk4" => Ok(MapKind::LorenzRk4 as u8),
                "tinkerbell" => Ok(MapKind::Tinkerbell as u8),
                "logistic" => Ok(MapKind::Logistic as u8),
                "chirikov" => Ok(MapKind::Chirikov as u8),
                _ => Err(CliError::InvalidMapName(raw.trim().to_string())),
            }
        })
        .collect::<Result<Vec<u8>, CliError>>()?;

    if recipe.len() < MIN_RECIPE_LEN || recipe.len() > MAX_RECIPE_LEN {
        return Err(CliError::InvalidRecipe);
    }
    Ok(recipe)
}

/// Pure helper: build a `WireHeader` and 32-byte payload key from caller-supplied entropy.
pub fn prepare_encrypt_header(
    key: EncryptKey<'_>,
    recipe: &[u8],
    nonce: [u8; NONCE_LEN],
    eph_seed: &[u8; 64],
) -> Result<(WireHeader, Zeroizing<[u8; 32]>), CliError> {
    if recipe.len() < MIN_RECIPE_LEN || recipe.len() > MAX_RECIPE_LEN {
        return Err(CliError::InvalidRecipe);
    }
    match key {
        EncryptKey::Symmetric(sym) => Ok((
            WireHeader {
                mode: WireMode::Symmetric,
                recipe: recipe.to_vec(),
                capsule: Vec::new(),
                nonce,
            },
            Zeroizing::new(*sym),
        )),
        EncryptKey::Recipient(pk) => {
            let mode = WireMode::from_public_key(pk);
            let (capsule, shared_secret) = encaps_with_seed(pk, eph_seed)?;
            Ok((
                WireHeader {
                    mode,
                    recipe: recipe.to_vec(),
                    capsule,
                    nonce,
                },
                Zeroizing::new(shared_secret),
            ))
        }
        EncryptKey::Passphrase {
            passphrase,
            salt,
            params,
        } => {
            let derived = cnn_kdf_memhard(&passphrase, &salt, params)?;
            let mut capsule = Vec::with_capacity(PASSPHRASE_CAPSULE_LEN);
            capsule.extend_from_slice(&params.m_cost_kib.to_le_bytes());
            capsule.extend_from_slice(&params.t_cost.to_le_bytes());
            capsule.extend_from_slice(&salt);
            Ok((
                WireHeader {
                    mode: WireMode::Passphrase,
                    recipe: recipe.to_vec(),
                    capsule,
                    nonce,
                },
                Zeroizing::new(derived),
            ))
        }
        EncryptKey::ShieldedSymmetric(sym) => Ok((
            WireHeader {
                mode: WireMode::ShieldedSymmetric,
                recipe: recipe.to_vec(),
                capsule: Vec::new(),
                nonce,
            },
            Zeroizing::new(*sym),
        )),
        EncryptKey::ShieldedRecipient { pk, profile } => {
            let mode = match profile {
                ShieldStreamProfile::Cascade => WireMode::ShieldedPqKem,
                ShieldStreamProfile::FastChaCha => WireMode::ShieldedPqKemFast,
            };
            let (capsule_arr, shared_secret) = quad_encaps_with_seed(pk, eph_seed)?;
            Ok((
                WireHeader {
                    mode,
                    recipe: recipe.to_vec(),
                    capsule: capsule_arr.to_vec(),
                    nonce,
                },
                Zeroizing::new(shared_secret),
            ))
        }
        EncryptKey::ShieldedPassphrase {
            passphrase,
            salt,
            params,
            profile,
        } => {
            let mode = match profile {
                ShieldStreamProfile::Cascade => WireMode::ShieldedPassphrase,
                ShieldStreamProfile::FastChaCha => WireMode::ShieldedPassphraseFast,
            };
            let derived = shield_kdf_passphrase(&passphrase, &salt, params)?;
            let mut capsule = Vec::with_capacity(PASSPHRASE_CAPSULE_LEN);
            capsule.extend_from_slice(&params.m_cost_kib.to_le_bytes());
            capsule.extend_from_slice(&params.t_cost.to_le_bytes());
            capsule.extend_from_slice(&salt);
            Ok((
                WireHeader {
                    mode,
                    recipe: recipe.to_vec(),
                    capsule,
                    nonce,
                },
                derived,
            ))
        }
    }
}

/// Pure helper: validate key/header mode compatibility and derive the 32-byte payload key
/// under default KDF cost limits (`KdfLimits::DEFAULT`).
pub fn derive_decrypt_key(
    header: &WireHeader,
    key: DecryptKey<'_>,
) -> Result<Zeroizing<[u8; 32]>, CliError> {
    derive_decrypt_key_with_limits(header, key, KdfLimits::DEFAULT)
}

/// Pure helper: validate key/header mode compatibility, enforce `kdf_limits` before running any
/// passphrase KDF, and derive the 32-byte payload key.
pub fn derive_decrypt_key_with_limits(
    header: &WireHeader,
    key: DecryptKey<'_>,
    kdf_limits: KdfLimits,
) -> Result<Zeroizing<[u8; 32]>, CliError> {
    match (header.mode, key) {
        (WireMode::Symmetric | WireMode::ShieldedSymmetric, DecryptKey::Symmetric(sym)) => {
            Ok(Zeroizing::new(*sym))
        }
        (WireMode::Passphrase, DecryptKey::Passphrase(passphrase)) => {
            let (params, salt) = decode_passphrase_capsule(&header.capsule)?;
            kdf_limits.check(params)?;
            let derived = cnn_kdf_memhard(&passphrase, &salt, params)?;
            Ok(Zeroizing::new(derived))
        }
        (
            WireMode::ShieldedPassphrase | WireMode::ShieldedPassphraseFast,
            DecryptKey::Passphrase(passphrase),
        ) => {
            let (params, salt) = decode_passphrase_capsule(&header.capsule)?;
            kdf_limits.check(params)?;
            let derived = shield_kdf_passphrase(&passphrase, &salt, params)?;
            Ok(derived)
        }
        (
            WireMode::ShieldedPqKem | WireMode::ShieldedPqKemFast,
            DecryptKey::ShieldedIdentity(sk),
        ) => {
            let capsule: [u8; QUAD_CAPSULE_LEN] = header
                .capsule
                .as_slice()
                .try_into()
                .map_err(|_| CliError::InvalidHeader)?;
            let ss = quad_decaps(sk, &capsule)?;
            Ok(Zeroizing::new(ss))
        }
        (mode, DecryptKey::Identity(sk)) if WireMode::from_secret_key(sk) == mode => {
            let ss = decaps(sk, &header.capsule)?;
            Ok(Zeroizing::new(ss))
        }
        (
            WireMode::Symmetric
            | WireMode::Chebyshev
            | WireMode::Lattes
            | WireMode::HybridChaos
            | WireMode::CnnLwe
            | WireMode::PqHybridChaos
            | WireMode::Passphrase
            | WireMode::ShieldedPqKem
            | WireMode::ShieldedPqKemFast
            | WireMode::ShieldedPassphrase
            | WireMode::ShieldedPassphraseFast
            | WireMode::ShieldedSymmetric,
            DecryptKey::Symmetric(_)
            | DecryptKey::Identity(_)
            | DecryptKey::ShieldedIdentity(_)
            | DecryptKey::Passphrase(_),
        ) => Err(CliError::ModeMismatch),
    }
}

/// Alias for [`derive_decrypt_key`] matching the hardening plan specification.
pub fn resolve_decrypt_key(
    header: &WireHeader,
    key: DecryptKey<'_>,
) -> Result<Zeroizing<[u8; 32]>, CliError> {
    derive_decrypt_key(header, key)
}

/// Pure single-buffer encryption into a complete `CCNN\x01` wire ciphertext.
pub fn encrypt_bytes_with_entropy(
    key: EncryptKey<'_>,
    recipe: &[u8],
    registry: &MapRegistry,
    nonce: [u8; NONCE_LEN],
    eph_seed: &[u8; 64],
    plaintext: &[u8],
) -> Result<Vec<u8>, CliError> {
    let (header, payload_key) = prepare_encrypt_header(key, recipe, nonce, eph_seed)?;
    let header_bytes = header.encode()?;
    let framed = match header.mode.shield_profile() {
        None => seal_payload(
            &payload_key,
            &nonce,
            &header_bytes,
            &header.recipe,
            registry,
            plaintext,
        )?,
        Some(profile) => shield_seal_payload(
            profile,
            &payload_key,
            &nonce,
            &header_bytes,
            &header.recipe,
            registry,
            plaintext,
        )?,
    };

    let mut out = Vec::with_capacity(header_bytes.len().saturating_add(framed.len()));
    out.extend_from_slice(&header_bytes);
    out.extend_from_slice(&framed);
    Ok(out)
}

/// Pure single-buffer decryption of a complete `CCNN\x01` wire ciphertext under default KDF limits.
pub fn decrypt_bytes(
    key: DecryptKey<'_>,
    registry: &MapRegistry,
    ciphertext: &[u8],
) -> Result<Vec<u8>, CliError> {
    decrypt_bytes_with_limits(key, registry, KdfLimits::DEFAULT, ciphertext)
}

/// Pure single-buffer decryption of a complete `CCNN\x01` wire ciphertext enforcing `kdf_limits`.
pub fn decrypt_bytes_with_limits(
    key: DecryptKey<'_>,
    registry: &MapRegistry,
    kdf_limits: KdfLimits,
    ciphertext: &[u8],
) -> Result<Vec<u8>, CliError> {
    let (header, header_len) = WireHeader::decode_prefix(ciphertext)?;
    let payload_key = derive_decrypt_key_with_limits(&header, key, kdf_limits)?;
    let aad = ciphertext.get(..header_len).ok_or(CliError::InvalidHeader)?;
    let body = ciphertext.get(header_len..).ok_or(CliError::InvalidHeader)?;
    let plaintext = match header.mode.shield_profile() {
        None => open_payload(
            &payload_key,
            &header.nonce,
            aad,
            &header.recipe,
            registry,
            body,
        )?,
        Some(profile) => shield_open_payload(
            profile,
            &payload_key,
            &header.nonce,
            aad,
            &header.recipe,
            registry,
            body,
        )?,
    };
    Ok(plaintext)
}

/// Format a human-readable summary of a decoded `CCNN\x01` wire header.
pub fn inspect_header(header: &WireHeader) -> String {
    let maps = header
        .recipe
        .iter()
        .map(|&id| match id {
            0x01 => "henon".to_string(),
            0x02 => "ikeda".to_string(),
            0x03 => "lorenz".to_string(),
            0x04 => "tinkerbell".to_string(),
            0x05 => "logistic".to_string(),
            0x06 => "chirikov".to_string(),
            other => format!("custom(0x{other:02x})"),
        })
        .collect::<Vec<String>>()
        .join(",");

    let nonce_hex: String = header
        .nonce
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

    let stream_line = match header.mode.shield_profile() {
        None => "",
        Some(ShieldStreamProfile::Cascade) => "Stream: cascade (ChaCha20-Poly1305 + CNN-v2)\n",
        Some(ShieldStreamProfile::FastChaCha) => {
            "Stream: fast-chacha (chaos-ratcheted ChaCha20-Poly1305)\n"
        }
    };

    let format_kdf = |kdf_name: &str| match decode_passphrase_capsule(&header.capsule) {
        Ok((params, _)) => {
            let mem = if params.m_cost_kib >= 1024 && params.m_cost_kib % 1024 == 0 {
                format!("{} MiB", params.m_cost_kib / 1024)
            } else {
                format!("{} KiB", params.m_cost_kib)
            };
            let pass_word = if params.t_cost == 1 { "pass" } else { "passes" };
            format!("KDF: {kdf_name} ({mem}, {} {pass_word})\n", params.t_cost)
        }
        Err(_) => "KDF: invalid parameters\n".to_string(),
    };

    let kdf_line = match header.mode {
        WireMode::Passphrase => format_kdf("cnn-kdf-memhard"),
        WireMode::ShieldedPassphrase | WireMode::ShieldedPassphraseFast => {
            format_kdf("argon2id + cnn-kdf-memhard")
        }
        WireMode::Symmetric
        | WireMode::Chebyshev
        | WireMode::Lattes
        | WireMode::HybridChaos
        | WireMode::CnnLwe
        | WireMode::PqHybridChaos
        | WireMode::ShieldedPqKem
        | WireMode::ShieldedPqKemFast
        | WireMode::ShieldedSymmetric => String::new(),
    };

    format!(
        "Format: CCNN v1\nMode: {}\n{}Maps: {}\nCapsule: {} bytes\n{}Nonce: {}\n",
        header.mode.label(),
        stream_line,
        maps,
        header.capsule.len(),
        kdf_line,
        nonce_hex
    )
}
