use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use chaos_core::{AeadSession, CHUNK_SIZE, CnnSponge, EncryptedChunk, MapRegistry, TAG_LEN, cnn_kdf};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::ShieldError;
use crate::kdf::{blake3_keyed_prf, xor_32};

/// Per-chunk authentication overhead in `Cascade` mode (`32` B inner `CNN-v2` tag + `16` B outer `Poly1305` tag).
pub const CASCADE_EXTRA_LEN: usize = 48;

/// Per-chunk authentication overhead in `FastChaCha` mode (`16` B `Poly1305` tag).
pub const FAST_CHACHA_TAG_LEN: usize = 16;

const FRAME_HEADER_LEN: usize = 5;

const CHACHA_KEY_DOMAIN: &str = "ergodic-v3-aead-chacha-key";
const CHACHA_NONCE_DOMAIN: &str = "ergodic-v3-aead-chacha-nonce";
const CHAOS_KEY_DOMAIN: &[u8] = b"ergodic-v3-aead-chaos-key";
const CHAOS_NONCE_DOMAIN: &[u8] = b"ergodic-v3-aead-chaos-nonce";
const FAST_RATCHET_SPONGE_DOMAIN: &[u8] = b"ergodic-v3-fast-ratchet-v1";
const FAST_CHUNK_KEY_DOMAIN: &[u8] = b"ergodic-v3-fast-chunk-key";
const FAST_NEXT_ROOT_DOMAIN: &[u8] = b"ergodic-v3-fast-next-root";

/// Symmetric streaming profile for `ShieldAeadSession`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShieldStreamProfile {
    /// Inner `chaos_core::AeadSession` (`CNN-v2`) wrapped inside outer `ChaCha20-Poly1305`.
    Cascade,
    /// Single-pass `ChaCha20-Poly1305` with per-64-KiB chaotic attractor + keyed-`BLAKE3` dual key ratcheting.
    FastChaCha,
}

impl ShieldStreamProfile {
    /// Per-chunk authentication overhead in bytes.
    #[inline]
    pub const fn extra_len(self) -> usize {
        match self {
            ShieldStreamProfile::Cascade => CASCADE_EXTRA_LEN,
            ShieldStreamProfile::FastChaCha => FAST_CHACHA_TAG_LEN,
        }
    }

    #[inline]
    const fn domain_tag(self) -> &'static [u8] {
        match self {
            ShieldStreamProfile::Cascade => b"cascade-v3",
            ShieldStreamProfile::FastChaCha => b"fast-chacha-v3",
        }
    }
}

#[derive(Clone)]
enum InnerChaosState {
    FastRatchet(Box<CnnSponge>),
    Deferred {
        root_key: Zeroizing<[u8; 32]>,
        nonce: Zeroizing<[u8; 24]>,
        recipe: Vec<u8>,
        registry: MapRegistry,
    },
    Active(AeadSession),
}

impl InnerChaosState {
    fn into_active(self, profile_tag: &[u8], aad: &[u8]) -> Result<AeadSession, ShieldError> {
        match self {
            Self::Active(sess) => Ok(sess),
            Self::Deferred {
                root_key,
                nonce,
                recipe,
                registry,
            } => {
                let k_chaos = Zeroizing::new(cnn_kdf(
                    CHAOS_KEY_DOMAIN,
                    &[profile_tag, &*root_key, &*nonce, &recipe],
                ));
                let nonce_chaos_full = Zeroizing::new(cnn_kdf(
                    CHAOS_NONCE_DOMAIN,
                    &[profile_tag, &*root_key, &*nonce, &recipe],
                ));
                let mut nonce_chaos = Zeroizing::new([0u8; 24]);
                nonce_chaos.copy_from_slice(&nonce_chaos_full[..24]);
                Ok(AeadSession::new(
                    &k_chaos,
                    &nonce_chaos,
                    aad,
                    &recipe,
                    &registry,
                )?)
            }
            Self::FastRatchet(_) => Err(ShieldError::InvalidHeader),
        }
    }

    fn into_fast_ratchet(self) -> Result<Box<CnnSponge>, ShieldError> {
        match self {
            Self::FastRatchet(sponge) => Ok(sponge),
            Self::Deferred { .. } | Self::Active(_) => Err(ShieldError::InvalidHeader),
        }
    }
}

fn derive_fast_chunk_key(
    chacha_root: &Zeroizing<[u8; 32]>,
    sponge: CnnSponge,
    chunk_index: u64,
    is_final: bool,
) -> (Zeroizing<[u8; 32]>, CnnSponge, Zeroizing<[u8; 32]>) {
    let (next_sponge, raw_k_chaos_i) = sponge.ratchet_chunk_key_32(chunk_index, is_final);
    let k_chaos_i = Zeroizing::new(raw_k_chaos_i);
    let idx_le = chunk_index.to_le_bytes();
    let final_byte = [u8::from(is_final)];
    let k_chacha_i = Zeroizing::new(blake3_keyed_prf(
        chacha_root,
        FAST_CHUNK_KEY_DOMAIN,
        &[&idx_le, &final_byte],
    ));
    let k_chunk = Zeroizing::new(xor_32(&k_chacha_i, &k_chaos_i));
    let next_chacha_root = if is_final {
        Zeroizing::new([0u8; 32])
    } else {
        Zeroizing::new(blake3_keyed_prf(
            chacha_root,
            FAST_NEXT_ROOT_DOMAIN,
            &[&idx_le],
        ))
    };
    (next_chacha_root, next_sponge, k_chunk)
}

/// Pure streaming shielded AEAD session with owned `self` state transitions.
///
/// All secret key material and inner chaotic sponge state are zeroized on drop.
/// In `Cascade` mode, inner `CNN-v2` key derivation and AAD absorption are deferred
/// until chunk 0's outer `ChaCha20-Poly1305` authentication succeeds on decryption.
#[derive(Clone)]
pub struct ShieldAeadSession {
    profile: ShieldStreamProfile,
    chacha_key: Zeroizing<[u8; 32]>,
    base_nonce_chacha: Zeroizing<[u8; 12]>,
    aad: Vec<u8>,
    inner_chaos: InnerChaosState,
}

impl ZeroizeOnDrop for ShieldAeadSession {}

fn derive_chunk_nonce(base: &[u8; 12], chunk_index: u64, is_final: bool) -> [u8; 12] {
    // FP bend: localized 12-byte STREAM nonce XOR.
    let mut out = *base;
    let idx_be = chunk_index.to_be_bytes();
    out[3] ^= idx_be[0];
    out[4] ^= idx_be[1];
    out[5] ^= idx_be[2];
    out[6] ^= idx_be[3];
    out[7] ^= idx_be[4];
    out[8] ^= idx_be[5];
    out[9] ^= idx_be[6];
    out[10] ^= idx_be[7];
    out[11] ^= u8::from(is_final);
    out
}

fn build_chunk_aad(aad: &[u8], chunk_index: u64, is_final: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(aad.len() + 9);
    out.extend_from_slice(aad);
    out.extend_from_slice(&chunk_index.to_le_bytes());
    out.push(u8::from(is_final));
    out
}

impl ShieldAeadSession {
    /// Create a new shielded AEAD session bound to `profile`, `key`, `nonce`, `aad`, and `recipe`.
    pub fn new(
        profile: ShieldStreamProfile,
        key: &[u8; 32],
        nonce: &[u8; 24],
        aad: &[u8],
        recipe: &[u8],
        registry: &MapRegistry,
    ) -> Result<Self, ShieldError> {
        registry.validate_recipe(recipe)?;
        let profile_tag = profile.domain_tag();

        let k_chacha = Zeroizing::new(blake3_keyed_prf(
            key,
            CHACHA_KEY_DOMAIN.as_bytes(),
            &[profile_tag, nonce, recipe],
        ));
        let nonce_chacha_full = Zeroizing::new(blake3_keyed_prf(
            key,
            CHACHA_NONCE_DOMAIN.as_bytes(),
            &[profile_tag, nonce, recipe],
        ));
        let mut base_nonce_chacha = Zeroizing::new([0u8; 12]);
        base_nonce_chacha.copy_from_slice(&nonce_chacha_full[..12]);

        match profile {
            ShieldStreamProfile::Cascade => Ok(Self {
                profile,
                chacha_key: k_chacha,
                base_nonce_chacha,
                aad: aad.to_vec(),
                inner_chaos: InnerChaosState::Deferred {
                    root_key: Zeroizing::new(*key),
                    nonce: Zeroizing::new(*nonce),
                    recipe: recipe.to_vec(),
                    registry: registry.clone(),
                },
            }),
            ShieldStreamProfile::FastChaCha => {
                let k_chaos = Zeroizing::new(cnn_kdf(
                    CHAOS_KEY_DOMAIN,
                    &[profile_tag, key, nonce, recipe],
                ));
                let nonce_chaos_full = Zeroizing::new(cnn_kdf(
                    CHAOS_NONCE_DOMAIN,
                    &[profile_tag, key, nonce, recipe],
                ));
                let mut nonce_chaos = Zeroizing::new([0u8; 24]);
                nonce_chaos.copy_from_slice(&nonce_chaos_full[..24]);
                let sponge = CnnSponge::init(
                    FAST_RATCHET_SPONGE_DOMAIN,
                    &k_chaos,
                    &nonce_chaos,
                    recipe,
                    registry,
                )?
                .absorb(&(aad.len() as u64).to_le_bytes())
                .absorb(aad);
                Ok(Self {
                    profile,
                    chacha_key: k_chacha,
                    base_nonce_chacha,
                    aad: aad.to_vec(),
                    inner_chaos: InnerChaosState::FastRatchet(Box::new(sponge)),
                })
            }
        }
    }

    /// Seal one chunk (`<= 65_536` bytes), returning `(next_session, sealed_frame_body)`.
    pub fn seal_chunk(
        self,
        chunk_index: u64,
        is_final: bool,
        plaintext: &[u8],
    ) -> Result<(Self, Vec<u8>), ShieldError> {
        if plaintext.len() > CHUNK_SIZE {
            return Err(ShieldError::InvalidChunkLength);
        }

        let nonce_bytes = derive_chunk_nonce(&self.base_nonce_chacha, chunk_index, is_final);
        let chunk_aad = build_chunk_aad(&self.aad, chunk_index, is_final);

        match self.profile {
            ShieldStreamProfile::Cascade => {
                let cipher = ChaCha20Poly1305::new(Key::from_slice(&*self.chacha_key));
                let inner = self
                    .inner_chaos
                    .into_active(self.profile.domain_tag(), &self.aad)?;
                let (next_inner, inner_chunk) = inner.seal_chunk(chunk_index, is_final, plaintext)?;

                let mut inner_body = Vec::with_capacity(inner_chunk.ciphertext.len() + TAG_LEN);
                inner_body.extend_from_slice(&inner_chunk.ciphertext);
                inner_body.extend_from_slice(&inner_chunk.tag);

                let outer = cipher
                    .encrypt(
                        Nonce::from_slice(&nonce_bytes),
                        Payload {
                            msg: &inner_body,
                            aad: &chunk_aad,
                        },
                    )
                    .map_err(|_| ShieldError::AuthFailed)?;

                Ok((
                    Self {
                        profile: self.profile,
                        chacha_key: self.chacha_key,
                        base_nonce_chacha: self.base_nonce_chacha,
                        aad: self.aad,
                        inner_chaos: InnerChaosState::Active(next_inner),
                    },
                    outer,
                ))
            }
            ShieldStreamProfile::FastChaCha => {
                let sponge = *self.inner_chaos.into_fast_ratchet()?;
                let (next_chacha_key, next_sponge, k_chunk) =
                    derive_fast_chunk_key(&self.chacha_key, sponge, chunk_index, is_final);
                let cipher = ChaCha20Poly1305::new(Key::from_slice(&*k_chunk));
                let outer = cipher
                    .encrypt(
                        Nonce::from_slice(&nonce_bytes),
                        Payload {
                            msg: plaintext,
                            aad: &chunk_aad,
                        },
                    )
                    .map_err(|_| ShieldError::AuthFailed)?;

                Ok((
                    Self {
                        profile: self.profile,
                        chacha_key: next_chacha_key,
                        base_nonce_chacha: self.base_nonce_chacha,
                        aad: self.aad,
                        inner_chaos: InnerChaosState::FastRatchet(Box::new(next_sponge)),
                    },
                    outer,
                ))
            }
        }
    }

    /// Open and authenticate one chunk.
    ///
    /// In `Cascade` mode, verifies and decrypts the outer `ChaCha20-Poly1305` tag **first** in
    /// constant time, returning `Err(ShieldError::AuthFailed)` before touching `chaos_core::AeadSession`.
    pub fn open_chunk(
        self,
        chunk_index: u64,
        is_final: bool,
        sealed_frame_body: &[u8],
    ) -> Result<(Self, Vec<u8>), ShieldError> {
        let extra = self.profile.extra_len();
        if sealed_frame_body.len() < extra || sealed_frame_body.len() > CHUNK_SIZE + extra {
            return Err(ShieldError::InvalidChunkLength);
        }

        let nonce_bytes = derive_chunk_nonce(&self.base_nonce_chacha, chunk_index, is_final);
        let chunk_aad = build_chunk_aad(&self.aad, chunk_index, is_final);

        match self.profile {
            ShieldStreamProfile::Cascade => {
                let cipher = ChaCha20Poly1305::new(Key::from_slice(&*self.chacha_key));
                // Constant-time outer Poly1305 gate runs strictly BEFORE inner chaos AEAD.
                let mut inner_body = cipher
                    .decrypt(
                        Nonce::from_slice(&nonce_bytes),
                        Payload {
                            msg: sealed_frame_body,
                            aad: &chunk_aad,
                        },
                    )
                    .map_err(|_| ShieldError::AuthFailed)?;

                if inner_body.len() < TAG_LEN {
                    inner_body.zeroize();
                    return Err(ShieldError::InvalidChunkLength);
                }

                let split_at = inner_body.len() - TAG_LEN;
                let (inner_ct, inner_tag_slice) = inner_body.split_at(split_at);
                let tag: [u8; TAG_LEN] = match inner_tag_slice.try_into() {
                    Ok(arr) => arr,
                    Err(_) => {
                        inner_body.zeroize();
                        return Err(ShieldError::InvalidChunkLength);
                    }
                };

                let chunk = EncryptedChunk {
                    is_final,
                    ciphertext: inner_ct.to_vec(),
                    tag,
                };
                inner_body.zeroize();

                let inner = self
                    .inner_chaos
                    .into_active(self.profile.domain_tag(), &self.aad)?;
                let (next_inner, plaintext) = inner.open_chunk(chunk_index, &chunk)?;

                Ok((
                    Self {
                        profile: self.profile,
                        chacha_key: self.chacha_key,
                        base_nonce_chacha: self.base_nonce_chacha,
                        aad: self.aad,
                        inner_chaos: InnerChaosState::Active(next_inner),
                    },
                    plaintext,
                ))
            }
            ShieldStreamProfile::FastChaCha => {
                let sponge = *self.inner_chaos.into_fast_ratchet()?;
                let (next_chacha_key, next_sponge, k_chunk) =
                    derive_fast_chunk_key(&self.chacha_key, sponge, chunk_index, is_final);
                let cipher = ChaCha20Poly1305::new(Key::from_slice(&*k_chunk));
                let plaintext = cipher
                    .decrypt(
                        Nonce::from_slice(&nonce_bytes),
                        Payload {
                            msg: sealed_frame_body,
                            aad: &chunk_aad,
                        },
                    )
                    .map_err(|_| ShieldError::AuthFailed)?;

                Ok((
                    Self {
                        profile: self.profile,
                        chacha_key: next_chacha_key,
                        base_nonce_chacha: self.base_nonce_chacha,
                        aad: self.aad,
                        inner_chaos: InnerChaosState::FastRatchet(Box::new(next_sponge)),
                    },
                    plaintext,
                ))
            }
        }
    }
}

/// Seal an arbitrary-length payload into `STREAM`-framed chunks:
/// `[len_le: u32, is_final: u8, frame_body]` (`len` = plaintext length `0..=65_536`).
pub fn shield_seal_payload(
    profile: ShieldStreamProfile,
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    recipe: &[u8],
    registry: &MapRegistry,
    plaintext: &[u8],
) -> Result<Vec<u8>, ShieldError> {
    let mut session = ShieldAeadSession::new(profile, key, nonce, aad, recipe, registry)?;
    let extra = profile.extra_len();

    if plaintext.is_empty() {
        let (_, frame_body) = session.seal_chunk(0, true, &[])?;
        let mut framed = Vec::with_capacity(FRAME_HEADER_LEN + frame_body.len());
        framed.extend_from_slice(&0u32.to_le_bytes());
        framed.push(1u8);
        framed.extend_from_slice(&frame_body);
        return Ok(framed);
    }

    let total_chunks = plaintext.len().div_ceil(CHUNK_SIZE);
    let estimated_len = plaintext
        .len()
        .saturating_add(total_chunks.saturating_mul(FRAME_HEADER_LEN + extra));
    let mut framed = Vec::with_capacity(estimated_len);

    // FP bend: sequential chunk framing loop into a pre-allocated output Vec.
    for (idx, slice) in plaintext.chunks(CHUNK_SIZE).enumerate() {
        let is_final = idx + 1 == total_chunks;
        let (next_session, frame_body) = session.seal_chunk(idx as u64, is_final, slice)?;
        session = next_session;

        framed.extend_from_slice(&(slice.len() as u32).to_le_bytes());
        framed.push(u8::from(is_final));
        framed.extend_from_slice(&frame_body);
    }

    Ok(framed)
}

/// Open and authenticate a `STREAM`-framed shielded payload, enforcing truncation
/// and trailing-byte checks and zeroizing partial plaintext on any error.
pub fn shield_open_payload(
    profile: ShieldStreamProfile,
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    recipe: &[u8],
    registry: &MapRegistry,
    framed: &[u8],
) -> Result<Vec<u8>, ShieldError> {
    if framed.is_empty() {
        return Err(ShieldError::TruncatedStream);
    }

    let extra = profile.extra_len();
    let mut session = ShieldAeadSession::new(profile, key, nonce, aad, recipe, registry)?;
    let mut plaintext = Vec::new();
    let mut cursor: usize = 0;
    let mut chunk_index: u64 = 0;

    // FP bend: sequential wire-frame parser loop accumulating verified chunks.
    loop {
        let rest = match framed.get(cursor..) {
            Some(slice) => slice,
            None => {
                plaintext.zeroize();
                return Err(ShieldError::TruncatedStream);
            }
        };

        let header = match rest.get(..FRAME_HEADER_LEN) {
            Some(h) => h,
            None => {
                plaintext.zeroize();
                return Err(ShieldError::TruncatedStream);
            }
        };

        let len_bytes: [u8; 4] = match header.get(..4).and_then(|s| s.try_into().ok()) {
            Some(arr) => arr,
            None => {
                plaintext.zeroize();
                return Err(ShieldError::TruncatedStream);
            }
        };
        let pt_len = u32::from_le_bytes(len_bytes) as usize;
        if pt_len > CHUNK_SIZE {
            plaintext.zeroize();
            return Err(ShieldError::InvalidChunkLength);
        }

        let is_final = match header.get(4).copied() {
            Some(0) => false,
            Some(1) => true,
            Some(_) => {
                plaintext.zeroize();
                return Err(ShieldError::InvalidHeader);
            }
            None => {
                plaintext.zeroize();
                return Err(ShieldError::TruncatedStream);
            }
        };

        let body_len = match pt_len.checked_add(extra) {
            Some(v) => v,
            None => {
                plaintext.zeroize();
                return Err(ShieldError::InvalidChunkLength);
            }
        };
        let frame_end = match FRAME_HEADER_LEN.checked_add(body_len) {
            Some(v) => v,
            None => {
                plaintext.zeroize();
                return Err(ShieldError::InvalidChunkLength);
            }
        };

        let frame_body = match rest.get(FRAME_HEADER_LEN..frame_end) {
            Some(s) => s,
            None => {
                plaintext.zeroize();
                return Err(ShieldError::TruncatedStream);
            }
        };

        let (next_session, mut chunk_pt) = match session.open_chunk(chunk_index, is_final, frame_body)
        {
            Ok(pair) => pair,
            Err(err) => {
                plaintext.zeroize();
                return Err(err);
            }
        };
        session = next_session;
        plaintext.extend_from_slice(&chunk_pt);
        chunk_pt.zeroize();

        cursor = match cursor.checked_add(frame_end) {
            Some(next) => next,
            None => {
                plaintext.zeroize();
                return Err(ShieldError::InvalidChunkLength);
            }
        };
        chunk_index = chunk_index.wrapping_add(1);

        if is_final {
            if cursor < framed.len() {
                plaintext.zeroize();
                return Err(ShieldError::TrailingBytes);
            }
            return Ok(plaintext);
        }

        if cursor >= framed.len() {
            plaintext.zeroize();
            return Err(ShieldError::TruncatedStream);
        }
    }
}
