use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::sponge::{BLOCK_ROUNDS, FINAL_ROUNDS};
use crate::{CnnSponge, CoreError, MapRegistry};

/// Maximum plaintext/ciphertext size per `STREAM` AEAD chunk (64 KiB).
pub const CHUNK_SIZE: usize = 65_536;

/// Authentication tag length in bytes (256-bit tag).
pub const TAG_LEN: usize = 32;

const RATE_BYTES: usize = 16;
const FRAME_HEADER_LEN: usize = 5;

/// One authenticated ciphertext chunk in the `STREAM` AEAD framing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptedChunk {
    pub is_final: bool,
    pub ciphertext: Vec<u8>,
    pub tag: [u8; 32],
}

/// Pure streaming AEAD session backed by `CnnSponge`.
///
/// All operations consume `self` and return the advanced session state.
/// Internal secret sponge state is zeroized on drop via `CnnSponge`.
#[derive(Clone)]
pub struct AeadSession {
    sponge: CnnSponge,
    recipe: Vec<u8>,
    registry: MapRegistry,
}

impl ZeroizeOnDrop for AeadSession {}

fn ratchet_sponge(
    sponge: CnnSponge,
    chunk_index: u64,
    recipe: &[u8],
    registry: &MapRegistry,
) -> Result<CnnSponge, CoreError> {
    let ratcheted = sponge.absorb_domain_frame(chunk_index, 0xFF);
    let (ratcheted, key_raw) = ratcheted.squeeze_32();
    let (_, nonce_raw) = ratcheted.squeeze_32();

    let next_key = Zeroizing::new(key_raw);
    let nonce_raw = Zeroizing::new(nonce_raw);
    let mut next_nonce = Zeroizing::new([0u8; 24]);
    next_nonce.copy_from_slice(&nonce_raw[..24]);

    CnnSponge::init(
        b"chaos-cnn-ratchet-v2",
        &next_key,
        &next_nonce,
        recipe,
        registry,
    )
}

impl AeadSession {
    /// Create a new AEAD session bound to `key`, `nonce`, `aad`, and `recipe`.
    pub fn new(
        key: &[u8; 32],
        nonce: &[u8; 24],
        aad: &[u8],
        recipe: &[u8],
        registry: &MapRegistry,
    ) -> Result<Self, CoreError> {
        let sponge = CnnSponge::init(b"chaos-cnn-aead-v1", key, nonce, recipe, registry)?
            .absorb(&(aad.len() as u64).to_le_bytes())
            .absorb(aad);
        Ok(Self {
            sponge,
            recipe: recipe.to_vec(),
            registry: registry.clone(),
        })
    }

    /// Encrypt and authenticate one chunk (`<= CHUNK_SIZE` bytes), returning the advanced session.
    pub fn seal_chunk(
        self,
        chunk_index: u64,
        is_final: bool,
        plaintext: &[u8],
    ) -> Result<(Self, EncryptedChunk), CoreError> {
        if plaintext.len() > CHUNK_SIZE {
            return Err(CoreError::InvalidChunkLength);
        }

        let mut sponge = self.sponge.absorb_chunk_frame(chunk_index, is_final);
        let mut ciphertext = Vec::with_capacity(plaintext.len());

        // FP bend: hot-loop duplex block fold accumulates ciphertext in a pre-sized Vec
        // to avoid per-block heap reallocations across 64 KiB chunks.
        let (chunks, rem) = plaintext.as_chunks::<RATE_BYTES>();
        for p_block in chunks {
            let rate = sponge.rate_bytes();
            let mut c_block = [0u8; RATE_BYTES];
            for ((dst, &p), &r) in c_block.iter_mut().zip(p_block.iter()).zip(rate.iter()) {
                *dst = p ^ r;
            }
            ciphertext.extend_from_slice(&c_block);
            sponge = sponge.set_rate(c_block).cnn_permute(BLOCK_ROUNDS);
        }

        let rate = sponge.rate_bytes();
        let mut padded_rate = [0u8; RATE_BYTES];
        for ((dst, &p), &r) in padded_rate.iter_mut().zip(rem.iter()).zip(rate.iter()) {
            let c = p ^ r;
            *dst = c;
            ciphertext.push(c);
        }
        if let Some(pad_slot) = padded_rate.get_mut(rem.len()) {
            *pad_slot = 0x80;
        }
        sponge = sponge.set_rate(padded_rate).cnn_permute(BLOCK_ROUNDS);

        let (next_sponge, tag) = sponge.cnn_permute(FINAL_ROUNDS).squeeze_32();
        let next_sponge = if is_final {
            next_sponge
        } else {
            ratchet_sponge(next_sponge, chunk_index, &self.recipe, &self.registry)?
        };
        Ok((
            Self {
                sponge: next_sponge,
                recipe: self.recipe,
                registry: self.registry,
            },
            EncryptedChunk {
                is_final,
                ciphertext,
                tag,
            },
        ))
    }

    /// Decrypt and verify one chunk in constant time, rejecting before returning plaintext on mismatch.
    pub fn open_chunk(
        self,
        chunk_index: u64,
        chunk: &EncryptedChunk,
    ) -> Result<(Self, Vec<u8>), CoreError> {
        if chunk.ciphertext.len() > CHUNK_SIZE {
            return Err(CoreError::InvalidChunkLength);
        }

        let mut sponge = self.sponge.absorb_chunk_frame(chunk_index, chunk.is_final);
        let mut plaintext = Vec::with_capacity(chunk.ciphertext.len());

        // FP bend: hot-loop duplex block fold accumulates plaintext in a pre-sized Vec;
        // buffer is zeroized and discarded if constant-time tag verification fails.
        let (chunks, rem) = chunk.ciphertext.as_chunks::<RATE_BYTES>();
        for &c_block in chunks {
            let rate = sponge.rate_bytes();
            for (&c, &r) in c_block.iter().zip(rate.iter()) {
                plaintext.push(c ^ r);
            }
            sponge = sponge.set_rate(c_block).cnn_permute(BLOCK_ROUNDS);
        }

        let rate = sponge.rate_bytes();
        let mut padded_rate = [0u8; RATE_BYTES];
        for ((dst_c, &c), &r) in padded_rate.iter_mut().zip(rem.iter()).zip(rate.iter()) {
            *dst_c = c;
            plaintext.push(c ^ r);
        }
        if let Some(pad_slot) = padded_rate.get_mut(rem.len()) {
            *pad_slot = 0x80;
        }
        sponge = sponge.set_rate(padded_rate).cnn_permute(BLOCK_ROUNDS);

        let (next_sponge, expected_tag) = sponge.cnn_permute(FINAL_ROUNDS).squeeze_32();
        if !bool::from(expected_tag.ct_eq(&chunk.tag)) {
            plaintext.zeroize();
            return Err(CoreError::AuthFailed);
        }

        let next_sponge = if chunk.is_final {
            next_sponge
        } else {
            ratchet_sponge(next_sponge, chunk_index, &self.recipe, &self.registry)?
        };

        Ok((
            Self {
                sponge: next_sponge,
                recipe: self.recipe,
                registry: self.registry,
            },
            plaintext,
        ))
    }
}

/// Seal an arbitrary-length payload into `STREAM`-framed 64 KiB chunks.
///
/// Each chunk is framed as `[chunk_len: u32 LE, is_final: u8, ciphertext, tag: [u8; 32]]`.
pub fn seal_payload(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    recipe: &[u8],
    registry: &MapRegistry,
    plaintext: &[u8],
) -> Result<Vec<u8>, CoreError> {
    let mut session = AeadSession::new(key, nonce, aad, recipe, registry)?;

    if plaintext.is_empty() {
        let (_, chunk) = session.seal_chunk(0, true, &[])?;
        let mut framed = Vec::with_capacity(FRAME_HEADER_LEN + TAG_LEN);
        framed.extend_from_slice(&0u32.to_le_bytes());
        framed.push(1u8);
        framed.extend_from_slice(&chunk.tag);
        return Ok(framed);
    }

    let total_chunks = plaintext.len().div_ceil(CHUNK_SIZE);
    let estimated_len = plaintext
        .len()
        .saturating_add(total_chunks.saturating_mul(FRAME_HEADER_LEN + TAG_LEN));
    let mut framed = Vec::with_capacity(estimated_len);

    // FP bend: sequential chunk framing loop into pre-allocated output Vec.
    for (idx, slice) in plaintext.chunks(CHUNK_SIZE).enumerate() {
        let is_final = idx + 1 == total_chunks;
        let (next_session, chunk) = session.seal_chunk(idx as u64, is_final, slice)?;
        session = next_session;

        framed.extend_from_slice(&(chunk.ciphertext.len() as u32).to_le_bytes());
        framed.push(u8::from(chunk.is_final));
        framed.extend_from_slice(&chunk.ciphertext);
        framed.extend_from_slice(&chunk.tag);
    }

    Ok(framed)
}

/// Open and authenticate a `STREAM`-framed payload, enforcing truncation and trailing-byte checks.
pub fn open_payload(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    recipe: &[u8],
    registry: &MapRegistry,
    framed: &[u8],
) -> Result<Vec<u8>, CoreError> {
    if framed.is_empty() {
        return Err(CoreError::TruncatedStream);
    }

    let mut session = AeadSession::new(key, nonce, aad, recipe, registry)?;
    let mut plaintext = Vec::new();
    let mut cursor: usize = 0;
    let mut chunk_index: u64 = 0;

    // FP bend: sequential wire-frame parser loop accumulating verified chunks.
    loop {
        let rest = match framed.get(cursor..) {
            Some(slice) => slice,
            None => {
                plaintext.zeroize();
                return Err(CoreError::TruncatedStream);
            }
        };

        let header = match rest.get(..FRAME_HEADER_LEN) {
            Some(h) => h,
            None => {
                plaintext.zeroize();
                return Err(CoreError::TruncatedStream);
            }
        };

        let len_bytes: [u8; 4] = match header.get(..4).and_then(|s| s.try_into().ok()) {
            Some(arr) => arr,
            None => {
                plaintext.zeroize();
                return Err(CoreError::TruncatedStream);
            }
        };
        let chunk_len = u32::from_le_bytes(len_bytes) as usize;
        if chunk_len > CHUNK_SIZE {
            plaintext.zeroize();
            return Err(CoreError::InvalidChunkLength);
        }

        let is_final = match header.get(4).copied() {
            Some(0) => false,
            Some(1) => true,
            Some(_) => {
                plaintext.zeroize();
                return Err(CoreError::InvalidHeader);
            }
            None => {
                plaintext.zeroize();
                return Err(CoreError::TruncatedStream);
            }
        };

        let ct_end = match FRAME_HEADER_LEN.checked_add(chunk_len) {
            Some(v) => v,
            None => {
                plaintext.zeroize();
                return Err(CoreError::InvalidChunkLength);
            }
        };
        let frame_end = match ct_end.checked_add(TAG_LEN) {
            Some(v) => v,
            None => {
                plaintext.zeroize();
                return Err(CoreError::InvalidChunkLength);
            }
        };

        let ct_slice = match rest.get(FRAME_HEADER_LEN..ct_end) {
            Some(s) => s,
            None => {
                plaintext.zeroize();
                return Err(CoreError::TruncatedStream);
            }
        };
        let tag_bytes: [u8; TAG_LEN] = match rest.get(ct_end..frame_end).and_then(|s| s.try_into().ok())
        {
            Some(arr) => arr,
            None => {
                plaintext.zeroize();
                return Err(CoreError::TruncatedStream);
            }
        };

        let chunk = EncryptedChunk {
            is_final,
            ciphertext: ct_slice.to_vec(),
            tag: tag_bytes,
        };

        let (next_session, mut chunk_pt) = match session.open_chunk(chunk_index, &chunk) {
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
                return Err(CoreError::InvalidChunkLength);
            }
        };
        chunk_index = chunk_index.wrapping_add(1);

        if is_final {
            if cursor < framed.len() {
                plaintext.zeroize();
                return Err(CoreError::TrailingBytes);
            }
            return Ok(plaintext);
        }

        if cursor >= framed.len() {
            plaintext.zeroize();
            return Err(CoreError::TruncatedStream);
        }
    }
}
