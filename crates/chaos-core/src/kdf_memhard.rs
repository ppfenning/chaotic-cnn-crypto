use zeroize::{Zeroize, Zeroizing};

use crate::sponge::{FINAL_ROUNDS, diffuse_state};
use crate::{CnnSponge, CoreError, DEFAULT_RECIPE, MapRegistry};

const MIN_M_COST_KIB: u32 = 64;
const MAX_M_COST_KIB: u32 = 1_048_576;
const MIN_T_COST: u32 = 1;
const MAX_T_COST: u32 = 16;
const BLOCKS_PER_KIB: usize = 16;
const SPONGE_REINJECT_MASK: usize = 0x3FFF;
const GOLDEN_RATIO: u64 = 0x9E37_79B9_7F4A_7C15;

/// Cost parameters for the memory-hard pure-chaos passphrase KDF (`cnn_kdf_memhard`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemHardParams {
    /// Arena memory size in KiB (power of two in `64..=1_048_576`).
    pub m_cost_kib: u32,
    /// Number of data-independent chaotic mixing passes (`1..=16`).
    pub t_cost: u32,
}

impl MemHardParams {
    /// Interactive default: 64 MiB arena (`65_536` KiB) with 2 mixing passes.
    pub const DEFAULT_INTERACTIVE: Self = Self {
        m_cost_kib: 65_536,
        t_cost: 2,
    };

    /// Minimum fast test configuration: 64 KiB arena with 1 mixing pass.
    pub const MIN_TEST: Self = Self {
        m_cost_kib: 64,
        t_cost: 1,
    };

    /// Validate cost bounds and power-of-two memory alignment.
    #[inline]
    pub const fn validate(self) -> Result<(), CoreError> {
        if self.m_cost_kib < MIN_M_COST_KIB
            || self.m_cost_kib > MAX_M_COST_KIB
            || !self.m_cost_kib.is_power_of_two()
            || self.t_cost < MIN_T_COST
            || self.t_cost > MAX_T_COST
        {
            return Err(CoreError::InvalidKdfParams);
        }
        Ok(())
    }
}

#[inline]
fn bytes_64_to_block(lo: &[u8; 32], hi: &[u8; 32]) -> [u64; 8] {
    [
        u64::from_le_bytes([lo[0], lo[1], lo[2], lo[3], lo[4], lo[5], lo[6], lo[7]]),
        u64::from_le_bytes([lo[8], lo[9], lo[10], lo[11], lo[12], lo[13], lo[14], lo[15]]),
        u64::from_le_bytes([
            lo[16], lo[17], lo[18], lo[19], lo[20], lo[21], lo[22], lo[23],
        ]),
        u64::from_le_bytes([
            lo[24], lo[25], lo[26], lo[27], lo[28], lo[29], lo[30], lo[31],
        ]),
        u64::from_le_bytes([hi[0], hi[1], hi[2], hi[3], hi[4], hi[5], hi[6], hi[7]]),
        u64::from_le_bytes([hi[8], hi[9], hi[10], hi[11], hi[12], hi[13], hi[14], hi[15]]),
        u64::from_le_bytes([
            hi[16], hi[17], hi[18], hi[19], hi[20], hi[21], hi[22], hi[23],
        ]),
        u64::from_le_bytes([
            hi[24], hi[25], hi[26], hi[27], hi[28], hi[29], hi[30], hi[31],
        ]),
    ]
}

#[inline]
fn block_to_bytes_64(block: &[u64; 8]) -> Zeroizing<[u8; 64]> {
    let mut out = Zeroizing::new([0u8; 64]);
    // FP bend: localized stack serialization of final 64-byte arena block.
    for (idx, &word) in block.iter().enumerate() {
        let bytes = word.to_le_bytes();
        let start = idx * 8;
        if let Some(slot) = out.get_mut(start..start + 8) {
            slot.copy_from_slice(&bytes);
        }
    }
    out
}

#[inline]
fn squeeze_block_64(sponge: CnnSponge) -> (CnnSponge, Zeroizing<[u64; 8]>) {
    let (sponge, lo_raw) = sponge.squeeze_32();
    let (sponge, hi_raw) = sponge.squeeze_32();
    let lo = Zeroizing::new(lo_raw);
    let hi = Zeroizing::new(hi_raw);
    let block = Zeroizing::new(bytes_64_to_block(&lo, &hi));
    (sponge, block)
}

/// Pure data-independent (Argon2i-style) index generator depending strictly on
/// public loop counters and KDF cost parameters, never on passphrase or arena contents.
#[inline]
const fn data_independent_index(
    pass: u32,
    idx: usize,
    m_cost_kib: u32,
    t_cost: u32,
    mask: usize,
) -> usize {
    let mut z = (idx as u64)
        .wrapping_add(((pass as u64) << 32) ^ ((m_cost_kib as u64) << 16) ^ (t_cost as u64))
        .wrapping_add(GOLDEN_RATIO);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    (z as usize) & mask
}

#[inline]
const fn compress_block(
    prev: [u64; 8],
    ref_blk: [u64; 8],
    cur: [u64; 8],
    pass: u32,
    idx: usize,
) -> [u64; 8] {
    let combined = [
        prev[0] ^ ref_blk[0],
        prev[1] ^ ref_blk[1],
        prev[2] ^ ref_blk[2],
        prev[3] ^ ref_blk[3],
        prev[4] ^ ref_blk[4],
        prev[5] ^ ref_blk[5],
        prev[6] ^ ref_blk[6],
        prev[7] ^ ref_blk[7],
    ];
    let rc0 = ((pass as u64).wrapping_add(1))
        .wrapping_mul(GOLDEN_RATIO)
        .wrapping_add((idx as u64).wrapping_mul(0x243F_6A88_85A3_08D3));
    let mixed = diffuse_state(diffuse_state(combined, rc0), rc0.rotate_left(23));
    [
        mixed[0] ^ combined[0] ^ cur[0],
        mixed[1] ^ combined[1] ^ cur[1],
        mixed[2] ^ combined[2] ^ cur[2],
        mixed[3] ^ combined[3] ^ cur[3],
        mixed[4] ^ combined[4] ^ cur[4],
        mixed[5] ^ combined[5] ^ cur[5],
        mixed[6] ^ combined[6] ^ cur[6],
        mixed[7] ^ combined[7] ^ cur[7],
    ]
}

/// Memory-hard pure-chaos passphrase key derivation function.
///
/// Allocates `N = m_cost_kib * 16` 64-byte blocks, seeds and fills the arena from a
/// `CnnSponge` bound to `(passphrase, salt, m_cost_kib, t_cost)`, executes `t_cost`
/// data-independent (Argon2i-style) chaotic mixing passes across the arena, absorbs the
/// final arena block back into `CnnSponge`, explicitly zeroizes the entire arena, and
/// squeezes a 32-byte derived key.
pub fn cnn_kdf_memhard(
    passphrase: &[u8],
    salt: &[u8; 32],
    params: MemHardParams,
) -> Result<[u8; 32], CoreError> {
    params.validate()?;

    let mut nonce = [0u8; 24];
    nonce[0..4].copy_from_slice(&params.m_cost_kib.to_le_bytes());
    nonce[4..8].copy_from_slice(&params.t_cost.to_le_bytes());
    nonce[8..16].copy_from_slice(&(passphrase.len() as u64).to_le_bytes());
    nonce[16..24].copy_from_slice(&salt[0..8]);

    let registry = MapRegistry::default();
    let sponge = CnnSponge::init(
        b"chaos-cnn-memhard-kdf-v1",
        salt,
        &nonce,
        &DEFAULT_RECIPE,
        &registry,
    )?
    .absorb(&(passphrase.len() as u64).to_le_bytes())
    .absorb(passphrase)
    .absorb(salt)
    .absorb(&params.m_cost_kib.to_le_bytes())
    .absorb(&params.t_cost.to_le_bytes())
    .cnn_permute(FINAL_ROUNDS);

    let block_count = (params.m_cost_kib as usize) * BLOCKS_PER_KIB;
    let index_mask = block_count - 1;
    let mut arena: Vec<[u64; 8]> = vec![[0u64; 8]; block_count];

    let (mut sponge, seed_block) = squeeze_block_64(sponge);
    arena[0] = *seed_block;

    // FP bend: in-place memory-hard arena fill to avoid cloning multi-MiB buffers.
    for idx in 1..block_count {
        let prev = arena[idx - 1];
        let mut next = diffuse_state(
            prev,
            (idx as u64)
                .wrapping_mul(GOLDEN_RATIO)
                .wrapping_add(u64::from(params.m_cost_kib)),
        );
        if (idx & SPONGE_REINJECT_MASK) == 0 {
            let (advanced, checkpoint) = squeeze_block_64(sponge);
            sponge = advanced;
            for (dst, &src) in next.iter_mut().zip(checkpoint.iter()) {
                *dst ^= src;
            }
        }
        arena[idx] = next;
    }

    // FP bend: t_cost in-place data-independent (passphrase-independent) mixing passes.
    for pass in 0..params.t_cost {
        for idx in 0..block_count {
            let prev_idx = idx.wrapping_sub(1) & index_mask;
            let ref_idx =
                data_independent_index(pass, idx, params.m_cost_kib, params.t_cost, index_mask);
            let prev = arena[prev_idx];
            let ref_blk = arena[ref_idx];
            let cur = arena[idx];
            arena[idx] = compress_block(prev, ref_blk, cur, pass, idx);
        }
    }

    let final_block_bytes = block_to_bytes_64(&arena[block_count - 1]);

    // FP bend: explicit in-place zeroization of the entire memory-hard arena before returning.
    for block in &mut arena {
        block.zeroize();
    }

    let (_, out) = sponge
        .absorb(&*final_block_bytes)
        .cnn_permute(FINAL_ROUNDS)
        .squeeze_32();
    Ok(out)
}
