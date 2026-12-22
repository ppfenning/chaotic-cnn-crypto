use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{CoreError, DEFAULT_RECIPE, MapRegistry, MapState};

pub(crate) const PRIMER_ROUNDS: usize = 64;
pub(crate) const BLOCK_ROUNDS: usize = 6;
pub(crate) const FINAL_ROUNDS: usize = 32;
pub(crate) const FRAME_ROUNDS: usize = 8;

const RATE_BYTES: usize = 16;
const GOLDEN_RATIO: u64 = 0x9E37_79B9_7F4A_7C15;
const INIT_IV: u64 = 0x6A09_E667_F3BC_C908;

#[inline]
fn read_le_u64(bytes: &[u8]) -> u64 {
    bytes
        .iter()
        .take(8)
        .enumerate()
        .fold(0u64, |acc, (i, &b)| acc | (u64::from(b) << (i * 8)))
}

#[inline]
fn split_block_16(block: &[u8; RATE_BYTES]) -> (u64, u64) {
    let lo = read_le_u64(&block[..8]);
    let hi = read_le_u64(&block[8..]);
    (lo, hi)
}

#[inline]
fn pad_partial_block(rem: &[u8]) -> [u8; RATE_BYTES] {
    let mut buf = [0u8; RATE_BYTES];
    // FP bend: localized stack buffer initialization for 16-byte padding block.
    for (dst, &src) in buf.iter_mut().zip(rem.iter()) {
        *dst = src;
    }
    if let Some(pad_slot) = buf.get_mut(rem.len()) {
        *pad_slot = 0x80;
    }
    buf
}

#[inline]
const fn quarter_mix(a: u64, b: u64, c: u64, d: u64) -> (u64, u64, u64, u64) {
    let a = a.wrapping_add(b).wrapping_add(d.wrapping_mul(d ^ 1));
    let d = (d ^ a).rotate_left(32);
    let c = c.wrapping_add(d).wrapping_add(b.wrapping_mul(b ^ 1));
    let b = (b ^ c).rotate_left(24);
    let a = a.wrapping_add(b).wrapping_add(c.wrapping_mul(c ^ 1));
    let d = (d ^ a).rotate_left(16);
    let c = c.wrapping_add(d).wrapping_add(a.wrapping_mul(a ^ 1));
    let b = (b ^ c).rotate_left(63);
    (a, b, c, d)
}

#[inline]
pub(crate) const fn diffuse_state(s: [u64; 8], round_const: u64) -> [u64; 8] {
    let s0 = s[0] ^ round_const;
    let s4 = s[4].wrapping_add(round_const.rotate_left(19));
    let (a0, b0, c0, d0) = quarter_mix(s0, s[1], s[2], s[3]);
    let (a1, b1, c1, d1) = quarter_mix(s4, s[5], s[6], s[7]);
    let (x0, x1, x2, x3) = quarter_mix(a0, b1, c0, d1);
    let (x4, x5, x6, x7) = quarter_mix(a1, b0, c1, d0);
    [x0, x1, x2, x3, x4, x5, x6, x7]
}

fn mix_seed_bytes(initial: [u64; 8], tag: u64, data: &[u8]) -> [u64; 8] {
    let seeded = diffuse_state(
        [
            initial[0] ^ (data.len() as u64),
            initial[1] ^ tag,
            initial[2],
            initial[3],
            initial[4],
            initial[5],
            initial[6],
            initial[7],
        ],
        tag,
    );

    let (chunks, remainder) = data.as_chunks::<RATE_BYTES>();
    let after_full = chunks.iter().enumerate().fold(seeded, |acc, (idx, blk)| {
        let (lo, hi) = split_block_16(blk);
        let rc = tag.wrapping_add((idx as u64).wrapping_mul(GOLDEN_RATIO));
        diffuse_state(
            [
                acc[0] ^ lo,
                acc[1] ^ hi,
                acc[2],
                acc[3],
                acc[4],
                acc[5],
                acc[6],
                acc[7],
            ],
            rc,
        )
    });

    let padded = pad_partial_block(remainder);
    let (lo, hi) = split_block_16(&padded);
    diffuse_state(
        [
            after_full[0] ^ lo,
            after_full[1] ^ hi,
            after_full[2] ^ 1,
            after_full[3],
            after_full[4],
            after_full[5],
            after_full[6],
            after_full[7],
        ],
        tag ^ GOLDEN_RATIO,
    )
}

fn derive_weights(seed_words: &[u64; 8], count: usize) -> Vec<[u64; 8]> {
    (0..count)
        .map(|idx| {
            let rc = (idx as u64)
                .wrapping_add(1)
                .wrapping_mul(GOLDEN_RATIO)
                ^ 0x243F_6A88_85A3_08D3;
            let mixed = diffuse_state(diffuse_state(*seed_words, rc), rc.rotate_left(29));
            [
                mixed[0] | 1,
                mixed[1] | 1,
                mixed[2] | 1,
                mixed[3] | 1,
                mixed[4] | 1,
                mixed[5] | 1,
                mixed[6] | 1,
                mixed[7] | 1,
            ]
        })
        .collect()
}

/// Sponge mixing mode for cryptanalytic ablation studies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpongeMixMode {
    /// Full production coupling: chaotic map neurons + synaptic weights + ARX `diffuse_state`.
    CoupledChaosAndArx,
    /// Chaotic neurons + synaptic weights + leaky refractory only (ARX `diffuse_state` bypassed).
    ChaosNeuronsOnly,
    /// ARX `diffuse_state` only (chaotic neuron injection skipped).
    ArxOnly,
}

/// Pure chaotic neural network cryptographic sponge with 16-byte rate and 48-byte capacity.
#[derive(Clone)]
pub struct CnnSponge {
    state: [u64; 8],
    neurons: Vec<MapState>,
    refractory: Vec<u64>,
    weights: Vec<[u64; 8]>,
}

impl Drop for CnnSponge {
    fn drop(&mut self) {
        self.state.zeroize();
        self.refractory.zeroize();
        for w in &mut self.weights {
            w.zeroize();
        }
        self.weights.clear();
        self.neurons.clear();
    }
}

impl ZeroizeOnDrop for CnnSponge {}

impl CnnSponge {
    /// Initialize a chaotic neural network sponge from domain, 32-byte key, 24-byte nonce, and recipe.
    pub fn init(
        domain: &[u8],
        key: &[u8; 32],
        nonce: &[u8; 24],
        recipe: &[u8],
        registry: &MapRegistry,
    ) -> Result<Self, CoreError> {
        let base_state = [
            read_le_u64(&key[0..8]),
            read_le_u64(&key[8..16]),
            read_le_u64(&key[16..24]),
            read_le_u64(&key[24..32]),
            read_le_u64(&nonce[0..8]),
            read_le_u64(&nonce[8..16]),
            read_le_u64(&nonce[16..24]),
            INIT_IV ^ ((domain.len() as u64) << 32) ^ (recipe.len() as u64),
        ];

        let after_domain = mix_seed_bytes(base_state, 0xD0A1_4E53_504F_4E47, domain);
        let seed_words = mix_seed_bytes(after_domain, 0x5245_4349_5045_5631, recipe);

        let neurons = registry.instantiate_recipe(recipe, &seed_words)?;
        let refractory = vec![0u64; neurons.len()];
        let weights = derive_weights(&seed_words, neurons.len());

        let sponge = Self {
            state: seed_words,
            neurons,
            refractory,
            weights,
        };

        Ok(sponge.cnn_permute(PRIMER_ROUNDS))
    }

    /// Permute the sponge state for `rounds` chaotic neural network iterations.
    pub(crate) fn cnn_permute(self, rounds: usize) -> Self {
        self.cnn_permute_mode(rounds, SpongeMixMode::CoupledChaosAndArx)
    }

    /// Permute the sponge state for `rounds` iterations under a selectable ablation mixing mode.
    pub(crate) fn cnn_permute_mode(mut self, rounds: usize, mode: SpongeMixMode) -> Self {
        // FP bend: hot-loop round fold mutates owned state/neurons/refractory in place
        // to avoid per-round heap allocations across 64 KiB streams, returning immutable Self.
        for round in 0..rounds {
            if !matches!(mode, SpongeMixMode::ArxOnly) {
                let perturbation = self.state[6] ^ self.state[7];
                for ((neuron, refr), w) in self
                    .neurons
                    .iter_mut()
                    .zip(self.refractory.iter_mut())
                    .zip(self.weights.iter())
                {
                    let (next_neuron, sample) = neuron.step(perturbation);
                    *neuron = next_neuron;

                    let excitation = sample
                        .as_slice()
                        .iter()
                        .enumerate()
                        .fold(0u64, |acc, (idx, &word)| {
                            acc ^ word.rotate_left(((idx * 21) & 63) as u32)
                        });
                    let u = excitation.wrapping_sub(*refr);

                    for (lane, &weight) in self.state.iter_mut().zip(w.iter()) {
                        let prod = (u as u128).wrapping_mul(weight as u128);
                        let folded = (prod as u64) ^ ((prod >> 64) as u64);
                        *lane = lane.wrapping_add(folded);
                    }

                    *refr = (*refr >> 1)
                        .wrapping_add(*refr >> 2)
                        .wrapping_add(u >> 2);
                }
            }

            let rc = (round as u64)
                .wrapping_add(1)
                .wrapping_mul(GOLDEN_RATIO);
            match mode {
                SpongeMixMode::CoupledChaosAndArx | SpongeMixMode::ArxOnly => {
                    self.state = diffuse_state(self.state, rc);
                }
                SpongeMixMode::ChaosNeuronsOnly => {
                    self.state[0] ^= rc;
                }
            }
        }

        self
    }

    /// Diagnostic helper: evaluate reduced-round rate output directly through `CnnSponge`
    /// under `mode`, pre-instantiating neurons from `base_state` before absorbing `(in_lo, in_hi)`.
    pub fn eval_reduced_round_rate(
        base_state: &[u64; 8],
        recipe: &[u8],
        registry: &MapRegistry,
        in_lo: u64,
        in_hi: u64,
        rounds: usize,
        mode: SpongeMixMode,
    ) -> Result<(u64, u64), CoreError> {
        let neurons = registry.instantiate_recipe(recipe, base_state)?;
        let weights = derive_weights(base_state, neurons.len());
        let mut state = *base_state;
        state[0] ^= in_lo;
        state[1] ^= in_hi;
        if rounds == 0 {
            return Ok((state[0], state[1]));
        }
        let sponge = Self {
            state,
            neurons,
            refractory: vec![0u64; recipe.len()],
            weights,
        }
        .cnn_permute_mode(rounds, mode);
        Ok((sponge.state[0], sponge.state[1]))
    }

    /// Diagnostic helper: squeeze a deterministic `byte_len`-byte keystream directly from
    /// `CnnSponge` under `mode` for statistical / NIST SP 800-22 ablation studies.
    pub fn squeeze_ablation_stream(
        key: &[u8; 32],
        nonce: &[u8; 24],
        recipe: &[u8],
        registry: &MapRegistry,
        mode: SpongeMixMode,
        byte_len: usize,
    ) -> Result<Vec<u8>, CoreError> {
        let base_state = [
            read_le_u64(&key[0..8]),
            read_le_u64(&key[8..16]),
            read_le_u64(&key[16..24]),
            read_le_u64(&key[24..32]),
            read_le_u64(&nonce[0..8]),
            read_le_u64(&nonce[8..16]),
            read_le_u64(&nonce[16..24]),
            INIT_IV ^ ((15u64) << 32) ^ (recipe.len() as u64),
        ];
        let after_domain = mix_seed_bytes(base_state, 0xD0A1_4E53_504F_4E47, b"ablation-stream");
        let seed_words = mix_seed_bytes(after_domain, 0x5245_4349_5045_5631, recipe);
        let neurons = registry.instantiate_recipe(recipe, &seed_words)?;
        let weights = derive_weights(&seed_words, neurons.len());
        let mut sponge = Self {
            state: seed_words,
            neurons,
            refractory: vec![0u64; recipe.len()],
            weights,
        }
        .cnn_permute_mode(PRIMER_ROUNDS, mode);

        let mut out = Vec::with_capacity(byte_len);
        while out.len() < byte_len {
            let block = sponge.rate_bytes();
            let take = (byte_len - out.len()).min(RATE_BYTES);
            out.extend_from_slice(&block[..take]);
            sponge = sponge.cnn_permute_mode(BLOCK_ROUNDS, mode);
        }
        Ok(out)
    }

    /// Advance the chaotic attractors for `(chunk_index, is_final)` and squeeze a 32-byte chunk subkey.
    pub fn ratchet_chunk_key_32(self, chunk_index: u64, is_final: bool) -> (Self, [u8; 32]) {
        let idx = chunk_index.to_le_bytes();
        let frame = [
            idx[0],
            idx[1],
            idx[2],
            idx[3],
            idx[4],
            idx[5],
            idx[6],
            idx[7],
            0xFE,
            u8::from(is_final),
            0x80,
            0,
            0,
            0,
            0,
            0,
        ];
        let s1 = self.xor_rate(frame).cnn_permute(BLOCK_ROUNDS);
        let first = s1.rate_bytes();
        let s2 = s1.cnn_permute(BLOCK_ROUNDS);
        let second = s2.rate_bytes();

        let mut out = [0u8; 32];
        out[..16].copy_from_slice(&first);
        out[16..].copy_from_slice(&second);
        (s2, out)
    }

    /// Return the current 16-byte rate (`state[0..2]`).
    #[inline]
    pub(crate) fn rate_bytes(&self) -> [u8; RATE_BYTES] {
        let lo = self.state[0].to_le_bytes();
        let hi = self.state[1].to_le_bytes();
        [
            lo[0], lo[1], lo[2], lo[3], lo[4], lo[5], lo[6], lo[7], hi[0], hi[1], hi[2], hi[3],
            hi[4], hi[5], hi[6], hi[7],
        ]
    }

    /// XOR a 16-byte block into the sponge rate (`state[0..2]`).
    #[inline]
    pub(crate) fn xor_rate(mut self, block: [u8; RATE_BYTES]) -> Self {
        let (lo, hi) = split_block_16(&block);
        self.state[0] ^= lo;
        self.state[1] ^= hi;
        self
    }

    /// Overwrite the sponge rate (`state[0..2]`) with a 16-byte block.
    #[inline]
    pub(crate) fn set_rate(mut self, block: [u8; RATE_BYTES]) -> Self {
        let (lo, hi) = split_block_16(&block);
        self.state[0] = lo;
        self.state[1] = hi;
        self
    }

    /// Absorb the chunk frame `(chunk_index.to_le_bytes(), if is_final { 2 } else { 1 })` + `FRAME_ROUNDS` rounds.
    pub(crate) fn absorb_chunk_frame(self, chunk_index: u64, is_final: bool) -> Self {
        let flag = if is_final { 2u8 } else { 1u8 };
        self.absorb_domain_frame(chunk_index, flag)
    }

    /// Absorb a domain-separated chunk frame `(chunk_index.to_le_bytes(), domain)` + `FRAME_ROUNDS` rounds.
    pub(crate) fn absorb_domain_frame(self, chunk_index: u64, domain: u8) -> Self {
        let idx_bytes = chunk_index.to_le_bytes();
        let frame = [
            idx_bytes[0],
            idx_bytes[1],
            idx_bytes[2],
            idx_bytes[3],
            idx_bytes[4],
            idx_bytes[5],
            idx_bytes[6],
            idx_bytes[7],
            domain,
            0x80,
            0,
            0,
            0,
            0,
            0,
            0,
        ];
        self.xor_rate(frame).cnn_permute(FRAME_ROUNDS)
    }

    /// Absorb an arbitrary byte slice with `0x80` padding into the 16-byte rate.
    pub fn absorb(self, data: &[u8]) -> Self {
        let (chunks, remainder) = data.as_chunks::<RATE_BYTES>();
        let after_full = chunks.iter().fold(self, |sponge, &blk| {
            sponge.xor_rate(blk).cnn_permute(BLOCK_ROUNDS)
        });

        let padded = pad_partial_block(remainder);
        after_full.xor_rate(padded).cnn_permute(BLOCK_ROUNDS)
    }

    /// Squeeze 32 deterministic bytes from the sponge, returning the advanced sponge and output.
    pub fn squeeze_32(self) -> (Self, [u8; 32]) {
        let first = self.rate_bytes();
        let mid = self.cnn_permute(BLOCK_ROUNDS);
        let second = mid.rate_bytes();
        let next = mid.cnn_permute(BLOCK_ROUNDS);

        let mut out = [0u8; 32];
        // FP bend: assemble fixed 32-byte squeeze output from two 16-byte rate halves.
        for (dst, &src) in out.iter_mut().zip(first.iter().chain(second.iter())) {
            *dst = src;
        }
        (next, out)
    }
}

/// Pure deterministic chaotic KDF with explicit context and length-framed input parts.
pub fn cnn_kdf(context: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let key = [0x5Au8; 32];
    let nonce = [0xA5u8; 24];
    let registry = MapRegistry::default();

    let sponge = CnnSponge::init(b"chaos-cnn-kdf-v1", &key, &nonce, &DEFAULT_RECIPE, &registry)
        .expect("built-in DEFAULT_RECIPE must initialize in default MapRegistry");

    let sponge = sponge
        .absorb(&(context.len() as u64).to_le_bytes())
        .absorb(context)
        .absorb(&(parts.len() as u64).to_le_bytes());

    let sponge = parts.iter().fold(sponge, |acc, part| {
        acc.absorb(&(part.len() as u64).to_le_bytes()).absorb(part)
    });

    let (_, out) = sponge.cnn_permute(FINAL_ROUNDS).squeeze_32();
    out
}
