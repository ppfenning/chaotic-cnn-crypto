# Pure-Chaos CNN Cryptosystem Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build `chaotic-cnn-crypto`, a practical Rust 4-crate pure-chaos public/private and symmetric file-encryption system (commuting Chebyshev + Lattès KEMs over an arbitrarily composable fixed-point Chaotic Neural Network duplex sponge) and benchmark its validity, throughput, and active cryptanalytic crackability against RSA, ECC, continuous-float Chebyshev, and the 2023 Python prototype.

**Architecture:** Strict `fp` pure-core / thin-edge separation across four Cargo crates: `chaos-core` (pure Q16.48 fixed-point algebra, composable chaotic maps, CNN duplex sponge/KDF/64 KiB `STREAM` AEAD), `chaos-kem` (pure 3072-bit safe-prime Chebyshev polynomial KEM, 256-bit twist-secure projective Lattès rational KEM, dual-rail `HybridChaos` combiner, and PEM armor codecs), `chaos-cli` (pure `CCNN\x01` wire codec + thin imperative `ccnn` CLI edge holding OS entropy and streaming I/O), and `chaos-bench` (self-contained 2023 v1 Rust port, RSA/ECC/AES/ChaCha baselines, NIST SP 800-22 battery, and 5 executable active crackability harnesses).

**Tech Stack:** Rust (Edition 2024, `rustc >= 1.85`), `crypto-bigint`, `zeroize`, `subtle`, `base64`, `clap`, `getrandom` (edge crates only), and `chaos-bench`-only competitor crates (`rsa`, `p256`, `x25519-dalek`, `aes-gcm`, `chacha20poly1305`, `rand_chacha`, `criterion`).

**Spec:** `/home/pfenningpat/repos/chaotic-cnn-crypto/docs/superpowers/specs/2026-12-18-pure-chaos-cnn-crypto-design.md`

---

## Global Constraints

- **Toolchain & Workspace:** Rust Edition 2024 (`rustc >= 1.85`) at `/home/pfenningpat/repos/chaotic-cnn-crypto` with 4 workspace crates: `chaos-core`, `chaos-kem`, `chaos-cli` (binary `ccnn`), `chaos-bench`.
- **100% Pure-Chaos Production Path:** Zero `f32`/`f64`, zero `libm`, and zero non-chaos cryptographic crates (`rsa`, `p256`, `x25519-dalek`, `aes-gcm`, `chacha20poly1305`, `sha2`, `sha3`, `blake3`) in `chaos-core`, `chaos-kem`, or `chaos-cli`. Standard crypto crates are permitted **strictly** inside `chaos-bench` as external competitors.
- **Functional Programming Discipline (`fp`):**
  - `chaos-core` and `chaos-kem` are 100% pure: zero `std::fs`, `std::io`, `std::time`, `std::env`, or `getrandom`. All entropy (`[u8; 32]`, `[u8; 24]`, `[u8; 64]`) is sampled at the thin imperative edge (`chaos-cli` / `chaos-bench` runner) and passed in as plain immutable values.
  - Zero `&mut` parameters on public pure APIs; prefer value-returning state transitions `(NextState, Output)`.
  - Zero `.unwrap()`, `.expect()`, `panic!()`, `unreachable!()`, or unchecked slice indexing in `chaos-core` or `chaos-kem`; all failures travel as typed `Result<T, CoreError>` / `Result<T, KemError>`.
  - Exhaustive `match` on closed enums (`MapKind`, `KemMode`, `WireMode`) with no wildcard `_ =>` arms.
  - Localized hot-loop accumulators (CNN permutation rounds, 64 KiB block fold, Montgomery ladders) are allowed only inside leaf functions returning immutable values and must carry a `// FP bend: <reason>` comment.
  - Tests pin public contracts on representative literals and boundary cases only; do not test private helpers or exact CLI help wording.
- **Secret Hygiene:** Every secret-bearing type (`MapState`, `CnnSponge`, `AeadSession`, `ChebSecretKey`, `LattesSecretKey`, `SecretKey`) derives/implements `ZeroizeOnDrop`. MAC checks use `subtle::ConstantTimeEq`; KEM ladders use constant-structure loops with `subtle::ConditionallySelectable`.
- **PR Workflow:** Land work on stacked phase branches (`phase-1-core-fp` -> `phase-2-kem` -> `phase-3-cli` -> `phase-4-bench`); include MIT `LICENSE`, `README.md`, and `.github/workflows/ci.yml` with a job named `test`; **never** `git push` directly to `main` or `master`.

## Review Focus

1. **Empty `0`-byte and exact-chunk-boundary `65_536`-byte payloads:** `seal_payload` on `b""` must emit 1 final 0-byte chunk + 32-byte tag, and `65_536` bytes must emit 1 final 65,536-byte chunk + 32-byte tag without spurious empty trailing chunks, round-tripping identically (pinned in Task 3).
2. **Premature EOF after a valid non-final chunk (`is_final == 0`):** `open_payload` and CLI streaming decryption must fail with `CoreError::TruncatedStream` rather than succeeding on a partial prefix (pinned in Task 3 & Task 6).
3. **Trailing garbage bytes appended after a valid `is_final == 1` chunk:** `open_payload` and CLI streaming decryption must fail with `CoreError::TrailingBytes` rather than silently ignoring trailing bytes (pinned in Task 3 & Task 6).
4. **Degenerate or quadratic-twist asymmetric inputs (`0, 1, p-1, >= p`, or Euler-criterion `-1` on `ChebyshevFp`; `0, 1, p2-1, >= p2`, or torsion points yielding `Z == 0` on `LattesFp`):** must return `Err(KemError::InvalidPublicElement)` without division-by-zero panic or zero shared secret (pinned in Task 4 & Task 5).
5. **Key/ciphertext mode mismatch at decryption (e.g., passing a `chebyshev` secret key to decrypt a `hybrid-chaos` file, or `--symmetric` key on an asymmetric file):** must fail with a typed mode-mismatch error before decrypting chunks and without creating/truncating an output file (pinned in Task 6).

---

## File Structure

- `Cargo.toml` — Workspace manifest defining shared dependency versions and the 4 crate members.
- `LICENSE` — MIT license.
- `README.md` — Project overview, architecture diagram, CLI usage, and benchmark instructions.
- `.gitignore` — Ignores `target/`, generated key/test artifacts, and benchmark scratch files.
- `.github/workflows/ci.yml` — CI workflow with `test` job (`cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`).
- `crates/chaos-core/Cargo.toml` — Dependencies: `zeroize`, `subtle` (zero I/O, zero `getrandom`, zero floats).
- `crates/chaos-core/src/error.rs` — `CoreError` typed error enum.
- `crates/chaos-core/src/fp.rs` — Pure Q16.48 fixed-point `Fp64` arithmetic, basin/torus folding, and table-free minimax `sin_cos`.
- `crates/chaos-core/src/maps.rs` — `MapKind`, `MapSample`, `CustomMapFn`, pure `MapState::step`, 6 built-in maps, and `MapRegistry`.
- `crates/chaos-core/src/sponge.rs` — Pure 512-bit `CnnSponge` duplex state and `cnn_kdf`.
- `crates/chaos-core/src/aead.rs` — Pure 64 KiB `STREAM` `AeadSession`, `EncryptedChunk`, `seal_payload`, and `open_payload`.
- `crates/chaos-core/src/lib.rs` — Public re-exports for `chaos-core`.
- `crates/chaos-kem/Cargo.toml` — Dependencies: `chaos-core`, `crypto-bigint`, `zeroize`, `subtle`, `base64`.
- `crates/chaos-kem/src/error.rs` — `KemError` typed error enum.
- `crates/chaos-kem/src/chebyshev.rs` — Pure 3072-bit safe-prime `ChebyshevFp` ladder, Euler twist validation, and `cheb_eval_u128`.
- `crates/chaos-kem/src/lattes.rs` — Pure 256-bit NUMS projective `LattesFp` rational ladder and `lattes_eval_u128`.
- `crates/chaos-kem/src/hybrid.rs` — Unified `KemMode`, `PublicKey`, `SecretKey`, and dual-rail `HybridChaos` combiner.
- `crates/chaos-kem/src/armor.rs` — Pure PEM-style Base64 key armor codecs with 4-byte `cnn_kdf` checksum.
- `crates/chaos-kem/src/lib.rs` — Public re-exports for `chaos-kem`.
- `crates/chaos-cli/Cargo.toml` — Dependencies: `chaos-core`, `chaos-kem`, `clap`, `getrandom`, `zeroize`.
- `crates/chaos-cli/src/wire.rs` — Pure `CCNN\x01` `WireHeader` codec, `encrypt_bytes_with_entropy`, `decrypt_bytes`, and `inspect_header`.
- `crates/chaos-cli/src/io_edge.rs` — Thin imperative streaming `Read`/`Write` adapter, OS entropy sampling, `0o600` key writing, and atomic output handling.
- `crates/chaos-cli/src/main.rs` — `clap` CLI entrypoint (`ccnn keygen|encrypt|decrypt|inspect`).
- `crates/chaos-cli/src/lib.rs` — Re-exports pure `wire` module for integration tests.
- `crates/chaos-bench/Cargo.toml` — Dependencies: `chaos-core`, `chaos-kem`, `rsa`, `p256`, `x25519-dalek`, `aes-gcm`, `chacha20poly1305`, `rand_chacha`, `serde`, `serde_json`, `criterion`, `clap`.
- `crates/chaos-bench/src/v1_legacy.rs` — Faithful self-contained Rust port of 2023 `ppfenning/Symmetric-Encryption-via-CNN` + 13-row `V1_FILE_TIMES_CSV` constants.
- `crates/chaos-bench/src/baselines.rs` — Deterministic seeded wrappers for RSA-2048/3072, ECC P-256/X25519, AES-256-GCM, and ChaCha20-Poly1305.
- `crates/chaos-bench/src/stats.rs` — Pure entropy, chi-square, autocorrelation, stereo correlation, SAC, and 7-test NIST SP 800-22 battery.
- `crates/chaos-bench/src/attacks.rs` — 5 pure deterministic active crackability attack harnesses.
- `crates/chaos-bench/src/main.rs` — Thin report-runner CLI emitting `summary.json`, `asymmetric.csv`, `throughput.csv`, `crackability.csv`, and `REPORT.md`.
- `crates/chaos-bench/src/lib.rs` — Public re-exports for benchmarks and tests.
- `crates/chaos-bench/benches/crypto_vs_rsa_ecc.rs` — `criterion` latency and throughput benchmarks.

---

### Task 1: Workspace Scaffold, CI & Pure `Fp64` Fixed-Point Algebra

**Files:**
- Create: `Cargo.toml`, `LICENSE`, `README.md`, `.gitignore`, `.github/workflows/ci.yml`
- Create: `crates/chaos-core/Cargo.toml`, `crates/chaos-core/src/lib.rs`, `crates/chaos-core/src/error.rs`, `crates/chaos-core/src/fp.rs`
- Test: `crates/chaos-core/tests/fp_contract.rs`

**Interfaces:**
- Consumes: none.
- Produces (`chaos_core`):
  - `#[derive(Debug, Clone, PartialEq, Eq)] pub enum CoreError { InvalidRecipe, UnknownMapId(u8), InvalidHeader, AuthFailed, TruncatedStream, TrailingBytes, InvalidChunkLength }`
  - `#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Default)] pub struct Fp64(i64);`
  - `Fp64::FRAC_BITS: u32 = 48`, `Fp64::ONE: Fp64`, `Fp64::TWO_PI: Fp64`, `Fp64::PI: Fp64`
  - `Fp64::from_raw(raw: i64) -> Self`, `Fp64::raw(self) -> i64`, `Fp64::from_ratio(num: i64, den: i64) -> Self`
  - `Fp64::add(self, rhs: Self) -> Self`, `Fp64::sub(self, rhs: Self) -> Self`, `Fp64::mul(self, rhs: Self) -> Self`, `Fp64::div_pos(self, pos_den: Self) -> Self`
  - `Fp64::fold_symmetric(self, bound: Self) -> Self`, `Fp64::wrap_two_pi(self) -> Self`
  - `Fp64::sin_cos(self) -> (Self, Self)`, `Fp64::extract_entropy_word(self) -> u64`

- [ ] **Step 1: Initialize git repo on branch `phase-1-core-fp` and scaffold workspace root + `chaos-core`**
  Initialize git at `/home/pfenningpat/repos/chaotic-cnn-crypto` (`git init -b main`, then `git checkout -b phase-1-core-fp`), write root `Cargo.toml` (listing `crates/chaos-core` initially; later tasks add their crate to `members`), MIT `LICENSE`, concise `README.md`, `.gitignore`, `.github/workflows/ci.yml` (with job `test` running `cargo test --workspace` and `cargo clippy --workspace --all-targets -- -D warnings`), and `crates/chaos-core/Cargo.toml` (`zeroize = { version = "1.8", features = ["derive"] }`, `subtle = "2.6"`).

- [ ] **Step 2: Write the failing contract test in `crates/chaos-core/tests/fp_contract.rs`**

```rust
use chaos_core::Fp64;

#[test]
fn fp64_arithmetic_folding_and_sincos_contract() {
    let half = Fp64::from_ratio(1, 2);
    let three_halves = Fp64::from_ratio(3, 2);
    assert_eq!(half.mul(three_halves), Fp64::from_ratio(3, 4));
    assert_eq!(three_halves.div_pos(half), Fp64::from_ratio(3, 1));

    // Basin folding: inside [-2, 2) unchanged; outside wraps deterministically into [-2, 2)
    let bound = Fp64::from_ratio(2, 1);
    assert_eq!(three_halves.fold_symmetric(bound), three_halves);
    let outside = Fp64::from_ratio(11, 2);
    let folded = outside.fold_symmetric(bound);
    assert!(folded >= Fp64::from_ratio(-2, 1) && folded < bound);

    // Table-free minimax sin_cos across all 4 quadrants: sin^2 + cos^2 == 1 within 2^-43
    let tol = 1_i64 << 5; // 2^-43 in Q16.48
    for k in -16_i64..=16_i64 {
        let theta = Fp64::from_ratio(k, 5);
        let (s, c) = theta.sin_cos();
        let norm = s.mul(s).add(c.mul(c));
        assert!((norm.raw() - Fp64::ONE.raw()).abs() <= tol);
        assert_eq!(theta.add(Fp64::TWO_PI).sin_cos(), (s, c));
    }
}
```

- [ ] **Step 3: Run test to verify it fails**
  Run: `cargo test -p chaos-core --test fp_contract`
  Expected: FAIL (missing `Fp64` / `CoreError` definitions).

- [ ] **Step 4: Implement `CoreError` in `crates/chaos-core/src/error.rs` and pure `Fp64` in `crates/chaos-core/src/fp.rs`**
  Implement `Fp64` strictly in `i64`/`i128` integer arithmetic (`mul` shifts `(a as i128 * b as i128) >> 48`; `div_pos` shifts `((a as i128) << 48) / (pos_den as i128)` with positive denominator clamp `max(1)`). For `sin_cos`, reduce `theta` modulo `TWO_PI` into `[0, 2π)`, fold to quadrant `[−π/4, π/4]` via exhaustive `match` on octant/quadrant, and evaluate degree-9/degree-10 odd/even minimax polynomials in Q16.48 `i128` (max error $< 2^{-44}$). Re-export `CoreError` and `Fp64` from `crates/chaos-core/src/lib.rs`.

- [ ] **Step 5: Run tests and clippy**
  Run: `cargo test -p chaos-core && cargo clippy -p chaos-core --all-targets -- -D warnings`
  Expected: PASS with 0 warnings.

- [ ] **Step 6: Commit**
  `git add Cargo.toml LICENSE README.md .gitignore .github/workflows/ci.yml crates/chaos-core && git commit -m "feat(core): scaffold workspace, CI, and pure Q16.48 Fp64 algebra"`

---

### Task 2: Pure Composable Chaotic Maps & `MapRegistry`

**Files:**
- Create: `crates/chaos-core/src/maps.rs`
- Modify: `crates/chaos-core/src/lib.rs`
- Test: `crates/chaos-core/tests/maps_contract.rs`

**Interfaces:**
- Consumes: `Fp64`, `CoreError` (Task 1).
- Produces (`chaos_core`):
  - `#[repr(u8)] #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum MapKind { Henon = 0x01, Ikeda = 0x02, LorenzRk4 = 0x03, Tinkerbell = 0x04, Logistic = 0x05, Chirikov = 0x06 }`
  - `pub const DEFAULT_RECIPE: [u8; 6] = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06];`
  - `pub const FAST_RECIPE: [u8; 2] = [0x01, 0x06];`
  - `#[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct MapSample { pub words: [u64; 3], pub len: u8 }` (`pub fn as_slice(&self) -> &[u64]`)
  - `pub trait CustomMapFn: Send + Sync { fn dim(&self) -> u8; fn init(&self, seed: [u64; 4]) -> [i64; 3]; fn step(&self, state: &[i64; 3], perturbation: u64) -> ([i64; 3], MapSample); }`
  - `#[derive(Clone)] pub struct MapState` (implements `ZeroizeOnDrop`; `pub fn kind_id(&self) -> u8`, `pub fn dim(&self) -> u8`, `pub fn step(&self, perturbation: u64) -> (MapState, MapSample)`)
  - `#[derive(Clone, Default)] pub struct MapRegistry`
    - `pub fn with_custom(self, id: u8, map_fn: std::sync::Arc<dyn CustomMapFn>) -> Result<Self, CoreError>` (requires `id >= 0x80`)
    - `pub fn instantiate_recipe(&self, recipe: &[u8], seed_words: &[u64; 8]) -> Result<Vec<MapState>, CoreError>` (enforces `1 <= recipe.len() <= 16`)

- [ ] **Step 1: Write the failing contract test in `crates/chaos-core/tests/maps_contract.rs`**

```rust
use std::sync::Arc;
use chaos_core::{CoreError, CustomMapFn, DEFAULT_RECIPE, MapRegistry, MapSample};

struct XorShiftCustom;
impl CustomMapFn for XorShiftCustom {
    fn dim(&self) -> u8 { 1 }
    fn init(&self, seed: [u64; 4]) -> [i64; 3] { [(seed[0] | 1) as i64, 0, 0] }
    fn step(&self, state: &[i64; 3], pert: u64) -> ([i64; 3], MapSample) {
        let next = (state[0] as u64).rotate_left(13) ^ pert ^ 0x9e37_79b9_7f4a_7c15;
        ([next as i64, 0, 0], MapSample { words: [next, 0, 0], len: 1 })
    }
}

#[test]
fn built_in_maps_are_pure_non_collapsing_and_extensible() {
    let reg = MapRegistry::default();
    let seed = [1, 2, 3, 4, 5, 6, 7, 8];
    let maps = reg.instantiate_recipe(&DEFAULT_RECIPE, &seed).expect("valid recipe");
    assert_eq!(maps.len(), 6);

    for m in &maps {
        // Referential transparency: stepping the same immutable value twice matches
        assert_eq!(m.step(0x1234).1, m.step(0x1234).1);
        // 2,000 steps must not collapse to a constant fixed point (covers fixed Tinkerbell x^2 - y^2)
        let (final_state, last_samples) = (0_u64..2000).fold((m.clone(), Vec::new()), |(st, mut tail), i| {
            let (next, s) = st.step(i.wrapping_mul(0x517c_c1b7_2722_0a95));
            if i >= 1990 { tail.push(s); }
            (next, tail)
        });
        let _ = final_state;
        assert!(last_samples.windows(2).any(|w| w[0] != w[1]));
    }

    // Duplicate maps get distinct trajectories via index domain separation
    let dups = reg.instantiate_recipe(&[0x01, 0x01], &seed).expect("dup recipe");
    assert_ne!(dups[0].step(0).1, dups[1].step(0).1);

    // Custom map registration (0x80..=0xFF) vs unknown ID rejection
    assert_eq!(reg.instantiate_recipe(&[0x99], &seed).err(), Some(CoreError::UnknownMapId(0x99)));
    assert_eq!(reg.clone().with_custom(0x01, Arc::new(XorShiftCustom)).err(), Some(CoreError::InvalidRecipe));
    let custom_reg = reg.with_custom(0x80, Arc::new(XorShiftCustom)).expect("custom id");
    assert_eq!(custom_reg.instantiate_recipe(&[0x80], &seed).expect("custom").len(), 1);
}
```

- [ ] **Step 2: Run test to verify it fails**
  Run: `cargo test -p chaos-core --test maps_contract`
  Expected: FAIL.

- [ ] **Step 3: Implement `crates/chaos-core/src/maps.rs` and export in `lib.rs`**
  Implement all 6 built-in maps as pure value transitions using `Fp64` (and Q0.64 `u64` for `Logistic` with `| 1` odd-LSB anti-sink guard):
  - `Henon`: $a = 1.4, b = 0.3$, seeded in $[-0.1, 0.1]^2$, folded to $[-2, 2)$.
  - `Ikeda`: $\mu = 0.9$, $t_n = 0.4 - 6 / (1 + x^2 + y^2)$, using `Fp64::sin_cos`, folded to $[-4, 4)$.
  - `LorenzRk4`: $\sigma = 10, \rho = 28, \beta = 8/3$, fixed $\Delta t = 2^{-7}$ classic 4-stage RK4 in Q16.48, folded to $[-128, 128)$.
  - `Tinkerbell`: $x_{n+1} = x^2 - y^2 + 0.9x - 0.6013y$, $y_{n+1} = 2xy + 2.0x + 0.5y$, seeded near $(-0.72, -0.64)$, folded to $[-2, 2)$.
  - `Logistic`: $r \in [3.999, 4.0)$ in Q0.64 `u128` widening math, perturbed in low bits and `| 1` guarded against `0` and `2^63`.
  - `Chirikov`: $K = 5.0$, $p_{n+1} = (p_n + K \sin \theta_n) \bmod 2\pi$, $\theta_{n+1} = (\theta_n + p_{n+1}) \bmod 2\pi$.
  Inject tiny bounded capacity perturbation ($\pm 2^{-36}$ in Q16.48) derived from `perturbation: u64`. Use exhaustive `match` on `MapKind` with no `_ =>`.

- [ ] **Step 4: Run tests and clippy**
  Run: `cargo test -p chaos-core && cargo clippy -p chaos-core --all-targets -- -D warnings`
  Expected: PASS.

- [ ] **Step 5: Commit**
  `git add crates/chaos-core && git commit -m "feat(core): add pure composable chaotic maps and MapRegistry"`

---

### Task 3: Pure Chaotic Neural Network Sponge, KDF & 64 KiB `STREAM` AEAD

**Files:**
- Create: `crates/chaos-core/src/sponge.rs`, `crates/chaos-core/src/aead.rs`
- Modify: `crates/chaos-core/src/lib.rs`
- Test: `crates/chaos-core/tests/aead_contract.rs`

**Interfaces:**
- Consumes: `MapRegistry`, `MapState`, `DEFAULT_RECIPE`, `CoreError` (Task 2).
- Produces (`chaos_core`):
  - `pub const CHUNK_SIZE: usize = 65_536;`
  - `pub const TAG_LEN: usize = 32;`
  - `#[derive(Clone)] pub struct CnnSponge` (`ZeroizeOnDrop`)
    - `CnnSponge::init(domain: &[u8], key: &[u8; 32], nonce: &[u8; 24], recipe: &[u8], registry: &MapRegistry) -> Result<Self, CoreError>`
    - `CnnSponge::absorb(self, data: &[u8]) -> Self`
    - `CnnSponge::squeeze_32(self) -> (Self, [u8; 32])`
  - `pub fn cnn_kdf(context: &[u8], parts: &[&[u8]]) -> [u8; 32]`
  - `#[derive(Clone, Debug, PartialEq, Eq)] pub struct EncryptedChunk { pub is_final: bool, pub ciphertext: Vec<u8>, pub tag: [u8; 32] }`
  - `#[derive(Clone)] pub struct AeadSession` (`ZeroizeOnDrop`)
    - `AeadSession::new(key: &[u8; 32], nonce: &[u8; 24], aad: &[u8], recipe: &[u8], registry: &MapRegistry) -> Result<Self, CoreError>`
    - `AeadSession::seal_chunk(self, chunk_index: u64, is_final: bool, plaintext: &[u8]) -> Result<(Self, EncryptedChunk), CoreError>`
    - `AeadSession::open_chunk(self, chunk_index: u64, chunk: &EncryptedChunk) -> Result<(Self, Vec<u8>), CoreError>`
  - `pub fn seal_payload(key: &[u8; 32], nonce: &[u8; 24], aad: &[u8], recipe: &[u8], registry: &MapRegistry, plaintext: &[u8]) -> Result<Vec<u8>, CoreError>`
  - `pub fn open_payload(key: &[u8; 32], nonce: &[u8; 24], aad: &[u8], recipe: &[u8], registry: &MapRegistry, framed: &[u8]) -> Result<Vec<u8>, CoreError>`

- [ ] **Step 1: Write the failing contract test in `crates/chaos-core/tests/aead_contract.rs`**
  Pin all boundary sizes and `Review Focus` #1, #2, #3:
  - Round-trip `seal_payload` / `open_payload` on lengths `0`, `1`, `15`, `16`, `17`, `65_535`, `65_536`, `65_537`, and `150_000` bytes using `DEFAULT_RECIPE` and `FAST_RECIPE`.
  - Verify `0`-byte payload produces exact framed length `4 + 1 + 0 + 32 = 37` bytes and `65_536`-byte payload produces exact framed length `4 + 1 + 65_536 + 32 = 65_573` bytes (1 final chunk, no extra empty chunk).
  - Verify 1-bit flip in key, nonce, AAD, ciphertext, or tag returns `Err(CoreError::AuthFailed)`.
  - Verify truncated multi-chunk stream (chunk 0 valid with `is_final == 0`, chunk 1 removed) returns `Err(CoreError::TruncatedStream)`.
  - Verify trailing byte appended after `is_final == 1` chunk returns `Err(CoreError::TrailingBytes)`.
  - Verify `cnn_kdf` is deterministic and domain-sensitive (`cnn_kdf(b"A", &[b"x"]) != cnn_kdf(b"B", &[b"x"])`).

- [ ] **Step 2: Run test to verify it fails**
  Run: `cargo test -p chaos-core --test aead_contract`
  Expected: FAIL.

- [ ] **Step 3: Implement `crates/chaos-core/src/sponge.rs` and `crates/chaos-core/src/aead.rs`**
  - `CnnSponge` holds `state: [u64; 8]` (rate `state[0..2]`, capacity `state[2..8]`), `neurons: Vec<MapState>`, `refractory: Vec<u64>`, and `weights: Vec<[u64; 8]>` (odd multipliers derived during init).
  - `cnn_permute(self, rounds: usize) -> Self` (localized `// FP bend: hot-loop round fold` returning immutable `Self`): each round steps all neurons with capacity perturbation `state[6] ^ state[7]`, mixes excitations into `state` via 128-bit widening multiply-fold `(u as u128).wrapping_mul(w as u128)`, updates Aihara refractory memory, and applies nonlinear ARX + `x.wrapping_mul(x ^ 1)` diffusion across `state[0..8]`.
  - Round constants: `PRIMER_ROUNDS = 64`, `BLOCK_ROUNDS = 2`, `FINAL_ROUNDS = 32`.
  - `AeadSession`: absorbs chunk frame `(chunk_index.to_le_bytes(), if is_final { 2u8 } else { 1u8 })` + 4 rounds, processes 16-byte duplex blocks (`C_i = P_i ^ rate`, overwrite rate with `C_i` + `0x80` final-block padding, `BLOCK_ROUNDS`), runs `FINAL_ROUNDS`, squeezes 32-byte tag. `open_chunk` compares tags via `subtle::ConstantTimeEq` and rejects mismatches before returning plaintext.
  - `seal_payload` / `open_payload` frame chunks as `[chunk_len: u32 LE, is_final: u8, ciphertext, tag: [u8; 32]]` and enforce `TruncatedStream` and `TrailingBytes`.

- [ ] **Step 4: Run tests and clippy**
  Run: `cargo test -p chaos-core && cargo clippy -p chaos-core --all-targets -- -D warnings`
  Expected: PASS.

- [ ] **Step 5: Commit**
  `git add crates/chaos-core && git commit -m "feat(core): implement pure CnnSponge, cnn_kdf, and 64 KiB STREAM AEAD"`

---

### Task 4: Pure `ChebyshevFp` 3072-Bit Commuting Polynomial KEM

**Files:**
- Modify: `Cargo.toml` (add `crates/chaos-kem` to workspace `members`)
- Create: `crates/chaos-kem/Cargo.toml`, `crates/chaos-kem/src/error.rs`, `crates/chaos-kem/src/chebyshev.rs`, `crates/chaos-kem/src/lib.rs`
- Test: `crates/chaos-kem/tests/chebyshev_contract.rs`

**Interfaces:**
- Consumes: `chaos_core::cnn_kdf` (Task 3).
- Produces (`chaos_kem`):
  - `#[derive(Debug, Clone, PartialEq, Eq)] pub enum KemError { InvalidPublicElement, InvalidCapsuleLength, InvalidKeyFormat, ChecksumMismatch, ModeMismatch }`
  - `pub const CHEB_ELEM_LEN: usize = 384;`
  - `#[derive(Clone, Debug, PartialEq, Eq)] pub struct ChebPublicKey(pub [u8; 384]);`
  - `#[derive(Clone)] pub struct ChebSecretKey([u8; 384]);` (`ZeroizeOnDrop`)
  - `pub fn cheb_validate_element(bytes: &[u8; 384]) -> Result<(), KemError>`
  - `pub fn cheb_keygen_from_seed(seed: &[u8; 32]) -> (ChebPublicKey, ChebSecretKey)`
  - `pub fn cheb_encaps_with_seed(pk: &ChebPublicKey, eph_seed: &[u8; 32]) -> Result<([u8; 384], [u8; 32]), KemError>`
  - `pub fn cheb_decaps(sk: &ChebSecretKey, pk: &ChebPublicKey, capsule: &[u8; 384]) -> Result<[u8; 32], KemError>`
  - `pub fn cheb_eval_u128(n: u128, x: u128, p: u128) -> u128`

- [ ] **Step 1: Stack branch `phase-2-kem` on `phase-1-core-fp` and add `crates/chaos-kem/Cargo.toml`**
  Run `git checkout -b phase-2-kem`. Dependencies: `chaos-core = { path = "../chaos-core" }`, `crypto-bigint = "0.5"`, `zeroize = { version = "1.8", features = ["derive"] }`, `subtle = "2.6"`, `base64 = "0.22"`.

- [ ] **Step 2: Write the failing contract test in `crates/chaos-kem/tests/chebyshev_contract.rs`**
  Pin:
  - `cheb_keygen_from_seed(&[0x11; 32])` -> `cheb_encaps_with_seed(&pk, &[0x22; 32])` -> `cheb_decaps(&sk, &pk, &ct)` produces identical 32-byte shared secrets, and two calls with the same seeds are bit-identical.
  - `Review Focus` #4: `cheb_validate_element` rejects `0`, `1`, `p - 1`, `p`, and a quadratic-twist element `y` whose Legendre symbol $\left(\frac{y^2 - 1}{p}\right) = -1$ (e.g., `y = 3` or smallest integer with `(y^2 - 1)^q mod p == p - 1`) with `Err(KemError::InvalidPublicElement)`.
  - `cheb_eval_u128` satisfies semigroup commutativity $T_a(T_b(x)) \equiv T_b(T_a(x)) \pmod p$ for small primes.

- [ ] **Step 3: Run test to verify it fails**
  Run: `cargo test -p chaos-kem --test chebyshev_contract`
  Expected: FAIL.

- [ ] **Step 4: Implement `crates/chaos-kem/src/error.rs` and `crates/chaos-kem/src/chebyshev.rs`**
  Pin the verified RFC 3526 Group 15 3072-bit safe prime $p = 2q + 1$ and verified prime-order generator $x = T_2(2) = 7$ (`(7^2 - 1)^q mod p == 1`). Implement the constant-structure Montgomery-form Chebyshev ladder over `crypto_bigint::U3072` (`DynResidueParams` / `ConstMontyParams`):
  - Track `(u, v) = (T_k(y), T_{k+1}(y))` from `(1, y)` across 3072 fixed bit iterations with `subtle::ConditionallySelectable` swap:
    - Bit `0`: `(2u^2 - 1, 2uv - y) mod p`
    - Bit `1`: `(2uv - y, 2v^2 - 1) mod p`
  - `cheb_validate_element` checks `2 <= y <= p - 2` and `(y^2 - 1)^q mod p == 1`.
  - Derive the 32-byte shared secret via `cnn_kdf(b"CHEB-3072-SS", &[&pk.0, capsule, &raw_ss_bytes])`.
  - Expand 32-byte seed to a 384-byte scalar in `[2, q - 2]` via deterministic `cnn_kdf` counter blocks.

- [ ] **Step 5: Run tests and clippy**
  Run: `cargo test -p chaos-kem && cargo clippy -p chaos-kem --all-targets -- -D warnings`
  Expected: PASS.

- [ ] **Step 6: Commit**
  `git add Cargo.toml crates/chaos-kem && git commit -m "feat(kem): implement pure 3072-bit ChebyshevFp KEM with twist validation"`

---

### Task 5: Pure `LattesFp` 256-Bit Rational Chaotic Map KEM, `HybridChaosKem` & Armored Key Codecs

**Files:**
- Create: `crates/chaos-kem/src/lattes.rs`, `crates/chaos-kem/src/hybrid.rs`, `crates/chaos-kem/src/armor.rs`
- Modify: `crates/chaos-kem/src/lib.rs`
- Test: `crates/chaos-kem/tests/kem_contract.rs`

**Interfaces:**
- Consumes: `chaos_core::cnn_kdf`, `ChebPublicKey`, `ChebSecretKey`, `KemError` (Task 4).
- Produces (`chaos_kem`):
  - `pub const LATTES_ELEM_LEN: usize = 32;`
  - `#[derive(Clone, Debug, PartialEq, Eq)] pub struct LattesPublicKey(pub [u8; 32]);`
  - `#[derive(Clone)] pub struct LattesSecretKey([u8; 32]);` (`ZeroizeOnDrop`)
  - `pub fn lattes_eval_u256(scalar: &[u8; 32], x_in: &[u8; 32]) -> Result<[u8; 32], KemError>`
  - `pub fn lattes_eval_u128(k: u128, x1: u128, p: u128, a24: u128) -> Option<u128>`
  - `pub fn lattes_keygen_from_seed(seed: &[u8; 32]) -> (LattesPublicKey, LattesSecretKey)`
  - `pub fn lattes_encaps_with_seed(pk: &LattesPublicKey, eph_seed: &[u8; 32]) -> Result<([u8; 32], [u8; 32]), KemError>`
  - `pub fn lattes_decaps(sk: &LattesSecretKey, pk: &LattesPublicKey, capsule: &[u8; 32]) -> Result<[u8; 32], KemError>`
  - `#[repr(u8)] #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum KemMode { Chebyshev = 0x01, Lattes = 0x02, HybridChaos = 0x03 }`
  - `#[derive(Clone, Debug, PartialEq, Eq)] pub enum PublicKey { Chebyshev(ChebPublicKey), Lattes(LattesPublicKey), Hybrid { cheb: ChebPublicKey, lattes: LattesPublicKey } }`
  - `#[derive(Clone)] pub enum SecretKey { Chebyshev { sk: ChebSecretKey, pk: ChebPublicKey }, Lattes { sk: LattesSecretKey, pk: LattesPublicKey }, Hybrid { cheb_sk: ChebSecretKey, cheb_pk: ChebPublicKey, lattes_sk: LattesSecretKey, lattes_pk: LattesPublicKey } }`
  - `pub fn keygen_from_seed(mode: KemMode, seed: &[u8; 64]) -> (PublicKey, SecretKey)`
  - `pub fn encaps_with_seed(pk: &PublicKey, eph_seed: &[u8; 64]) -> Result<(Vec<u8>, [u8; 32]), KemError>`
  - `pub fn decaps(sk: &SecretKey, capsule: &[u8]) -> Result<[u8; 32], KemError>`
  - `pub fn encode_public_key(pk: &PublicKey) -> String`, `pub fn decode_public_key(pem: &str) -> Result<PublicKey, KemError>`
  - `pub fn encode_secret_key(sk: &SecretKey) -> String`, `pub fn decode_secret_key(pem: &str) -> Result<SecretKey, KemError>`
  - `pub fn encode_symmetric_key(key: &[u8; 32]) -> String`, `pub fn decode_symmetric_key(pem: &str) -> Result<[u8; 32], KemError>`

- [ ] **Step 1: Write the failing contract test in `crates/chaos-kem/tests/kem_contract.rs`**
  Pin:
  - Exact verified `LattesFp` commutativity vector over $p_2 = 2^{256} - 189$, $A = 61370$, $A_{24} = 15343$, $g_x = \text{0xa1028233549ec495da954c2086172747289d64a69ddfba1665b1363f76932fd6}$: for `a = 0x123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0` and `b = 0xfedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210`, assert `lattes_eval_u256(&b, &lattes_eval_u256(&a, &gx)) == lattes_eval_u256(&a, &lattes_eval_u256(&b, &gx)) == 0x79ba94a81c8bc48bf6491a83bf1e67a36fdd4b84e81d0f6027fa2d7026c090df`.
  - `Review Focus` #4: `lattes_encaps_with_seed` rejects `0`, `1`, `p2 - 1`, `>= p2`, and torsion points yielding `Z == 0` with `Err(KemError::InvalidPublicElement)`.
  - `HybridChaos` round-trip (`encaps_with_seed` / `decaps`) succeeds, and flipping 1 bit in *either* the Chebyshev rail or the Lattès rail of the 416-byte capsule changes the derived key or returns `Err`.
  - PEM armor encode/decode round-trips for all 3 `KemMode`s and symmetric keys, and flipping 1 character in the Base64 payload triggers `Err(KemError::ChecksumMismatch)`.

- [ ] **Step 2: Run test to verify it fails**
  Run: `cargo test -p chaos-kem --test kem_contract`
  Expected: FAIL.

- [ ] **Step 3: Implement `lattes.rs`, `hybrid.rs`, `armor.rs`, and update `lib.rs`**
  - In `lattes.rs`, implement the projective $(X:Z)$ Lattès rational ladder from scratch over `crypto_bigint::U256` mod $p_2 = 2^{256} - 189$ (`A24 = 15343`) using `subtle::ConditionallySelectable` swaps across 256 fixed iterations, cofactor-clamping generated secret scalars (`sk[31] &= !3; sk[0] = (sk[0] & 0x7f) | 0x40` big-endian) so every key lies in the 255-bit prime subgroup $n_2$ (and twist inputs project onto the 254-bit prime subgroup $n_1$), normalizing $x = X \cdot Z^{p_2 - 2} \bmod p_2$ and returning `Err(KemError::InvalidPublicElement)` if `Z == 0` or input $\notin [2, p_2 - 2]$.
  - In `hybrid.rs`, bind `(pk_cheb, pk_lattes, ct_cheb, ct_lattes, ss_cheb, ss_lattes)` through `cnn_kdf(b"HYBRID-CHAOS-V1", ...)` and match `KemMode` exhaustively without `_ =>`.
  - In `armor.rs`, encode `[version: 0x01, tag_byte, payload..., cnn_kdf(b"ARMOR-CHK", &[body])[0..4]]` in PEM-framed Base64.

- [ ] **Step 4: Run tests and clippy**
  Run: `cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings`
  Expected: PASS.

- [ ] **Step 5: Commit**
  `git add crates/chaos-kem && git commit -m "feat(kem): add pure LattesFp rational KEM, HybridChaos combiner, and PEM armor"`

---

### Task 6: Pure `CCNN\x01` Wire Codec & Thin Imperative `ccnn` CLI Edge

**Files:**
- Modify: `Cargo.toml` (add `crates/chaos-cli` to workspace `members`)
- Create: `crates/chaos-cli/Cargo.toml`, `crates/chaos-cli/src/lib.rs`, `crates/chaos-cli/src/wire.rs`, `crates/chaos-cli/src/io_edge.rs`, `crates/chaos-cli/src/main.rs`
- Test: `crates/chaos-cli/tests/cli_contract.rs`

**Interfaces:**
- Consumes: `chaos_core` (`AeadSession`, `EncryptedChunk`, `MapRegistry`, `DEFAULT_RECIPE`, `CHUNK_SIZE`, `TAG_LEN`, `CoreError`), `chaos_kem` (`KemMode`, `PublicKey`, `SecretKey`, `keygen_from_seed`, `encaps_with_seed`, `decaps`, armor codecs, `KemError`).
- Produces (`chaos_cli`):
  - `#[repr(u8)] #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum WireMode { Symmetric = 0x00, Chebyshev = 0x01, Lattes = 0x02, HybridChaos = 0x03 }`
  - `#[derive(Clone, Debug, PartialEq, Eq)] pub struct WireHeader { pub mode: WireMode, pub recipe: Vec<u8>, pub capsule: Vec<u8>, pub nonce: [u8; 24] }`
  - `pub fn parse_map_recipe(csv: &str) -> Result<Vec<u8>, CliError>`
  - `WireHeader::encode(&self) -> Result<Vec<u8>, CliError>`, `WireHeader::decode_prefix(bytes: &[u8]) -> Result<(Self, usize), CliError>`
  - Pure single-buffer helpers in `wire.rs`: `encrypt_bytes_with_entropy(...) -> Result<Vec<u8>, CliError>`, `decrypt_bytes(...) -> Result<Vec<u8>, CliError>`, `inspect_header(&WireHeader) -> String`
  - Thin imperative `ccnn` binary (`keygen`, `encrypt`, `decrypt`, `inspect`) in `io_edge.rs` + `main.rs`.

- [ ] **Step 1: Stack branch `phase-3-cli` on `phase-2-kem` and add `crates/chaos-cli/Cargo.toml`**
  Run `git checkout -b phase-3-cli`. Dependencies: `chaos-core`, `chaos-kem`, `clap = { version = "4", features = ["derive"] }`, `getrandom = "0.2"`, `zeroize = "1.8"`.

- [ ] **Step 2: Write the failing contract test in `crates/chaos-cli/tests/cli_contract.rs`**
  Pin:
  - Pure `wire.rs` round-trips across all 4 `WireMode`s (`Symmetric`, `Chebyshev`, `Lattes`, `HybridChaos`) with custom map recipes (`henon,tinkerbell,chirikov`).
  - `Review Focus` #5: passing a `Chebyshev` secret key to decrypt a `HybridChaos` ciphertext (or `--symmetric` key on an asymmetric ciphertext) returns `Err(CliError::ModeMismatch)`.
  - End-to-end CLI binary tests (`std::process::Command::new(env!("CARGO_BIN_EXE_ccnn"))`):
    - `ccnn keygen --kem hybrid-chaos -o <tmp>/id` creates `<tmp>/id.key` (`0o600` on Unix) and `<tmp>/id.pub`.
    - `ccnn encrypt --recipient <tmp>/id.pub --maps henon,ikeda,chirikov -i <in> -o <ct>` -> `ccnn inspect -i <ct>` -> `ccnn decrypt --identity <tmp>/id.key -i <ct> -o <out>` round-trips bit-identically on a 150 KiB binary payload and via stdin/stdout pipes.
    - Tampered ciphertext, truncated multi-chunk file (`Review Focus` #2), and trailing-byte file (`Review Focus` #3) exit non-zero and leave no output file at `-o`.

- [ ] **Step 3: Run test to verify it fails**
  Run: `cargo test -p chaos-cli --test cli_contract`
  Expected: FAIL.

- [ ] **Step 4: Implement `wire.rs` (pure), `io_edge.rs` (thin imperative streaming + `getrandom`), and `main.rs` (`clap`)**
  Keep `wire.rs` 100% pure (zero I/O, zero `getrandom`). In `io_edge.rs`, sample OS randomness exclusively via `getrandom::getrandom`, stream 64 KiB chunks through `AeadSession::seal_chunk` / `open_chunk`, validate mode + header before opening/creating the output file, write to a temporary sibling file (or abort and remove partial output on chunk auth failure), and set Unix `0o600` permissions on `.key` files.

- [ ] **Step 5: Run tests and clippy**
  Run: `cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings`
  Expected: PASS.

- [ ] **Step 6: Commit**
  `git add Cargo.toml crates/chaos-cli && git commit -m "feat(cli): implement pure CCNN wire codec and streaming ccnn CLI"`

---

### Task 7: `chaos-bench` Pure Baselines (`2023 Chaos v1`, `RSA`, `ECC`, `AES/ChaCha`) & Statistical/Validity Battery

**Files:**
- Modify: `Cargo.toml` (add `crates/chaos-bench` to workspace `members`)
- Create: `crates/chaos-bench/Cargo.toml`, `crates/chaos-bench/src/lib.rs`, `crates/chaos-bench/src/v1_legacy.rs`, `crates/chaos-bench/src/baselines.rs`, `crates/chaos-bench/src/stats.rs`
- Test: `crates/chaos-bench/tests/stats_and_baselines_contract.rs`

**Interfaces:**
- Consumes: `chaos_core`, `chaos_kem`.
- Produces (`chaos_bench`):
  - `v1_legacy`: `pub struct V1Key { ... }`, `pub fn v1_encrypt_pcm16_stereo(samples: &[[i16; 2]], key: &V1Key) -> Vec<[i16; 2]>`, `pub fn v1_encrypt_bytes(data: &[u8], key: &V1Key) -> Vec<u8>`, `pub const V1_FILE_TIMES_CSV: &[(&str, f64, f64, u8)]` (all 13 rows from 2023 `test/metrics/file_times.csv`).
  - `baselines`: Deterministic seeded wrappers (`rand_chacha::ChaCha20Rng::from_seed`) for `rsa_kem_roundtrip(bits, seed)`, `ecc_p256_roundtrip(seed)`, `ecc_x25519_roundtrip(seed)`, `aes256_gcm_roundtrip(key, nonce, plain)`, `chacha20_poly1305_roundtrip(key, nonce, plain)`.
  - `stats`: `pub struct NistReport { pub monobit_p: f64, pub block_freq_p: f64, pub runs_p: f64, pub longest_run_p: f64, pub cusum_p: f64, pub approx_entropy_p: f64, pub dft_spectral_p: f64 }`, `shannon_entropy(bytes: &[u8]) -> f64`, `chi_square_p_value(bytes: &[u8]) -> f64`, `serial_autocorr(bytes: &[u8], lag: usize) -> f64`, `stereo_cross_channel_corr(samples: &[[i16; 2]]) -> f64`, `strict_avalanche_ratio(trials: usize) -> f64`, `run_nist_battery(bytes: &[u8]) -> NistReport`.

- [ ] **Step 1: Stack branch `phase-4-bench` on `phase-3-cli` and add `crates/chaos-bench/Cargo.toml`**
  Run `git checkout -b phase-4-bench`. Add competitor and benchmarking crates (`rsa`, `p256`, `x25519-dalek`, `aes-gcm`, `chacha20poly1305`, `rand_chacha`, `serde`, `serde_json`, `criterion`, `clap`) strictly inside `crates/chaos-bench/Cargo.toml`.

- [ ] **Step 2: Write the failing contract test in `crates/chaos-bench/tests/stats_and_baselines_contract.rs`**
  Pin:
  - `v1_legacy` round-trips stereo PCM16 and bytes, and exhibits the exact 2023 stereo leak (`enc[i][0] ^ enc[i][1] == plain[i][0] ^ plain[i][1]`, giving `stereo_cross_channel_corr > 0.99` on identical L/R audio), whereas `CNN v2` produces `|stereo_cross_channel_corr| < 0.05`.
  - On 1 MiB all-zero plaintext encrypted with `CNN v2`, `shannon_entropy >= 7.999`, `strict_avalanche_ratio(200)` is within `[0.48, 0.52]`, and all 7 NIST SP 800-22 p-values are `>= 0.01`.
  - All external baseline wrappers (`RSA-2048`, `ECC-P256`, `ECC-X25519`, `AES-256-GCM`, `ChaCha20-Poly1305`) round-trip deterministically.

- [ ] **Step 3: Run test to verify it fails**
  Run: `cargo test -p chaos-bench --test stats_and_baselines_contract`
  Expected: FAIL.

- [ ] **Step 4: Implement `v1_legacy.rs`, `baselines.rs`, `stats.rs`, and `lib.rs`**
  In `v1_legacy.rs`, faithfully port the 2023 `chaos.py` 4-map `f64` generator (Hénon, Ikeda, Lorenz RK4 over `t = [0, 40]` with `steps` samples, Logistic), `__transform = floor(x * 10^(bits/2)) mod 2^bits`, 8-channel XOR reduction, and identical keystream XOR across stereo channels, plus embed all 13 rows of `file_times.csv`. Implement the 7 standard NIST SP 800-22 p-value tests in `stats.rs` (`erfc` / incomplete gamma helpers).

- [ ] **Step 5: Run tests and clippy**
  Run: `cargo test -p chaos-bench --test stats_and_baselines_contract && cargo clippy -p chaos-bench --all-targets -- -D warnings`
  Expected: PASS.

- [ ] **Step 6: Commit**
  `git add Cargo.toml crates/chaos-bench && git commit -m "feat(bench): add 2023 v1 port, RSA/ECC baselines, and NIST statistical battery"`

---

### Task 8: `chaos-bench` 5 Executable Active Crackability Harnesses, Criterion Suite & Report Generator

**Files:**
- Create: `crates/chaos-bench/src/attacks.rs`, `crates/chaos-bench/src/main.rs`, `crates/chaos-bench/benches/crypto_vs_rsa_ecc.rs`
- Modify: `crates/chaos-bench/src/lib.rs`, `crates/chaos-bench/Cargo.toml` (register `[[bench]] name = "crypto_vs_rsa_ecc" harness = false`)
- Test: `crates/chaos-bench/tests/attacks_contract.rs`

**Interfaces:**
- Consumes: `chaos_core`, `chaos_kem` (`cheb_eval_u128`, `lattes_eval_u128`, `ChebyshevFp`, `LattesFp`, `HybridChaos`), `v1_legacy`, `baselines`, `stats` (Task 7).
- Produces (`chaos_bench`):
  - `attacks`:
    - `pub fn attack_bergamo_f64_chebyshev(x: f64, a: u64, b: u64) -> BergamoReport`
    - `pub fn attack_chebyshev_quadratic_twist() -> TwistAttackReport`
    - `pub fn attack_scaled_bit_asymmetric_race(bit_sizes: &[u32]) -> Vec<ScalingPoint>`
    - `pub fn attack_known_plaintext_v1_vs_v2() -> KnownPlaintextReport`
    - `pub fn attack_malleability_and_reduced_bruteforce(key_bits: &[u32]) -> MalleabilityReport`
  - `chaos-bench` binary (`cargo run --release -p chaos-bench -- --out-dir docs/benchmarks [--max-attack-bits 40]`) emitting `summary.json`, `asymmetric.csv`, `throughput.csv`, `crackability.csv`, and `REPORT.md`.

- [ ] **Step 1: Write the failing contract test in `crates/chaos-bench/tests/attacks_contract.rs`**
  Pin all 5 attacks at fast test sizes:
  - `attack_bergamo_f64_chebyshev(0.73, 12345, 67890)` recovers an equivalent secret degree and matches the true shared secret within `1e-9` (`cracked == true`).
  - `attack_chebyshev_quadratic_twist()` recovers the secret residue modulo a smooth $p + 1$ factor on the unvalidated Chebyshev oracle (`unvalidated_leaked == true`) while `ChebyshevFp` rejects the same input (`validated_rejected == true`).
  - `attack_scaled_bit_asymmetric_race(&[20, 24, 28])` solves every scaled instance (`chebyshev`, `lattes`, `ecc`, `rsa`) and confirms operations increase monotonically with bit length.
  - `attack_known_plaintext_v1_vs_v2()` achieves `v1_recovered_ratio == 1.0` on a 44-byte `.wav` header + second message while `v2_bit_match_ratio` lies in `[0.45, 0.55]`.
  - `attack_malleability_and_reduced_bruteforce(&[8, 12])` confirms `v1_malleable == true`, `v2_tamper_rejected == true`, and reduced-bit brute force succeeds on `8` and `12` bits with expected `~2^(b-1)` mean work.

- [ ] **Step 2: Run test to verify it fails**
  Run: `cargo test -p chaos-bench --test attacks_contract`
  Expected: FAIL.

- [ ] **Step 3: Implement `attacks.rs`, `benches/crypto_vs_rsa_ecc.rs`, and `src/main.rs`**
  - Implement Attack 1 (Bergamo $\arccos$-lifting on `f64`), Attack 2 (Pohlig-Hellman on smooth $p + 1$ twist of unvalidated Chebyshev vs `cheb_validate_element`), Attack 3 (BSGS / Pollard's Rho on `cheb_eval_u128`, `lattes_eval_u128`, and scaled short-Weierstrass `ECC`, plus Pollard-Brent factoring on scaled `RSA`, recording exact operation counts and wall times), Attack 4 (known-plaintext recovery on `v1_legacy` vs `CNN v2`), and Attack 5 (malleability flip + reduced-bit key search on `CNN v2`).
  - Add `benches/crypto_vs_rsa_ecc.rs` benchmarking `ChebyshevFp`, `LattesFp`, `HybridChaos`, `RSA-2048/3072`, `ECC-P256/X25519` keygen/encaps/decaps and `CNN v2` (6-map & 2-map) vs `AES-256-GCM` / `ChaCha20-Poly1305` throughput at 1 KiB, 64 KiB, and 1 MiB.
  - Wire `src/main.rs` as a thin imperative report generator writing CSV, JSON, and `REPORT.md` (including comparison against `V1_FILE_TIMES_CSV`).

- [ ] **Step 4: Run full workspace tests, clippy, and compile-check benchmarks**
  Run: `cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings && cargo bench --no-run`
  Expected: PASS with 0 warnings.

- [ ] **Step 5: Commit**
  `git add crates/chaos-bench && git commit -m "feat(bench): implement 5 active crackability attacks, criterion suite, and report CLI"`
