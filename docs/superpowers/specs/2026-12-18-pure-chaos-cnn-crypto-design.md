# Pure-Chaos Chaotic Neural Network (CNN) Cryptosystem — Design Specification

**Date:** 2026-12-18  
**Target Repository:** `/home/pfenningpat/repos/chaotic-cnn-crypto`  
**Predecessor:** `ppfenning/Symmetric-Encryption-via-CNN` (2023 Python audio-only prototype)

---

## 1. Intent & Why

In 2023, `Symmetric-Encryption-via-CNN` demonstrated symmetric audio (`.wav`) encryption in Python by iterating four floating-point chaotic maps (Hénon, Ikeda, Lorenz via `scipy.integrate.solve_ivp`, and Logistic), quantizing their trajectories, and XOR-reducing them into a keystream. While it validated the core intuition around chaotic sensitivity and statistical scrambling, the prototype had structural limitations that prevented real-world use:
- Audio-only (`.wav`) input and output, with whole-file memory buffering.
- Symmetric-only (pre-shared YAML key files containing secret initial conditions `v0` and `primer` counts).
- IEEE-754 floating-point arithmetic, `libm` trig, and adaptive `RK45` over fixed `t = [0, 40]` (making trajectories length-dependent and non-portable across CPUs).
- Linear `XOR` reduction across independent chaotic channels with no per-message nonce, no diffusion feedback, and no authentication tag (vulnerable to trivial known-plaintext `C1 ⊕ C2 = M1 ⊕ M2` recovery and silent tampering).
- No wired-in Chaotic Neural Network (CNN) mixing layer on `master`, despite the project's intent.

This project rewrites the system from scratch in **Rust** as a **practical, general-purpose, 100% pure-chaos cryptosystem** (`chaotic-cnn-crypto`) that:
1. Encrypts and authenticates **any arbitrary binary message or file** (0 bytes to multi-GB streams) in constant $O(1)$ RAM.
2. Supports **offline public/private (asymmetric) encryption** via commuting pure-chaos trapdoors alongside **standalone symmetric encryption**.
3. Allows **unrestricted composition of arbitrary chaotic maps** inside a deterministic fixed-point Chaotic Neural Network (CNN) core.
4. Empirically benchmarks **validity, performance, overhead, and active cryptanalytic crackability** head-to-head against **RSA** and **ECC** (plus the 2023 v1 cipher and continuous-float Chebyshev) using real attack harnesses rather than visual plots alone.

---

## 2. Goals, Non-Goals, and Anti-Goals

### Goals
- **100% pure-chaos cryptographic path end-to-end:** Commuting chaotic map semigroups for public/private Key Encapsulation Mechanisms (KEMs); an arbitrarily composable multi-map Fixed-Point Chaotic Neural Network (CNN) duplex sponge for key derivation (KDF), authenticated bulk encryption (AEAD), and message authentication (Chaos-MAC).
- **Cross-platform bit-exact determinism:** Zero IEEE-754 floating-point (`f32`/`f64`) or `libm` transcendental calls anywhere in the production cipher or KEM path; identical ciphertexts and decryptions across x86_64, ARM64, Linux, macOS, and Windows.
- **Constant-memory streaming for arbitrary data:** 64 KiB authenticated `STREAM` chunking so multi-GB files (`.wav`, archives, binary blobs, UTF-8 text, 0-byte and 1-byte files) process in $< 2\text{ MiB}$ RAM without buffering whole files.
- **Composable chaotic map layering:** A clean `ChaoticMap` trait and serialized map recipe (`Vec<MapKind>`) allowing users/profiles to layer any combination of built-in or custom chaotic maps (`Henon`, `Ikeda`, `LorenzRk4`, `Tinkerbell`, `Logistic`, `Chirikov`).
- **Practical CLI + clean Rust library:** Static `ccnn` CLI binary (`keygen`, `encrypt`, `decrypt`, `inspect`) usable on files or stdin/stdout.
- **Honest validity & active crackability benchmarks (`chaos-bench`):** Executable cryptanalytic attacks and performance tables pitting `chebyshev`, `lattes`, `hybrid-chaos`, and standalone symmetric CNN against `RSA-2048/3072`, `ECC (P-256 / X25519)`, `Float64-Chebyshev`, and `2023-Chaos-v1`.

### Non-Goals
- **Interactive neural synchronization key exchange** (e.g., Tree Parity Machines / live multi-round weight-locking over sockets): public-key encryption must work offline against a static public key like RSA, ECC, or `age`.
- **Post-quantum lattice/LWE hybrids in v1:** Deferred so the cryptosystem remains strictly 100% pure chaos.
- **GUI or network server:** Focus is a static CLI binary, modular Rust crates, and automated benchmark/report generation.

### Anti-Goals (Failure Conditions)
- **Smuggling non-chaos primitives into production crypto:** Wrapping X25519, AES-GCM, ChaCha20-Poly1305, or SHA-3/BLAKE3 inside the production cipher, KDF, MAC, or KEM path is strictly forbidden. Standard cryptographic crates (`rsa`, `p256`, `x25519-dalek`, `aes-gcm`, `chacha20poly1305`) are allowed *only* inside `chaos-bench` as external benchmark competitors. OS entropy (`getrandom`) is permitted strictly for raw keygen and per-message nonce generation.
- **Floating-point or length-dependent ODE trajectories in production:** Never use `f32`/`f64` or adaptive/fixed-timespan ODE solvers that depend on message length.
- **Releasing unauthenticated plaintext:** Decryption must never emit bytes of a chunk before verifying that chunk's 256-bit Chaos-MAC tag in constant time.
- **Cosmetic crackability claims:** Benchmarks must execute real algebraic, known-plaintext, twist, and malleability attacks—never rely solely on scatter plots or entropy scores as proof of security.

---

## 3. Constraints & Platform Decisions

- **Language & Toolchain:** Rust, Edition 2024 (`rustc >= 1.85`; target host `omarchy` runs `rustc 1.100.1`). *(Design call: Rust selected over Go/C++ for deterministic widening `i128`/`u128` fixed-point math, zero GC benchmark jitter, `zeroize`/`subtle` memory hygiene, and single static binary distribution.)*
- **Workspace Layout (`/home/pfenningpat/repos/chaotic-cnn-crypto`):** 4-crate Cargo workspace:
  1. `chaos-core` — Fixed-point arithmetic (`Fp64`), `ChaoticMap` trait + 6 built-in maps, `CnnSponge` (KDF, Duplex AEAD, 64 KiB `STREAM` framing, Chaos-MAC).
  2. `chaos-kem` — Pure-chaos public/private KEMs (`ChebyshevFp`, `LattesFp`, `HybridChaosKem`) and armored key serialization.
  3. `chaos-cli` — Practical CLI binary `ccnn` (`keygen`, `encrypt`, `decrypt`, `inspect`).
  4. `chaos-bench` — Validity corpus, statistical/NIST SP 800-22 battery, `criterion` performance harness, and 5 executable active crackability attacks vs RSA, ECC, float-Chebyshev, and 2023 v1.
- **Memory & Side-Channel Hygiene:**
  - All secret keys, KEM shared secrets, synaptic weight matrices, sponge states, and chaotic map states implement `zeroize::ZeroizeOnDrop`.
  - MAC tag verification uses `subtle::ConstantTimeEq`.
  - Both KEM ladders (`ChebyshevFp` and `LattesFp`) use constant-structure bit loops with `subtle::ConditionallySelectable` swaps (no secret-dependent branching).
- **Entropy & I/O Boundary (`fp` Pure Core / Thin Edge):** `chaos-core` and `chaos-kem` are **100% pure cores**—zero `std::fs`, zero `std::io`, zero `std::time`, zero `std::env`, and **zero `getrandom` calls**. All OS entropy (key seeds, ephemeral KEM seeds, 192-bit nonces) is sampled exclusively at the thin imperative edges (`chaos-cli` and `chaos-bench`'s runner shell) via `getrandom` and passed into the pure cores as plain immutable byte arrays/slices. Two calls into `chaos-core` or `chaos-kem` with identical arguments must always return identical results.
- **Git / Delivery Workflow:** Once approved and planned, implementation lands via stacked feature-branch PRs (never direct pushes to `main`).

### 3.1 Functional Programming Discipline & Rust Tells (`fp`)

All code in this repository follows the `fp` discipline: pure core, thin I/O at the edges, immutable value transitions, and contract-only tests. Concrete Rust tells for implementation and review:

| Rule | Rust Tell (What Breaks It) |
|---|---|
| **Core / edge** | Any `std::fs`, `std::io`, `std::time::Instant`, `std::env`, or `getrandom` inside `chaos-core` or `chaos-kem`. |
| **1. Bindings are definitions** | Rebinding a `let mut` name to a conceptually different value instead of a fresh `let` binding or `Iterator::fold` / `try_fold`. |
| **2. Build new structures; no in-place mutation** | `&mut` parameters on public pure APIs or mutating caller slices across module boundaries; prefer value-returning transitions `(NextState, Output)`. |
| **3. No side doors** | Global mutable caches (`OnceLock`/`LazyLock` mutability), thread-local RNGs, or clock/env reads inside pure logic. |
| **4. Exhaustive expression branches** | Wildcard `_ =>` arms on closed enums (`MapKind`, `KemMode`, `WireMode`) or uncovered cases. |
| **5. Referential transparency** | Any pure-core function whose call cannot be freely inlined or tested with literal byte arrays. |
| **6. Errors as values** | `.unwrap()`, `.expect()`, `panic!()`, `unreachable!()`, or unchecked indexing in `chaos-core` or `chaos-kem`; every fallible function returns typed `Result<T, CoreError>` / `Result<T, KemError>`. |

**Honest Rust bends (must carry an explicit `// FP bend: ...` comment):**
- Tightly localized local accumulator/buffer inside leaf hot loops (`CnnSponge` permutation rounds, 64 KiB block fold, 3072-bit Montgomery ladder) where the enclosing function takes immutable inputs and returns an immutable value.
- `ZeroizeOnDrop` memory clearing when secret values leave scope.
- Thin imperative `Read`/`Write` streaming and OS entropy sampling at the `chaos-cli` and `chaos-bench` runner edges.

**Contract-only testing:** Write the fewest high-signal tests that pin **public contracts on literal inputs and boundary values** (`0`, `1`, `16`, `65_536`, `65_537` bytes; valid vs tampered/twist inputs). Do not pin private helpers, internal step order, or exact CLI help wording.

---

## 4. Approaches Considered

Three architectures were evaluated during design:

1. **Hybrid Pluggable KEM (`chebyshev-fp` / `cnn-lwe` / `x25519`) + Fixed-Point CNN Payload:**
   - *Trade-off:* Would allow falling back to ECC or Module-LWE for smaller/post-quantum keys, but introduces non-chaos primitives into the production cryptosystem and dilutes the pure-chaos thesis. **Rejected.**
2. **Pure All-Chaos Two-Layer System (Commuting Chebyshev + Lattès KEM + Arbitrarily Composable Multi-Map Fixed-Point CNN Duplex AEAD):**
   - *Trade-off:* Respects the exact mathematical boundary of chaotic composition—unrestricted arbitrary map composition in the forward-run symmetric CNN core, and Julia–Ritt commuting chaotic map families (polynomial Chebyshev + rational Lattès) layered in parallel in the asymmetric KEM. Keeps the production system 100% pure chaos while pitting it honestly against RSA and ECC. **Chosen.**
3. **Symmetric-Only Practical CLI + Separate Asymmetric Benchmark Lab:**
   - *Trade-off:* Leanest CLI, but sacrifices offline public/private key encryption in the actual tool. **Rejected.**

---

## 5. Detailed Cryptographic & System Architecture

```text
[Public/Private KEM: Dual Commuting Pure-Chaos Rails]
  Rail 1: Chebyshev Polynomial Chaos  T_a(T_b(x)) mod p   (3072-bit safe prime) ──┐
  Rail 2: Lattès Rational Chaos Map   L_c(L_d(y)) mod p2  (256-bit twist-safe)  ──┼─► CnnKdf (Domain: "KEM-KDF")
                                                                                  │
[Payload AEAD: Composed Multi-Map Chaotic Neural Network (64 KiB STREAM)]         ▼
  256-bit Key + 192-bit Nonce + Header AAD
      ─► Fixed-Point CNN Layers (Hénon ∘ Ikeda ∘ Lorenz-RK4 ∘ Tinkerbell ∘ Logistic ∘ Chirikov)
      ─► Keyed Synaptic Weight Mixing + Aihara Nonlinear Activation + Capacity Feedback
      ─► Arbitrary Binary Ciphertext Chunks + 256-bit Chaos-MAC Tag per Chunk
```

### 5.1 Deterministic Fixed-Point Arithmetic (`Fp64`, in `chaos-core`)
- **Format:** Signed Q16.48 fixed-point (`struct Fp64(i64)`), representing $x = \text{raw} \cdot 2^{-48} \in [-32768.0, +32768.0)$. *(Design call: Q16.48 gives 48 fractional bits—enough headroom for Lorenz states peaking around $\pm 50$ without overflow while fitting natively in `i64` with `i128` intermediates.)*
- **Operations:**
  - `add` / `sub`: saturating or wrapping `i64` (used with basin guards below).
  - `mul(a, b)`: `((a.0 as i128 * b.0 as i128) >> 48) as i64`.
  - `div(a, b)`: `(((a.0 as i128) << 48) / (b.0 as i128)) as i64` (only invoked with strictly positive bounded denominators, e.g., $1 + x^2 + y^2 \ge 1$).
  - **Range reduction & torus folding:**
    - `fold_symmetric(x, bound)`: maps any value exceeding `[-bound, bound)` back into `[-bound, bound)` via exact integer modular arithmetic so no map can ever diverge to overflow or `NaN`.
    - `wrap_two_pi(x)`: exact Q16.48 reduction modulo $2\pi$ using a compile-time constant `TWO_PI_Q48` (`i64`).
  - **Table-free `sin_cos(theta: Fp64) -> (Fp64, Fp64)`:** Quadrant reduction into $[-\pi/4, \pi/4]$ followed by a deterministic minimax polynomial evaluated strictly in Q16.48 `i128` arithmetic (max error $< 2^{-44}$, zero `libm` calls).

### 5.2 Composable Chaotic Map Registry (`chaos-core`)
Every chaotic map is represented as an immutable value state (`MapState`) with a pure state-transition function (no `&mut self` or caller-buffer mutation across public boundaries):
```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MapSample {
    pub words: [u64; 3],
    pub len: u8, // 1..=3
}

pub trait CustomMapFn: Send + Sync {
    fn dim(&self) -> u8; // 1..=3
    /// Pure transition: returns `(next_state, sample)` with zero in-place mutation.
    fn step(&self, state: &[i64; 3], perturbation: u64) -> ([i64; 3], MapSample);
}

impl MapState {
    pub fn kind_id(&self) -> u8 { /* ... */ }
    pub fn dim(&self) -> u8 { /* ... */ }
    /// Pure state transition applying bounded phase perturbation from sponge capacity.
    pub fn step(&self, perturbation: u64) -> (MapState, MapSample) { /* ... */ }
}
```

Six built-in maps preserve all five maps from the 2023 repo plus one globally ergodic symplectic torus map:
1. **`Henon` (2D):** $x_{n+1} = 1 - a x_n^2 + y_n$, $y_{n+1} = b x_n$, with $a = 1.4, b = 0.3$ (seeded in $[-0.1, 0.1]^2$, basin-folded to $[-2, 2)$).
2. **`Ikeda` (2D complex-plane map):** $t_n = 0.4 - \frac{6}{1 + x_n^2 + y_n^2}$, $x_{n+1} = 1 + \mu(x_n \cos t_n - y_n \sin t_n)$, $y_{n+1} = \mu(x_n \sin t_n + y_n \cos t_n)$, with $\mu = 0.9$ using fixed-point `sin_cos`.
3. **`LorenzRk4` (3D continuous attractor):** $\dot{x} = \sigma(y - x)$, $\dot{y} = x(\rho - z) - y$, $\dot{z} = xy - \beta z$ ($\sigma = 10, \rho = 28, \beta = 8/3$) integrated with **fixed time step $\Delta t = 2^{-7}$** via classic 4th-order Runge-Kutta in Q16.48. Decouples stepping from total message length and streams in $O(1)$ memory.
4. **`Tinkerbell` (2D complex-squaring map):** $x_{n+1} = x_n^2 - y_n^2 + a x_n + b y_n$, $y_{n+1} = 2 x_n y_n + c x_n + d y_n$, with $a = 0.9, b = -0.6013, c = 2.0, d = 0.5$ (seeded in $[-0.72, -0.64]$ neighborhood, basin-folded to $[-2, 2)$). *Explicitly fixes the 2023 `chaos.py` sign bug (`x*x + y*y`) that caused Tinkerbell to collapse into a sink.*
5. **`Logistic` (1D):** Unsigned Q0.64 $x_{n+1} = r x_n (1 - x_n)$ on $(0, 1)$ with $r \in [3.999, 4.0)$ and odd-LSB perturbation (`| 1`) so finite-precision orbits can never collapse to fixed points $0, 0.5,$ or $1$.
6. **`Chirikov` (2D symplectic standard map):** $p_{n+1} = (p_n + K \sin \theta_n) \bmod 2\pi$, $\theta_{n+1} = (\theta_n + p_{n+1}) \bmod 2\pi$ with $K = 5.0$ (globally area-preserving on $\mathbb{T}^2$, zero sink or divergence possible).

- **Arbitrary Map Composition (`MapRecipe` & `MapRegistry`):** A non-empty ordered list `Vec<u8>` of map IDs (1 to 16 maps; duplicates allowed, each receiving distinct domain-separated initial conditions and synaptic weights). *(Design call: `map_id` values `0x01..=0x7F` are reserved for built-in `MapKind` variants — `0x01=Henon`, `0x02=Ikeda`, `0x03=LorenzRk4`, `0x04=Tinkerbell`, `0x05=Logistic`, `0x06=Chirikov` — while `0x80..=0xFF` are reserved for caller-supplied custom `ChaoticMap` factories registered on `MapRegistry`. `CnnSponge` and `CnnAead` both accept `&MapRegistry`, defaulting to `MapRegistry::default()` for the 6 built-ins in `chaos-cli`, and returning `Err(UnknownMapId(id))` on decryption if a header references an unregistered ID.)*
  - *Default recipe:* `[Henon, Ikeda, LorenzRk4, Tinkerbell, Logistic, Chirikov]` (12 chaotic dimensions).
  - *Fast recipe (benchmarkable profile):* `[Henon, Chirikov]` (4 chaotic dimensions).
  - The recipe byte list is embedded in the authenticated ciphertext header so decryption automatically reconstructs the exact chaotic neuron ensemble.

### 5.3 Chaotic Neural Network (CNN) Duplex Sponge & Chunked AEAD (`chaos-core`)
- **State:**
  - Sponge state `S: [u64; 8]` (512 bits total: 128-bit rate `S[0..2]` and 384-bit capacity `S[2..8]`, providing 192-bit sponge security margin).
  - Composed chaotic neuron array `neurons: Vec<Box<dyn ChaoticMap>>`, each paired with a 64-bit refractory state `eta: u64` and a keyed 8-word odd-multiplier synaptic weight vector `W_m: [u64; 8]` derived from the key + nonce during initialization.
- **Single CNN Transition (`cnn_permute`, executed $R$ rounds per absorption/squeeze):**
  1. *Chaotic Map Evolution:* Step each neuron $m$ using a bounded perturbation derived from capacity words `S[6..8]` (scaled to $\pm 2^{-36}$ in Q16.48), extracting mixed fractional bits (`bits 4..52` rotated and folded to `u64`) into excitation words $u_{m,d}$.
  2. *Synaptic Weight Mixing:* Fold each neuron excitation $u_{m,d}$ into `S` via widening 128-bit keyed multiply-fold: `let p = (u as u128).wrapping_mul(w as u128); S[j] ^= (p as u64) ^ ((p >> 64) as u64);`.
  3. *Aihara-Style Discrete Refractory Activation & Cross-Word Diffusion:* Update each neuron's refractory memory $\eta_m \leftarrow (\eta_m \cdot k_r + u_m) \bmod 2^{64}$ and apply a nonlinear logistic-ARX mixing pass across all 8 sponge words `S[0..8]` (word rotations + modular addition + `x * (x ^ 1)` nonlinear folding) so every bit of every neuron diffuses across the entire 512-bit state.
  - *(Design call: Default round counts — `PRIMER_ROUNDS = 64` during init/rekey, `BLOCK_ROUNDS = 2` per 16-byte duplex block, `FINAL_ROUNDS = 32` before squeezing a MAC or KDF output. `BLOCK_ROUNDS = 2` balances multi-map throughput with full 512-bit diffusion per 16 bytes; verified via SAC and NIST SP 800-22 in `chaos-bench`.)*
- **Unified Pure-Chaos Roles (Domain-Separated):**
  1. **`CnnKdf`:** Initializes `CnnSponge` with domain separator `b"CCNN-v1-KDF"` and the default 6-map recipe, absorbs KEM public keys, ciphertexts, and raw shared secrets in length-prefixed 16-byte blocks, runs 32 finalization rounds, and squeezes a 32-byte (256-bit) payload key.
  2. **`CnnAead` (64 KiB `STREAM` Chunked Duplex):**
     - Absorbs 256-bit payload key, 192-bit OS-random nonce, and the complete serialized ciphertext header as Associated Data (AAD), followed by `PRIMER_ROUNDS = 64`.
     - Splits arbitrary plaintext into chunks of at most `65_536` bytes (an empty 0-byte input produces exactly one 0-byte final chunk with a 32-byte tag).
     - Before each chunk `idx: u64`, absorbs `(idx.to_le_bytes(), is_final: u8)` into rate with domain bit `0x01` (or `0x02` for final chunk) and runs `cnn_permute(4)`.
     - Processes each chunk in 16-byte duplex blocks:
       - Encrypt: `C_i = P_i ^ rate(S)`, then overwrite `rate(S)` with `C_i` (padded on the final partial block with `0x80 || 0x00*` and domain bit), then `cnn_permute(BLOCK_ROUNDS)`.
       - Decrypt: `P_i = C_i ^ rate(S)`, then overwrite `rate(S)` with `C_i` (identical padding/domain bit), then `cnn_permute(BLOCK_ROUNDS)`.
     - After each chunk's last block, runs `cnn_permute(FINAL_ROUNDS)` and squeezes a **32-byte (256-bit) Chaos-MAC tag**.
     - On decryption, the 64 KiB chunk buffer is held in RAM until its 32-byte tag matches in constant time (`ConstantTimeEq`). On any mismatch (including premature EOF before `is_final == 1`, trailing bytes after `is_final == 1`, chunk reordering, or header tamper), decryption immediately zeroes the buffer and returns `Err(AuthError)` without writing unauthenticated bytes.

### 5.4 Pure-Chaos Public/Private KEM (`chaos-kem`)
By the Julia–Ritt classification of commuting rational/polynomial chaotic maps ($F_a \circ F_b = F_b \circ F_a$), there are exactly two non-trivial commuting pure-chaos families. `chaos-kem` implements both and composes them in parallel as the default mode:

1. **Rail 1 — `ChebyshevFp` (Genus-0 Chaotic Polynomial Semigroup):**
   - **Domain Parameters:** Fixed 3072-bit safe prime $p = 2q + 1$ ($q$ is a 3071-bit prime; RFC 3526 Group 15 MODP Nothing-Up-My-Sleeve prime). Fixed base point $x = T_2(x_0) \bmod p$ where $x_0 \in [2, p-2]$ is the smallest integer with Legendre symbol $\left(\frac{x_0^2 - 1}{p}\right) = +1$ and $T_2(x_0) \not\equiv \pm 1 \pmod p$, guaranteeing exact prime orbit order $q$.
   - **Evaluation ($T_n(y) \bmod p$):** Constant-structure Montgomery-style Chebyshev ladder tracking $(u, v) = (T_k(y), T_{k+1}(y))$ over 3072 fixed bit iterations in Montgomery form (`crypto-bigint` `U3072`):
     - Bit `0`: $(u', v') = (2u^2 - 1,\ 2uv - y) \bmod p$
     - Bit `1`: $(u', v') = (2uv - y,\ 2v^2 - 1) \bmod p$
     - Conditional swap via `subtle::ConditionallySelectable` ensures uniform instruction flow.
   - **Keygen / Encaps / Decaps:**
     - Keygen: sample secret $a \in [2, q - 2]$; `pk = T_a(x) mod p` (384 bytes).
     - Encaps(`pk`): validate `pk`, sample ephemeral $b \in [2, q - 2]$; `ct = T_b(x) mod p` (384 bytes); `ss = T_b(pk) mod p`.
     - Decaps(`sk`, `ct`): validate `ct`; `ss = T_a(ct) mod p`.
   - **Mandatory Twist & Subgroup Validation:** Every received public key or ciphertext $y$ MUST satisfy $2 \le y \le p - 2$ and Euler's criterion $(y^2 - 1)^q \equiv 1 \pmod p$. Any failure aborts immediately, blocking quadratic-twist Pohlig-Hellman attacks on $p + 1$.

2. **Rail 2 — `LattesFp` (Genus-1 Chaotic Rational Map Semigroup):**
   - **Mathematical Definition:** Samuel Lattès's (1918) chaotic rational map on $\mathbb{P}^1(\mathbb{F}_{p_2})$:
     $$L_2(x) = \frac{(x^2 - 1)^2}{4x(x^2 + A x + 1)}$$
     satisfying $L_a(L_b(x)) = L_{ab}(x) = L_b(L_a(x))$ over $\mathbb{P}^1(\mathbb{F}_{p_2})$.
   - **Implementation:** Implemented **from scratch** directly from the homogeneous projective $(X : Z)$ Lattès differential recurrence ladder over 256-bit Montgomery prime field arithmetic (zero external ECC library calls):
     - Doubling: $X_{2k} = (X_k^2 - Z_k^2)^2$, $Z_{2k} = 4 X_k Z_k \big((X_k - Z_k)^2 + \frac{A+2}{4}(4 X_k Z_k)\big) \bmod p_2$.
     - Differential addition: $X_{2k+1} = Z_1\big((X_{k+1}-Z_{k+1})(X_k+Z_k) + (X_{k+1}+Z_{k+1})(X_k-Z_k)\big)^2$, $Z_{2k+1} = X_1\big((X_{k+1}-Z_{k+1})(X_k+Z_k) - (X_{k+1}+Z_{k+1})(X_k-Z_k)\big)^2 \bmod p_2$.
     - Single final normalization $x = X \cdot Z^{p_2 - 2} \bmod p_2$ (32 bytes).
   - **Parameter Independence & Transparency:** Uses a dedicated twist-secure 256-bit prime $p_2$ and constant $A$ **distinct from Curve25519 and NIST P-256** (prime main-orbit order $\ge 2^{251}$, prime twist-orbit factor $\ge 2^{248}$, cofactor clearing on secret scalars, rejecting $0$ / small-order outputs). Documentation and benchmark reports explicitly cite Milnor (2006) regarding the algebraic correspondence between genus-1 Lattès rational dynamics on $\mathbb{P}^1$ and elliptic torus quotients.

3. **`HybridChaosKem` (Default Mode):**
   - Keypair holds `(sk_cheb, sk_lattes)` and `(pk_cheb, pk_lattes)` (416-byte public key, 416-byte capsule).
   - Encaps/Decaps runs both rails independently and derives the 32-byte payload key via `CnnKdf(pk_cheb || pk_lattes || ct_cheb || ct_lattes || ss_cheb || ss_lattes)`.
   - CLI exposes `--kem hybrid-chaos` (default), `--kem chebyshev`, and `--kem lattes`.

### 5.5 Practical CLI & Binary Wire Format (`chaos-cli`, binary `ccnn`)
- **Commands:**
  - `ccnn keygen [--kem hybrid-chaos|chebyshev|lattes|symmetric] -o <path>` (writes `<path>.key` with `0600` permissions on Unix and `<path>.pub` for asymmetric modes).
  - `ccnn encrypt (--recipient <pub-file> | --symmetric --key-file <key-file>) [--maps henon,ikeda,lorenz,tinkerbell,logistic,chirikov] [-i <in>] [-o <out>]` (defaults to stdin/stdout when `-i`/`-o` omitted).
  - `ccnn decrypt (--identity <key-file> | --symmetric --key-file <key-file>) [-i <in>] [-o <out>]`
  - `ccnn inspect -i <ciphertext-file>` (prints format version, mode, KEM type, composed map recipe, capsule size, and nonce without decrypting).
- **Armored Key Files:** PEM-style Base64 blocks (`-----BEGIN CCNN PUBLIC KEY-----` / `-----BEGIN CCNN PRIVATE KEY-----` / `-----BEGIN CCNN SYMMETRIC KEY-----`) containing `[version: u8, mode: u8, payload..., cnn_checksum: [u8; 4]]`.
- **Binary Ciphertext Wire Format (Little-Endian):**
  1. `magic: [u8; 5]` = `b"CCNN\x01"`
  2. `mode: u8` (`0x00` = symmetric, `0x01` = chebyshev, `0x02` = lattes, `0x03` = hybrid-chaos)
  3. `map_count: u8` (`1..=16`) followed by `map_ids: [u8; map_count]`
  4. `capsule_len: u16` followed by `capsule: [u8; capsule_len]` (`0` for symmetric, `384` for chebyshev, `32` for lattes, `416` for hybrid-chaos)
  5. `nonce: [u8; 24]`
  6. Sequence of 1 or more chunks: `[chunk_len: u32 (0..=65536), is_final: u8 (0|1), ciphertext: [u8; chunk_len], tag: [u8; 32]]`
  - Entire header (fields 1–5) is absorbed as AAD into `CnnAead`.

### 5.6 Validity & Active Crackability Benchmark Suite (`chaos-bench`)
Produces machine-readable CSV/JSON and a formatted Markdown benchmark report comparing `ChebyshevFp-3072`, `LattesFp-256`, `HybridChaos`, `Symmetric-CNN` (both 6-map default and 2-map fast recipes), `RSA-2048`, `RSA-3072`, `ECC-P256`, `ECC-X25519`, `AES-256-GCM`, `ChaCha20-Poly1305`, and Pat's 2023 Python `file_times.csv` baseline (~6.9 MB/s on 302 MB `.wav`). *(Design call: `chaos-bench` stays 100% self-contained in Rust with no Python runtime dependency — it includes a faithful Rust port of the 2023 4-map `f64` cipher from `ppfenning/Symmetric-Encryption-via-CNN` matching its exact `floor(x * 10^(bits/2)) mod 2^bits` quantization, 8-dimension XOR reduction, and identical keystream reuse across stereo channels, plus the 13 reference rows from `test/metrics/file_times.csv` embedded as compile-time constants for throughput comparison.)*

1. **Validity & Integrity Suite:**
   - Bit-exact round-trip across 0-byte, 1-byte, 15/16/17-byte, 65,535/65,536/65,537-byte, all-zero 1 MiB, synthetic stereo PCM `.wav`, UTF-8 text, and 100 MiB streaming inputs across all modes and custom `--maps` compositions.
   - Negative tamper suite: flips 1 bit in header magic, mode, map recipe, KEM capsule, nonce, chunk length, `is_final`, ciphertext body, and MAC tag; tests chunk truncation, duplication, and reordering; verifies 100% rejection with zero plaintext emitted.
2. **Statistical & Diffusion Battery (2023 v1 vs CNN v2 vs AES/ChaCha):**
   - Shannon byte entropy (1 MiB all-zero plaintext; target $\ge 7.999$ bits/byte).
   - Byte chi-square uniformity & lag-1..8 serial autocorrelation (including stereo/repetitive audio inputs where 2023 v1 leaked cross-channel correlation).
   - Strict Avalanche Criterion (SAC): single-bit flip in key, nonce, and plaintext across 1,000 trials (target $50.0\% \pm 0.5\%$ bit flips).
   - Core NIST SP 800-22 battery: Monobit Frequency, Block Frequency, Runs, Longest Run of Ones, Cumulative Sums, Approximate Entropy, and Discrete Fourier Transform Spectral test.
3. **Throughput & Overhead Benchmarks (`criterion`):**
   - Keygen, Encaps, Decaps latency + Public Key / Private Key / Capsule byte sizes across all asymmetric contenders.
   - Bulk encryption/decryption throughput (MB/s) at 1 KiB, 64 KiB, 1 MiB, and 100 MiB across symmetric contenders and map depths.
4. **5 Executable Active Crackability Harnesses:**
   - **Attack 1 — Bergamo Analytical Crack (`f64` Chebyshev):** Implements Bergamo et al. (2005) $\arccos$-lifting recovery against real-valued `f64` Chebyshev, demonstrating $< 1\text{ ms}$ key recovery and proving why finite-field lifting is mandatory.
   - **Attack 2 — Quadratic-Twist Pohlig-Hellman Crack (Unvalidated vs Validated `ChebyshevFp`):** Crafts a twist input $y$ with $\left(\frac{y^2-1}{p}\right) = -1$ landing on a smooth $p+1$ twist factor to recover secret residue bits from an unvalidated Chebyshev oracle, and confirms `ChebyshevFp` rejects the same input at validation.
   - **Attack 3 — Scaled-Bit Head-to-Head Key-Recovery Race (`20..48` bits):** Runs Pollard's Rho / Baby-Step Giant-Step (BSGS) against scaled `ChebyshevFp`, scaled `LattesFp`, and scaled short-Weierstrass `ECC`, plus Pollard-Brent factoring against scaled `RSA` across matched bit lengths with per-trial timeouts; fits empirical $\log(\text{ops})$ vs bit-length curves and extrapolates full-size work factors.
   - **Attack 4 — Known-Plaintext & Two-Time-Pad Crack (`2023 Chaos v1` vs `CNN v2`):** Re-implements the 2023 raw-XOR multi-map stream cipher; recovers 100% of a second message from a single known 44-byte `.wav` header or reused keystream on `v1`, while achieving $\approx 50\%$ (random guess) on `CNN v2`.
   - **Attack 5 — Chosen-Ciphertext Malleability & Reduced-Key Brute-Force:** Demonstrates deterministic plaintext bit-flipping on `v1` vs 100% `AuthError` abort on `CNN v2`, plus reduced-bit key-recovery scaling on `CNN v2`.

---

## 6. What Is Left to the Builder

- **Big-Integer Backend:** Choice of `crypto-bigint` (`U3072` / `U256` Montgomery arithmetic) vs custom fixed-limb Montgomery routines, provided ladders remain constant-structure (`subtle::ConditionallySelectable`) and pass independent test vectors.
- **Fixed-Point `sin_cos` Approximation:** Exact minimax polynomial degree and coefficient table in Q16.48, provided worst-case error over $[-\pi/4, \pi/4]$ is $< 2^{-44}$ and implementation uses integer arithmetic exclusively.
- **Independent 256-Bit Lattès Constants $(p_2, A, x_0)$:** Exact verified prime $p_2$, rational parameter $A$, and generator $x_0$, provided $p_2$ is a 255–256-bit prime distinct from Curve25519 and NIST P-256, main-orbit prime subgroup order $\ge 2^{251}$, twist-orbit largest prime factor $\ge 2^{248}$, and the verification script/proof of those orders is checked into the repo.
- **CLI & Reporting Crates:** Choice of CLI parser (`clap`), Base64/PEM encoding crate (`base64`), and benchmark plotting/table formatting helpers.
