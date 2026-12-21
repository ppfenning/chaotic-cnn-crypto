# chaotic-cnn-crypto (`ergodic`)

A safe-Rust (`#![forbid(unsafe_code)]` across all 5 workspace crates) file-encryption CLI (`ergodic`) and research workspace investigating the cryptanalysis, 0-ULP division-free Q16.48 fixed-point hardening, and post-quantum hybridization of coupled Chaotic Neural Network (CNN) ciphers across three generations: **2023 Python `v1`** $\to$ **`Pure-Chaos v2`** $\to$ **`Shielded v3`**.

- **Research Paper:** [`paper/main.pdf`](paper/main.pdf) — *"Cryptanalysis, Fixed-Point Hardening, and Post-Quantum Hybridization of Coupled Chaotic Neural Network Ciphers in Safe Rust"* (LaTeX source: [`paper/main.tex`](paper/main.tex), bibliography: [`paper/references.bib`](paper/references.bib)).
- **Benchmark & Cryptanalysis Report:** [`docs/benchmarks/REPORT.md`](docs/benchmarks/REPORT.md) (raw data: [`docs/benchmarks/summary.json`](docs/benchmarks/summary.json) and cross-ISA host logs in [`docs/benchmarks/hosts/`](docs/benchmarks/hosts/)).

> **Security Posture & Practical Applicability**
> - **`Shielded v3` (`chaos-shield` — Primary Personal/Internal File Encryption):** Composes `ChaCha20-Poly1305`, `X25519`, NIST FIPS 203 `ML-KEM-768`, RFC 9106 `Argon2id`, and keyed `BLAKE3` around `Pure-Chaos v2` via a two-way key-disjoint split-PRF combiner and a lazy outer constant-time `Poly1305` gate (inner chaotic state does not initialize until outer `Poly1305` authenticates the wire-header AAD and chunk 0). Reaches **33.46 MiB/s** (`Cascade-2map` dual-cipher) or **1,218.02 MiB/s** (`--fast-stream` end-to-end at 64 MiB). Regulated environments (FIPS, HIPAA, PCI) should use certified standard libraries.
> - **`Pure-Chaos v2` (`chaos-core` + `chaos-kem` — Research & Secondary Inner Layer, e.g. `ergodic | age`):** Standalone fixed-point chaotic and post-quantum cryptosystem with zero external cryptographic crates. `UNCRACKED` across all 9 active attack and timing harnesses, but `CnnSponge` and `cnn_kdf_memhard` have not undergone multi-year external cryptanalysis and should not serve as the sole protection for sensitive data.

## Workspace Layout (5 Crates)

All cryptographic cores (`chaos-core`, `chaos-kem`, `chaos-shield`) are deterministic pure state-transition libraries with zero I/O, clock reads, or OS RNG calls; caller entropy enters solely at the thin imperative edges (`chaos-cli`, `chaos-bench`) via `getrandom`, and secret buffers implement `ZeroizeOnDrop` / `Zeroizing`.

| Crate | Role | Key Primitives |
|---|---|---|
| `crates/chaos-core` | Standalone pure-chaos symmetric core (no `f32`/`f64`, no external crypto, no I/O) | 0-ULP division-free Q16.48 `Fp64` (bitmask `fold_symmetric`, 1-multiply Barrett `wrap_two_pi`, 5-step Q2.62 Newton-Raphson `div_pos` with 64-bit shifts, branchless `sin_cos` & `saturate_i128_to_i64`), `ChaoticMap` trait + 6 built-in maps, 512-bit `CnnSponge`, 64 KiB `STREAM`-ratcheted `AeadSession`, data-independent 64 MiB `cnn_kdf_memhard` |
| `crates/chaos-kem` | Standalone pure-chaos asymmetric KEM core (no external ECC/RSA/lattice crates) | `ChebyshevFp-3072` (RFC 3526 Group 15 safe prime with $T_q(y) \equiv 1 \pmod p$ validation), `LattesFp-256` (genus-1 Montgomery Kummer-line ladder with projective coordinate blinding), `CnnLwe-768` (sponge-driven Module-LWE PQ KEM with FO implicit rejection), `HybridChaos` & `PqHybridChaos`, PEM armor |
| `crates/chaos-shield` | Isolated **Shielded v3** hybrid composition crate | `ShieldAeadSession` (`Cascade` with lazy outer `Poly1305` gate & profile-bound keyed-`BLAKE3` subkeys `cascade-v3`/`fast-chacha-v3`; `FastChaCha` dual-PRF stream), `Shielded-Quad-KEM` (`X25519` + FIPS 203 `ML-KEM-768` + `LattesFp-256` + `CnnLwe-768`), `Shield-Dual-KDF` (sequential 64 MiB `Argon2id` + 64 MiB `cnn_kdf_memhard`), Shielded PEM armor |
| `crates/chaos-cli` | File-encryption CLI `ergodic` + `CCNN\x01` binary wire codec (`0x00..=0x0B`) | `ergodic keygen`, `encrypt`, `decrypt`, `inspect`; `Pure-Chaos v2` and `Shielded v3` modes, passphrase-armored keyfiles, 64 KiB streaming file/pipe I/O, atomic temp-file disk commit, `0o600` secret key files |
| `crates/chaos-bench` | Benchmark, statistical, cross-ISA KAT, and active cryptanalysis suite | Criterion benches, `chaos-bench` report generator (`summary.json`, CSVs, `REPORT.md`), `1 KiB–64 MiB` scaling & KDF matrix, NIST SP 800-22 suite, 2023 Python `v1` baseline, 9 active attack & timing harnesses, plus `export_attractors` and `kat_fingerprint` examples |

## Quickstart (`ergodic` CLI)

```bash
# 1. Generate a Shielded v3 Quad-Rail keypair (X25519 + ML-KEM-768 + LattesFp-256 + CnnLwe-768)
cargo run --release -p chaos-cli --bin ergodic -- keygen --kem shielded-pq \
  --passphrase-file pass.txt --kdf-mib 64 -o id_shield

# 1b. Or generate a default Pure-Chaos v2 PqHybridChaos keypair (writes id.key 0600 and id.pub)
cargo run --release -p chaos-cli --bin ergodic -- keygen -o id

# 2. Encrypt with Shielded v3 Cascade AEAD (auto-detected from TAG_PK_QUAD id_shield.pub)
cargo run --release -p chaos-cli --bin ergodic -- encrypt --recipient id_shield.pub \
  -i plaintext.bin -o secret_cascade.erg

# 2b. Encrypt with Shielded v3 Quad-KEM + Fast-Stream ChaCha20-Poly1305 (~1,218 MiB/s at 64 MiB)
cargo run --release -p chaos-cli --bin ergodic -- encrypt --recipient id_shield.pub \
  --fast-stream -i plaintext.bin -o secret_fast.erg

# 2c. Encrypt directly with Shielded v3 Dual-KDF Passphrase (Argon2id + cnn_kdf_memhard)
ERGODIC_PASS="correct horse battery staple" cargo run --release -p chaos-cli --bin ergodic -- \
  encrypt --passphrase-env ERGODIC_PASS --shielded --kdf-mib 64 -i plaintext.bin -o secret_pw.erg

# 2d. Encrypt with Pure-Chaos v2 recipient & custom map recipe
cargo run --release -p chaos-cli --bin ergodic -- encrypt --recipient id.pub \
  --maps henon,ikeda,chirikov -i plaintext.bin -o secret_pure.erg

# 3. Inspect the authenticated CCNN\x01 wire header (modes 0x00..=0x0B)
cargo run --release -p chaos-cli --bin ergodic -- inspect -i secret_cascade.erg

# 4. Decrypt (auto-dispatches Pure-Chaos v2 vs Shielded v3; atomic output on disk)
cargo run --release -p chaos-cli --bin ergodic -- decrypt --identity id_shield.key \
  --passphrase-file pass.txt -i secret_cascade.erg -o recovered.bin

# Stdin / stdout streaming pipes are supported when -i / -o are omitted:
cat plaintext.bin | cargo run --release -p chaos-cli --bin ergodic -- encrypt --recipient id_shield.pub --fast-stream \
  | cargo run --release -p chaos-cli --bin ergodic -- decrypt --identity id_shield.key --passphrase-file pass.txt > recovered.bin
```

Supported `--kem` modes: `pq-hybrid-chaos` (default), `shielded-pq`, `cnn-lwe`, `hybrid-chaos`, `chebyshev`, `lattes`, and `symmetric`.

## Three-Generation Progression & Threat Model

### Threat Model & Non-Goals (Paper Section 1.1)

`ergodic` targets offline file encryption and archival storage against four adversary classes:
1. **Active storage/network adversary:** Nonce-respecting IND-CCA2 confidentiality and online `STREAM` (OAE2) integrity over 64 KiB chunks (with atomic temp-file commit preventing partial file writes on disk), binding the full `CCNN\x01` header (`mode`, `recipe`, KEM or passphrase-KDF `capsule`, and `nonce`) as associated data.
2. **Store-now-decrypt-later quantum adversary:** Hybrid post-quantum key confidentiality via Module-LWE (`CnnLwe-768` in `v2`; FIPS 203 `ML-KEM-768` + `CnnLwe-768` in `v3`) so breaking classical DLP rails alone does not compromise session keys.
3. **Offline passphrase-cracking adversary:** Memory-hard key derivation (default 64 MiB peak RAM per guess) avoiding secret-dependent cache lookups in `v2` (`cnn_kdf_memhard`) and pairing RFC 9106 hybrid `Argon2id` (data-independent first half-pass, data-dependent thereafter) in `v3`.
4. **Local timing side-channel adversary:** Branchless, division-free hot-path `Fp64` arithmetic in `v2`, and constant-time outer `Poly1305` rejection before initializing inner chaotic AEAD state in `v3` `Cascade` mode (after KEM decapsulation or KDF key derivation).

*Trust boundary:* We assume an uncompromised host OS and honest caller randomness. Physical power/EM side channels (DPA/SPA), fault injection, traffic metadata (file size, chunk count, access timing), and long-term secret-key compromise without ephemeral exchange are out of scope (though `LattesFp-256` exposes an explicit-seed projective blinding API for callers supplying per-execution entropy).

### Generation 1 (`v1`, 2023 Python Prototype — Paper Section 2)

The 2023 floating-point `.wav` cipher (`Symmetric-Encryption-via-CNN`) is ported into `chaos-bench` alongside unhardened Chebyshev controls and broken under Attacks 1, 2, 4, and 5: `100%` known-plaintext keystream recovery and `1.0000` stereo correlation from missing nonces, undetected ciphertext bit-flipping, Bergamo `arccos`-lifting secret recovery in `1,479` iterations, and unvalidated quadratic-twist leakage modulo `18,480` in `6` queries.

### Generation 2 (`Pure-Chaos v2` — Paper Section 3)

- **0-ULP Division-Free Q16.48 `Fp64` (`chaos-core`):** Replaces IEEE-754 `f64` and hardware `idiv` with power-of-two bitmask `fold_symmetric`, single-multiply 64-bit Barrett `wrap_two_pi` ($M = \lfloor 2^{114}/P \rfloor$), 5-step Q2.62 Newton-Raphson `div_pos` using pure 64-bit shifts (eliminating variable 128-bit `shrd %cl`), and branchless degree-15/14 Maclaurin `sin_cos` and `saturate_i128_to_i64`, yielding a `13.4–14.0x` speedup over generic constant-time shift-subtract division at 64 MiB while preserving 0-ULP parity across 320,000 vectors.
- **Six-Attractor `CnnSponge`, 64 KiB `STREAM` Ratcheting, & `cnn_kdf_memhard`:** Couples 1–16 maps (`DEFAULT_RECIPE`: Hénon `0x01`, Ikeda `0x02`, Lorenz RK4 `0x03`, Tinkerbell `0x04`, odd-LSB Q0.64 Logistic `0x05`, Chirikov Standard `0x06`; `FAST_RECIPE`: Hénon + Chirikov) into a 512-bit duplex sponge (`r = 128`, `c = 384`; `PRIMER = 64`, `BLOCK = 6`, `FRAME = 8`, `FINAL = 32`). Every 64 KiB chunk carries a `+32 B` tag and `+5 B` frame header and ratchets forward to fresh key/nonce/attractor state (`corr = -0.000200` on identical zero chunks). Passphrase KDF `cnn_kdf_memhard` mixes a 64 MiB arena (`t_cost = 2`, `219.50 ms` on Alder Lake) with data-independent addressing and unwind-safe zeroization.
- **Triple-Rail Post-Quantum KEM (`PqHybridChaos`, `chaos-kem`):**
  - `ChebyshevFp-3072`: Constant-structure Montgomery ladder over RFC 3526 Group 15 safe prime $p = 2q + 1$ enforcing $2 \le y \le p - 2$ and $T_q(y) \equiv 1 \pmod p$ (rejecting both the $p + 1$ quadratic twist and the period-$2q$ antipodal set $\{-x \bmod p\}$).
  - `LattesFp-256`: Projective $(X:Z)$ ladder evaluating genus-1 Lattès rational maps on the twist-secure Montgomery curve $E: y^2 = x^3 + Ax^2 + x$ ($p_2 = 2^{256} - 189$, $A = 61{,}370$, $A_{24} = 15{,}343$, 252-bit cofactor-4 clamped scalars) with projective blinding $(r\cdot x_1 : r)$ (J. Milnor, *"On Lattès Maps"*, EMS 2006, [arXiv:math/0402147](https://arxiv.org/abs/math/0402147)).
  - `CnnLwe-768`: Module-LWE KEM over $R_q = \mathbb{Z}_{3329}[X]/(X^{256}+1)$ ($k = 3, \eta = 2$, uncompressed `1,536 B` capsule) driven exclusively by `CnnSponge`/`cnn_kdf` with Fujisaki-Okamoto IND-CCA2 implicit rejection (BKZ-624 `~2^182.2` classical / `~2^165.4` quantum Core-SVP at optimal $m = 658$; BKZ-625 `~2^182.5` / `~2^165.6` at $m = 768$).

### Generation 3 (`Shielded v3` — Paper Section 5)

- **Symmetric `Cascade` & `FastChaCha` (`ShieldAeadSession`):** Derives profile-bound subkeys (`cascade-v3` vs `fast-chacha-v3`) via keyed `BLAKE3` and `cnn_kdf`. `Cascade` (`+48 B` tags + `5 B` frame header/chunk) nests inner ratcheted `CNN-v2` inside outer `ChaCha20-Poly1305` and defers `cnn_kdf` and inner `AeadSession::new` until chunk 0's outer `Poly1305` authenticates the full wire-header AAD and chunk 0 (`25.02 us` forged 64 KiB reject vs `6,491.05 us` full decrypt on Alder Lake). `FastChaCha` (`--fast-stream`, `+16 B` tag + `5 B` frame header/chunk) keys `ChaCha20-Poly1305` with `k_chacha XOR k_chaos` (`1,268.10 MiB/s` standalone).
- **Quad-Rail Hybrid KEM (`Shielded-Quad-KEM`):** Combines `X25519` (with `was_contributory()` check), NIST FIPS 203 `ML-KEM-768`, `LattesFp-256`, and `CnnLwe-768` via a two-way key-disjoint split-PRF across three key-disjoint PRF terms: `B3_K(ss_X25519, tau_X) XOR B3_K(ss_ML-KEM, tau_M) XOR cnn_kdf(ss_chaos, tau)` (`2,432 B` PK / `2,688 B` capsule).
- **Dual Memory-Hard Passphrase KDF (`Shield-Dual-KDF`):** Runs RFC 9106 `Argon2id` (64 MiB) and `cnn_kdf_memhard` (64 MiB) sequentially (`64 MiB` peak RAM, `266.60 ms` combined on Alder Lake) and combines disjoint outputs via `BLAKE3(h_argon, s) XOR cnn_kdf(h_chaos, s)`.

## Experimental Evaluation & 9-Attack Summary

Single-threaded Rust release measurements (`rustc 1.100.1`, edition 2024) on Intel Core i7-12800H (Alder Lake, 24 MiB L3, Linux `x86_64`), plus bare-metal cross-ISA verification on Intel Core i7-8700 (Coffee Lake, 12 MiB L3, Linux `x86_64`) and Apple M4 Max (16 MiB P-L2, macOS `aarch64`, `rustc 1.99.1`).

### Asymmetric KEMs (Paper Table 1)

| Algorithm | Keygen (ms) | Encaps (ms) | Decaps (ms) | PK (B) | Capsule (B) | Quantum (Shor) |
|---|---:|---:|---:|---:|---:|---|
| `ML-KEM-768` (FIPS 203) | 0.034 | 0.039 | 0.049 | 1,184 | 1,088 | Resistant (NIST Cat. 3) |
| `Shielded-Quad-KEM` (`v3`) | 1.492 | 2.216 | 2.099 | 2,432 | 2,688 | Resistant (FIPS 203 + LWE) |
| `CnnLwe-768` (`v2`) | 1.213 | 1.272 | 1.373 | 1,184 | 1,536 | Resistant (Experimental) |
| `LattesFp-256` (`v2`) | 0.181 | 0.376 | 0.189 | 32 | 32 | Vulnerable (Classical) |
| `ChebyshevFp-3072` (`v2`) | 20.208 | 56.760 | 37.198 | 384 | 384 | Vulnerable (Classical) |
| `PqHybridChaos` (`v2`) | 20.407 | 58.259 | 39.161 | 1,600 | 1,952 | Resistant (Experimental) |
| `ECC-X25519` | 0.010 | 0.040 | 0.030 | 32 | 32 | Vulnerable (Classical) |
| `ECC-P256` | 0.091 | 0.186 | 0.093 | 33 | 33 | Vulnerable (Classical) |
| `RSA-3072` | 1,037.836 | 0.208 | 2.443 | 384 | 384 | Vulnerable (Classical) |

### End-to-End Scaling & Passphrase KDFs (Paper Tables 2–3)

| Stack | 1 KiB Enc | 1 KiB KEM% | 1 MiB Enc | 64 MiB Enc | 64 MiB Eff. | 64 MiB KEM% |
|---|---:|---:|---:|---:|---:|---:|
| `PqHybridChaos + CNN-v2-6map` | 58.32 ms | 99.81% | 141.93 ms | 5,432.4 ms | 11.78 MiB/s | 1.07% |
| `LattesFp + CNN-v2-2map` | 0.41 ms | 90.48% | 29.62 ms | 1,888.0 ms | 33.90 MiB/s | 0.02% |
| `Shielded-Quad-KEM + Cascade-2map` | 2.35 ms | 94.73% | 31.95 ms | 1,912.7 ms | 33.46 MiB/s | 0.12% |
| `Shielded-Quad-KEM + Fast-ChaCha` | 2.31 ms | 96.51% | 3.02 ms | 52.5 ms | 1,218.02 MiB/s | 4.31% |
| `RSA-3072-OAEP + AES-256-GCM` | 0.21 ms | 99.17% | 0.77 ms | 40.2 ms | 1,592.95 MiB/s | 0.53% |
| `ECC-X25519 + ChaCha20-Poly1305` | 0.04 ms | 93.22% | 0.63 ms | 40.7 ms | 1,573.65 MiB/s | 0.11% |

Memory-hard KDF latency (`t_cost = 2`, Alder Lake):
- `Argon2id`: `0.54 ms` (1 MiB) | `10.06 ms` (16 MiB) | `47.15 ms` (64 MiB)
- `cnn_kdf_memhard` (`v2`): `1.05 ms` (1 MiB) | `21.02 ms` (16 MiB) | `219.50 ms` (64 MiB)
- `Shield-Dual-KDF` (`v3`): `1.66 ms` (1 MiB) | `32.11 ms` (16 MiB) | `266.60 ms` (64 MiB)

### 3-Host Cross-Architecture Bare-Metal Evaluation (Paper Table 4)

| Metric | i7-8700 (Coffee Lake, 12 MiB L3) | i7-12800H (Alder Lake, 24 MiB L3) | Apple M4 Max (`aarch64`, 16 MiB P-L2) |
|---|---:|---:|---:|
| 9-Primitive KAT Digest (`kat_fingerprint`) | `804f4481...a23b` (match) | `804f4481...a23b` (match) | `804f4481...a23b` (cross-ISA match) |
| `CNN-v2-6map` / `2map` (64 MiB, MiB/s) | 8.38 / 23.86 | 11.92 / 34.30 | 15.79 / 41.84 |
| `Shield-Cascade-2map` / `Fast-ChaCha` (64 MiB, MiB/s) | 25.88 / 803.17 | 33.08 / 1,268.10 | 39.48 / 701.51 |
| `Shielded-Quad-KEM` Encaps / Decaps (ms) | 3.148 / 3.066 | 2.216 / 2.099 | 1.701 / 1.587 |
| `CnnLwe-768` Encaps / Decaps (ms) | 1.991 / 2.182 | 1.272 / 1.373 | 0.966 / 1.045 |
| `Shielded-Quad + Fast-ChaCha` 64 MiB E2E (MiB/s) | 772.3 | 1,218.0 | 670.6 (vs. 709.4 `X25519+ChaCha20`) |
| `cnn_kdf_memhard` 1 / 16 / 64 MiB (ms) | 1.54 / 39.41 / 252.62 | 1.05 / 21.02 / 219.50 | 0.88 / 15.62 / 155.18 |
| Attack 7 `Fp64::div_pos` $\Delta$ / Welch $t$ | `-0.010 ns` / `-1.90` (**PASS**) | `-0.002 ns` / `-0.11` (**PASS**) | `+0.002 ns` / `+0.09` (**PASS**) |
| Attack 9 64 KiB Forged vs. Full Decrypt ($\mu$s) | 27.05 vs. 8,250 (305x) | 25.02 vs. 6,491 (259x) | 30.96 vs. 4,261 (138x) |
| Attack 9 1 KiB Outer Forgery Welch $t$ | `+1.51` (**PASS**) | `-0.58` (**PASS**) | `-1.53` (**PASS**) |

### 9 Active Attacks & Hardening Audits

All 4 **Shielded v3** and 7 **Pure-Chaos v2** production modes are **`UNCRACKED`** (with Attacks 7 and 9 **`PASS`** across all three hosts), while all vulnerable control baselines are **`CRACKED — expected`**:
1. **Bergamo `f64` Chebyshev:** `arccos`-lifting recovers exact secret $a = 12{,}345$ in `1,479` iterations (`0.000` error) on the `f64` control.
2. **Quadratic Twist Pohlig-Hellman:** Unvalidated finite-field Chebyshev leaks $\pm\text{secret} \bmod 18{,}480$ in `6` queries; `ChebyshevFp-3072` rejects the twist.
3. **Scaled-Bit Asymmetric Race (`20–36b`):** Fitted $\log_2(\text{ops})/\text{bit}$ slopes of `0.4807` (`ChebyshevFp`), `0.4925` (`LattesFp`), and `0.5302` (ECC) match $O(\sqrt{p})$ generic DLP hardness.
4. **Known-Plaintext `.wav` Keystream Reuse:** `100%` recovery on 2023 `v1` (`1.0000` stereo correlation); `50.98%` random bit-match (`0.0080` stereo correlation) on `CNN-v2`.
5. **Ciphertext Malleability & Reduced-Bit Search:** `v1` is silently malleable; `v2` rejects tampering and scales as $\sim 2^{k-1}$.
6. **Reduced-Round Differential/Linear Bias & Ratcheting:** `0` rounds (`0.0078` diff / `0.5000` bias) saturates to `0.4998` diff / `0.0449` bias by `BLOCK_ROUNDS = 6`; chunk 0 vs. chunk 1 ratcheting Pearson correlation `-0.000200`.
7. **Timing Side-Channel Audit & `LattesFp` Blinding:** Broadened signed/shift-spanning `Fp64::div_pos` Welch $t$-test through shared non-inlined `eval_div_pos_batch` passes on all three hosts (`|t| <= 1.91`: `-0.11` Alder Lake, `-1.90` Coffee Lake, `+0.09` M4 Max); `LattesFp` projective blinding invariant across `16` seeds.
8. **Toy LWE vs. `CnnLwe-768`:** Short-error search cracks toy `dim=6, q=3329, eta=2` in `10,562` candidates; `CnnLwe-768` FO implicit rejection verified (`~2^182.2` classical / `~2^165.4` quantum Core-SVP at optimal $m = 658$).
9. **Shielded v3 Resilience & Lazy Outer Gate:** `Shielded-Quad-KEM` 3-of-4 compromise surviving-rail avalanche `[0.4980, 0.5034]`, low-order `X25519` rejected, FO implicit rejection verified; `Cascade` outer `Poly1305` rejects forged 64 KiB frames in `25.02 us` vs. `6,491.05 us` full decrypt (259x) without initializing inner `CNN-v2` (1 KiB forgery `|t| <= 1.53` **PASS** on all three hosts); `Shield-Dual-KDF` half-collapse avalanche `0.4955` / `0.4935`.

## Reproducibility, Paper Build, & Development

- **MSRV:** Rust **1.88** (Edition 2024).

```bash
# Run workspace tests & strict clippy
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings

# Independently verify LattesFp-256 curve/twist orders and generator
python3 scripts/verify_lattes_params.py

# Verify 9-primitive cross-ISA deterministic KAT digest (804f4481...a23b)
cargo run --release -p chaos-bench --example kat_fingerprint

# Run full benchmark + NIST SP 800-22 + 9-attack report generator
cargo run --release -p chaos-bench -- --out-dir docs/benchmarks --max-attack-bits 36

# Regenerate vector figures (Figures 1, 2, 4) and rebuild paper/main.pdf
uv run --with matplotlib --with numpy python3 paper/generate_figures.py
cd paper && make       # builds main.pdf via tectonic (or `make pdflatex`)
```

## Citation

```bibtex
@misc{pfenning2026ergodic,
  author       = {Patrick Pfenning},
  title        = {Cryptanalysis, Fixed-Point Hardening, and Post-Quantum Hybridization of Coupled Chaotic Neural Network Ciphers in Safe Rust},
  year         = {2026},
  month        = dec,
  howpublished = {\url{https://github.com/ppfenning/chaotic-cnn-crypto}}
}
```

## License

MIT — see [LICENSE](LICENSE).
