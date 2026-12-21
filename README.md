# chaotic-cnn-crypto

A Rust cryptosystem workspace combining a 100% pure-chaos core (`chaos-core` + `chaos-kem`) with an opt-in **Ergodic Shielded v3** defense-in-depth composition crate (`chaos-shield`) that layers audited standard primitives (`ChaCha20-Poly1305`, `X25519`, FIPS 203 `ML-KEM-768`, RFC 9106 `Argon2id`, `BLAKE3`) around the pure-chaos primitives without adding a single non-chaos dependency to `chaos-core` or `chaos-kem`.

> **Experimental / Research Cryptosystem:** Pure-chaos modes (`chaos-core` / `chaos-kem`) are a rigorous engineering and cryptanalytic study of chaotic cryptography. Shielded v3 modes (`chaos-shield`) provide standard-backed defense-in-depth (`ChaCha20-Poly1305` outer CT gate, `X25519 + ML-KEM-768` rails, `Argon2id` KDF half), though the codebase has not undergone an external third-party security audit.

## Workspace Layout (5 Crates)

| Crate | Role | Key Primitives |
|---|---|---|
| `crates/chaos-core` | 100% pure-chaos symmetric core (zero I/O, zero `getrandom`, zero `f32`/`f64`, zero non-chaos crypto) | Division-free `Fp64` (Q16.48 fixed-point: power-of-two bitmask `fold_symmetric`, 1-multiply Barrett `wrap_two_pi`, 5-step Q2.62 Newton-Raphson `div_pos`), `ChaoticMap` trait + 6 built-in maps (`Henon`, `Ikeda`, `LorenzRk4`, `Tinkerbell`, `Logistic`, `Chirikov`), hardened 6/8-round `CnnSponge` KDF/PRF/MAC, per-chunk ratcheting 64 KiB `AeadSession`, memory-hard `cnn_kdf_memhard` |
| `crates/chaos-kem` | 100% pure-chaos asymmetric KEM core (zero I/O, zero `getrandom`, zero external ECC/RSA/ML-KEM libraries) | `ChebyshevFp` (3072-bit safe-prime semigroup KEM), `LattesFp` (256-bit genus-1 Lattès rational-map KEM with projective coordinate blinding), `CnnLwe-768` (chaos-driven Module-LWE PQ KEM with FO IND-CCA2 implicit rejection), `HybridChaos` & `PqHybridChaos` combiners, plaintext & passphrase-encrypted PEM armor |
| `crates/chaos-shield` | Pure **Shielded v3** composition crate (zero I/O, zero `getrandom`, keeps `chaos-core`/`chaos-kem` 100% pure-chaos) | **Pillar 1:** `ShieldAeadSession` (`Cascade` outer `ChaCha20-Poly1305` + inner `CNN-v2`, `FastChaCha` dual-PRF stream); **Pillar 2:** `QuadPublicKey`/`QuadSecretKey` 4-rail KEM (`X25519 + ML-KEM-768 + LattesFp + CnnLwe-768`); **Pillar 3:** `shield_kdf_passphrase` dual memory-hard KDF (`Argon2id + cnn_kdf_memhard`); Shielded PEM armor (`TAG_PK_QUAD`, `TAG_SK_QUAD`, `TAG_ENC_SK_QUAD`) |
| `crates/chaos-cli` | Practical CLI binary `ergodic` + pure `CCNN\x01` binary wire codec (`0x00..=0x0B`) | `ergodic keygen`, `encrypt`, `decrypt`, `inspect`; pure-chaos (`pq-hybrid-chaos` default) and Shielded v3 (`--kem shielded-pq`, `--shielded`, `--fast-stream`) modes, passphrase-encrypted keyfiles, streaming 64 KiB file/pipe I/O, atomic output files, `0o600` secret key files |
| `crates/chaos-bench` | Benchmark, statistical, and active cryptanalysis suite | Criterion benchmarks, `chaos-bench` report generator (`summary.json`, CSVs, `REPORT.md`), `1 KiB – 64 MiB` throughput & end-to-end KEM+stream amortization matrix, `Argon2id` vs `cnn_kdf_memhard` vs `Shield-Dual-KDF`, NIST SP 800-22 battery, 2023 Python `v1` comparison, 9 executable attack & hardening audit harnesses |

## Architecture & Hardening Highlights

1. **Pure Core / Thin Edge Discipline:** `chaos-core`, `chaos-kem`, and `chaos-shield` are 100% deterministic pure cores—all OS entropy (seeds, ephemeral KEM entropy, 192-bit nonces, KDF salts) is sampled exclusively at the thin imperative edges (`chaos-cli`, `chaos-bench`) via `getrandom` and passed in as immutable byte arrays. All secret buffers implement `ZeroizeOnDrop` / `Zeroizing`.
2. **Hardened Pure-Chaos Symmetric AEAD & Memory-Hard KDF (`chaos-core`):**
   - **Division-Free `Fp64`:** Runtime `Fp64::div_pos`, `fold_symmetric`, and `wrap_two_pi` eliminate CPU `/` and `%` (`idiv`) instructions via power-of-two bitmasking, single-multiply 64-bit Barrett reduction (`floor(2^114 / 2π)`), and 5 unrolled Q2.62 Newton-Raphson reciprocal multiplies with fixed masked adjustments (0-ULP exact parity).
   - **Hardened Diffusion & Per-Chunk Ratcheting:** `CnnSponge` runs `BLOCK_ROUNDS = 6` and `FRAME_ROUNDS = 8` across a caller-selected recipe of 1–16 chaotic maps (default 6-map `DEFAULT_RECIPE` or fast 2-map `FAST_RECIPE`). After every 64 KiB `STREAM` chunk, `AeadSession` ratchets forward to a fresh 32-byte subkey, 24-byte nonce, and freshly seeded sponge for forward security and cross-chunk independence (`corr = -0.000200` across identical zero chunks).
   - **Memory-Hard Passphrase KDF (`cnn_kdf_memhard`):** Argon2i-style data-independent chaotic arena mixing (`DEFAULT_INTERACTIVE = 64 MiB, t_cost = 2`, `219.50 ms`; `16 MiB` `21.02 ms`; `1 MiB` `1.05 ms`) with full arena zeroization before return.
3. **Triple-Rail Post-Quantum Pure-Chaos KEM (`chaos-kem`):**
   - **Rail 1 (`ChebyshevFp-3072`):** Constant-structure 3072-bit Montgomery ladder over RFC 3526 Group 15 safe prime $p = 2q + 1$, with strict prime-order-$q$ subgroup validation ($2 \le y \le p - 2$ and $T_q(y) \equiv 1 \pmod p$) rejecting both the $p + 1$ quadratic twist and the $p - x$ order-$2q$ coset.
   - **Rail 2 (`LattesFp-256`):** Constant-structure 256-bit projective $(X : Z)$ Lattès rational-map ladder over $p_2 = 2^{256} - 189$, $A = 61370$, $A_{24} = 15343$ (255-bit prime main order $n_2$, 254-bit prime twist order $n_1$, cofactor-clamped scalars), hardened with **projective coordinate blinding** (`lattes_eval_u256_blinded`) that randomizes every intermediate coordinate `(r*x : r)` while preserving identical affine outputs. Independently verifiable via `scripts/verify_lattes_params.py`.
   - **Mathematical Citation (`LattesFp`):** For the algebraic correspondence between genus-1 Lattès rational dynamics on $\mathbb{P}^1$ and elliptic torus quotients, see J. Milnor, *"On Lattès Maps"*, in *Dynamics on the Riemann Sphere: A Bodil Branner Festschrift* (eds. P. Hjorth & C. L. Petersen), European Mathematical Society, 2006, pp. 9–43 ([arXiv:math/0402147](https://arxiv.org/abs/math/0402147)).
   - **Rail 3 (`CnnLwe-768`):** Post-quantum Module-LWE KEM ($n = 256, k = 3, q = 3329, \eta = 2$, constant-time Barrett reduction, `1184 B` PK / `1536 B` capsule) driven 100% by `CnnSponge` / `cnn_kdf`, with constant-time Fujisaki-Okamoto IND-CCA2 re-encryption and implicit rejection (~$2^{182.5}$ classical / ~$2^{165.6}$ quantum Core-SVP work).
   - **`PqHybridChaos` (default):** Combines all 3 rails (`1600 B` PK, `1952 B` capsule) via `cnn_kdf(b"PQ-TRIPLE-CHAOS-V1", ...)`, delivering both classical (`>= 128-bit`) and quantum/Shor-resistant (`~165.6-bit` Core-SVP) security.
4. **Ergodic Shielded v3 Defense-in-Depth (`chaos-shield`):**
   - **Pillar 1 — Symmetric Cascade & Fast-Stream AEAD:** `ShieldStreamProfile::Cascade` wraps inner `CNN-v2` inside an outer constant-time `ChaCha20-Poly1305` STREAM layer (`+48 B`/chunk), verifying Poly1305 **before** `CNN-v2` executes (`18.58 us` forged reject vs `5252.75 us` full 64 KiB decrypt; Welch `t = -1.7951`, **PASS**). `ShieldStreamProfile::FastChaCha` uses `ChaCha20-Poly1305` keyed by `k_chacha XOR k_chaos` (`+16 B`/chunk) at `1268.10 MiB/s`.
   - **Pillar 2 — Quad-Rail Hybrid KEM (`Shielded-Quad-KEM`):** Combines `X25519` + FIPS 203 `ML-KEM-768` + `LattesFp-256` + `CnnLwe-768` (`2432 B` PK / `2688 B` capsule, `1.49 ms` keygen / `2.22 ms` encaps / `2.10 ms` decaps) via `BLAKE3 XOR cnn_kdf`, surviving full compromise of any 3 of its 4 rails.
   - **Pillar 3 — Dual Memory-Hard Passphrase KDF (`Shield-Dual-KDF`):** Runs independent `Argon2id` (`47.15 ms` at 64 MiB) and `cnn_kdf_memhard` (`219.50 ms` at 64 MiB) derivations (`266.60 ms` combined) and merges via `BLAKE3 XOR cnn_kdf`.

## CLI Usage (`ergodic`)

```bash
# 1. Generate a default Pure-Chaos PqHybridChaos keypair (writes id.key 0600 and id.pub)
cargo run --release -p chaos-cli --bin ergodic -- keygen -o id

# 1b. Generate a Shielded v3 Quad-Rail keypair (X25519 + ML-KEM-768 + LattesFp + CnnLwe-768)
cargo run --release -p chaos-cli --bin ergodic -- keygen --kem shielded-pq \
  --passphrase-file pass.txt --kdf-mib 64 -o id_shield

# 2. Encrypt with Shielded v3 Cascade AEAD (auto-detected from TAG_PK_QUAD id_shield.pub)
cargo run --release -p chaos-cli --bin ergodic -- encrypt --recipient id_shield.pub \
  -i plaintext.bin -o secret_cascade.erg

# 2b. Encrypt with Shielded v3 Quad-KEM + Fast-Stream ChaCha20-Poly1305 (~1218 MiB/s at 64 MiB)
cargo run --release -p chaos-cli --bin ergodic -- encrypt --recipient id_shield.pub \
  --fast-stream -i plaintext.bin -o secret_fast.erg

# 2c. Encrypt directly with Shielded v3 Dual-KDF Passphrase (Argon2id + cnn_kdf_memhard)
ERGODIC_PASS="correct horse battery staple" cargo run --release -p chaos-cli --bin ergodic -- \
  encrypt --passphrase-env ERGODIC_PASS --shielded --kdf-mib 64 -i plaintext.bin -o secret_pw.erg

# 2d. Encrypt with Pure-Chaos recipient & custom map recipe
cargo run --release -p chaos-cli --bin ergodic -- encrypt --recipient id.pub \
  --maps henon,ikeda,chirikov -i plaintext.bin -o secret_pure.erg

# 3. Inspect the authenticated CCNN v1 wire header (modes 0x00..=0x0B)
cargo run --release -p chaos-cli --bin ergodic -- inspect -i secret_cascade.erg

# 4. Decrypt (auto-dispatches Pure-Chaos vs Shielded v3; atomic output on failure)
cargo run --release -p chaos-cli --bin ergodic -- decrypt --identity id_shield.key \
  --passphrase-file pass.txt -i secret_cascade.erg -o recovered.bin

# Stdin / stdout streaming pipes are also supported when -i / -o are omitted:
cat plaintext.bin | cargo run --release -p chaos-cli --bin ergodic -- encrypt --recipient id_shield.pub --fast-stream \
  | cargo run --release -p chaos-cli --bin ergodic -- decrypt --identity id_shield.key --passphrase-file pass.txt > recovered.bin
```

Supported `--kem` modes: `pq-hybrid-chaos` (default), `shielded-pq`, `cnn-lwe`, `hybrid-chaos`, `chebyshev`, `lattes`, and `symmetric`.

## Benchmarks & Cryptanalysis Summary (`docs/benchmarks/REPORT.md`)

From the latest release run (`cargo run --release -p chaos-bench -- --out-dir docs/benchmarks --max-attack-bits 36`):

- **Executive Security Verdict:** All 4 **Shielded v3** modes (`Shielded-Quad-KEM`, `Shield-Cascade-AEAD` with Attack 9 outer Poly1305 CT gate **PASS** Welch `t = -1.80`, `Shield-Fast-ChaCha`, `Shield-Dual-KDF`) and all 7 **Pure-Chaos v2** production modes (`PqHybridChaos`, `CnnLwe-768`, `HybridChaos`, `ChebyshevFp-3072`, `LattesFp-256`, `CNN-v2-Ratcheted` with explicit Attack 7 `Fp64::div_pos` **WARN** Welch `t = -36.52`, `MemHard-KDF`) are **`UNCRACKED`** across Attacks 1–9; all vulnerable control baselines (`Float64-Chebyshev`, `Unvalidated-Chebyshev`, `2023-Python-v1`, `Toy 8–36b`, `Toy LWE dim=6`) are **`CRACKED — expected`**.
- **Asymmetric KEMs (Pure-Chaos vs Shielded v3 vs Standard):**
  - `ML-KEM-768` (FIPS 203): `0.034 ms` keygen / `0.039 ms` encaps / `0.049 ms` decaps (`1184 B` PK / `1088 B` capsule).
  - `Shielded-Quad-KEM` (`X25519 + ML-KEM-768 + LattesFp + CnnLwe-768`): `1.492 ms` / `2.216 ms` / `2.099 ms` (`2432 B` PK / `2688 B` capsule).
  - `LattesFp`: `0.181 ms` / `0.376 ms` / `0.189 ms`; `CnnLwe-768`: `1.213 ms` / `1.272 ms` / `1.373 ms`; `PqHybridChaos`: `20.407 ms` / `58.259 ms` / `39.161 ms`.
- **Symmetric & Cascade AEAD Throughput (at `64 MiB`):**
  - `AES-256-GCM`: `1601.92 MiB/s` (`39.952 ms`) | `ChaCha20-Poly1305`: `1565.82 MiB/s` (`40.873 ms`)
  - `Shield-Fast-ChaCha`: `1268.10 MiB/s` (`50.469 ms`)
  - `CNN-v2-2map`: `34.30 MiB/s` (`1865.679 ms`, `2.2x–11.3x` faster than 2023 Python `v1`) | `Shield-Cascade-2map`: `33.08 MiB/s` (`1934.704 ms`)
  - `CNN-v2-6map`: `11.92 MiB/s` (`5367.655 ms`) | `Shield-Cascade-6map`: `11.72 MiB/s` (`5462.937 ms`)
- **Memory-Hard Passphrase KDF (`t_cost = 2`):**
  - `1 MiB`: `Argon2id` `0.54 ms` | `cnn_kdf_memhard` `1.05 ms` | `Shield-Dual-KDF` `1.66 ms`
  - `16 MiB`: `Argon2id` `10.06 ms` | `cnn_kdf_memhard` `21.02 ms` | `Shield-Dual-KDF` `32.11 ms`
  - `64 MiB`: `Argon2id` `47.15 ms` | `cnn_kdf_memhard` `219.50 ms` | `Shield-Dual-KDF` `266.60 ms`
- **End-to-End File Scaling (`1 KiB – 64 MiB`, KEM + Stream Amortization):**
  - At **`1 KiB`**, KEM setup dominates (`Shielded-Quad-KEM + Shield-Fast-ChaCha`: `2.311 ms`, `96.51%` KEM share; `Shielded-Quad-KEM + Shield-Cascade-2map`: `2.346 ms`, `94.73%` KEM share; `PqHybridChaos + CNN-v2-6map`: `58.320 ms`, `99.81%` KEM share).
  - At **`1 MiB`**, `Shielded-Quad-KEM + Shield-Fast-ChaCha` reaches `331.16 MiB/s` (`3.020 ms`), `Shielded-Quad-KEM + Shield-Cascade-2map` runs in `31.952 ms` (`31.30 MiB/s`), and `PqHybridChaos + CNN-v2-6map` runs in `141.932 ms` (`7.05 MiB/s`).
  - At **`64 MiB`**, `Shielded-Quad-KEM + Shield-Fast-ChaCha` achieves **`1218.02 MiB/s`** (`52.544 ms` enc / `63.106 ms` dec, `4.31%` KEM share), vs `Shielded-Quad-KEM + Shield-Cascade-2map` (`1912.683 ms`, `33.46 MiB/s`, `0.12%` KEM share), `PqHybridChaos + CNN-v2-6map` (`5432.401 ms`, `11.78 MiB/s`, `1.07%` KEM share), `RSA-3072 + AES-256-GCM` (`40.177 ms`, `1592.95 MiB/s`), and `X25519 + ChaCha20-Poly1305` (`40.670 ms`, `1573.65 MiB/s`).
- **9 Active Attacks & Hardening Audits:**
  1. **Bergamo `f64` Chebyshev** (`arccos`-lifting breaks `f64` control in `1479` iters).
  2. **Quadratic Twist Pohlig-Hellman** (leaks unvalidated oracle mod `18480` in `6` queries; `ChebyshevFp` rejects twist).
  3. **Scaled-Bit Asymmetric Race (`20–36b`)** (matches $O(\sqrt{p})$ BSGS / Pollard-Brent slopes).
  4. **Known-Plaintext `.wav` Keystream Reuse** (`100%` recovery on 2023 `v1`; `50.98%` random on `CNN v2`).
  5. **Ciphertext Malleability & Reduced-Bit Brute Force** (`v1` malleable; `v2` rejects tamper and scales at `~2^(k-1)`).
  6. **Reduced-Round CNN Differential/Linear Bias & Key Ratcheting** (`0` rounds: `0.0078` diff / `0.5000` bias -> `6` rounds: `0.4998` diff / `0.0449` bias; chunk 0 vs chunk 1 ratcheting Pearson corr `-0.000200`).
  7. **Timing Side-Channel Audit & `LattesFp` Blinding** (`Fp64::div_pos` Welch's t-test: **`WARN`**, `pass = false`, Welch `t = -36.5245`, `13.54 ns` sparse vs `13.68 ns` dense — `0.14 ns` gap after Newton-Raphson speedup, with residual sub-nanosecond LLVM lowering variance without `unsafe` asm; `LattesFp` projective blinding `invariant = true` across `16` distinct seeds).
  8. **Toy LWE vs Production `CnnLwe-768`** (cracks `dim=6, q=3329, eta=2` in `10562` candidates; verifies `CnnLwe-768` FO IND-CCA2 implicit rejection and `2^182.5` classical / `2^165.6` quantum Core-SVP work).
  9. **Shielded v3 Resilience & Outer Constant-Time Forgery Gate** (`Quad-KEM` 3-of-4 compromise avalanche `[0.4958, 0.5018]`, low-order X25519 rejected = `true`, ML-KEM/CnnLwe FO implicit rejection = `true`; `Cascade` outer Poly1305 rejects 64 KiB forgeries in `18.58 us` vs `5252.75 us` full decrypt, Welch `t = -1.7951` **PASS** = `true`; `Dual-KDF` half-collapse avalanche `0.4955` Argon2id-only / `0.4935` chaos-only, verified = `true`).

```bash
# Verify LattesFp field prime, A24, prime subgroup/twist orders, generator, and commutativity vector
python3 scripts/verify_lattes_params.py

# Run the full benchmark + NIST SP 800-22 + 9-attack report generator
cargo run --release -p chaos-bench -- --out-dir docs/benchmarks --max-attack-bits 36

# Run Criterion microbenchmarks
cargo bench
```

## Preliminary Paper (`paper/`)

A preliminary LaTeX manuscript documenting the full `v1` (2023 Python audio chaos) $\to$ `Pure-Chaos v2` $\to$ `Shielded v3` progression, 0-ULP division-free `Fp64` optimization, and 9-attack cryptanalytic & side-channel evaluation lives in [`paper/main.tex`](paper/main.tex) (bibliography: [`paper/references.bib`](paper/references.bib), compiled PDF: [`paper/main.pdf`](paper/main.pdf)):

```bash
cd paper && make       # builds main.pdf via tectonic (or `make pdflatex` for TeXLive/Overleaf)
```

## Development & MSRV

- **MSRV:** Rust **1.88** (Edition 2024).

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo bench --no-run
```

## License

MIT — see [LICENSE](LICENSE).
