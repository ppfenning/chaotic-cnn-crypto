# chaotic-cnn-crypto

A pure-chaos Rust cryptosystem workspace combining a hardened Q16.48 fixed-point coupled chaotic neural network (CNN) symmetric AEAD with commuting finite-field chaotic-map and post-quantum lattice KEMs (`ChebyshevFp`, `LattesFp`, `HybridChaos`, `CnnLwe-768`, and default triple-rail `PqHybridChaos`).

> **Experimental / Research Cryptosystem:** This repository is a rigorous engineering and cryptanalytic study of pure-chaos cryptography (and its direct comparison against RSA, ECC, AES-256-GCM, and ChaCha20-Poly1305). Do not use it to protect production secrets where standard audited primitives are required.

## Workspace Layout (4 Crates)

| Crate | Role | Key Primitives |
|---|---|---|
| `crates/chaos-core` | Pure symmetric core (zero I/O, zero `getrandom`, zero `f32`/`f64`, zero non-chaos crypto) | Division-free `Fp64` (Q16.48 fixed-point, 128-bit shift-subtract), `ChaoticMap` trait + 6 built-in maps (`Henon`, `Ikeda`, `LorenzRk4`, `Tinkerbell`, `Logistic`, `Chirikov`), hardened 6/8-round `CnnSponge` KDF/PRF/MAC, per-chunk ratcheting 64 KiB `AeadSession`, memory-hard `cnn_kdf_memhard` |
| `crates/chaos-kem` | Pure asymmetric KEM core (zero I/O, zero `getrandom`, zero external ECC/RSA libraries) | `ChebyshevFp` (3072-bit safe-prime semigroup KEM), `LattesFp` (256-bit genus-1 Lattès rational-map KEM with projective coordinate blinding), `CnnLwe-768` (chaos-driven Module-LWE PQ KEM with FO IND-CCA2 implicit rejection), `HybridChaos` & `PqHybridChaos` combiners, plaintext & passphrase-encrypted PEM armor |
| `crates/chaos-cli` | Practical CLI binary `ergodic` + pure `CCNN\x01` binary wire codec | `ergodic keygen`, `encrypt`, `decrypt`, `inspect`; default `pq-hybrid-chaos`, `--passphrase-file`/`--passphrase-env`/`--kdf-mib` encrypted keyfiles and standalone passphrase mode, streaming 64 KiB file/pipe I/O, atomic output files, `0o600` secret key files |
| `crates/chaos-bench` | Benchmark, statistical, and active cryptanalysis suite | Criterion benchmarks, `chaos-bench` report generator (`summary.json`, CSVs, `REPORT.md`), `1 KiB – 64 MiB` throughput & end-to-end KEM+stream amortization matrix, NIST SP 800-22 battery, 2023 Python `v1` comparison, 8 executable attack & hardening audit harnesses |

## Architecture & Hardening Highlights

1. **Pure Core / Thin Edge Discipline:** `chaos-core` and `chaos-kem` are 100% deterministic pure cores—all OS entropy (seeds, ephemeral KEM entropy, 192-bit nonces, KDF salts) is sampled exclusively at the thin imperative edges (`chaos-cli`, `chaos-bench`) via `getrandom` and passed in as immutable byte arrays. All secret buffers implement `ZeroizeOnDrop` / `Zeroizing`.
2. **Hardened Symmetric Payload AEAD & Memory-Hard KDF (`chaos-core`):**
   - **Division-Free `Fp64`:** Runtime `Fp64::div_pos`, `fold_symmetric`, and `wrap_two_pi` eliminate CPU `/` and `%` (`idiv`) instructions via a fixed 128-iteration bitwise shift-subtract `const fn` loop.
   - **Hardened Diffusion & Per-Chunk Ratcheting:** `CnnSponge` runs `BLOCK_ROUNDS = 6` and `FRAME_ROUNDS = 8` across a caller-selected recipe of 1–16 chaotic maps (default 6-map `DEFAULT_RECIPE` or fast 2-map `FAST_RECIPE`). After every 64 KiB `STREAM` chunk, `AeadSession` ratchets forward to a fresh 32-byte subkey, 24-byte nonce, and freshly seeded sponge for forward security and cross-chunk independence (`corr = -0.0002` across identical zero chunks).
   - **Memory-Hard Passphrase KDF (`cnn_kdf_memhard`):** Argon2i-style data-independent chaotic arena mixing (`DEFAULT_INTERACTIVE = 64 MiB, t_cost = 2`, ~235.2 ms; `16 MiB` ~23.7 ms; `1 MiB` ~1.7 ms) with full arena zeroization before return.
3. **Triple-Rail Post-Quantum Pure-Chaos KEM (`chaos-kem`):**
   - **Rail 1 (`ChebyshevFp-3072`):** Constant-structure 3072-bit Montgomery ladder over RFC 3526 Group 15 safe prime $p = 2q + 1$, with strict prime-order-$q$ subgroup validation ($2 \le y \le p - 2$ and $T_q(y) \equiv 1 \pmod p$) rejecting both the $p + 1$ quadratic twist and the $p - x$ order-$2q$ coset.
   - **Rail 2 (`LattesFp-256`):** Constant-structure 256-bit projective $(X : Z)$ Lattès rational-map ladder over $p_2 = 2^{256} - 189$, $A = 61370$, $A_{24} = 15343$ (255-bit prime main order $n_2$, 254-bit prime twist order $n_1$, cofactor-clamped scalars), hardened with **projective coordinate blinding** (`lattes_eval_u256_blinded`) that randomizes every intermediate coordinate `(r*x : r)` while preserving identical affine outputs. Independently verifiable via `scripts/verify_lattes_params.py`.
   - **Mathematical Citation (`LattesFp`):** For the algebraic correspondence between genus-1 Lattès rational dynamics on $\mathbb{P}^1$ and elliptic torus quotients, see J. Milnor, *"On Lattès Maps"*, in *Dynamics on the Riemann Sphere: A Bodil Branner Festschrift* (eds. P. Hjorth & C. L. Petersen), European Mathematical Society, 2006, pp. 9–43 ([arXiv:math/0402147](https://arxiv.org/abs/math/0402147)).
   - **Rail 3 (`CnnLwe-768`):** Post-quantum Module-LWE KEM ($n = 256, k = 3, q = 3329, \eta = 2$, constant-time Barrett reduction, `1184 B` PK / `1536 B` capsule) driven 100% by `CnnSponge` / `cnn_kdf`, with constant-time Fujisaki-Okamoto IND-CCA2 re-encryption and implicit rejection (~$2^{182.5}$ classical / ~$2^{165.6}$ quantum Core-SVP work).
   - **`PqHybridChaos` (default):** Combines all 3 rails (`1600 B` PK, `1952 B` capsule) via `cnn_kdf(b"PQ-TRIPLE-CHAOS-V1", ...)`, delivering both classical (`>= 128-bit`) and quantum/Shor-resistant (`~165.6-bit` Core-SVP) security.

## CLI Usage (`ergodic`)

```bash
# 1. Generate a default PqHybridChaos keypair (writes id.key with 0600 permissions and id.pub)
cargo run --release -p chaos-cli --bin ergodic -- keygen -o id

# 1b. Optional: passphrase-encrypt the secret key at rest (CHAOS ENCRYPTED SECRET KEY, 64 MiB KDF)
cargo run --release -p chaos-cli --bin ergodic -- keygen --kem pq-hybrid-chaos \
  --passphrase-file pass.txt --kdf-mib 64 -o id_enc

# 2. Encrypt a file for a recipient with a custom map recipe
cargo run --release -p chaos-cli --bin ergodic -- encrypt --recipient id.pub \
  --maps henon,ikeda,chirikov -i plaintext.bin -o secret.erg

# 2b. Or encrypt directly with a passphrase (keyfile-free WireMode::Passphrase)
ERGODIC_PASS="correct horse battery staple" cargo run --release -p chaos-cli --bin ergodic -- \
  encrypt --passphrase-env ERGODIC_PASS --kdf-mib 64 -i plaintext.bin -o secret_pw.erg

# 3. Inspect the authenticated CCNN v1 wire header (shows KEM mode or KDF MiB/passes)
cargo run --release -p chaos-cli --bin ergodic -- inspect -i secret.erg

# 4. Decrypt (atomic output; tampered/truncated/trailing files leave no output file)
cargo run --release -p chaos-cli --bin ergodic -- decrypt --identity id.key \
  -i secret.erg -o recovered.bin

# 4b. Decrypt with a passphrase-protected secret key (or standalone passphrase file)
cargo run --release -p chaos-cli --bin ergodic -- decrypt --identity id_enc.key \
  --passphrase-file pass.txt -i secret.erg -o recovered.bin

# Stdin / stdout streaming pipes are also supported when -i / -o are omitted:
cat plaintext.bin | cargo run --release -p chaos-cli --bin ergodic -- encrypt --recipient id.pub \
  | cargo run --release -p chaos-cli --bin ergodic -- decrypt --identity id.key > recovered.bin
```

Supported `--kem` modes: `pq-hybrid-chaos` (default), `cnn-lwe`, `hybrid-chaos`, `chebyshev`, `lattes`, and `symmetric`.

## Benchmarks & Cryptanalysis Summary (`docs/benchmarks/REPORT.md`)

From the latest release run (`cargo run --release -p chaos-bench -- --out-dir docs/benchmarks --max-attack-bits 36`):

- **Executive Security Verdict:** All 7 `ergodic` production modes (`PqHybridChaos`, `CnnLwe-768`, `HybridChaos`, `ChebyshevFp-3072`, `LattesFp-256`, `CNN-v2-Ratcheted`, `MemHard-KDF`) are **`UNCRACKED`** across Attacks 1–8 (with an explicit **`WARN`** on `CNN-v2-Ratcheted` for Attack 7 `Fp64::div_pos` timing: `pass = false`, Welch `t = -47.03`, due to LLVM 128-bit cmov lowering); all vulnerable control baselines (`Float64-Chebyshev`, `Unvalidated-Chebyshev`, `2023-Python-v1`, `Toy 8–36b`, `Toy LWE dim=6`) are **`CRACKED — expected`**.
- **Asymmetric KEMs:** `LattesFp` (`1.51 ms` keygen / `3.16 ms` encaps / `1.64 ms` decaps), `CnnLwe-768` (`13.31 ms` / `13.01 ms` / `13.17 ms`), `PqHybridChaos` (`40.40 ms` / `84.79 ms` / `58.04 ms`).
- **End-to-End File Scaling (`1 KiB – 64 MiB`, KEM + Stream Amortization):**
  - At **`1 KiB`**, KEM setup dominates (`PqHybridChaos + CNN-v2-6map`: `86.32 ms`, `98.21%` KEM share; `LattesFp + CNN-v2-2map`: `3.71 ms`, `86.22%` KEM share).
  - At **`1 MiB`**, KEM amortizes sharply (`PqHybridChaos + CNN-v2-6map`: `1.26 s`, `6.72%` KEM share; `LattesFp + CNN-v2-2map`: `394 ms`, `0.80%` KEM share).
  - At **`64 MiB`**, streaming AEAD dominates (`PqHybridChaos + CNN-v2-6map`: `75.20 s`, `0.85 MiB/s`, `0.11%` KEM share; `LattesFp + CNN-v2-2map`: `25.04 s`, `2.56 MiB/s`, `0.01%` KEM share; vs `RSA-3072 + AES-256-GCM` `52.07 ms`, `1229.23 MiB/s` and `X25519 + ChaCha20-Poly1305` `51.59 ms`, `1240.49 MiB/s`).
- **8 Active Attacks & Hardening Audits:**
  1. **Bergamo `f64` Chebyshev** (`arccos`-lifting breaks `f64` control in 1479 iters).
  2. **Quadratic Twist Pohlig-Hellman** (leaks unvalidated oracle mod `18480`; `ChebyshevFp` rejects twist).
  3. **Scaled-Bit Asymmetric Race (`20–36b`)** (matches $O(\sqrt{p})$ BSGS / Pollard-Brent slopes).
  4. **Known-Plaintext `.wav` Keystream Reuse** (`100%` recovery on 2023 `v1`; `50.98%` random on `CNN v2`).
  5. **Ciphertext Malleability & Reduced-Bit Brute Force** (`v1` malleable; `v2` rejects tamper and scales at `~2^(k-1)`).
  6. **Reduced-Round CNN Differential/Linear Bias & Key Ratcheting** (`0` rounds: `0.0078` diff / `0.5000` bias -> `6` rounds: `0.4998` diff / `0.0449` bias; chunk 0 vs chunk 1 ratcheting Pearson corr `-0.000200`).
  7. **Timing Side-Channel Audit & `LattesFp` Blinding** (`Fp64::div_pos` Welch's t-test: **`WARN`**, `pass = false`, Welch `t = -47.0292`, `175.38 ns` sparse vs `195.64 ns` dense due to LLVM `X86CmovConverter` lowering 128-bit `const fn` selects; `LattesFp` projective blinding `invariant = true` across 16 distinct seeds).
  8. **Toy LWE vs Production `CnnLwe-768`** (cracks `dim=6, q=3329, eta=2` in `10562` candidates; verifies `CnnLwe-768` FO IND-CCA2 implicit rejection and `2^182.5` classical / `2^165.6` quantum Core-SVP work).

```bash
# Verify LattesFp field prime, A24, prime subgroup/twist orders, generator, and commutativity vector
python3 scripts/verify_lattes_params.py

# Run the full benchmark + NIST SP 800-22 + 8-attack report generator
cargo run --release -p chaos-bench -- --out-dir docs/benchmarks --max-attack-bits 36

# Run Criterion microbenchmarks
cargo bench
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
