# chaotic-cnn-crypto

A pure-chaos Rust cryptosystem workspace combining deterministic Q16.48 fixed-point coupled chaotic neural network (CNN) symmetric AEAD with commuting finite-field chaotic-map public/private KEMs (`ChebyshevFp`, `LattesFp`, and `HybridChaos`).

> **Experimental / Research Cryptosystem:** This repository is a rigorous engineering and cryptanalytic study of pure-chaos cryptography (and its direct comparison against RSA, ECC, AES-256-GCM, and ChaCha20-Poly1305). Do not use it to protect production secrets where standard audited primitives are required.

## Workspace Layout (4 Crates)

| Crate | Role | Key Primitives |
|---|---|---|
| `crates/chaos-core` | Pure symmetric core (zero I/O, zero `getrandom`, zero `f32`/`f64`, zero non-chaos crypto) | `Fp64` (Q16.48 fixed-point), `ChaoticMap` trait + 6 built-in maps (`Henon`, `Ikeda`, `LorenzRk4`, `Tinkerbell`, `Logistic`, `Chirikov`), `CnnSponge` KDF/PRF/MAC, 64 KiB streaming `AeadSession` |
| `crates/chaos-kem` | Pure asymmetric KEM core (zero I/O, zero `getrandom`, zero external ECC/RSA libraries) | `ChebyshevFp` (3072-bit safe-prime semigroup KEM), `LattesFp` (256-bit genus-1 Lattès rational-map KEM), `HybridChaos` dual-rail combiner, checksummed PEM armor |
| `crates/chaos-cli` | Practical CLI binary `ergodic` + pure `CCNN\x01` binary wire codec | `ergodic keygen`, `encrypt`, `decrypt`, `inspect`; streaming 64 KiB file/pipe I/O, atomic output files, `0o600` secret key files |
| `crates/chaos-bench` | Benchmark, statistical, and active cryptanalysis suite | Criterion benchmarks, `chaos-bench` report generator (`summary.json`, CSVs, `REPORT.md`), NIST SP 800-22 battery, 2023 Python `v1` comparison, 5 executable attack harnesses |

## Architecture Overview

1. **Pure Core / Thin Edge Discipline:** `chaos-core` and `chaos-kem` are 100% deterministic pure cores—all OS entropy (seeds, ephemeral KEM entropy, 192-bit nonces) is sampled exclusively at the thin imperative edges (`chaos-cli`, `chaos-bench`) via `getrandom` and passed in as immutable byte arrays.
2. **Symmetric Payload AEAD (`chaos-core`):** Composes an arbitrary caller-selected recipe of 1–16 chaotic maps (default 6-map `DEFAULT_RECIPE` or fast 2-map `FAST_RECIPE`) inside a 16-neuron coupled CNN sponge with keyed synaptic mixing, Aihara nonlinear activation, 64 KiB `STREAM` chunk framing, domain-separated tags, and constant-time MAC verification (`subtle::ConstantTimeEq`).
3. **Dual-Rail Pure-Chaos KEM (`chaos-kem`):**
   - **Rail 1 (`ChebyshevFp`):** Constant-structure 3072-bit Montgomery ladder over RFC 3526 Group 15 safe prime $p = 2q + 1$, with strict prime-order-$q$ subgroup validation ($2 \le y \le p - 2$ and $T_q(y) \equiv 1 \pmod p$) rejecting both the $p + 1$ quadratic twist and the $p - x$ order-$2q$ coset.
   - **Rail 2 (`LattesFp`):** Constant-structure 256-bit projective $(X : Z)$ Lattès rational-map ladder over $p_2 = 2^{256} - 189$, $A = 61370$, $A_{24} = 15343$ (255-bit prime main order $n_2$, 254-bit prime twist order $n_1$, cofactor-clamped scalars). Independently verifiable via `scripts/verify_lattes_params.py`.
   - **Mathematical Citation (`LattesFp`):** For the algebraic correspondence between genus-1 Lattès rational dynamics on $\mathbb{P}^1$ and elliptic torus quotients, see J. Milnor, *"On Lattès Maps"*, in *Dynamics on the Riemann Sphere: A Bodil Branner Festschrift* (eds. P. Hjorth & C. L. Petersen), European Mathematical Society, 2006, pp. 9–43 ([arXiv:math/0402147](https://arxiv.org/abs/math/0402147)).
   - **`HybridChaos` (default):** Runs both rails in parallel and combines public keys, capsules, and shared secrets through `cnn_kdf`.

## CLI Usage (`ergodic`)

```bash
# 1. Generate a HybridChaos keypair (writes id.key with 0600 permissions and id.pub)
cargo run --release -p chaos-cli --bin ergodic -- keygen --kem hybrid-chaos -o id

# 2. Encrypt a file with a custom map recipe
cargo run --release -p chaos-cli --bin ergodic -- encrypt --recipient id.pub \
  --maps henon,ikeda,chirikov -i plaintext.bin -o secret.erg

# 3. Inspect the authenticated CCNN v1 wire header
cargo run --release -p chaos-cli --bin ergodic -- inspect -i secret.erg

# 4. Decrypt (atomic output; tampered/truncated/trailing files leave no output file)
cargo run --release -p chaos-cli --bin ergodic -- decrypt --identity id.key \
  -i secret.erg -o recovered.bin

# Stdin / stdout streaming pipes are also supported when -i / -o are omitted:
cat plaintext.bin | cargo run --release -p chaos-cli --bin ergodic -- encrypt --recipient id.pub \
  | cargo run --release -p chaos-cli --bin ergodic -- decrypt --identity id.key > recovered.bin
```

Supported `--kem` modes: `hybrid-chaos` (default), `chebyshev`, `lattes`, and `symmetric`.

## Benchmarks, Cryptanalysis & Parameter Verification

```bash
# Verify LattesFp field prime, A24, prime subgroup/twist orders, generator, and commutativity vector
python3 scripts/verify_lattes_params.py

# Run the full benchmark + NIST SP 800-22 + 5-attack report generator
# (See committed sample output in docs/benchmarks/REPORT.md)
cargo run --release -p chaos-bench -- --out-dir docs/benchmarks

# Run Criterion microbenchmarks (ChebyshevFp/LattesFp/HybridChaos vs RSA/ECC, CNN v2 vs AES-GCM/ChaCha20)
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
