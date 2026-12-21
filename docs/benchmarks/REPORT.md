# Pure-Chaos CNN Crypto Benchmark & Cryptanalysis Report

## 0. Executive Security Verdict (`Shielded v3` vs `Pure-Chaos v2` vs Vulnerable Control Baselines)

| Target / Mode | Category | Classical Security | Quantum (Shor) Resistance | Audit Status |
|---|---|---|---|---|
| **`Shielded-Quad-KEM`** | **Shielded v3** | `>= 128-bit` (4-rail: X25519 + ML-KEM-768 + LattesFp + CnnLwe-768; 3-of-4 resilience verified=true) | **Resistant** (FIPS 203 ML-KEM-768 + CnnLwe-768 ~2^165.6 quantum Core-SVP) | **`UNCRACKED`** |
| **`Shield-Cascade-AEAD`** | **Shielded v3** | `256-bit` (outer ChaCha20-Poly1305 + inner CNN-v2; outer rejects before CNN=true) | **Resistant** (~128-bit Grover) | **`UNCRACKED`** *(Attack 9 outer Poly1305 CT gate: **PASS**, Welch `t = -0.58`)* |
| **`Shield-Fast-ChaCha`** | **Shielded v3** | `256-bit` (ChaCha20-Poly1305 keyed by `keyed BLAKE3 XOR cnn_kdf`) | **Resistant** (~128-bit Grover) | **`UNCRACKED`** |
| **`Shield-Dual-KDF`** | **Shielded v3** | `64 MiB` Argon2id + `64 MiB` `cnn_kdf_memhard` (half-collapse verified=true) | **Resistant** (dual memory-hard) | **`UNCRACKED`** |
| **`PqHybridChaos`** *(default)* | `ergodic` Production | `>= 128-bit` (3-rail: ChebyshevFp + LattesFp + CnnLwe-768) | **Resistant** (`CnnLwe-768` ~2^165.6 quantum Core-SVP) | **`UNCRACKED`** |
| **`CnnLwe-768`** | `ergodic` Production | `~182.5-bit` Core-SVP (BKZ-625, FO IND-CCA2 verified=true) | **Resistant** (`~165.6-bit` quantum Core-SVP) | **`UNCRACKED`** |
| **`HybridChaos`** | `ergodic` Production | `>= 128-bit` (ChebyshevFp-3072 + LattesFp-256) | Vulnerable to Shor (use `PqHybridChaos` for PQ) | **`UNCRACKED`** |
| **`ChebyshevFp-3072`** | `ergodic` Production | `~128-bit` (GNFS / RFC 3526 Group 15; twist rejected=true) | Vulnerable to Shor | **`UNCRACKED`** |
| **`LattesFp-256`** | `ergodic` Production | `~128-bit` (Pollard-rho; projective blinding verified=true) | Vulnerable to Shor | **`UNCRACKED`** |
| **`CNN-v2-Ratcheted`** | `ergodic` Production | `256-bit` key / `256-bit` tag (6/8 rounds, per-chunk ratchet, div-free `Fp64`) | **Resistant** (~128-bit Grover) | **`UNCRACKED`** *(Attack 7 `Fp64::div_pos` CT audit: **PASS**, Welch `t = -0.11`)* |
| **`MemHard-KDF`** (`cnn_kdf_memhard`) | `ergodic` Production | `64 MiB` data-independent Argon2i-style chaotic arena (`t=2`) | **Resistant** (memory-hard) | **`UNCRACKED`** |
| `Float64-Chebyshev` (Attack 1) | Control Baseline | Broken (`arccos`-lifting recovers secret in 1479 iters) | Broken | **`CRACKED — expected`** |
| `Unvalidated-Chebyshev` (Attack 2) | Control Baseline | Broken (twist oracle leaks mod `18480` in 6 queries) | Broken | **`CRACKED — expected`** |
| `2023-Python-v1` (Attacks 4–5) | Control Baseline | Broken (`100%` known-plaintext reuse + silent XOR malleability) | Broken | **`CRACKED — expected`** |
| `Toy 8–36b` & `Toy LWE dim=6` (Attacks 3, 5, 8) | Control Baseline | Broken by design (scaled-down control instances verifying asymptotic slopes) | Broken | **`CRACKED — expected`** |

## 1. Asymmetric KEM Comparison

| Algorithm | Keygen (ms) | Encaps (ms) | Decaps (ms) | PK (B) | Capsule (B) |
|---|---:|---:|---:|---:|---:|
| ChebyshevFp | 20.208 | 56.760 | 37.198 | 384 | 384 |
| LattesFp | 0.181 | 0.376 | 0.189 | 32 | 32 |
| HybridChaos | 19.135 | 56.603 | 37.438 | 416 | 416 |
| CnnLwe | 1.213 | 1.272 | 1.373 | 1184 | 1536 |
| PqHybridChaos | 20.407 | 58.259 | 39.161 | 1600 | 1952 |
| ML-KEM-768 | 0.034 | 0.039 | 0.049 | 1184 | 1088 |
| Shielded-Quad-KEM | 1.492 | 2.216 | 2.099 | 2432 | 2688 |
| ECC-P256 | 0.091 | 0.186 | 0.093 | 33 | 33 |
| ECC-X25519 | 0.010 | 0.040 | 0.030 | 32 | 32 |
| RSA-2048 | 83.761 | 0.098 | 0.822 | 256 | 256 |
| RSA-3072 | 1037.836 | 0.208 | 2.443 | 384 | 384 |

> **Note on `LattesFp`:** `LattesFp` evaluates genus-1 Lattès rational dynamics over $\mathbb{P}^1(\mathbb{F}_{p_2})$ ($p_2 = 2^{256} - 189$, $A = 61370$, $A_{24} = 15343$) directly from the projective $(X:Z)$ ladder without external ECC libraries. For the algebraic correspondence between genus-1 Lattès rational maps and elliptic torus quotients, see J. Milnor, *"On Lattès Maps"*, in *Dynamics on the Riemann Sphere* (European Mathematical Society, 2006), pp. 9–43 (arXiv:math/0402147).

## 2. Symmetric & Cascade AEAD Throughput

| Cipher | Payload (B) | Throughput (MiB/s) | Latency (ms) |
|---|---:|---:|---:|
| CNN-v2-6map | 1024 | 9.20 | 0.106 |
| CNN-v2-2map | 1024 | 26.59 | 0.037 |
| Shield-Cascade-6map | 1024 | 5.20 | 0.188 |
| Shield-Cascade-2map | 1024 | 8.35 | 0.117 |
| Shield-Fast-ChaCha | 1024 | 12.58 | 0.078 |
| AES-256-GCM | 1024 | 1685.94 | 0.001 |
| ChaCha20-Poly1305 | 1024 | 644.62 | 0.002 |
| CNN-v2-6map | 65536 | 11.99 | 5.213 |
| CNN-v2-2map | 65536 | 34.47 | 1.813 |
| Shield-Cascade-6map | 65536 | 11.55 | 5.411 |
| Shield-Cascade-2map | 65536 | 31.41 | 1.990 |
| Shield-Fast-ChaCha | 65536 | 529.29 | 0.118 |
| AES-256-GCM | 65536 | 1881.44 | 0.033 |
| ChaCha20-Poly1305 | 65536 | 1761.66 | 0.035 |
| CNN-v2-6map | 1048576 | 11.94 | 83.746 |
| CNN-v2-2map | 1048576 | 34.44 | 29.035 |
| Shield-Cascade-6map | 1048576 | 11.75 | 85.083 |
| Shield-Cascade-2map | 1048576 | 33.01 | 30.295 |
| Shield-Fast-ChaCha | 1048576 | 1306.59 | 0.765 |
| AES-256-GCM | 1048576 | 1829.27 | 0.547 |
| ChaCha20-Poly1305 | 1048576 | 1809.00 | 0.553 |
| CNN-v2-6map | 10485760 | 11.96 | 836.333 |
| CNN-v2-2map | 10485760 | 34.04 | 293.763 |
| Shield-Cascade-6map | 10485760 | 11.75 | 850.974 |
| Shield-Cascade-2map | 10485760 | 33.14 | 301.729 |
| Shield-Fast-ChaCha | 10485760 | 1339.62 | 7.465 |
| AES-256-GCM | 10485760 | 1716.82 | 5.825 |
| ChaCha20-Poly1305 | 10485760 | 1763.26 | 5.671 |
| CNN-v2-6map | 67108864 | 11.92 | 5367.655 |
| CNN-v2-2map | 67108864 | 34.30 | 1865.679 |
| Shield-Cascade-6map | 67108864 | 11.72 | 5462.937 |
| Shield-Cascade-2map | 67108864 | 33.08 | 1934.704 |
| Shield-Fast-ChaCha | 67108864 | 1268.10 | 50.469 |
| AES-256-GCM | 67108864 | 1601.92 | 39.952 |
| ChaCha20-Poly1305 | 67108864 | 1565.82 | 40.873 |

### 2b. Memory-Hard Passphrase KDF Comparison (`Argon2id` vs `cnn_kdf_memhard` vs `Shield-Dual-KDF`)

| Algorithm | Profile | Memory (MiB) | Passes (`t_cost`) | Latency (ms) |
|---|---|---:|---:|---:|
| Argon2id | 1 MiB | 1 | 2 | 0.54 |
| cnn_kdf_memhard | 1 MiB | 1 | 2 | 1.05 |
| Shield-Dual-KDF | 1 MiB | 1 | 2 | 1.66 |
| Argon2id | 16 MiB | 16 | 2 | 10.06 |
| cnn_kdf_memhard | 16 MiB | 16 | 2 | 21.02 |
| Shield-Dual-KDF | 16 MiB | 16 | 2 | 32.11 |
| Argon2id | 64 MiB | 64 | 2 | 47.15 |
| cnn_kdf_memhard | 64 MiB | 64 | 2 | 219.50 |
| Shield-Dual-KDF | 64 MiB | 64 | 2 | 266.60 |

### 2c. End-to-End File Encryption Across Payload Sizes (KEM + Stream Amortization)

| Stack | Payload (B) | Encrypt (ms) | Decrypt (ms) | Effective Enc (MiB/s) | KEM Share (%) |
|---|---:|---:|---:|---:|---:|
| PqHybridChaos + CNN-v2-6map | 1024 | 58.320 | 39.271 | 0.02 | 99.81% |
| LattesFp + CNN-v2-2map | 1024 | 0.412 | 0.227 | 2.37 | 90.48% |
| Shielded-Quad-KEM + Shield-Cascade-2map | 1024 | 2.346 | 2.238 | 0.42 | 94.73% |
| Shielded-Quad-KEM + Shield-Fast-ChaCha | 1024 | 2.311 | 2.180 | 0.42 | 96.51% |
| RSA-3072-OAEP + AES-256-GCM | 1024 | 0.212 | 2.439 | 4.62 | 99.17% |
| ECC-X25519 + ChaCha20-Poly1305 | 1024 | 0.044 | 0.038 | 22.44 | 93.22% |
| PqHybridChaos + CNN-v2-6map | 65536 | 63.494 | 44.329 | 0.98 | 91.75% |
| LattesFp + CNN-v2-2map | 65536 | 2.223 | 2.025 | 28.11 | 16.77% |
| Shielded-Quad-KEM + Shield-Cascade-2map | 65536 | 4.173 | 4.097 | 14.98 | 53.34% |
| Shielded-Quad-KEM + Shield-Fast-ChaCha | 65536 | 2.346 | 2.250 | 26.64 | 94.58% |
| RSA-3072-OAEP + AES-256-GCM | 65536 | 0.247 | 2.495 | 253.22 | 85.34% |
| ECC-X25519 + ChaCha20-Poly1305 | 65536 | 0.075 | 0.067 | 833.82 | 53.29% |
| PqHybridChaos + CNN-v2-6map | 1048576 | 141.932 | 122.903 | 7.05 | 40.92% |
| LattesFp + CNN-v2-2map | 1048576 | 29.622 | 29.588 | 33.76 | 1.25% |
| Shielded-Quad-KEM + Shield-Cascade-2map | 1048576 | 31.952 | 32.297 | 31.30 | 7.00% |
| Shielded-Quad-KEM + Shield-Fast-ChaCha | 1048576 | 3.020 | 3.034 | 331.16 | 74.06% |
| RSA-3072-OAEP + AES-256-GCM | 1048576 | 0.772 | 3.053 | 1296.01 | 27.34% |
| ECC-X25519 + ChaCha20-Poly1305 | 1048576 | 0.626 | 0.631 | 1596.75 | 6.90% |
| PqHybridChaos + CNN-v2-6map | 10485760 | 899.207 | 879.530 | 11.12 | 6.47% |
| LattesFp + CNN-v2-2map | 10485760 | 294.068 | 296.697 | 34.01 | 0.13% |
| Shielded-Quad-KEM + Shield-Cascade-2map | 10485760 | 300.108 | 304.721 | 33.32 | 0.75% |
| Shielded-Quad-KEM + Shield-Fast-ChaCha | 10485760 | 9.660 | 11.501 | 1035.16 | 23.29% |
| RSA-3072-OAEP + AES-256-GCM | 10485760 | 6.009 | 9.408 | 1664.27 | 3.59% |
| ECC-X25519 + ChaCha20-Poly1305 | 10485760 | 5.922 | 6.921 | 1688.51 | 0.74% |
| PqHybridChaos + CNN-v2-6map | 67108864 | 5432.401 | 5434.311 | 11.78 | 1.07% |
| LattesFp + CNN-v2-2map | 67108864 | 1887.954 | 1890.589 | 33.90 | 0.02% |
| Shielded-Quad-KEM + Shield-Cascade-2map | 67108864 | 1912.683 | 1942.256 | 33.46 | 0.12% |
| Shielded-Quad-KEM + Shield-Fast-ChaCha | 67108864 | 52.544 | 63.106 | 1218.02 | 4.31% |
| RSA-3072-OAEP + AES-256-GCM | 67108864 | 40.177 | 42.842 | 1592.95 | 0.53% |
| ECC-X25519 + ChaCha20-Poly1305 | 67108864 | 40.670 | 40.964 | 1573.65 | 0.11% |

## 3. Historical 2023 Python `v1` vs Rust `CNN v2`

| File | Size (MB) | 2023 v1 (s) | v1 (MB/s) | Proj v2 6-map (s) | Speedup (6-map) | Speedup (2-map) |
|---|---:|---:|---:|---:|---:|---:|
| WAV_1MG.wav | 1.00 | 0.328 | 3.05 | 0.0837 | 3.9x | 11.3x |
| WAV_2MG.wav | 2.01 | 0.126 | 15.96 | 0.1681 | 0.7x | 2.2x |
| StarWars60.wav | 2.52 | 0.320 | 7.88 | 0.2113 | 1.5x | 4.4x |
| CantinaBand60.wav | 2.52 | 0.321 | 7.85 | 0.2113 | 1.5x | 4.4x |
| WAV_5MG.wav | 5.04 | 0.324 | 15.58 | 0.4224 | 0.8x | 2.2x |
| WAV_10MG.wav | 10.06 | 0.691 | 14.56 | 0.8421 | 0.8x | 2.4x |
| 698630_5674468-lq.wav | 11.90 | 1.695 | 7.02 | 0.9967 | 1.7x | 4.9x |
| temple_of_love-sisters_of_mercy.wav | 20.51 | 2.908 | 7.05 | 1.7176 | 1.7x | 4.9x |
| 698692_7834424-lq.wav | 97.32 | 9.704 | 10.03 | 8.1502 | 1.2x | 3.4x |
| 698329_5863633-lq.wav | 144.04 | 10.367 | 13.89 | 12.0626 | 0.9x | 2.5x |
| 698288_5863633-lq.wav | 166.24 | 11.928 | 13.94 | 13.9220 | 0.9x | 2.5x |
| 698432_1089955-lq.wav | 226.10 | 32.337 | 6.99 | 18.9348 | 1.7x | 4.9x |
| rainfall_1_hour.wav | 302.81 | 43.631 | 6.94 | 25.3591 | 1.7x | 5.0x |

## 4. Statistical Randomness & NIST SP 800-22 Battery

- Shannon entropy: **7.997215** bits/byte
- Chi-square p-value: **0.5229**
- Serial autocorrelation (lag 1): **-0.009653**
- Strict Avalanche Criterion (SAC): **0.4968**
- Stereo L/R cross-channel correlation: 2023 v1 = **1.0000** (broken) vs CNN v2 = **0.0080**
- NIST SP 800-22 p-values: monobit=0.9274, block_freq=0.0218, runs=0.2574, longest_run=0.4892, cusum=0.4888, approx_entropy=0.1586, dft=0.0941

## 5. Active Crackability & Hardening Audits (9 Attacks)

- **Attack 1 (Bergamo `f64` Chebyshev):** cracked=`true`, recovered_a=`12345` (true `12345`), iterations=`1479`, abs_error=`0.000e0`
- **Attack 2 (Quadratic Twist):** unvalidated_leaked=`true` (mod `18480` in `6` queries), `ChebyshevFp` validated_rejected=`true`
- **Attack 4 (Known-Plaintext `.wav`):** v1_recovered_ratio=`1.00`, v2_bit_match_ratio=`0.5098`
- **Attack 5 (Malleability & Brute Force):** v1_malleable=`true`, v2_tamper_rejected=`true`

### Attack 3: Scaled-Bit Asymmetric Race

| Bits | Chebyshev ops | Lattès ops | ECC ops | RSA ops |
|---:|---:|---:|---:|---:|
| 20 | 973 (0.06 ms) | 932 (0.15 ms) | 824 (0.12 ms) | 51 (0.00 ms) |
| 24 | 2976 (0.06 ms) | 3724 (0.59 ms) | 3332 (0.55 ms) | 119 (0.00 ms) |
| 28 | 15570 (0.27 ms) | 14249 (2.50 ms) | 17486 (3.16 ms) | 215 (0.01 ms) |
| 32 | 47626 (0.86 ms) | 59582 (11.39 ms) | 69945 (13.84 ms) | 343 (0.01 ms) |
| 36 | 190505 (3.73 ms) | 215016 (44.27 ms) | 279779 (59.37 ms) | 497 (0.01 ms) |

#### Attack 3 Fitted `log2(ops)` vs Bit-Length Slope & Full-Size Extrapolation

| Algorithm | Fitted Slope (`log2(ops)/bit`) | Intercept | Full Key Size (bits) | Generic Extrapolation (`log2(ops)`) | Best-Known Asymptotic |
|---|---:|---:|---:|---:|---|
| ChebyshevFp | 0.4807 | 0.24 | 3072 | 2^1476.8 | GNFS (~128-bit at 3072b) |
| LattesFp | 0.4925 | 0.03 | 256 | 2^126.1 | Pollard-rho (~128-bit at 256b) |
| ECC | 0.5302 | -0.91 | 256 | 2^134.8 | Pollard-rho (~128-bit at 256b) |
| RSA | 0.2024 | 1.87 | 2048 | 2^416.4 | GNFS (~112-bit at 2048b / ~128-bit at 3072b) |

### Attack 5: Reduced-Bit Key-Search Scaling (`CNN v2`)

| Key Bits | Trials | All Recovered | Mean Attempts | Expected Mean (`2^(k-1)`) |
|---:|---:|---|---:|---:|
| 8 | 16 | true | 121.1 | 128.0 |
| 12 | 8 | true | 1359.6 | 2048.0 |

### Attack 6: Reduced-Round CNN Differential/Linear Bias & Key Ratcheting (`trials=1024`)

| CNN Rounds | Differential Bit-Flip Ratio | Max Linear Parity Bias |
|---:|---:|---:|
| 0 | 0.0078 | 0.5000 |
| 1 | 0.4997 | 0.0410 |
| 2 | 0.5021 | 0.0391 |
| 4 | 0.5025 | 0.0449 |
| 6 | 0.4998 | 0.0449 |

- Multi-chunk key ratcheting (chunk 0 vs chunk 1 on identical zero plaintext): Pearson corr = **-0.000200**, independent = **`true`**

### Attack 7: Timing Side-Channel Audit (`Fp64::div_pos` Welch's t-Test) & `LattesFp` Blinding

- `Fp64::div_pos` (`samples=500`/class): sparse_mean=**13.82 ns**, dense_mean=**13.82 ns**, Welch `t` = **-0.1097** (`|t| < 4.5` pass=`true`)
  - *Audit note:* `Fp64::div_pos` eliminates all CPU `idiv` instructions and 128-bit variable `shrd %cl` shifts via 5 unrolled Q2.62 Newton-Raphson reciprocal multiplies + pure 64-bit masked adjustments (with branchless `saturate_i128_to_i64`, branchless `sin_cos`, power-of-two bitmask `fold_symmetric`, and 1-multiply Barrett `wrap_two_pi`); both operand classes are timed through one shared `#[inline(never)]` batch kernel (`dudect` methodology) so x86 DSB µop-cache alignment cannot bias either class.
- `LattesFp` projective blinding: trials=`16`, distinct_blind_factors=`16`, blinding_invariant=**`true`**

### Attack 8: Toy LWE Short-Error Search vs Production `CnnLwe-768`

- **Toy Control (`dim=6, q=3329, eta=2`):** cracked=**`true`** in `10562` candidates checked
- **Production `CnnLwe-768` (`dim=768, q=3329, eta=2`):** Core-SVP work = **2^182.5** classical / **2^165.6** quantum gates; Fujisaki-Okamoto IND-CCA2 implicit rejection verified = **`true`**

### Attack 9: Shielded v3 Resilience & Outer Constant-Time Forgery Gate Audit

- **Quad-KEM 3-of-4 Rail Compromise Resilience:** surviving-rail 1-bit avalanche range = **[0.4980, 0.5034]**, low-order X25519 rejected = **`true`**, ML-KEM/CnnLwe FO implicit rejection = **`true`**, overall verified = **`true`**
- **Cascade Outer Constant-Time Forgery Gate:** 64 KiB forged outer-tag reject = **25.02 us** vs full Cascade decrypt = **6491.05 us** (outer rejects before inner CNN-v2 = **`true`**); Welch's t-test (`samples=500`/class on 1 KiB sparse vs dense forgeries, sessions pre-cloned outside timed window): sparse_mean = **1471.31 ns**, dense_mean = **1471.88 ns**, Welch `t` = **-0.5785** (`|t| < 4.5` pass = **`true`**)
- **Dual-KDF Half-Collapse Independence:** Argon2id-surviving avalanche = **0.4955**, `cnn_kdf_memhard`-surviving avalanche = **0.4935**, verified = **`true`**
