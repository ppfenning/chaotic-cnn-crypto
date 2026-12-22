# Pure-Chaos CNN Crypto Benchmark & Cryptanalysis Report

## 0. Executive Security Verdict (`Shielded v3` vs `Pure-Chaos v2` vs Vulnerable Control Baselines)

| Target / Mode | Category | Classical Security | Quantum (Shor) Resistance | Audit Status |
|---|---|---|---|---|
| **`Shielded-Quad-KEM`** *(CLI default)* | **Shielded v3** | `>= 128-bit` (4-rail: X25519 + ML-KEM-768 + LattesFp + CnnLwe-768; 3-of-4 resilience verified=true) | **Resistant** (FIPS 203 ML-KEM-768 + CnnLwe-768 ~2^165.4 quantum Core-SVP) | **`PASS`** |
| **`Shield-Cascade-AEAD`** *(CLI default)* | **Shielded v3** | `256-bit` (outer ChaCha20-Poly1305 + inner CNN-v2; outer rejects before CNN=true) | **Resistant** (~128-bit Grover) | **`PASS`** *(Attack 9 outer Poly1305 CT gate: **PASS**, Welch `t = 1.43`)* |
| **`Shield-Fast-ChaCha`** | **Shielded v3** | `256-bit` (ChaCha20-Poly1305 with per-64-KiB chaotic attractor + keyed-`BLAKE3` dual forward ratchet) | **Resistant** (~128-bit Grover) | **`PASS`** *(per-64-KiB chaotic ratchet verified, corr `0.0058`)* |
| **`Shield-Dual-KDF`** | **Shielded v3** | `64 MiB` Argon2id + `64 MiB` `cnn_kdf_memhard` (half-collapse verified=true) | **Resistant** (dual memory-hard) | **`PASS`** |
| **`PqHybridChaos`** | Pure-Chaos v2 | `>= 128-bit` (3-rail: ChebyshevFp + LattesFp + CnnLwe-768; shared `CnnSponge` ROM) | **Resistant** (`CnnLwe-768` ~2^165.4 quantum Core-SVP) | **`PASS`** |
| **`CnnLwe-768`** | Pure-Chaos v2 | `~182.2-bit` Core-SVP (computed `BKZ-624`, `m=658`; FO IND-CCA2 verified=true) | **Resistant** (`~165.4-bit` quantum Core-SVP) | **`PASS`** |
| **`HybridChaos`** | Pure-Chaos v2 | `>= 128-bit` (ChebyshevFp-3072 + LattesFp-256) | Vulnerable to Shor (use `Shielded-Quad-KEM` for PQ) | **`PASS`** |
| **`ChebyshevFp-3072`** | Pure-Chaos v2 | `~128-bit` (GNFS / RFC 3526 Group 15; twist rejected=true) | Vulnerable to Shor | **`PASS`** |
| **`LattesFp-256`** | Pure-Chaos v2 | `~128-bit` (Pollard-rho; projective blinding verified=true) | Vulnerable to Shor | **`PASS`** |
| **`CNN-v2-Ratcheted`** | Pure-Chaos v2 | `256-bit` key / `256-bit` tag (6/8 rounds, per-chunk ratchet, div-free `Fp64`) | **Resistant** (~128-bit Grover) | **`PASS`** *(Attack 6 PASS; Attack 7 `Fp64::div_pos` CT audit: **PASS**, Welch `t = -1.05`)* |
| **`MemHard-KDF`** (`cnn_kdf_memhard`) | Pure-Chaos v2 | `64 MiB` data-independent Argon2i-style ARX+chaos arena (`t=2`) | **Resistant** (memory-hard) | **`PASS`** |
| `Float64-Chebyshev` (Attack 1) | Control Baseline | Broken (`arccos`-lifting recovers secret in 1479 iters) | Broken | **`CRACKED — expected`** |
| `Unvalidated-Chebyshev` (Attack 2) | Control Baseline | Broken (twist oracle leaks mod `18480` in 6 queries) | Broken | **`CRACKED — expected`** |
| `2023-Python-v1` (Attacks 4–5) | Control Baseline | Broken (`100%` known-plaintext reuse + silent XOR malleability) | Broken | **`CRACKED — expected`** |
| `Toy 8–36b` & `Toy LWE dim=6` (Attacks 3, 5, 8) | Control Baseline | Broken by design (scaled-down control instances verifying asymptotic slopes) | Broken | **`CRACKED — expected`** |

## 1. Asymmetric KEM Comparison

| Algorithm | Keygen (ms) | Encaps (ms) | Decaps (ms) | PK (B) | Capsule (B) |
|---|---:|---:|---:|---:|---:|
| ChebyshevFp | 19.559 | 58.590 | 38.525 | 384 | 384 |
| LattesFp | 0.195 | 0.387 | 0.196 | 32 | 32 |
| HybridChaos | 20.040 | 59.375 | 39.340 | 416 | 416 |
| CnnLwe | 1.267 | 1.325 | 1.474 | 1184 | 1536 |
| PqHybridChaos | 21.123 | 60.224 | 40.583 | 1600 | 1952 |
| ML-KEM-768 | 0.035 | 0.040 | 0.052 | 1184 | 1088 |
| Shielded-Quad-KEM | 1.595 | 2.344 | 2.226 | 2432 | 2688 |
| ECC-P256 | 0.095 | 0.185 | 0.092 | 33 | 33 |
| ECC-X25519 | 0.010 | 0.040 | 0.030 | 32 | 32 |
| RSA-2048 | 93.494 | 0.109 | 0.883 | 256 | 256 |
| RSA-3072 | 1150.786 | 0.225 | 2.753 | 384 | 384 |

> **Note on `LattesFp`:** `LattesFp` evaluates genus-1 Lattès rational dynamics over $\mathbb{P}^1(\mathbb{F}_{p_2})$ ($p_2 = 2^{256} - 189$, $A = 61370$, $A_{24} = 15343$) directly from the projective $(X:Z)$ ladder without external ECC libraries. For the algebraic correspondence between genus-1 Lattès rational maps and elliptic torus quotients, see J. Milnor, *"On Lattès Maps"*, in *Dynamics on the Riemann Sphere* (European Mathematical Society, 2006), pp. 9–43 (arXiv:math/0402147).

## 2. Symmetric & Cascade AEAD Throughput

| Cipher | Payload (B) | Throughput (MiB/s) | Latency (ms) |
|---|---:|---:|---:|
| CNN-v2-6map | 1024 | 8.05 | 0.121 |
| CNN-v2-2map | 1024 | 25.97 | 0.038 |
| Shield-Cascade-6map | 1024 | 4.75 | 0.206 |
| Shield-Cascade-2map | 1024 | 7.65 | 0.128 |
| Shield-Fast-ChaCha | 1024 | 10.08 | 0.097 |
| AES-256-GCM | 1024 | 1687.34 | 0.001 |
| ChaCha20-Poly1305 | 1024 | 643.38 | 0.002 |
| CNN-v2-6map | 65536 | 11.40 | 5.480 |
| CNN-v2-2map | 65536 | 34.74 | 1.799 |
| Shield-Cascade-6map | 65536 | 11.02 | 5.672 |
| Shield-Cascade-2map | 65536 | 31.90 | 1.959 |
| Shield-Fast-ChaCha | 65536 | 456.79 | 0.137 |
| AES-256-GCM | 65536 | 1879.68 | 0.033 |
| ChaCha20-Poly1305 | 65536 | 1792.32 | 0.035 |
| CNN-v2-6map | 1048576 | 11.32 | 88.305 |
| CNN-v2-2map | 1048576 | 34.18 | 29.254 |
| Shield-Cascade-6map | 1048576 | 11.22 | 89.135 |
| Shield-Cascade-2map | 1048576 | 33.25 | 30.078 |
| Shield-Fast-ChaCha | 1048576 | 1228.59 | 0.814 |
| AES-256-GCM | 1048576 | 1822.24 | 0.549 |
| ChaCha20-Poly1305 | 1048576 | 1809.88 | 0.553 |
| CNN-v2-6map | 10485760 | 11.27 | 887.337 |
| CNN-v2-2map | 10485760 | 34.48 | 290.047 |
| Shield-Cascade-6map | 10485760 | 11.25 | 888.605 |
| Shield-Cascade-2map | 10485760 | 33.81 | 295.790 |
| Shield-Fast-ChaCha | 10485760 | 1315.94 | 7.599 |
| AES-256-GCM | 10485760 | 1761.51 | 5.677 |
| ChaCha20-Poly1305 | 10485760 | 1755.51 | 5.696 |
| CNN-v2-6map | 67108864 | 11.32 | 5654.737 |
| CNN-v2-2map | 67108864 | 34.44 | 1858.090 |
| Shield-Cascade-6map | 67108864 | 11.24 | 5692.729 |
| Shield-Cascade-2map | 67108864 | 33.71 | 1898.287 |
| Shield-Fast-ChaCha | 67108864 | 1227.87 | 52.123 |
| AES-256-GCM | 67108864 | 1591.77 | 40.207 |
| ChaCha20-Poly1305 | 67108864 | 1544.29 | 41.443 |

### 2b. Memory-Hard Passphrase KDF Comparison (`Argon2id` vs `cnn_kdf_memhard` vs `Shield-Dual-KDF`)

| Algorithm | Profile | Memory (MiB) | Passes (`t_cost`) | Latency (ms) |
|---|---|---:|---:|---:|
| Argon2id | 1 MiB | 1 | 2 | 0.56 |
| cnn_kdf_memhard | 1 MiB | 1 | 2 | 1.09 |
| Shield-Dual-KDF | 1 MiB | 1 | 2 | 1.70 |
| Argon2id | 16 MiB | 16 | 2 | 10.06 |
| cnn_kdf_memhard | 16 MiB | 16 | 2 | 21.92 |
| Shield-Dual-KDF | 16 MiB | 16 | 2 | 31.98 |
| Argon2id | 64 MiB | 64 | 2 | 47.07 |
| cnn_kdf_memhard | 64 MiB | 64 | 2 | 231.64 |
| Shield-Dual-KDF | 64 MiB | 64 | 2 | 277.42 |

### 2c. End-to-End File Encryption Across Payload Sizes (KEM + Stream Amortization)

| Stack | Payload (B) | Encrypt (ms) | Decrypt (ms) | Effective Enc (MiB/s) | KEM Share (%) |
|---|---:|---:|---:|---:|---:|
| PqHybridChaos + CNN-v2-6map | 1024 | 58.818 | 39.547 | 0.02 | 99.80% |
| LattesFp + CNN-v2-2map | 1024 | 0.440 | 0.234 | 2.22 | 91.33% |
| Shielded-Quad-KEM + Shield-Cascade-2map | 1024 | 2.473 | 2.326 | 0.39 | 94.54% |
| Shielded-Quad-KEM + Shield-Fast-ChaCha | 1024 | 2.454 | 2.348 | 0.40 | 95.98% |
| RSA-3072-OAEP + AES-256-GCM | 1024 | 0.233 | 2.574 | 4.20 | 99.10% |
| ECC-X25519 + ChaCha20-Poly1305 | 1024 | 0.044 | 0.041 | 22.10 | 93.09% |
| PqHybridChaos + CNN-v2-6map | 65536 | 64.339 | 44.826 | 0.97 | 91.52% |
| LattesFp + CNN-v2-2map | 65536 | 2.196 | 2.009 | 28.45 | 18.08% |
| Shielded-Quad-KEM + Shield-Cascade-2map | 65536 | 4.265 | 4.142 | 14.65 | 54.47% |
| Shielded-Quad-KEM + Shield-Fast-ChaCha | 65536 | 2.489 | 2.374 | 25.11 | 94.21% |
| RSA-3072-OAEP + AES-256-GCM | 65536 | 0.240 | 2.453 | 260.15 | 85.49% |
| ECC-X25519 + ChaCha20-Poly1305 | 65536 | 0.079 | 0.075 | 794.28 | 50.61% |
| PqHybridChaos + CNN-v2-6map | 1048576 | 146.396 | 127.454 | 6.83 | 40.19% |
| LattesFp + CNN-v2-2map | 1048576 | 29.241 | 29.445 | 34.20 | 1.35% |
| Shielded-Quad-KEM + Shield-Cascade-2map | 1048576 | 31.952 | 32.463 | 31.30 | 7.29% |
| Shielded-Quad-KEM + Shield-Fast-ChaCha | 1048576 | 3.185 | 3.151 | 313.98 | 73.73% |
| RSA-3072-OAEP + AES-256-GCM | 1048576 | 0.770 | 3.041 | 1298.39 | 27.49% |
| ECC-X25519 + ChaCha20-Poly1305 | 1048576 | 0.644 | 0.645 | 1552.34 | 6.48% |
| PqHybridChaos + CNN-v2-6map | 10485760 | 938.472 | 925.081 | 10.66 | 6.21% |
| LattesFp + CNN-v2-2map | 10485760 | 289.701 | 292.869 | 34.52 | 0.14% |
| Shielded-Quad-KEM + Shield-Cascade-2map | 10485760 | 298.136 | 309.690 | 33.54 | 0.79% |
| Shielded-Quad-KEM + Shield-Fast-ChaCha | 10485760 | 10.037 | 11.892 | 996.34 | 23.66% |
| RSA-3072-OAEP + AES-256-GCM | 10485760 | 5.980 | 9.222 | 1672.28 | 3.58% |
| ECC-X25519 + ChaCha20-Poly1305 | 10485760 | 5.912 | 7.016 | 1691.58 | 0.76% |
| PqHybridChaos + CNN-v2-6map | 67108864 | 5676.055 | 5690.676 | 11.28 | 1.03% |
| LattesFp + CNN-v2-2map | 67108864 | 1856.985 | 1875.639 | 34.46 | 0.02% |
| Shielded-Quad-KEM + Shield-Cascade-2map | 67108864 | 1900.457 | 1957.613 | 33.68 | 0.12% |
| Shielded-Quad-KEM + Shield-Fast-ChaCha | 67108864 | 53.589 | 64.440 | 1194.27 | 4.47% |
| RSA-3072-OAEP + AES-256-GCM | 67108864 | 40.487 | 43.651 | 1580.74 | 0.55% |
| ECC-X25519 + ChaCha20-Poly1305 | 67108864 | 42.649 | 42.362 | 1500.62 | 0.11% |

## 3. Historical 2023 Python `v1` vs Rust `CNN v2`

| File | Size (MB) | 2023 v1 (s) | v1 (MB/s) | Proj v2 6-map (s) | Speedup (6-map) | Speedup (2-map) |
|---|---:|---:|---:|---:|---:|---:|
| WAV_1MG.wav | 1.00 | 0.328 | 3.05 | 0.0883 | 3.7x | 11.2x |
| WAV_2MG.wav | 2.01 | 0.126 | 15.96 | 0.1772 | 0.7x | 2.1x |
| StarWars60.wav | 2.52 | 0.320 | 7.88 | 0.2228 | 1.4x | 4.3x |
| CantinaBand60.wav | 2.52 | 0.321 | 7.85 | 0.2228 | 1.4x | 4.4x |
| WAV_5MG.wav | 5.04 | 0.324 | 15.58 | 0.4454 | 0.7x | 2.2x |
| WAV_10MG.wav | 10.06 | 0.691 | 14.56 | 0.8880 | 0.8x | 2.3x |
| 698630_5674468-lq.wav | 11.90 | 1.695 | 7.02 | 1.0510 | 1.6x | 4.9x |
| temple_of_love-sisters_of_mercy.wav | 20.51 | 2.908 | 7.05 | 1.8111 | 1.6x | 4.8x |
| 698692_7834424-lq.wav | 97.32 | 9.704 | 10.03 | 8.5939 | 1.1x | 3.4x |
| 698329_5863633-lq.wav | 144.04 | 10.367 | 13.89 | 12.7193 | 0.8x | 2.5x |
| 698288_5863633-lq.wav | 166.24 | 11.928 | 13.94 | 14.6799 | 0.8x | 2.5x |
| 698432_1089955-lq.wav | 226.10 | 32.337 | 6.99 | 19.9655 | 1.6x | 4.9x |
| rainfall_1_hour.wav | 302.81 | 43.631 | 6.94 | 26.7396 | 1.6x | 4.9x |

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
| 20 | 973 (0.05 ms) | 932 (0.14 ms) | 824 (0.13 ms) | 51 (0.00 ms) |
| 24 | 2976 (0.06 ms) | 3724 (0.62 ms) | 3332 (0.54 ms) | 119 (0.00 ms) |
| 28 | 15570 (0.28 ms) | 14249 (2.45 ms) | 17486 (3.10 ms) | 215 (0.01 ms) |
| 32 | 47626 (0.87 ms) | 59582 (11.23 ms) | 69945 (13.52 ms) | 343 (0.01 ms) |
| 36 | 190505 (3.53 ms) | 215016 (44.12 ms) | 279779 (59.28 ms) | 497 (0.01 ms) |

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

#### Attack 6b: 3-Way Chaos-vs-ARX Ablation (`CnnSponge` Production State)

| Mode | 1-Rd Diff | 1-Rd Bias | 2-Rd Diff | 6-Rd Diff | 6-Rd Bias | 64 KiB Entropy | NIST (7) |
|---|---:|---:|---:|---:|---:|---:|---:|
| Coupled-Chaos+ARX | 0.4982 | 0.0742 | 0.5014 | 0.4978 | 0.0586 | 7.99686 | 7/7 |
| Chaos-Neurons-Only | 0.0156 | 0.5000 | 0.0181 | 0.0227 | 0.5000 | 7.99677 | 7/7 |
| ARX-Only | 0.4984 | 0.0820 | 0.4969 | 0.4986 | 0.0742 | 7.99702 | 7/7 |

### Attack 7: Timing Side-Channel Audit (`Fp64::div_pos` Welch's t-Test) & `LattesFp` Blinding

- `Fp64::div_pos` (`samples=500`/class): sparse_mean=**13.69 ns**, dense_mean=**13.69 ns**, Welch `t` = **-1.0464** (`|t| < 4.5` pass=`true`)
  - *Audit note:* `Fp64::div_pos` eliminates all CPU `idiv` instructions and 128-bit variable `shrd %cl` shifts via 5 unrolled Q2.62 Newton-Raphson reciprocal multiplies + pure 64-bit masked adjustments (with branchless `saturate_i128_to_i64`, branchless `sin_cos`, power-of-two bitmask `fold_symmetric`, and 1-multiply Barrett `wrap_two_pi`); both operand classes are timed through one shared `#[inline(never)]` batch kernel (`dudect` methodology) so x86 DSB µop-cache alignment cannot bias either class.
- `LattesFp` projective blinding: trials=`16`, distinct_blind_factors=`16`, blinding_invariant=**`true`**

### Attack 8: Toy LWE Short-Error Search vs Production `CnnLwe-768`

- **Toy Control (`dim=6, q=3329, eta=2`):** cracked=**`true`** in `10562` candidates checked
- **Production `CnnLwe-768` (`dim=768, q=3329, eta=2`):** computed primal Core-SVP (`BKZ-624`, `m=658`) = **2^182.2** classical / **2^165.4** quantum gates; Fujisaki-Okamoto IND-CCA2 implicit rejection verified = **`true`**

### Attack 9: Shielded v3 Resilience & Outer Constant-Time Forgery Gate Audit

- **Quad-KEM 3-of-4 Rail Compromise Resilience:** surviving-rail 1-bit avalanche range = **[0.4980, 0.5034]**, low-order X25519 rejected = **`true`**, ML-KEM/CnnLwe FO implicit rejection = **`true`**, overall verified = **`true`**
- **Cascade Outer Constant-Time Forgery Gate:** 64 KiB forged outer-tag reject = **18.39 us** vs full Cascade decrypt = **5605.18 us** (outer rejects before inner CNN-v2 = **`true`**); Welch's t-test (`samples=500`/class on 1 KiB sparse vs dense forgeries): sparse_mean = **1296.67 ns**, dense_mean = **1295.95 ns**, Welch `t` = **1.4277** (`|t| < 4.5` pass = **`true`**)
- **Dual-KDF Half-Collapse Independence:** Argon2id-surviving avalanche = **0.4955**, `cnn_kdf_memhard`-surviving avalanche = **0.4935**, verified = **`true`**
- **`FastChaCha` Per-64-KiB Chaotic Ratchet Audit:** chunk 0 vs chunk 1 Pearson corr = **0.005805**, recipe-dependent & uncorrelated verified = **`true`**
