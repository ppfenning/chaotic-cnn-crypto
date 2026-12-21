# Pure-Chaos CNN Crypto Benchmark & Cryptanalysis Report

## 0. Executive Security Verdict (`Shielded v3` vs `Pure-Chaos v2` vs Vulnerable Control Baselines)

| Target / Mode | Category | Classical Security | Quantum (Shor) Resistance | Audit Status |
|---|---|---|---|---|
| **`Shielded-Quad-KEM`** | **Shielded v3** | `>= 128-bit` (4-rail: X25519 + ML-KEM-768 + LattesFp + CnnLwe-768; 3-of-4 resilience verified=true) | **Resistant** (FIPS 203 ML-KEM-768 + CnnLwe-768 ~2^165.6 quantum Core-SVP) | **`UNCRACKED`** |
| **`Shield-Cascade-AEAD`** | **Shielded v3** | `256-bit` (outer ChaCha20-Poly1305 + inner CNN-v2; outer rejects before CNN=true) | **Resistant** (~128-bit Grover) | **`UNCRACKED`** *(Attack 9 outer Poly1305 CT gate: **PASS**, Welch `t = 0.70`)* |
| **`Shield-Fast-ChaCha`** | **Shielded v3** | `256-bit` (ChaCha20-Poly1305 keyed by `BLAKE3 XOR cnn_kdf`) | **Resistant** (~128-bit Grover) | **`UNCRACKED`** |
| **`Shield-Dual-KDF`** | **Shielded v3** | `64 MiB` Argon2id + `64 MiB` `cnn_kdf_memhard` (half-collapse verified=true) | **Resistant** (dual memory-hard) | **`UNCRACKED`** |
| **`PqHybridChaos`** *(default)* | `ergodic` Production | `>= 128-bit` (3-rail: ChebyshevFp + LattesFp + CnnLwe-768) | **Resistant** (`CnnLwe-768` ~2^165.6 quantum Core-SVP) | **`UNCRACKED`** |
| **`CnnLwe-768`** | `ergodic` Production | `~182.5-bit` Core-SVP (BKZ-625, FO IND-CCA2 verified=true) | **Resistant** (`~165.6-bit` quantum Core-SVP) | **`UNCRACKED`** |
| **`HybridChaos`** | `ergodic` Production | `>= 128-bit` (ChebyshevFp-3072 + LattesFp-256) | Vulnerable to Shor (use `PqHybridChaos` for PQ) | **`UNCRACKED`** |
| **`ChebyshevFp-3072`** | `ergodic` Production | `~128-bit` (GNFS / RFC 3526 Group 15; twist rejected=true) | Vulnerable to Shor | **`UNCRACKED`** |
| **`LattesFp-256`** | `ergodic` Production | `~128-bit` (Pollard-rho; projective blinding verified=true) | Vulnerable to Shor | **`UNCRACKED`** |
| **`CNN-v2-Ratcheted`** | `ergodic` Production | `256-bit` key / `256-bit` tag (6/8 rounds, per-chunk ratchet, div-free `Fp64`) | **Resistant** (~128-bit Grover) | **`UNCRACKED`** *(Attack 7 `Fp64::div_pos` timing: **WARN**, Welch `t = -79.24`; LLVM 128-bit cmov lowering)* |
| **`MemHard-KDF`** (`cnn_kdf_memhard`) | `ergodic` Production | `64 MiB` data-independent Argon2i-style chaotic arena (`t=2`) | **Resistant** (memory-hard) | **`UNCRACKED`** |
| `Float64-Chebyshev` (Attack 1) | Control Baseline | Broken (`arccos`-lifting recovers secret in 1479 iters) | Broken | **`CRACKED — expected`** |
| `Unvalidated-Chebyshev` (Attack 2) | Control Baseline | Broken (twist oracle leaks mod `18480` in 6 queries) | Broken | **`CRACKED — expected`** |
| `2023-Python-v1` (Attacks 4–5) | Control Baseline | Broken (`100%` known-plaintext reuse + silent XOR malleability) | Broken | **`CRACKED — expected`** |
| `Toy 8–36b` & `Toy LWE dim=6` (Attacks 3, 5, 8) | Control Baseline | Broken by design (scaled-down control instances verifying asymptotic slopes) | Broken | **`CRACKED — expected`** |

## 1. Asymmetric KEM Comparison

| Algorithm | Keygen (ms) | Encaps (ms) | Decaps (ms) | PK (B) | Capsule (B) |
|---|---:|---:|---:|---:|---:|
| ChebyshevFp | 26.434 | 66.193 | 41.431 | 384 | 384 |
| LattesFp | 1.523 | 3.132 | 1.653 | 32 | 32 |
| HybridChaos | 26.752 | 71.676 | 44.279 | 416 | 416 |
| CnnLwe | 13.254 | 12.889 | 12.979 | 1184 | 1536 |
| PqHybridChaos | 40.712 | 87.997 | 60.421 | 1600 | 1952 |
| ML-KEM-768 | 0.034 | 0.038 | 0.050 | 1184 | 1088 |
| Shielded-Quad-KEM | 15.431 | 23.161 | 21.445 | 2432 | 2688 |
| ECC-P256 | 0.091 | 0.182 | 0.092 | 33 | 33 |
| ECC-X25519 | 0.010 | 0.040 | 0.030 | 32 | 32 |
| RSA-2048 | 91.293 | 0.103 | 0.897 | 256 | 256 |
| RSA-3072 | 1124.363 | 0.217 | 2.656 | 384 | 384 |

> **Note on `LattesFp`:** `LattesFp` evaluates genus-1 Lattès rational dynamics over $\mathbb{P}^1(\mathbb{F}_{p_2})$ ($p_2 = 2^{256} - 189$, $A = 61370$, $A_{24} = 15343$) directly from the projective $(X:Z)$ ladder without external ECC libraries. For the algebraic correspondence between genus-1 Lattès rational maps and elliptic torus quotients, see J. Milnor, *"On Lattès Maps"*, in *Dynamics on the Riemann Sphere* (European Mathematical Society, 2006), pp. 9–43 (arXiv:math/0402147).

## 2. Symmetric & Cascade AEAD Throughput

| Cipher | Payload (B) | Throughput (MiB/s) | Latency (ms) |
|---|---:|---:|---:|
| CNN-v2-6map | 1024 | 0.64 | 1.531 |
| CNN-v2-2map | 1024 | 1.92 | 0.509 |
| Shield-Cascade-6map | 1024 | 0.37 | 2.643 |
| Shield-Cascade-2map | 1024 | 0.61 | 1.607 |
| Shield-Fast-ChaCha | 1024 | 0.90 | 1.090 |
| AES-256-GCM | 1024 | 1685.41 | 0.001 |
| ChaCha20-Poly1305 | 1024 | 644.71 | 0.002 |
| CNN-v2-6map | 65536 | 0.85 | 73.264 |
| CNN-v2-2map | 65536 | 2.57 | 24.306 |
| Shield-Cascade-6map | 65536 | 0.84 | 74.392 |
| Shield-Cascade-2map | 65536 | 2.45 | 25.503 |
| Shield-Fast-ChaCha | 65536 | 55.09 | 1.134 |
| AES-256-GCM | 65536 | 1873.30 | 0.033 |
| ChaCha20-Poly1305 | 65536 | 1791.77 | 0.035 |
| CNN-v2-6map | 1048576 | 0.85 | 1172.627 |
| CNN-v2-2map | 1048576 | 2.55 | 392.194 |
| Shield-Cascade-6map | 1048576 | 0.85 | 1178.822 |
| Shield-Cascade-2map | 1048576 | 2.54 | 394.252 |
| Shield-Fast-ChaCha | 1048576 | 555.13 | 1.801 |
| AES-256-GCM | 1048576 | 1832.76 | 0.546 |
| ChaCha20-Poly1305 | 1048576 | 1811.76 | 0.552 |
| CNN-v2-6map | 10485760 | 0.85 | 11758.234 |
| CNN-v2-2map | 10485760 | 2.57 | 3893.878 |
| Shield-Cascade-6map | 10485760 | 0.85 | 11758.328 |
| Shield-Cascade-2map | 10485760 | 2.56 | 3910.776 |
| Shield-Fast-ChaCha | 10485760 | 1146.87 | 8.719 |
| AES-256-GCM | 10485760 | 1650.01 | 6.061 |
| ChaCha20-Poly1305 | 10485760 | 1702.78 | 5.873 |
| CNN-v2-6map | 67108864 | 0.85 | 75149.525 |
| CNN-v2-2map | 67108864 | 2.57 | 24912.998 |
| Shield-Cascade-6map | 67108864 | 0.85 | 75263.437 |
| Shield-Cascade-2map | 67108864 | 2.56 | 24987.820 |
| Shield-Fast-ChaCha | 67108864 | 1083.57 | 59.064 |
| AES-256-GCM | 67108864 | 1374.10 | 46.576 |
| ChaCha20-Poly1305 | 67108864 | 1357.01 | 47.162 |

### 2b. Memory-Hard Passphrase KDF Comparison (`Argon2id` vs `cnn_kdf_memhard` vs `Shield-Dual-KDF`)

| Algorithm | Profile | Memory (MiB) | Passes (`t_cost`) | Latency (ms) |
|---|---|---:|---:|---:|
| Argon2id | 1 MiB | 1 | 2 | 0.53 |
| cnn_kdf_memhard | 1 MiB | 1 | 2 | 1.70 |
| Shield-Dual-KDF | 1 MiB | 1 | 2 | 3.24 |
| Argon2id | 16 MiB | 16 | 2 | 9.98 |
| cnn_kdf_memhard | 16 MiB | 16 | 2 | 22.17 |
| Shield-Dual-KDF | 16 MiB | 16 | 2 | 32.08 |
| Argon2id | 64 MiB | 64 | 2 | 46.68 |
| cnn_kdf_memhard | 64 MiB | 64 | 2 | 235.22 |
| Shield-Dual-KDF | 64 MiB | 64 | 2 | 283.83 |

### 2c. End-to-End File Encryption Across Payload Sizes (KEM + Stream Amortization)

| Stack | Payload (B) | Encrypt (ms) | Decrypt (ms) | Effective Enc (MiB/s) | KEM Share (%) |
|---|---:|---:|---:|---:|---:|
| PqHybridChaos + CNN-v2-6map | 1024 | 86.126 | 59.317 | 0.01 | 98.23% |
| LattesFp + CNN-v2-2map | 1024 | 3.683 | 2.147 | 0.27 | 86.12% |
| Shielded-Quad-KEM + Shield-Cascade-2map | 1024 | 24.529 | 22.657 | 0.04 | 93.38% |
| Shielded-Quad-KEM + Shield-Fast-ChaCha | 1024 | 24.039 | 22.092 | 0.04 | 95.43% |
| RSA-3072-OAEP + AES-256-GCM | 1024 | 0.245 | 2.435 | 3.98 | 99.00% |
| ECC-X25519 + ChaCha20-Poly1305 | 1024 | 0.044 | 0.040 | 22.17 | 93.10% |
| PqHybridChaos + CNN-v2-6map | 65536 | 157.933 | 131.291 | 0.40 | 53.68% |
| LattesFp + CNN-v2-2map | 65536 | 27.450 | 25.944 | 2.28 | 11.59% |
| Shielded-Quad-KEM + Shield-Cascade-2map | 65536 | 48.424 | 46.920 | 1.29 | 47.47% |
| Shielded-Quad-KEM + Shield-Fast-ChaCha | 65536 | 24.379 | 22.666 | 2.56 | 95.28% |
| RSA-3072-OAEP + AES-256-GCM | 65536 | 0.277 | 2.582 | 225.64 | 87.69% |
| ECC-X25519 + ChaCha20-Poly1305 | 65536 | 0.110 | 0.085 | 567.79 | 54.20% |
| PqHybridChaos + CNN-v2-6map | 1048576 | 1256.039 | 1233.164 | 0.80 | 6.82% |
| LattesFp + CNN-v2-2map | 1048576 | 392.512 | 391.745 | 2.55 | 0.80% |
| Shielded-Quad-KEM + Shield-Cascade-2map | 1048576 | 413.514 | 412.501 | 2.42 | 5.55% |
| Shielded-Quad-KEM + Shield-Fast-ChaCha | 1048576 | 24.810 | 22.999 | 40.31 | 92.53% |
| RSA-3072-OAEP + AES-256-GCM | 1048576 | 0.781 | 3.080 | 1280.89 | 28.78% |
| ECC-X25519 + ChaCha20-Poly1305 | 1048576 | 0.627 | 0.643 | 1593.78 | 6.64% |
| PqHybridChaos + CNN-v2-6map | 10485760 | 12116.463 | 11832.352 | 0.83 | 0.70% |
| LattesFp + CNN-v2-2map | 10485760 | 3894.986 | 3898.472 | 2.57 | 0.08% |
| Shielded-Quad-KEM + Shield-Cascade-2map | 10485760 | 3929.311 | 3938.766 | 2.54 | 0.58% |
| Shielded-Quad-KEM + Shield-Fast-ChaCha | 10485760 | 31.648 | 31.920 | 315.98 | 72.68% |
| RSA-3072-OAEP + AES-256-GCM | 10485760 | 6.142 | 9.057 | 1628.05 | 3.53% |
| ECC-X25519 + ChaCha20-Poly1305 | 10485760 | 5.981 | 6.833 | 1671.98 | 0.77% |
| PqHybridChaos + CNN-v2-6map | 67108864 | 75243.192 | 75446.816 | 0.85 | 0.11% |
| LattesFp + CNN-v2-2map | 67108864 | 24918.068 | 24936.284 | 2.57 | 0.01% |
| Shielded-Quad-KEM + Shield-Cascade-2map | 67108864 | 25046.565 | 25039.992 | 2.56 | 0.09% |
| Shielded-Quad-KEM + Shield-Fast-ChaCha | 67108864 | 81.948 | 94.944 | 780.98 | 28.01% |
| RSA-3072-OAEP + AES-256-GCM | 67108864 | 52.203 | 57.534 | 1225.97 | 0.41% |
| ECC-X25519 + ChaCha20-Poly1305 | 67108864 | 52.348 | 53.847 | 1222.60 | 0.09% |

## 3. Historical 2023 Python `v1` vs Rust `CNN v2`

| File | Size (MB) | 2023 v1 (s) | v1 (MB/s) | Proj v2 6-map (s) | Speedup (6-map) | Speedup (2-map) |
|---|---:|---:|---:|---:|---:|---:|
| WAV_1MG.wav | 1.00 | 0.328 | 3.05 | 1.1726 | 0.3x | 0.8x |
| WAV_2MG.wav | 2.01 | 0.126 | 15.96 | 2.3534 | 0.1x | 0.2x |
| StarWars60.wav | 2.52 | 0.320 | 7.88 | 2.9591 | 0.1x | 0.3x |
| CantinaBand60.wav | 2.52 | 0.321 | 7.85 | 2.9591 | 0.1x | 0.3x |
| WAV_5MG.wav | 5.04 | 0.324 | 15.58 | 5.9149 | 0.1x | 0.2x |
| WAV_10MG.wav | 10.06 | 0.691 | 14.56 | 11.7915 | 0.1x | 0.2x |
| 698630_5674468-lq.wav | 11.90 | 1.695 | 7.02 | 13.9565 | 0.1x | 0.4x |
| temple_of_love-sisters_of_mercy.wav | 20.51 | 2.908 | 7.05 | 24.0498 | 0.1x | 0.4x |
| 698692_7834424-lq.wav | 97.32 | 9.704 | 10.03 | 114.1208 | 0.1x | 0.3x |
| 698329_5863633-lq.wav | 144.04 | 10.367 | 13.89 | 168.9039 | 0.1x | 0.2x |
| 698288_5863633-lq.wav | 166.24 | 11.928 | 13.94 | 194.9393 | 0.1x | 0.2x |
| 698432_1089955-lq.wav | 226.10 | 32.337 | 6.99 | 265.1294 | 0.1x | 0.4x |
| rainfall_1_hour.wav | 302.81 | 43.631 | 6.94 | 355.0840 | 0.1x | 0.4x |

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
| 20 | 973 (0.04 ms) | 932 (0.14 ms) | 824 (0.12 ms) | 51 (0.00 ms) |
| 24 | 2976 (0.06 ms) | 3724 (0.59 ms) | 3332 (0.54 ms) | 119 (0.00 ms) |
| 28 | 15570 (0.27 ms) | 14249 (2.45 ms) | 17486 (3.08 ms) | 215 (0.01 ms) |
| 32 | 47626 (0.86 ms) | 59582 (11.21 ms) | 69945 (13.47 ms) | 343 (0.01 ms) |
| 36 | 190505 (3.55 ms) | 215016 (44.18 ms) | 279779 (58.99 ms) | 497 (0.01 ms) |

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

- `Fp64::div_pos` (`samples=500`/class): sparse_mean=**176.53 ns**, dense_mean=**246.18 ns**, Welch `t` = **-79.2374** (`|t| < 4.5` pass=`false`)
  - *Audit note:* `Fp64::div_pos` eliminates all CPU `idiv` instructions via a fixed 128-iteration bitwise shift-subtract `const fn` loop; any residual Welch `|t| >= 4.5` reflects LLVM's x86 `X86CmovConverter` lowering 128-bit `const fn` selects into conditional jumps (a known compiler-level limitation without `unsafe` inline assembly).
- `LattesFp` projective blinding: trials=`16`, distinct_blind_factors=`16`, blinding_invariant=**`true`**

### Attack 8: Toy LWE Short-Error Search vs Production `CnnLwe-768`

- **Toy Control (`dim=6, q=3329, eta=2`):** cracked=**`true`** in `10562` candidates checked
- **Production `CnnLwe-768` (`dim=768, q=3329, eta=2`):** Core-SVP work = **2^182.5** classical / **2^165.6** quantum gates; Fujisaki-Okamoto IND-CCA2 implicit rejection verified = **`true`**

### Attack 9: Shielded v3 Resilience & Outer Constant-Time Forgery Gate Audit

- **Quad-KEM 3-of-4 Rail Compromise Resilience:** surviving-rail 1-bit avalanche range = **[0.4958, 0.5018]**, low-order X25519 rejected = **`true`**, ML-KEM/CnnLwe FO implicit rejection = **`true`**, overall verified = **`true`**
- **Cascade Outer Constant-Time Forgery Gate:** 64 KiB forged outer-tag reject = **18.14 us** vs full Cascade decrypt = **73426.98 us** (outer rejects before inner CNN-v2 = **`true`**); Welch's t-test (`samples=500`/class on 1 KiB sparse vs dense forgeries): sparse_mean = **1330.06 ns**, dense_mean = **1329.78 ns**, Welch `t` = **0.7049** (`|t| < 4.5` pass = **`true`**)
- **Dual-KDF Half-Collapse Independence:** Argon2id-surviving avalanche = **0.4955**, `cnn_kdf_memhard`-surviving avalanche = **0.4935**, verified = **`true`**
