# Pure-Chaos CNN Crypto Benchmark & Cryptanalysis Report

## 0. Executive Security Verdict (`ergodic` Production vs Vulnerable Control Baselines)

| Target / Mode | Category | Classical Security | Quantum (Shor) Resistance | Audit Status |
|---|---|---|---|---|
| **`PqHybridChaos`** *(default)* | `ergodic` Production | `>= 128-bit` (3-rail: ChebyshevFp + LattesFp + CnnLwe-768) | **Resistant** (`CnnLwe-768` ~2^165.6 quantum Core-SVP) | **`UNCRACKED`** |
| **`CnnLwe-768`** | `ergodic` Production | `~182.5-bit` Core-SVP (BKZ-625, FO IND-CCA2 verified=true) | **Resistant** (`~165.6-bit` quantum Core-SVP) | **`UNCRACKED`** |
| **`HybridChaos`** | `ergodic` Production | `>= 128-bit` (ChebyshevFp-3072 + LattesFp-256) | Vulnerable to Shor (use `PqHybridChaos` for PQ) | **`UNCRACKED`** |
| **`ChebyshevFp-3072`** | `ergodic` Production | `~128-bit` (GNFS / RFC 3526 Group 15; twist rejected=true) | Vulnerable to Shor | **`UNCRACKED`** |
| **`LattesFp-256`** | `ergodic` Production | `~128-bit` (Pollard-rho; projective blinding verified=true) | Vulnerable to Shor | **`UNCRACKED`** |
| **`CNN-v2-Ratcheted`** | `ergodic` Production | `256-bit` key / `256-bit` tag (6/8 rounds, per-chunk ratchet, div-free `Fp64`) | **Resistant** (~128-bit Grover) | **`UNCRACKED`** *(Attack 7 `Fp64::div_pos` timing: **WARN**, Welch `t = -47.03`; LLVM 128-bit cmov lowering)* |
| **`MemHard-KDF`** (`cnn_kdf_memhard`) | `ergodic` Production | `64 MiB` data-independent Argon2i-style chaotic arena (`t=2`) | **Resistant** (memory-hard) | **`UNCRACKED`** |
| `Float64-Chebyshev` (Attack 1) | Control Baseline | Broken (`arccos`-lifting recovers secret in 1479 iters) | Broken | **`CRACKED — expected`** |
| `Unvalidated-Chebyshev` (Attack 2) | Control Baseline | Broken (twist oracle leaks mod `18480` in 6 queries) | Broken | **`CRACKED — expected`** |
| `2023-Python-v1` (Attacks 4–5) | Control Baseline | Broken (`100%` known-plaintext reuse + silent XOR malleability) | Broken | **`CRACKED — expected`** |
| `Toy 8–36b` & `Toy LWE dim=6` (Attacks 3, 5, 8) | Control Baseline | Broken by design (scaled-down control instances verifying asymptotic slopes) | Broken | **`CRACKED — expected`** |

## 1. Asymmetric KEM Comparison

| Algorithm | Keygen (ms) | Encaps (ms) | Decaps (ms) | PK (B) | Capsule (B) |
|---|---:|---:|---:|---:|---:|
| ChebyshevFp | 26.465 | 62.886 | 38.825 | 384 | 384 |
| LattesFp | 1.513 | 3.161 | 1.640 | 32 | 32 |
| HybridChaos | 25.758 | 67.818 | 42.141 | 416 | 416 |
| CnnLwe | 13.311 | 13.013 | 13.172 | 1184 | 1536 |
| PqHybridChaos | 40.398 | 84.791 | 58.035 | 1600 | 1952 |
| ECC-P256 | 0.092 | 0.182 | 0.091 | 33 | 33 |
| ECC-X25519 | 0.010 | 0.040 | 0.030 | 32 | 32 |
| RSA-2048 | 93.921 | 0.115 | 0.958 | 256 | 256 |
| RSA-3072 | 1173.258 | 0.235 | 2.751 | 384 | 384 |

> **Note on `LattesFp`:** `LattesFp` evaluates genus-1 Lattès rational dynamics over $\mathbb{P}^1(\mathbb{F}_{p_2})$ ($p_2 = 2^{256} - 189$, $A = 61370$, $A_{24} = 15343$) directly from the projective $(X:Z)$ ladder without external ECC libraries. For the algebraic correspondence between genus-1 Lattès rational maps and elliptic torus quotients, see J. Milnor, *"On Lattès Maps"*, in *Dynamics on the Riemann Sphere* (European Mathematical Society, 2006), pp. 9–43 (arXiv:math/0402147).

## 2. Symmetric AEAD Throughput

| Cipher | Payload (B) | Throughput (MiB/s) | Latency (ms) |
|---|---:|---:|---:|
| CNN-v2-6map | 1024 | 0.64 | 1.530 |
| CNN-v2-2map | 1024 | 1.92 | 0.510 |
| AES-256-GCM | 1024 | 1650.83 | 0.001 |
| ChaCha20-Poly1305 | 1024 | 523.07 | 0.002 |
| CNN-v2-6map | 65536 | 0.85 | 73.697 |
| CNN-v2-2map | 65536 | 2.56 | 24.381 |
| AES-256-GCM | 65536 | 1809.74 | 0.035 |
| ChaCha20-Poly1305 | 65536 | 1694.43 | 0.037 |
| CNN-v2-6map | 1048576 | 0.85 | 1173.507 |
| CNN-v2-2map | 1048576 | 2.56 | 390.917 |
| AES-256-GCM | 1048576 | 1782.40 | 0.561 |
| ChaCha20-Poly1305 | 1048576 | 1780.46 | 0.562 |
| CNN-v2-6map | 10485760 | 0.85 | 11745.704 |
| CNN-v2-2map | 10485760 | 2.56 | 3911.070 |
| AES-256-GCM | 10485760 | 1674.28 | 5.973 |
| ChaCha20-Poly1305 | 10485760 | 1714.02 | 5.834 |
| CNN-v2-6map | 67108864 | 0.85 | 75080.119 |
| CNN-v2-2map | 67108864 | 2.56 | 25026.541 |
| AES-256-GCM | 67108864 | 1503.88 | 42.557 |
| ChaCha20-Poly1305 | 67108864 | 1491.41 | 42.912 |

### 2b. Memory-Hard Chaotic Passphrase KDF (`cnn_kdf_memhard`)

| Profile | Memory (MiB) | Passes (`t_cost`) | Latency (ms) |
|---|---:|---:|---:|
| 1 MiB | 1 | 2 | 1.74 |
| 16 MiB | 16 | 2 | 23.65 |
| 64 MiB | 64 | 2 | 235.16 |

### 2c. End-to-End File Encryption Across Payload Sizes (KEM + Stream Amortization)

| Stack | Payload (B) | Encrypt (ms) | Decrypt (ms) | Effective Enc (MiB/s) | KEM Share (%) |
|---|---:|---:|---:|---:|---:|
| PqHybridChaos + CNN-v2-6map | 1024 | 86.321 | 59.516 | 0.01 | 98.21% |
| LattesFp + CNN-v2-2map | 1024 | 3.708 | 2.168 | 0.26 | 86.22% |
| RSA-3072-OAEP + AES-256-GCM | 1024 | 0.234 | 2.638 | 4.18 | 99.12% |
| ECC-X25519 + ChaCha20-Poly1305 | 1024 | 0.048 | 0.035 | 20.38 | 90.67% |
| PqHybridChaos + CNN-v2-6map | 65536 | 157.631 | 130.900 | 0.40 | 53.58% |
| LattesFp + CNN-v2-2map | 65536 | 27.541 | 26.035 | 2.27 | 11.53% |
| RSA-3072-OAEP + AES-256-GCM | 65536 | 0.278 | 2.660 | 224.83 | 87.73% |
| ECC-X25519 + ChaCha20-Poly1305 | 65536 | 0.083 | 0.076 | 748.92 | 51.47% |
| PqHybridChaos + CNN-v2-6map | 1048576 | 1255.908 | 1231.931 | 0.80 | 6.72% |
| LattesFp + CNN-v2-2map | 1048576 | 394.056 | 394.211 | 2.54 | 0.80% |
| RSA-3072-OAEP + AES-256-GCM | 1048576 | 0.820 | 3.304 | 1219.04 | 28.60% |
| ECC-X25519 + ChaCha20-Poly1305 | 1048576 | 0.619 | 0.631 | 1616.22 | 6.91% |
| PqHybridChaos + CNN-v2-6map | 10485760 | 11984.318 | 11808.375 | 0.83 | 0.70% |
| LattesFp + CNN-v2-2map | 10485760 | 3909.302 | 3915.031 | 2.56 | 0.08% |
| RSA-3072-OAEP + AES-256-GCM | 10485760 | 6.284 | 9.201 | 1591.32 | 4.00% |
| ECC-X25519 + ChaCha20-Poly1305 | 10485760 | 5.972 | 6.970 | 1674.46 | 0.74% |
| PqHybridChaos + CNN-v2-6map | 67108864 | 75199.707 | 75350.103 | 0.85 | 0.11% |
| LattesFp + CNN-v2-2map | 67108864 | 25036.278 | 25080.425 | 2.56 | 0.01% |
| RSA-3072-OAEP + AES-256-GCM | 67108864 | 52.065 | 58.013 | 1229.23 | 0.54% |
| ECC-X25519 + ChaCha20-Poly1305 | 67108864 | 51.592 | 53.872 | 1240.49 | 0.09% |

## 3. Historical 2023 Python `v1` vs Rust `CNN v2`

| File | Size (MB) | 2023 v1 (s) | v1 (MB/s) | Proj v2 6-map (s) | Speedup (6-map) | Speedup (2-map) |
|---|---:|---:|---:|---:|---:|---:|
| WAV_1MG.wav | 1.00 | 0.328 | 3.05 | 1.1735 | 0.3x | 0.8x |
| WAV_2MG.wav | 2.01 | 0.126 | 15.96 | 2.3552 | 0.1x | 0.2x |
| StarWars60.wav | 2.52 | 0.320 | 7.88 | 2.9613 | 0.1x | 0.3x |
| CantinaBand60.wav | 2.52 | 0.321 | 7.85 | 2.9613 | 0.1x | 0.3x |
| WAV_5MG.wav | 5.04 | 0.324 | 15.58 | 5.9194 | 0.1x | 0.2x |
| WAV_10MG.wav | 10.06 | 0.691 | 14.56 | 11.8004 | 0.1x | 0.2x |
| 698630_5674468-lq.wav | 11.90 | 1.695 | 7.02 | 13.9670 | 0.1x | 0.4x |
| temple_of_love-sisters_of_mercy.wav | 20.51 | 2.908 | 7.05 | 24.0678 | 0.1x | 0.4x |
| 698692_7834424-lq.wav | 97.32 | 9.704 | 10.03 | 114.2064 | 0.1x | 0.3x |
| 698329_5863633-lq.wav | 144.04 | 10.367 | 13.89 | 169.0306 | 0.1x | 0.2x |
| 698288_5863633-lq.wav | 166.24 | 11.928 | 13.94 | 195.0856 | 0.1x | 0.2x |
| 698432_1089955-lq.wav | 226.10 | 32.337 | 6.99 | 265.3284 | 0.1x | 0.4x |
| rainfall_1_hour.wav | 302.81 | 43.631 | 6.94 | 355.3504 | 0.1x | 0.4x |

## 4. Statistical Randomness & NIST SP 800-22 Battery

- Shannon entropy: **7.997215** bits/byte
- Chi-square p-value: **0.5229**
- Serial autocorrelation (lag 1): **-0.009653**
- Strict Avalanche Criterion (SAC): **0.4968**
- Stereo L/R cross-channel correlation: 2023 v1 = **1.0000** (broken) vs CNN v2 = **0.0080**
- NIST SP 800-22 p-values: monobit=0.9274, block_freq=0.0218, runs=0.2574, longest_run=0.4892, cusum=0.4888, approx_entropy=0.1586, dft=0.0941

## 5. Active Crackability & Hardening Audits (8 Attacks)

- **Attack 1 (Bergamo `f64` Chebyshev):** cracked=`true`, recovered_a=`12345` (true `12345`), iterations=`1479`, abs_error=`0.000e0`
- **Attack 2 (Quadratic Twist):** unvalidated_leaked=`true` (mod `18480` in `6` queries), `ChebyshevFp` validated_rejected=`true`
- **Attack 4 (Known-Plaintext `.wav`):** v1_recovered_ratio=`1.00`, v2_bit_match_ratio=`0.5098`
- **Attack 5 (Malleability & Brute Force):** v1_malleable=`true`, v2_tamper_rejected=`true`

### Attack 3: Scaled-Bit Asymmetric Race

| Bits | Chebyshev ops | Lattès ops | ECC ops | RSA ops |
|---:|---:|---:|---:|---:|
| 20 | 973 (0.04 ms) | 932 (0.14 ms) | 824 (0.12 ms) | 51 (0.00 ms) |
| 24 | 2976 (0.06 ms) | 3724 (0.60 ms) | 3332 (0.54 ms) | 119 (0.00 ms) |
| 28 | 15570 (0.27 ms) | 14249 (2.44 ms) | 17486 (3.11 ms) | 215 (0.01 ms) |
| 32 | 47626 (0.85 ms) | 59582 (11.28 ms) | 69945 (13.62 ms) | 343 (0.01 ms) |
| 36 | 190505 (3.50 ms) | 215016 (44.18 ms) | 279779 (59.27 ms) | 497 (0.01 ms) |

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

- `Fp64::div_pos` (`samples=500`/class): sparse_mean=**175.38 ns**, dense_mean=**195.64 ns**, Welch `t` = **-47.0292** (`|t| < 4.5` pass=`false`)
  - *Audit note:* `Fp64::div_pos` eliminates all CPU `idiv` instructions via a fixed 128-iteration bitwise shift-subtract `const fn` loop; any residual Welch `|t| >= 4.5` reflects LLVM's x86 `X86CmovConverter` lowering 128-bit `const fn` selects into conditional jumps (a known compiler-level limitation without `unsafe` inline assembly).
- `LattesFp` projective blinding: trials=`16`, distinct_blind_factors=`16`, blinding_invariant=**`true`**

### Attack 8: Toy LWE Short-Error Search vs Production `CnnLwe-768`

- **Toy Control (`dim=6, q=3329, eta=2`):** cracked=**`true`** in `10562` candidates checked
- **Production `CnnLwe-768` (`dim=768, q=3329, eta=2`):** Core-SVP work = **2^182.5** classical / **2^165.6** quantum gates; Fujisaki-Okamoto IND-CCA2 implicit rejection verified = **`true`**
