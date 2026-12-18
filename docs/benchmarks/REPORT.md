# Pure-Chaos CNN Crypto Benchmark & Cryptanalysis Report

## 1. Asymmetric KEM Comparison

| Algorithm | Keygen (ms) | Encaps (ms) | Decaps (ms) | PK (B) | Capsule (B) |
|---|---:|---:|---:|---:|---:|
| ChebyshevFp | 19.274 | 56.059 | 37.216 | 384 | 384 |
| LattesFp | 0.096 | 0.196 | 0.099 | 32 | 32 |
| HybridChaos | 18.888 | 56.196 | 37.204 | 416 | 416 |
| ECC-P256 | 0.092 | 0.185 | 0.091 | 33 | 33 |
| ECC-X25519 | 0.010 | 0.040 | 0.030 | 32 | 32 |
| RSA-2048 | 83.824 | 0.098 | 0.825 | 256 | 256 |
| RSA-3072 | 1026.640 | 0.206 | 2.483 | 384 | 384 |

> **Note on `LattesFp`:** `LattesFp` evaluates genus-1 Lattès rational dynamics over $\mathbb{P}^1(\mathbb{F}_{p_2})$ ($p_2 = 2^{256} - 189$, $A = 61370$, $A_{24} = 15343$) directly from the projective $(X:Z)$ ladder without external ECC libraries. For the algebraic correspondence between genus-1 Lattès rational maps and elliptic torus quotients, see J. Milnor, *"On Lattès Maps"*, in *Dynamics on the Riemann Sphere* (European Mathematical Society, 2006), pp. 9–43 (arXiv:math/0402147).

## 2. Symmetric AEAD Throughput

| Cipher | Payload (B) | Throughput (MiB/s) | Latency (ms) |
|---|---:|---:|---:|
| CNN-v2-6map | 1024 | 21.90 | 0.045 |
| CNN-v2-2map | 1024 | 57.19 | 0.017 |
| AES-256-GCM | 1024 | 1645.04 | 0.001 |
| ChaCha20-Poly1305 | 1024 | 521.62 | 0.002 |
| CNN-v2-6map | 65536 | 39.25 | 1.593 |
| CNN-v2-2map | 65536 | 96.97 | 0.645 |
| AES-256-GCM | 65536 | 1884.37 | 0.033 |
| ChaCha20-Poly1305 | 65536 | 1657.91 | 0.038 |
| CNN-v2-6map | 1048576 | 39.32 | 25.432 |
| CNN-v2-2map | 1048576 | 96.18 | 10.398 |
| AES-256-GCM | 1048576 | 1791.38 | 0.558 |
| ChaCha20-Poly1305 | 1048576 | 1740.38 | 0.575 |

## 3. Historical 2023 Python `v1` vs Rust `CNN v2`

| File | Size (MB) | 2023 v1 (s) | v1 (MB/s) | Proj v2 6-map (s) | Speedup (6-map) | Speedup (2-map) |
|---|---:|---:|---:|---:|---:|---:|
| WAV_1MG.wav | 1.00 | 0.328 | 3.05 | 0.0254 | 12.9x | 31.5x |
| WAV_2MG.wav | 2.01 | 0.126 | 15.96 | 0.0510 | 2.5x | 6.0x |
| StarWars60.wav | 2.52 | 0.320 | 7.88 | 0.0642 | 5.0x | 12.2x |
| CantinaBand60.wav | 2.52 | 0.321 | 7.85 | 0.0642 | 5.0x | 12.2x |
| WAV_5MG.wav | 5.04 | 0.324 | 15.58 | 0.1283 | 2.5x | 6.2x |
| WAV_10MG.wav | 10.06 | 0.691 | 14.56 | 0.2557 | 2.7x | 6.6x |
| 698630_5674468-lq.wav | 11.90 | 1.695 | 7.02 | 0.3027 | 5.6x | 13.7x |
| temple_of_love-sisters_of_mercy.wav | 20.51 | 2.908 | 7.05 | 0.5216 | 5.6x | 13.6x |
| 698692_7834424-lq.wav | 97.32 | 9.704 | 10.03 | 2.4751 | 3.9x | 9.6x |
| 698329_5863633-lq.wav | 144.04 | 10.367 | 13.89 | 3.6632 | 2.8x | 6.9x |
| 698288_5863633-lq.wav | 166.24 | 11.928 | 13.94 | 4.2279 | 2.8x | 6.9x |
| 698432_1089955-lq.wav | 226.10 | 32.337 | 6.99 | 5.7502 | 5.6x | 13.8x |
| rainfall_1_hour.wav | 302.81 | 43.631 | 6.94 | 7.7011 | 5.7x | 13.9x |

## 4. Statistical Randomness & NIST SP 800-22 Battery

- Shannon entropy: **7.997507** bits/byte
- Chi-square p-value: **0.9114**
- Serial autocorrelation (lag 1): **-0.006919**
- Strict Avalanche Criterion (SAC): **0.5016**
- Stereo L/R cross-channel correlation: 2023 v1 = **1.0000** (broken) vs CNN v2 = **-0.0244**
- NIST SP 800-22 p-values: monobit=0.0368, block_freq=0.0376, runs=0.6032, longest_run=0.8894, cusum=0.0558, approx_entropy=0.1169, dft=0.1446

## 5. Active Crackability Harnesses (5 Attacks)

- **Attack 1 (Bergamo `f64` Chebyshev):** cracked=`true`, recovered_a=`12345` (true `12345`), iterations=`1479`, abs_error=`0.000e0`
- **Attack 2 (Quadratic Twist):** unvalidated_leaked=`true` (mod `18480` in `6` queries), `ChebyshevFp` validated_rejected=`true`
- **Attack 4 (Known-Plaintext `.wav`):** v1_recovered_ratio=`1.00`, v2_bit_match_ratio=`0.4980`
- **Attack 5 (Malleability & Brute Force):** v1_malleable=`true`, v2_tamper_rejected=`true`

### Attack 3: Scaled-Bit Asymmetric Race

| Bits | Chebyshev ops | Lattès ops | ECC ops | RSA ops |
|---:|---:|---:|---:|---:|
| 20 | 973 (0.04 ms) | 932 (0.14 ms) | 824 (0.13 ms) | 51 (0.00 ms) |
| 24 | 2976 (0.06 ms) | 3724 (0.59 ms) | 3332 (0.54 ms) | 119 (0.00 ms) |
| 28 | 15570 (0.27 ms) | 14249 (2.45 ms) | 17486 (3.08 ms) | 215 (0.01 ms) |
| 32 | 47626 (1.19 ms) | 59582 (11.39 ms) | 69945 (13.80 ms) | 343 (0.01 ms) |
| 36 | 190505 (4.24 ms) | 215016 (44.64 ms) | 279779 (60.17 ms) | 497 (0.01 ms) |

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
