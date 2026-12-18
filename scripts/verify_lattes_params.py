#!/usr/bin/env python3
"""Independent parameter verification for LattesFp (genus-1 Lattes rational map over F_{p2}).

Verifies:
  1. Prime modulus p_2 = 2^256 - 189
  2. Curve parameter A = 61370 and A24 = (A + 2) / 4 = 15343
  3. Main subgroup prime order n_2 (255-bit prime) and twist prime order n_1 (254-bit prime),
     plus the Hasse trace bound and 4*n_2 + 4*n_1 == 2*(p_2 + 1)
  4. Generator g_x = L_4(3) has exact prime order n_2 (and twist point L_4(2) has exact prime order n_1)
  5. Exact commutativity test vector L_b(L_a(g_x)) == L_a(L_b(g_x))

Reference:
  J. Milnor, "On Lattes Maps", in Dynamics on the Riemann Sphere (EMS, 2006),
  pp. 9-43 (arXiv:math/0402147).
"""

import math
import sys

P2 = (1 << 256) - 189
P2_HEX = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF43

A = 61370
A24_EXPECTED = 15343

# Main-curve cofactor-4 prime order n_2 (#E(F_{p2}) = 4 * n_2)
N2 = 0x4000000000000000000000000000000041955AA52F59439B1A47B190EEDD4AF5
# Quadratic-twist cofactor-4 prime order n_1 (#E'(F_{p2}) = 4 * n_1)
N1 = 0x3FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFBE6AA55AD0A6BC64E5B84E6F1122B4AD

GX_EXPECTED = 0xA1028233549EC495DA954C2086172747289D64A69DDFBA1665B1363F76932FD6

VEC_A = 0x123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0
VEC_B = 0xFEDCBA9876543210FEDCBA9876543210FEDCBA9876543210FEDCBA9876543210
VEC_EXPECTED = 0x79BA94A81C8BC48BF6491A83BF1E67A36FDD4B84E81D0F6027FA2D7026C090DF


def is_probable_prime(n: int) -> bool:
    """Miller-Rabin primality test with 40 deterministic small prime bases."""
    if n < 2:
        return False
    small_primes = [
        2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61,
        67, 71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137,
        139, 149, 151, 157, 163, 167, 173,
    ]
    for sp in small_primes:
        if n == sp:
            return True
        if n % sp == 0:
            return False
    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for a in small_primes:
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def lattes_ladder_proj(k: int, x1: int, p: int = P2, a24: int = A24_EXPECTED) -> tuple[int, int]:
    """Projective (X : Z) Lattes rational map ladder for scalar k at affine x1 mod p."""
    x1_mod = x1 % p
    x2, z2 = 1, 0
    x3, z3 = x1_mod, 1
    swap = 0
    for bit_idx in range(255, -1, -1):
        kt = (k >> bit_idx) & 1
        if swap ^ kt:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = kt

        a = (x2 + z2) % p
        aa = (a * a) % p
        b = (x2 - z2) % p
        bb = (b * b) % p
        e = (aa - bb) % p
        c = (x3 + z3) % p
        d = (x3 - z3) % p
        da = (d * a) % p
        cb = (c * b) % p

        x3 = pow(da + cb, 2, p)
        z3 = (x1_mod * pow(da - cb, 2, p)) % p
        x2 = (aa * bb) % p
        z2 = (e * (bb + a24 * e)) % p

    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2
    return x2, z2


def lattes_eval_affine(k: int, x1: int) -> int:
    x2, z2 = lattes_ladder_proj(k, x1)
    assert z2 != 0, f"Unexpected point at infinity for k={hex(k)}, x1={hex(x1)}"
    return (x2 * pow(z2, P2 - 2, P2)) % P2


def legendre_curve_rhs(x: int) -> int:
    rhs = (pow(x, 3, P2) + A * pow(x, 2, P2) + x) % P2
    return pow(rhs, (P2 - 1) // 2, P2)


def main() -> int:
    # 1. Field prime p_2 = 2^256 - 189
    assert P2 == P2_HEX, "p_2 hex mismatch"
    assert P2.bit_length() == 256, "p_2 must be 256 bits"
    assert is_probable_prime(P2), "p_2 must be prime"

    # 2. Curve parameter A = 61370 and A24 = 15343
    assert (A + 2) % 4 == 0, "A + 2 must be divisible by 4"
    a24 = (A + 2) // 4
    assert a24 == A24_EXPECTED, f"A24 mismatch: {a24} != {A24_EXPECTED}"
    # Verify A^2 - 4 is non-zero mod p_2 (non-singular curve)
    assert (A * A - 4) % P2 != 0, "Singular curve"

    # 3. Main order 4*n_2 and twist order 4*n_1
    assert N2.bit_length() == 255, f"n_2 bit length expected 255, got {N2.bit_length()}"
    assert is_probable_prime(N2), "n_2 must be prime"
    assert N1.bit_length() == 254, f"n_1 bit length expected 254, got {N1.bit_length()}"
    assert is_probable_prime(N1), "n_1 must be prime"

    main_order = 4 * N2
    twist_order = 4 * N1
    assert main_order + twist_order == 2 * (P2 + 1), "Hasse twist-order identity failed"
    trace = (P2 + 1) - main_order
    assert abs(trace) <= 2 * math.isqrt(P2), "Hasse bound violated"

    # 4. Generator g_x = L_4(3) and its exact prime order n_2
    assert legendre_curve_rhs(3) == 1, "x = 3 must lie on main curve E(F_{p2})"
    gx = lattes_eval_affine(4, 3)
    assert gx == GX_EXPECTED, f"g_x mismatch: {hex(gx)} != {hex(GX_EXPECTED)}"
    assert legendre_curve_rhs(gx) == 1, "g_x must lie on main curve E(F_{p2})"
    _, z_n2 = lattes_ladder_proj(N2, gx)
    assert z_n2 == 0, "L_{n_2}(g_x) must equal infinity (Z == 0)"
    _, z_n2_minus_1 = lattes_ladder_proj(N2 - 1, gx)
    assert z_n2_minus_1 != 0, "L_{n_2 - 1}(g_x) must not equal infinity"

    # Also verify twist point x = 2 -> t_x = L_4(2) has exact prime order n_1
    assert legendre_curve_rhs(2) == P2 - 1, "x = 2 must lie on quadratic twist E'(F_{p2})"
    tx = lattes_eval_affine(4, 2)
    _, z_n1 = lattes_ladder_proj(N1, tx)
    assert z_n1 == 0, "L_{n_1}(L_4(2)) must equal infinity (Z == 0)"
    _, z_n1_minus_1 = lattes_ladder_proj(N1 - 1, tx)
    assert z_n1_minus_1 != 0, "L_{n_1 - 1}(L_4(2)) must not equal infinity"

    # 5. Exact commutativity test vector
    ax = lattes_eval_affine(VEC_A, gx)
    bx = lattes_eval_affine(VEC_B, gx)
    bax = lattes_eval_affine(VEC_B, ax)
    abx = lattes_eval_affine(VEC_A, bx)
    assert bax == VEC_EXPECTED, f"L_b(L_a(g_x)) mismatch: {hex(bax)}"
    assert abx == VEC_EXPECTED, f"L_a(L_b(g_x)) mismatch: {hex(abx)}"

    print("OK: LattesFp parameters verified:")
    print(f"  p_2 = 2^256 - 189 ({P2.bit_length()}-bit prime)")
    print(f"  A   = {A}, A24 = {a24}")
    print(f"  n_2 = {hex(N2)} ({N2.bit_length()}-bit prime, #E = 4*n_2)")
    print(f"  n_1 = {hex(N1)} ({N1.bit_length()}-bit prime, #E' = 4*n_1)")
    print(f"  g_x = L_4(3) = {hex(gx)} (verified exact order n_2)")
    print(f"  commutativity vector L_b(L_a(g_x)) == L_a(L_b(g_x)) == {hex(bax)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
