"""
Polynomial ring arithmetic and Number Theoretic Transform (NTT) for Module-Lattice PQC.
Supports both ML-KEM (q=3329) and ML-DSA (q=8380417) quotient rings Z_q[X]/(X^256 + 1).
"""

from __future__ import annotations

import hashlib
import numpy as np

# Degree of polynomials
N = 256

# ML-KEM parameters
KYBER_Q = 3329
KYBER_ZETA = 17  # Primitive 256-th root of unity mod 3329 (17^256 == 1 mod 3329)

# ML-DSA parameters
DILITHIUM_Q = 8380417  # 2^23 - 2^13 + 1
DILITHIUM_ZETA = pow(1753, 2, DILITHIUM_Q)  # Primitive 256-th root of unity mod 8380417


def bit_reverse_7(i: int) -> int:
    """Bit-reversal of a 7-bit integer."""
    res = 0
    for _ in range(7):
        res = (res << 1) | (i & 1)
        i >>= 1
    return res


def bit_reverse_8(i: int) -> int:
    """Bit-reversal of an 8-bit integer."""
    res = 0
    for _ in range(8):
        res = (res << 1) | (i & 1)
        i >>= 1
    return res


class PolyRing:
    """
    Polynomial arithmetic in quotient ring R_q = Z_q[X]/(X^256 + 1).
    Equipped with exact Number Theoretic Transform (NTT) forward and inverse
    and negacyclic convolution.
    """

    def __init__(self, q: int = KYBER_Q, zeta: int = KYBER_ZETA):
        self.q = q
        self.n = N
        self.zeta = zeta
        self._precompute_ntt_matrices()

    def _precompute_ntt_matrices(self) -> None:
        """Precompute Vandermonde NTT transformation matrices."""
        powers = np.arange(self.n)
        grid = np.outer(powers, powers) % self.n

        zeta_table = np.array([pow(self.zeta, int(k), self.q) for k in range(self.n)], dtype=np.int64)
        self.M = zeta_table[grid]

        zeta_inv = pow(self.zeta, -1, self.q)
        zeta_inv_table = np.array([pow(zeta_inv, int(k), self.q) for k in range(self.n)], dtype=np.int64)
        self.n_inv = pow(self.n, -1, self.q)
        self.M_inv = (self.n_inv * zeta_inv_table[grid]) % self.q

    def ntt(self, poly: np.ndarray) -> np.ndarray:
        """Forward NTT: transforms standard basis to evaluation domain."""
        return (self.M @ (poly.astype(np.int64) % self.q)) % self.q

    def intt(self, poly_ntt: np.ndarray) -> np.ndarray:
        """Inverse NTT: transforms evaluation domain back to standard basis."""
        return (self.M_inv @ (poly_ntt.astype(np.int64) % self.q)) % self.q

    def multiply_ntt(self, a_ntt: np.ndarray, b_ntt: np.ndarray) -> np.ndarray:
        """Multiply in polynomial quotient ring Z_q[X]/(X^256 + 1) using NTT representations."""
        a = self.intt(a_ntt)
        b = self.intt(b_ntt)
        prod = self.multiply(a, b)
        return self.ntt(prod)

    def multiply(self, a: np.ndarray, b: np.ndarray) -> np.ndarray:
        """
        Exact negacyclic polynomial multiplication in R_q = Z_q[X]/(X^256 + 1).
        X^256 == -1 mod (X^256 + 1).
        """
        a_c = np.where(a > self.q // 2, a - self.q, a).astype(np.int64)
        b_c = np.where(b > self.q // 2, b - self.q, b).astype(np.int64)
        conv = np.convolve(a_c, b_c)
        res = np.zeros(self.n, dtype=np.int64)
        res[:self.n] = conv[:self.n]
        res[:self.n - 1] -= conv[self.n:]
        return res % self.q

    def add(self, a: np.ndarray, b: np.ndarray) -> np.ndarray:
        """Polynomial addition mod q."""
        return (a.astype(np.int64) + b.astype(np.int64)) % self.q

    def sub(self, a: np.ndarray, b: np.ndarray) -> np.ndarray:
        """Polynomial subtraction mod q."""
        return (a.astype(np.int64) - b.astype(np.int64)) % self.q

    def sample_cbd(self, seed: bytes, nonce: int, eta: int) -> np.ndarray:
        """
        Sample polynomial with Centered Binomial Distribution (CBD) beta_eta.
        E[c_i] = 0, Var[c_i] = eta / 2.
        Uses SHAKE-256 PRF.
        """
        shake = hashlib.shake_256(seed + bytes([nonce]))
        bytes_needed = 64 * eta
        rand_bytes = shake.digest(bytes_needed)

        coeffs = np.zeros(self.n, dtype=np.int64)
        bits = np.unpackbits(np.frombuffer(rand_bytes, dtype=np.uint8), bitorder="little")
        for i in range(self.n):
            a = np.sum(bits[i * 2 * eta : i * 2 * eta + eta])
            b = np.sum(bits[i * 2 * eta + eta : (i + 1) * 2 * eta])
            coeffs[i] = (int(a) - int(b)) % self.q

        return coeffs

    def sample_uniform(self, seed: bytes, i: int, j: int) -> np.ndarray:
        """
        Rejection sampling from SHAKE-128 stream to generate uniform polynomial coefficients mod q.
        """
        shake = hashlib.shake_128(seed + bytes([i, j]))
        coeffs = np.zeros(self.n, dtype=np.int64)
        count = 0
        while count < self.n:
            chunk = shake.digest(512)
            for idx in range(0, len(chunk) - 2, 3):
                b0, b1, b2 = chunk[idx], chunk[idx + 1], chunk[idx + 2]
                d1 = b0 | ((b1 & 0x0F) << 8)
                d2 = (b1 >> 4) | (b2 << 4)
                if d1 < self.q and count < self.n:
                    coeffs[count] = d1
                    count += 1
                if d2 < self.q and count < self.n:
                    coeffs[count] = d2
                    count += 1
            if count < self.n:
                shake = hashlib.shake_128(seed + bytes([i, j, count // 256 + 1]))
        return coeffs

    def compress(self, poly: np.ndarray, d: int) -> np.ndarray:
        """
        Compress coefficients from [0, q) down to [0, 2^d).
        round((2^d / q) * x) mod 2^d.
        """
        two_d = 1 << d
        scaled = np.round((two_d / self.q) * (poly % self.q)).astype(np.int64)
        return scaled % two_d

    def decompress(self, poly: np.ndarray, d: int) -> np.ndarray:
        """
        Decompress coefficients from [0, 2^d) back to [0, q).
        round((q / 2^d) * y).
        """
        two_d = 1 << d
        scaled = np.round((self.q / two_d) * poly).astype(np.int64)
        return scaled % self.q


# Pre-instantiated rings
kyber_ring = PolyRing(q=KYBER_Q, zeta=KYBER_ZETA)
dilithium_ring = PolyRing(q=DILITHIUM_Q, zeta=DILITHIUM_ZETA)
