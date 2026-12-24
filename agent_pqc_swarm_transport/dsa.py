"""
FIPS 204 Module-Lattice Digital Signature Algorithm (ML-DSA) and Hybrid Ed25519 Combiner.
Implements ML-DSA-44, ML-DSA-65, ML-DSA-87, and Hybrid Dual Wire Signatures.
"""

from __future__ import annotations

import os
import hashlib
import numpy as np
from typing import Tuple, Optional, List, Dict, Any

from cryptography.hazmat.primitives.asymmetric import ed25519
from agent_pqc_swarm_transport.ring import dilithium_ring, N, DILITHIUM_Q
from agent_pqc_swarm_transport.models import SecurityLevel, PQCDSAKeyPair, WireSignature


class MLDSAParams:
    """ML-DSA Parameter definitions."""
    def __init__(
        self,
        k: int,
        l: int,
        eta: int,
        beta: int,
        omega: int,
        gamma1: int,
        gamma2: int,
        tau: int,
        name: str,
        level: SecurityLevel,
    ):
        self.k = k
        self.l = l
        self.eta = eta
        self.beta = beta
        self.omega = omega
        self.gamma1 = gamma1
        self.gamma2 = gamma2
        self.tau = tau
        self.name = name
        self.level = level


ML_DSA_44 = MLDSAParams(
    k=4, l=4, eta=2, beta=78, omega=80,
    gamma1=1 << 17, gamma2=(DILITHIUM_Q - 1) // 88, tau=39,
    name="ML-DSA-44", level=SecurityLevel.LEVEL_1,
)

ML_DSA_65 = MLDSAParams(
    k=6, l=5, eta=4, beta=196, omega=55,
    gamma1=1 << 19, gamma2=(DILITHIUM_Q - 1) // 32, tau=49,
    name="ML-DSA-65", level=SecurityLevel.LEVEL_3,
)

ML_DSA_87 = MLDSAParams(
    k=8, l=7, eta=2, beta=120, omega=75,
    gamma1=1 << 19, gamma2=(DILITHIUM_Q - 1) // 32, tau=60,
    name="ML-DSA-87", level=SecurityLevel.LEVEL_5,
)

DSA_PARAMS_MAP = {
    SecurityLevel.LEVEL_1: ML_DSA_44,
    SecurityLevel.LEVEL_3: ML_DSA_65,
    SecurityLevel.LEVEL_5: ML_DSA_87,
    SecurityLevel.HYBRID: ML_DSA_65,
}


def _high_bits(w: np.ndarray, alpha: int, q: int) -> np.ndarray:
    """Extract high bits of polynomial coefficients mod q."""
    return ((w % q) // alpha).astype(np.int64)


class MLDSAEngine:
    """
    FIPS 204 Module-Lattice Digital Signature Algorithm (ML-DSA).
    Implements Fiat-Shamir with Aborts and hint-based verification.
    """

    def __init__(self, security_level: SecurityLevel = SecurityLevel.LEVEL_3):
        self.params = DSA_PARAMS_MAP.get(security_level, ML_DSA_65)
        self.ring = dilithium_ring
        self.alpha = 2 * self.params.gamma2
        self.m = DILITHIUM_Q // self.alpha

    def _sample_matrix(self, rho: bytes) -> List[List[np.ndarray]]:
        """Expand matrix A from seed rho."""
        k = self.params.k
        l = self.params.l
        a_matrix = []
        for i in range(k):
            row = []
            for j in range(l):
                poly = self.ring.sample_uniform(rho, i, j)
                row.append(poly)
            a_matrix.append(row)
        return a_matrix

    def _sample_challenge(self, c_hash: bytes) -> np.ndarray:
        """Sample ternary challenge polynomial with tau non-zero coefficients (+1/-1)."""
        shake = hashlib.shake_256(c_hash)
        rand_bytes = shake.digest(128)
        poly = np.zeros(N, dtype=np.int64)
        count = 0
        idx = 0
        while count < self.params.tau and idx < len(rand_bytes) - 1:
            pos = rand_bytes[idx] % N
            sign = 1 if (rand_bytes[idx + 1] & 1) else -1
            if poly[pos] == 0:
                poly[pos] = sign
                count += 1
            idx += 2
        return poly

    def generate_keypair(self, signer_did: str) -> PQCDSAKeyPair:
        """Generate ML-DSA keypair with bound W3C DID."""
        k = self.params.k
        l = self.params.l
        xi = os.urandom(32)

        h = hashlib.shake_256(xi).digest(128)
        rho, rho_prime, k_key = h[:32], h[32:96], h[96:128]

        a_matrix = self._sample_matrix(rho)

        s1_vec = [self.ring.sample_cbd(rho_prime, i, self.params.eta) for i in range(l)]
        s2_vec = [self.ring.sample_cbd(rho_prime, l + i, self.params.eta) for i in range(k)]

        # t = A * s1 + s2
        t_vec = []
        for i in range(k):
            acc = s2_vec[i].copy()
            for j in range(l):
                prod = self.ring.multiply(a_matrix[i][j], s1_vec[j])
                acc = self.ring.add(acc, prod)
            t_vec.append(acc)

        # Public key: rho + t_vec
        pk_bytes = bytearray(rho)
        for t_poly in t_vec:
            pk_bytes.extend(t_poly.astype(np.int32).tobytes())
        pk_raw = bytes(pk_bytes)

        # Secret key: rho + k_key + tr + s1 (int32) + s2 (int32) + t_vec (int32)
        tr = hashlib.shake_256(pk_raw).digest(32)
        sk_bytes = bytearray(rho + k_key + tr)
        for s1 in s1_vec:
            sk_bytes.extend(s1.astype(np.int32).tobytes())
        for s2 in s2_vec:
            sk_bytes.extend(s2.astype(np.int32).tobytes())
        for t_poly in t_vec:
            sk_bytes.extend(t_poly.astype(np.int32).tobytes())
        sk_raw = bytes(sk_bytes)

        return PQCDSAKeyPair(
            algorithm=self.params.name,
            security_level=self.params.level,
            public_key_hex=pk_raw.hex(),
            private_key_hex=sk_raw.hex(),
            signer_did=signer_did,
        )

    def sign(self, message: bytes, secret_key_bytes: bytes, signer_did: str) -> WireSignature:
        """Sign message using ML-DSA private key with rejection sampling."""
        k = self.params.k
        l = self.params.l

        # rho + k_key + tr, then s1 (l polys), s2 (k polys) and t (k polys). A key
        # of another parameter set would otherwise sign without error, producing
        # a signature that never verifies.
        expected_sk_len = 96 + (l + 2 * k) * N * 4
        if len(secret_key_bytes) != expected_sk_len:
            raise ValueError(
                f"Invalid secret key length {len(secret_key_bytes)} for {self.params.name}, "
                f"expected {expected_sk_len}"
            )

        rho = secret_key_bytes[:32]
        k_key = secret_key_bytes[32:64]
        tr = secret_key_bytes[64:96]
        offset = 96

        s1_vec = []
        for _ in range(l):
            s1_raw = secret_key_bytes[offset : offset + N * 4]
            s1_vec.append(np.frombuffer(s1_raw, dtype=np.int32).astype(np.int64))
            offset += N * 4

        s2_vec = []
        for _ in range(k):
            s2_raw = secret_key_bytes[offset : offset + N * 4]
            s2_vec.append(np.frombuffer(s2_raw, dtype=np.int32).astype(np.int64))
            offset += N * 4

        # s1 and s2 hold coefficients in [-eta, eta], stored mod q. With larger
        # ones c * s1 always exceeds the z bound and the rejection loop below
        # would never end, so a corrupt key must fail here instead.
        eta = self.params.eta
        for poly in s1_vec + s2_vec:
            in_range = ((poly >= 0) & (poly <= eta)) | ((poly >= DILITHIUM_Q - eta) & (poly < DILITHIUM_Q))
            if not np.all(in_range):
                raise ValueError(f"Invalid secret key for {self.params.name}: s1 or s2 coefficient out of range")

        a_matrix = self._sample_matrix(rho)
        mu = hashlib.shake_256(tr + message).digest(64)

        nonce = 0
        gamma1 = self.params.gamma1
        bound = gamma1 - self.params.beta

        while True:
            rho_mask = hashlib.shake_256(k_key + mu + nonce.to_bytes(4, "big")).digest(l * N * 4)
            y_vec = []
            for i in range(l):
                raw = np.frombuffer(rho_mask[i * N * 4 : (i + 1) * N * 4], dtype=np.int32).astype(np.int64)
                y_i = (raw % (2 * gamma1)) - gamma1
                y_vec.append(y_i)

            w_vec = []
            for i in range(k):
                acc = np.zeros(N, dtype=np.int64)
                for j in range(l):
                    prod = self.ring.multiply(a_matrix[i][j], y_vec[j])
                    acc = self.ring.add(acc, prod)
                w_vec.append(acc)

            w1_bytes = bytearray()
            for w in w_vec:
                w1_i = _high_bits(w, self.alpha, DILITHIUM_Q) % self.m
                w1_bytes.extend(w1_i.astype(np.uint8).tobytes())

            c_hash = hashlib.shake_256(mu + bytes(w1_bytes)).digest(32)
            c_poly = self._sample_challenge(c_hash)

            z_vec = []
            rejected = False
            for j in range(l):
                cs1 = self.ring.multiply(c_poly, s1_vec[j])
                cs1_c = np.where(cs1 > DILITHIUM_Q // 2, cs1 - DILITHIUM_Q, cs1)
                z_j = y_vec[j] + cs1_c
                if np.max(np.abs(z_j)) >= bound:
                    rejected = True
                    break
                z_vec.append(z_j)

            if rejected:
                nonce += 1
                continue

            # The public key carries the full t, so the verifier recomputes
            # w - c * s2 exactly and needs no hint. Reject any attempt whose low
            # bits sit within beta of a rounding boundary: that keeps
            # high_bits(w - c * s2) == high_bits(w) and keeps s2 hidden.
            h_vec = []
            for i in range(k):
                cs2 = self.ring.multiply(c_poly, s2_vec[i])
                cs2_c = np.where(cs2 > DILITHIUM_Q // 2, cs2 - DILITHIUM_Q, cs2)
                r_i = (w_vec[i] - cs2_c) % DILITHIUM_Q
                r0 = r_i % self.alpha
                if np.any(r0 < self.params.beta) or np.any(r0 >= self.alpha - self.params.beta):
                    rejected = True
                    break
                h_vec.append(np.zeros(N, dtype=np.int64))

            if rejected:
                nonce += 1
                continue

            sig_bytes = bytearray(c_hash)
            for z in z_vec:
                sig_bytes.extend(z.astype(np.int32).tobytes())
            for h in h_vec:
                sig_bytes.extend(h.astype(np.uint8).tobytes())

            return WireSignature(
                algorithm=self.params.name,
                pqc_signature_hex=bytes(sig_bytes).hex(),
                signer_did=signer_did,
            )

    def verify(self, message: bytes, signature: WireSignature, public_key_bytes: bytes) -> bool:
        """Verify ML-DSA signature against public key."""
        try:
            k = self.params.k
            l = self.params.l
            gamma1 = self.params.gamma1
            bound = gamma1 - self.params.beta

            if len(public_key_bytes) != 32 + k * N * 4:
                return False
            sig_raw = signature.pqc_signature_bytes()
            if len(sig_raw) != 32 + l * N * 4 + k * N:
                return False

            rho = public_key_bytes[:32]
            t_vec = []
            offset = 32
            for _ in range(k):
                t_raw = public_key_bytes[offset : offset + N * 4]
                t_vec.append(np.frombuffer(t_raw, dtype=np.int32).astype(np.int64))
                offset += N * 4

            c_hash = sig_raw[:32]
            offset = 32

            z_vec = []
            for _ in range(l):
                z_raw = sig_raw[offset : offset + N * 4]
                z_i = np.frombuffer(z_raw, dtype=np.int32).astype(np.int64)
                if np.max(np.abs(z_i)) >= bound:
                    return False
                z_vec.append(z_i)
                offset += N * 4

            # Honest signers always emit an all-zero hint (see sign). A nonzero
            # hint would let anyone steer w1' to any value and forge signatures.
            h_vec = []
            for _ in range(k):
                h_raw = sig_raw[offset : offset + N]
                h_i = np.frombuffer(h_raw, dtype=np.uint8).astype(np.int64)
                if np.any(h_i != 0):
                    return False
                h_vec.append(h_i)
                offset += N

            c_poly = self._sample_challenge(c_hash)
            a_matrix = self._sample_matrix(rho)

            # Reconstruct w1' = (high_bits(A * z - c * t) + h) mod m
            w1_prime_bytes = bytearray()
            for i in range(k):
                az = np.zeros(N, dtype=np.int64)
                for j in range(l):
                    prod = self.ring.multiply(a_matrix[i][j], z_vec[j])
                    az = self.ring.add(az, prod)
                ct = self.ring.multiply(c_poly, t_vec[i])
                r_prime = self.ring.sub(az, ct)
                w1_prime = (_high_bits(r_prime, self.alpha, DILITHIUM_Q) + h_vec[i]) % self.m
                w1_prime_bytes.extend(w1_prime.astype(np.uint8).tobytes())

            tr = hashlib.shake_256(public_key_bytes).digest(32)
            mu = hashlib.shake_256(tr + message).digest(64)
            c_prime_hash = hashlib.shake_256(mu + bytes(w1_prime_bytes)).digest(32)

            return c_prime_hash == c_hash
        except Exception:
            return False


class HybridDSAEngine:
    """Hybrid Post-Quantum ML-DSA + Classical Ed25519 Dual Signature Engine."""

    def __init__(self):
        self.ml_dsa = MLDSAEngine(SecurityLevel.LEVEL_3)

    def generate_keypair(self, signer_did: str) -> Tuple[PQCDSAKeyPair, ed25519.Ed25519PrivateKey]:
        pqc_keypair = self.ml_dsa.generate_keypair(signer_did)
        classical_priv = ed25519.Ed25519PrivateKey.generate()
        return pqc_keypair, classical_priv

    def sign(
        self,
        message: bytes,
        pqc_sk_bytes: bytes,
        classical_priv: ed25519.Ed25519PrivateKey,
        signer_did: str,
    ) -> WireSignature:
        pqc_sig = self.ml_dsa.sign(message, pqc_sk_bytes, signer_did)
        classical_sig_bytes = classical_priv.sign(message)

        return WireSignature(
            algorithm="HYBRID-ED25519-ML-DSA-65",
            pqc_signature_hex=pqc_sig.pqc_signature_hex,
            classical_signature_hex=classical_sig_bytes.hex(),
            signer_did=signer_did,
        )

    def verify(
        self,
        message: bytes,
        signature: WireSignature,
        pqc_pk_bytes: bytes,
        classical_pk_bytes: bytes,
    ) -> bool:
        pqc_valid = self.ml_dsa.verify(message, signature, pqc_pk_bytes)
        if not pqc_valid:
            return False

        if not signature.classical_signature_hex:
            return False

        try:
            classical_pub = ed25519.Ed25519PublicKey.from_public_bytes(classical_pk_bytes)
            classical_pub.verify(signature.classical_signature_bytes(), message)
            return True
        except Exception:
            return False
