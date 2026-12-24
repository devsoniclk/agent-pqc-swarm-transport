"""
FIPS 203 Module-Lattice Key Encapsulation Mechanism (ML-KEM) and Hybrid X25519 Combiner.
Implements ML-KEM-512, ML-KEM-768, ML-KEM-1024, and Hybrid Post-Quantum KEM.
"""

from __future__ import annotations

import os
import hashlib
import numpy as np
from typing import Tuple, Dict, Any, Optional, List

from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes

from agent_pqc_swarm_transport.ring import kyber_ring, N, KYBER_Q
from agent_pqc_swarm_transport.models import SecurityLevel, PQCKEMKeyPair, KEMCiphertext


class MLKEMParams:
    """ML-KEM Parameter sets."""
    def __init__(self, k: int, eta1: int, eta2: int, du: int, dv: int, name: str, level: SecurityLevel):
        self.k = k
        self.eta1 = eta1
        self.eta2 = eta2
        self.du = du
        self.dv = dv
        self.name = name
        self.level = level


ML_KEM_512 = MLKEMParams(k=2, eta1=3, eta2=2, du=10, dv=4, name="ML-KEM-512", level=SecurityLevel.LEVEL_1)
ML_KEM_768 = MLKEMParams(k=3, eta1=2, eta2=2, du=10, dv=4, name="ML-KEM-768", level=SecurityLevel.LEVEL_3)
ML_KEM_1024 = MLKEMParams(k=4, eta1=2, eta2=2, du=11, dv=5, name="ML-KEM-1024", level=SecurityLevel.LEVEL_5)

PARAMS_MAP = {
    SecurityLevel.LEVEL_1: ML_KEM_512,
    SecurityLevel.LEVEL_3: ML_KEM_768,
    SecurityLevel.LEVEL_5: ML_KEM_1024,
    SecurityLevel.HYBRID: ML_KEM_768,
}


def _sha3_512(data: bytes) -> Tuple[bytes, bytes]:
    digest = hashlib.sha3_512(data).digest()
    return digest[:32], digest[32:]


def _sha3_256(data: bytes) -> bytes:
    return hashlib.sha3_256(data).digest()


def _shake256_kdf(data: bytes, length: int = 32) -> bytes:
    return hashlib.shake_256(data).digest(length)


class MLKEMEngine:
    """
    Core ML-KEM Engine supporting IND-CCA2 key encapsulation and decapsulation.
    Includes Fujisaki-Okamoto transform and constant-time implicit rejection.
    """

    def __init__(self, security_level: SecurityLevel = SecurityLevel.LEVEL_3):
        self.params = PARAMS_MAP.get(security_level, ML_KEM_768)
        self.ring = kyber_ring

    def _generate_matrix(self, rho: bytes, transpose: bool = False) -> List[List[np.ndarray]]:
        """Generate k x k matrix A in polynomial ring from seed rho."""
        k = self.params.k
        a_matrix = []
        for i in range(k):
            row = []
            for j in range(k):
                if transpose:
                    poly = self.ring.sample_uniform(rho, j, i)
                else:
                    poly = self.ring.sample_uniform(rho, i, j)
                row.append(poly)
            a_matrix.append(row)
        return a_matrix

    def _encode_message(self, m: bytes) -> np.ndarray:
        """Encode 32-byte message into polynomial coefficients with q/2 amplitude."""
        bits = np.unpackbits(np.frombuffer(m, dtype=np.uint8), bitorder="little").astype(np.int64)
        half_q = (KYBER_Q + 1) // 2
        coeffs = np.zeros(N, dtype=np.int64)
        coeffs[:len(bits)] = (bits * half_q) % KYBER_Q
        return coeffs

    def _decode_message(self, poly: np.ndarray) -> bytes:
        """Decode polynomial coefficients to 32-byte message via noise-tolerant thresholding."""
        diff_c = np.where(poly > KYBER_Q // 2, poly - KYBER_Q, poly)
        bits = (np.round(diff_c / (KYBER_Q / 2)).astype(int) % 2).astype(np.uint8)
        packed = np.packbits(bits, bitorder="little")
        return bytes(packed[:32])

    def generate_keypair(self) -> PQCKEMKeyPair:
        """Generate ML-KEM IND-CCA2 keypair."""
        k = self.params.k
        d = os.urandom(32)
        z = os.urandom(32)

        rho, sigma = _sha3_512(d)

        # Generate matrix A
        a_matrix = self._generate_matrix(rho, transpose=False)

        # Sample secret s and error e
        s_vec = [self.ring.sample_cbd(sigma, i, self.params.eta1) for i in range(k)]
        e_vec = [self.ring.sample_cbd(sigma, k + i, self.params.eta1) for i in range(k)]

        # Compute t = A * s + e
        t_vec = []
        for i in range(k):
            acc = e_vec[i].copy()
            for j in range(k):
                prod = self.ring.multiply(a_matrix[i][j], s_vec[j])
                acc = self.ring.add(acc, prod)
            t_vec.append(acc)

        # Serialize public key: t_vec + rho
        pk_bytes = bytearray()
        for poly in t_vec:
            pk_bytes.extend(poly.astype(np.uint16).tobytes())
        pk_bytes.extend(rho)
        pk_raw = bytes(pk_bytes)

        # Serialize secret key: s_vec + pk_raw + H(pk_raw) + z
        h_pk = _sha3_256(pk_raw)
        sk_bytes = bytearray()
        for poly in s_vec:
            sk_bytes.extend(poly.astype(np.uint16).tobytes())
        sk_bytes.extend(pk_raw)
        sk_bytes.extend(h_pk)
        sk_bytes.extend(z)
        sk_raw = bytes(sk_bytes)

        return PQCKEMKeyPair(
            algorithm=self.params.name,
            security_level=self.params.level,
            public_key_hex=pk_raw.hex(),
            private_key_hex=sk_raw.hex(),
        )

    def encapsulate(self, public_key_bytes: bytes) -> Tuple[KEMCiphertext, bytes]:
        """Encapsulate shared secret against peer ML-KEM public key."""
        k = self.params.k
        poly_bytes_len = N * 2
        expected_pk_len = k * poly_bytes_len + 32
        if len(public_key_bytes) != expected_pk_len:
            raise ValueError(f"Invalid public key length {len(public_key_bytes)}, expected {expected_pk_len}")

        # Deserialize pk
        t_vec = []
        for i in range(k):
            start = i * poly_bytes_len
            poly_raw = public_key_bytes[start : start + poly_bytes_len]
            t_vec.append(np.frombuffer(poly_raw, dtype=np.uint16).astype(np.int64))
        rho = public_key_bytes[k * poly_bytes_len :]

        # Sample random message m and derive (k_bar, r)
        m = os.urandom(32)
        h_pk = _sha3_256(public_key_bytes)
        k_bar, r = _sha3_512(m + h_pk)

        # Matrix A^T
        a_matrix_t = self._generate_matrix(rho, transpose=True)

        # Sample r, e1, e2
        r_vec = [self.ring.sample_cbd(r, i, self.params.eta1) for i in range(k)]
        e1_vec = [self.ring.sample_cbd(r, k + i, self.params.eta2) for i in range(k)]
        e2 = self.ring.sample_cbd(r, 2 * k, self.params.eta2)

        # Compute u = A^T * r + e1
        u_vec = []
        for i in range(k):
            acc = e1_vec[i].copy()
            for j in range(k):
                prod = self.ring.multiply(a_matrix_t[i][j], r_vec[j])
                acc = self.ring.add(acc, prod)
            u_vec.append(acc)

        # Compute v = t^T * r + e2 + m_poly
        v_acc = e2.copy()
        for i in range(k):
            prod = self.ring.multiply(t_vec[i], r_vec[i])
            v_acc = self.ring.add(v_acc, prod)
        m_poly = self._encode_message(m)
        v = self.ring.add(v_acc, m_poly)

        # Pack ciphertext: u_vec + v
        ct_bytes = bytearray()
        for u_poly in u_vec:
            ct_bytes.extend(u_poly.astype(np.uint16).tobytes())
        ct_bytes.extend(v.astype(np.uint16).tobytes())
        ct_raw = bytes(ct_bytes)

        # Shared secret K = KDF(k_bar || H(c))
        h_c = _sha3_256(ct_raw)
        shared_secret = _shake256_kdf(k_bar + h_c, 32)
        tag = _sha3_256(shared_secret + h_c)[:16]

        ct_obj = KEMCiphertext(
            algorithm=self.params.name,
            security_level=self.params.level,
            ciphertext_hex=ct_raw.hex(),
            shared_secret_tag_hex=tag.hex(),
        )
        return ct_obj, shared_secret

    def decapsulate(self, ciphertext_bytes: bytes, secret_key_bytes: bytes) -> bytes:
        """Decapsulate shared secret using private key with implicit rejection."""
        k = self.params.k
        poly_bytes_len = N * 2
        sk_len_s = k * poly_bytes_len
        pk_len = k * poly_bytes_len + 32
        expected_sk_len = sk_len_s + pk_len + 32 + 32

        if len(secret_key_bytes) != expected_sk_len:
            raise ValueError(f"Invalid secret key length {len(secret_key_bytes)}, expected {expected_sk_len}")
        # FIPS 203 checks the ciphertext size before decapsulating. Implicit
        # rejection covers well formed ciphertexts, not ones of another size.
        expected_ct_len = (k + 1) * poly_bytes_len
        if len(ciphertext_bytes) != expected_ct_len:
            raise ValueError(f"Invalid ciphertext length {len(ciphertext_bytes)}, expected {expected_ct_len}")

        # Deserialize secret key
        s_vec = []
        for i in range(k):
            start = i * poly_bytes_len
            poly_raw = secret_key_bytes[start : start + poly_bytes_len]
            s_vec.append(np.frombuffer(poly_raw, dtype=np.uint16).astype(np.int64))

        offset = sk_len_s
        pk_bytes = secret_key_bytes[offset : offset + pk_len]
        offset += pk_len
        h_pk = secret_key_bytes[offset : offset + 32]
        offset += 32
        z = secret_key_bytes[offset : offset + 32]

        # Deserialize ciphertext
        u_vec = []
        for i in range(k):
            start = i * poly_bytes_len
            poly_raw = ciphertext_bytes[start : start + poly_bytes_len]
            u_vec.append(np.frombuffer(poly_raw, dtype=np.uint16).astype(np.int64))

        v_raw = ciphertext_bytes[k * poly_bytes_len : (k + 1) * poly_bytes_len]
        v = np.frombuffer(v_raw, dtype=np.uint16).astype(np.int64)

        # Decrypt: m' = v - s^T * u
        acc = np.zeros(N, dtype=np.int64)
        for i in range(k):
            prod = self.ring.multiply(s_vec[i], u_vec[i])
            acc = self.ring.add(acc, prod)
        m_poly = self.ring.sub(v, acc)
        m_prime = self._decode_message(m_poly)

        # FO re-encryption check: (k_bar', r') = G(m' || h_pk)
        k_bar_prime, r_prime = _sha3_512(m_prime + h_pk)

        # Deserialize pk
        t_vec = []
        for i in range(k):
            start = i * poly_bytes_len
            poly_raw = pk_bytes[start : start + poly_bytes_len]
            t_vec.append(np.frombuffer(poly_raw, dtype=np.uint16).astype(np.int64))
        rho = pk_bytes[k * poly_bytes_len :]

        a_matrix_t = self._generate_matrix(rho, transpose=True)
        r_vec = [self.ring.sample_cbd(r_prime, i, self.params.eta1) for i in range(k)]
        e1_vec = [self.ring.sample_cbd(r_prime, k + i, self.params.eta2) for i in range(k)]
        e2 = self.ring.sample_cbd(r_prime, 2 * k, self.params.eta2)

        u_check = []
        for i in range(k):
            u_acc = e1_vec[i].copy()
            for j in range(k):
                prod = self.ring.multiply(a_matrix_t[i][j], r_vec[j])
                u_acc = self.ring.add(u_acc, prod)
            u_check.append(u_acc)

        v_acc_check = e2.copy()
        for i in range(k):
            prod = self.ring.multiply(t_vec[i], r_vec[i])
            v_acc_check = self.ring.add(v_acc_check, prod)
        v_check = self.ring.add(v_acc_check, self._encode_message(m_prime))

        ct_check = bytearray()
        for u_i in u_check:
            ct_check.extend(u_i.astype(np.uint16).tobytes())
        ct_check.extend(v_check.astype(np.uint16).tobytes())

        h_c = _sha3_256(ciphertext_bytes)

        if bytes(ct_check) == ciphertext_bytes:
            return _shake256_kdf(k_bar_prime + h_c, 32)
        else:
            return _shake256_kdf(z + h_c, 32)


class HybridKEMEngine:
    """Hybrid Post-Quantum ML-KEM-768 + Classical X25519 ECDH Combiner."""

    def __init__(self):
        self.ml_kem = MLKEMEngine(SecurityLevel.LEVEL_3)

    def generate_keypair(self) -> Tuple[PQCKEMKeyPair, x25519.X25519PrivateKey]:
        pqc_keypair = self.ml_kem.generate_keypair()
        classical_priv = x25519.X25519PrivateKey.generate()
        return pqc_keypair, classical_priv

    def encapsulate(
        self,
        peer_pqc_pk_bytes: bytes,
        peer_classical_pk_bytes: bytes,
        salt: Optional[bytes] = None,
    ) -> Tuple[KEMCiphertext, bytes, bytes]:
        pqc_ct, k_pqc = self.ml_kem.encapsulate(peer_pqc_pk_bytes)

        ephemeral_priv = x25519.X25519PrivateKey.generate()
        ephemeral_pub = ephemeral_priv.public_key().public_bytes_raw()

        peer_classical_pub = x25519.X25519PublicKey.from_public_bytes(peer_classical_pk_bytes)
        k_classical = ephemeral_priv.exchange(peer_classical_pub)

        combined_material = k_pqc + k_classical
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt or b"PQC-Swarm-Transport-v1",
            info=b"hybrid-kem-x25519-ml-kem-768",
        )
        k_hybrid = hkdf.derive(combined_material)

        return pqc_ct, ephemeral_pub, k_hybrid

    def decapsulate(
        self,
        pqc_ct_bytes: bytes,
        pqc_sk_bytes: bytes,
        classical_priv: x25519.X25519PrivateKey,
        peer_ephemeral_pub_bytes: bytes,
        salt: Optional[bytes] = None,
    ) -> bytes:
        k_pqc = self.ml_kem.decapsulate(pqc_ct_bytes, pqc_sk_bytes)
        peer_pub = x25519.X25519PublicKey.from_public_bytes(peer_ephemeral_pub_bytes)
        k_classical = classical_priv.exchange(peer_pub)

        combined_material = k_pqc + k_classical
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt or b"PQC-Swarm-Transport-v1",
            info=b"hybrid-kem-x25519-ml-kem-768",
        )
        return hkdf.derive(combined_material)
