"""
Tests for ML-KEM (Kyber) and Hybrid KEM Engine.
"""

import os
import pytest
from agent_pqc_swarm_transport.models import SecurityLevel
from agent_pqc_swarm_transport.kem import (
    MLKEMEngine,
    HybridKEMEngine,
)


@pytest.mark.parametrize("level", [
    SecurityLevel.LEVEL_1,
    SecurityLevel.LEVEL_3,
    SecurityLevel.LEVEL_5,
])
def test_ml_kem_keygen_encaps_decaps(level):
    engine = MLKEMEngine(level)
    kp = engine.generate_keypair()

    assert kp.algorithm in ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]
    assert kp.security_level == level

    pk_bytes = kp.public_key_bytes()
    sk_bytes = kp.private_key_bytes()

    # Encapsulate
    ct, shared_secret_sender = engine.encapsulate(pk_bytes)
    assert len(shared_secret_sender) == 32
    assert ct.algorithm == kp.algorithm

    # Decapsulate
    shared_secret_receiver = engine.decapsulate(ct.ciphertext_bytes(), sk_bytes)
    assert shared_secret_sender == shared_secret_receiver


def test_ml_kem_implicit_rejection():
    engine = MLKEMEngine(SecurityLevel.LEVEL_3)
    kp = engine.generate_keypair()

    pk_bytes = kp.public_key_bytes()
    sk_bytes = kp.private_key_bytes()

    ct, genuine_secret = engine.encapsulate(pk_bytes)
    ct_raw = bytearray(ct.ciphertext_bytes())

    # Corrupt ciphertext bit
    ct_raw[10] ^= 0xFF
    corrupted_ct = bytes(ct_raw)

    rejected_secret = engine.decapsulate(corrupted_ct, sk_bytes)
    # Implicit rejection produces pseudo-random key, not genuine key
    assert rejected_secret != genuine_secret
    assert len(rejected_secret) == 32


def test_hybrid_kem_roundtrip():
    engine = HybridKEMEngine()
    pqc_kp, classical_priv = engine.generate_keypair()

    pqc_pk = pqc_kp.public_key_bytes()
    classical_pub = classical_priv.public_key().public_bytes_raw()

    # Encapsulate
    ct, ephemeral_pub, sender_secret = engine.encapsulate(pqc_pk, classical_pub)
    assert len(sender_secret) == 32

    # Decapsulate
    receiver_secret = engine.decapsulate(
        ct.ciphertext_bytes(),
        pqc_kp.private_key_bytes(),
        classical_priv,
        ephemeral_pub,
    )
    assert sender_secret == receiver_secret


@pytest.mark.parametrize("change", ["empty", "short", "long"])
def test_ml_kem_decapsulate_rejects_ciphertext_of_wrong_length(change):
    engine = MLKEMEngine(SecurityLevel.LEVEL_1)
    kp = engine.generate_keypair()
    ct, _ = engine.encapsulate(kp.public_key_bytes())
    ct_raw = ct.ciphertext_bytes()
    bad = {"empty": b"", "short": ct_raw[:-1], "long": ct_raw + b"\x00"}[change]

    with pytest.raises(ValueError, match="Invalid ciphertext length"):
        engine.decapsulate(bad, kp.private_key_bytes())
