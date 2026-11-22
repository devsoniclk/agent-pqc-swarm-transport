"""
Tests for ML-DSA (Dilithium) and Hybrid DSA Engine.
"""

import pytest
from agent_pqc_swarm_transport.models import SecurityLevel
from agent_pqc_swarm_transport.dsa import (
    MLDSAEngine,
    HybridDSAEngine,
)


@pytest.mark.parametrize("level", [
    SecurityLevel.LEVEL_1,
    SecurityLevel.LEVEL_3,
    SecurityLevel.LEVEL_5,
])
def test_ml_dsa_sign_and_verify(level):
    engine = MLDSAEngine(level)
    did = f"did:pqc:agent-{level.value}"
    kp = engine.generate_keypair(did)

    assert kp.algorithm in ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]
    assert kp.signer_did == did

    msg = b"Transaction order: SWARM_CLEARING_2026_INTENT"
    sig = engine.sign(msg, kp.private_key_bytes(), did)

    assert sig.signer_did == did
    assert sig.algorithm == kp.algorithm

    # Verify genuine signature
    valid = engine.verify(msg, sig, kp.public_key_bytes())
    assert valid is True

    # Tampered message
    tampered_msg = b"Transaction order: SWARM_CLEARING_TAMPERED"
    assert engine.verify(tampered_msg, sig, kp.public_key_bytes()) is False


def test_ml_dsa_tampered_signature_rejection():
    engine = MLDSAEngine(SecurityLevel.LEVEL_3)
    did = "did:pqc:agent-test"
    kp = engine.generate_keypair(did)

    msg = b"Confidential parameter vector"
    sig = engine.sign(msg, kp.private_key_bytes(), did)

    # Corrupt signature bytes
    sig_raw = bytearray(sig.pqc_signature_bytes())
    sig_raw[15] ^= 0x01
    corrupted_sig = sig.model_copy(update={"pqc_signature_hex": bytes(sig_raw).hex()})

    assert engine.verify(msg, corrupted_sig, kp.public_key_bytes()) is False


def test_hybrid_dsa_roundtrip():
    engine = HybridDSAEngine()
    did = "did:pqc:agent-hybrid"
    pqc_kp, classical_priv = engine.generate_keypair(did)

    msg = b"State transition certificate"
    sig = engine.sign(msg, pqc_kp.private_key_bytes(), classical_priv, did)

    assert sig.classical_signature_hex is not None

    pqc_pk = pqc_kp.public_key_bytes()
    classical_pub = classical_priv.public_key().public_bytes_raw()

    # Valid verification
    assert engine.verify(msg, sig, pqc_pk, classical_pub) is True

    # Corrupted classical part
    corrupted_classical_sig = sig.model_copy(update={"classical_signature_hex": "00" * 64})
    assert engine.verify(msg, corrupted_classical_sig, pqc_pk, classical_pub) is False
