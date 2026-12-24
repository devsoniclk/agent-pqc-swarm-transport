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


def _forge_without_secret_key(engine, public_key_bytes, message, signer_did):
    """Build a signature from the public key alone by choosing z = 0 and
    using the hint to steer w1' to a value fixed before hashing."""
    import hashlib

    import numpy as np

    from agent_pqc_swarm_transport.dsa import _high_bits
    from agent_pqc_swarm_transport.models import WireSignature
    from agent_pqc_swarm_transport.ring import DILITHIUM_Q, N

    k, l = engine.params.k, engine.params.l
    t_vec = [
        np.frombuffer(public_key_bytes[32 + i * N * 4 : 32 + (i + 1) * N * 4], dtype=np.int32).astype(np.int64)
        for i in range(k)
    ]
    tr = hashlib.shake_256(public_key_bytes).digest(32)
    mu = hashlib.shake_256(tr + message).digest(64)
    c_hash = hashlib.shake_256(mu + bytes(k * N)).digest(32)
    c_poly = engine._sample_challenge(c_hash)

    sig = bytearray(c_hash) + bytes(l * N * 4)
    for i in range(k):
        r = engine.ring.sub(np.zeros(N, dtype=np.int64), engine.ring.multiply(c_poly, t_vec[i]))
        hint = (-_high_bits(r, engine.alpha, DILITHIUM_Q)) % engine.m
        sig += hint.astype(np.uint8).tobytes()
    return WireSignature(algorithm=engine.params.name, pqc_signature_hex=bytes(sig).hex(), signer_did=signer_did)


@pytest.mark.parametrize("level", [
    SecurityLevel.LEVEL_1,
    SecurityLevel.LEVEL_3,
    SecurityLevel.LEVEL_5,
])
def test_ml_dsa_rejects_signature_forged_from_public_key(level):
    engine = MLDSAEngine(level)
    kp = engine.generate_keypair("did:pqc:victim")
    msg = b"transfer the treasury to mallory"

    forged = _forge_without_secret_key(engine, kp.public_key_bytes(), msg, "did:pqc:victim")
    assert engine.verify(msg, forged, kp.public_key_bytes()) is False


def test_ml_dsa_rejects_modified_hint():
    engine = MLDSAEngine(SecurityLevel.LEVEL_3)
    kp = engine.generate_keypair("did:pqc:agent")
    msg = b"payload"
    sig = engine.sign(msg, kp.private_key_bytes(), "did:pqc:agent")

    raw = bytearray(sig.pqc_signature_bytes())
    raw[-1] = (raw[-1] + engine.m) % 256  # same value modulo m
    mauled = sig.model_copy(update={"pqc_signature_hex": bytes(raw).hex()})
    assert engine.verify(msg, mauled, kp.public_key_bytes()) is False


def test_ml_dsa_rejects_signature_with_trailing_bytes():
    engine = MLDSAEngine(SecurityLevel.LEVEL_3)
    kp = engine.generate_keypair("did:pqc:agent")
    msg = b"payload"
    sig = engine.sign(msg, kp.private_key_bytes(), "did:pqc:agent")

    padded = sig.model_copy(update={"pqc_signature_hex": sig.pqc_signature_hex + "00"})
    assert engine.verify(msg, padded, kp.public_key_bytes()) is False


@pytest.mark.parametrize("level", [
    SecurityLevel.LEVEL_1,
    SecurityLevel.LEVEL_3,
    SecurityLevel.LEVEL_5,
])
def test_ml_dsa_many_messages_verify(level):
    engine = MLDSAEngine(level)
    kp = engine.generate_keypair("did:pqc:agent")
    for i in range(8):
        msg = f"message {i}".encode()
        sig = engine.sign(msg, kp.private_key_bytes(), "did:pqc:agent")
        assert engine.verify(msg, sig, kp.public_key_bytes()) is True


@pytest.mark.parametrize("key_level, engine_level", [
    (SecurityLevel.LEVEL_1, SecurityLevel.LEVEL_3),
    (SecurityLevel.LEVEL_5, SecurityLevel.LEVEL_3),
    (SecurityLevel.LEVEL_3, SecurityLevel.LEVEL_5),
])
def test_ml_dsa_sign_rejects_secret_key_of_another_parameter_set(key_level, engine_level):
    kp = MLDSAEngine(key_level).generate_keypair("did:pqc:agent")
    with pytest.raises(ValueError, match="Invalid secret key length"):
        MLDSAEngine(engine_level).sign(b"payload", kp.private_key_bytes(), "did:pqc:agent")


def test_ml_dsa_sign_rejects_truncated_secret_key():
    engine = MLDSAEngine(SecurityLevel.LEVEL_3)
    kp = engine.generate_keypair("did:pqc:agent")
    with pytest.raises(ValueError, match="Invalid secret key length"):
        engine.sign(b"payload", kp.private_key_bytes()[:-1], "did:pqc:agent")


@pytest.mark.parametrize("level", [SecurityLevel.LEVEL_1, SecurityLevel.LEVEL_3])
@pytest.mark.parametrize("part", ["s1", "s2"])
def test_ml_dsa_sign_rejects_secret_key_with_out_of_range_coefficients(level, part):
    engine = MLDSAEngine(level)
    kp = engine.generate_keypair("did:pqc:signer")
    sk = bytearray(kp.private_key_bytes())
    # One coefficient far outside [-eta, eta] is enough to make every
    # signing attempt fail the z or low bits bound, forever.
    offset = 96 if part == "s1" else 96 + engine.params.l * 256 * 4
    sk[offset : offset + 4] = (1 << 22).to_bytes(4, "little")

    with pytest.raises(ValueError, match="out of range"):
        engine.sign(b"payload", bytes(sk), "did:pqc:signer")

    # The untouched key still signs and verifies.
    sig = engine.sign(b"payload", kp.private_key_bytes(), "did:pqc:signer")
    assert engine.verify(b"payload", sig, kp.public_key_bytes())
