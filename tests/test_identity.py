"""
Tests for W3C did:pqc and Capability Delegation Tokens.
"""

import time
import pytest
from agent_pqc_swarm_transport.models import SecurityLevel
from agent_pqc_swarm_transport.dsa import MLDSAEngine
from agent_pqc_swarm_transport.identity import PQCIdentityEngine


def test_did_generation():
    pubkey = b"\x42" * 100
    did = PQCIdentityEngine.generate_did("ML-DSA-65", pubkey)
    assert did.startswith("did:pqc:ml-dsa-65:")
    assert len(did.split(":")[-1]) == 32


def test_capability_token_lifecycle():
    dsa = MLDSAEngine(SecurityLevel.LEVEL_3)
    issuer_kp = dsa.generate_keypair("did:pqc:agent-issuer")
    subject_did = "did:pqc:agent-worker-01"

    token = PQCIdentityEngine.issue_capability_token(
        issuer_dsa_kp=issuer_kp,
        subject_did=subject_did,
        capabilities=["execute_perps", "settle_batch"],
        max_spend_usd=5000.0,
        validity_seconds=100.0,
    )

    assert token.subject_did == subject_did
    assert token.issuer_did == issuer_kp.signer_did

    # Verification with authorized capability
    valid = PQCIdentityEngine.verify_capability_token(
        token=token,
        issuer_pk_bytes=issuer_kp.public_key_bytes(),
        required_capability="execute_perps",
    )
    assert valid is True

    # Verification with unauthorized capability
    unauthorized = PQCIdentityEngine.verify_capability_token(
        token=token,
        issuer_pk_bytes=issuer_kp.public_key_bytes(),
        required_capability="root_drain",
    )
    assert unauthorized is False


def test_expired_capability_token():
    dsa = MLDSAEngine(SecurityLevel.LEVEL_3)
    issuer_kp = dsa.generate_keypair("did:pqc:agent-issuer")
    subject_did = "did:pqc:agent-worker-02"

    token = PQCIdentityEngine.issue_capability_token(
        issuer_dsa_kp=issuer_kp,
        subject_did=subject_did,
        capabilities=["read_telemetry"],
        validity_seconds=-10.0,  # Already expired
    )

    valid = PQCIdentityEngine.verify_capability_token(
        token=token,
        issuer_pk_bytes=issuer_kp.public_key_bytes(),
    )
    assert valid is False
