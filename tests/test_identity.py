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


@pytest.mark.parametrize("level", [
    SecurityLevel.LEVEL_1,
    SecurityLevel.LEVEL_3,
    SecurityLevel.LEVEL_5,
])
def test_capability_token_verifies_at_issuer_security_level(level):
    issuer_kp = MLDSAEngine(level).generate_keypair("did:pqc:agent-issuer")
    token = PQCIdentityEngine.issue_capability_token(
        issuer_dsa_kp=issuer_kp,
        subject_did="did:pqc:agent-worker",
        capabilities=["read_telemetry"],
    )
    assert PQCIdentityEngine.verify_capability_token(
        token, issuer_kp.public_key_bytes(), "read_telemetry"
    ) is True


def test_capability_token_with_unknown_algorithm_is_rejected():
    issuer_kp = MLDSAEngine(SecurityLevel.LEVEL_3).generate_keypair("did:pqc:agent-issuer")
    token = PQCIdentityEngine.issue_capability_token(
        issuer_dsa_kp=issuer_kp,
        subject_did="did:pqc:agent-worker",
        capabilities=["read_telemetry"],
    )
    relabelled = token.model_copy(
        update={"signature": token.signature.model_copy(update={"algorithm": "ML-DSA-44"})}
    )
    unknown = token.model_copy(
        update={"signature": token.signature.model_copy(update={"algorithm": "none"})}
    )
    assert PQCIdentityEngine.verify_capability_token(relabelled, issuer_kp.public_key_bytes()) is False
    assert PQCIdentityEngine.verify_capability_token(unknown, issuer_kp.public_key_bytes()) is False


def test_capability_token_cannot_be_split_into_more_capabilities():
    issuer_kp = MLDSAEngine(SecurityLevel.LEVEL_3).generate_keypair("did:pqc:agent-issuer")
    token = PQCIdentityEngine.issue_capability_token(
        issuer_dsa_kp=issuer_kp,
        subject_did="did:pqc:agent-worker",
        capabilities=["read,write"],
    )
    split = token.model_copy(update={"capabilities": ["read", "write"]})
    assert PQCIdentityEngine.verify_capability_token(
        split, issuer_kp.public_key_bytes(), required_capability="write"
    ) is False


def test_capability_token_fields_cannot_shift_across_separators():
    issuer_kp = MLDSAEngine(SecurityLevel.LEVEL_3).generate_keypair("did:pqc:agent-issuer")
    token = PQCIdentityEngine.issue_capability_token(
        issuer_dsa_kp=issuer_kp,
        subject_did="did:pqc:agent-worker|admin",
        capabilities=["read"],
    )
    shifted = token.model_copy(
        update={"subject_did": "did:pqc:agent-worker", "capabilities": ["admin|read"]}
    )
    assert PQCIdentityEngine.verify_capability_token(shifted, issuer_kp.public_key_bytes()) is False


@pytest.mark.parametrize("field", ["validity_seconds", "max_spend_usd"])
@pytest.mark.parametrize("value", [float("nan"), float("inf")])
def test_capability_token_refuses_non_finite_numbers(field, value):
    issuer_kp = MLDSAEngine(SecurityLevel.LEVEL_1).generate_keypair("did:pqc:agent-issuer")
    with pytest.raises(ValueError):
        PQCIdentityEngine.issue_capability_token(
            issuer_dsa_kp=issuer_kp,
            subject_did="did:pqc:agent-worker",
            capabilities=["read_telemetry"],
            **{field: value},
        )


def test_capability_token_signed_with_nan_expiry_does_not_verify():
    from agent_pqc_swarm_transport.models import PQCCapabilityToken, WireSignature

    dsa = MLDSAEngine(SecurityLevel.LEVEL_1)
    issuer_kp = dsa.generate_keypair("did:pqc:agent-issuer")
    # Built without validation, as a token from an older issuer could be.
    token = PQCCapabilityToken.model_construct(
        token_id="cap-nan",
        issuer_did=issuer_kp.signer_did,
        subject_did="did:pqc:agent-worker",
        capabilities=["read_telemetry"],
        max_spend_usd=0.0,
        expires_at=float("nan"),
        issued_at=time.time(),
        signature=WireSignature(algorithm=issuer_kp.algorithm, pqc_signature_hex="", signer_did=issuer_kp.signer_did),
    )
    token.signature = dsa.sign(token.canonical_bytes(), issuer_kp.private_key_bytes(), issuer_kp.signer_did)

    # The signature is good, but a NaN expiry must not mean "never expires".
    assert PQCIdentityEngine.verify_capability_token(token, issuer_kp.public_key_bytes()) is False


def test_capability_token_signs_the_exact_spend_limit_and_expiry():
    from agent_pqc_swarm_transport.models import PQCCapabilityToken

    issuer_kp = MLDSAEngine(SecurityLevel.LEVEL_1).generate_keypair("did:pqc:agent-issuer")
    token = PQCIdentityEngine.issue_capability_token(
        issuer_dsa_kp=issuer_kp,
        subject_did="did:pqc:agent-worker",
        capabilities=["pay_per_call"],
        max_spend_usd=0.00001,
    )
    pk = issuer_kp.public_key_bytes()
    assert PQCIdentityEngine.verify_capability_token(token, pk) is True
    # The token still verifies after a JSON round trip.
    restored = PQCCapabilityToken.model_validate_json(token.model_dump_json())
    assert PQCIdentityEngine.verify_capability_token(restored, pk) is True

    # Changes smaller than the old four decimal rounding must break the signature.
    raised = token.model_copy(update={"max_spend_usd": 0.0000499})
    assert PQCIdentityEngine.verify_capability_token(raised, pk) is False
    extended = token.model_copy(update={"expires_at": token.expires_at + 0.00004})
    assert extended.expires_at != token.expires_at
    assert PQCIdentityEngine.verify_capability_token(extended, pk) is False
