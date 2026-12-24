"""
W3C Post-Quantum Decentralized Identifiers (did:pqc) and Capability Delegation Tokens.
"""

from __future__ import annotations

import os
import math
import time
import hashlib
from typing import List, Optional

from agent_pqc_swarm_transport.models import (
    PQCDSAKeyPair,
    PQCCapabilityToken,
    WireSignature,
)
from agent_pqc_swarm_transport.dsa import MLDSAEngine, ML_DSA_44, ML_DSA_65, ML_DSA_87

# Signature algorithm name -> security level of the parameter set that made it.
_DSA_LEVEL_BY_ALGORITHM = {p.name: p.level for p in (ML_DSA_44, ML_DSA_65, ML_DSA_87)}


class PQCIdentityEngine:
    """
    Decentralized Identity Engine for Post-Quantum Agent Swarms.
    Issues and verifies did:pqc identifiers and signed capability delegation tokens.
    """

    @staticmethod
    def generate_did(algorithm: str, public_key_bytes: bytes) -> str:
        """
        Generate deterministic W3C DID for post-quantum public key.
        Format: did:pqc:<algo-slug>:<sha256-fingerprint-hex>
        """
        fingerprint = hashlib.sha256(public_key_bytes).hexdigest()[:32]
        algo_slug = algorithm.lower().replace(" ", "-")
        return f"did:pqc:{algo_slug}:{fingerprint}"

    @staticmethod
    def issue_capability_token(
        issuer_dsa_kp: PQCDSAKeyPair,
        subject_did: str,
        capabilities: List[str],
        max_spend_usd: float = 0.0,
        validity_seconds: float = 3600.0,
    ) -> PQCCapabilityToken:
        """
        Issue cryptographically signed capability delegation token.
        Allows parent agent to delegate restricted permissions to worker subagents.
        """
        token_id = f"cap-{os.urandom(8).hex()}"
        now = time.time()
        expires_at = now + validity_seconds

        # Construct unsigned token
        temp_token = PQCCapabilityToken(
            token_id=token_id,
            issuer_did=issuer_dsa_kp.signer_did,
            subject_did=subject_did,
            capabilities=capabilities,
            max_spend_usd=max_spend_usd,
            expires_at=expires_at,
            issued_at=now,
            signature=WireSignature(
                algorithm=issuer_dsa_kp.algorithm,
                pqc_signature_hex="",
                signer_did=issuer_dsa_kp.signer_did,
            ),
        )

        canonical_data = temp_token.canonical_bytes()
        ml_dsa = MLDSAEngine(issuer_dsa_kp.security_level)
        sig = ml_dsa.sign(
            canonical_data,
            issuer_dsa_kp.private_key_bytes(),
            issuer_dsa_kp.signer_did,
        )

        temp_token.signature = sig
        return temp_token

    @staticmethod
    def verify_capability_token(
        token: PQCCapabilityToken,
        issuer_pk_bytes: bytes,
        required_capability: Optional[str] = None,
    ) -> bool:
        """
        Verify capability token signature, expiration, and capability authorization.
        """
        now = time.time()
        # Written so that a NaN expiry, which compares false with everything,
        # counts as expired rather than as never expiring.
        if not math.isfinite(token.expires_at) or not now <= token.expires_at:
            return False  # Expired

        if required_capability and required_capability not in token.capabilities:
            return False  # Missing capability

        # Verify cryptographic signature
        # Use the parameter set the issuer signed with. verify() also checks the
        # key and signature sizes, so a relabelled algorithm cannot pass.
        level = _DSA_LEVEL_BY_ALGORITHM.get(token.signature.algorithm)
        if level is None:
            return False
        canonical_data = token.canonical_bytes()
        ml_dsa = MLDSAEngine(level)
        return ml_dsa.verify(canonical_data, token.signature, issuer_pk_bytes)
