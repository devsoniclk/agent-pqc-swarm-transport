"""
Data models and typed schemas for Post-Quantum Swarm Transport.
"""

from __future__ import annotations

import enum
import json
import math
import time
from typing import Optional, List, Dict, Any
from pydantic import BaseModel, Field, field_validator

#: Largest UTF-8 size of a string field that carries a 2 byte length prefix
#: in WirePacketHeader.to_associated_data().
MAX_AD_FIELD_BYTES = 0xFFFF


class SecurityLevel(str, enum.Enum):
    """NIST PQC Security Levels and Hybrid configurations."""
    LEVEL_1 = "level_1"      # ML-KEM-512 / ML-DSA-44 (NIST Category 1, AES-128 equivalent)
    LEVEL_3 = "level_3"      # ML-KEM-768 / ML-DSA-65 (NIST Category 3, AES-192 equivalent)
    LEVEL_5 = "level_5"      # ML-KEM-1024 / ML-DSA-87 (NIST Category 5, AES-256 equivalent)
    HYBRID = "hybrid"        # Hybrid Classical (X25519/Ed25519) + PQC (ML-KEM-768/ML-DSA-65)


class HandshakeState(str, enum.Enum):
    """Cryptographic wire handshake state machine."""
    IDLE = "idle"
    CLIENT_HELLO_SENT = "client_hello_sent"
    SERVER_HELLO_SENT = "server_hello_sent"
    ESTABLISHED = "established"
    REJECTED = "rejected"
    EXPIRED = "expired"


class PQCKEMKeyPair(BaseModel):
    """Key Encapsulation Mechanism public/private keypair."""
    algorithm: str = Field(..., description="KEM Algorithm name, e.g. ML-KEM-768 or HYBRID-X25519-ML-KEM-768")
    security_level: SecurityLevel = Field(..., description="NIST security category")
    public_key_hex: str = Field(..., description="Hex-encoded serialized public key")
    private_key_hex: str = Field(..., description="Hex-encoded serialized private key")
    created_at: float = Field(default_factory=time.time)

    def public_key_bytes(self) -> bytes:
        return bytes.fromhex(self.public_key_hex)

    def private_key_bytes(self) -> bytes:
        return bytes.fromhex(self.private_key_hex)


class PQCDSAKeyPair(BaseModel):
    """Digital Signature Algorithm public/private keypair."""
    algorithm: str = Field(..., description="DSA Algorithm name, e.g. ML-DSA-65 or HYBRID-ED25519-ML-DSA-65")
    security_level: SecurityLevel = Field(..., description="NIST security category")
    public_key_hex: str = Field(..., description="Hex-encoded serialized public key")
    private_key_hex: str = Field(..., description="Hex-encoded serialized private key")
    signer_did: str = Field(..., description="Decentralized Identifier binding, e.g. did:pqc:...")
    created_at: float = Field(default_factory=time.time)

    def public_key_bytes(self) -> bytes:
        return bytes.fromhex(self.public_key_hex)

    def private_key_bytes(self) -> bytes:
        return bytes.fromhex(self.private_key_hex)


class KEMCiphertext(BaseModel):
    """Encapsulated shared secret ciphertext."""
    algorithm: str
    security_level: SecurityLevel
    ciphertext_hex: str
    shared_secret_tag_hex: str = Field(..., description="Verification tag / key commitment")

    def ciphertext_bytes(self) -> bytes:
        return bytes.fromhex(self.ciphertext_hex)


class WireSignature(BaseModel):
    """Post-quantum or hybrid signature over wire message transcript."""
    algorithm: str
    pqc_signature_hex: str
    classical_signature_hex: Optional[str] = None
    signer_did: str
    timestamp: float = Field(default_factory=time.time)

    def pqc_signature_bytes(self) -> bytes:
        return bytes.fromhex(self.pqc_signature_hex)

    def classical_signature_bytes(self) -> Optional[bytes]:
        if self.classical_signature_hex:
            return bytes.fromhex(self.classical_signature_hex)
        return None


class WirePacketHeader(BaseModel):
    """Authenticated header associated data (AD) bound to every encrypted wire packet."""
    # Each bound matches the width the field has in to_associated_data(), so no
    # two distinct headers can produce the same associated data.
    version: int = Field(default=1, ge=0, le=0xFF, description="Protocol wire format version")
    flags: int = Field(
        default=0, ge=0, le=0xFF, description="Bitmask flags (e.g. 0x01: Ratchet Step, 0x02: Attestation)"
    )
    session_id: str = Field(..., description="Unique 128-bit hex session identifier")
    sequence_number: int = Field(
        ..., ge=0, le=2**64 - 1, description="Strictly monotonically increasing packet counter"
    )
    ratchet_epoch: int = Field(default=0, ge=0, le=2**32 - 1, description="Current KEM/symmetric ratchet epoch")
    sender_did: str = Field(..., description="Sender agent DID")
    recipient_did: str = Field(..., description="Recipient agent DID")
    timestamp: float = Field(default_factory=time.time)

    @field_validator("session_id", "sender_did", "recipient_did")
    @classmethod
    def _fits_length_prefix(cls, value: str) -> str:
        size = len(value.encode("utf-8"))
        if size > MAX_AD_FIELD_BYTES:
            raise ValueError(f"is {size} bytes long, more than its {MAX_AD_FIELD_BYTES} byte wire field allows")
        return value

    def to_associated_data(self) -> bytes:
        """Deterministic binary canonical serialization for AEAD associated data."""
        # version (1B) | flags (1B) | seq (8B BE) | epoch (4B BE) | session_id | sender_did | recipient_did
        sid_bytes = self.session_id.encode("utf-8")
        s_bytes = self.sender_did.encode("utf-8")
        r_bytes = self.recipient_did.encode("utf-8")
        # Fields can be changed after validation, so check the widths here too
        # rather than truncate a value into one that authenticates differently.
        for name, value, limit in (
            ("version", self.version, 0xFF),
            ("flags", self.flags, 0xFF),
            ("sequence_number", self.sequence_number, 2**64 - 1),
            ("ratchet_epoch", self.ratchet_epoch, 2**32 - 1),
        ):
            if not 0 <= value <= limit:
                raise ValueError(f"Packet header {name} {value} does not fit its wire field")
        for name, encoded in (
            ("session_id", sid_bytes),
            ("sender_did", s_bytes),
            ("recipient_did", r_bytes),
        ):
            if len(encoded) > MAX_AD_FIELD_BYTES:
                raise ValueError(
                    f"Packet header {name} is {len(encoded)} bytes long, "
                    f"more than its {MAX_AD_FIELD_BYTES} byte wire field allows"
                )
        raw = bytearray()
        raw.append(self.version)
        raw.append(self.flags)
        raw.extend(self.sequence_number.to_bytes(8, byteorder="big"))
        raw.extend(self.ratchet_epoch.to_bytes(4, byteorder="big"))
        raw.extend(len(sid_bytes).to_bytes(2, byteorder="big") + sid_bytes)
        raw.extend(len(s_bytes).to_bytes(2, byteorder="big") + s_bytes)
        raw.extend(len(r_bytes).to_bytes(2, byteorder="big") + r_bytes)
        return bytes(raw)


class EncryptedWirePacket(BaseModel):
    """Authenticated and encrypted wire packet with forward secrecy and anti-replay integrity."""
    header: WirePacketHeader
    iv_hex: str = Field(..., description="Hex initialization vector / nonce (96-bit for AES-GCM/ChaCha20)")
    ciphertext_hex: str = Field(..., description="Hex encrypted payload")
    tag_hex: str = Field(..., description="Hex 128-bit Poly1305 / GCM authentication tag")
    signature: Optional[WireSignature] = None

    def iv_bytes(self) -> bytes:
        return bytes.fromhex(self.iv_hex)

    def ciphertext_bytes(self) -> bytes:
        return bytes.fromhex(self.ciphertext_hex)

    def tag_bytes(self) -> bytes:
        return bytes.fromhex(self.tag_hex)


class ClientHello(BaseModel):
    """Initiating handshake message from client agent."""
    protocol_version: int = 1
    session_id: str
    client_did: str
    client_nonce_hex: str
    supported_security_levels: List[SecurityLevel]
    client_kem_pk_hex: str
    client_classical_pk_hex: Optional[str] = None
    timestamp: float = Field(default_factory=time.time)


class ServerHello(BaseModel):
    """Responding handshake message from server agent."""
    protocol_version: int = 1
    session_id: str
    server_did: str
    server_nonce_hex: str
    selected_security_level: SecurityLevel
    server_kem_ciphertext: KEMCiphertext
    server_classical_pk_hex: Optional[str] = None
    server_signature: WireSignature
    timestamp: float = Field(default_factory=time.time)


class HandshakeConfirmation(BaseModel):
    """Final key confirmation message verifying mutual transcript authenticity."""
    session_id: str
    client_signature: WireSignature
    transcript_mac_hex: str
    timestamp: float = Field(default_factory=time.time)


class TransportSession(BaseModel):
    """Active PQC secure transport session state."""
    session_id: str
    state: HandshakeState
    peer_did: str
    local_did: str
    security_level: SecurityLevel
    shared_master_secret_hex: str
    send_key_hex: str
    recv_key_hex: str
    ratchet_key_hex: str
    send_sequence: int = 0
    ratchet_epoch: int = 0
    created_at: float = Field(default_factory=time.time)
    last_activity: float = Field(default_factory=time.time)
    packets_sent: int = 0
    packets_received: int = 0


class PQCCapabilityToken(BaseModel):
    """Cryptographically signed delegation token authorizing agent swarm actions."""
    token_id: str
    issuer_did: str
    subject_did: str
    capabilities: List[str]
    max_spend_usd: float = 0.0
    expires_at: float
    issued_at: float = Field(default_factory=time.time)
    signature: WireSignature

    @field_validator("max_spend_usd", "expires_at", "issued_at")
    @classmethod
    def _must_be_finite(cls, value: float) -> float:
        # NaN compares false with everything, so a NaN expiry would never pass
        # its deadline; neither NaN nor infinity survives a JSON round trip.
        if not math.isfinite(value):
            raise ValueError("must be a finite number")
        return value

    def canonical_bytes(self) -> bytes:
        """Deterministic canonical bytes representation for signature verification."""
        # A JSON array keeps every field and every capability apart, so no
        # separator inside a value (such as "," or "|") can move text from one
        # field to another without changing the signed bytes. Numbers use the
        # shortest repr that round trips, so the signature covers the exact
        # value: rounding would let a holder raise a small spend limit or move
        # the expiry without breaking the signature.
        payload = [
            self.token_id,
            self.issuer_did,
            self.subject_did,
            sorted(self.capabilities),
            repr(float(self.max_spend_usd)),
            repr(float(self.expires_at)),
            repr(float(self.issued_at)),
        ]
        return json.dumps(payload, separators=(",", ":")).encode("utf-8")
