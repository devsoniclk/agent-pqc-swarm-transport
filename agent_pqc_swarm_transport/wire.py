"""
Wire Transport Engine, AEAD Encryption, and Mutual Wire Attestation Handshake Protocol.
"""

from __future__ import annotations

import os
import json
import hashlib
from typing import Tuple, Optional, Dict, Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.asymmetric import x25519, ed25519

from agent_pqc_swarm_transport.models import (
    SecurityLevel,
    HandshakeState,
    WirePacketHeader,
    EncryptedWirePacket,
    WireSignature,
    ClientHello,
    ServerHello,
    HandshakeConfirmation,
    TransportSession,
    PQCKEMKeyPair,
    PQCDSAKeyPair,
)
from agent_pqc_swarm_transport.kem import MLKEMEngine, HybridKEMEngine
from agent_pqc_swarm_transport.dsa import MLDSAEngine, HybridDSAEngine
from agent_pqc_swarm_transport.ratchet import PQCRatchetSession


def _hash_transcript(parts: list[bytes]) -> bytes:
    """Compute SHA-256 transcript binding hash."""
    h = hashlib.sha256()
    for p in parts:
        h.update(len(p).to_bytes(4, "big") + p)
    return h.digest()


class HandshakeInitiator:
    """Client agent initiating secure PQC wire attestation handshake."""

    def __init__(
        self,
        client_did: str,
        security_level: SecurityLevel = SecurityLevel.HYBRID,
    ):
        self.client_did = client_did
        self.security_level = security_level
        self.session_id = os.urandom(16).hex()
        self.client_nonce = os.urandom(32)

        # Generate ephemeral handshake keys
        if self.security_level == SecurityLevel.HYBRID:
            self.hybrid_kem = HybridKEMEngine()
            self.pqc_kem_kp, self.classical_priv = self.hybrid_kem.generate_keypair()
            self.classical_pub_bytes = self.classical_priv.public_key().public_bytes_raw()
        else:
            self.ml_kem = MLKEMEngine(self.security_level)
            self.pqc_kem_kp = self.ml_kem.generate_keypair()
            self.classical_priv = None
            self.classical_pub_bytes = None

        self.state = HandshakeState.IDLE
        self.transcript_parts: list[bytes] = []
        self.shared_master_secret: Optional[bytes] = None

    def create_client_hello(self) -> ClientHello:
        """Create initial ClientHello message."""
        # A second hello would be added to the transcript and break the handshake.
        if self.state != HandshakeState.IDLE:
            raise ValueError(f"Invalid state for creating ClientHello: {self.state}")
        hello = ClientHello(
            session_id=self.session_id,
            client_did=self.client_did,
            client_nonce_hex=self.client_nonce.hex(),
            supported_security_levels=[self.security_level],
            client_kem_pk_hex=self.pqc_kem_kp.public_key_hex,
            client_classical_pk_hex=self.classical_pub_bytes.hex() if self.classical_pub_bytes else None,
        )
        self.transcript_parts.append(hello.model_dump_json().encode("utf-8"))
        self.state = HandshakeState.CLIENT_HELLO_SENT
        return hello

    def process_server_hello(
        self,
        server_hello: ServerHello,
        server_dsa_pk_bytes: bytes,
        server_classical_dsa_pk_bytes: Optional[bytes] = None,
        client_dsa_kp: Optional[PQCDSAKeyPair] = None,
        client_classical_dsa_priv: Optional[ed25519.Ed25519PrivateKey] = None,
    ) -> Tuple[HandshakeConfirmation, TransportSession, PQCRatchetSession]:
        """
        Process ServerHello, verify signature over handshake transcript,
        decapsulate shared master secret, and construct HandshakeConfirmation.
        """
        if self.state != HandshakeState.CLIENT_HELLO_SENT:
            raise ValueError(f"Invalid state for processing ServerHello: {self.state}")
        if client_dsa_kp is None:
            # The confirmation must be signed with the client's long term key;
            # there is nothing meaningful to sign with otherwise.
            raise ValueError("client_dsa_kp is required to sign the HandshakeConfirmation")
        if server_hello.session_id != self.session_id:
            raise ValueError("Session ID mismatch in ServerHello")
        if server_hello.selected_security_level != self.security_level:
            self.state = HandshakeState.REJECTED
            raise ValueError(
                f"Server selected security level {server_hello.selected_security_level.value}, "
                f"which the client did not offer"
            )
        if self.security_level == SecurityLevel.HYBRID and not server_hello.server_classical_pk_hex:
            # Without the X25519 share the session would rest on ML-KEM alone
            # while still being labelled hybrid.
            self.state = HandshakeState.REJECTED
            raise ValueError("Hybrid ServerHello carries no X25519 public key")

        # 1. Verify server signature over transcript
        unsigned_server_hello = server_hello.model_dump(exclude={"server_signature", "timestamp"})
        server_bytes_for_sig = json.dumps(unsigned_server_hello, sort_keys=True).encode("utf-8")
        transcript_hash = _hash_transcript(self.transcript_parts + [server_bytes_for_sig])

        if self.security_level == SecurityLevel.HYBRID and server_classical_dsa_pk_bytes:
            hybrid_dsa = HybridDSAEngine()
            valid = hybrid_dsa.verify(
                transcript_hash,
                server_hello.server_signature,
                server_dsa_pk_bytes,
                server_classical_dsa_pk_bytes,
            )
        else:
            ml_dsa = MLDSAEngine(server_hello.selected_security_level)
            valid = ml_dsa.verify(
                transcript_hash,
                server_hello.server_signature,
                server_dsa_pk_bytes,
            )

        if not valid:
            self.state = HandshakeState.REJECTED
            raise ValueError("Cryptographic wire attestation failed: Invalid ServerHello signature")

        # 2. Decapsulate shared master secret. Work on locals and commit them
        # only once the confirmation is ready, so a failure below (such as a
        # client key of the wrong parameter set) leaves the transcript as it
        # was and the same ServerHello can still be processed.
        ct_bytes = server_hello.server_kem_ciphertext.ciphertext_bytes()
        if self.security_level == SecurityLevel.HYBRID:
            peer_classical_pub = bytes.fromhex(server_hello.server_classical_pk_hex)
            h_trans = _hash_transcript([self.transcript_parts[0]])
            shared_master_secret = self.hybrid_kem.decapsulate(
                ct_bytes,
                self.pqc_kem_kp.private_key_bytes(),
                self.classical_priv,
                peer_classical_pub,
                salt=h_trans,
            )
        else:
            shared_master_secret = self.ml_kem.decapsulate(
                ct_bytes,
                self.pqc_kem_kp.private_key_bytes(),
            )

        transcript_parts = self.transcript_parts + [server_hello.model_dump_json().encode("utf-8")]

        # 3. Compute mutual Key Confirmation MAC
        h_final = _hash_transcript(transcript_parts)
        mac_key = hashlib.sha256(shared_master_secret + b"confirmation-mac").digest()
        transcript_mac = hashlib.sha256(mac_key + h_final).digest()

        # 4. Sign confirmation
        if self.security_level == SecurityLevel.HYBRID and client_classical_dsa_priv:
            hybrid_dsa = HybridDSAEngine()
            client_sig = hybrid_dsa.sign(
                h_final,
                client_dsa_kp.private_key_bytes(),
                client_classical_dsa_priv,
                self.client_did,
            )
        else:
            ml_dsa = MLDSAEngine(self.security_level)
            client_sig = ml_dsa.sign(
                h_final,
                client_dsa_kp.private_key_bytes(),
                self.client_did,
            )

        confirmation = HandshakeConfirmation(
            session_id=self.session_id,
            client_signature=client_sig,
            transcript_mac_hex=transcript_mac.hex(),
        )

        # 5. Initialize Ratchet and Session
        ratchet = PQCRatchetSession(root_key=shared_master_secret, is_initiator=True)
        self.shared_master_secret = shared_master_secret
        self.transcript_parts = transcript_parts
        self.state = HandshakeState.ESTABLISHED

        session = TransportSession(
            session_id=self.session_id,
            state=self.state,
            peer_did=server_hello.server_did,
            local_did=self.client_did,
            security_level=self.security_level,
            shared_master_secret_hex=self.shared_master_secret.hex(),
            send_key_hex=ratchet.send_chain_key.hex(),
            recv_key_hex=ratchet.recv_chain_key.hex(),
            ratchet_key_hex=ratchet.root_key.hex(),
        )

        return confirmation, session, ratchet


class HandshakeResponder:
    """Server agent responding to secure PQC wire attestation handshake."""

    def __init__(
        self,
        server_did: str,
        server_dsa_kp: PQCDSAKeyPair,
        server_classical_dsa_priv: Optional[ed25519.Ed25519PrivateKey] = None,
    ):
        self.server_did = server_did
        self.server_dsa_kp = server_dsa_kp
        self.server_classical_dsa_priv = server_classical_dsa_priv
        self.server_nonce = os.urandom(32)
        self.state = HandshakeState.IDLE
        self.transcript_parts: list[bytes] = []
        self.shared_master_secret: Optional[bytes] = None

    def process_client_hello(
        self,
        client_hello: ClientHello,
        selected_level: SecurityLevel = SecurityLevel.HYBRID,
    ) -> Tuple[ServerHello, bytes]:
        """
        Process ClientHello, encapsulate quantum-resistant shared secret,
        sign transcript with ML-DSA, and return ServerHello.
        """
        # One responder serves one handshake; a second hello would overwrite
        # the session and grow the transcript of the one in progress.
        if self.state != HandshakeState.IDLE:
            raise ValueError(f"Invalid state for processing ClientHello: {self.state}")
        if selected_level not in client_hello.supported_security_levels:
            self.state = HandshakeState.REJECTED
            raise ValueError(
                f"Security level {selected_level.value} is not offered in ClientHello"
            )
        if selected_level == SecurityLevel.HYBRID and not client_hello.client_classical_pk_hex:
            # Answering with ML-KEM alone would label a non hybrid session hybrid.
            self.state = HandshakeState.REJECTED
            raise ValueError("Hybrid ClientHello carries no X25519 public key")
        # Work on locals and commit them only once the ServerHello is ready, so
        # a malformed hello leaves the responder untouched for the real one.
        transcript_parts = [client_hello.model_dump_json().encode("utf-8")]

        peer_pqc_pk = bytes.fromhex(client_hello.client_kem_pk_hex)

        # 1. Encapsulate
        if selected_level == SecurityLevel.HYBRID:
            hybrid_kem = HybridKEMEngine()
            peer_classical_pk = bytes.fromhex(client_hello.client_classical_pk_hex)
            h_trans = _hash_transcript(transcript_parts)
            pqc_ct, ephemeral_pub, shared_sec = hybrid_kem.encapsulate(
                peer_pqc_pk,
                peer_classical_pk,
                salt=h_trans,
            )
            server_classical_pub_hex = ephemeral_pub.hex()
        else:
            ml_kem = MLKEMEngine(selected_level)
            pqc_ct, shared_sec = ml_kem.encapsulate(peer_pqc_pk)
            server_classical_pub_hex = None

        # 2. Construct ServerHello without signature
        dummy_sig = WireSignature(
            algorithm=self.server_dsa_kp.algorithm,
            pqc_signature_hex="",
            signer_did=self.server_did,
        )
        server_hello_draft = ServerHello(
            session_id=client_hello.session_id,
            server_did=self.server_did,
            server_nonce_hex=self.server_nonce.hex(),
            selected_security_level=selected_level,
            server_kem_ciphertext=pqc_ct,
            server_classical_pk_hex=server_classical_pub_hex,
            server_signature=dummy_sig,
        )

        unsigned_dict = server_hello_draft.model_dump(exclude={"server_signature", "timestamp"})
        server_bytes_for_sig = json.dumps(unsigned_dict, sort_keys=True).encode("utf-8")
        transcript_hash = _hash_transcript(transcript_parts + [server_bytes_for_sig])

        # 3. Sign transcript
        if selected_level == SecurityLevel.HYBRID and self.server_classical_dsa_priv:
            hybrid_dsa = HybridDSAEngine()
            server_sig = hybrid_dsa.sign(
                transcript_hash,
                self.server_dsa_kp.private_key_bytes(),
                self.server_classical_dsa_priv,
                self.server_did,
            )
        else:
            ml_dsa = MLDSAEngine(selected_level)
            server_sig = ml_dsa.sign(
                transcript_hash,
                self.server_dsa_kp.private_key_bytes(),
                self.server_did,
            )

        server_hello = server_hello_draft.model_copy(update={"server_signature": server_sig})
        transcript_parts.append(server_hello.model_dump_json().encode("utf-8"))

        self.session_id = client_hello.session_id
        self.client_did = client_hello.client_did
        self.selected_level = selected_level
        self.shared_master_secret = shared_sec
        self.transcript_parts = transcript_parts
        self.state = HandshakeState.SERVER_HELLO_SENT

        return server_hello, self.shared_master_secret

    def complete_handshake(
        self,
        confirmation: HandshakeConfirmation,
        client_dsa_pk_bytes: bytes,
        client_classical_dsa_pk_bytes: Optional[bytes] = None,
    ) -> Tuple[TransportSession, PQCRatchetSession]:
        """Verify client Key Confirmation and establish active session."""
        if self.state != HandshakeState.SERVER_HELLO_SENT:
            raise ValueError(f"Invalid state for completing handshake: {self.state}")
        if confirmation.session_id != self.session_id:
            raise ValueError("Session ID mismatch in HandshakeConfirmation")
        # The client identity is the DID from ClientHello, which the transcript
        # binds. signer_did is not covered by any signature, so it must agree.
        if confirmation.client_signature.signer_did != self.client_did:
            self.state = HandshakeState.REJECTED
            raise ValueError("Mutual wire attestation failure: Signer DID does not match ClientHello")

        h_final = _hash_transcript(self.transcript_parts)
        mac_key = hashlib.sha256(self.shared_master_secret + b"confirmation-mac").digest()
        expected_mac = hashlib.sha256(mac_key + h_final).digest()

        if confirmation.transcript_mac_hex != expected_mac.hex():
            self.state = HandshakeState.REJECTED
            raise ValueError("Mutual wire attestation failure: Transcript MAC mismatch")

        # Verify client signature
        if self.selected_level == SecurityLevel.HYBRID and client_classical_dsa_pk_bytes:
            hybrid_dsa = HybridDSAEngine()
            valid = hybrid_dsa.verify(
                h_final,
                confirmation.client_signature,
                client_dsa_pk_bytes,
                client_classical_dsa_pk_bytes,
            )
        else:
            ml_dsa = MLDSAEngine(self.selected_level)
            valid = ml_dsa.verify(h_final, confirmation.client_signature, client_dsa_pk_bytes)

        if not valid:
            self.state = HandshakeState.REJECTED
            raise ValueError("Mutual wire attestation failure: Invalid client confirmation signature")

        ratchet = PQCRatchetSession(root_key=self.shared_master_secret, is_initiator=False)
        self.state = HandshakeState.ESTABLISHED

        session = TransportSession(
            session_id=self.session_id,
            state=self.state,
            peer_did=self.client_did,
            local_did=self.server_did,
            security_level=self.selected_level,
            shared_master_secret_hex=self.shared_master_secret.hex(),
            send_key_hex=ratchet.send_chain_key.hex(),
            recv_key_hex=ratchet.recv_chain_key.hex(),
            ratchet_key_hex=ratchet.root_key.hex(),
        )

        return session, ratchet


class WireTransportEngine:
    """
    Authenticated packaging, encryption, and decryption of wire packets.
    Enforces AEAD Associated Data integrity and anti-replay protection.
    """

    @staticmethod
    def wrap_packet(
        session: TransportSession,
        ratchet: PQCRatchetSession,
        payload: bytes,
        flags: int = 0,
        signing_kp: Optional[PQCDSAKeyPair] = None,
    ) -> EncryptedWirePacket:
        """
        Encrypt and authenticate payload into an EncryptedWirePacket.
        Binds session header as AEAD Associated Data (AD).
        """
        # A packet that is never sent must not use up a sequence number: the
        # peer would have to skip it, and enough gaps exceed its MAX_SKIP.
        # Validate the header first and undo the send step if a later stage fails.
        header = WirePacketHeader(
            version=1,
            flags=flags,
            session_id=session.session_id,
            sequence_number=ratchet.send_seq,
            ratchet_epoch=ratchet.ratchet_epoch,
            sender_did=session.local_did,
            recipient_did=session.peer_did,
        )
        ad = header.to_associated_data()

        saved_send_state = (ratchet.send_chain_key, ratchet.send_seq)
        msg_key, seq = ratchet.step_send_key()
        try:
            iv = os.urandom(12)  # 96-bit nonce

            aesgcm = AESGCM(msg_key)
            # AESGCM.encrypt appends 16-byte tag to ciphertext
            encrypted_raw = aesgcm.encrypt(iv, payload, ad)
            ciphertext = encrypted_raw[:-16]
            tag = encrypted_raw[-16:]

            sig = None
            if signing_kp:
                ml_dsa = MLDSAEngine(session.security_level)
                sig = ml_dsa.sign(ad + ciphertext + tag, signing_kp.private_key_bytes(), session.local_did)
        except BaseException:
            ratchet.send_chain_key, ratchet.send_seq = saved_send_state
            raise

        session.send_sequence = seq + 1
        session.packets_sent += 1

        return EncryptedWirePacket(
            header=header,
            iv_hex=iv.hex(),
            ciphertext_hex=ciphertext.hex(),
            tag_hex=tag.hex(),
            signature=sig,
        )

    @staticmethod
    def unwrap_packet(
        session: TransportSession,
        ratchet: PQCRatchetSession,
        packet: EncryptedWirePacket,
        peer_dsa_pk_bytes: Optional[bytes] = None,
    ) -> bytes:
        """
        Decrypt and authenticate EncryptedWirePacket.
        Validates anti-replay window and AEAD authentication tag.
        """
        if packet.header.session_id != session.session_id:
            raise ValueError(f"Packet session mismatch: {packet.header.session_id} != {session.session_id}")

        # Derive message key with anti-replay check. Nothing is committed until
        # the packet has authenticated.
        seq = packet.header.sequence_number
        msg_key = ratchet.peek_recv_key(seq)
        ad = packet.header.to_associated_data()

        # Signature verification. A caller that passes the peer's key requires a
        # signature, so a packet stripped of its signature must not pass.
        if peer_dsa_pk_bytes is not None:
            if packet.signature is None:
                raise ValueError("Wire packet signature is missing")
            ml_dsa = MLDSAEngine(session.security_level)
            valid = ml_dsa.verify(
                ad + packet.ciphertext_bytes() + packet.tag_bytes(),
                packet.signature,
                peer_dsa_pk_bytes,
            )
            if not valid:
                raise ValueError("Wire packet signature verification failed")

        aesgcm = AESGCM(msg_key)
        combined_ct = packet.ciphertext_bytes() + packet.tag_bytes()
        try:
            plaintext = aesgcm.decrypt(packet.iv_bytes(), combined_ct, ad)
        except Exception as e:
            raise ValueError(f"AEAD authentication decryption failed: {e}")

        ratchet.commit_recv_key(seq)
        session.packets_received += 1
        return plaintext
