"""
Tests for Wire Handshake, Framing, and AEAD Attestation.
"""

import pytest
from agent_pqc_swarm_transport.models import SecurityLevel
from agent_pqc_swarm_transport.dsa import MLDSAEngine
from agent_pqc_swarm_transport.wire import (
    HandshakeInitiator,
    HandshakeResponder,
    WireTransportEngine,
)


def test_mutual_attestation_handshake_level_3():
    client_did = "did:pqc:agent-client"
    server_did = "did:pqc:agent-server"

    dsa_engine = MLDSAEngine(SecurityLevel.LEVEL_3)
    server_dsa_kp = dsa_engine.generate_keypair(server_did)
    client_dsa_kp = dsa_engine.generate_keypair(client_did)

    initiator = HandshakeInitiator(client_did=client_did, security_level=SecurityLevel.LEVEL_3)
    responder = HandshakeResponder(server_did=server_did, server_dsa_kp=server_dsa_kp)

    # 1. ClientHello
    hello = initiator.create_client_hello()

    # 2. ServerHello
    server_hello, _ = responder.process_client_hello(hello, selected_level=SecurityLevel.LEVEL_3)

    # 3. Client process ServerHello
    conf, client_session, client_ratchet = initiator.process_server_hello(
        server_hello,
        server_dsa_kp.public_key_bytes(),
        client_dsa_kp=client_dsa_kp,
    )

    # 4. Server completes handshake
    server_session, server_ratchet = responder.complete_handshake(
        conf,
        client_dsa_kp.public_key_bytes(),
    )

    assert client_session.shared_master_secret_hex == server_session.shared_master_secret_hex
    assert client_session.state.value == "established"
    assert server_session.state.value == "established"

    # Wire Packet exchange
    payload = b"SECURE_PQC_TRANSACTION_PAYLOAD"
    packet = WireTransportEngine.wrap_packet(client_session, client_ratchet, payload)

    # Server unwraps packet
    decrypted = WireTransportEngine.unwrap_packet(server_session, server_ratchet, packet)
    assert decrypted == payload


def test_wire_packet_tamper_detection():
    client_did = "did:pqc:client"
    server_did = "did:pqc:server"

    dsa_engine = MLDSAEngine(SecurityLevel.LEVEL_3)
    server_dsa_kp = dsa_engine.generate_keypair(server_did)
    client_dsa_kp = dsa_engine.generate_keypair(client_did)

    initiator = HandshakeInitiator(client_did, security_level=SecurityLevel.LEVEL_3)
    responder = HandshakeResponder(server_did, server_dsa_kp)

    hello = initiator.create_client_hello()
    server_hello, _ = responder.process_client_hello(hello, selected_level=SecurityLevel.LEVEL_3)
    conf, client_session, client_ratchet = initiator.process_server_hello(
        server_hello, server_dsa_kp.public_key_bytes(), client_dsa_kp=client_dsa_kp
    )
    server_session, server_ratchet = responder.complete_handshake(conf, client_dsa_kp.public_key_bytes())

    packet = WireTransportEngine.wrap_packet(client_session, client_ratchet, b"CONFIDENTIAL")

    # Tamper with ciphertext
    ct_tampered = bytearray(packet.ciphertext_bytes())
    ct_tampered[0] ^= 0x01
    bad_packet = packet.model_copy(update={"ciphertext_hex": bytes(ct_tampered).hex()})

    with pytest.raises(ValueError, match="AEAD authentication decryption failed"):
        WireTransportEngine.unwrap_packet(server_session, server_ratchet, bad_packet)


def test_hybrid_wire_handshake_end_to_end():
    from cryptography.hazmat.primitives.asymmetric import ed25519
    client_did = "did:pqc:agent-client-hybrid"
    server_did = "did:pqc:agent-server-hybrid"

    dsa_engine = MLDSAEngine(SecurityLevel.LEVEL_3)
    server_dsa_kp = dsa_engine.generate_keypair(server_did)
    server_classical_priv = ed25519.Ed25519PrivateKey.generate()
    server_classical_pub = server_classical_priv.public_key().public_bytes_raw()

    client_dsa_kp = dsa_engine.generate_keypair(client_did)
    client_classical_priv = ed25519.Ed25519PrivateKey.generate()
    client_classical_pub = client_classical_priv.public_key().public_bytes_raw()

    initiator = HandshakeInitiator(client_did=client_did, security_level=SecurityLevel.HYBRID)
    responder = HandshakeResponder(
        server_did=server_did,
        server_dsa_kp=server_dsa_kp,
        server_classical_dsa_priv=server_classical_priv,
    )

    # Handshake
    hello = initiator.create_client_hello()
    server_hello, _ = responder.process_client_hello(hello, selected_level=SecurityLevel.HYBRID)

    conf, client_session, client_ratchet = initiator.process_server_hello(
        server_hello,
        server_dsa_kp.public_key_bytes(),
        server_classical_dsa_pk_bytes=server_classical_pub,
        client_dsa_kp=client_dsa_kp,
        client_classical_dsa_priv=client_classical_priv,
    )

    server_session, server_ratchet = responder.complete_handshake(
        conf,
        client_dsa_kp.public_key_bytes(),
        client_classical_dsa_pk_bytes=client_classical_pub,
    )

    assert client_session.shared_master_secret_hex == server_session.shared_master_secret_hex
    assert client_session.state.value == "established"


def _established_pair():
    dsa_engine = MLDSAEngine(SecurityLevel.LEVEL_3)
    server_dsa_kp = dsa_engine.generate_keypair("did:pqc:server")
    client_dsa_kp = dsa_engine.generate_keypair("did:pqc:client")

    initiator = HandshakeInitiator("did:pqc:client", security_level=SecurityLevel.LEVEL_3)
    responder = HandshakeResponder("did:pqc:server", server_dsa_kp)

    hello = initiator.create_client_hello()
    server_hello, _ = responder.process_client_hello(hello, selected_level=SecurityLevel.LEVEL_3)
    conf, client_session, client_ratchet = initiator.process_server_hello(
        server_hello, server_dsa_kp.public_key_bytes(), client_dsa_kp=client_dsa_kp
    )
    server_session, server_ratchet = responder.complete_handshake(conf, client_dsa_kp.public_key_bytes())
    return client_dsa_kp, client_session, client_ratchet, server_session, server_ratchet


def test_forged_packet_does_not_block_genuine_packet():
    _, client_session, client_ratchet, server_session, server_ratchet = _established_pair()
    packet = WireTransportEngine.wrap_packet(client_session, client_ratchet, b"genuine")

    forged = packet.model_copy(update={"tag_hex": "00" * 16})
    with pytest.raises(ValueError, match="AEAD authentication decryption failed"):
        WireTransportEngine.unwrap_packet(server_session, server_ratchet, forged)

    assert WireTransportEngine.unwrap_packet(server_session, server_ratchet, packet) == b"genuine"
    with pytest.raises(ValueError, match="Replay attack detected"):
        WireTransportEngine.unwrap_packet(server_session, server_ratchet, packet)


def test_forged_far_future_sequence_does_not_expire_window():
    _, client_session, client_ratchet, server_session, server_ratchet = _established_pair()
    packet = WireTransportEngine.wrap_packet(client_session, client_ratchet, b"genuine")

    forged_header = packet.header.model_copy(update={"sequence_number": 2**62})
    forged = packet.model_copy(update={"header": forged_header})
    with pytest.raises(ValueError):
        WireTransportEngine.unwrap_packet(server_session, server_ratchet, forged)

    assert WireTransportEngine.unwrap_packet(server_session, server_ratchet, packet) == b"genuine"


def test_reordered_packets_decrypt():
    _, client_session, client_ratchet, server_session, server_ratchet = _established_pair()
    first = WireTransportEngine.wrap_packet(client_session, client_ratchet, b"first")
    second = WireTransportEngine.wrap_packet(client_session, client_ratchet, b"second")

    assert WireTransportEngine.unwrap_packet(server_session, server_ratchet, second) == b"second"
    assert WireTransportEngine.unwrap_packet(server_session, server_ratchet, first) == b"first"


def _pending_handshake():
    dsa_engine = MLDSAEngine(SecurityLevel.LEVEL_3)
    server_dsa_kp = dsa_engine.generate_keypair("did:pqc:server")
    client_dsa_kp = dsa_engine.generate_keypair("did:pqc:client")
    initiator = HandshakeInitiator("did:pqc:client", security_level=SecurityLevel.LEVEL_3)
    responder = HandshakeResponder("did:pqc:server", server_dsa_kp)
    hello = initiator.create_client_hello()
    server_hello, _ = responder.process_client_hello(hello, selected_level=SecurityLevel.LEVEL_3)
    conf, _, _ = initiator.process_server_hello(
        server_hello, server_dsa_kp.public_key_bytes(), client_dsa_kp=client_dsa_kp
    )
    return responder, conf, client_dsa_kp


def test_client_cannot_claim_another_did_in_confirmation():
    responder, conf, client_dsa_kp = _pending_handshake()
    spoofed_sig = conf.client_signature.model_copy(update={"signer_did": "did:pqc:admin"})
    spoofed = conf.model_copy(update={"client_signature": spoofed_sig})

    with pytest.raises(ValueError, match="Signer DID does not match"):
        responder.complete_handshake(spoofed, client_dsa_kp.public_key_bytes())


def test_server_session_peer_is_client_hello_did():
    responder, conf, client_dsa_kp = _pending_handshake()
    session, _ = responder.complete_handshake(conf, client_dsa_kp.public_key_bytes())
    assert session.peer_did == "did:pqc:client"


def test_confirmation_for_another_session_is_rejected():
    responder, conf, client_dsa_kp = _pending_handshake()
    other = conf.model_copy(update={"session_id": "00" * 16})
    with pytest.raises(ValueError, match="Session ID mismatch"):
        responder.complete_handshake(other, client_dsa_kp.public_key_bytes())


@pytest.mark.parametrize("client_level, server_level", [
    (SecurityLevel.HYBRID, SecurityLevel.LEVEL_3),
    (SecurityLevel.LEVEL_3, SecurityLevel.LEVEL_1),
])
def test_server_refuses_security_level_client_did_not_offer(client_level, server_level):
    server_dsa_kp = MLDSAEngine(server_level).generate_keypair("did:pqc:server")
    initiator = HandshakeInitiator("did:pqc:client", security_level=client_level)
    responder = HandshakeResponder("did:pqc:server", server_dsa_kp)
    hello = initiator.create_client_hello()
    with pytest.raises(ValueError, match="not offered in ClientHello"):
        responder.process_client_hello(hello, selected_level=server_level)


def test_client_refuses_server_hello_with_unoffered_security_level():
    dsa = MLDSAEngine(SecurityLevel.LEVEL_3)
    server_dsa_kp = dsa.generate_keypair("did:pqc:server")
    client_dsa_kp = dsa.generate_keypair("did:pqc:client")
    initiator = HandshakeInitiator("did:pqc:client", security_level=SecurityLevel.LEVEL_3)
    responder = HandshakeResponder("did:pqc:server", server_dsa_kp)
    hello = initiator.create_client_hello()
    server_hello, _ = responder.process_client_hello(hello, selected_level=SecurityLevel.LEVEL_3)
    downgraded = server_hello.model_copy(update={"selected_security_level": SecurityLevel.LEVEL_1})
    with pytest.raises(ValueError, match="did not offer"):
        initiator.process_server_hello(
            downgraded, server_dsa_kp.public_key_bytes(), client_dsa_kp=client_dsa_kp
        )
    assert initiator.state.value == "rejected"


def test_flags_outside_one_byte_do_not_authenticate_as_low_byte():
    _, client_session, client_ratchet, server_session, server_ratchet = _established_pair()
    packet = WireTransportEngine.wrap_packet(client_session, client_ratchet, b"genuine", flags=0x01)

    forged_header = packet.header.model_copy(update={"flags": 0x101})
    forged = packet.model_copy(update={"header": forged_header})
    with pytest.raises(ValueError):
        WireTransportEngine.unwrap_packet(server_session, server_ratchet, forged)

    assert WireTransportEngine.unwrap_packet(server_session, server_ratchet, packet) == b"genuine"


@pytest.mark.parametrize(
    "field, value",
    [("version", 256), ("flags", 0x101), ("sequence_number", 2**64), ("ratchet_epoch", 2**32)],
)
def test_packet_header_rejects_values_wider_than_their_wire_field(field, value):
    from pydantic import ValidationError

    from agent_pqc_swarm_transport.models import EncryptedWirePacket, WirePacketHeader

    fields = {
        "session_id": "00" * 16,
        "sequence_number": 0,
        "sender_did": "did:pqc:a",
        "recipient_did": "did:pqc:b",
        field: value,
    }
    with pytest.raises(ValidationError):
        WirePacketHeader(**fields)

    header_json = WirePacketHeader.model_construct(**fields).model_dump_json()
    packet_json = f'{{"header": {header_json}, "iv_hex": "", "ciphertext_hex": "", "tag_hex": ""}}'

    with pytest.raises(ValidationError):
        EncryptedWirePacket.model_validate_json(packet_json)


def test_client_without_signing_key_gets_a_clear_error():
    dsa_engine = MLDSAEngine(SecurityLevel.LEVEL_1)
    server_dsa_kp = dsa_engine.generate_keypair("did:pqc:server")

    initiator = HandshakeInitiator("did:pqc:client", security_level=SecurityLevel.LEVEL_1)
    responder = HandshakeResponder("did:pqc:server", server_dsa_kp)
    hello = initiator.create_client_hello()
    server_hello, _ = responder.process_client_hello(hello, selected_level=SecurityLevel.LEVEL_1)

    with pytest.raises(ValueError, match="client_dsa_kp"):
        initiator.process_server_hello(server_hello, server_dsa_kp.public_key_bytes())
    # Nothing was consumed, so the client can still finish with its key.
    assert initiator.state.value == "client_hello_sent"


def test_client_signing_failure_leaves_initiator_ready_for_the_same_server_hello():
    dsa_engine = MLDSAEngine(SecurityLevel.LEVEL_3)
    server_dsa_kp = dsa_engine.generate_keypair("did:pqc:server")
    client_dsa_kp = dsa_engine.generate_keypair("did:pqc:client")
    # A key of another parameter set: signing the confirmation fails late,
    # after the ServerHello signature has already been checked.
    wrong_kp = MLDSAEngine(SecurityLevel.LEVEL_1).generate_keypair("did:pqc:client")

    initiator = HandshakeInitiator("did:pqc:client", security_level=SecurityLevel.LEVEL_3)
    responder = HandshakeResponder("did:pqc:server", server_dsa_kp)
    hello = initiator.create_client_hello()
    server_hello, _ = responder.process_client_hello(hello, selected_level=SecurityLevel.LEVEL_3)

    with pytest.raises(ValueError, match="secret key length"):
        initiator.process_server_hello(server_hello, server_dsa_kp.public_key_bytes(), client_dsa_kp=wrong_kp)
    assert initiator.state.value == "client_hello_sent"
    assert len(initiator.transcript_parts) == 1
    assert initiator.shared_master_secret is None

    conf, client_session, _ = initiator.process_server_hello(
        server_hello, server_dsa_kp.public_key_bytes(), client_dsa_kp=client_dsa_kp
    )
    server_session, _ = responder.complete_handshake(conf, client_dsa_kp.public_key_bytes())
    assert server_session.shared_master_secret_hex == client_session.shared_master_secret_hex


def test_server_refuses_hybrid_client_hello_without_x25519_key():
    server_dsa_kp = MLDSAEngine(SecurityLevel.HYBRID).generate_keypair("did:pqc:server")
    initiator = HandshakeInitiator("did:pqc:client", security_level=SecurityLevel.HYBRID)
    responder = HandshakeResponder("did:pqc:server", server_dsa_kp)

    hello = initiator.create_client_hello()
    stripped = hello.model_copy(update={"client_classical_pk_hex": None})
    with pytest.raises(ValueError, match="X25519"):
        responder.process_client_hello(stripped, selected_level=SecurityLevel.HYBRID)
    assert responder.state.value == "rejected"


def test_client_refuses_hybrid_server_hello_without_x25519_key():
    import json

    from agent_pqc_swarm_transport.kem import MLKEMEngine
    from agent_pqc_swarm_transport.models import ServerHello, WireSignature
    from agent_pqc_swarm_transport.wire import _hash_transcript

    dsa = MLDSAEngine(SecurityLevel.HYBRID)
    server_dsa_kp = dsa.generate_keypair("did:pqc:server")
    client_dsa_kp = dsa.generate_keypair("did:pqc:client")
    initiator = HandshakeInitiator("did:pqc:client", security_level=SecurityLevel.HYBRID)
    hello = initiator.create_client_hello()

    # A server that signs a hybrid ServerHello carrying only the ML-KEM part.
    ct, _ = MLKEMEngine(SecurityLevel.HYBRID).encapsulate(bytes.fromhex(hello.client_kem_pk_hex))
    draft = ServerHello(
        session_id=hello.session_id,
        server_did="did:pqc:server",
        server_nonce_hex="00" * 32,
        selected_security_level=SecurityLevel.HYBRID,
        server_kem_ciphertext=ct,
        server_classical_pk_hex=None,
        server_signature=WireSignature(algorithm="ML-DSA-65", pqc_signature_hex="", signer_did="did:pqc:server"),
    )
    unsigned = json.dumps(draft.model_dump(exclude={"server_signature", "timestamp"}), sort_keys=True)
    transcript_hash = _hash_transcript(initiator.transcript_parts + [unsigned.encode("utf-8")])
    sig = dsa.sign(transcript_hash, server_dsa_kp.private_key_bytes(), "did:pqc:server")
    server_hello = draft.model_copy(update={"server_signature": sig})

    with pytest.raises(ValueError, match="X25519"):
        initiator.process_server_hello(
            server_hello, server_dsa_kp.public_key_bytes(), client_dsa_kp=client_dsa_kp
        )
    assert initiator.state.value == "rejected"


def test_handshake_parties_refuse_a_second_hello():
    server_dsa_kp = MLDSAEngine(SecurityLevel.LEVEL_1).generate_keypair("did:pqc:server")
    initiator = HandshakeInitiator("did:pqc:client", security_level=SecurityLevel.LEVEL_1)
    responder = HandshakeResponder("did:pqc:server", server_dsa_kp)

    hello = initiator.create_client_hello()
    with pytest.raises(ValueError, match="Invalid state"):
        initiator.create_client_hello()

    responder.process_client_hello(hello, selected_level=SecurityLevel.LEVEL_1)
    other = HandshakeInitiator("did:pqc:other", security_level=SecurityLevel.LEVEL_1)
    with pytest.raises(ValueError, match="Invalid state"):
        responder.process_client_hello(other.create_client_hello(), selected_level=SecurityLevel.LEVEL_1)
    # The handshake already in progress is untouched.
    assert responder.client_did == "did:pqc:client"
    assert len(responder.transcript_parts) == 2


def test_signed_packet_roundtrip_and_stripped_signature_is_rejected():
    client_dsa_kp, client_session, client_ratchet, server_session, server_ratchet = _established_pair()
    peer_pk = client_dsa_kp.public_key_bytes()

    signed = WireTransportEngine.wrap_packet(client_session, client_ratchet, b"one", signing_kp=client_dsa_kp)
    assert signed.signature is not None
    assert WireTransportEngine.unwrap_packet(
        server_session, server_ratchet, signed, peer_dsa_pk_bytes=peer_pk
    ) == b"one"

    # A receiver that asks for signatures must not accept the same packet
    # with its signature removed.
    second = WireTransportEngine.wrap_packet(client_session, client_ratchet, b"two", signing_kp=client_dsa_kp)
    stripped = second.model_copy(update={"signature": None})
    with pytest.raises(ValueError, match="signature"):
        WireTransportEngine.unwrap_packet(server_session, server_ratchet, stripped, peer_dsa_pk_bytes=peer_pk)
    assert WireTransportEngine.unwrap_packet(
        server_session, server_ratchet, second, peer_dsa_pk_bytes=peer_pk
    ) == b"two"


@pytest.mark.parametrize("field", ["session_id", "sender_did", "recipient_did"])
def test_packet_header_rejects_strings_longer_than_their_length_prefix(field):
    from pydantic import ValidationError

    from agent_pqc_swarm_transport.models import WirePacketHeader

    fields = {
        "session_id": "00" * 16,
        "sequence_number": 0,
        "sender_did": "did:pqc:a",
        "recipient_did": "did:pqc:b",
    }
    # 21846 three byte characters is 65538 bytes: within 65535 characters but
    # over the 2 byte length prefix.
    fields[field] = "\u20ac" * 21846
    with pytest.raises(ValidationError):
        WirePacketHeader(**fields)

    # A header that skipped validation must still not be encoded.
    with pytest.raises(ValueError, match=field):
        WirePacketHeader.model_construct(**fields).to_associated_data()

    # The largest value that fits still encodes.
    fields[field] = "a" * 0xFFFF
    ad = WirePacketHeader(**fields).to_associated_data()
    assert ("a" * 0xFFFF).encode("utf-8") in ad


def test_wrap_packet_with_oversized_did_raises_value_error():
    _, client_session, client_ratchet, _, _ = _established_pair()
    client_session.local_did = "did:pqc:" + "x" * 0x10000
    with pytest.raises(ValueError):
        WireTransportEngine.wrap_packet(client_session, client_ratchet, b"payload")


def test_malformed_client_hello_leaves_responder_ready_for_the_real_one():
    dsa_engine = MLDSAEngine(SecurityLevel.LEVEL_1)
    server_dsa_kp = dsa_engine.generate_keypair("did:pqc:server")
    client_dsa_kp = dsa_engine.generate_keypair("did:pqc:client")
    responder = HandshakeResponder("did:pqc:server", server_dsa_kp)

    stray = HandshakeInitiator("did:pqc:client", security_level=SecurityLevel.LEVEL_1).create_client_hello()
    malformed = stray.model_copy(update={"client_kem_pk_hex": "00"})
    with pytest.raises(ValueError, match="public key length"):
        responder.process_client_hello(malformed, selected_level=SecurityLevel.LEVEL_1)
    assert responder.state.value == "idle"
    assert responder.transcript_parts == []

    initiator = HandshakeInitiator("did:pqc:client", security_level=SecurityLevel.LEVEL_1)
    hello = initiator.create_client_hello()
    server_hello, _ = responder.process_client_hello(hello, selected_level=SecurityLevel.LEVEL_1)
    conf, client_session, _ = initiator.process_server_hello(
        server_hello, server_dsa_kp.public_key_bytes(), client_dsa_kp=client_dsa_kp
    )
    server_session, _ = responder.complete_handshake(conf, client_dsa_kp.public_key_bytes())
    assert server_session.session_id == hello.session_id
    assert server_session.shared_master_secret_hex == client_session.shared_master_secret_hex


@pytest.mark.parametrize("failure", ["oversized_did", "flags", "signing_key"])
def test_failed_wrap_packet_does_not_use_up_a_sequence_number(failure):
    client_dsa_kp, client_session, client_ratchet, server_session, server_ratchet = _established_pair()
    kwargs = {}
    if failure == "oversized_did":
        good_did = client_session.local_did
        client_session.local_did = "did:pqc:" + "x" * 0x10000
    elif failure == "flags":
        kwargs["flags"] = 0x100
    else:
        kwargs["signing_kp"] = client_dsa_kp.model_copy(update={"private_key_hex": "00" * 16})

    with pytest.raises(ValueError):
        WireTransportEngine.wrap_packet(client_session, client_ratchet, b"lost", **kwargs)
    if failure == "oversized_did":
        client_session.local_did = good_did

    assert client_ratchet.send_seq == 0
    assert client_session.send_sequence == 0
    assert client_session.packets_sent == 0
    packet = WireTransportEngine.wrap_packet(client_session, client_ratchet, b"first")
    assert packet.header.sequence_number == 0
    assert WireTransportEngine.unwrap_packet(server_session, server_ratchet, packet) == b"first"
    assert server_ratchet.skipped_recv_keys == {}
