#!/usr/bin/env python3
"""
Example: End-to-end PQC Wire Handshake and Ratcheted Communication.
"""

from agent_pqc_swarm_transport.models import SecurityLevel
from agent_pqc_swarm_transport.dsa import MLDSAEngine
from agent_pqc_swarm_transport.wire import (
    HandshakeInitiator,
    HandshakeResponder,
    WireTransportEngine,
)


def main():
    print("=== Post-Quantum Swarm Wire Handshake Demo ===")
    sec_level = SecurityLevel.HYBRID
    client_did = "did:pqc:agent-client-node-1"
    server_did = "did:pqc:agent-server-node-1"

    # Setup server identity keys
    dsa_engine = MLDSAEngine(SecurityLevel.LEVEL_3)
    server_dsa_kp = dsa_engine.generate_keypair(server_did)
    client_dsa_kp = dsa_engine.generate_keypair(client_did)

    # 1. Initiator creates ClientHello
    initiator = HandshakeInitiator(client_did, security_level=sec_level)
    responder = HandshakeResponder(server_did, server_dsa_kp)

    hello = initiator.create_client_hello()
    print(f"1. ClientHello sent (Session {hello.session_id})")

    # 2. Responder processes ClientHello
    server_hello, _ = responder.process_client_hello(hello, selected_level=sec_level)
    print(f"2. ServerHello received (Level {server_hello.selected_security_level})")

    # 3. Initiator verifies ServerHello and generates confirmation
    confirmation, client_session, client_ratchet = initiator.process_server_hello(
        server_hello=server_hello,
        server_dsa_pk_bytes=server_dsa_kp.public_key_bytes(),
        client_dsa_kp=client_dsa_kp,
    )
    print("3. Client verified server attestation and decapsulated shared secret.")

    # 4. Responder confirms mutual attestation
    server_session, server_ratchet = responder.complete_handshake(
        confirmation=confirmation,
        client_dsa_pk_bytes=client_dsa_kp.public_key_bytes(),
    )
    print("4. Mutual Handshake ESTABLISHED successfully!")
    assert client_session.shared_master_secret_hex == server_session.shared_master_secret_hex

    # 5. Send ratcheted wire message
    msg = b"SWARM_TELEMETRY: Epoch 1, Healthy node consensus quorum confirmed."
    packet = WireTransportEngine.wrap_packet(client_session, client_ratchet, msg)
    print(f"5. Client encrypted message (Seq={packet.header.sequence_number}, Len={len(packet.ciphertext_bytes())}B)")

    recovered = WireTransportEngine.unwrap_packet(server_session, server_ratchet, packet)
    print(f"6. Server decrypted payload: {recovered.decode('utf-8')}")
    assert recovered == msg
    print("=== Demo Complete: 100% Verified ===")


if __name__ == "__main__":
    main()
