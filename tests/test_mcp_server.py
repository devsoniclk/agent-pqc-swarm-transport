"""
Tests for FastMCP JSON-RPC Server tools.
"""

import json
import pytest
from agent_pqc_swarm_transport.mcp_server import FastMCPServer


def test_mcp_generate_keypair_and_encapsulate():
    server = FastMCPServer()

    # 1. Generate KEM keypair
    kp_res = server.dispatch("pqc_generate_keypair", {
        "key_type": "kem",
        "security_level": "level_3",
    })
    assert "public_key_hex" in kp_res
    pk_hex = kp_res["public_key_hex"]
    sk_hex = kp_res["private_key_hex"]

    # 2. Encapsulate
    encap_res = server.dispatch("pqc_encapsulate", {
        "peer_kem_pk_hex": pk_hex,
        "security_level": "level_3",
    })
    assert "shared_secret_hex" in encap_res
    ct_hex = encap_res["ciphertext"]["ciphertext_hex"]
    shared_sender = encap_res["shared_secret_hex"]

    # 3. Decapsulate
    decap_res = server.dispatch("pqc_decapsulate", {
        "ciphertext_hex": ct_hex,
        "secret_key_hex": sk_hex,
        "security_level": "level_3",
    })
    assert decap_res["shared_secret_hex"] == shared_sender


def test_mcp_sign_and_verify_wire():
    server = FastMCPServer()

    # 1. Generate DSA keypair
    dsa_res = server.dispatch("pqc_generate_keypair", {
        "key_type": "dsa",
        "security_level": "level_3",
        "signer_did": "did:pqc:agent-mcp-test",
    })
    pk_hex = dsa_res["public_key_hex"]
    sk_hex = dsa_res["private_key_hex"]
    did = dsa_res["signer_did"]

    # 2. Sign
    msg = "MCP_INTEGRATION_TEST_PAYLOAD"
    sig_res = server.dispatch("pqc_sign_wire", {
        "message_utf8": msg,
        "secret_key_hex": sk_hex,
        "signer_did": did,
        "security_level": "level_3",
    })
    assert "pqc_signature_hex" in sig_res

    # 3. Verify
    ver_res = server.dispatch("pqc_verify_wire", {
        "message_utf8": msg,
        "signature_json": json.dumps(sig_res),
        "public_key_hex": pk_hex,
        "security_level": "level_3",
    })
    assert ver_res["valid"] is True


def test_mcp_wrap_and_unwrap_packet():
    server = FastMCPServer()
    shared_sec = "a1" * 32

    # Wrap
    wrap_res = server.dispatch("pqc_wrap_packet", {
        "session_id": "test-session-123",
        "sender_did": "did:pqc:client",
        "recipient_did": "did:pqc:server",
        "shared_secret_hex": shared_sec,
        "payload_utf8": "MCP_PACKET_CONTENT_OK",
    })
    assert "ciphertext_hex" in wrap_res

    # Unwrap
    unwrap_res = server.dispatch("pqc_unwrap_packet", {
        "packet_json": json.dumps(wrap_res),
        "shared_secret_hex": shared_sec,
    })
    assert unwrap_res["payload_utf8"] == "MCP_PACKET_CONTENT_OK"


def test_mcp_stdio_jsonrpc_pipeline(monkeypatch):
    import io
    server = FastMCPServer()

    req_list = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}) + "\n"
    req_call = json.dumps({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "pqc_generate_keypair",
            "arguments": {"key_type": "kem", "security_level": "level_3"}
        }
    }) + "\n"
    req_err = json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/nonexistent"}) + "\n"

    input_stream = io.StringIO(req_list + req_call + req_err)
    output_stream = io.StringIO()

    monkeypatch.setattr("sys.stdin", input_stream)
    monkeypatch.setattr("sys.stdout", output_stream)

    server.run_stdio()

    output_lines = [json.loads(line) for line in output_stream.getvalue().strip().split("\n") if line.strip()]
    assert len(output_lines) == 3
    assert output_lines[0]["id"] == 1
    assert "tools" in output_lines[0]["result"]
    assert output_lines[1]["id"] == 2
    assert "public_key_hex" in json.loads(output_lines[1]["result"]["content"][0]["text"])
    assert "error" in output_lines[2]
