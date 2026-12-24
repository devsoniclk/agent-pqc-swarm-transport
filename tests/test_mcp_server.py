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


def _run_stdio(monkeypatch, requests):
    import io
    server = FastMCPServer()
    lines = "".join(json.dumps(r) + "\n" for r in requests)
    output_stream = io.StringIO()
    monkeypatch.setattr("sys.stdin", io.StringIO(lines))
    monkeypatch.setattr("sys.stdout", output_stream)
    server.run_stdio()
    return [json.loads(line) for line in output_stream.getvalue().splitlines() if line.strip()]


def test_mcp_stdio_answers_initialize_and_skips_notifications(monkeypatch):
    out = _run_stdio(monkeypatch, [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "test-client", "version": "1.0"},
        }},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "ping"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
    ])
    assert [msg["id"] for msg in out] == [1, 2, 3]
    init = out[0]["result"]
    assert init["protocolVersion"] == "2024-11-05"
    assert "tools" in init["capabilities"]
    assert init["serverInfo"]["name"] == "agent-pqc-swarm-transport"
    assert out[1]["result"] == {}
    assert len(out[2]["result"]["tools"]) == 8


def test_mcp_stdio_tool_error_keeps_request_id(monkeypatch):
    out = _run_stdio(monkeypatch, [
        {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {
            "name": "pqc_encapsulate",
            "arguments": {"peer_kem_pk_hex": "not-hex"},
        }},
        {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {
            "name": "pqc_no_such_tool",
            "arguments": {},
        }},
    ])
    assert [msg["id"] for msg in out] == [7, 8]
    assert all("error" in msg for msg in out)


@pytest.mark.parametrize("level", ["level_1", "level_3", "level_5"])
def test_mcp_capability_token_uses_issuer_security_level(level):
    from agent_pqc_swarm_transport.identity import PQCIdentityEngine
    from agent_pqc_swarm_transport.models import PQCCapabilityToken

    server = FastMCPServer()
    kp = server.dispatch("pqc_generate_keypair", {
        "key_type": "dsa",
        "security_level": level,
        "signer_did": "did:pqc:issuer",
    })
    token_res = server.dispatch("pqc_issue_capability_token", {
        "issuer_sk_hex": kp["private_key_hex"],
        "issuer_did": kp["signer_did"],
        "subject_did": "did:pqc:worker",
        "capabilities_csv": "read,write",
        "security_level": level,
    })
    token = PQCCapabilityToken(**token_res)
    assert token.signature.algorithm == kp["algorithm"]
    assert PQCIdentityEngine.verify_capability_token(
        token, bytes.fromhex(kp["public_key_hex"]), required_capability="write"
    )


def test_mcp_stdio_uses_standard_codes_for_malformed_input(monkeypatch):
    import io
    lines = "\n".join([
        "{not json",
        "[1, 2]",
        json.dumps({"jsonrpc": "2.0", "id": 4}),
        json.dumps({"jsonrpc": "2.0", "id": 5, "method": "ping"}),
    ]) + "\n"
    output_stream = io.StringIO()
    monkeypatch.setattr("sys.stdin", io.StringIO(lines))
    monkeypatch.setattr("sys.stdout", output_stream)
    FastMCPServer().run_stdio()
    out = [json.loads(line) for line in output_stream.getvalue().splitlines() if line.strip()]

    assert [msg.get("id") for msg in out] == [None, None, 4, 5]
    assert out[0]["error"]["code"] == -32700  # Parse error
    assert out[1]["error"]["code"] == -32600  # Invalid Request
    assert out[2]["error"]["code"] == -32600  # Invalid Request: no method
    assert out[3]["result"] == {}


@pytest.mark.parametrize("key_type", ["KEM", "kyber", "", None])
def test_mcp_generate_keypair_rejects_unknown_key_type(key_type):
    server = FastMCPServer()
    with pytest.raises(ValueError, match="key_type"):
        server.dispatch("pqc_generate_keypair", {"key_type": key_type, "security_level": "level_1"})


def test_mcp_stdio_rejects_unroutable_tool_calls_as_invalid_params(monkeypatch):
    out = _run_stdio(monkeypatch, [
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "pqc_no_such_tool", "arguments": {}}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": None},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call"},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"arguments": {}}},
        {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "pqc_generate_keypair", "arguments": None}},
        {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "pqc_generate_keypair", "arguments": [1]}},
        {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "pqc_encapsulate", "arguments": {}}},
        {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": ["pqc_encapsulate"]}},
        {"jsonrpc": "2.0", "id": 9, "method": "initialize", "params": ["2024-11-05"]},
    ])
    assert [msg["id"] for msg in out] == [1, 2, 3, 4, 5, 6, 7, 8, 9]
    for msg in out:
        assert msg["error"]["code"] == -32602
        assert "NoneType" not in msg["error"]["message"]
    assert "pqc_no_such_tool" in out[0]["error"]["message"]
    assert "peer_kem_pk_hex" in out[6]["error"]["message"]


def test_mcp_stdio_keeps_server_error_code_for_failing_tools(monkeypatch):
    out = _run_stdio(monkeypatch, [
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "name": "pqc_encapsulate", "arguments": {"peer_kem_pk_hex": "00" * 4},
        }},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "pqc_generate_keypair"}},
    ])
    assert out[0]["error"]["code"] == -32000
    assert "result" in out[1]
