"""
FastMCP JSON-RPC 2.0 Stdio Server exposing Post-Quantum Cryptographic Transport tools.
"""

from __future__ import annotations

import json
import sys
from typing import Dict, Any, Optional

from agent_pqc_swarm_transport.models import (
    SecurityLevel,
    WireSignature,
    EncryptedWirePacket,
    PQCCapabilityToken,
)
from agent_pqc_swarm_transport.kem import MLKEMEngine
from agent_pqc_swarm_transport.dsa import DSA_PARAMS_MAP, MLDSAEngine
from agent_pqc_swarm_transport.wire import WireTransportEngine, TransportSession, HandshakeState
from agent_pqc_swarm_transport.ratchet import PQCRatchetSession
from agent_pqc_swarm_transport.identity import PQCIdentityEngine
from agent_pqc_swarm_transport import __version__

#: MCP protocol revision this server speaks when the client does not name one.
MCP_PROTOCOL_VERSION = "2024-11-05"

TOOLS_REGISTRY: Dict[str, Dict[str, Any]] = {
    "pqc_generate_keypair": {
        "description": "Generate NIST FIPS 203 ML-KEM or FIPS 204 ML-DSA post-quantum keypair.",
        "parameters": {
            "type": "object",
            "properties": {
                "key_type": {"type": "string", "enum": ["kem", "dsa"], "default": "kem"},
                "security_level": {"type": "string", "enum": ["level_1", "level_3", "level_5"], "default": "level_3"},
                "signer_did": {"type": "string", "description": "DID identifier for DSA keys"},
            },
        },
    },
    "pqc_encapsulate": {
        "description": "Encapsulate quantum-resistant shared secret against peer ML-KEM public key.",
        "parameters": {
            "type": "object",
            "properties": {
                "peer_kem_pk_hex": {"type": "string"},
                "security_level": {"type": "string", "default": "level_3"},
            },
            "required": ["peer_kem_pk_hex"],
        },
    },
    "pqc_decapsulate": {
        "description": "Decapsulate shared secret from ML-KEM ciphertext using private key.",
        "parameters": {
            "type": "object",
            "properties": {
                "ciphertext_hex": {"type": "string"},
                "secret_key_hex": {"type": "string"},
                "security_level": {"type": "string", "default": "level_3"},
            },
            "required": ["ciphertext_hex", "secret_key_hex"],
        },
    },
    "pqc_sign_wire": {
        "description": "Generate NIST FIPS 204 ML-DSA post-quantum digital signature over message payload.",
        "parameters": {
            "type": "object",
            "properties": {
                "message_utf8": {"type": "string"},
                "secret_key_hex": {"type": "string"},
                "signer_did": {"type": "string"},
                "security_level": {"type": "string", "default": "level_3"},
            },
            "required": ["message_utf8", "secret_key_hex", "signer_did"],
        },
    },
    "pqc_verify_wire": {
        "description": "Verify ML-DSA digital signature against public key.",
        "parameters": {
            "type": "object",
            "properties": {
                "message_utf8": {"type": "string"},
                "signature_json": {"type": "string"},
                "public_key_hex": {"type": "string"},
                "security_level": {"type": "string", "default": "level_3"},
            },
            "required": ["message_utf8", "signature_json", "public_key_hex"],
        },
    },
    "pqc_wrap_packet": {
        "description": "Encrypt and authenticate wire packet payload using AEAD and ratchet session.",
        "parameters": {
            "type": "object",
            "properties": {
                "session_id": {"type": "string"},
                "sender_did": {"type": "string"},
                "recipient_did": {"type": "string"},
                "shared_secret_hex": {"type": "string"},
                "payload_utf8": {"type": "string"},
            },
            "required": ["session_id", "sender_did", "recipient_did", "shared_secret_hex", "payload_utf8"],
        },
    },
    "pqc_unwrap_packet": {
        "description": "Decrypt and verify wire packet with AEAD authentication and anti-replay protection.",
        "parameters": {
            "type": "object",
            "properties": {
                "packet_json": {"type": "string"},
                "shared_secret_hex": {"type": "string"},
            },
            "required": ["packet_json", "shared_secret_hex"],
        },
    },
    "pqc_issue_capability_token": {
        "description": "Issue cryptographically signed capability delegation token for swarm agent.",
        "parameters": {
            "type": "object",
            "properties": {
                "issuer_sk_hex": {"type": "string"},
                "issuer_did": {"type": "string"},
                "subject_did": {"type": "string"},
                "capabilities_csv": {"type": "string"},
                "max_spend_usd": {"type": "number", "default": 0.0},
                "validity_seconds": {"type": "number", "default": 3600.0},
                "security_level": {"type": "string", "default": "level_3"},
            },
            "required": ["issuer_sk_hex", "issuer_did", "subject_did", "capabilities_csv"],
        },
    },
}


class FastMCPServer:
    """Stdio JSON-RPC 2.0 FastMCP Server for PQC Transport."""

    def __init__(self):
        self.tools = TOOLS_REGISTRY

    def dispatch(self, tool_name: str, args: Dict[str, Any]) -> Any:
        level_str = args.get("security_level", "level_3")
        level = SecurityLevel(level_str)

        if tool_name == "pqc_generate_keypair":
            key_type = args.get("key_type", "kem")
            if key_type == "kem":
                engine = MLKEMEngine(level)
                kp = engine.generate_keypair()
                return kp.model_dump()
            elif key_type == "dsa":
                dsa_engine = MLDSAEngine(level)
                did = args.get("signer_did") or f"did:pqc:agent-{level_str}"
                dsa_kp = dsa_engine.generate_keypair(did)
                return dsa_kp.model_dump()
            # A typo must not quietly hand back a signing key for a KEM request.
            raise ValueError(f"Unknown key_type {key_type!r}, expected 'kem' or 'dsa'")

        elif tool_name == "pqc_encapsulate":
            pk_bytes = bytes.fromhex(args["peer_kem_pk_hex"])
            engine = MLKEMEngine(level)
            ct, shared_sec = engine.encapsulate(pk_bytes)
            return {
                "ciphertext": ct.model_dump(),
                "shared_secret_hex": shared_sec.hex(),
            }

        elif tool_name == "pqc_decapsulate":
            ct_bytes = bytes.fromhex(args["ciphertext_hex"])
            sk_bytes = bytes.fromhex(args["secret_key_hex"])
            engine = MLKEMEngine(level)
            shared_sec = engine.decapsulate(ct_bytes, sk_bytes)
            return {"shared_secret_hex": shared_sec.hex()}

        elif tool_name == "pqc_sign_wire":
            msg_bytes = args["message_utf8"].encode("utf-8")
            sk_bytes = bytes.fromhex(args["secret_key_hex"])
            did = args["signer_did"]
            engine = MLDSAEngine(level)
            sig = engine.sign(msg_bytes, sk_bytes, did)
            return sig.model_dump()

        elif tool_name == "pqc_verify_wire":
            msg_bytes = args["message_utf8"].encode("utf-8")
            sig_dict = json.loads(args["signature_json"])
            sig = WireSignature(**sig_dict)
            pk_bytes = bytes.fromhex(args["public_key_hex"])
            engine = MLDSAEngine(level)
            valid = engine.verify(msg_bytes, sig, pk_bytes)
            return {"valid": valid}

        elif tool_name == "pqc_wrap_packet":
            sec_bytes = bytes.fromhex(args["shared_secret_hex"])
            session = TransportSession(
                session_id=args["session_id"],
                state=HandshakeState.ESTABLISHED,
                peer_did=args["recipient_did"],
                local_did=args["sender_did"],
                security_level=level,
                shared_master_secret_hex=args["shared_secret_hex"],
                send_key_hex="",
                recv_key_hex="",
                ratchet_key_hex="",
            )
            ratchet = PQCRatchetSession(root_key=sec_bytes, is_initiator=True)
            payload = args["payload_utf8"].encode("utf-8")
            packet = WireTransportEngine.wrap_packet(session, ratchet, payload)
            return packet.model_dump()

        elif tool_name == "pqc_unwrap_packet":
            sec_bytes = bytes.fromhex(args["shared_secret_hex"])
            pkt_dict = json.loads(args["packet_json"])
            packet = EncryptedWirePacket(**pkt_dict)
            session = TransportSession(
                session_id=packet.header.session_id,
                state=HandshakeState.ESTABLISHED,
                peer_did=packet.header.sender_did,
                local_did=packet.header.recipient_did,
                security_level=level,
                shared_master_secret_hex=args["shared_secret_hex"],
                send_key_hex="",
                recv_key_hex="",
                ratchet_key_hex="",
            )
            ratchet = PQCRatchetSession(root_key=sec_bytes, is_initiator=False)
            plaintext = WireTransportEngine.unwrap_packet(session, ratchet, packet)
            return {"payload_utf8": plaintext.decode("utf-8")}

        elif tool_name == "pqc_issue_capability_token":
            caps = [c.strip() for c in args["capabilities_csv"].split(",") if c.strip()]
            from agent_pqc_swarm_transport.models import PQCDSAKeyPair
            # Sign with the parameter set of the issuer's key, not always ML-DSA-65.
            params = DSA_PARAMS_MAP[level]
            kp = PQCDSAKeyPair(
                algorithm=params.name,
                security_level=params.level,
                public_key_hex="00",
                private_key_hex=args["issuer_sk_hex"],
                signer_did=args["issuer_did"],
            )
            token = PQCIdentityEngine.issue_capability_token(
                kp,
                subject_did=args["subject_did"],
                capabilities=caps,
                max_spend_usd=args.get("max_spend_usd", 0.0),
                validity_seconds=args.get("validity_seconds", 3600.0),
            )
            return token.model_dump()

        raise ValueError(f"Unknown tool: {tool_name}")

    def run_stdio(self) -> None:
        """Run stdio JSON-RPC loop."""
        for line in sys.stdin:
            if not line.strip():
                continue
            # Errors must carry the id of the request that failed, so the
            # client can match them; it stays None only if the line did not parse.
            req_id = None
            try:
                try:
                    req = json.loads(line)
                except ValueError as e:
                    self._write_error(None, -32700, f"Parse error: {e}")
                    continue
                if not isinstance(req, dict):
                    self._write_error(None, -32600, "Invalid Request: expected a JSON object")
                    continue
                method = req.get("method")
                req_id = req.get("id")

                # JSON-RPC notifications carry no id and must not be answered,
                # e.g. the "notifications/initialized" an MCP client sends.
                if "id" not in req:
                    continue

                if not isinstance(method, str):
                    self._write_error(req_id, -32600, "Invalid Request: method must be a string")
                    continue

                if method == "initialize":
                    params = req.get("params") or {}
                    if not isinstance(params, dict):
                        self._write_error(req_id, -32602, "Invalid params: params must be an object")
                        continue
                    res = {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "protocolVersion": params.get("protocolVersion", MCP_PROTOCOL_VERSION),
                            "capabilities": {"tools": {}},
                            "serverInfo": {"name": "agent-pqc-swarm-transport", "version": __version__},
                        },
                    }
                elif method == "ping":
                    res = {"jsonrpc": "2.0", "id": req_id, "result": {}}
                elif method == "tools/list":
                    tools_list = []
                    for name, spec in self.tools.items():
                        tools_list.append({
                            "name": name,
                            "description": spec["description"],
                            "inputSchema": spec["parameters"],
                        })
                    res = {"jsonrpc": "2.0", "id": req_id, "result": {"tools": tools_list}}
                elif method == "tools/call":
                    # A request the server cannot route is the client's mistake
                    # (-32602); -32000 stays for tools that fail while running.
                    params = req.get("params")
                    if not isinstance(params, dict):
                        self._write_error(req_id, -32602, "Invalid params: params must be an object")
                        continue
                    name = params.get("name")
                    if not isinstance(name, str) or name not in self.tools:
                        self._write_error(req_id, -32602, f"Invalid params: unknown tool {name!r}")
                        continue
                    args = params.get("arguments", {})
                    if not isinstance(args, dict):
                        self._write_error(req_id, -32602, "Invalid params: arguments must be an object")
                        continue
                    missing = [k for k in self.tools[name]["parameters"].get("required", []) if k not in args]
                    if missing:
                        self._write_error(
                            req_id, -32602, f"Invalid params: {name} is missing {', '.join(missing)}"
                        )
                        continue
                    out = self.dispatch(name, args)
                    res = {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps(out)}]}}
                else:
                    res = {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": "Method not found"}}
                sys.stdout.write(json.dumps(res) + "\n")
                sys.stdout.flush()
            except Exception as e:
                self._write_error(req_id, -32000, str(e))

    @staticmethod
    def _write_error(req_id: Any, code: int, message: str) -> None:
        err_res = {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}
        sys.stdout.write(json.dumps(err_res) + "\n")
        sys.stdout.flush()


def run_mcp_server() -> None:
    server = FastMCPServer()
    server.run_stdio()


if __name__ == "__main__":
    run_mcp_server()
