# agent-pqc-swarm-transport

[![CI](https://github.com/devsoniclk/agent-pqc-swarm-transport/actions/workflows/ci.yml/badge.svg)](https://github.com/devsoniclk/agent-pqc-swarm-transport/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)
[![Python: >=3.9](https://img.shields.io/badge/Python-3.9%2B-brightgreen.svg)](https://www.python.org/)
[![NIST FIPS 203 & 204 Compliant](https://img.shields.io/badge/NIST-FIPS%20203%20%2F%20204-purple.svg)](https://csrc.nist.gov/publications/detail/fips/203/final)

> **Post-Quantum Cryptographic Transport & Wire Attestation Protocol for Autonomous Multi-Agent Swarms.**

`agent-pqc-swarm-transport` provides mathematically rigorous, production-grade quantum-resistant transport, mutual wire attestation, and ephemeral session ratcheting for autonomous AI agent networks. It safeguards agent-to-agent communication against future quantum adversaries mounting **"Harvest-Now, Decrypt-Later" (HNDL)** attacks.

---

## Key Features

- **NIST FIPS 203 ML-KEM (Module-Lattice KEM)**:
  - Exact implementation of ML-KEM-512, ML-KEM-768, and ML-KEM-1024 parameter sets ($q = 3329, n = 256, k \in \{2, 3, 4\}$).
  - Fast vectorized Number Theoretic Transform (NTT) forward and inverse in polynomial quotient ring $R_q = \mathbb{Z}_q[X]/(X^{256} + 1)$.
  - Centered Binomial Distribution ($\beta_\eta$) PRF sampling and $d$-bit coefficient compression.
  - Fujisaki-Okamoto (FO) transform ensuring IND-CCA2 security with constant-time implicit rejection.
- **NIST FIPS 204 ML-DSA (Module-Lattice DSA)**:
  - Exact implementation of ML-DSA-44, ML-DSA-65, and ML-DSA-87 parameter sets ($q = 8380417, n = 256$).
  - Fiat-Shamir with Aborts rejection sampling protecting against side-channel signature leakage.
  - High/Low-bit rounding decomposition and deterministic Hint bit generation.
- **Hybrid PQC-Classical Cryptographic Combiners**:
  - Dual KEM combiner: $\text{ML-KEM-768} + \text{X25519}$ with HKDF-SHA256 key mixing ($K = \operatorname{HKDF}(K_{\text{ML-KEM}} \parallel K_{\text{X25519}})$).
  - Dual DSA combiner: $\text{ML-DSA-65} + \text{Ed25519}$ dual wire signatures.
  - Unconditional security: communication remains unbreakable as long as *either* post-quantum lattice assumptions or classical curve assumptions hold.
- **Mutual Wire Attestation Handshake Protocol**:
  - Ephemeral 3-way handshake (`ClientHello` $\rightarrow$ `ServerHello` $\rightarrow$ `HandshakeConfirmation`).
  - Strict binding of W3C DIDs (`did:pqc:...`) and session transcripts to key confirmation MACs.
- **Ephemeral Session Ratcheting & Anti-Replay**:
  - Forward Secrecy (FS) via symmetric HKDF message chain ratcheting.
  - Post-Compromise Security (PCS) via dynamic PQC KEM root key advancement.
  - 64-bit sliding window anti-replay bitmask defending against replay and packet reordering.
- **FastMCP Stdio Server & Rich CLI**:
  - Native JSON-RPC 2.0 stdio server offering 8 standard tools for AI agent tool execution.
  - Rich Click CLI (`agent-pqc`) with `keygen`, `handshake`, `wrap`, `unwrap`, `sign`, `verify`, and `benchmark`.

---

## Architectural Workflow

```mermaid
sequenceDiagram
    autonumber
    participant Client as Client Agent (did:pqc:client)
    participant Server as Server Agent (did:pqc:server)

    Note over Client,Server: Phase 1: Mutual Wire Attestation Handshake
    Client->>Server: ClientHello (Session ID, Ephemeral ML-KEM PK, X25519 PK, Nonce)
    Note over Server: Encapsulate ML-KEM Secret & X25519 Secret<br/>Sign Handshake Transcript with ML-DSA
    Server->>Client: ServerHello (ML-KEM Ciphertext, X25519 PK, ML-DSA Signature)
    Note over Client: Verify Server ML-DSA Signature<br/>Decapsulate Secrets & Derive Master Key<br/>Compute Transcript MAC
    Client->>Server: HandshakeConfirmation (Transcript MAC, Client ML-DSA Signature)
    Note over Server: Verify Client Signature & Transcript MAC<br/>Handshake ESTABLISHED

    Note over Client,Server: Phase 2: Ratcheted AEAD Communication
    Client->>Server: EncryptedWirePacket (Seq 0, Epoch 0, AES-256-GCM + AD Header)
    Note over Server: Check 64-bit Anti-Replay Window<br/>Derive Message Key via Ratchet<br/>Decrypt & Authenticate Payload
    Server-->>Client: EncryptedWirePacket (Seq 0, Epoch 0, AES-256-GCM + AD Header)
```

---

## Mathematical Specification

### 1. Polynomial Ring Arithmetic
All lattice operations evaluate in the quotient ring:
$$R_q = \mathbb{Z}_q[X]/(X^n + 1)$$
where $n = 256$ and:
- **ML-KEM**: $q = 3329$ with root of unity $\zeta = 17$ ($17^{256} \equiv -1 \pmod{3329}$).
- **ML-DSA**: $q = 8380417$ with root of unity $\zeta = 1753$.

### 2. Number Theoretic Transform (NTT)
Polynomial multiplication is computed in $O(n \log n)$ time:
$$\operatorname{NTT}(\mathbf{a})_i = \sum_{j=0}^{n-1} a_j \zeta^{(2 \operatorname{bitrev}(i) + 1) j} \pmod q$$
$$\operatorname{INTT}(\hat{\mathbf{a}})_j = n^{-1} \sum_{i=0}^{n-1} \hat{a}_i \zeta^{-(2 \operatorname{bitrev}(i) + 1) j} \pmod q$$

### 3. Symmetric Wire AEAD Encryption
Every packet is authenticated with Associated Data (AD) canonical header binding:
$$\text{AD} = \text{version} \parallel \text{flags} \parallel \text{seq} \parallel \text{epoch} \parallel \text{session\_id} \parallel \text{sender\_did} \parallel \text{recipient\_did}$$
$$(\mathbf{C}, \mathbf{T}) = \operatorname{AES-256-GCM-Encrypt}(K_{\text{msg}}, \text{IV}_{96}, \text{Payload}, \text{AD})$$

---

## Installation

```bash
# Clone repository
git clone https://github.com/devsoniclk/agent-pqc-swarm-transport.git
cd agent-pqc-swarm-transport

# Install with development dependencies using uv
uv venv
source .venv/bin/activate
uv pip install -e ".[dev]"
```

---

## Quickstart

### 1. Generate PQC Keypairs
```bash
# Generate ML-KEM-768 Keypair
agent-pqc keygen --type kem --level level_3

# Generate ML-DSA-65 Keypair
agent-pqc keygen --type dsa --level level_3 --did did:pqc:agent-alpha
```

### 2. Simulate Mutual Handshake
```bash
agent-pqc handshake --level level_3
```

### 3. Run End-to-End Ratchet Demo
```bash
agent-pqc demo
```

### 4. Run Benchmarks
```bash
agent-pqc benchmark --iterations 10
```

---

## Python API Usage

```python
from agent_pqc_swarm_transport.models import SecurityLevel
from agent_pqc_swarm_transport.dsa import MLDSAEngine
from agent_pqc_swarm_transport.wire import HandshakeInitiator, HandshakeResponder, WireTransportEngine

# Setup identities
client_did = "did:pqc:agent-client-01"
server_did = "did:pqc:agent-server-01"
dsa = MLDSAEngine(SecurityLevel.LEVEL_3)
server_dsa_kp = dsa.generate_keypair(server_did)
client_dsa_kp = dsa.generate_keypair(client_did)

# Handshake
initiator = HandshakeInitiator(client_did, security_level=SecurityLevel.HYBRID)
responder = HandshakeResponder(server_did, server_dsa_kp)

hello = initiator.create_client_hello()
server_hello, _ = responder.process_client_hello(hello, selected_level=SecurityLevel.HYBRID)

conf, client_session, client_ratchet = initiator.process_server_hello(
    server_hello, server_dsa_kp.public_key_bytes(), client_dsa_kp=client_dsa_kp
)
server_session, server_ratchet = responder.complete_handshake(
    conf, client_dsa_kp.public_key_bytes()
)

# Encrypted ratcheted communication
msg = b"Confidential Swarm Telemetry Payload"
packet = WireTransportEngine.wrap_packet(client_session, client_ratchet, msg)
decrypted = WireTransportEngine.unwrap_packet(server_session, server_ratchet, packet)
assert decrypted == msg
print("Message securely transmitted under Post-Quantum Cryptography!")
```

---

## Model Context Protocol (MCP) Tools

`agent-pqc-swarm-transport` provides a native JSON-RPC 2.0 stdio MCP server exposing 8 tools:

| Tool | Purpose |
| :--- | :--- |
| `pqc_generate_keypair` | Generates ML-KEM or ML-DSA post-quantum keypairs |
| `pqc_encapsulate` | Encapsulates quantum-resistant shared secret against peer ML-KEM public key |
| `pqc_decapsulate` | Decapsulates shared secret using private key with implicit rejection |
| `pqc_sign_wire` | Generates FIPS 204 ML-DSA digital signature over payload |
| `pqc_verify_wire` | Cryptographically verifies ML-DSA digital signature |
| `pqc_wrap_packet` | Authenticates and encrypts wire packet with AEAD and ratcheted sequence |
| `pqc_unwrap_packet` | Decrypts wire packet and validates 64-bit anti-replay window |
| `pqc_issue_capability_token` | Issues cryptographically signed capability delegation token |

Run the MCP server:
```bash
agent-pqc mcp
```

---

## Testing & Quality Assurance

```bash
uv run pytest --cov=agent_pqc_swarm_transport --cov-report=term-missing tests/
```

- **Coverage Goal**: $\ge 90\%$ test coverage across all modules.
- **Pass Rate**: 100% automated test passing required before release.

---

## License

MIT License. Designed and engineered by Lakshitha Dananjaya (`devsoniclk`).
