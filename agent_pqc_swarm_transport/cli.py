"""
Rich Click Command-Line Interface (CLI) for agent-pqc-swarm-transport.
"""

from __future__ import annotations

import json
import time
import click
from rich.console import Console
from rich.table import Table
from rich.panel import Panel

from agent_pqc_swarm_transport.models import SecurityLevel
from agent_pqc_swarm_transport.kem import MLKEMEngine, HybridKEMEngine
from agent_pqc_swarm_transport.dsa import MLDSAEngine, HybridDSAEngine
from agent_pqc_swarm_transport.wire import (
    HandshakeInitiator,
    HandshakeResponder,
    WireTransportEngine,
)
from agent_pqc_swarm_transport.mcp_server import run_mcp_server

console = Console()


@click.group()
@click.version_option(version="0.1.0")
def main():
    """Post-Quantum Cryptographic Transport & Wire Attestation Protocol for Autonomous Multi-Agent Swarms."""
    pass


@main.command()
@click.option("--type", "key_type", type=click.Choice(["kem", "dsa"]), default="kem", help="Key type: KEM or DSA")
@click.option("--level", type=click.Choice(["level_1", "level_3", "level_5", "hybrid"]), default="level_3", help="Security level")
@click.option("--did", default="did:pqc:agent-local", help="Signer DID for DSA keypair")
def keygen(key_type: str, level: str, did: str):
    """Generate Post-Quantum KEM or DSA Keypair."""
    sec_level = SecurityLevel(level)
    console.print(f"[bold cyan]Generating PQC Keypair: {key_type.upper()} ({level})...[/bold cyan]")

    if key_type == "kem":
        if sec_level == SecurityLevel.HYBRID:
            engine = HybridKEMEngine()
            kp, _ = engine.generate_keypair()
        else:
            engine = MLKEMEngine(sec_level)
            kp = engine.generate_keypair()
        table = Table(title=f"ML-KEM Keypair ({kp.algorithm})")
        table.add_column("Field", style="bold green")
        table.add_column("Value", style="yellow")
        table.add_row("Algorithm", kp.algorithm)
        table.add_row("Security Level", kp.security_level.value)
        table.add_row("Public Key (hex prefix)", kp.public_key_hex[:64] + "...")
        table.add_row("Private Key (hex prefix)", kp.private_key_hex[:64] + "...")
        console.print(table)
    else:
        if sec_level == SecurityLevel.HYBRID:
            engine = HybridDSAEngine()
            kp, _ = engine.generate_keypair(did)
        else:
            engine = MLDSAEngine(sec_level)
            kp = engine.generate_keypair(did)
        table = Table(title=f"ML-DSA Keypair ({kp.algorithm})")
        table.add_column("Field", style="bold green")
        table.add_column("Value", style="yellow")
        table.add_row("Algorithm", kp.algorithm)
        table.add_row("Security Level", kp.security_level.value)
        table.add_row("Signer DID", kp.signer_did)
        table.add_row("Public Key (hex prefix)", kp.public_key_hex[:64] + "...")
        table.add_row("Private Key (hex prefix)", kp.private_key_hex[:64] + "...")
        console.print(table)


@main.command()
@click.option("--level", type=click.Choice(["level_1", "level_3", "level_5", "hybrid"]), default="level_3", help="Security level")
def handshake(level: str):
    """Simulate complete mutual PQC wire attestation handshake."""
    sec_level = SecurityLevel(level)
    console.print(Panel(f"[bold magenta]Simulating Mutual PQC Wire Attestation Handshake ({level})[/bold magenta]"))

    client_did = "did:pqc:agent-client-alpha"
    server_did = "did:pqc:agent-server-omega"

    # Setup server long-term signing keys
    dsa_engine = MLDSAEngine(sec_level)
    server_dsa_kp = dsa_engine.generate_keypair(server_did)
    client_dsa_kp = dsa_engine.generate_keypair(client_did)

    initiator = HandshakeInitiator(client_did=client_did, security_level=sec_level)
    responder = HandshakeResponder(server_did=server_did, server_dsa_kp=server_dsa_kp)

    t0 = time.perf_counter()
    # 1. ClientHello
    hello = initiator.create_client_hello()
    console.print(f"[green]✓ ClientHello generated:[/green] Session={hello.session_id}")

    # 2. ServerHello
    server_hello, server_secret = responder.process_client_hello(hello, selected_level=sec_level)
    console.print(f"[green]✓ ServerHello generated & signed:[/green] Level={server_hello.selected_security_level.value}")

    # 3. Client processes ServerHello & confirms
    confirmation, client_session, client_ratchet = initiator.process_server_hello(
        server_hello=server_hello,
        server_dsa_pk_bytes=server_dsa_kp.public_key_bytes(),
        client_dsa_kp=client_dsa_kp,
    )
    console.print(f"[green]✓ Client confirmed Server signature & decapsulated master secret.[/green]")

    # 4. Server verifies confirmation
    server_session, server_ratchet = responder.complete_handshake(
        confirmation=confirmation,
        client_dsa_pk_bytes=client_dsa_kp.public_key_bytes(),
    )
    duration_ms = (time.perf_counter() - t0) * 1000
    console.print(f"[bold green]✓ Handshake ESTABLISHED in {duration_ms:.2f} ms![/bold green]")
    console.print(f"Master Secret (Client): {client_session.shared_master_secret_hex[:32]}...")
    console.print(f"Master Secret (Server): {server_session.shared_master_secret_hex[:32]}...")
    assert client_session.shared_master_secret_hex == server_session.shared_master_secret_hex


@main.command()
def demo():
    """Demonstrate end-to-end swarm transport with ephemeral message ratcheting."""
    console.print(Panel("[bold yellow]PQC Swarm Transport End-to-End Ratchet Demonstration[/bold yellow]"))
    sec_level = SecurityLevel.LEVEL_3
    client_did = "did:pqc:agent-client-01"
    server_did = "did:pqc:agent-server-01"

    dsa_engine = MLDSAEngine(sec_level)
    server_dsa_kp = dsa_engine.generate_keypair(server_did)
    client_dsa_kp = dsa_engine.generate_keypair(client_did)

    initiator = HandshakeInitiator(client_did=client_did, security_level=sec_level)
    responder = HandshakeResponder(server_did=server_did, server_dsa_kp=server_dsa_kp)

    hello = initiator.create_client_hello()
    server_hello, _ = responder.process_client_hello(hello, selected_level=sec_level)
    conf, client_session, client_ratchet = initiator.process_server_hello(
        server_hello, server_dsa_kp.public_key_bytes(), client_dsa_kp=client_dsa_kp
    )
    server_session, server_ratchet = responder.complete_handshake(conf, client_dsa_kp.public_key_bytes())

    messages = [
        b"{\"action\": \"query_swarm_state\", \"params\": {\"cluster\": \"eu-west-1\"}}",
        b"{\"action\": \"execute_trade\", \"params\": {\"asset\": \"SOL\", \"amount\": 100.0}}",
        b"{\"action\": \"sync_hypergraph_memory\", \"params\": {\"delta_edges\": 42}}",
    ]

    for i, msg in enumerate(messages):
        # Client encrypts & wraps
        packet = WireTransportEngine.wrap_packet(client_session, client_ratchet, msg)
        console.print(f"[cyan]Message {i+1} Wrapped:[/cyan] Seq={packet.header.sequence_number}, Ciphertext Len={len(packet.ciphertext_bytes())} bytes")

        # Server unwraps & authenticates
        recovered = WireTransportEngine.unwrap_packet(server_session, server_ratchet, packet)
        console.print(f"[green]Message {i+1} Unwrapped:[/green] {recovered.decode('utf-8')}")
        assert recovered == msg

    console.print("[bold green]All messages securely encrypted, ratcheted, and recovered![/bold green]")


@main.command()
@click.option("--iterations", type=click.IntRange(min=1), default=10, help="Number of benchmark iterations")
def benchmark(iterations: int):
    """Benchmark ML-KEM and ML-DSA performance."""
    console.print(f"[bold cyan]Running PQC Benchmarks ({iterations} iterations)...[/bold cyan]")

    kem = MLKEMEngine(SecurityLevel.LEVEL_3)
    dsa = MLDSAEngine(SecurityLevel.LEVEL_3)

    # KEM Benchmark
    t0 = time.perf_counter()
    for _ in range(iterations):
        kp = kem.generate_keypair()
    t_kem_keygen = (time.perf_counter() - t0) / iterations * 1000

    pk_bytes = kp.public_key_bytes()
    sk_bytes = kp.private_key_bytes()

    t0 = time.perf_counter()
    for _ in range(iterations):
        ct, sec = kem.encapsulate(pk_bytes)
    t_kem_encap = (time.perf_counter() - t0) / iterations * 1000

    ct_bytes = ct.ciphertext_bytes()
    t0 = time.perf_counter()
    for _ in range(iterations):
        recovered = kem.decapsulate(ct_bytes, sk_bytes)
    t_kem_decap = (time.perf_counter() - t0) / iterations * 1000

    # DSA Benchmark
    t0 = time.perf_counter()
    for _ in range(iterations):
        dsa_kp = dsa.generate_keypair("did:pqc:benchmark")
    t_dsa_keygen = (time.perf_counter() - t0) / iterations * 1000

    dsa_pk = dsa_kp.public_key_bytes()
    dsa_sk = dsa_kp.private_key_bytes()
    msg = b"Benchmark autonomous swarm transaction payload"

    t0 = time.perf_counter()
    for _ in range(iterations):
        sig = dsa.sign(msg, dsa_sk, "did:pqc:benchmark")
    t_dsa_sign = (time.perf_counter() - t0) / iterations * 1000

    t0 = time.perf_counter()
    for _ in range(iterations):
        valid = dsa.verify(msg, sig, dsa_pk)
    t_dsa_verify = (time.perf_counter() - t0) / iterations * 1000

    table = Table(title="PQC Swarm Transport Performance Benchmarks")
    table.add_column("Operation", style="bold yellow")
    table.add_column("Algorithm", style="cyan")
    table.add_column("Latency (ms)", style="green")
    table.add_row("KEM KeyGen", "ML-KEM-768", f"{t_kem_keygen:.2f} ms")
    table.add_row("KEM Encapsulate", "ML-KEM-768", f"{t_kem_encap:.2f} ms")
    table.add_row("KEM Decapsulate", "ML-KEM-768", f"{t_kem_decap:.2f} ms")
    table.add_row("DSA KeyGen", "ML-DSA-65", f"{t_dsa_keygen:.2f} ms")
    table.add_row("DSA Sign", "ML-DSA-65", f"{t_dsa_sign:.2f} ms")
    table.add_row("DSA Verify", "ML-DSA-65", f"{t_dsa_verify:.2f} ms")
    console.print(table)


@main.command()
def mcp():
    """Start FastMCP stdio server."""
    run_mcp_server()


if __name__ == "__main__":
    main()
