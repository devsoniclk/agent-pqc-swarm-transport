"""
Tests for Click CLI commands.
"""

from click.testing import CliRunner
from agent_pqc_swarm_transport.cli import main


def test_cli_keygen():
    runner = CliRunner()
    res = runner.invoke(main, ["keygen", "--type", "kem", "--level", "level_3"])
    assert res.exit_code == 0
    assert "ML-KEM-768" in res.output


def test_cli_handshake():
    runner = CliRunner()
    res = runner.invoke(main, ["handshake", "--level", "level_3"])
    assert res.exit_code == 0
    assert "Handshake ESTABLISHED" in res.output


def test_cli_demo():
    runner = CliRunner()
    res = runner.invoke(main, ["demo"])
    assert res.exit_code == 0
    assert "All messages securely encrypted, ratcheted, and recovered!" in res.output


def test_cli_benchmark():
    runner = CliRunner()
    res = runner.invoke(main, ["benchmark", "--iterations", "2"])
    assert res.exit_code == 0
    assert "PQC Swarm Transport Performance Benchmarks" in res.output


def test_cli_keygen_dsa_and_hybrid():
    runner = CliRunner()
    res1 = runner.invoke(main, ["keygen", "--type", "dsa", "--level", "level_3", "--did", "did:pqc:test"])
    assert res1.exit_code == 0
    assert "ML-DSA-65" in res1.output

    res2 = runner.invoke(main, ["keygen", "--type", "kem", "--level", "hybrid"])
    assert res2.exit_code == 0
    assert "ML-KEM-768" in res2.output


def test_cli_handshake_rejects_unknown_level():
    runner = CliRunner()
    res = runner.invoke(main, ["handshake", "--level", "bogus"])
    assert res.exit_code == 2
    assert "Invalid value for '--level'" in res.output
    assert not isinstance(res.exception, ValueError)


def test_cli_benchmark_rejects_zero_iterations():
    runner = CliRunner()
    res = runner.invoke(main, ["benchmark", "--iterations", "0"])
    assert res.exit_code == 2
    assert "Invalid value for '--iterations'" in res.output
