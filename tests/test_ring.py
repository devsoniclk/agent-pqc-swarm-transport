"""
Tests for polynomial ring arithmetic and NTT.
"""

import numpy as np
import pytest
from agent_pqc_swarm_transport.ring import (
    kyber_ring,
    dilithium_ring,
    bit_reverse_7,
    bit_reverse_8,
    N,
    KYBER_Q,
    DILITHIUM_Q,
)


def test_bit_reversal():
    assert bit_reverse_7(0) == 0
    assert bit_reverse_7(1) == 64
    assert bit_reverse_8(0) == 0
    assert bit_reverse_8(1) == 128


def test_kyber_ntt_roundtrip():
    poly = np.random.randint(0, KYBER_Q, size=N, dtype=np.int64)
    ntt_poly = kyber_ring.ntt(poly)
    recovered = kyber_ring.intt(ntt_poly)
    assert np.array_equal(poly, recovered)


def test_dilithium_ntt_roundtrip():
    poly = np.random.randint(0, DILITHIUM_Q, size=N, dtype=np.int64)
    ntt_poly = dilithium_ring.ntt(poly)
    recovered = dilithium_ring.intt(ntt_poly)
    assert np.array_equal(poly, recovered)


def test_ring_addition_and_subtraction():
    a = np.random.randint(0, KYBER_Q, size=N, dtype=np.int64)
    b = np.random.randint(0, KYBER_Q, size=N, dtype=np.int64)

    sum_ab = kyber_ring.add(a, b)
    diff_ab = kyber_ring.sub(sum_ab, b)
    assert np.array_equal(a, diff_ab)


def test_ring_multiplication():
    # Test multiplication with identity (monomial 1)
    a = np.random.randint(0, KYBER_Q, size=N, dtype=np.int64)
    one = np.zeros(N, dtype=np.int64)
    one[0] = 1

    prod = kyber_ring.multiply(a, one)
    assert np.array_equal(a, prod)


def test_sample_cbd():
    seed = b"\x01" * 32
    poly = kyber_ring.sample_cbd(seed, nonce=0, eta=2)
    assert len(poly) == N
    # CBD eta=2 has values in [-2, 2] mod q
    # Centered check
    centered = np.where(poly > KYBER_Q // 2, poly - KYBER_Q, poly)
    assert np.all(np.abs(centered) <= 2)


def test_compress_decompress_error_bound():
    # Compress and decompress should approximate original polynomial
    poly = np.random.randint(0, KYBER_Q, size=N, dtype=np.int64)
    d = 10
    comp = kyber_ring.compress(poly, d)
    decomp = kyber_ring.decompress(comp, d)

    diff = np.abs(poly - decomp)
    # Circular error bound mod q
    circular_diff = np.minimum(diff, KYBER_Q - diff)
    max_err = circular_diff.max()
    assert max_err <= (KYBER_Q / (2 ** (d + 1)) + 1)
