#!/usr/bin/env python3
"""
Benchmark suite for Post-Quantum Cryptographic Transport.
"""

import time
from agent_pqc_swarm_transport.models import SecurityLevel
from agent_pqc_swarm_transport.kem import MLKEMEngine
from agent_pqc_swarm_transport.dsa import MLDSAEngine


def run():
    print("Benchmarking ML-KEM-768 and ML-DSA-65...")
    kem = MLKEMEngine(SecurityLevel.LEVEL_3)
    dsa = MLDSAEngine(SecurityLevel.LEVEL_3)

    # KEM
    t0 = time.perf_counter()
    kp = kem.generate_keypair()
    t_kem_kp = (time.perf_counter() - t0) * 1000

    t0 = time.perf_counter()
    ct, sec = kem.encapsulate(kp.public_key_bytes())
    t_kem_enc = (time.perf_counter() - t0) * 1000

    t0 = time.perf_counter()
    decap = kem.decapsulate(ct.ciphertext_bytes(), kp.private_key_bytes())
    t_kem_dec = (time.perf_counter() - t0) * 1000
    assert decap == sec

    print(f"ML-KEM-768 KeyGen:       {t_kem_kp:.2f} ms")
    print(f"ML-KEM-768 Encapsulate:  {t_kem_enc:.2f} ms")
    print(f"ML-KEM-768 Decapsulate:  {t_kem_dec:.2f} ms")

    # DSA
    t0 = time.perf_counter()
    dsa_kp = dsa.generate_keypair("did:pqc:bench")
    t_dsa_kp = (time.perf_counter() - t0) * 1000

    msg = b"High-frequency agent transaction wire payload"
    t0 = time.perf_counter()
    sig = dsa.sign(msg, dsa_kp.private_key_bytes(), "did:pqc:bench")
    t_dsa_sign = (time.perf_counter() - t0) * 1000

    t0 = time.perf_counter()
    valid = dsa.verify(msg, sig, dsa_kp.public_key_bytes())
    t_dsa_ver = (time.perf_counter() - t0) * 1000
    assert valid

    print(f"ML-DSA-65 KeyGen:        {t_dsa_kp:.2f} ms")
    print(f"ML-DSA-65 Sign:          {t_dsa_sign:.2f} ms")
    print(f"ML-DSA-65 Verify:        {t_dsa_ver:.2f} ms")


if __name__ == "__main__":
    run()
