"""
Post-Quantum Ephemeral Ratchet and 64-bit Anti-Replay Sliding Window.
Provides Forward Secrecy (FS) and Post-Compromise Security (PCS) against
Harvest-Now-Decrypt-Later quantum adversaries.
"""

from __future__ import annotations

import os
from typing import Tuple, Optional
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes


class SlidingReplayWindow:
    """
    64-bit sliding window anti-replay filter.
    Defends against duplicate packet injection and replay attacks over out-of-order transports.
    """

    def __init__(self, window_size: int = 64):
        self.window_size = window_size
        self.max_seq: int = -1
        self.bitmap: int = 0  # 64-bit bitmask

    def check_and_update(self, seq: int) -> bool:
        """
        Check if sequence number is valid and unplayed, then atomically update window.
        Returns True if sequence is valid, False if duplicate or out of window.
        """
        if seq < 0:
            return False

        # First packet
        if self.max_seq == -1:
            self.max_seq = seq
            self.bitmap = 1
            return True

        if seq > self.max_seq:
            # Advance window
            diff = seq - self.max_seq
            if diff >= self.window_size:
                self.bitmap = 1
            else:
                self.bitmap = (self.bitmap << diff) | 1
            self.max_seq = seq
            # Mask to window_size
            self.bitmap &= (1 << self.window_size) - 1
            return True
        else:
            # seq <= max_seq
            diff = self.max_seq - seq
            if diff >= self.window_size:
                # Too old, fell out of window
                return False
            # Check if bit already set (replay)
            if (self.bitmap & (1 << diff)) != 0:
                return False
            # Mark bit as seen
            self.bitmap |= (1 << diff)
            return True


class PQCRatchetSession:
    """
    Cryptographic Ratchet managing per-message symmetric key derivation
    and periodic PQC KEM root key advancement.
    """

    def __init__(self, root_key: bytes, is_initiator: bool):
        self.root_key = root_key
        self.is_initiator = is_initiator
        self.send_chain_key: bytes = b""
        self.recv_chain_key: bytes = b""
        self.ratchet_epoch: int = 0
        self.send_seq: int = 0
        self.replay_window = SlidingReplayWindow(window_size=64)

        self._initialize_chains()

    def _initialize_chains(self) -> None:
        """Derive initial send and receive chain keys from root key."""
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=64,
            salt=b"PQC-Swarm-Ratchet-Init",
            info=b"root-to-chain-keys",
        )
        keys = hkdf.derive(self.root_key)
        if self.is_initiator:
            self.send_chain_key = keys[:32]
            self.recv_chain_key = keys[32:]
        else:
            self.send_chain_key = keys[32:]
            self.recv_chain_key = keys[:32]

    def step_send_key(self) -> Tuple[bytes, int]:
        """
        Advance sending chain and derive message encryption key.
        Returns (message_key, sequence_number).
        """
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=64,
            salt=b"PQC-Send-Message-Ratchet",
            info=f"epoch-{self.ratchet_epoch}".encode("utf-8"),
        )
        derived = hkdf.derive(self.send_chain_key)
        self.send_chain_key = derived[:32]
        message_key = derived[32:]

        seq = self.send_seq
        self.send_seq += 1
        return message_key, seq

    def step_recv_key(self, seq: int) -> bytes:
        """
        Validate sequence counter against sliding replay window and derive message decryption key.
        """
        if not self.replay_window.check_and_update(seq):
            raise ValueError(f"Replay attack detected or packet sequence {seq} expired")

        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=64,
            salt=b"PQC-Send-Message-Ratchet",
            info=f"epoch-{self.ratchet_epoch}".encode("utf-8"),
        )
        # Advance receive chain
        derived = hkdf.derive(self.recv_chain_key)
        self.recv_chain_key = derived[:32]
        return derived[32:]

    def advance_kem_epoch(self, new_kem_shared_secret: bytes) -> None:
        """
        PQC KEM root ratchet step.
        Advances root key with freshly decapsulated quantum-resistant secret material.
        Delivers Post-Compromise Security (PCS).
        """
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=64,
            salt=self.root_key,
            info=f"kem-ratchet-epoch-{self.ratchet_epoch + 1}".encode("utf-8"),
        )
        derived = hkdf.derive(new_kem_shared_secret)
        self.root_key = derived[:32]
        self.ratchet_epoch += 1

        # Re-derive chain keys
        if self.is_initiator:
            self.send_chain_key = derived[32:48] + os.urandom(16)
            self.recv_chain_key = derived[48:] + os.urandom(16)
        else:
            self.send_chain_key = derived[48:] + os.urandom(16)
            self.recv_chain_key = derived[32:48] + os.urandom(16)

        # Reset replay window for new epoch
        self.replay_window = SlidingReplayWindow(window_size=64)
