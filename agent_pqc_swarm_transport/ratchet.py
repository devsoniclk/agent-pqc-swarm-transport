"""
Post-Quantum Ephemeral Ratchet and 64-bit Anti-Replay Sliding Window.
Provides Forward Secrecy (FS) and Post-Compromise Security (PCS) against
Harvest-Now-Decrypt-Later quantum adversaries.
"""

from __future__ import annotations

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

    def check(self, seq: int) -> bool:
        """
        Return True if the sequence number is unplayed and inside the window,
        without changing the window.
        """
        if seq < 0:
            return False
        if self.max_seq == -1 or seq > self.max_seq:
            return True
        diff = self.max_seq - seq
        if diff >= self.window_size:
            # Too old, fell out of window
            return False
        # Bit already set means replay
        return (self.bitmap & (1 << diff)) == 0

    def update(self, seq: int) -> None:
        """Mark a sequence number as seen. Call only after check() passed."""
        # First packet
        if self.max_seq == -1:
            self.max_seq = seq
            self.bitmap = 1
            return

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
        else:
            self.bitmap |= (1 << (self.max_seq - seq))

    def check_and_update(self, seq: int) -> bool:
        """
        Check if sequence number is valid and unplayed, then atomically update window.
        Returns True if sequence is valid, False if duplicate or out of window.
        """
        if not self.check(seq):
            return False
        self.update(seq)
        return True


class PQCRatchetSession:
    """
    Cryptographic Ratchet managing per-message symmetric key derivation
    and periodic PQC KEM root key advancement.

    The receive key is chosen by the packet sequence number, so packets that
    arrive out of order or after a loss still decrypt.
    """

    #: Largest jump ahead of the receive chain a packet may ask for. Bounds the
    #: work an unauthenticated packet can cause.
    MAX_SKIP = 1024

    def __init__(self, root_key: bytes, is_initiator: bool):
        self.root_key = root_key
        self.is_initiator = is_initiator
        self.send_chain_key: bytes = b""
        self.recv_chain_key: bytes = b""
        self.ratchet_epoch: int = 0
        self.send_seq: int = 0
        self.replay_window = SlidingReplayWindow(window_size=64)
        # Receive chain position: recv_chain_key derives the key for recv_index.
        self.recv_index: int = 0
        # Keys of positions passed over while packets arrive out of order.
        self.skipped_recv_keys: dict[int, bytes] = {}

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

    def _derive_recv(self, chain_key: bytes) -> tuple[bytes, bytes]:
        """One receive chain step: returns (next_chain_key, message_key)."""
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=64,
            salt=b"PQC-Send-Message-Ratchet",
            info=f"epoch-{self.ratchet_epoch}".encode("utf-8"),
        )
        derived = hkdf.derive(chain_key)
        return derived[:32], derived[32:]

    def _walk_recv_chain(self, seq: int) -> tuple[bytes, bytes, dict[int, bytes]]:
        """
        Derive the message key for seq from the receive chain without changing
        state. Returns (message_key, chain_key_after_seq, skipped_keys), where
        skipped_keys holds the keys of the positions passed over on the way.
        """
        if seq in self.skipped_recv_keys:
            return self.skipped_recv_keys[seq], self.recv_chain_key, {}
        if seq < self.recv_index:
            raise ValueError(f"Replay attack detected or packet sequence {seq} expired")
        if seq - self.recv_index > self.MAX_SKIP:
            raise ValueError(f"Packet sequence {seq} is too far ahead of the receive chain")
        chain_key = self.recv_chain_key
        skipped: dict[int, bytes] = {}
        for index in range(self.recv_index, seq):
            chain_key, skipped[index] = self._derive_recv(chain_key)
        chain_key, message_key = self._derive_recv(chain_key)
        return message_key, chain_key, skipped

    def peek_recv_key(self, seq: int) -> bytes:
        """
        Validate sequence counter against the sliding replay window and derive the
        message decryption key without changing any state. Call commit_recv_key()
        once the packet has authenticated, so that a forged packet cannot burn a
        sequence number or move the receive chain.
        """
        if not self.replay_window.check(seq):
            raise ValueError(f"Replay attack detected or packet sequence {seq} expired")
        return self._walk_recv_chain(seq)[0]

    def commit_recv_key(self, seq: int) -> None:
        """Mark seq as received and advance the receive chain."""
        if not self.replay_window.check(seq):
            raise ValueError(f"Replay attack detected or packet sequence {seq} expired")
        if seq in self.skipped_recv_keys:
            del self.skipped_recv_keys[seq]
        else:
            _, chain_key, skipped = self._walk_recv_chain(seq)
            self.skipped_recv_keys.update(skipped)
            self.recv_chain_key = chain_key
            self.recv_index = seq + 1
        self.replay_window.update(seq)
        # Keys for positions that fell out of the replay window can never be
        # used again; drop them so they cannot leak later.
        oldest = self.replay_window.max_seq - self.replay_window.window_size
        for index in [i for i in self.skipped_recv_keys if i <= oldest]:
            del self.skipped_recv_keys[index]

    def step_recv_key(self, seq: int) -> bytes:
        """
        Validate sequence counter against sliding replay window and derive message decryption key.
        """
        key = self.peek_recv_key(seq)
        self.commit_recv_key(seq)
        return key

    def advance_kem_epoch(self, new_kem_shared_secret: bytes) -> None:
        """
        PQC KEM root ratchet step.
        Advances root key with freshly decapsulated quantum-resistant secret material.
        Delivers Post-Compromise Security (PCS).
        """
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=96,
            salt=self.root_key,
            info=f"kem-ratchet-epoch-{self.ratchet_epoch + 1}".encode("utf-8"),
        )
        derived = hkdf.derive(new_kem_shared_secret)
        self.root_key = derived[:32]
        self.ratchet_epoch += 1

        # Re-derive chain keys. Both peers must reach the same keys, so they
        # come entirely from the KDF output.
        if self.is_initiator:
            self.send_chain_key = derived[32:64]
            self.recv_chain_key = derived[64:96]
        else:
            self.send_chain_key = derived[64:96]
            self.recv_chain_key = derived[32:64]

        # Both chains restart in the new epoch, so sequence numbers restart too.
        self.send_seq = 0
        self.recv_index = 0
        self.skipped_recv_keys = {}
        self.replay_window = SlidingReplayWindow(window_size=64)
