"""
Tests for Ephemeral Ratchet and Sliding Anti-Replay Window.
"""

import os
import pytest
from agent_pqc_swarm_transport.ratchet import SlidingReplayWindow, PQCRatchetSession


def test_sliding_replay_window_in_order():
    window = SlidingReplayWindow(window_size=64)
    for i in range(100):
        assert window.check_and_update(i) is True


def test_sliding_replay_window_out_of_order_within_window():
    window = SlidingReplayWindow(window_size=64)
    # Receive 10, then 8, 9, 7
    assert window.check_and_update(10) is True
    assert window.check_and_update(8) is True
    assert window.check_and_update(9) is True
    assert window.check_and_update(7) is True

    # Duplicate should fail
    assert window.check_and_update(8) is False
    assert window.check_and_update(10) is False


def test_sliding_replay_window_drop_too_old():
    window = SlidingReplayWindow(window_size=64)
    assert window.check_and_update(0) is True
    assert window.check_and_update(100) is True

    # Packet 20 is > 64 steps behind 100, should be dropped
    assert window.check_and_update(20) is False
    # Packet 50 is 50 steps behind 100 (< 64), should be accepted once
    assert window.check_and_update(50) is True
    assert window.check_and_update(50) is False  # duplicate rejected


def test_pqc_ratchet_forward_secrecy():
    root_key = os.urandom(32)
    session = PQCRatchetSession(root_key=root_key, is_initiator=True)

    k0, seq0 = session.step_send_key()
    k1, seq1 = session.step_send_key()
    k2, seq2 = session.step_send_key()

    assert seq0 == 0 and seq1 == 1 and seq2 == 2
    # All message keys must be distinct
    assert k0 != k1 and k1 != k2 and k0 != k2


def test_pqc_ratchet_kem_epoch_advancement():
    root_key = os.urandom(32)
    session = PQCRatchetSession(root_key=root_key, is_initiator=True)

    old_root = session.root_key
    new_kem_secret = os.urandom(32)
    session.advance_kem_epoch(new_kem_secret)

    assert session.ratchet_epoch == 1
    assert session.root_key != old_root


def test_kem_epoch_advancement_keeps_peers_in_sync():
    root_key = os.urandom(32)
    initiator = PQCRatchetSession(root_key=root_key, is_initiator=True)
    responder = PQCRatchetSession(root_key=root_key, is_initiator=False)

    new_kem_secret = os.urandom(32)
    initiator.advance_kem_epoch(new_kem_secret)
    responder.advance_kem_epoch(new_kem_secret)

    assert initiator.root_key == responder.root_key
    send_key, seq = initiator.step_send_key()
    assert responder.step_recv_key(seq) == send_key
    reply_key, reply_seq = responder.step_send_key()
    assert initiator.step_recv_key(reply_seq) == reply_key


def test_receive_keys_follow_sequence_number_out_of_order():
    root_key = os.urandom(32)
    sender = PQCRatchetSession(root_key=root_key, is_initiator=True)
    receiver = PQCRatchetSession(root_key=root_key, is_initiator=False)

    keys = [sender.step_send_key() for _ in range(5)]
    for key, seq in [keys[3], keys[0], keys[4], keys[2], keys[1]]:
        assert receiver.step_recv_key(seq) == key

    with pytest.raises(ValueError, match="Replay attack detected"):
        receiver.step_recv_key(2)


def test_receive_survives_lost_packets():
    root_key = os.urandom(32)
    sender = PQCRatchetSession(root_key=root_key, is_initiator=True)
    receiver = PQCRatchetSession(root_key=root_key, is_initiator=False)

    keys = [sender.step_send_key() for _ in range(10)]
    # Packets 0 to 8 are lost; packet 9 must still decrypt.
    key, seq = keys[9]
    assert receiver.step_recv_key(seq) == key


def test_skipped_keys_outside_replay_window_are_dropped():
    root_key = os.urandom(32)
    sender = PQCRatchetSession(root_key=root_key, is_initiator=True)
    receiver = PQCRatchetSession(root_key=root_key, is_initiator=False)

    keys = [sender.step_send_key() for _ in range(200)]
    key, seq = keys[199]
    assert receiver.step_recv_key(seq) == key
    assert len(receiver.skipped_recv_keys) < receiver.replay_window.window_size
    with pytest.raises(ValueError):
        receiver.step_recv_key(10)


def test_receive_rejects_jump_beyond_max_skip():
    receiver = PQCRatchetSession(root_key=os.urandom(32), is_initiator=False)
    with pytest.raises(ValueError, match="too far ahead"):
        receiver.peek_recv_key(PQCRatchetSession.MAX_SKIP + 1)


def test_sequence_numbers_restart_with_each_kem_epoch():
    root_key = os.urandom(32)
    initiator = PQCRatchetSession(root_key=root_key, is_initiator=True)
    responder = PQCRatchetSession(root_key=root_key, is_initiator=False)

    for _ in range(3):
        key, seq = initiator.step_send_key()
        assert responder.step_recv_key(seq) == key

    new_kem_secret = os.urandom(32)
    initiator.advance_kem_epoch(new_kem_secret)
    responder.advance_kem_epoch(new_kem_secret)

    key, seq = initiator.step_send_key()
    assert seq == 0
    assert responder.step_recv_key(seq) == key
