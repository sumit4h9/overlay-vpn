"""
Unit tests for P2P Overlay VPN components.
"""

import pytest
from src.crypto_engine import CryptoEngine
from src.packet_protocol import OverlayPacket, PacketType, ip_to_int, int_to_ip


def test_ip_serialization():
    ip = "192.168.1.50"
    as_int = ip_to_int(ip)
    back_to_ip = int_to_ip(as_int)
    assert back_to_ip == ip


def test_packet_pack_and_unpack():
    original = OverlayPacket(
        packet_type=PacketType.OVERLAY_DATA,
        src_vip="10.99.0.1",
        dst_vip="10.99.0.2",
        payload=b"encrypted-test-data",
        seq=42,
    )
    packed_bytes = original.pack()
    unpacked = OverlayPacket.unpack(packed_bytes)

    assert unpacked.packet_type == PacketType.OVERLAY_DATA
    assert unpacked.src_vip == "10.99.0.1"
    assert unpacked.dst_vip == "10.99.0.2"
    assert unpacked.payload == b"encrypted-test-data"
    assert unpacked.seq == 42


def test_crypto_engine_encryption_decryption():
    key = b"0123456789abcdef0123456789abcdef"
    alice_crypto = CryptoEngine(key)
    bob_crypto = CryptoEngine(key)

    plaintext = b"Confidential mesh payload"
    seq, ciphertext = alice_crypto.encrypt(plaintext, associated_data=b"10.99.0.1")

    # Bob decrypts
    decrypted = bob_crypto.decrypt(seq, ciphertext, associated_data=b"10.99.0.1")
    assert decrypted == plaintext


def test_crypto_tampering_fails():
    key = b"0123456789abcdef0123456789abcdef"
    alice_crypto = CryptoEngine(key)
    bob_crypto = CryptoEngine(key)

    seq, ciphertext = alice_crypto.encrypt(b"Legit data", associated_data=b"10.99.0.1")

    # Tamper with 1 byte of ciphertext
    tampered = bytearray(ciphertext)
    tampered[0] ^= 0xFF

    with pytest.raises(Exception):
        bob_crypto.decrypt(seq, bytes(tampered), associated_data=b"10.99.0.1")


def test_anti_replay_defense():
    key = b"0123456789abcdef0123456789abcdef"
    alice_crypto = CryptoEngine(key)
    bob_crypto = CryptoEngine(key)

    seq, ciphertext = alice_crypto.encrypt(b"Original packet", associated_data=b"10.99.0.1")

    # First receive succeeds
    bob_crypto.decrypt(seq, ciphertext, associated_data=b"10.99.0.1")

    # Second receive of identical sequence number must fail with replay attack exception
    with pytest.raises(ValueError, match="Replay attack detected"):
        bob_crypto.decrypt(seq, ciphertext, associated_data=b"10.99.0.1")
