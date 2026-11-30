"""
Cryptographic Engine for P2P Overlay Network
Uses AES-256-GCM Authenticated Encryption with Associated Data (AEAD)
and sequence-based replay attack mitigation.
"""

import os
import struct
from typing import Tuple, Set
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class CryptoEngine:
    def __init__(self, key: bytes = None):
        """
        Initializes AES-256-GCM cipher.
        key: 32 bytes (256-bit). If not provided, a random 256-bit key is generated.
        """
        if key is None:
            self.key = AESGCM.generate_key(bit_length=256)
        else:
            if len(key) != 32:
                raise ValueError("AES-256-GCM requires a 32-byte key")
            self.key = key

        self._aesgcm = AESGCM(self.key)
        self._send_counter = 0
        self._seen_sequences: Set[int] = set()
        self._max_seen_seq = -1
        self._replay_window_size = 1000

    def _generate_nonce(self, counter: int) -> bytes:
        """12-byte nonce deterministically formatted: 4 zero padding bytes + 8-byte big-endian counter."""
        return b"\x00\x00\x00\x00" + struct.pack("!Q", counter)

    def encrypt(self, plaintext: bytes, associated_data: bytes = b"") -> Tuple[int, bytes]:
        """
        Encrypts plaintext with AES-256-GCM.
        Returns: (sequence_number, ciphertext_with_tag)
        """
        self._send_counter += 1
        seq = self._send_counter
        nonce = self._generate_nonce(seq)
        ciphertext = self._aesgcm.encrypt(nonce, plaintext, associated_data)
        return seq, ciphertext

    def decrypt(self, seq: int, ciphertext: bytes, associated_data: bytes = b"") -> bytes:
        """
        Decrypts ciphertext and validates AEAD tag.
        Enforces anti-replay protection.
        """
        # Replay check
        if seq in self._seen_sequences:
            raise ValueError(f"Replay attack detected: duplicate sequence {seq}")

        if seq < (self._max_seen_seq - self._replay_window_size):
            raise ValueError(f"Packet too old: seq {seq} behind window {self._max_seen_seq}")

        nonce = self._generate_nonce(seq)
        plaintext = self._aesgcm.decrypt(nonce, ciphertext, associated_data)

        # Mark sequence as observed
        self._seen_sequences.add(seq)
        if seq > self._max_seen_seq:
            self._max_seen_seq = seq

        # Prune old sequences to constrain memory
        if len(self._seen_sequences) > self._replay_window_size * 2:
            cutoff = self._max_seen_seq - self._replay_window_size
            self._seen_sequences = {s for s in self._seen_sequences if s >= cutoff}

        return plaintext
