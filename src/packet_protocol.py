"""
Binary Packet Protocol for Overlay VPN Network
Provides fixed-header framing, IP serialization, and packet type definitions.
"""

import socket
import struct
from enum import IntEnum
from typing import Tuple

MAGIC_HEADER = 0x5650  # 'VP'
PROTOCOL_VERSION = 1

# Header Format:
# Magic (2B) + Version (1B) + Type (1B) + SrcVIP (4B) + DstVIP (4B) + PayloadLen (2B) + Seq (8B)
# Total Header Length = 22 bytes
HEADER_FORMAT = "!HBBIIHQ"
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)


class PacketType(IntEnum):
    REGISTRATION = 1
    REGISTRATION_ACK = 2
    PEER_QUERY = 3
    PEER_INFO = 4
    HOLE_PUNCH = 5
    HOLE_PUNCH_ACK = 6
    OVERLAY_DATA = 7
    HEARTBEAT = 8


def ip_to_int(ip_str: str) -> int:
    """Converts dotted-decimal IPv4 string (e.g. '10.99.0.1') to 32-bit unsigned int."""
    return struct.unpack("!I", socket.inet_aton(ip_str))[0]


def int_to_ip(ip_int: int) -> str:
    """Converts 32-bit unsigned int back to dotted-decimal IPv4 string."""
    return socket.inet_ntoa(struct.pack("!I", ip_int))


class OverlayPacket:
    def __init__(
        self,
        packet_type: PacketType,
        src_vip: str,
        dst_vip: str,
        payload: bytes = b"",
        seq: int = 0,
    ):
        self.packet_type = PacketType(packet_type)
        self.src_vip = src_vip
        self.dst_vip = dst_vip
        self.payload = payload
        self.seq = seq

    def pack(self) -> bytes:
        src_int = ip_to_int(self.src_vip)
        dst_int = ip_to_int(self.dst_vip)
        header = struct.pack(
            HEADER_FORMAT,
            MAGIC_HEADER,
            PROTOCOL_VERSION,
            int(self.packet_type),
            src_int,
            dst_int,
            len(self.payload),
            self.seq,
        )
        return header + self.payload

    @classmethod
    def unpack(cls, data: bytes) -> "OverlayPacket":
        if len(data) < HEADER_SIZE:
            raise ValueError(f"Packet too short ({len(data)} bytes, expected at least {HEADER_SIZE})")

        magic, ver, p_type, src_int, dst_int, payload_len, seq = struct.unpack(
            HEADER_FORMAT, data[:HEADER_SIZE]
        )

        if magic != MAGIC_HEADER:
            raise ValueError(f"Invalid magic bytes 0x{magic:04x}")
        if ver != PROTOCOL_VERSION:
            raise ValueError(f"Unsupported protocol version {ver}")

        payload = data[HEADER_SIZE : HEADER_SIZE + payload_len]
        return cls(
            packet_type=PacketType(p_type),
            src_vip=int_to_ip(src_int),
            dst_vip=int_to_ip(dst_int),
            payload=payload,
            seq=seq,
        )

    def __repr__(self):
        return (
            f"<OverlayPacket type={self.packet_type.name} "
            f"src={self.src_vip} dst={self.dst_vip} "
            f"seq={self.seq} len={len(self.payload)}>"
        )
