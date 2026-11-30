"""
Virtual Tap / Tunnel Adapter Interface
Emulates a virtual network device in user-space, passing raw IP/Ethernet
frames between user applications and the VPN tunnel engine.
"""

import asyncio
import logging
from typing import Callable, Optional

logger = logging.getLogger("vpn.virtual_tap")


class VirtualTapAdapter:
    """
    User-space Virtual Network Interface.
    Maintains an inbound queue (for packets received from remote peers to be consumed locally)
    and an outbound queue (packets generated locally to be transmitted across the VPN tunnel).
    """

    def __init__(self, virtual_ip: str, subnet_mask: str = "255.255.255.0"):
        self.virtual_ip = virtual_ip
        self.subnet_mask = subnet_mask
        self.outbound_queue: asyncio.Queue = asyncio.Queue()
        self.inbound_queue: asyncio.Queue = asyncio.Queue()
        self.packet_handler: Optional[Callable[[str, bytes], None]] = None
        self._running = True

    async def write_packet(self, dst_vip: str, data: bytes):
        """Called by a local application wanting to send data over the virtual subnet."""
        await self.outbound_queue.put((dst_vip, data))

    async def read_packet(self) -> tuple[str, bytes]:
        """Called by the VPN tunnel engine to pick up packets bound for remote peers."""
        return await self.outbound_queue.get()

    async def deliver_packet(self, src_vip: str, data: bytes):
        """Called by the VPN tunnel engine when an encrypted packet arrives and is decapsulated."""
        await self.inbound_queue.put((src_vip, data))
        if self.packet_handler:
            self.packet_handler(src_vip, data)

    def set_packet_handler(self, handler: Callable[[str, bytes], None]):
        """Callback triggered when a packet arrives on this virtual interface."""
        self.packet_handler = handler
