"""
P2P VPN Node Daemon
Handles peer-to-peer UDP tunneling, AES-256-GCM encryption/decryption,
dynamic routing table updates, and STUN NAT hole punching.
"""

import asyncio
import logging
import json
import time
from typing import Dict, Tuple, Optional
from .packet_protocol import OverlayPacket, PacketType
from .crypto_engine import CryptoEngine
from .virtual_tap import VirtualTapAdapter

logger = logging.getLogger("vpn.node")


class PeerRoute:
    def __init__(self, vip: str, host: str, port: int, node_name: str = ""):
        self.vip = vip
        self.host = host
        self.port = port
        self.node_name = node_name
        self.last_seen = time.monotonic()
        self.crypto: Optional[CryptoEngine] = None

    @property
    def endpoint(self) -> Tuple[str, int]:
        return (self.host, self.port)


class VPNNode(asyncio.DatagramProtocol):
    def __init__(
        self,
        node_name: str,
        virtual_ip: str,
        listen_port: int,
        signaling_endpoint: Tuple[str, int],
        preshared_key: bytes = None,
    ):
        self.node_name = node_name
        self.virtual_ip = virtual_ip
        self.listen_port = listen_port
        self.signaling_endpoint = signaling_endpoint
        self.shared_key = preshared_key or (b"p2p-mesh-secret-key-32bytes-len!"[:32])

        self.crypto = CryptoEngine(self.shared_key)
        self.tap = VirtualTapAdapter(self.virtual_ip)
        self.routing_table: Dict[str, PeerRoute] = {}  # VIP -> PeerRoute
        self.transport = None
        self.observed_public_endpoint: Optional[Tuple[str, int]] = None

        self._pending_queries: Dict[str, asyncio.Future] = {}
        self._running = False
        self._tap_reader_task: Optional[asyncio.Task] = None
        self._heartbeat_task: Optional[asyncio.Task] = None

    def connection_made(self, transport):
        self.transport = transport
        logger.info(f"[{self.node_name}] Bound UDP socket on port {self.listen_port}")

    def register_with_signaling(self):
        """Sends REGISTRATION packet to the signaling server."""
        payload = json.dumps({"name": self.node_name}).encode("utf-8")
        packet = OverlayPacket(
            packet_type=PacketType.REGISTRATION,
            src_vip=self.virtual_ip,
            dst_vip="0.0.0.0",
            payload=payload,
        )
        self.transport.sendto(packet.pack(), self.signaling_endpoint)
        logger.info(f"[{self.node_name}] Sent registration to signaling server at {self.signaling_endpoint}")

    async def query_peer(self, target_vip: str, timeout: float = 3.0) -> Optional[PeerRoute]:
        """Queries signaling server for peer's public address and initiates hole-punch."""
        if target_vip in self.routing_table:
            return self.routing_table[target_vip]

        loop = asyncio.get_running_loop()
        future = loop.create_future()
        self._pending_queries[target_vip] = future

        packet = OverlayPacket(
            packet_type=PacketType.PEER_QUERY,
            src_vip=self.virtual_ip,
            dst_vip=target_vip,
            payload=b"",
        )
        self.transport.sendto(packet.pack(), self.signaling_endpoint)

        try:
            route = await asyncio.wait_for(future, timeout=timeout)
            return route
        except asyncio.TimeoutError:
            logger.warning(f"[{self.node_name}] Timed out querying route for {target_vip}")
            return None
        finally:
            self._pending_queries.pop(target_vip, None)

    def datagram_received(self, data: bytes, addr: Tuple[str, int]):
        try:
            packet = OverlayPacket.unpack(data)
        except Exception as e:
            logger.debug(f"[{self.node_name}] Dropping invalid packet from {addr}: {e}")
            return

        # 1. Registration ACK from Signaling Server
        if packet.packet_type == PacketType.REGISTRATION_ACK:
            try:
                meta = json.loads(packet.payload.decode("utf-8"))
                obs = meta.get("your_observed_endpoint")
                if obs:
                    self.observed_public_endpoint = (obs[0], obs[1])
                    logger.info(f"[{self.node_name}] STUN Discovery: Observed Public Address is {self.observed_public_endpoint}")
            except Exception:
                pass

        # 2. Peer Info returned from Signaling Server
        elif packet.packet_type == PacketType.PEER_INFO:
            try:
                info = json.loads(packet.payload.decode("utf-8"))
                vip = info["vip"]
                route = PeerRoute(
                    vip=vip,
                    host=info["public_host"],
                    port=info["public_port"],
                    node_name=info.get("node_name", ""),
                )
                route.crypto = self.crypto
                self.routing_table[vip] = route
                logger.info(f"[{self.node_name}] Discovered Peer: {route.node_name} ({vip}) at {route.endpoint}")

                # Send direct hole-punch probe
                punch_pkt = OverlayPacket(
                    packet_type=PacketType.HOLE_PUNCH,
                    src_vip=self.virtual_ip,
                    dst_vip=vip,
                    payload=b"HOLE_PUNCH_PROBE",
                )
                self.transport.sendto(punch_pkt.pack(), route.endpoint)

                if vip in self._pending_queries and not self._pending_queries[vip].done():
                    self._pending_queries[vip].set_result(route)
            except Exception as e:
                logger.warning(f"Error handling PEER_INFO: {e}")

        # 3. Direct Hole Punch Ping
        elif packet.packet_type == PacketType.HOLE_PUNCH:
            logger.info(f"[{self.node_name}] Received HOLE_PUNCH from {packet.src_vip} at {addr}")
            # Ensure route is registered
            if packet.src_vip not in self.routing_table:
                self.routing_table[packet.src_vip] = PeerRoute(
                    vip=packet.src_vip,
                    host=addr[0],
                    port=addr[1],
                    node_name=f"Peer-{packet.src_vip}",
                )
            # Reply with Hole Punch ACK
            ack = OverlayPacket(
                packet_type=PacketType.HOLE_PUNCH_ACK,
                src_vip=self.virtual_ip,
                dst_vip=packet.src_vip,
                payload=b"HOLE_PUNCHED_SUCCESS",
            )
            self.transport.sendto(ack.pack(), addr)

        # 4. Hole Punch ACK
        elif packet.packet_type == PacketType.HOLE_PUNCH_ACK:
            logger.info(f"[{self.node_name}] Direct P2P tunnel confirmed open to {packet.src_vip} ({addr})")

        # 5. Encrypted Overlay Data
        elif packet.packet_type == PacketType.OVERLAY_DATA:
            try:
                # Decrypt payload using AES-256-GCM
                plaintext = self.crypto.decrypt(
                    seq=packet.seq,
                    ciphertext=packet.payload,
                    associated_data=packet.src_vip.encode("utf-8"),
                )
                # Deliver to virtual TAP interface
                asyncio.create_task(self.tap.deliver_packet(packet.src_vip, plaintext))
            except Exception as e:
                logger.error(f"[{self.node_name}] Failed to decrypt packet from {packet.src_vip}: {e}")

        # 6. Heartbeat Keepalive
        elif packet.packet_type == PacketType.HEARTBEAT:
            if packet.src_vip in self.routing_table:
                self.routing_table[packet.src_vip].last_seen = time.monotonic()

    async def send_overlay_data(self, dst_vip: str, plaintext: bytes):
        """Encrypts and transmits data directly to peer's public endpoint."""
        route = self.routing_table.get(dst_vip)
        if not route:
            route = await self.query_peer(dst_vip)
            if not route:
                logger.error(f"[{self.node_name}] Failed to resolve route to {dst_vip}")
                return

        # Encrypt with AEAD AES-256-GCM
        seq, ciphertext = self.crypto.encrypt(
            plaintext=plaintext,
            associated_data=self.virtual_ip.encode("utf-8"),
        )

        packet = OverlayPacket(
            packet_type=PacketType.OVERLAY_DATA,
            src_vip=self.virtual_ip,
            dst_vip=dst_vip,
            payload=ciphertext,
            seq=seq,
        )

        self.transport.sendto(packet.pack(), route.endpoint)
        logger.debug(f"[{self.node_name}] Sent {len(plaintext)} bytes encrypted to {dst_vip} via {route.endpoint}")

    async def _tap_reader_loop(self):
        """Continuously pulls packets from virtual TAP interface and tunnels them."""
        while self._running:
            try:
                dst_vip, data = await self.tap.read_packet()
                await self.send_overlay_data(dst_vip, data)
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error(f"[{self.node_name}] Tap reader error: {e}")

    async def _heartbeat_loop(self):
        """Periodically sends keepalive packets to preserve NAT state table mapping."""
        while self._running:
            await asyncio.sleep(15.0)
            for vip, route in list(self.routing_table.items()):
                hb = OverlayPacket(
                    packet_type=PacketType.HEARTBEAT,
                    src_vip=self.virtual_ip,
                    dst_vip=vip,
                )
                self.transport.sendto(hb.pack(), route.endpoint)

    async def start(self):
        self._running = True
        loop = asyncio.get_running_loop()
        self.transport, _ = await loop.create_datagram_endpoint(
            lambda: self,
            local_addr=("127.0.0.1", self.listen_port)
        )
        self.register_with_signaling()
        self._tap_reader_task = asyncio.create_task(self._tap_reader_loop())
        self._heartbeat_task = asyncio.create_task(self._heartbeat_loop())
        logger.info(f"🚀 VPN Node [{self.node_name}] online (Virtual IP: {self.virtual_ip})")

    async def stop(self):
        self._running = False
        if self._tap_reader_task:
            self._tap_reader_task.cancel()
        if self._heartbeat_task:
            self._heartbeat_task.cancel()
        if self.transport:
            self.transport.close()
        logger.info(f"VPN Node [{self.node_name}] stopped.")
