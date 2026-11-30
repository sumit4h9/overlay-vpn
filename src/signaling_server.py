"""
Signaling & Rendezvous Server
Acts as a STUN coordinator: facilitates NAT discovery, peer registry,
and UDP hole punching coordination.
"""

import asyncio
import logging
import json
from typing import Dict, Tuple
from .packet_protocol import OverlayPacket, PacketType

logger = logging.getLogger("vpn.signaling")


class PeerRecord:
    def __init__(self, vip: str, public_host: str, public_port: int, node_name: str = ""):
        self.vip = vip
        self.public_host = public_host
        self.public_port = public_port
        self.node_name = node_name

    @property
    def endpoint(self) -> Tuple[str, int]:
        return (self.public_host, self.public_port)

    def to_dict(self) -> dict:
        return {
            "vip": self.vip,
            "public_host": self.public_host,
            "public_port": self.public_port,
            "node_name": self.node_name,
        }


class SignalingServerProtocol(asyncio.DatagramProtocol):
    def __init__(self):
        self.peers: Dict[str, PeerRecord] = {}  # VIP -> PeerRecord
        self.transport = None

    def connection_made(self, transport):
        self.transport = transport
        logger.info("📡 Signaling & Rendezvous Server listening for peer registrations...")

    def datagram_received(self, data: bytes, addr: Tuple[str, int]):
        try:
            packet = OverlayPacket.unpack(data)
        except Exception as e:
            logger.debug(f"Failed to unpack datagram from {addr}: {e}")
            return

        client_host, client_port = addr

        # 1. Registration
        if packet.packet_type == PacketType.REGISTRATION:
            meta = {}
            if packet.payload:
                try:
                    meta = json.loads(packet.payload.decode("utf-8"))
                except Exception:
                    pass

            node_name = meta.get("name", "Unknown-Node")
            record = PeerRecord(
                vip=packet.src_vip,
                public_host=client_host,
                public_port=client_port,
                node_name=node_name,
            )
            self.peers[packet.src_vip] = record
            logger.info(
                f"Registered Peer '{node_name}' VIP={packet.src_vip} from Observed Public={client_host}:{client_port}"
            )

            # Reply with REGISTRATION_ACK containing its own observed public address (STUN functionality)
            ack_payload = json.dumps({
                "status": "registered",
                "your_observed_endpoint": [client_host, client_port],
                "active_peers": len(self.peers),
            }).encode("utf-8")

            ack_packet = OverlayPacket(
                packet_type=PacketType.REGISTRATION_ACK,
                src_vip="0.0.0.0",
                dst_vip=packet.src_vip,
                payload=ack_payload,
            )
            self.transport.sendto(ack_packet.pack(), addr)

        # 2. Peer Query & NAT Hole-Punch Trigger
        elif packet.packet_type == PacketType.PEER_QUERY:
            target_vip = packet.dst_vip
            if target_vip in self.peers:
                target_record = self.peers[target_vip]
                requester_vip = packet.src_vip

                # Send PEER_INFO back to requester
                info_payload = json.dumps(target_record.to_dict()).encode("utf-8")
                res = OverlayPacket(
                    packet_type=PacketType.PEER_INFO,
                    src_vip=target_vip,
                    dst_vip=requester_vip,
                    payload=info_payload,
                )
                self.transport.sendto(res.pack(), addr)

                # Facilitate Hole Punch: Tell the target node to punch back towards requester
                requester_record = self.peers.get(requester_vip)
                if requester_record:
                    punch_notification = OverlayPacket(
                        packet_type=PacketType.HOLE_PUNCH,
                        src_vip=requester_vip,
                        dst_vip=target_vip,
                        payload=json.dumps(requester_record.to_dict()).encode("utf-8"),
                    )
                    self.transport.sendto(punch_notification.pack(), target_record.endpoint)
                    logger.info(
                        f"Facilitating hole-punch between {requester_vip} ({addr}) and {target_vip} ({target_record.endpoint})"
                    )
            else:
                logger.warning(f"Peer Query for unknown VIP: {target_vip}")


async def start_signaling_server(host: str = "0.0.0.0", port: int = 9000):
    loop = asyncio.get_running_loop()
    transport, protocol = await loop.create_datagram_endpoint(
        lambda: SignalingServerProtocol(),
        local_addr=(host, port)
    )
    logger.info(f"🚀 Signaling Server running on {host}:{port}")
    return transport, protocol


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
    async def _main():
        transport, _ = await start_signaling_server()
        try:
            while True:
                await asyncio.sleep(3600)
        finally:
            transport.close()

    try:
        asyncio.run(_main())
    except KeyboardInterrupt:
        logger.info("Signaling Server stopped.")
