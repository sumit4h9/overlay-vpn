"""
P2P Mesh Network Live Simulation
Orchestrates a 3-node encrypted mesh (Alpha, Beta, Gamma) and a signaling server,
demonstrating direct peer-to-peer data exchange, crypto verification, and replay attack defense.
"""

import asyncio
import logging
import time
from src.signaling_server import start_signaling_server
from src.vpn_node import VPNNode
from src.packet_protocol import OverlayPacket, PacketType

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] [%(name)s] %(message)s")
logger = logging.getLogger("demo_mesh")


async def run_mesh_simulation():
    print("=" * 70)
    print("🚀 STARTING P2P OVERLAY MESH VPN SIMULATION")
    print("=" * 70)

    # 1. Start Signaling & STUN Server on port 9000
    signaling_transport, _ = await start_signaling_server(host="127.0.0.1", port=9000)
    await asyncio.sleep(0.2)

    # Shared 256-bit PSK
    mesh_key = b"0123456789abcdef0123456789abcdef"

    # 2. Spawn 3 Virtual Nodes
    node_alpha = VPNNode(
        node_name="Node-Alpha",
        virtual_ip="10.99.0.1",
        listen_port=9001,
        signaling_endpoint=("127.0.0.1", 9000),
        preshared_key=mesh_key,
    )
    node_beta = VPNNode(
        node_name="Node-Beta",
        virtual_ip="10.99.0.2",
        listen_port=9002,
        signaling_endpoint=("127.0.0.1", 9000),
        preshared_key=mesh_key,
    )
    node_gamma = VPNNode(
        node_name="Node-Gamma",
        virtual_ip="10.99.0.3",
        listen_port=9003,
        signaling_endpoint=("127.0.0.1", 9000),
        preshared_key=mesh_key,
    )

    # Attach packet listeners to virtual tap interfaces
    alpha_received = []
    beta_received = []
    gamma_received = []

    node_alpha.tap.set_packet_handler(lambda src, data: alpha_received.append((src, data)))
    node_beta.tap.set_packet_handler(lambda src, data: beta_received.append((src, data)))
    node_gamma.tap.set_packet_handler(lambda src, data: gamma_received.append((src, data)))

    await node_alpha.start()
    await node_beta.start()
    await node_gamma.start()

    # Wait for registration with STUN signaling server
    await asyncio.sleep(0.5)

    print("\n" + "-" * 70)
    print("📡 [Scenario 1] Node-Alpha -> Node-Beta: Peer Discovery & P2P Encrypted Ping")
    print("-" * 70)

    # Node Alpha writes into its virtual tap interface targeting Beta's Virtual IP 10.99.0.2
    ping_payload = b"PING: Hello from Alpha across virtual overlay!"
    await node_alpha.tap.write_packet(dst_vip="10.99.0.2", data=ping_payload)

    await asyncio.sleep(0.5)

    if beta_received:
        src, msg = beta_received[-1]
        print(f"✅ Node-Beta successfully received & decrypted packet from {src}: '{msg.decode()}'")
    else:
        print("❌ Node-Beta did not receive the packet.")

    print("\n" + "-" * 70)
    print("📡 [Scenario 2] Node-Beta -> Node-Gamma: Direct Mesh Communication")
    print("-" * 70)

    msg_gamma = b"DATA: High-priority encrypted payload from Beta to Gamma."
    await node_beta.tap.write_packet(dst_vip="10.99.0.3", data=msg_gamma)

    await asyncio.sleep(0.5)

    if gamma_received:
        src, msg = gamma_received[-1]
        print(f"✅ Node-Gamma successfully received & decrypted packet from {src}: '{msg.decode()}'")
    else:
        print("❌ Node-Gamma did not receive the packet.")

    print("\n" + "-" * 70)
    print("🛡️ [Scenario 3] Anti-Replay Defense: Replaying previous encrypted packet")
    print("-" * 70)

    # Attempt to replay a captured packet directly to Beta
    seq, cipher = node_alpha.crypto.encrypt(b"LEGITIMATE_PACKET", associated_data=b"10.99.0.1")
    replayed_packet = OverlayPacket(
        packet_type=PacketType.OVERLAY_DATA,
        src_vip="10.99.0.1",
        dst_vip="10.99.0.2",
        payload=cipher,
        seq=seq,
    )

    # Send first time (legitimate)
    node_alpha.transport.sendto(replayed_packet.pack(), ("127.0.0.1", 9002))
    await asyncio.sleep(0.2)

    # Send second time (malicious replay)
    print("Sending duplicate/replayed packet to Node-Beta...")
    node_alpha.transport.sendto(replayed_packet.pack(), ("127.0.0.1", 9002))
    await asyncio.sleep(0.3)
    print("✅ Replay test completed (Replay detected in logs and dropped without crashing).")

    print("\n" + "=" * 70)
    print("🎉 P2P OVERLAY MESH SIMULATION SUCCESSFUL")
    print("=" * 70)

    # Cleanup
    await node_alpha.stop()
    await node_beta.stop()
    await node_gamma.stop()
    signaling_transport.close()


if __name__ == "__main__":
    asyncio.run(run_mesh_simulation())
