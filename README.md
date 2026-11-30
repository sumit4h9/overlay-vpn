# 🔐 Encrypted Peer-to-Peer Overlay Mesh VPN (Mini-Tailscale / WireGuard)

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue?style=flat-square&logo=python&logoColor=white)](https://python.org)
[![OSI Layer](https://img.shields.io/badge/OSI-Layer%203%20(Network)-orange?style=flat-square)](https://en.wikipedia.org/wiki/OSI_model)
[![Cryptography](https://img.shields.io/badge/Crypto-AES--256--GCM-green?style=flat-square)](https://en.wikipedia.org/wiki/Galois/Counter_Mode)
[![Tests](https://img.shields.io/badge/Tests-5%20Passed-brightgreen?style=flat-square)](./tests/)

A decentralized virtual overlay network that enables direct peer-to-peer tunnels across the Internet using UDP encapsulation, AES-256-GCM AEAD encryption, STUN-assisted NAT hole-punching, and anti-replay protection.

---

## 🏗️ Architecture & Network Flow

```text
                  ┌──────────────────────────────┐
                  │   Signaling & STUN Server    │
                  │  - Peer Registry (VIP -> IP) │
                  │  - Hole-Punch Coordinator    │
                  └──────────────┬───────────────┘
                                 ▲
                     (1) STUN    │    (1) STUN
                    Discovery    │   Discovery
                                 │
                 ┌───────────────┴───────────────┐
                 │                               │
                 ▼                               ▼
      ┌─────────────────────┐         ┌─────────────────────┐
      │     Node Alpha      │         │      Node Beta      │
      │  Virtual: 10.99.0.1 │         │  Virtual: 10.99.0.2 │
      │  Socket:  :9001     │         │  Socket:  :9002     │
      │  ├─ Virtual TAP     │         │  ├─ Virtual TAP     │
      │  └─ AES-256-GCM AEAD│         │  └─ AES-256-GCM AEAD│
      └──────────┬──────────┘         └──────────┬──────────┘
                 │                               │
                 └═══════════════════════════════┘
                    (2) Direct P2P Encrypted UDP
```

---

## 🌟 Core Engineering Features

### 1. User-Space Virtual Network Device (Virtual TAP)
- Intercepts raw IP packets bound for the virtual subnet (`10.99.0.0/24`).
- Implements an asynchronous queuing adapter allowing applications to write/read virtual datagrams without root-level OS network disruptions.

### 2. Binary Wire Framing Protocol
Packets are packed using network byte order (`!HBBIIHQ`):
```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|       Magic (0x5650)          |    Ver (0x01) | PacketType (1B)|
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                  Virtual Source IP (32-bit int)               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                Virtual Destination IP (32-bit int)            |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|         Payload Length        |                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+                               +
|                    Sequence Number (64-bit int)               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                   Encrypted AEAD Ciphertext...                |
```

### 3. Cryptographic Security & Anti-Replay Sliding Window
- **AES-256-GCM Authenticated Encryption (AEAD)**: Ensures confidentiality and message integrity.
- **Associated Data Binding**: Binds the Virtual Source IP into the AEAD verification tag to prevent spoofing.
- **Anti-Replay Protection**:
  - Tracks sequence numbers with a dynamic sliding window (`_replay_window_size = 1000`).
  - Automatically identifies duplicate, replayed, or out-of-order expired packets and rejects them with `ValueError: Replay attack detected`.

### 4. STUN NAT Hole Punching & P2P Mesh Routing
- **Reflexive Address Discovery**: Peers register with the coordination server to discover their external public IP and port as seen by the Internet.
- **Simultaneous UDP Hole Punching**: The coordination server signals both peers simultaneously to transmit UDP probes to each other's discovered public endpoints, opening stateful firewall/NAT mapping tables without requiring port forwarding.

---

## 🚀 Quickstart

### 1. Install Dependencies
```bash
pip install -r requirements.txt
```

### 2. Run the Multi-Node Live Mesh Simulation
```bash
python demo_p2p_mesh.py
```

### Expected Output:
```text
======================================================================
🚀 STARTING P2P OVERLAY MESH VPN SIMULATION
======================================================================

----------------------------------------------------------------------
📡 [Scenario 1] Node-Alpha -> Node-Beta: Peer Discovery & P2P Encrypted Ping
----------------------------------------------------------------------
✅ Node-Beta successfully received & decrypted packet from 10.99.0.1: 'PING: Hello from Alpha across virtual overlay!'

----------------------------------------------------------------------
📡 [Scenario 2] Node-Beta -> Node-Gamma: Direct Mesh Communication
----------------------------------------------------------------------
✅ Node-Gamma successfully received & decrypted packet from 10.99.0.2: 'DATA: High-priority encrypted payload from Beta to Gamma.'

----------------------------------------------------------------------
🛡️ [Scenario 3] Anti-Replay Defense: Replaying previous encrypted packet
----------------------------------------------------------------------
Sending duplicate/replayed packet to Node-Beta...
✅ Replay test completed (Replay detected in logs and dropped without crashing).

======================================================================
🎉 P2P OVERLAY MESH SIMULATION SUCCESSFUL
======================================================================
```

---

## 🧪 Running Unit Tests
```bash
pytest tests -v
```
Output:
```text
tests/test_vpn.py::test_ip_serialization PASSED
tests/test_vpn.py::test_packet_pack_and_unpack PASSED
tests/test_vpn.py::test_crypto_engine_encryption_decryption PASSED
tests/test_vpn.py::test_crypto_tampering_fails PASSED
tests/test_vpn.py::test_anti_replay_defense PASSED
```
