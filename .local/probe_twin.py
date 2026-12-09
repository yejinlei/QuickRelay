#!/usr/bin/env python
"""Twin-socket probe: does an inbound datagram reach the socket the worker
thinks it owns, when a second socket is bound to the same address?
Mirrors quickrelay-server's start_worker: the worker's receive socket and a
separately-bound reply sender on the SAME address:port."""
import socket

PORT = 38793
MAGIC = 0x2112A442
TXID = bytes(range(12))
import struct

req = struct.pack("!HH", 0x0001, 20) + MAGIC.to_bytes(4, "big") + TXID

worker = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
worker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
worker.bind(("0.0.0.0", PORT))

sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sender.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
sender.bind(("0.0.0.0", PORT))
print(f"worker bound {worker.getsockname()}, sender bound {sender.getsockname()}")

client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
client.sendto(req, ("127.0.0.1", PORT))

for name, s in (("worker", worker), ("sender", sender)):
    s.setblocking(True)
    s.settimeout(1)
    try:
        data, peer = s.recvfrom(65535)
        print(f"{name} received inbound datagram from {peer}")
    except socket.timeout:
        print(f"{name} received nothing")
    except OSError as e:
        print(f"{name} error {e}")

# Now: can the sender talk back out at all?
print("\n-- outbound from each socket --")
for name, s in (("worker", worker), ("sender", sender)):
    peer = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    peer.settimeout(1)
    try:
        s.sendto(req, peer.getsockname())
        data, _ = peer.recvfrom(65535)
        print(f"{name} -> client: delivered {len(data)} bytes")
    except OSError as e:
        print(f"{name} -> client: FAILED {e}")
    finally:
        peer.close()
