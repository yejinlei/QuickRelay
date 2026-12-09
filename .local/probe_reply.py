#!/usr/bin/env python
"""Definitive probe of the shipping reply path.

quickrelay-server's layout: the worker owns one UDP socket bound to ADDR:PORT
(it receives), and the handler owns a SECOND UDP socket bound to the same
ADDR:PORT (it sends replies). This probe checks both directions of that.
"""
import socket

PORT = 38795


def udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    return s


worker = udp()
worker.bind(("127.0.0.1", PORT))
sender = udp()
sender.bind(("127.0.0.1", PORT))
print(f"worker {worker.getsockname()}, sender {sender.getsockname()}")

# 1. inbound: who gets a datagram aimed at ADDR:PORT?
client = udp()
client.bind(("127.0.0.1", 0))
client.settimeout(1)
client.sendto(b"req", ("127.0.0.1", PORT))
for name, s in (("worker", worker), ("sender", sender)):
    s.settimeout(1)
    try:
        d, p = s.recvfrom(1024)
        print(f"  inbound  -> {name} got {d!r} from {p}")
    except socket.timeout:
        print(f"  inbound  -> {name} got nothing")

# 2. outbound from the sender, to the client's ephemeral port
client.settimeout(2)
sender.sendto(b"reply", client.getsockname())
try:
    d, p = client.recvfrom(1024)
    print(f"  outbound sender->client: {d!r} from {p}")
except socket.timeout:
    print("  outbound sender->client: CLIENT GOT NOTHING")

# 3. same, from the worker socket
client2 = udp()
client2.bind(("127.0.0.1", 0))
client2.settimeout(2)
worker.sendto(b"reply2", client2.getsockname())
try:
    d, p = client2.recvfrom(1024)
    print(f"  outbound worker->client: {d!r} from {p}")
except socket.timeout:
    print("  outbound worker->client: CLIENT GOT NOTHING")
