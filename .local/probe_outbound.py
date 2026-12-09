#!/usr/bin/env python
"""Does an outbound datagram leave a socket bound to a wildcard address:port
when the peer address is a loopback address:port on the same machine?

This is the exact shape of quickrelay-server's reply path: the sender is
bound to the wildcard listener address, the peer is a concrete loopback
address."""
import socket

PORT = 38794

for listen in (("0.0.0.0", PORT), ("127.0.0.1", PORT)):
    sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sender.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sender.bind(listen)

    peer = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    peer.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    peer.bind(("0.0.0.0", 0))
    peer.settimeout(2)

    payload = b"hello quickrelay"
    try:
        n = sender.sendto(payload, peer.getsockname())
    except OSError as e:
        print(f"listen={listen}: sendto FAILED {e}")
        continue
    try:
        data, src = peer.recvfrom(1024)
        print(f"listen={listen}: sendto {n}B -> peer received {len(data)}B from {src}")
    except socket.timeout:
        print(f"listen={listen}: sendto {n}B -> peer TIMED OUT")

    # And back the other way, so we also see whether a reply lands.
    try:
        peer.sendto(b"echo", sender.getsockname())
        sender.settimeout(2)
        data, src = sender.recvfrom(1024)
        print(f"listen={listen}: peer -> sender delivered {len(data)}B from {src}")
    except socket.timeout:
        print(f"listen={listen}: peer -> sender TIMED OUT")
    except OSError as e:
        print(f"listen={listen}: peer -> sender FAILED {e}")
