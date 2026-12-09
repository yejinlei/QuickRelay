#!/usr/bin/env python
"""Matrix: does a reply reach the client for each socket layout quickrelay can
bind? Each cell stands up the worker layout, sends one Binding request, and
reports whether the reply arrived."""
import socket
import struct

MAGIC = 0x2112A442
TXID = bytes(range(12))
REQ = struct.pack("!HH", 0x0001, 0) + MAGIC.to_bytes(4, "big") + TXID
PORT = 38810


def new_udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    return s


def cell(worker_bind, sender_bind, with_listener, same_port):
    worker = new_udp()
    if hasattr(socket, "SO_REUSEPORT"):
        worker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    worker.bind(worker_bind)
    sender = new_udp()
    sender.bind(sender_bind)
    listener = None
    if with_listener:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SO_REUSEPORT"):
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        listener.bind(sender_bind)
        listener.listen(8)

    client = new_udp()
    cport = PORT if same_port else 0
    client.bind(("127.0.0.1", cport))
    client.settimeout(3)
    client.sendto(REQ, ("127.0.0.1", PORT))

    got_in, inbound_peer = None, None
    for name, s in (("worker", worker), ("sender", sender)):
        s.settimeout(1)
        try:
            d, p = s.recvfrom(4096)
            got_in, inbound_peer = name, p
        except socket.timeout:
            pass

    # The worker hands the reply to the sender, which sends to the client.
    sender.sendto(REQ + b"R", client.getsockname())
    client.settimeout(3)
    sender.sendto(REQ + b"R", client.getsockname())
    try:
        d, p = client.recvfrom(4096)
        reply = f"{len(d)}B"
    except socket.timeout:
        reply = "NONE"

    lis = "y" if listener else "n"
    print(
        f"  worker={str(worker_bind):<16} sender={str(sender_bind):<16} "
        f"listener={lis:<2} inbound_to={str(got_in):<7} reply={reply}"
    )
    worker.close()
    sender.close()
    client.close()
    if listener:
        listener.close()


for worker in (("0.0.0.0", PORT), ("127.0.0.1", PORT)):
    for sender in (("0.0.0.0", PORT), ("127.0.0.1", PORT)):
        for lis in (False, True):
            try:
                cell(worker, sender, lis, False)
            except OSError as e:
                print(f"  worker={worker} sender={sender} listener={lis}: bind refused {e}")
