"""Drive a real quickrelay.exe: STUN Binding over UDP and over ICE-TCP.

A black-box probe against the built binary, stdlib only. Sends real STUN
datagrams and reads the replies -- this is what a user would see.
"""
from __future__ import annotations

import os
import re
import socket
import struct
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.join(os.path.dirname(HERE), "target", "debug", "quickrelay.exe")
MAGIC = 0x2112A442
RESERVED = bytes(2)

ATTR_CHANGE_REQUEST = 0x0003
ATTR_ERROR_CODE = 0x0009
ATTR_XOR_MAPPED = 0x0020
ATTR_SOFTWARE = 0x8022
ATTR_ICE_CONTROLLED = 0x8029
ATTR_ICE_CONTROLLING = 0x802A

STRIP = re.compile(r"\x1b\[[0-9;]*m")


def txid(seed: int) -> bytes:
    return bytes([seed] * 12)


def attr(code: int, value: bytes) -> bytes:
    head = struct.pack("!HH", code, len(value))
    return head + value + bytes((4 - len(value) % 4) % 4)


def message(msg_type: int, id_: bytes, attrs: bytes = b"") -> bytes:
    # RFC 5389: message type, length, two reserved octets, magic cookie,
    # 12-octet transaction id, then the attribute list.
    return (
        struct.pack("!HH", msg_type, len(attrs))
        + RESERVED
        + struct.pack("!I", MAGIC)
        + id_
        + attrs
    )


def parse(buf: bytes) -> tuple:
    mtype, length = struct.unpack("!HH", buf[:4])
    id_ = buf[8:20]
    attrs = {}
    for i in range(20, 20 + length, 4):
        code, alen = struct.unpack("!HH", buf[i:i + 4])
        attrs[code] = buf[i + 4:i + 4 + alen]
    return mtype, length, id_, attrs


def xor_mapped(v: bytes, server_ip: str) -> str:
    sip = socket.inet_aton(server_ip)
    ip = bytes(a ^ b for a, b in zip(v[:4], sip))
    port = struct.unpack("!H", v[4:6])[0] ^ (MAGIC >> 16 & 0xFFFF)
    return f"{socket.inet_ntoa(ip)}:{port}"


def err_code(attrs: dict):
    v = attrs.get(ATTR_ERROR_CODE)
    return struct.unpack("!H", v[:2])[0] if v else None


def frame_write(stream, payload: bytes):
    stream.sendall(struct.pack("!H", len(payload)) + payload)


def read_frame(stream) -> bytes:
    head = b""
    while len(head) < 2:
        head += stream.recv(2 - len(head))
    (n,) = struct.unpack("!H", head)
    body = b""
    while len(body) < n:
        chunk = stream.recv(n - len(body))
        if not chunk:
            raise RuntimeError("server closed the connection mid-frame")
        body += chunk
    return body


def free_port() -> int:
    for port in range(34900, 37000):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.bind(("127.0.0.1", port))
        except OSError:
            s.close()
            continue
        s.close()
        return port
    raise RuntimeError("no free port")


def udp_ask(client, server, req) -> tuple:
    client.sendto(req, server)
    client.settimeout(8)
    data, from_ = client.recvfrom(65536)
    return from_ == server, parse(data)


def main() -> int:
    if not os.path.exists(BIN):
        print(f"MISSING binary: {BIN}")
        return 2
    port = free_port()
    logf = os.path.join(HERE, "server_probe.log")
    log = open(logf, "w", encoding="utf-8")
    proc = subprocess.Popen(
        [BIN, "--listening-ip", "127.0.0.1", "--listening-port", str(port)],
        stdin=subprocess.PIPE,
        stdout=log,
        stderr=subprocess.STDOUT,
    )
    results = []
    try:
        time.sleep(2.0)
        if proc.poll() is not None:
            print("server exited before it should have")
            return 2
        server = ("127.0.0.1", port)
        client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

        ok_from, (mtype, _l, id_, attrs) = udp_ask(
            client, server, message(0x0001, txid(0x11))
        )
        results.append(("UDP Binding -> 100 Success", mtype == 0x0101 and id_ == txid(0x11)))
        results.append(("reply leaves the listening address", ok_from))
        results.append((
            "XOR-MAPPED-ADDRESS == the server's real address",
            xor_mapped(attrs.get(ATTR_XOR_MAPPED, bytes(8)), "127.0.0.1") == f"127.0.0.1:{port}",
        ))

        ok_from, (mtype, _l, id_, attrs) = udp_ask(
            client, server, message(0x0001, txid(0x22), attr(ATTR_SOFTWARE, b"probe"))
        )
        results.append(("SOFTWARE echoed back", attrs.get(ATTR_SOFTWARE) == b"probe"))

        ok_from, (mtype, _l, id_, attrs) = udp_ask(
            client, server,
            message(0x0001, txid(0x33), attr(ATTR_CHANGE_REQUEST, struct.pack("!I", 1))),
        )
        results.append((
            "CHANGE-REQUEST A over IPv4 -> 437 Unsupported Address Family",
            mtype == 0x0111 and err_code(attrs) == 437,
        ))

        ok_from, (mtype, _l, id_, attrs) = udp_ask(
            client, server,
            message(0x0001, txid(0x44), attr(ATTR_ICE_CONTROLLED, bytes(8))
                                      + attr(ATTR_ICE_CONTROLLING, bytes(8))),
        )
        code = err_code(attrs)
        results.append(("both ICE roles -> 487 Role Conflict (not 430)", mtype == 0x0111 and code == 487))
        results.append(("487 carries no mapped address", ATTR_XOR_MAPPED not in attrs))

        ok_from, (mtype, _l, id_, attrs) = udp_ask(
            client, server,
            message(0x0001, txid(0x55), attr(ATTR_ICE_CONTROLLING, bytes(7) + b"\x01")),
        )
        results.append(("well-formed ICE-CONTROLLING -> 100", mtype == 0x0101 and ATTR_XOR_MAPPED in attrs))

        peer = socket.create_connection(server, timeout=8)
        peer.settimeout(8)
        frame_write(peer, message(0x0001, txid(0x66)))
        mtype, _l, id_, attrs = parse(read_frame(peer))
        results.append(("ICE-TCP Binding -> 100 Success", mtype == 0x0101 and id_ == txid(0x66)))
        results.append((
            "ICE-TCP maps the address the control connection reached",
            xor_mapped(attrs.get(ATTR_XOR_MAPPED, bytes(8)), "127.0.0.1") == f"127.0.0.1:{port}",
        ))
        peer.close()

        peer = socket.create_connection(server, timeout=8)
        peer.settimeout(8)
        frame_write(peer, message(
            0x0001, txid(0x77),
            attr(ATTR_ICE_CONTROLLED, bytes(8)) + attr(ATTR_ICE_CONTROLLING, bytes(8)),
        ))
        mtype, _l, id_, attrs = parse(read_frame(peer))
        results.append(("ICE-TCP role conflict -> 487", err_code(attrs) == 487))
        peer.close()
        client.close()

        for label, ok in results:
            print(f"{'PASS' if ok else 'FAIL'}  {label}")

        proc.stdin.close()
        proc.wait(timeout=10)
        print(f"\nserver exited with code {proc.returncode}")
        print("--- server log ---")
        print(STRIP.sub("", log.read()).strip())
        log.close()
        return 0 if all(ok for _, ok in results) else 1
    finally:
        if proc.poll() is None:
            proc.kill()
        log.close()


if __name__ == "__main__":
    sys.exit(main())
